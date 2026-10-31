# Plan-level policy for iac-guardrails-drift.
#
# Input is `terraform show -json <planfile>`, so these rules see what the plan
# would actually leave behind, not what the HCL looks like. That makes them
# immune to module indirection: a bucket created inside a module is still a
# bucket.
#
# Run with: conftest test --policy policy reports/plan-dev.json
package main

import rego.v1

# --- public access --------------------------------------------------------

deny contains msg if {
	some rc in input.resource_changes
	rc.mode == "managed"
	rc.type == "aws_s3_bucket_public_access_block"
	rc.change.after != null
	not rc.change.actions == ["delete"]
	some attr in ["block_public_acls", "block_public_policy", "ignore_public_acls", "restrict_public_buckets"]
	object.get(rc.change.after, attr, false) != true
	msg := sprintf("%s: %s must be true — public access block is weakened", [rc.address, attr])
}

deny contains msg if {
	some rc in input.resource_changes
	rc.mode == "managed"
	rc.type == "aws_s3_bucket_acl"
	rc.change.after != null
	object.get(rc.change.after, "acl", "private") in {"public-read", "public-read-write", "authenticated-read"}
	msg := sprintf("%s: bucket ACL is public (%s)", [rc.address, object.get(rc.change.after, "acl", "")])
}

deny contains msg if {
	some rc in input.resource_changes
	rc.mode == "managed"
	rc.type == "aws_s3_bucket"
	rc.change.after != null
	object.get(rc.change.after, "acl", "private") in {"public-read", "public-read-write", "authenticated-read"}
	msg := sprintf("%s: bucket ACL is public", [rc.address])
}

# --- encryption and durability -------------------------------------------

deny contains msg if {
	some rc in input.resource_changes
	rc.mode == "managed"
	rc.type == "aws_s3_bucket_server_side_encryption_configuration"
	rc.change.after != null
	not rc.change.actions == ["delete"]
	not encrypted(rc.change.after)
	msg := sprintf("%s: default encryption must use AES256 or aws:kms", [rc.address])
}

encrypted(after) if {
	some rule in after.rule
	some by_default in rule.apply_server_side_encryption_by_default
	by_default.sse_algorithm in {"AES256", "aws:kms"}
}

deny contains msg if {
	some rc in input.resource_changes
	rc.mode == "managed"
	rc.type == "aws_s3_bucket_versioning"
	rc.change.after != null
	not rc.change.actions == ["delete"]
	some status in versioning_status(rc.change.after)
	status != "Enabled"
	msg := sprintf("%s: versioning must stay Enabled", [rc.address])
}

versioning_status(after) := [status |
	some cfg in after.versioning_configuration
	status := cfg.status
]

deny contains msg if {
	some rc in input.resource_changes
	rc.mode == "managed"
	rc.type == "aws_s3_bucket_ownership_controls"
	rc.change.after != null
	not rc.change.actions == ["delete"]
	some rule in rc.change.after.rule
	rule.object_ownership != "BucketOwnerEnforced"
	msg := sprintf("%s: object ownership must be BucketOwnerEnforced", [rc.address])
}

# --- network --------------------------------------------------------------

world_open := {"0.0.0.0/0", "::/0"}

deny contains msg if {
	some rc in input.resource_changes
	rc.mode == "managed"
	rc.type in {"aws_security_group", "aws_default_security_group"}
	rc.change.after != null
	not rc.change.actions == ["delete"]
	some ingress in object.get(rc.change.after, "ingress", [])
	some cidr in object.get(ingress, "cidr_blocks", [])
	cidr in world_open
	msg := sprintf("%s: ingress open to %s", [rc.address, cidr])
}

deny contains msg if {
	some rc in input.resource_changes
	rc.mode == "managed"
	rc.type in {"aws_security_group_rule", "aws_vpc_security_group_ingress_rule"}
	rc.change.after != null
	not rc.change.actions == ["delete"]
	some attr in ["cidr_blocks", "cidr_ipv4", "cidr_ipv6", "ipv6_cidr_blocks"]
	some cidr in cidr_list(rc.change.after, attr)
	cidr in world_open
	msg := sprintf("%s: ingress open to %s", [rc.address, cidr])
}

# cidr_* is a list on security group rules and a string on the newer
# aws_vpc_security_group_ingress_rule resource; normalise both to a list.
cidr_list(after, attr) := values if {
	values := after[attr]
	is_array(values)
}

cidr_list(after, attr) := [value] if {
	value := after[attr]
	is_string(value)
}

deny contains msg if {
	some rc in input.resource_changes
	rc.mode == "managed"
	rc.type == "aws_subnet"
	rc.change.after != null
	object.get(rc.change.after, "map_public_ip_on_launch", false) == true
	msg := sprintf("%s: subnets must not auto-assign public IPs", [rc.address])
}

deny contains msg if {
	some rc in input.resource_changes
	rc.mode == "managed"
	rc.type == "aws_vpc"
	rc.change.after != null
	some attr in ["enable_dns_support", "enable_dns_hostnames"]
	object.get(rc.change.after, attr, true) == false
	msg := sprintf("%s: %s must stay enabled", [rc.address, attr])
}

# --- identity -------------------------------------------------------------

deny contains msg if {
	some rc in input.resource_changes
	rc.mode == "managed"
	rc.type in {"aws_iam_policy", "aws_iam_role_policy"}
	rc.change.after != null
	not rc.change.actions == ["delete"]
	doc := json.unmarshal(rc.change.after.policy)
	some statement in doc.Statement
	action_is_wildcard(statement.Action)
	msg := sprintf("%s: policy grants Action \"*\"", [rc.address])
}

deny contains msg if {
	some rc in input.resource_changes
	rc.mode == "managed"
	rc.type == "aws_iam_role"
	rc.change.after != null
	not rc.change.actions == ["delete"]
	doc := json.unmarshal(rc.change.after.assume_role_policy)
	some statement in doc.Statement
	principal_is_wildcard(statement.Principal)
	msg := sprintf("%s: trust policy allows Principal \"*\"", [rc.address])
}

action_is_wildcard(action) if action == "*"

action_is_wildcard(action) if {
	is_array(action)
	some a in action
	a == "*"
}

principal_is_wildcard(principal) if principal == "*"

principal_is_wildcard(principal) if {
	is_object(principal)
	some _, value in principal
	value == "*"
}
