# Mandatory tag gate.
#
# Only resources that carry a `tags` attribute in the plan are checked, so
# resources that genuinely have no tagging support (bucket policies, versioning
# configurations, route table associations) do not produce noise.
package main

import rego.v1

required_tags := {"Environment", "Owner", "ManagedBy", "CostCenter"}

deny contains msg if {
	some rc in input.resource_changes
	rc.mode == "managed"
	rc.change.after != null
	not rc.change.actions == ["delete"]
	tags := object.get(rc.change.after, "tags", null)
	tags != null
	missing := required_tags - {key | tags[key]}
	count(missing) > 0
	msg := sprintf("%s: missing mandatory tags %v", [rc.address, sort(missing)])
}

# A caller may override a governance tag value, but not blank it out.
deny contains msg if {
	some rc in input.resource_changes
	rc.mode == "managed"
	rc.change.after != null
	not rc.change.actions == ["delete"]
	tags := object.get(rc.change.after, "tags", null)
	tags != null
	some key in required_tags
	tags[key] == ""
	msg := sprintf("%s: tag %s is empty", [rc.address, key])
}
