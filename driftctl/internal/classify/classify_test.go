package classify

import (
	"os"
	"testing"

	"github.com/acme/iac-guardrails-drift/driftctl/internal/tfplan"
)

func resource(typ, address string, actions []string, before, after map[string]any) tfplan.ResourceChange {
	return tfplan.ResourceChange{
		Address: address,
		Mode:    "managed",
		Type:    typ,
		Name:    "this",
		Change:  tfplan.Change{Actions: actions, Before: before, After: after},
	}
}

func worst(findings []Finding) Severity {
	top := Info
	for _, f := range findings {
		if f.Severity > top {
			top = f.Severity
		}
	}
	return top
}

func findByRule(findings []Finding, rule string) (Finding, bool) {
	for _, f := range findings {
		if f.Rule == rule {
			return f, true
		}
	}
	return Finding{}, false
}

func TestRelaxedPublicAccessBlockIsCritical(t *testing.T) {
	change := resource("aws_s3_bucket_public_access_block",
		"module.artifacts.aws_s3_bucket_public_access_block.this",
		[]string{"update"},
		map[string]any{"block_public_acls": false, "block_public_policy": true},
		map[string]any{"block_public_acls": true, "block_public_policy": true},
	)

	findings := Change(change, ModeDrift)
	if len(findings) != 1 {
		t.Fatalf("want 1 aggregated finding, got %d: %#v", len(findings), findings)
	}
	if findings[0].Rule != "s3.public_access_block" {
		t.Fatalf("want rule s3.public_access_block, got %q", findings[0].Rule)
	}
	if findings[0].Severity != Critical {
		t.Fatalf("want CRITICAL, got %s", findings[0].Severity)
	}
	if len(findings[0].Diffs) != 1 || findings[0].Diffs[0].Path != "block_public_acls" {
		t.Fatalf("want only the changed attribute, got %#v", findings[0].Diffs)
	}
}

func TestCompliantCreationIsNotAFinding(t *testing.T) {
	change := resource("aws_s3_bucket_public_access_block",
		"module.artifacts.aws_s3_bucket_public_access_block.this",
		[]string{"create"},
		nil,
		map[string]any{
			"block_public_acls":       true,
			"block_public_policy":     true,
			"ignore_public_acls":      true,
			"restrict_public_buckets": true,
		},
	)

	if findings := Change(change, ModePlan); len(findings) != 0 {
		t.Fatalf("a compliant bucket created by a PR is not a finding, got %#v", findings)
	}
}

func TestInsecureCreationIsCritical(t *testing.T) {
	change := resource("aws_s3_bucket_public_access_block",
		"module.artifacts.aws_s3_bucket_public_access_block.this",
		[]string{"create"},
		nil,
		map[string]any{"block_public_acls": false, "block_public_policy": false},
	)

	findings := Change(change, ModePlan)
	if len(findings) != 1 || findings[0].Severity != Critical {
		t.Fatalf("want one CRITICAL finding, got %#v", findings)
	}
}

func TestBenignTagChangeStaysBenign(t *testing.T) {
	change := resource("aws_s3_bucket", "module.artifacts.aws_s3_bucket.this", []string{"update"},
		map[string]any{"tags": map[string]any{"Project": "platform"}, "tags_all": map[string]any{"Project": "platform"}},
		map[string]any{"tags": map[string]any{"Project": "website"}, "tags_all": map[string]any{"Project": "website"}},
	)

	findings := Change(change, ModeDrift)
	if len(findings) == 0 {
		t.Fatal("expected the tag change to be recorded")
	}
	if got := worst(findings); got >= Medium {
		t.Fatalf("Project tag change must stay benign, got %s", got)
	}
}

func TestMandatoryTagRemovalIsPolicyRelevant(t *testing.T) {
	change := resource("aws_s3_bucket", "module.artifacts.aws_s3_bucket.this", []string{"update"},
		map[string]any{"tags_all": map[string]any{"CostCenter": "cc-1042"}},
		map[string]any{"tags_all": map[string]any{}},
	)

	findings := Change(change, ModeDrift)
	f, ok := findByRule(findings, ruleTags)
	if !ok {
		t.Fatalf("expected a tag finding, got %#v", findings)
	}
	if f.Severity != Medium {
		t.Fatalf("dropping a mandatory tag should be MEDIUM, got %s", f.Severity)
	}
}

func TestWorldOpenIngressIsCritical(t *testing.T) {
	change := resource("aws_default_security_group", "module.vpc.aws_default_security_group.this", []string{"update"},
		map[string]any{"ingress": []any{map[string]any{
			"from_port":        float64(22),
			"to_port":          float64(22),
			"protocol":         "tcp",
			"cidr_blocks":      []any{"0.0.0.0/0"},
			"ipv6_cidr_blocks": []any{},
		}}},
		map[string]any{"ingress": []any{}},
	)

	findings := Change(change, ModeDrift)
	f, ok := findByRule(findings, "network.security_group_ingress")
	if !ok {
		t.Fatalf("expected a security group finding, got %#v", findings)
	}
	if f.Severity != Critical {
		t.Fatalf("0.0.0.0/0 must escalate to CRITICAL, got %s", f.Severity)
	}
	if len(f.Diffs) == 0 {
		t.Fatal("expected the removed rule to be rendered as evidence")
	}
}

func TestDestroyIsSecurityRelevant(t *testing.T) {
	change := resource("aws_s3_bucket", "module.artifacts.aws_s3_bucket.this", []string{"delete"},
		map[string]any{"bucket": "guardrails-dev-artifacts"},
		nil,
	)

	findings := Change(change, ModeDrift)
	if _, ok := findByRule(findings, "action.destroy"); !ok {
		t.Fatalf("a destroy must be reported, got %#v", findings)
	}
	if worst(findings) < High {
		t.Fatalf("a destroy must be security relevant, got %s", worst(findings))
	}
}

func TestMissingResourceIsDriftOnly(t *testing.T) {
	change := resource("aws_vpc", "module.vpc.aws_vpc.this", []string{"create"},
		nil,
		map[string]any{"cidr_block": "10.10.0.0/16", "enable_dns_hostnames": true},
	)

	if findings := Change(change, ModePlan); worst(findings) >= High {
		t.Fatalf("plan mode should not flag expected creations, got %#v", findings)
	}

	findings := Change(change, ModeDrift)
	f, ok := findByRule(findings, "action.missing")
	if !ok || f.Severity < High {
		t.Fatalf("drift mode must flag a missing resource, got %#v", findings)
	}
}

func TestSensitiveValuesAreRedacted(t *testing.T) {
	change := resource("aws_iam_role", "module.app_role.aws_iam_role.this", []string{"update"},
		map[string]any{"assume_role_policy": `{"Statement":"old"}`},
		map[string]any{"assume_role_policy": `{"Statement":"new"}`},
	)
	change.Change.BeforeSensitive = map[string]any{"assume_role_policy": true}
	change.Change.AfterSensitive = map[string]any{"assume_role_policy": true}

	findings := Change(change, ModeDrift)
	f, ok := findByRule(findings, "iam.trust_policy")
	if !ok {
		t.Fatalf("expected a trust policy finding, got %#v", findings)
	}
	if got := f.Diffs[0].After; got != "(sensitive)" {
		t.Fatalf("sensitive values must not be printed, got %q", got)
	}
}

func TestFixturePlanParsesAndClassifies(t *testing.T) {
	raw, err := os.ReadFile("testdata/plan_drift.json")
	if err != nil {
		t.Fatalf("read fixture: %v", err)
	}
	plan, err := tfplan.Parse(raw)
	if err != nil {
		t.Fatalf("parse fixture: %v", err)
	}
	findings := Plan(plan, ModeDrift)
	if worst(findings) != Critical {
		t.Fatalf("fixture contains a relaxed public access block, got %s", worst(findings))
	}
}
