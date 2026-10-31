// Package classify turns raw Terraform plan changes into graded findings.
//
// The central idea: a plan diff is not a security signal on its own. Someone
// flipping `block_public_acls` to false and someone changing a CostCenter tag
// both show up as `~ aws_s3_bucket_public_access_block ... 1 changed`. This
// package maps each changed attribute path onto a small rule catalog with a
// fixed severity, so CI can fail on the first and ignore the second.
package classify

import (
	"fmt"
	"regexp"
	"sort"
	"strconv"
	"strings"

	"github.com/acme/iac-guardrails-drift/driftctl/internal/tfplan"
)

// Severity grades a finding. The ordering is meaningful: comparisons such as
// `sev >= High` are how the gate decides what blocks a pull request.
type Severity int

const (
	Info Severity = iota
	Low
	Medium
	High
	Critical
)

func (s Severity) String() string {
	switch s {
	case Critical:
		return "CRITICAL"
	case High:
		return "HIGH"
	case Medium:
		return "MEDIUM"
	case Low:
		return "LOW"
	default:
		return "INFO"
	}
}

// SecurityRelevant is the line between "tell a human" and "block the pipeline".
func (s Severity) SecurityRelevant() bool { return s >= High }

// Mode selects how much of the plan is expected. In drift mode the plan is
// supposed to be empty, so a create means infrastructure went missing. In plan
// mode (a pull request preview) creates are the normal case.
type Mode string

const (
	ModeDrift Mode = "drift"
	ModePlan  Mode = "plan"
)

// ParseMode validates the --mode flag.
func ParseMode(s string) (Mode, error) {
	switch Mode(strings.ToLower(strings.TrimSpace(s))) {
	case ModeDrift, "":
		return ModeDrift, nil
	case ModePlan:
		return ModePlan, nil
	}
	return "", fmt.Errorf("unknown mode %q (want drift or plan)", s)
}

// Threshold is the CI gate: the lowest severity that fails the run.
type Threshold int

const (
	ThresholdNone     Threshold = iota // never fail
	ThresholdAny                       // fail on any change at all
	ThresholdPolicy                    // fail on Medium and above
	ThresholdSecurity                  // fail on High and above (default)
)

// ParseThreshold validates the --fail-on flag.
func ParseThreshold(s string) (Threshold, error) {
	switch strings.ToLower(strings.TrimSpace(s)) {
	case "none":
		return ThresholdNone, nil
	case "any":
		return ThresholdAny, nil
	case "policy":
		return ThresholdPolicy, nil
	case "security", "":
		return ThresholdSecurity, nil
	}
	return 0, fmt.Errorf("unknown gate %q (want security, policy, any or none)", s)
}

func (t Threshold) String() string {
	switch t {
	case ThresholdNone:
		return "none"
	case ThresholdAny:
		return "any"
	case ThresholdPolicy:
		return "policy"
	default:
		return "security"
	}
}

// Breached reports whether a finding fails the gate.
func (t Threshold) Breached(f Finding) bool {
	switch t {
	case ThresholdNone:
		return false
	case ThresholdAny:
		return true
	case ThresholdPolicy:
		return f.Severity >= Medium
	default:
		return f.Severity >= High
	}
}

// Diff is one changed attribute path with its before/after rendering.
type Diff struct {
	Path   string
	Before string
	After  string
}

// Finding is one aggregated, human readable drift statement: a resource, the
// rule that matched, and up to a handful of example attribute diffs.
type Finding struct {
	Rule     string   `json:"rule"`
	Address  string   `json:"address"`
	Type     string   `json:"type"`
	Action   string   `json:"action"`
	Severity Severity `json:"severity"`
	Message  string   `json:"message"`
	Diffs    []Diff   `json:"diffs,omitempty"`
}

// maxDiffsPerFinding keeps report rows readable; the count is reported too.
const maxDiffsPerFinding = 4

const (
	ruleUnclassified = "change.unclassified"
	ruleTags         = "tags.changed"
)

type attrRule struct {
	id       string
	message  string
	severity Severity
	types    *regexp.Regexp
	attrs    *regexp.Regexp
}

func mustRE(expr string) *regexp.Regexp { return regexp.MustCompile(expr) }

// rules is ordered: the first match wins, so put specific rules before the
// catch-all tag rule. `attrs` is matched against the flattened attribute path
// (for example `versioning_configuration[0].status`).
var rules = []attrRule{
	{
		id:       "s3.public_access_block",
		message:  "S3 public access block changed — the bucket can become reachable from the internet",
		severity: Critical,
		types:    mustRE(`^aws_s3_bucket_public_access_block$`),
		attrs:    mustRE(`^(block_public_acls|block_public_policy|ignore_public_acls|restrict_public_buckets)$`),
	},
	{
		id:       "s3.bucket_policy",
		message:  "S3 bucket policy changed — check principals, actions and public grants",
		severity: Critical,
		types:    mustRE(`^aws_s3_bucket_policy$`),
		attrs:    mustRE(`^policy$`),
	},
	{
		id:       "s3.versioning",
		message:  "S3 versioning state changed — no rollback window for deleted or overwritten objects",
		severity: High,
		types:    mustRE(`^aws_s3_bucket_versioning$`),
		attrs:    mustRE(`^versioning_configuration\[\d+\]\.status$`),
	},
	{
		id:       "s3.encryption",
		message:  "S3 default encryption changed — objects may be stored unencrypted",
		severity: High,
		types:    mustRE(`^aws_s3_bucket_server_side_encryption_configuration$`),
		attrs:    mustRE(`.+`),
	},
	{
		id:       "s3.ownership",
		message:  "S3 object ownership changed — ACLs may be back in play",
		severity: High,
		types:    mustRE(`^aws_s3_bucket_ownership_controls$`),
		attrs:    mustRE(`.+`),
	},
	{
		id:       "s3.bucket_flags",
		message:  "deprecated bucket-level access flag changed",
		severity: High,
		types:    mustRE(`^aws_s3_bucket$`),
		attrs:    mustRE(`^(acl|policy|website)$`),
	},
	{
		id:       "iam.trust_policy",
		message:  "IAM trust policy changed — new principals may assume the role",
		severity: High,
		types:    mustRE(`^aws_iam_role$`),
		attrs:    mustRE(`^assume_role_policy$`),
	},
	{
		id:       "iam.permissions",
		message:  "IAM permissions policy changed",
		severity: High,
		types:    mustRE(`^aws_iam_policy$`),
		attrs:    mustRE(`^policy$`),
	},
	{
		id:       "iam.attachment",
		message:  "IAM policy attachment changed",
		severity: High,
		types:    mustRE(`^aws_iam_role_policy_attachment$`),
		attrs:    mustRE(`^policy_arn$`),
	},
	{
		id:       "network.security_group_ingress",
		message:  "security group ingress rules changed",
		severity: High,
		types:    mustRE(`^(aws_security_group|aws_default_security_group)$`),
		attrs:    mustRE(`^ingress`),
	},
	{
		id:       "network.security_group_rule",
		message:  "ingress rule changed",
		severity: High,
		types:    mustRE(`^(aws_security_group_rule|aws_vpc_security_group_ingress_rule)$`),
		attrs:    mustRE(`.+`),
	},
	{
		id:       "network.vpc_dns",
		message:  "VPC DNS settings changed — name resolution and endpoint policies depend on them",
		severity: Medium,
		types:    mustRE(`^aws_vpc$`),
		attrs:    mustRE(`^enable_dns_(hostnames|support)$`),
	},
	{
		id:       "network.vpc_cidr",
		message:  "VPC CIDR block changed — the network is re-addressed",
		severity: High,
		types:    mustRE(`^aws_vpc$`),
		attrs:    mustRE(`^cidr_block$`),
	},
	{
		id:       "network.subnet_public_ip",
		message:  "subnet now auto-assigns public IP addresses",
		severity: Medium,
		types:    mustRE(`^aws_subnet$`),
		attrs:    mustRE(`^map_public_ip_on_launch$`),
	},
	{
		id:       ruleTags,
		message:  "tag changed (benign unless a governance tag is involved)",
		severity: Low,
		types:    mustRE(`.+`),
		attrs:    mustRE(`^tags(_all)?\..+$`),
	},
}

var unclassified = attrRule{
	id:       ruleUnclassified,
	message:  "change has no security rule — recorded for completeness",
	severity: Info,
	types:    mustRE(`.+`),
	attrs:    mustRE(`.+`),
}

// mandatoryTags are the governance tags a change must not silently drop.
var mandatoryTags = map[string]bool{
	"environment": true,
	"owner":       true,
	"managedby":   true,
	"costcenter":  true,
}

// match returns the first rule covering path for a resource type.
func match(resourceType, path string) attrRule {
	for _, r := range rules {
		if r.types.MatchString(resourceType) && r.attrs.MatchString(path) {
			return r
		}
	}
	return unclassified
}

// Plan classifies every managed resource change in a plan.
func Plan(p *tfplan.Plan, mode Mode) []Finding {
	var out []Finding
	for _, rc := range p.ResourceChanges {
		if !rc.Managed() {
			continue
		}
		out = append(out, Change(rc, mode)...)
	}
	return out
}

// Change classifies one resource change. Findings are aggregated per rule so a
// bucket policy rewrite produces one row, not thirty.
func Change(rc tfplan.ResourceChange, mode Mode) []Finding {
	action := rc.Change.Action()
	if action == "no-op" || action == "read" || action == "unknown" {
		return nil
	}

	before := flatten(rc.Change.Before)
	after := flatten(rc.Change.After)
	sensitive := sensitivePaths(rc.Change)

	type acc struct {
		finding  Finding
		diffs    []Diff
		overflow int
	}
	order := make([]string, 0, 4)
	byRule := make(map[string]*acc, 4)

	push := func(rule string, sev Severity, msg string, d Diff) {
		a, seen := byRule[rule]
		if !seen {
			a = &acc{finding: Finding{
				Rule:     rule,
				Address:  rc.Address,
				Type:     rc.Type,
				Action:   action,
				Severity: sev,
				Message:  msg,
			}}
			byRule[rule] = a
			order = append(order, rule)
		} else if sev > a.finding.Severity {
			// A stronger path wins the row: the gate must not under-report.
			a.finding.Severity = sev
			a.finding.Message = msg
		}
		if d.Path == "" {
			return
		}
		if len(a.diffs) < maxDiffsPerFinding {
			a.diffs = append(a.diffs, d)
		} else {
			a.overflow++
		}
	}

	// Action level findings first: losing a resource is drift even when no
	// attribute-level rule would match.
	switch action {
	case "delete":
		sev := High
		if mode == ModePlan {
			sev = Medium
		}
		push("action.destroy", sev, "resource is destroyed by the plan — data loss and security posture change", Diff{})
	case "replace":
		push("action.replace", High, "resource is replaced (delete + create) — expect downtime, new ARNs and new identities", Diff{})
	case "create":
		if mode == ModeDrift {
			push("action.missing", High, "resource exists in configuration but not in live infrastructure — out-of-band deletion or state loss", Diff{})
		}
	}

	creating := action == "create"
	unknown := markedPaths(rc.Change.AfterUnknown)
	for _, path := range unionPaths(before, after) {
		// Terraform does not know this value yet (it is computed during
		// apply). Comparing "known" against "absent" would invent a change,
		// so the path is left ungraded and reported separately below.
		if marked(unknown, path) {
			continue
		}
		oldV, newV := before[path], after[path]
		if oldV == newV {
			continue
		}
		rule := match(rc.Type, path)
		sev, msg := rule.severity, rule.message

		// A resource that does not exist yet is graded on its after values: a
		// compliant bucket created by a pull request is not a finding, while a
		// world-open security group is. In drift mode the `action.missing`
		// finding already carries the fact that the resource reappeared.
		if creating {
			grade, unsafe := createdSeverity(rule.id, path, newV)
			if !unsafe {
				continue
			}
			sev, msg = grade, "created in an insecure state: "+rule.message
		}

		if isWorldOpen(oldV) || isWorldOpen(newV) {
			sev = Critical
			msg = "rule exposes the resource to any IPv4/IPv6 address (0.0.0.0/0 or ::/0); " + rule.message
		}
		if hasWildcardAction(oldV) || hasWildcardAction(newV) {
			sev = Critical
			msg = `policy document grants Action "*"; ` + rule.message
		}
		if rule.id == ruleTags {
			if key := tagKey(path); mandatoryTags[strings.ToLower(key)] {
				sev = Medium
				msg = fmt.Sprintf("mandatory governance tag %q changed; %s", key, rule.message)
			}
		}

		push(rule.id, sev, msg, Diff{
			Path:   path,
			Before: display(path, oldV, sensitive),
			After:  display(path, newV, sensitive),
		})
	}

	if len(order) == 0 && len(unknown) > 0 && action != "create" {
		// The resource is touched, but only through values Terraform cannot
		// pin down at plan time. Say so instead of dropping it silently, so
		// the report's row count still matches the resource count.
		push("change.unknown", Info, "planned change is not known until apply (Terraform reports the value as unknown); not graded", Diff{})
	}

	out := make([]Finding, 0, len(order))
	for _, id := range order {
		a := byRule[id]
		if a.overflow > 0 {
			a.diffs = append(a.diffs, Diff{Path: fmt.Sprintf("+%d more attributes", a.overflow)})
		}
		a.finding.Diffs = a.diffs
		out = append(out, a.finding)
	}
	sort.SliceStable(out, func(i, j int) bool {
		if out[i].Severity != out[j].Severity {
			return out[i].Severity > out[j].Severity
		}
		if out[i].Rule != out[j].Rule {
			return out[i].Rule < out[j].Rule
		}
		return out[i].Address < out[j].Address
	})
	return out
}

// flatten renders a nested JSON value as a flat path -> scalar map so before
// and after documents can be compared by key.
func flatten(v map[string]any) map[string]string {
	out := make(map[string]string)
	for k, vv := range v {
		walk(vv, k, out)
	}
	return out
}

func walk(v any, prefix string, out map[string]string) {
	switch t := v.(type) {
	case nil:
		out[prefix] = "null"
	case map[string]any:
		for k, vv := range t {
			walk(vv, prefix+"."+k, out)
		}
	case []any:
		for i, vv := range t {
			walk(vv, fmt.Sprintf("%s[%d]", prefix, i), out)
		}
	default:
		out[prefix] = scalar(t)
	}
}

func scalar(v any) string {
	switch t := v.(type) {
	case string:
		return t
	case bool:
		return strconv.FormatBool(t)
	case float64:
		return strconv.FormatFloat(t, 'f', -1, 64)
	default:
		return fmt.Sprint(t)
	}
}

func unionPaths(a, b map[string]string) []string {
	seen := make(map[string]struct{}, len(a)+len(b))
	for k := range a {
		seen[k] = struct{}{}
	}
	for k := range b {
		seen[k] = struct{}{}
	}
	out := make([]string, 0, len(seen))
	for k := range seen {
		out = append(out, k)
	}
	sort.Strings(out)
	return out
}

// sensitivePaths collects paths Terraform marked as sensitive so report output
// never leaks secrets into a PR comment. Terraform can mark the whole value
// sensitive (a bare `true`) instead of a nested structure, in which case every
// path under the resource is redacted.
func sensitivePaths(c tfplan.Change) map[string]bool {
	out := make(map[string]bool)
	for _, v := range []any{c.BeforeSensitive, c.AfterSensitive} {
		collectMarked(v, "", out)
	}
	return out
}

// markedPaths collects the paths Terraform flagged as unknown.
func markedPaths(v any) map[string]bool {
	out := make(map[string]bool)
	collectMarked(v, "", out)
	return out
}

// marked reports whether path, or any of its ancestors, carries a mark.
func marked(set map[string]bool, path string) bool {
	if set["*"] {
		return true
	}
	for k := range set {
		if path == k || strings.HasPrefix(path, k+".") || strings.HasPrefix(path, k+"[") {
			return true
		}
	}
	return false
}

func collectMarked(v any, prefix string, out map[string]bool) {
	switch t := v.(type) {
	case map[string]any:
		for k, vv := range t {
			p := k
			if prefix != "" {
				p = prefix + "." + k
			}
			collectMarked(vv, p, out)
		}
	case []any:
		for i, vv := range t {
			collectMarked(vv, fmt.Sprintf("%s[%d]", prefix, i), out)
		}
	case bool:
		if t {
			// A bare `true` at the root means the whole value is sensitive.
			if prefix == "" {
				out["*"] = true
			} else {
				out[prefix] = true
			}
		}
	}
}

func display(path, value string, sensitive map[string]bool) string {
	if sensitive["*"] {
		return "(sensitive)"
	}
	for k := range sensitive {
		if path == k || strings.HasPrefix(path, k+".") || strings.HasPrefix(path, k+"[") {
			return "(sensitive)"
		}
	}
	return truncate(value, 120)
}

func truncate(s string, max int) string {
	s = strings.Join(strings.Fields(s), " ")
	if len(s) <= max {
		return s
	}
	return s[:max] + "…"
}

func tagKey(path string) string {
	if i := strings.Index(path, "."); i >= 0 {
		return path[i+1:]
	}
	return path
}

// createdSeverity grades a not-yet-existing resource by inspecting the value it
// would be created with. Anything it cannot prove unsafe is ignored, so a clean
// plan preview produces no findings instead of one row per attribute.
func createdSeverity(ruleID, path, value string) (Severity, bool) {
	switch ruleID {
	case "s3.public_access_block":
		if strings.EqualFold(value, "false") {
			return Critical, true
		}
	case "s3.versioning":
		if strings.HasSuffix(path, ".status") && !strings.EqualFold(value, "Enabled") {
			return High, true
		}
	case "s3.encryption":
		if strings.HasSuffix(path, "sse_algorithm") && value != "AES256" && value != "aws:kms" {
			return High, true
		}
	case "s3.ownership":
		if strings.HasSuffix(path, "object_ownership") && value != "BucketOwnerEnforced" {
			return High, true
		}
	case "s3.bucket_policy", "iam.trust_policy", "iam.permissions":
		if hasWildcardAction(value) || hasWildcardPrincipal(value) {
			return Critical, true
		}
	case "s3.bucket_flags":
		if path == "acl" && isPublicACL(value) {
			return Critical, true
		}
	case "network.security_group_ingress":
		if isWorldOpen(value) {
			return Critical, true
		}
	}
	return Info, false
}

func isPublicACL(v string) bool {
	switch v {
	case "public-read", "public-read-write", "authenticated-read":
		return true
	}
	return false
}

func isWorldOpen(v string) bool {
	return strings.Contains(v, "0.0.0.0/0") || strings.Contains(v, "::/0")
}

func hasWildcardAction(v string) bool {
	c := strings.ReplaceAll(v, " ", "")
	return strings.Contains(c, `"Action":"*"`) || strings.Contains(c, `"Action":["*"]`)
}

func hasWildcardPrincipal(v string) bool {
	c := strings.ReplaceAll(v, " ", "")
	return strings.Contains(c, `"Principal":"*"`) || strings.Contains(c, `"Principal":{"AWS":"*"}`)
}
