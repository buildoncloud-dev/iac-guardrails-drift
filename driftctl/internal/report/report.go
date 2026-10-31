// Package report renders scan results as Markdown (for PR comments and
// artifacts) and as a compact console summary (for CI logs).
package report

import (
	"fmt"
	"sort"
	"strings"
	"time"

	"github.com/acme/iac-guardrails-drift/driftctl/internal/classify"
)

// Env is the scan result for one environment.
type Env struct {
	Name      string
	Dir       string
	Resources int
	Drifted   int
	Findings  []classify.Finding
	Elapsed   time.Duration
	Err       error
}

// Report is one scan across all requested environments.
type Report struct {
	Tool       string
	Version    string
	Terraform  string
	Mode       classify.Mode
	Threshold  classify.Threshold
	Generated  time.Time
	Envs       []Env
	Narrative  string
	ExitCode   int
	ExplainErr error
}

// Counts breaks the findings of one environment into the three buckets the
// gate and the report care about.
func (e Env) Counts() (security, policy, benign int) {
	for _, f := range e.Findings {
		switch {
		case f.Severity.SecurityRelevant():
			security++
		case f.Severity >= classify.Medium:
			policy++
		default:
			benign++
		}
	}
	return
}

// Breached reports whether the gate fails: an error, or any finding at or above
// the configured threshold.
func (r Report) Breached() bool {
	for _, e := range r.Envs {
		if e.Err != nil {
			return true
		}
		for _, f := range e.Findings {
			if r.Threshold.Breached(f) {
				return true
			}
		}
	}
	return false
}

func (r Report) totals() (resources, drifted, security, policy, benign int) {
	for _, e := range r.Envs {
		s, p, b := e.Counts()
		resources += e.Resources
		drifted += e.Drifted
		security += s
		policy += p
		benign += b
	}
	return
}

// Verdict is the one-line headline used at the top of the report.
func (r Report) Verdict() string {
	failed := r.Breached()
	_, _, security, policy, _ := r.totals()

	var b strings.Builder
	if failed {
		b.WriteString("**Verdict: ❌ FAIL**")
	} else {
		b.WriteString("**Verdict: ✅ PASS**")
	}
	switch {
	case security > 0:
		fmt.Fprintf(&b, " — %d security-relevant change(s) across %d environment(s) (gate: `%s`)", security, len(r.Envs), r.Threshold)
	case policy > 0 && r.Threshold.Breached(classify.Finding{Severity: classify.Medium}):
		fmt.Fprintf(&b, " — %d policy-relevant change(s) (gate: `%s`)", policy, r.Threshold)
	case failed:
		fmt.Fprintf(&b, " — scan error (gate: `%s`)", r.Threshold)
	default:
		fmt.Fprintf(&b, " — no drift above the `%s` gate in %d environment(s)", r.Threshold, len(r.Envs))
	}
	return b.String()
}

func icon(failed bool) string {
	if failed {
		return "❌"
	}
	return "✅"
}

// Console renders the compact per-environment summary printed to stderr.
func (r Report) Console() string {
	var b strings.Builder
	fmt.Fprintf(&b, "%s %s · mode=%s · gate=%s\n", r.Tool, r.Version, r.Mode, r.Threshold)
	for _, e := range r.Envs {
		if e.Err != nil {
			fmt.Fprintf(&b, "  %-8s ERROR: %v\n", e.Name, e.Err)
			continue
		}
		s, p, bl := e.Counts()
		state := "PASS"
		if s > 0 && r.Threshold == classify.ThresholdSecurity {
			state = "FAIL"
		} else if r.Threshold == classify.ThresholdPolicy && (s > 0 || p > 0) {
			state = "FAIL"
		} else if r.Threshold == classify.ThresholdAny && (s+p+bl) > 0 {
			state = "FAIL"
		}
		fmt.Fprintf(&b, "  %-8s resources=%-3d drifted=%-3d security=%-2d policy=%-2d benign=%-2d %6.1fs  %s\n",
			e.Name, e.Resources, e.Drifted, s, p, bl, e.Elapsed.Seconds(), state)
	}
	res, drifted, s, p, bl := r.totals()
	fmt.Fprintf(&b, "  total    resources=%d drifted=%d security=%d policy=%d benign=%d\n", res, drifted, s, p, bl)
	return b.String()
}

// Markdown renders the full report.
func (r Report) Markdown() string {
	var b strings.Builder

	b.WriteString("# Drift report — iac-guardrails-drift\n\n")
	b.WriteString(r.Verdict())
	b.WriteString("\n\n")

	b.WriteString("| | |\n| --- | --- |\n")
	fmt.Fprintf(&b, "| mode | `%s` |\n", r.Mode)
	fmt.Fprintf(&b, "| gate | `%s` |\n", r.Threshold)
	fmt.Fprintf(&b, "| generated | `%s` |\n", r.Generated.UTC().Format(time.RFC3339))
	if r.Terraform != "" {
		fmt.Fprintf(&b, "| terraform | `%s` |\n", r.Terraform)
	}
	fmt.Fprintf(&b, "| tool | `%s %s` |\n\n", r.Tool, r.Version)

	r.writeSummary(&b)
	for _, e := range r.Envs {
		r.writeEnv(&b, e)
	}
	if r.Narrative != "" {
		b.WriteString("## Triage note\n\n")
		b.WriteString(r.Narrative)
		b.WriteString("\n\n")
	}
	if r.ExplainErr != nil {
		fmt.Fprintf(&b, "> LLM narrative unavailable: %s\n\n", cell(r.ExplainErr.Error()))
	}
	r.writeMetrics(&b)
	return b.String()
}

func (r Report) writeSummary(b *strings.Builder) {
	b.WriteString("## Summary\n\n")
	b.WriteString("| Environment | Resources | Drifted | 🔴 Security | 🟠 Policy | ⚪ Benign | Wall time | Gate |\n")
	b.WriteString("| --- | --- | --- | --- | --- | --- | --- | --- |\n")
	for _, e := range r.Envs {
		if e.Err != nil {
			fmt.Fprintf(b, "| `%s` | – | – | – | – | – | %.1fs | ❌ error |\n", e.Name, e.Elapsed.Seconds())
			continue
		}
		s, p, bl := e.Counts()
		failed := s > 0 || p > 0 || bl > 0
		if r.Threshold == classify.ThresholdSecurity {
			failed = s > 0
		} else if r.Threshold == classify.ThresholdPolicy {
			failed = s > 0 || p > 0
		} else if r.Threshold == classify.ThresholdNone {
			failed = false
		}
		fmt.Fprintf(b, "| `%s` | %d | %d | %d | %d | %d | %.1fs | %s |\n",
			e.Name, e.Resources, e.Drifted, s, p, bl, e.Elapsed.Seconds(), icon(failed))
	}
	b.WriteString("\n")
}

func (r Report) writeEnv(b *strings.Builder, e Env) {
	if e.Err != nil {
		fmt.Fprintf(b, "## `%s`\n\n> ⚠️ scan failed: %s\n\n", e.Name, cell(e.Err.Error()))
		return
	}
	s, p, bl := e.Counts()
	fmt.Fprintf(b, "## `%s` — %d changed resource(s)\n\n", e.Name, e.Drifted)
	if e.Drifted == 0 {
		b.WriteString("No drift: the live environment matches the configuration.\n\n")
		return
	}

	if s > 0 {
		b.WriteString("### Security-relevant\n\n")
		writeFindingTable(b, e.Findings, func(f classify.Finding) bool { return f.Severity.SecurityRelevant() })
	}
	if p > 0 {
		b.WriteString("### Policy-relevant\n\n")
		writeFindingTable(b, e.Findings, func(f classify.Finding) bool {
			return !f.Severity.SecurityRelevant() && f.Severity >= classify.Medium
		})
	}
	if bl > 0 {
		fmt.Fprintf(b, "<details><summary>%d benign change(s)</summary>\n\n", bl)
		writeFindingTable(b, e.Findings, func(f classify.Finding) bool { return f.Severity < classify.Medium })
		b.WriteString("\n</details>\n\n")
	}
}

func writeFindingTable(b *strings.Builder, findings []classify.Finding, keep func(classify.Finding) bool) {
	b.WriteString("| Resource | Action | Rule | Severity | Evidence |\n")
	b.WriteString("| --- | --- | --- | --- | --- |\n")
	for _, f := range findings {
		if !keep(f) {
			continue
		}
		fmt.Fprintf(b, "| `%s` | %s | `%s` | **%s** | %s |\n",
			f.Address, f.Action, f.Rule, f.Severity, evidence(f))
	}
	b.WriteString("\n")
}

func evidence(f classify.Finding) string {
	var parts []string
	if f.Message != "" {
		parts = append(parts, cell(f.Message))
	}
	for _, d := range f.Diffs {
		if d.Before == "" && d.After == "" {
			// Overflow markers such as "+3 more attributes" carry only a path.
			if d.Path != "" {
				parts = append(parts, cell(d.Path))
			}
			continue
		}
		if d.Before == "" {
			parts = append(parts, fmt.Sprintf("`%s`: → `%s`", cell(d.Path), cell(d.After)))
			continue
		}
		if d.After == "" {
			parts = append(parts, fmt.Sprintf("`%s`: `%s` → removed", cell(d.Path), cell(d.Before)))
			continue
		}
		parts = append(parts, fmt.Sprintf("`%s`: `%s` → `%s`", cell(d.Path), cell(d.Before), cell(d.After)))
	}
	return strings.Join(parts, "<br>")
}

// cell makes a value safe inside a Markdown table.
func cell(s string) string {
	s = strings.ReplaceAll(s, "|", "\\|")
	s = strings.ReplaceAll(s, "`", "'")
	s = strings.ReplaceAll(s, "\n", " ")
	s = strings.ReplaceAll(s, "\r", " ")
	return strings.TrimSpace(s)
}

func (r Report) writeMetrics(b *strings.Builder) {
	res, drifted, s, p, bl := r.totals()
	var wall float64
	for _, e := range r.Envs {
		wall += e.Elapsed.Seconds()
	}
	b.WriteString("## Scan metrics\n\n")
	b.WriteString("| Metric | Value |\n| --- | --- |\n")
	fmt.Fprintf(b, "| Environments scanned | %d |\n", len(r.Envs))
	fmt.Fprintf(b, "| Managed resources in scope | %d |\n", res)
	fmt.Fprintf(b, "| Drifted resources | %d |\n", drifted)
	fmt.Fprintf(b, "| Security-relevant findings | %d |\n", s)
	fmt.Fprintf(b, "| Policy-relevant findings | %d |\n", p)
	fmt.Fprintf(b, "| Benign findings | %d |\n", bl)
	fmt.Fprintf(b, "| Wall time (sum of environments) | %.1fs |\n", wall)
	b.WriteString("\nExit codes: `0` pass · `1` scan error · `2` gate breached.\n")
}

// SortEnvs orders environments the way they are rendered (alphabetical, which
// puts dev before prod before stage — stable across runs).
func SortEnvs(envs []Env) {
	sort.SliceStable(envs, func(i, j int) bool { return envs[i].Name < envs[j].Name })
}
