// Command driftctl-lite detects infrastructure drift across Terraform
// environments and classifies it for CI.
//
// It plans every environment with -detailed-exitcode (0 = clean, 2 = drift),
// parses the JSON plan, grades each change, writes a Markdown report and exits
// with a code the pipeline can gate on.
package main

import (
	"context"
	"flag"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"time"

	"github.com/acme/iac-guardrails-drift/driftctl/internal/classify"
	"github.com/acme/iac-guardrails-drift/driftctl/internal/explain"
	"github.com/acme/iac-guardrails-drift/driftctl/internal/report"
	"github.com/acme/iac-guardrails-drift/driftctl/internal/tfplan"
)

const toolVersion = "0.1.0"

const usage = `driftctl-lite — Terraform drift detection with a security gate

  driftctl-lite scan [flags]

Flags:
  --root string        directory with one sub-directory per environment (default "live")
  --envs string        comma separated environments, or "all" (default "dev,stage,prod")
  --out string         markdown report path, "-" for stdout (default "-")
  --mode string        drift: live state vs config | plan: pull request preview (default "drift")
  --fail-on string     gate: security|policy|any|none (default: security, or policy in plan mode)
  --plan-file string   reuse a saved plan JSON instead of planning: env=path (repeatable)
  --terraform string   terraform/opentofu binary (default "terraform")
  --timeout duration   per environment timeout (default 10m)
  --explain            append an LLM triage note (LLM_BASE_URL, LLM_API_KEY, LLM_MODEL)
  --version            print version

Exit codes:
  0  no findings at or above the gate
  1  scan error (terraform failed, bad flags)
  2  gate breached — drift that must be triaged

Examples:
  driftctl-lite scan --envs dev --out reports/drift-dev.md
  driftctl-lite scan --envs all --mode plan --fail-on policy
  driftctl-lite scan --plan-file dev=testdata/plan_drift.json --envs dev
`

func main() { os.Exit(run(os.Args[1:])) }

func run(args []string) int {
	if len(args) == 0 {
		fmt.Fprint(os.Stdout, usage)
		return 0
	}
	switch args[0] {
	case "help", "-h", "--help":
		fmt.Fprint(os.Stdout, usage)
		return 0
	case "scan":
	default:
		fmt.Fprintf(os.Stderr, "driftctl-lite: unknown command %q\n\n%s", args[0], usage)
		return 1
	}

	fs := flag.NewFlagSet("scan", flag.ContinueOnError)
	fs.SetOutput(os.Stderr)
	var (
		root     = fs.String("root", "live", "directory with one sub-directory per environment")
		envs     = fs.String("envs", "dev,stage,prod", "comma separated environments, or all")
		out      = fs.String("out", "-", "markdown report path, - for stdout")
		modeFlag = fs.String("mode", "drift", "drift or plan")
		failOn   = fs.String("fail-on", "", "security|policy|any|none")
		tfBin    = fs.String("terraform", "terraform", "terraform binary")
		timeout  = fs.Duration("timeout", 10*time.Minute, "per environment timeout")
		useLLM   = fs.Bool("explain", false, "append an LLM triage note")
		showVer  = fs.Bool("version", false, "print version")
	)
	var planFiles envFlags
	fs.Var(&planFiles, "plan-file", "reuse a saved plan JSON instead of planning: env=path")
	if err := fs.Parse(args[1:]); err != nil {
		return 1
	}
	if *showVer {
		fmt.Printf("driftctl-lite %s\n", toolVersion)
		return 0
	}

	mode, err := classify.ParseMode(*modeFlag)
	if err != nil {
		fmt.Fprintf(os.Stderr, "driftctl-lite: %v\n", err)
		return 1
	}
	gate := *failOn
	if gate == "" {
		// A pull request preview is expected to create things, so only real
		// policy violations should block it.
		if mode == classify.ModePlan {
			gate = "policy"
		} else {
			gate = "security"
		}
	}
	threshold, err := classify.ParseThreshold(gate)
	if err != nil {
		fmt.Fprintf(os.Stderr, "driftctl-lite: %v\n", err)
		return 1
	}

	names, err := resolveEnvs(*root, *envs)
	if err != nil {
		fmt.Fprintf(os.Stderr, "driftctl-lite: %v\n", err)
		return 1
	}
	prebuilt, err := planFiles.mapByEnv()
	if err != nil {
		fmt.Fprintf(os.Stderr, "driftctl-lite: %v\n", err)
		return 1
	}

	res := report.Report{
		Tool:      "driftctl-lite",
		Version:   toolVersion,
		Mode:      mode,
		Threshold: threshold,
		Generated: time.Now().UTC(),
	}
	ctx := context.Background()

	hadError := false
	for _, name := range names {
		dir := filepath.Join(*root, name)
		envRes := report.Env{Name: name, Dir: dir}
		started := time.Now()

		var plan *tfplan.Plan
		var planErr error
		if path, ok := prebuilt[name]; ok {
			var raw []byte
			if raw, planErr = os.ReadFile(path); planErr == nil {
				plan, planErr = tfplan.Parse(raw)
			}
		} else {
			cctx, cancel := context.WithTimeout(ctx, *timeout)
			plan, planErr = tfplan.Run(cctx, dir, *tfBin)
			cancel()
		}
		envRes.Elapsed = time.Since(started)

		if planErr != nil {
			// One broken environment must not hide the others: record and go on.
			envRes.Err = planErr
			hadError = true
			res.Envs = append(res.Envs, envRes)
			fmt.Fprintf(os.Stderr, "driftctl-lite: %s: %v\n", name, planErr)
			continue
		}

		envRes.Resources = countManaged(plan)
		envRes.Drifted = countDrifted(plan)
		envRes.Findings = classify.Plan(plan, mode)
		if res.Terraform == "" {
			res.Terraform = plan.TerraformVersion
		}
		res.Envs = append(res.Envs, envRes)
	}
	if res.Terraform == "" && len(prebuilt) == 0 {
		res.Terraform = tfplan.Version(ctx, *tfBin)
	}

	breached := res.Breached()
	if *useLLM {
		if !explain.Enabled() {
			res.ExplainErr = fmt.Errorf("LLM_BASE_URL and LLM_MODEL are not set")
		} else {
			ectl, cancel := context.WithTimeout(ctx, 60*time.Second)
			note, lerr := explain.Summarise(ectl, digest(res))
			cancel()
			if lerr != nil {
				res.ExplainErr = lerr
			}
			res.Narrative = note
		}
	}

	markdown := res.Markdown()
	if err := emit(*out, markdown); err != nil {
		fmt.Fprintf(os.Stderr, "driftctl-lite: write report: %v\n", err)
		return 1
	}

	fmt.Fprint(os.Stderr, res.Console())
	if *out != "-" {
		fmt.Fprintf(os.Stderr, "  report   %s\n", *out)
	}

	switch {
	case hadError:
		return 1
	case breached:
		return 2
	default:
		return 0
	}
}

// countManaged counts managed resources in the plan's scope.
func countManaged(p *tfplan.Plan) int {
	n := 0
	for _, rc := range p.ResourceChanges {
		if rc.Managed() {
			n++
		}
	}
	return n
}

// countDrifted counts resources Terraform actually wants to touch.
func countDrifted(p *tfplan.Plan) int {
	n := 0
	for _, rc := range p.ResourceChanges {
		if !rc.Managed() {
			continue
		}
		switch rc.Change.Action() {
		case "no-op", "read", "unknown":
		default:
			n++
		}
	}
	return n
}

// resolveEnvs expands the --envs flag into a sorted list of directories.
func resolveEnvs(root, list string) ([]string, error) {
	if strings.TrimSpace(list) == "all" {
		entries, err := os.ReadDir(root)
		if err != nil {
			return nil, fmt.Errorf("read %s: %w", root, err)
		}
		var names []string
		for _, e := range entries {
			if !e.IsDir() || strings.HasPrefix(e.Name(), "_") || strings.HasPrefix(e.Name(), ".") {
				continue
			}
			matches, _ := filepath.Glob(filepath.Join(root, e.Name(), "*.tf"))
			if len(matches) == 0 {
				continue
			}
			names = append(names, e.Name())
		}
		if len(names) == 0 {
			return nil, fmt.Errorf("no environments with *.tf found under %s", root)
		}
		sort.Strings(names)
		return names, nil
	}

	var names []string
	for _, raw := range strings.Split(list, ",") {
		name := strings.TrimSpace(raw)
		if name == "" {
			continue
		}
		if _, err := os.Stat(filepath.Join(root, name)); err != nil {
			return nil, fmt.Errorf("environment %q not found under %s", name, root)
		}
		names = append(names, name)
	}
	if len(names) == 0 {
		return nil, fmt.Errorf("no environments selected")
	}
	return names, nil
}

func emit(path, content string) error {
	if path == "-" || path == "" {
		fmt.Fprint(os.Stdout, content)
		return nil
	}
	if dir := filepath.Dir(path); dir != "" && dir != "." {
		if err := os.MkdirAll(dir, 0o755); err != nil {
			return err
		}
	}
	return os.WriteFile(path, []byte(content), 0o644)
}

// digest is the compact finding list handed to the LLM. Deterministic findings
// stay authoritative; the model only writes prose about them.
func digest(r report.Report) string {
	var b strings.Builder
	fmt.Fprintf(&b, "Mode: %s. Gate: %s.\n", r.Mode, r.Threshold)
	for _, e := range r.Envs {
		if e.Err != nil {
			fmt.Fprintf(&b, "%s: scan error: %v\n", e.Name, e.Err)
			continue
		}
		s, p, bl := e.Counts()
		fmt.Fprintf(&b, "%s: %d drifted resources (%d security, %d policy, %d benign).\n", e.Name, e.Drifted, s, p, bl)
		for _, f := range e.Findings {
			if !f.Severity.SecurityRelevant() {
				continue
			}
			fmt.Fprintf(&b, "  - [%s] %s (%s): %s\n", f.Severity, f.Address, f.Rule, f.Message)
		}
	}
	return b.String()
}

// envFlags collects repeated --plan-file env=path flags.
type envFlags []string

func (e *envFlags) String() string { return strings.Join(*e, ",") }

func (e *envFlags) Set(v string) error {
	*e = append(*e, v)
	return nil
}

func (e envFlags) mapByEnv() (map[string]string, error) {
	out := make(map[string]string, len(e))
	for _, raw := range e {
		env, path, ok := strings.Cut(raw, "=")
		if !ok || env == "" || path == "" {
			return nil, fmt.Errorf("--plan-file wants env=path, got %q", raw)
		}
		out[strings.TrimSpace(env)] = strings.TrimSpace(path)
	}
	return out, nil
}
