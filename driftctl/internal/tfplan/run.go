package tfplan

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
)

// ExitCodeDrift is what `terraform plan -detailed-exitcode` returns when the
// plan is non-empty.
const ExitCodeDrift = 2

// Run plans the environment in dir and returns the parsed plan together with
// the detailed exit code. Terraform's own output is swallowed unless the plan
// fails, so the CLI output stays readable in CI logs.
func Run(ctx context.Context, dir, bin string) (*Plan, error) {
	abs, err := filepath.Abs(dir)
	if err != nil {
		return nil, fmt.Errorf("resolve %s: %w", dir, err)
	}
	// A dedicated plan file keeps concurrent scans of different environments
	// from clobbering each other.
	planPath := filepath.Join(abs, ".driftctl.tfplan")
	defer os.Remove(planPath)

	planCmd := exec.CommandContext(ctx, bin, "plan",
		"-input=false",
		"-lock=false",
		"-detailed-exitcode",
		"-plan="+planPath,
	)
	planCmd.Dir = abs
	planCmd.Env = append(os.Environ(), "TF_IN_AUTOMATION=1", "TF_INPUT=0")
	var stdout, stderr bytes.Buffer
	planCmd.Stdout = &stdout
	planCmd.Stderr = &stderr

	code := 0
	if runErr := planCmd.Run(); runErr != nil {
		var exitErr *exec.ExitError
		if !errors.As(runErr, &exitErr) {
			return nil, fmt.Errorf("run terraform plan in %s: %w", dir, runErr)
		}
		code = exitErr.ExitCode()
	}

	switch code {
	case 0, ExitCodeDrift:
		// 0 = no drift, 2 = drift. Both are successful plans.
	case 1:
		return nil, fmt.Errorf("terraform plan failed in %s: %s", dir, tail(stderr.String(), 2000))
	default:
		return nil, fmt.Errorf("terraform plan in %s exited with %d: %s", dir, code, tail(stderr.String(), 2000))
	}

	showCmd := exec.CommandContext(ctx, bin, "show", "-json", planPath)
	showCmd.Dir = abs
	showCmd.Env = append(os.Environ(), "TF_IN_AUTOMATION=1", "TF_INPUT=0")
	out, err := showCmd.Output()
	if err != nil {
		return nil, fmt.Errorf("terraform show -json in %s: %w", dir, err)
	}

	p, err := Parse(out)
	if err != nil {
		return nil, fmt.Errorf("%s: %w", dir, err)
	}
	p.ExitCode = code
	return p, nil
}

// Version reports the Terraform version, or "" when it cannot be determined.
func Version(ctx context.Context, bin string) string {
	out, err := exec.CommandContext(ctx, bin, "version", "-json").Output()
	if err != nil {
		return ""
	}
	var v struct {
		TerraformVersion string `json:"terraform_version"`
	}
	if json.Unmarshal(out, &v) != nil {
		return ""
	}
	return v.TerraformVersion
}

// tail keeps the last max bytes of s, which is where Terraform puts the error.
func tail(s string, max int) string {
	s = strings.TrimSpace(s)
	if len(s) <= max {
		return s
	}
	return "..." + s[len(s)-max:]
}
