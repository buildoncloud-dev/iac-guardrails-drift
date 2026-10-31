// Package tfplan holds the subset of Terraform's JSON plan representation that
// driftctl-lite needs, plus the one place where Terraform is executed.
package tfplan

import (
	"encoding/json"
	"fmt"
	"strings"
)

// Plan mirrors `terraform show -json <planfile>`.
type Plan struct {
	FormatVersion    string            `json:"format_version"`
	TerraformVersion string            `json:"terraform_version"`
	ResourceChanges  []ResourceChange  `json:"resource_changes"`
	OutputChanges    map[string]Output `json:"output_changes"`

	// ExitCode is the `terraform plan -detailed-exitcode` status: 0 = no
	// changes, 2 = changes present. It is not part of the JSON document.
	ExitCode int `json:"-"`
}

// Output is unused for drift classification but kept so output-only plans are
// still parseable.
type Output struct {
	Actions []string `json:"actions"`
}

// ResourceChange is one entry of resource_changes[].
type ResourceChange struct {
	Address       string `json:"address"`
	ModuleAddress string `json:"module_address"`
	Mode          string `json:"mode"`
	Type          string `json:"type"`
	Name          string `json:"name"`
	Index         any    `json:"index"`
	ProviderName  string `json:"provider_name"`
	Change        Change `json:"change"`
}

// Change carries the before/after documents for one resource.
type Change struct {
	Actions []string       `json:"actions"`
	Before  map[string]any `json:"before"`
	After   map[string]any `json:"after"`

	// after_unknown/before_sensitive/after_sensitive are either a nested
	// structure or a bare bool when the whole value is unknown/sensitive.
	AfterUnknown    any `json:"after_unknown"`
	BeforeSensitive any `json:"before_sensitive"`
	AfterSensitive  any `json:"after_sensitive"`
}

// Managed reports whether the change targets a managed resource rather than a
// data source.
func (rc ResourceChange) Managed() bool { return rc.Mode == "managed" }

// Action normalises the actions array into a single verb.
func (c Change) Action() string {
	switch {
	case len(c.Actions) == 0:
		return "unknown"
	case len(c.Actions) == 1:
		return c.Actions[0]
	case len(c.Actions) == 2 && c.Actions[0] == "delete" && c.Actions[1] == "create":
		return "replace"
	case len(c.Actions) == 2 && c.Actions[0] == "create" && c.Actions[1] == "delete":
		return "replace"
	default:
		return strings.Join(c.Actions, "/")
	}
}

// Parse decodes a plan JSON document.
func Parse(data []byte) (*Plan, error) {
	var p Plan
	if err := json.Unmarshal(data, &p); err != nil {
		return nil, fmt.Errorf("decode plan json: %w", err)
	}
	return &p, nil
}
