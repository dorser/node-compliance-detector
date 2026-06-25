// Package policy defines the declarative compliance rule schema and a loader.
//
// A policy is a set of rules. Each rule targets a file or directory on the node
// filesystem and declares the expected state of that target (existence,
// permission bound, ownership, content hash, semantic content matchers, or the set
// of allowed children for a directory). The policy is the single source of truth for
// "what compliant looks like"; the engine evaluates observed file state against it.
package policy

import (
	"fmt"
	"os"
	"strconv"
	"strings"

	"sigs.k8s.io/yaml"
)

// TargetType describes how a rule's Target should be interpreted.
type TargetType string

const (
	// TargetFile is a single regular file.
	TargetFile TargetType = "file"
	// TargetDir is a directory whose children are evaluated.
	TargetDir TargetType = "dir"
)

// BaselineHash is the sentinel value for Checks.ContentHash meaning "capture the
// file's hash at startup and alert on any later change" (rather than pinning a
// specific known-good digest).
const BaselineHash = "baseline"

// Policy is a named collection of compliance rules.
type Policy struct {
	APIVersion string            `json:"apiVersion,omitempty"`
	Metadata   map[string]string `json:"metadata,omitempty"`
	Rules      []Rule            `json:"rules"`
}

// Rule declares the expected state of a single target on the node filesystem.
type Rule struct {
	// ID is a stable identifier, typically the CIS benchmark item (e.g. "cis-4.1.9").
	ID string `json:"id"`
	// Title is a human-readable description of the control.
	Title string `json:"title,omitempty"`
	// Target is the absolute path the rule applies to.
	Target string `json:"target"`
	// Type controls how Target is interpreted. Defaults to TargetFile.
	Type TargetType `json:"type,omitempty"`
	// Checks are the assertions evaluated against the target.
	Checks Checks `json:"checks"`
}

// Checks is the set of assertions a target must satisfy to be compliant. Zero-value
// (nil/empty) fields are not evaluated, so a rule only asserts what it declares.
type Checks struct {
	// Exists asserts the target must (true) or must not (false) exist.
	Exists *bool `json:"exists,omitempty"`
	// Optional marks the target as conditional: if it is absent, the rule is compliant
	// and the state checks below are skipped. If it is present, they are evaluated.
	// Use for CIS controls of the form "if this file exists, its mode must be ...".
	Optional bool `json:"optional,omitempty"`
	// ModeMax is the most permissive mode allowed, as an octal string (e.g. "0600").
	// The target is compliant if its permission bits are a subset of ModeMax
	// (i.e. "ModeMax or more restrictive").
	ModeMax string `json:"mode_max,omitempty"`
	// Owner is the required owning username or numeric uid.
	Owner string `json:"owner,omitempty"`
	// Group is the required owning group name or numeric gid.
	Group string `json:"group,omitempty"`
	// ContentHash pins the file's SHA-256 (hex). The special value BaselineHash
	// captures the hash at startup and alerts on any subsequent change.
	ContentHash string `json:"content_hash,omitempty"`
	// ContentMatch are semantic key assertions against YAML/JSON file content.
	ContentMatch []ContentMatch `json:"content_match,omitempty"`
	// AllowedChildren is the exhaustive set of basenames permitted in a directory
	// target; any other child is treated as drift.
	AllowedChildren []string `json:"allowed_children,omitempty"`
}

// ContentMatch asserts that a dotted key path within a YAML/JSON document equals an
// expected value, e.g. {Path: "readOnlyPort", Equals: 0}.
type ContentMatch struct {
	// Path is a dotted path into the decoded document (e.g. "authentication.anonymous.enabled").
	Path string `json:"path"`
	// Equals is the expected value at Path.
	Equals interface{} `json:"equals"`
}

// ModeMaxValue parses ModeMax into permission bits. It returns ok=false when no
// ModeMax was declared.
func (c Checks) ModeMaxValue() (perm os.FileMode, ok bool, err error) {
	if c.ModeMax == "" {
		return 0, false, nil
	}
	v, err := strconv.ParseUint(c.ModeMax, 8, 32)
	if err != nil {
		return 0, false, fmt.Errorf("invalid mode_max %q: %w", c.ModeMax, err)
	}
	return os.FileMode(v) & os.ModePerm, true, nil
}

// resolvedType returns the effective TargetType, defaulting to TargetFile.
func (r Rule) resolvedType() TargetType {
	if r.Type == "" {
		return TargetFile
	}
	return r.Type
}

// Load reads and validates a policy from the given YAML file.
func Load(path string) (*Policy, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, fmt.Errorf("read policy %q: %w", path, err)
	}
	return Parse(data)
}

// Parse decodes and validates a policy from raw YAML bytes.
func Parse(data []byte) (*Policy, error) {
	var p Policy
	if err := yaml.UnmarshalStrict(data, &p); err != nil {
		return nil, fmt.Errorf("parse policy: %w", err)
	}
	if err := p.Validate(); err != nil {
		return nil, err
	}
	return &p, nil
}

// Validate checks the policy for structural errors: duplicate or empty IDs, missing
// or relative targets, invalid types, malformed modes, and check/type mismatches.
func (p *Policy) Validate() error {
	if len(p.Rules) == 0 {
		return fmt.Errorf("policy has no rules")
	}
	seen := make(map[string]struct{}, len(p.Rules))
	for i := range p.Rules {
		r := &p.Rules[i]
		if r.ID == "" {
			return fmt.Errorf("rule[%d]: id is required", i)
		}
		if _, dup := seen[r.ID]; dup {
			return fmt.Errorf("duplicate rule id %q", r.ID)
		}
		seen[r.ID] = struct{}{}

		if r.Target == "" {
			return fmt.Errorf("rule %q: target is required", r.ID)
		}
		if !strings.HasPrefix(r.Target, "/") {
			return fmt.Errorf("rule %q: target must be an absolute path, got %q", r.ID, r.Target)
		}

		switch r.resolvedType() {
		case TargetFile, TargetDir:
		default:
			return fmt.Errorf("rule %q: invalid type %q", r.ID, r.Type)
		}

		if _, _, err := r.Checks.ModeMaxValue(); err != nil {
			return fmt.Errorf("rule %q: %w", r.ID, err)
		}

		if len(r.Checks.AllowedChildren) > 0 && r.resolvedType() != TargetDir {
			return fmt.Errorf("rule %q: allowed_children is only valid for type dir", r.ID)
		}
		if r.Checks.Optional && r.Checks.Exists != nil && *r.Checks.Exists {
			return fmt.Errorf("rule %q: optional cannot be combined with exists: true", r.ID)
		}
		for j, cm := range r.Checks.ContentMatch {
			if cm.Path == "" {
				return fmt.Errorf("rule %q: content_match[%d].path is required", r.ID, j)
			}
		}
	}
	return nil
}

// ResolvedType is the exported effective target type for a rule.
func (r Rule) ResolvedType() TargetType { return r.resolvedType() }
