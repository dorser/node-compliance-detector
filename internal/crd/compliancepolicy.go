// Package crd defines the CompliancePolicy custom resource that lets a policy be
// managed as a Kubernetes object (server-side validated, kubectl-native) and decoded
// into the same policy.Policy the detector evaluates. It is intentionally free of
// Kubernetes client dependencies so it can be unit-tested in isolation; the informer
// that watches the resource lives in the ig/cmd layer.
package crd

import (
	"encoding/json"
	"fmt"

	"github.com/dorser/node-compliance-detector/internal/policy"
)

// CRD identifiers.
const (
	Group    = "compliance.dorser.dev"
	Version  = "v1alpha1"
	Kind     = "CompliancePolicy"
	Resource = "compliancepolicies"
)

// Spec is the .spec of a CompliancePolicy: the rule set the detector evaluates,
// expressed as a Kubernetes object. It mirrors policy.Policy minus the file-level
// apiVersion (the Kubernetes object carries its own apiVersion/kind).
type Spec struct {
	Metadata map[string]string `json:"metadata,omitempty"`
	Rules    []policy.Rule     `json:"rules"`
}

// PolicyFromSpecMap converts the decoded .spec of a CompliancePolicy (e.g. the
// "spec" map of an unstructured object) into a validated policy.Policy. It returns an
// error if the spec is malformed or fails policy validation.
func PolicyFromSpecMap(spec map[string]interface{}) (*policy.Policy, error) {
	raw, err := json.Marshal(spec)
	if err != nil {
		return nil, fmt.Errorf("marshal CompliancePolicy spec: %w", err)
	}
	var s Spec
	if err := json.Unmarshal(raw, &s); err != nil {
		return nil, fmt.Errorf("decode CompliancePolicy spec: %w", err)
	}
	pol := &policy.Policy{Metadata: s.Metadata, Rules: s.Rules}
	if err := pol.Validate(); err != nil {
		return nil, err
	}
	return pol, nil
}
