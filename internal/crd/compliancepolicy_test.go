package crd

import "testing"

func TestPolicyFromSpecMap(t *testing.T) {
	spec := map[string]interface{}{
		"metadata": map[string]interface{}{"standard": "CIS Kubernetes Benchmark", "version": "v2.0.1"},
		"rules": []interface{}{
			map[string]interface{}{
				"id":     "r1",
				"title":  "example",
				"target": "/etc/kubernetes/kubelet.conf",
				"type":   "file",
				"checks": map[string]interface{}{"exists": true, "mode_max": "0600", "owner": "root"},
			},
		},
	}
	pol, err := PolicyFromSpecMap(spec)
	if err != nil {
		t.Fatalf("PolicyFromSpecMap: %v", err)
	}
	if len(pol.Rules) != 1 || pol.Rules[0].ID != "r1" {
		t.Fatalf("rules = %+v, want one rule r1", pol.Rules)
	}
	if pol.Metadata["version"] != "v2.0.1" {
		t.Errorf("metadata not carried through: %+v", pol.Metadata)
	}
	if pol.Rules[0].Checks.ModeMax != "0600" {
		t.Errorf("checks not decoded: %+v", pol.Rules[0].Checks)
	}
}

func TestPolicyFromSpecMapContentMatchNumbers(t *testing.T) {
	// Numbers decoded from a Kubernetes object must survive into content_match.equals.
	spec := map[string]interface{}{
		"rules": []interface{}{
			map[string]interface{}{
				"id":     "ro",
				"target": "/var/lib/kubelet/config.yaml",
				"checks": map[string]interface{}{
					"content_match": []interface{}{
						map[string]interface{}{"path": "readOnlyPort", "equals": int64(0)},
					},
				},
			},
		},
	}
	pol, err := PolicyFromSpecMap(spec)
	if err != nil {
		t.Fatalf("PolicyFromSpecMap: %v", err)
	}
	cm := pol.Rules[0].Checks.ContentMatch
	if len(cm) != 1 || cm[0].Path != "readOnlyPort" {
		t.Fatalf("content_match = %+v", cm)
	}
}

func TestPolicyFromSpecMapInvalid(t *testing.T) {
	// A relative target must be rejected by policy validation.
	spec := map[string]interface{}{
		"rules": []interface{}{
			map[string]interface{}{"id": "bad", "target": "relative/path"},
		},
	}
	if _, err := PolicyFromSpecMap(spec); err == nil {
		t.Fatal("expected a validation error for a relative target")
	}

	// No rules must also be rejected.
	if _, err := PolicyFromSpecMap(map[string]interface{}{"rules": []interface{}{}}); err == nil {
		t.Fatal("expected a validation error for an empty rule set")
	}
}
