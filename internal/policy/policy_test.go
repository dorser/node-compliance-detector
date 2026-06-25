package policy

import (
	"os"
	"path/filepath"
	"testing"
)

func TestParseValidPolicy(t *testing.T) {
	data := []byte(`
rules:
  - id: cis-4.1.9
    title: kubelet config perms
    target: /var/lib/kubelet/config.yaml
    type: file
    checks:
      exists: true
      mode_max: "0600"
      owner: root
      group: root
      content_hash: baseline
  - id: drift-manifests
    target: /etc/kubernetes/manifests/
    type: dir
    checks:
      allowed_children: [a.yaml, b.yaml]
  - id: ro-port
    target: /var/lib/kubelet/config.yaml
    checks:
      content_match:
        - path: readOnlyPort
          equals: 0
`)
	p, err := Parse(data)
	if err != nil {
		t.Fatalf("Parse: %v", err)
	}
	if len(p.Rules) != 3 {
		t.Fatalf("expected 3 rules, got %d", len(p.Rules))
	}
	if got := p.Rules[2].ResolvedType(); got != TargetFile {
		t.Errorf("default type = %q, want file", got)
	}
	perm, ok, err := p.Rules[0].Checks.ModeMaxValue()
	if err != nil || !ok || perm != 0o600 {
		t.Errorf("ModeMaxValue = %v ok=%v err=%v, want 0600", perm, ok, err)
	}
}

func TestValidateErrors(t *testing.T) {
	cases := map[string]string{
		"no rules":          `rules: []`,
		"missing id":        `rules: [{target: /x}]`,
		"relative target":   `rules: [{id: a, target: x}]`,
		"duplicate id":      `rules: [{id: a, target: /x}, {id: a, target: /y}]`,
		"bad type":          `rules: [{id: a, target: /x, type: weird}]`,
		"glob unsupported":  `rules: [{id: a, target: /x, type: glob}]`,
		"bad mode":          `rules: [{id: a, target: /x, checks: {mode_max: "9z9"}}]`,
		"children non-dir":  `rules: [{id: a, target: /x, type: file, checks: {allowed_children: [a]}}]`,
		"match missing key": `rules: [{id: a, target: /x, checks: {content_match: [{equals: 1}]}}]`,
		"optional+required": `rules: [{id: a, target: /x, checks: {optional: true, exists: true}}]`,
	}
	for name, body := range cases {
		t.Run(name, func(t *testing.T) {
			if _, err := Parse([]byte(body)); err == nil {
				t.Errorf("expected error for %q, got nil", name)
			}
		})
	}
}

func TestLoadSeedPolicy(t *testing.T) {
	// The committed seed policy must always parse and validate.
	seed := filepath.Join("..", "..", "config", "policy", "cis-k8s-node.yaml")
	if _, err := os.Stat(seed); err != nil {
		t.Skipf("seed policy not found: %v", err)
	}
	if _, err := Load(seed); err != nil {
		t.Fatalf("Load seed policy: %v", err)
	}
}
