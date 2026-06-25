//go:build integration

// Package integration exercises the detector end to end with real inotify watches, a
// real filesystem, and the real evaluation/report pipeline (no mocks). Run with:
//
//	go test -tags integration ./test/integration/...
//
// The actor-enrichment test additionally needs root and the bundled gadget archive
// and skips otherwise.
package integration

import (
	"context"
	"io"
	"log/slog"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/dorser/node-compliance-detector/internal/detector"
	"github.com/dorser/node-compliance-detector/internal/engine"
	"github.com/dorser/node-compliance-detector/internal/policy"
	"github.com/dorser/node-compliance-detector/internal/report"
	"github.com/dorser/node-compliance-detector/internal/state"
	"github.com/dorser/node-compliance-detector/internal/watcher"
	"github.com/prometheus/client_golang/prometheus"
)

func discardLogger() *slog.Logger {
	return slog.New(slog.NewTextHandler(io.Discard, nil))
}

func waitFor(t *testing.T, timeout time.Duration, msg string, cond func() bool) {
	t.Helper()
	deadline := time.Now().Add(timeout)
	for time.Now().Before(deadline) {
		if cond() {
			return
		}
		time.Sleep(25 * time.Millisecond)
	}
	t.Fatalf("timed out after %s waiting for: %s", timeout, msg)
}

func boolPtr(b bool) *bool { return &b }

func ruleStatus(s *state.Store, id string) engine.Status {
	r, ok := s.Get(id)
	if !ok {
		return engine.StatusUnknown
	}
	return r.Status
}

// metricValue gathers a single-sample gauge/counter value by metric name.
func metricValue(t *testing.T, reg *prometheus.Registry, name string) float64 {
	t.Helper()
	mfs, err := reg.Gather()
	if err != nil {
		t.Fatal(err)
	}
	for _, mf := range mfs {
		if mf.GetName() != name {
			continue
		}
		for _, m := range mf.GetMetric() {
			if m.Gauge != nil {
				return m.GetGauge().GetValue()
			}
			if m.Counter != nil {
				return m.GetCounter().GetValue()
			}
		}
	}
	t.Fatalf("metric %q not found", name)
	return 0
}

func writeFile(t *testing.T, path, content string, mode os.FileMode) {
	t.Helper()
	if err := os.WriteFile(path, []byte(content), mode); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(path, mode); err != nil {
		t.Fatal(err)
	}
}

// TestPipelineDriftAndRecovery drives the full detector pipeline against real files:
// baseline, three kinds of drift (permission, content, unexpected directory child),
// and recovery — asserting state, metrics, and node aggregation throughout.
func TestPipelineDriftAndRecovery(t *testing.T) {
	root := t.TempDir()
	kubelet := filepath.Join(root, "kubelet")
	manifests := filepath.Join(root, "manifests")
	if err := os.MkdirAll(kubelet, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(manifests, 0o700); err != nil {
		t.Fatal(err)
	}
	cfg := filepath.Join(kubelet, "config.yaml")
	writeFile(t, cfg, "readOnlyPort: 0\n", 0o600)
	writeFile(t, filepath.Join(manifests, "kube-apiserver.yaml"), "apiserver\n", 0o600)

	pol := &policy.Policy{Rules: []policy.Rule{
		{ID: "perms", Target: cfg, Type: policy.TargetFile, Checks: policy.Checks{
			Exists: boolPtr(true), ModeMax: "0600", ContentHash: policy.BaselineHash,
		}},
		{ID: "roport", Target: cfg, Type: policy.TargetFile, Checks: policy.Checks{
			ContentMatch: []policy.ContentMatch{{Path: "readOnlyPort", Equals: 0}},
		}},
		{ID: "manifests", Target: manifests, Type: policy.TargetDir, Checks: policy.Checks{
			AllowedChildren: []string{"kube-apiserver.yaml"},
		}},
	}}

	reg := prometheus.NewRegistry()
	metrics := report.NewMetrics(reg)
	reporter := report.NewReporter(discardLogger(), metrics)
	coord := detector.New(pol, nil, nil, reporter, detector.Options{Logger: discardLogger()})

	w, err := watcher.New(coord.Targets(), 50*time.Millisecond, time.Second, discardLogger())
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	coord.Baseline()
	store := coord.Store()
	if store.NodeStatus() != engine.StatusCompliant {
		t.Fatalf("baseline node status = %s, want compliant", store.NodeStatus())
	}
	go func() { _ = coord.Serve(ctx, w, 0) }()

	// Drift 1: loosen permissions.
	if err := os.Chmod(cfg, 0o644); err != nil {
		t.Fatal(err)
	}
	waitFor(t, 5*time.Second, "perms drift after chmod", func() bool {
		return ruleStatus(store, "perms") == engine.StatusDrifted
	})

	// Drift 2: change a tracked content key (and the content hash).
	writeFile(t, cfg, "readOnlyPort: 10250\n", 0o644)
	waitFor(t, 5*time.Second, "content drift after edit", func() bool {
		return ruleStatus(store, "roport") == engine.StatusDrifted
	})

	// Drift 3: drop an unexpected static pod manifest.
	writeFile(t, filepath.Join(manifests, "rogue.yaml"), "rogue\n", 0o600)
	waitFor(t, 5*time.Second, "directory drift after rogue manifest", func() bool {
		return ruleStatus(store, "manifests") == engine.StatusDrifted
	})

	if store.NodeStatus() != engine.StatusDrifted {
		t.Errorf("node status = %s, want drifted", store.NodeStatus())
	}
	if v := metricValue(t, reg, "node_compliance_node_compliant"); v != 0 {
		t.Errorf("node_compliant gauge = %v, want 0", v)
	}
	if v := metricValue(t, reg, "node_compliance_drift_events_total"); v < 1 {
		t.Errorf("drift_events_total = %v, want >= 1", v)
	}

	// Recovery: revert everything.
	writeFile(t, cfg, "readOnlyPort: 0\n", 0o600)
	if err := os.Remove(filepath.Join(manifests, "rogue.yaml")); err != nil {
		t.Fatal(err)
	}
	waitFor(t, 5*time.Second, "node recovers to compliant", func() bool {
		return store.NodeStatus() == engine.StatusCompliant
	})
}
