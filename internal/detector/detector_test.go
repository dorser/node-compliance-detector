package detector

import (
	"context"
	"io"
	"log/slog"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/dorser/node-compliance-detector/internal/engine"
	"github.com/dorser/node-compliance-detector/internal/policy"
	"github.com/dorser/node-compliance-detector/internal/report"
	"github.com/dorser/node-compliance-detector/internal/state"
	"github.com/dorser/node-compliance-detector/internal/watcher"
)

// mutableProber lets a test control the observed state of a target.
type mutableProber struct{ state map[string]engine.FileState }

func (m *mutableProber) Probe(p string) (engine.FileState, error) { return m.state[p], nil }

type fixedActor string

func (f fixedActor) ResolveActor(string) string { return string(f) }

func testCoordinator(t *testing.T, prober engine.Prober, resolver ActorResolver) (*Coordinator, *state.Store) {
	t.Helper()
	pol := &policy.Policy{Rules: []policy.Rule{
		{ID: "perms", Target: "/t", Type: policy.TargetFile, Checks: policy.Checks{ModeMax: "0600"}},
	}}
	store := state.New()
	reporter := report.NewReporter(slog.New(slog.NewTextHandler(io.Discard, nil)), nil)
	coord := New(pol, engine.New(prober), store, reporter, Options{ActorResolver: resolver})
	return coord, store
}

func TestBaselineThenDrift(t *testing.T) {
	prober := &mutableProber{state: map[string]engine.FileState{
		"/t": {Path: "/t", Exists: true, Mode: 0o600},
	}}
	coord, store := testCoordinator(t, prober, fixedActor("attacker pid=1 uid=0"))

	coord.Baseline()
	if got := store.NodeStatus(); got != engine.StatusCompliant {
		t.Fatalf("baseline node status = %s, want compliant", got)
	}

	// Loosen permissions and signal a change.
	prober.state["/t"] = engine.FileState{Path: "/t", Exists: true, Mode: 0o644}
	coord.OnChange("/t")

	res, ok := store.Get("perms")
	if !ok {
		t.Fatal("no result stored for rule perms")
	}
	if res.Status != engine.StatusDrifted {
		t.Errorf("status = %s, want drifted", res.Status)
	}
	if res.Actor != "attacker pid=1 uid=0" {
		t.Errorf("actor = %q, want attacker", res.Actor)
	}
	if store.NodeStatus() != engine.StatusDrifted {
		t.Errorf("node status = %s, want drifted", store.NodeStatus())
	}
}

func TestOnChangeUnknownTargetIgnored(t *testing.T) {
	prober := &mutableProber{state: map[string]engine.FileState{
		"/t": {Path: "/t", Exists: true, Mode: 0o600},
	}}
	coord, store := testCoordinator(t, prober, nil)
	coord.Baseline()
	coord.OnChange("/some/other/path") // not a target; must be a no-op
	if store.NodeStatus() != engine.StatusCompliant {
		t.Errorf("node status = %s, want compliant", store.NodeStatus())
	}
}

func TestRescanReevaluates(t *testing.T) {
	prober := &mutableProber{state: map[string]engine.FileState{
		"/t": {Path: "/t", Exists: true, Mode: 0o600},
	}}
	coord, store := testCoordinator(t, prober, nil)
	coord.Baseline()
	if store.NodeStatus() != engine.StatusCompliant {
		t.Fatalf("baseline = %s, want compliant", store.NodeStatus())
	}
	// Change happens but no OnChange is delivered (simulating a missed event); Rescan
	// must still catch it.
	prober.state["/t"] = engine.FileState{Path: "/t", Exists: true, Mode: 0o644}
	coord.Rescan()
	if store.NodeStatus() != engine.StatusDrifted {
		t.Errorf("after rescan = %s, want drifted", store.NodeStatus())
	}
}

func TestOnOverflowNoPanic(t *testing.T) {
	prober := &mutableProber{state: map[string]engine.FileState{}}
	coord, _ := testCoordinator(t, prober, nil)
	coord.OnOverflow() // must not panic with a real reporter (nil metrics)
}

// TestServeDetectsChange covers the Serve loop driving a real inotify watcher and the
// filesystem engine: a chmod on a watched file flips the rule to drifted.
func TestServeDetectsChange(t *testing.T) {
	dir := t.TempDir()
	f := filepath.Join(dir, "config.yaml")
	if err := os.WriteFile(f, []byte("x"), 0o600); err != nil {
		t.Fatal(err)
	}
	_ = os.Chmod(f, 0o600)

	pol := &policy.Policy{Rules: []policy.Rule{
		{ID: "perms", Target: f, Type: policy.TargetFile, Checks: policy.Checks{ModeMax: "0600"}},
	}}
	store := state.New()
	reporter := report.NewReporter(slog.New(slog.NewTextHandler(io.Discard, nil)), nil)
	coord := New(pol, engine.New(engine.NewFSProber()), store, reporter, Options{})

	w, err := watcher.New(coord.Targets(), 30*time.Millisecond, 500*time.Millisecond, nil)
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	coord.Baseline()
	go func() { _ = coord.Serve(ctx, w, 0) }()

	if err := os.Chmod(f, 0o644); err != nil {
		t.Fatal(err)
	}
	deadline := time.Now().Add(5 * time.Second)
	for time.Now().Before(deadline) {
		if r, ok := store.Get("perms"); ok && r.Status == engine.StatusDrifted {
			return
		}
		time.Sleep(25 * time.Millisecond)
	}
	t.Fatal("Serve did not report drift after chmod")
}

func TestApplyPolicyReloadReevaluates(t *testing.T) {
	// A hot-reload must prune rules that no longer exist, evaluate the new ones in
	// full, recompute the node verdict, and update the derived watch targets.
	prober := &mutableProber{state: map[string]engine.FileState{
		"/a": {Path: "/a", Exists: true, Mode: 0o644}, // drifts ModeMax 0600
		"/b": {Path: "/b", Exists: true, Mode: 0o600}, // compliant
	}}
	store := state.New()
	reporter := report.NewReporter(slog.New(slog.NewTextHandler(io.Discard, nil)), nil)
	p1 := &policy.Policy{Rules: []policy.Rule{
		{ID: "rule-a", Target: "/a", Type: policy.TargetFile, Checks: policy.Checks{ModeMax: "0600"}},
	}}
	coord := New(p1, engine.New(prober), store, reporter, Options{})

	coord.Baseline()
	if store.NodeStatus() != engine.StatusDrifted {
		t.Fatalf("baseline node status = %s, want drifted (/a is 0644)", store.NodeStatus())
	}
	if got := coord.Targets(); len(got) != 1 || got[0].Path != "/a" {
		t.Fatalf("initial targets = %+v, want [/a]", got)
	}

	p2 := &policy.Policy{Rules: []policy.Rule{
		{ID: "rule-b", Target: "/b", Type: policy.TargetFile, Checks: policy.Checks{ModeMax: "0600"}},
	}}
	coord.applyPolicy(p2, nil)

	if _, ok := store.Get("rule-a"); ok {
		t.Error("rule-a should be pruned from the store after reload")
	}
	if _, ok := store.Get("rule-b"); !ok {
		t.Error("rule-b should be evaluated after reload")
	}
	if store.NodeStatus() != engine.StatusCompliant {
		t.Errorf("node status = %s, want compliant after reload (/b is 0600)", store.NodeStatus())
	}
	if got := coord.Targets(); len(got) != 1 || got[0].Path != "/b" {
		t.Errorf("targets after reload = %+v, want [/b]", got)
	}
}

func TestRequestReloadKeepsLatest(t *testing.T) {
	coord, _ := testCoordinator(t, &mutableProber{state: map[string]engine.FileState{}}, nil)
	p1 := &policy.Policy{Rules: []policy.Rule{{ID: "x", Target: "/x", Checks: policy.Checks{ModeMax: "0600"}}}}
	p2 := &policy.Policy{Rules: []policy.Rule{{ID: "y", Target: "/y", Checks: policy.Checks{ModeMax: "0600"}}}}
	coord.RequestReload(p1)
	coord.RequestReload(p2) // must replace the still-pending p1
	if got := <-coord.reloadCh; got != p2 {
		t.Error("expected the latest policy (p2) to be pending")
	}
	select {
	case <-coord.reloadCh:
		t.Error("only the latest policy should be queued")
	default:
	}
}
