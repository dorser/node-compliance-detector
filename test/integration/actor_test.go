//go:build integration

package integration

import (
	"context"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"

	"github.com/dorser/node-compliance-detector/internal/detector"
	"github.com/dorser/node-compliance-detector/internal/engine"
	"github.com/dorser/node-compliance-detector/internal/ig"
	"github.com/dorser/node-compliance-detector/internal/policy"
	"github.com/dorser/node-compliance-detector/internal/report"
	"github.com/dorser/node-compliance-detector/internal/watcher"
	"github.com/prometheus/client_golang/prometheus"
)

// findGadgetArchive locates the bundled upstream fsnotify gadget OCI tar, which the
// embedded enricher loads without registry access. Build it with `make gadget-bundle`.
func findGadgetArchive() string {
	if p := os.Getenv("NCD_GADGET_ARCHIVE"); p != "" {
		if _, err := os.Stat(p); err == nil {
			return p
		}
	}
	candidates := []string{"../../dist/fsnotify.tar"}
	if _, file, _, ok := runtime.Caller(0); ok {
		candidates = append(candidates, filepath.Join(filepath.Dir(file), "..", "..", "dist", "fsnotify.tar"))
	}
	for _, c := range candidates {
		if _, err := os.Stat(c); err == nil {
			return c
		}
	}
	return ""
}

// TestActorEnrichment validates that the embedded Inspektor Gadget fsnotify gadget
// attributes a real file change to the process that made it. It requires root (eBPF)
// and the bundled gadget archive, and skips otherwise.
func TestActorEnrichment(t *testing.T) {
	if os.Geteuid() != 0 {
		t.Skip("actor enrichment requires root for eBPF; run with sudo")
	}
	archive := findGadgetArchive()
	if archive == "" {
		t.Skip("gadget archive not found; run `make gadget-bundle` first")
	}

	dir := t.TempDir()
	cfg := filepath.Join(dir, "config.yaml")
	writeFile(t, cfg, "readOnlyPort: 0\n", 0o600)

	pol := &policy.Policy{Rules: []policy.Rule{
		{ID: "perms", Target: cfg, Type: policy.TargetFile, Checks: policy.Checks{
			Exists: boolPtr(true), ModeMax: "0600",
		}},
	}}

	reg := prometheus.NewRegistry()
	reporter := report.NewReporter(discardLogger(), report.NewMetrics(reg))
	coord := detector.New(pol, nil, nil, reporter, detector.Options{Logger: discardLogger()})

	w, err := watcher.New(coord.Targets(), 50*time.Millisecond, time.Second, discardLogger())
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 90*time.Second)
	defer cancel()

	enricher := ig.NewEnricher("", archive, false, w, discardLogger())
	coord.SetActorResolver(enricher)
	errCh := make(chan error, 1)
	go func() { errCh <- enricher.Run(ctx) }()

	coord.Baseline()
	go func() { _ = coord.Serve(ctx, w, 0) }()

	// Wait for the gadget to attach, or skip if it fails to start (e.g. unsupported
	// kernel). Run blocks until ctx is cancelled on success.
	select {
	case err := <-errCh:
		t.Skipf("embedded gadget did not start: %v", err)
	case <-time.After(15 * time.Second):
	}

	// Make a real change via /usr/bin/chmod so the actor comm is "chmod".
	if out, err := exec.Command("chmod", "0644", cfg).CombinedOutput(); err != nil {
		t.Fatalf("chmod failed: %v (%s)", err, out)
	}

	store := coord.Store()
	waitFor(t, 10*time.Second, "drift with chmod actor attributed", func() bool {
		r, ok := store.Get("perms")
		return ok && r.Status == engine.StatusDrifted && strings.Contains(r.Actor, "chmod")
	})

	r, _ := store.Get("perms")
	t.Logf("attributed actor: %q", r.Actor)
}
