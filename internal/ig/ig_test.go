package ig

import (
	"context"
	"io"
	"log/slog"
	"strconv"
	"strings"
	"testing"
	"time"
)

func newTestEnricher() *Enricher {
	return NewEnricher("", "", false, nil, slog.New(slog.NewTextHandler(io.Discard, nil)))
}

func TestFormatActor(t *testing.T) {
	if got := formatActor("", 0, 0); got != "" {
		t.Errorf("empty actor = %q, want \"\"", got)
	}
	if got := formatActor("chmod", 42, 1000); got != "chmod pid=42 uid=1000" {
		t.Errorf("formatActor = %q", got)
	}
	// A pid without a comm is still a valid actor.
	if got := formatActor("", 7, 0); got != " pid=7 uid=0" {
		t.Errorf("pid-only actor = %q", got)
	}
}

func TestStoreResolveByPathAndParent(t *testing.T) {
	e := newTestEnricher()
	now := time.Now()
	e.store("/etc/kubernetes/manifests/rogue.yaml", "sh pid=1 uid=0", now)

	// Resolvable by the exact path (file-target case)...
	if got := e.ResolveActor("/etc/kubernetes/manifests/rogue.yaml"); got != "sh pid=1 uid=0" {
		t.Errorf("ResolveActor(file) = %q", got)
	}
	// ...and by the parent directory (dir-target case, since children are stored under
	// the parent too).
	if got := e.ResolveActor("/etc/kubernetes/manifests"); got != "sh pid=1 uid=0" {
		t.Errorf("ResolveActor(parent dir) = %q", got)
	}
	// Cleaned input resolves the same.
	if got := e.ResolveActor("/etc/kubernetes/manifests/"); got != "sh pid=1 uid=0" {
		t.Errorf("ResolveActor(trailing slash) = %q", got)
	}
	if got := e.ResolveActor("/unrelated"); got != "" {
		t.Errorf("ResolveActor(unknown) = %q, want \"\"", got)
	}
}

func TestResolveActorTTLExpiry(t *testing.T) {
	e := newTestEnricher()
	e.store("/x", "actor pid=1 uid=0", time.Now().Add(-2*defaultTTL))
	if got := e.ResolveActor("/x"); got != "" {
		t.Errorf("expired actor = %q, want \"\"", got)
	}
}

func TestResolveActorEmptyCache(t *testing.T) {
	e := newTestEnricher()
	if got := e.ResolveActor("/anything"); got != "" {
		t.Errorf("empty cache = %q, want \"\"", got)
	}
}

func TestActorCacheHardBound(t *testing.T) {
	// A flood of fresh, unique paths must not grow the cache without bound: the hard
	// ceiling evicts oldest entries even though none have aged past the TTL.
	e := newTestEnricher()
	base := time.Now()
	for i := 0; i < maxRecentEntries*2; i++ {
		// Each store adds the path and its parent; all entries are "fresh".
		e.store("/watched/dir/file-"+strconv.Itoa(i), "actor pid=1 uid=0", base.Add(time.Duration(i)*time.Microsecond))
	}
	e.mu.Lock()
	n := len(e.recent)
	e.mu.Unlock()
	if n > maxRecentEntries {
		t.Fatalf("actor cache grew to %d entries, want <= %d", n, maxRecentEntries)
	}
}

func TestRunFailsClosedWithoutArchiveOrRegistryPull(t *testing.T) {
	// Security: when the bundled archive is absent and registry pull is not allowed,
	// Run must fail closed (refuse to load unverified remote eBPF), not silently pull.
	e := NewEnricher("ghcr.io/example/gadget:tag", "/nonexistent/gadget.tar", false,
		nil, slog.New(slog.NewTextHandler(io.Discard, nil)))
	err := e.Run(context.Background())
	if err == nil {
		t.Fatal("expected a fail-closed error when archive is missing and registry pull is disabled")
	}
	if !strings.Contains(err.Error(), "registry pull is disabled") {
		t.Errorf("unexpected error: %v", err)
	}
}
