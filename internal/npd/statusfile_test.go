package npd

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/dorser/node-compliance-detector/internal/engine"
)

func TestFileSinkRenderAndDedup(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "sub", "status") // sub dir is created on write
	s := NewFileSink(path)

	tick := 0
	s.now = func() time.Time { tick++; return time.Date(2026, 1, 1, 0, 0, tick, 0, time.UTC) }

	s.Publish(engine.StatusDrifted, []string{"cis-4.1.1", "cis-4.1.9"})
	body := readFile(t, path)
	if !strings.HasPrefix(body, "drifted\n") {
		t.Fatalf("first line should be the status word; got:\n%s", body)
	}
	if !strings.Contains(body, "drifted=cis-4.1.1,cis-4.1.9") || !strings.Contains(body, "count=2") {
		t.Errorf("unexpected body:\n%s", body)
	}
	firstSince := sinceLine(body)

	// Same verdict: deduplicated, file unchanged (since does not advance).
	s.Publish(engine.StatusDrifted, []string{"cis-4.1.1", "cis-4.1.9"})
	if got := sinceLine(readFile(t, path)); got != firstSince {
		t.Errorf("dedup failed: since changed from %q to %q", firstSince, got)
	}

	// Changed verdict: rewritten.
	s.Publish(engine.StatusCompliant, nil)
	body = readFile(t, path)
	if !strings.HasPrefix(body, "compliant\n") || !strings.Contains(body, "count=0") {
		t.Errorf("expected compliant verdict, got:\n%s", body)
	}
}

func readFile(t *testing.T, path string) string {
	t.Helper()
	b, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	return string(b)
}

func sinceLine(body string) string {
	for _, l := range strings.Split(body, "\n") {
		if strings.HasPrefix(l, "since=") {
			return l
		}
	}
	return ""
}
