// Package npd publishes the detector's node compliance verdict in a form that Node
// Problem Detector's custom plugin monitor can consume.
//
// Rather than coupling NPD to the detector over the network or a shared binary, the
// detector writes its verdict to a small file on a host path. NPD runs a tiny script
// (its custom plugin) that reads that file and exits 0 (compliant) or non-zero
// (drift), which NPD turns into a NodeCondition and Events. This keeps the detector as
// the signal producer and NPD as the transport, matching the talk's architecture.
package npd

import (
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"time"

	"github.com/dorser/node-compliance-detector/internal/engine"
)

// FileSink writes the node compliance verdict to a file. The file's first line is the
// status word (compliant/drifted/error/unknown); subsequent lines carry detail. Writes
// are atomic (write-temp + rename) and deduplicated, so the file changes only when the
// verdict changes — and never on a path the detector monitors.
type FileSink struct {
	path string
	now  func() time.Time

	mu      sync.Mutex
	lastKey string
}

// NewFileSink returns a FileSink that writes to path.
func NewFileSink(path string) *FileSink {
	return &FileSink{path: path, now: time.Now}
}

// Publish writes the verdict if it changed since the last write. It implements
// detector.NodeStatusSink and is best-effort: a write error is swallowed (the detector
// still logs and serves the verdict over HTTP).
func (s *FileSink) Publish(status engine.Status, driftedRuleIDs []string) {
	key := string(status) + "|" + strings.Join(driftedRuleIDs, ",")
	s.mu.Lock()
	defer s.mu.Unlock()
	if key == s.lastKey {
		return
	}
	body := render(status, driftedRuleIDs, s.now())
	if err := atomicWrite(s.path, body); err != nil {
		return
	}
	s.lastKey = key
}

func render(status engine.Status, drifted []string, t time.Time) string {
	var b strings.Builder
	fmt.Fprintf(&b, "%s\n", status)
	fmt.Fprintf(&b, "drifted=%s\n", strings.Join(drifted, ","))
	fmt.Fprintf(&b, "count=%d\n", len(drifted))
	fmt.Fprintf(&b, "since=%s\n", t.UTC().Format(time.RFC3339))
	return b.String()
}

func atomicWrite(path, body string) error {
	if dir := filepath.Dir(path); dir != "" {
		if err := os.MkdirAll(dir, 0o755); err != nil {
			return err
		}
	}
	tmp := path + ".tmp"
	if err := os.WriteFile(tmp, []byte(body), 0o644); err != nil {
		return err
	}
	return os.Rename(tmp, path)
}
