package watcher

import (
	"os"
	"path/filepath"
	"testing"
	"time"

	"golang.org/x/sys/unix"
)

func waitEvent(t *testing.T, w *Watcher, timeout time.Duration) (Event, bool) {
	t.Helper()
	select {
	case ev := <-w.Events():
		return ev, true
	case <-time.After(timeout):
		return Event{}, false
	}
}

func TestWatchFileModify(t *testing.T) {
	dir := t.TempDir()
	file := filepath.Join(dir, "config.yaml")
	if err := os.WriteFile(file, []byte("a"), 0o600); err != nil {
		t.Fatal(err)
	}

	w, err := New([]Target{{Path: file}}, 30*time.Millisecond, 500*time.Millisecond, nil)
	if err != nil {
		t.Fatal(err)
	}
	stop := make(chan struct{})
	go w.Run(stop)
	defer close(stop)

	if err := os.WriteFile(file, []byte("changed"), 0o600); err != nil {
		t.Fatal(err)
	}
	ev, ok := waitEvent(t, w, 5*time.Second)
	if !ok {
		t.Fatal("no event for file modify")
	}
	if ev.Target != file {
		t.Errorf("target = %q, want %q", ev.Target, file)
	}
}

func TestWatchFileAttrib(t *testing.T) {
	dir := t.TempDir()
	file := filepath.Join(dir, "config.yaml")
	if err := os.WriteFile(file, []byte("a"), 0o600); err != nil {
		t.Fatal(err)
	}

	w, err := New([]Target{{Path: file}}, 30*time.Millisecond, 500*time.Millisecond, nil)
	if err != nil {
		t.Fatal(err)
	}
	stop := make(chan struct{})
	go w.Run(stop)
	defer close(stop)

	// A permission change (IN_ATTRIB) is the canonical CIS file-permission drift.
	if err := os.Chmod(file, 0o644); err != nil {
		t.Fatal(err)
	}
	ev, ok := waitEvent(t, w, 5*time.Second)
	if !ok {
		t.Fatal("no event for file chmod")
	}
	if ev.Target != file {
		t.Errorf("target = %q, want %q", ev.Target, file)
	}
}

func TestTracerGroup(t *testing.T) {
	dir := t.TempDir()
	if err := os.WriteFile(filepath.Join(dir, "f"), nil, 0o600); err != nil {
		t.Fatal(err)
	}
	w, err := New([]Target{{Path: filepath.Join(dir, "f")}}, 30*time.Millisecond, 500*time.Millisecond, nil)
	if err != nil {
		t.Fatal(err)
	}
	stop := make(chan struct{})
	go w.Run(stop)
	defer close(stop)

	// The tracer group (fsnotify_group address) must be a non-empty, non-zero value.
	// kfilefields loads a small eBPF program to read it, which needs privileges; skip
	// when running unprivileged.
	tg, err := w.TracerGroup()
	if err != nil {
		t.Skipf("TracerGroup requires privileges (eBPF): %v", err)
	}
	if tg == "" || tg == "0" {
		t.Errorf("tracer group = %q, want a non-zero address", tg)
	}
}

func TestSiblingFileNotWatched(t *testing.T) {
	// Precise watching: a file target is watched directly, not via its parent dir, so
	// churn on sibling files must NOT generate events.
	dir := t.TempDir()
	target := filepath.Join(dir, "config.yaml")
	sibling := filepath.Join(dir, "other.txt")
	if err := os.WriteFile(target, []byte("a"), 0o600); err != nil {
		t.Fatal(err)
	}

	w, err := New([]Target{{Path: target}}, 30*time.Millisecond, 500*time.Millisecond, nil)
	if err != nil {
		t.Fatal(err)
	}
	stop := make(chan struct{})
	go w.Run(stop)
	defer close(stop)

	// Heavy churn on a sibling: create + modify + delete repeatedly.
	for i := 0; i < 10; i++ {
		_ = os.WriteFile(sibling, []byte("x"), 0o600)
		_ = os.Remove(sibling)
	}
	// Asserting absence is load-independent: there is no target event to delay. (The
	// positive case — that the target itself is watched — is covered by
	// TestWatchFileModify / TestWatchFileAttrib.)
	if ev, ok := waitEvent(t, w, 400*time.Millisecond); ok {
		t.Fatalf("got event %q for sibling churn, want none (parent must not be watched)", ev.Target)
	}
}

func TestDebounceMaxUnderFlood(t *testing.T) {
	dir := t.TempDir()
	file := filepath.Join(dir, "config.yaml")
	if err := os.WriteFile(file, []byte("a"), 0o600); err != nil {
		t.Fatal(err)
	}
	// debounce never elapses under a 20ms event cadence, but debounceMax must force an
	// emit anyway.
	w, err := New([]Target{{Path: file}}, 60*time.Millisecond, 150*time.Millisecond, nil)
	if err != nil {
		t.Fatal(err)
	}
	stop := make(chan struct{})
	go w.Run(stop)
	defer close(stop)

	floodStop := make(chan struct{})
	go func() {
		mode := os.FileMode(0o600)
		for {
			select {
			case <-floodStop:
				return
			default:
				if mode == 0o600 {
					mode = 0o644
				} else {
					mode = 0o600
				}
				_ = os.Chmod(file, mode)
				time.Sleep(20 * time.Millisecond)
			}
		}
	}()
	defer close(floodStop)

	// Even though events keep arriving faster than debounce, an emit must occur within
	// roughly debounceMax.
	if _, ok := waitEvent(t, w, 3*time.Second); !ok {
		t.Fatal("no emit under continuous flood; debounce-max cap not working")
	}
}

func TestWatchDirUnexpectedChild(t *testing.T) {
	dir := t.TempDir()
	manifests := filepath.Join(dir, "manifests")
	if err := os.Mkdir(manifests, 0o700); err != nil {
		t.Fatal(err)
	}

	w, err := New([]Target{{Path: manifests, IsDir: true}}, 30*time.Millisecond, 500*time.Millisecond, nil)
	if err != nil {
		t.Fatal(err)
	}
	stop := make(chan struct{})
	go w.Run(stop)
	defer close(stop)

	// Drop an unexpected manifest into the watched directory.
	if err := os.WriteFile(filepath.Join(manifests, "evil.yaml"), []byte("x"), 0o600); err != nil {
		t.Fatal(err)
	}
	ev, ok := waitEvent(t, w, 5*time.Second)
	if !ok {
		t.Fatal("no event for dir child create")
	}
	if ev.Target != manifests {
		t.Errorf("target = %q, want dir %q", ev.Target, manifests)
	}
}

func TestMaskString(t *testing.T) {
	cases := map[uint32]string{
		unix.IN_ATTRIB:      "ATTRIB",
		unix.IN_MODIFY:      "MODIFY",
		unix.IN_CLOSE_WRITE: "MODIFY",
		unix.IN_CREATE:      "CREATE",
		unix.IN_DELETE:      "DELETE",
		unix.IN_DELETE_SELF: "DELETE",
		unix.IN_MOVED_TO:    "MOVE",
		unix.IN_MOVE_SELF:   "MOVE",
	}
	for mask, want := range cases {
		if got := maskString(mask); got != want {
			t.Errorf("maskString(%#x) = %q, want %q", mask, got, want)
		}
	}
	if got := maskString(unix.IN_ISDIR); got[:2] != "0x" {
		t.Errorf("unknown mask should render hex, got %q", got)
	}
}

func TestOverflowSignalNonBlocking(t *testing.T) {
	w := &Watcher{overflow: make(chan struct{}, 1)}
	// An overflow record signals the channel; a second one must not block.
	w.handle(-1, unix.IN_Q_OVERFLOW, "")
	w.handle(-1, unix.IN_Q_OVERFLOW, "")
	select {
	case <-w.Overflows():
	default:
		t.Fatal("expected an overflow signal")
	}
}

func TestPathForWdUnknown(t *testing.T) {
	dir := t.TempDir()
	f := filepath.Join(dir, "f")
	if err := os.WriteFile(f, nil, 0o600); err != nil {
		t.Fatal(err)
	}
	w, err := New([]Target{{Path: f}}, 30*time.Millisecond, 500*time.Millisecond, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer w.shutdown()
	if _, ok := w.PathForWd(99999, ""); ok {
		t.Error("PathForWd of unknown wd should not resolve")
	}
}

func TestAbsentFileWatchedAfterReconcile(t *testing.T) {
	dir := t.TempDir()
	target := filepath.Join(dir, "later.yaml")

	// Target does not exist yet: no watch is established.
	w, err := New([]Target{{Path: target}}, 30*time.Millisecond, 500*time.Millisecond, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer w.shutdown()
	w.mu.Lock()
	n := len(w.pathToWd)
	w.mu.Unlock()
	if n != 0 {
		t.Fatalf("expected 0 watches for an absent target, got %d", n)
	}

	// Once it appears, ReconcileWatches starts watching it.
	if err := os.WriteFile(target, []byte("x"), 0o600); err != nil {
		t.Fatal(err)
	}
	w.ReconcileWatches()
	w.mu.Lock()
	_, watched := w.pathToWd[target]
	w.mu.Unlock()
	if !watched {
		t.Error("target should be watched after it appears and ReconcileWatches runs")
	}
}

func TestRenamedAwayInodeNotMisattributed(t *testing.T) {
	// When a watched file is renamed away (IN_MOVE_SELF, no IN_IGNORED), the stale wd
	// must be released so later changes to the moved-away inode are NOT reported
	// against the original target path.
	dir := t.TempDir()
	file := filepath.Join(dir, "config.yaml")
	moved := filepath.Join(dir, "moved.yaml")
	if err := os.WriteFile(file, []byte("a"), 0o600); err != nil {
		t.Fatal(err)
	}
	w, err := New([]Target{{Path: file}}, 20*time.Millisecond, 300*time.Millisecond, nil)
	if err != nil {
		t.Fatal(err)
	}
	stop := make(chan struct{})
	go w.Run(stop)
	defer close(stop)

	if err := os.Rename(file, moved); err != nil {
		t.Fatal(err)
	}
	// Drain the move event for the original target.
	if _, ok := waitEvent(t, w, 2*time.Second); !ok {
		t.Fatal("expected an event when the watched file was renamed away")
	}

	// The stale wd should be gone (released), so it cannot misattribute.
	w.mu.Lock()
	_, stillMapped := w.pathToWd[file]
	w.mu.Unlock()
	if stillMapped {
		t.Error("wd for renamed-away file should have been released")
	}

	// Modifying the moved-away inode must not produce an event for the original target.
	for i := 0; i < 5; i++ {
		_ = os.Chmod(moved, 0o644)
		_ = os.Chmod(moved, 0o600)
	}
	if ev, ok := waitEvent(t, w, 400*time.Millisecond); ok && ev.Target == file {
		t.Fatalf("change to moved-away inode was misattributed to %q", ev.Target)
	}
}

func TestReconcileRepairsReplacedInode(t *testing.T) {
	// Simulate a dropped IN_IGNORED (e.g. lost to a queue overflow): replace the
	// watched file's inode out-of-band without the event loop running, leaving a stale
	// pathToWd entry. The self-healing ReconcileWatches must re-arm the new inode and
	// prune the stale wd, rather than early-returning on the existing mapping.
	dir := t.TempDir()
	file := filepath.Join(dir, "config.yaml")
	if err := os.WriteFile(file, []byte("a"), 0o600); err != nil {
		t.Fatal(err)
	}
	w, err := New([]Target{{Path: file}}, 20*time.Millisecond, 300*time.Millisecond, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer w.shutdown()

	w.mu.Lock()
	oldWd, ok := w.pathToWd[file]
	w.mu.Unlock()
	if !ok {
		t.Fatal("expected the existing file to be watched")
	}

	// Replace the inode at the same path (rename-away + recreate) without processing
	// any inotify events, so pathToWd[file] now points at a stale wd.
	if err := os.Rename(file, filepath.Join(dir, "backup.yaml")); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(file, []byte("brand new"), 0o600); err != nil {
		t.Fatal(err)
	}

	w.ReconcileWatches()

	w.mu.Lock()
	newWd, watched := w.pathToWd[file]
	_, staleStillMapped := w.wdToPath[oldWd]
	w.mu.Unlock()
	if !watched {
		t.Fatal("recreated inode should be watched after ReconcileWatches")
	}
	if newWd == oldWd {
		t.Fatalf("expected a fresh wd for the replaced inode, still got %d", oldWd)
	}
	if staleStillMapped {
		t.Error("stale wd should have been pruned from wdToPath")
	}
}

func TestSetTargetsAddsAndRemoves(t *testing.T) {
	// A policy hot-reload changes the watched set: SetTargets must disarm dropped
	// targets and arm new ones, taking effect on the live watcher.
	dir := t.TempDir()
	a := filepath.Join(dir, "a.yaml")
	b := filepath.Join(dir, "b.yaml")
	if err := os.WriteFile(a, []byte("a"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(b, []byte("b"), 0o600); err != nil {
		t.Fatal(err)
	}

	w, err := New([]Target{{Path: a}}, 20*time.Millisecond, 300*time.Millisecond, nil)
	if err != nil {
		t.Fatal(err)
	}
	stop := make(chan struct{})
	go w.Run(stop)
	defer close(stop)

	w.SetTargets([]Target{{Path: b}}) // drop a, add b

	w.mu.Lock()
	_, aWatched := w.pathToWd[a]
	_, bWatched := w.pathToWd[b]
	w.mu.Unlock()
	if aWatched {
		t.Error("target a should be disarmed after SetTargets dropped it")
	}
	if !bWatched {
		t.Error("target b should be armed after SetTargets added it")
	}

	// The newly-added target fires.
	if err := os.WriteFile(b, []byte("b2"), 0o600); err != nil {
		t.Fatal(err)
	}
	if ev, ok := waitEvent(t, w, 2*time.Second); !ok || ev.Target != b {
		t.Fatalf("expected an event for the added target b, got ok=%v ev=%+v", ok, ev)
	}

	// The dropped target no longer fires.
	for i := 0; i < 5; i++ {
		_ = os.Chmod(a, 0o644)
		_ = os.Chmod(a, 0o600)
	}
	if ev, ok := waitEvent(t, w, 400*time.Millisecond); ok && ev.Target == a {
		t.Fatalf("change to removed target a was still reported: %+v", ev)
	}
}
