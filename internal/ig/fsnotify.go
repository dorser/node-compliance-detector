// Package ig embeds the upstream Inspektor Gadget fsnotify gadget in-process and uses
// it to answer "who changed this file?".
//
// The detector's own raw-inotify watches are the authoritative change trigger and are
// what make the kernel fsnotify subsystem fire. The fsnotify gadget observes those
// firings and enriches them with the actor (the "tracee": the process that caused the
// change). The gadget reports the inotify watch descriptor (i_wd) and filename (name),
// not a usable inode, so events are mapped back to a path via the watcher's
// wd->path map; the gadget is told the watcher's tracer-group so it reports only this
// instance's events. This mirrors the Tivan platform's FIM collector.
//
// If the gadget cannot start (no eBPF privileges, unsupported kernel, image
// unreachable), Run returns an error and ResolveActor yields "" — drift is still
// detected via inotify, just without actor attribution.
package ig

import (
	"context"
	"fmt"
	"log/slog"
	"os"
	"path/filepath"
	"sort"
	"sync"
	"time"

	"github.com/inspektor-gadget/inspektor-gadget/pkg/datasource"
	gadgetcontext "github.com/inspektor-gadget/inspektor-gadget/pkg/gadget-context"
	"github.com/inspektor-gadget/inspektor-gadget/pkg/kallsyms"
	"github.com/inspektor-gadget/inspektor-gadget/pkg/operators"
	_ "github.com/inspektor-gadget/inspektor-gadget/pkg/operators/ebpf"
	ocihandler "github.com/inspektor-gadget/inspektor-gadget/pkg/operators/oci-handler"
	"github.com/inspektor-gadget/inspektor-gadget/pkg/operators/simple"
	"github.com/inspektor-gadget/inspektor-gadget/pkg/runtime/local"
	"github.com/inspektor-gadget/inspektor-gadget/pkg/utils/host"
	"github.com/spf13/viper"
	orasoci "oras.land/oras-go/v2/content/oci"
)

// DefaultGadgetImage is the upstream Inspektor Gadget fsnotify gadget. It enriches
// inotify/fanotify events with the actor (the process that changed the file). It runs
// on modern kernels once the probes that target removed kernel symbols are disabled;
// see newProbeConfigOperator. Override with --fsnotify-gadget-image.
const DefaultGadgetImage = "ghcr.io/inspektor-gadget/gadget/fsnotify:v0.52.0"

// DefaultGadgetArchive is where the container image bundles the gadget OCI tar so the
// detector can run it without registry access. Empty if the file is absent.
const DefaultGadgetArchive = "/usr/local/share/node-compliance/fsnotify.tar"

// defaultTTL bounds how long a cached actor is considered relevant to a subsequent
// change notification for the same path.
const defaultTTL = 5 * time.Second

// Actor-cache bounds. The TTL sweep keeps the cache small in steady state, but a burst
// of many distinct, fresh paths (e.g. an attacker creating thousands of unique files
// under a watched directory target within the TTL window) would defeat a TTL-only
// sweep; maxRecentEntries is a hard ceiling enforced by evicting the oldest entries, so
// the cache can never grow without bound.
const (
	sweepRecentEntries = 1024
	maxRecentEntries   = 4096
)

// WdResolver maps a gadget event's (i_wd, name) to an absolute path and exposes the
// inotify instance's tracer group. It is implemented by the watcher.
type WdResolver interface {
	PathForWd(wd int, name string) (string, bool)
	TracerGroup() (string, error)
}

// actorEntry is a cached actor observation.
type actorEntry struct {
	actor string
	at    time.Time
}

// Enricher embeds the fsnotify gadget and caches path -> actor.
type Enricher struct {
	image             string
	archive           string
	allowRegistryPull bool
	ttl               time.Duration
	log               *slog.Logger
	resolver          WdResolver

	mu     sync.Mutex
	recent map[string]actorEntry
}

// NewEnricher returns an Enricher that runs the given gadget image. An empty image
// uses DefaultGadgetImage. If archive names an existing OCI tar (produced by
// `ig image export`), the gadget is loaded from it offline. When the archive is absent,
// the gadget is pulled from a registry only if allowRegistryPull is set — and that pull
// keeps signature verification enabled; otherwise Run fails closed so unverified remote
// eBPF is never loaded silently. resolver maps the gadget's i_wd/name to paths and
// supplies the tracer group; it must be the same watcher whose inotify watches drive
// the detector.
func NewEnricher(image, archive string, allowRegistryPull bool, resolver WdResolver, log *slog.Logger) *Enricher {
	if image == "" {
		image = DefaultGadgetImage
	}
	if log == nil {
		log = slog.Default()
	}
	return &Enricher{
		image:             image,
		archive:           archive,
		allowRegistryPull: allowRegistryPull,
		ttl:               defaultTTL,
		log:               log,
		resolver:          resolver,
		recent:            make(map[string]actorEntry),
	}
}

// Run starts the embedded gadget and blocks until ctx is cancelled or the gadget
// stops. It is intended to be run in a goroutine; a returned error means actor
// enrichment is unavailable.
func (e *Enricher) Run(ctx context.Context) error {
	consumer := simple.New("compliance-actor-cache",
		simple.OnInit(func(gadgetCtx operators.GadgetContext) error {
			for _, d := range gadgetCtx.GetDataSources() {
				e.subscribe(d)
			}
			return nil
		}),
	)

	opts := []gadgetcontext.Option{
		gadgetcontext.WithDataOperators(ocihandler.OciHandler, newProbeConfigOperator(), consumer),
	}

	// inotify-only (we do not use fanotify) is always set; verify-image is decided per
	// image source below.
	paramValues := map[string]string{
		"operator.oci.ebpf.inotify-only": "true",
	}

	// Decide how the gadget image — remote eBPF that runs in-kernel under privilege — is
	// obtained, and never load it unverified:
	//   - bundled OCI archive present: a trusted artifact baked into the detector image
	//     at build time. Cosign verification expects a registry-side signature that a
	//     local tar does not carry, so verification is disabled for this path only.
	//   - archive absent + registry pull allowed: pull with signature verification left
	//     ENABLED (IG verifies against its embedded public key by default).
	//   - archive absent + registry pull not allowed: fail closed.
	haveArchive := false
	if e.archive != "" {
		if _, err := os.Stat(e.archive); err == nil {
			haveArchive = true
		}
	}
	switch {
	case haveArchive:
		store, err := orasoci.NewFromTar(ctx, e.archive)
		if err != nil {
			return fmt.Errorf("load gadget archive %q: %w", e.archive, err)
		}
		opts = append(opts, gadgetcontext.WithOrasReadonlyTarget(store))
		paramValues["operator.oci.verify-image"] = "false"
		e.log.Info("loading gadget from bundled archive", slog.String("archive", e.archive))
	case e.allowRegistryPull:
		// verify-image is left at its default (true): IG verifies the pulled image's
		// signature with its embedded public key.
		e.log.Warn("gadget archive not found; pulling from registry with signature verification enabled",
			slog.String("image", e.image))
	default:
		return fmt.Errorf("gadget archive %q not found and registry pull is disabled; "+
			"actor enrichment unavailable. Bundle the gadget with `make image-bundled`, "+
			"or set --allow-gadget-registry-pull to pull %q from a registry (signature-verified)",
			e.archive, e.image)
	}

	gadgetCtx := gadgetcontext.New(ctx, e.image, opts...)

	// Mount bpffs/debugfs/tracefs if needed. We must do this with AutoMountFilesystems
	// set, because the local runtime's host.Init uses os.Exit(1) when the filesystems
	// are missing — which would bypass this package's graceful degradation. With the
	// flag set, host.Init instead returns an error we can handle. host.Init is
	// idempotent, so the runtime's later call becomes a no-op.
	if err := host.Init(host.Config{AutoMountFilesystems: true}); err != nil {
		return fmt.Errorf("ig host init (auto-mount filesystems): %w", err)
	}

	runtime := local.New()
	if err := runtime.Init(nil); err != nil {
		return fmt.Errorf("ig runtime init: %w", err)
	}
	defer runtime.Close()

	// Pass the watcher's tracer group so the gadget reports only events generated by our
	// inotify instance.
	if e.resolver != nil {
		if tg, err := e.resolver.TracerGroup(); err != nil {
			e.log.Warn("could not read tracer group; gadget will report all inotify events", slog.Any("err", err))
		} else {
			paramValues["operator.oci.ebpf.tracer-group"] = tg
		}
	}

	e.log.Info("starting embedded fsnotify gadget", slog.String("image", e.image))
	if err := runtime.RunGadget(gadgetCtx, nil, paramValues); err != nil {
		return fmt.Errorf("run fsnotify gadget: %w", err)
	}
	return nil
}

// newProbeConfigOperator disables the gadget's eBPF programs whose kprobe targets do
// not exist on the running kernel. The upstream fsnotify gadget ships this logic as a
// WASM gadgetPreStart hook, but the embedded runtime here does not load the WASM
// operator, so we reimplement it in Go (as Tivan's FIM does). Without this, the gadget
// tries to attach the legacy inotify_handle_event probe (removed on Linux >= 5.11) and
// fails to load on modern kernels.
func newProbeConfigOperator() operators.DataOperator {
	return simple.New("fsnotify-probe-config",
		simple.WithPriority(1),
		simple.OnPreStart(func(gadgetCtx operators.GadgetContext) error {
			v, ok := gadgetCtx.GetVar("config")
			if !ok {
				return fmt.Errorf("gadget config not initialized")
			}
			config, ok := v.(*viper.Viper)
			if !ok {
				return fmt.Errorf("gadget config has unexpected type %T", v)
			}

			// Linux 5.16 renamed fsnotify_add_event to fsnotify_insert_event.
			if kallsyms.SymbolExists("fsnotify_insert_event") {
				// Fast path for Linux >= 5.16: the legacy inotify_handle_event
				// (Linux < 5.11) is absent, so disable those probes.
				config.Set("programs.inotify_handle_event_e.attach_to", "gadget_program_disabled")
				config.Set("programs.inotify_handle_event_x.attach_to", "gadget_program_disabled")
				return nil
			}

			if !kallsyms.SymbolExists("fsnotify_add_event") {
				return fmt.Errorf("kernel symbol not found: fsnotify_add_event or fsnotify_insert_event")
			}
			config.Set("programs.fsnotify_insert_event_e.attach_to", "fsnotify_add_event")

			// Linux 5.11 introduced inotify_handle_inode_event (replacing inotify_handle_event).
			if !kallsyms.SymbolExists("inotify_handle_inode_event") {
				if kallsyms.SymbolExists("inotify_handle_event") {
					config.Set("programs.inotify_handle_inode_event_e.attach_to", "gadget_program_disabled")
					config.Set("programs.inotify_handle_inode_event_x.attach_to", "gadget_program_disabled")
					return nil
				}
				return fmt.Errorf("kernel symbol not found: inotify_handle_inode_event or inotify_handle_event")
			}
			return nil
		}),
	)
}

// subscribe wires up field accessors and the per-event handler for one datasource.
// The upstream fsnotify gadget reports the inotify watch descriptor (i_wd) and the
// filename (name); together with the watcher's wd->path map these identify the file,
// and the tracee fields identify the actor.
func (e *Enricher) subscribe(d datasource.DataSource) {
	wd := firstField(d, "i_wd")
	name := firstField(d, "name")
	comm := firstField(d, "tracee.comm", "proc.comm")
	pid := firstField(d, "tracee.pid", "proc.pid")
	uid := firstField(d, "tracee_uid_raw", "proc.creds.uid")

	debug := os.Getenv("NCD_DEBUG_IG") != ""
	if debug {
		e.log.Info("ig datasource subscribed",
			slog.String("datasource", d.Name()),
			slog.Bool("has_wd", wd != nil),
			slog.Bool("has_name", name != nil),
			slog.Bool("has_comm", comm != nil),
		)
	}

	_ = d.Subscribe(func(_ datasource.DataSource, data datasource.Data) error {
		actor := formatActor(stringOf(comm, data), uint32Of(pid, data), uint32Of(uid, data))
		w := int(int32Of(wd, data))
		n := stringOf(name, data)
		if debug {
			e.log.Info("ig event", slog.String("actor", actor), slog.Int("wd", w), slog.String("name", n))
		}
		if actor == "" || e.resolver == nil {
			return nil
		}
		path, ok := e.resolver.PathForWd(w, n)
		if !ok {
			return nil
		}
		e.store(path, actor, time.Now())
		return nil
	}, 50000)
}

// firstField returns the first existing field accessor among the candidate names.
func firstField(d datasource.DataSource, names ...string) datasource.FieldAccessor {
	for _, n := range names {
		if f := d.GetField(n); f != nil {
			return f
		}
	}
	return nil
}

// store records the actor for a path and for its parent directory. Recording the
// parent lets directory-target rules (which are evaluated on the directory path)
// resolve the actor of a change to one of the directory's children.
func (e *Enricher) store(path, actor string, now time.Time) {
	e.mu.Lock()
	e.recent[path] = actorEntry{actor: actor, at: now}
	if parent := filepath.Dir(path); parent != path {
		e.recent[parent] = actorEntry{actor: actor, at: now}
	}
	if len(e.recent) > sweepRecentEntries {
		for k, v := range e.recent {
			if now.Sub(v.at) > e.ttl {
				delete(e.recent, k)
			}
		}
	}
	// Hard ceiling: if a flood of fresh, unique paths survives the TTL sweep, evict the
	// oldest entries in bulk down to the low-water mark so eviction is rare (amortized)
	// rather than sorting on every event while pinned at the ceiling.
	if len(e.recent) > maxRecentEntries {
		e.evictOldestLocked(len(e.recent) - sweepRecentEntries)
	}
	e.mu.Unlock()
}

// evictOldestLocked removes the n entries with the oldest observation times. Caller
// must hold e.mu.
func (e *Enricher) evictOldestLocked(n int) {
	if n <= 0 {
		return
	}
	type keyAt struct {
		key string
		at  time.Time
	}
	all := make([]keyAt, 0, len(e.recent))
	for k, v := range e.recent {
		all = append(all, keyAt{k, v.at})
	}
	sort.Slice(all, func(i, j int) bool { return all[i].at.Before(all[j].at) })
	if n > len(all) {
		n = len(all)
	}
	for i := 0; i < n; i++ {
		delete(e.recent, all[i].key)
	}
}

// ResolveActor returns the most recent actor that touched target within the TTL
// window, or "" if unknown. It implements detector.ActorResolver.
func (e *Enricher) ResolveActor(target string) string {
	e.mu.Lock()
	defer e.mu.Unlock()
	entry, ok := e.recent[filepath.Clean(target)]
	if !ok || time.Since(entry.at) > e.ttl {
		return ""
	}
	return entry.actor
}

func formatActor(comm string, pid, uid uint32) string {
	if comm == "" && pid == 0 {
		return ""
	}
	return fmt.Sprintf("%s pid=%d uid=%d", comm, pid, uid)
}

// The *Of helpers return zero values on nil accessors or read errors, keeping the
// hot path free of error handling for fields that may be absent on some kernels.
func int32Of(f datasource.FieldAccessor, data datasource.Data) int32 {
	if f == nil {
		return 0
	}
	v, err := f.Int32(data)
	if err != nil {
		return 0
	}
	return v
}

func uint32Of(f datasource.FieldAccessor, data datasource.Data) uint32 {
	if f == nil {
		return 0
	}
	v, err := f.Uint32(data)
	if err != nil {
		return 0
	}
	return v
}

func stringOf(f datasource.FieldAccessor, data datasource.Data) string {
	if f == nil {
		return ""
	}
	v, err := f.String(data)
	if err != nil {
		return ""
	}
	return v
}
