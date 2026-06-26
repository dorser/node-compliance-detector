// Package detector orchestrates the compliance pipeline: it indexes the policy by
// target, evaluates rules at startup (baseline), re-evaluates affected rules on
// file-change events, aggregates per-file and per-node verdicts, and reports them.
// It is read-only with respect to monitored files: state lives in memory and is
// exposed via the reporter, the /status endpoint, and metrics. The pipeline is
// independent of the change source, so it can be driven by inotify alone or enriched
// with actor identity by the Inspektor Gadget fsnotify gadget.
package detector

import (
	"context"
	"log/slog"
	"path/filepath"
	"sync"
	"time"

	"github.com/dorser/node-compliance-detector/internal/engine"
	"github.com/dorser/node-compliance-detector/internal/policy"
	"github.com/dorser/node-compliance-detector/internal/report"
	"github.com/dorser/node-compliance-detector/internal/state"
	"github.com/dorser/node-compliance-detector/internal/watcher"
)

// ActorResolver answers "who changed this file?" for a target path. It is satisfied
// by the embedded Inspektor Gadget fsnotify enricher; a nil resolver yields no actor.
type ActorResolver interface {
	ResolveActor(target string) string
}

// NodeStatusSink receives the aggregate node verdict (and the list of drifted rule
// IDs) whenever it is recomputed. It is how the detector publishes a durable signal
// for out-of-process consumers such as Node Problem Detector. A nil sink is ignored.
type NodeStatusSink interface {
	Publish(status engine.Status, driftedRuleIDs []string)
}

// Options configures a Coordinator.
type Options struct {
	// ActorResolver attributes a change to a process; may be nil.
	ActorResolver ActorResolver
	// StatusSink publishes the node verdict on change (e.g. to a file for NPD); may be nil.
	StatusSink NodeStatusSink
	// Logger is the structured logger; defaults to slog.Default().
	Logger *slog.Logger
}

// Coordinator evaluates a policy and maintains compliance state.
type Coordinator struct {
	pol           *policy.Policy
	rulesByTarget map[string][]policy.Rule
	targets       []watcher.Target

	eval     *engine.Evaluator
	store    *state.Store
	reporter *report.Reporter
	log      *slog.Logger
	actor    ActorResolver
	sink     NodeStatusSink

	// reloadCh carries a new policy from an out-of-band source (e.g. a CRD informer)
	// to the Serve goroutine, which applies it. Only the latest pending policy is kept.
	reloadCh chan *policy.Policy

	mu       sync.Mutex
	nodeStat engine.Status
}

// indexPolicy groups a policy's rules by cleaned target path and derives the
// deduplicated watch target set.
func indexPolicy(pol *policy.Policy) (map[string][]policy.Rule, []watcher.Target) {
	rulesByTarget := make(map[string][]policy.Rule)
	var targets []watcher.Target
	seen := make(map[string]bool)
	for _, r := range pol.Rules {
		key := filepath.Clean(r.Target)
		rulesByTarget[key] = append(rulesByTarget[key], r)
		if !seen[key] {
			seen[key] = true
			targets = append(targets, watcher.Target{
				Path:  key,
				IsDir: r.ResolvedType() == policy.TargetDir,
			})
		}
	}
	return rulesByTarget, targets
}

// New builds a Coordinator for the given policy. The evaluator may be nil, in which
// case a filesystem-backed one is created.
func New(pol *policy.Policy, eval *engine.Evaluator, store *state.Store, reporter *report.Reporter, opts Options) *Coordinator {
	if eval == nil {
		eval = engine.New(engine.NewFSProber())
	}
	if store == nil {
		store = state.New()
	}
	log := opts.Logger
	if log == nil {
		log = slog.Default()
	}

	c := &Coordinator{
		pol:      pol,
		eval:     eval,
		store:    store,
		reporter: reporter,
		log:      log,
		actor:    opts.ActorResolver,
		sink:     opts.StatusSink,
		nodeStat: engine.StatusUnknown,
		reloadCh: make(chan *policy.Policy, 1),
	}
	c.rulesByTarget, c.targets = indexPolicy(pol)
	return c
}

// Targets returns the deduplicated watch targets derived from the policy.
func (c *Coordinator) Targets() []watcher.Target { return c.targets }

// Serve runs the change-driven evaluation loop until ctx is cancelled. It starts the
// watcher, re-evaluates affected targets on each change event, forces a full rescan on
// inotify overflow, and (when rescanInterval > 0) periodically reconciles watches and
// re-evaluates every rule as a backstop. Baseline should be called before Serve.
func (c *Coordinator) Serve(ctx context.Context, w *watcher.Watcher, rescanInterval time.Duration) error {
	stopWatch := make(chan struct{})
	go w.Run(stopWatch)
	defer close(stopWatch)

	c.log.Info("watching targets", slog.Int("count", len(c.targets)))

	var rescan <-chan time.Time
	if rescanInterval > 0 {
		t := time.NewTicker(rescanInterval)
		defer t.Stop()
		rescan = t.C
	}

	for {
		select {
		case <-ctx.Done():
			return nil
		case ev, ok := <-w.Events():
			if !ok {
				return nil
			}
			c.OnChange(ev.Target)
		case <-w.Overflows():
			c.log.Warn("inotify queue overflow; forcing full rescan")
			c.OnOverflow()
			w.ReconcileWatches()
			c.Rescan()
		case pol := <-c.reloadCh:
			c.applyPolicy(pol, w)
		case <-rescan:
			w.ReconcileWatches()
			c.Rescan()
		}
	}
}

// RequestReload asks the coordinator to switch to a new (already-validated) policy. It
// is safe to call from another goroutine (e.g. a CRD informer); the swap and full
// re-evaluation happen on the Serve goroutine. If reloads arrive faster than they are
// applied, only the most recent policy is kept.
func (c *Coordinator) RequestReload(pol *policy.Policy) {
	for {
		select {
		case c.reloadCh <- pol:
			return
		default:
			select {
			case <-c.reloadCh: // discard the stale pending policy and retry
			default:
			}
		}
	}
}

// applyPolicy swaps in a new policy: it rebuilds the rule index, reconciles the
// watcher's target set, forgets state for rules that no longer exist, and runs a full
// re-evaluation so the verdict reflects the new policy in its entirety. It runs on the
// Serve goroutine (or synchronously in tests).
func (c *Coordinator) applyPolicy(pol *policy.Policy, w *watcher.Watcher) {
	c.pol = pol
	c.rulesByTarget, c.targets = indexPolicy(pol)
	ids := make(map[string]struct{}, len(pol.Rules))
	for _, r := range pol.Rules {
		ids[r.ID] = struct{}{}
	}
	c.store.Retain(ids)
	if w != nil {
		w.SetTargets(c.targets)
	}
	c.log.Info("policy reloaded",
		slog.Int("rules", len(pol.Rules)),
		slog.Int("targets", len(c.targets)),
	)
	c.Baseline()
}

// SetActorResolver sets the resolver used to attribute changes to a process. It is
// separate from construction so the resolver (which depends on the watcher, which in
// turn depends on this coordinator's Targets) can be wired up after construction.
func (c *Coordinator) SetActorResolver(r ActorResolver) { c.actor = r }

// Store returns the underlying state store (for the HTTP /status and metrics).
func (c *Coordinator) Store() *state.Store { return c.store }

// Baseline evaluates every rule once to establish the starting compliance state.
func (c *Coordinator) Baseline() {
	for target := range c.rulesByTarget {
		c.evaluateTarget(target, report.TriggerBaseline, "")
	}
	c.log.Info("baseline established",
		slog.String("node_status", string(c.store.NodeStatus())),
		slog.Any("counts", countsToMap(c.store.Counts())),
	)
}

// OnChange re-evaluates all rules whose target is the given path. It attributes the
// change to an actor via the ActorResolver, when one is configured.
func (c *Coordinator) OnChange(target string) {
	target = filepath.Clean(target)
	if _, ok := c.rulesByTarget[target]; !ok {
		return
	}
	var actor string
	if c.actor != nil {
		actor = c.actor.ResolveActor(target)
	}
	c.evaluateTarget(target, report.TriggerFsnotify, actor)
}

// Rescan re-evaluates every rule (e.g. on a periodic timer) to catch any changes
// missed by the event stream.
func (c *Coordinator) Rescan() {
	for target := range c.rulesByTarget {
		c.evaluateTarget(target, report.TriggerPeriodic, "")
	}
}

// OnOverflow records that the inotify queue overflowed (events were dropped). The
// caller should follow it with a Rescan.
func (c *Coordinator) OnOverflow() {
	c.log.Warn("inotify queue overflow; events may have been dropped")
	c.reporter.Overflow()
}

// evaluateTarget evaluates every rule for a target, attributes the actor, updates
// state, reports each result, and updates the aggregate node status.
func (c *Coordinator) evaluateTarget(target, trigger, actor string) {
	for _, r := range c.rulesByTarget[target] {
		res := c.eval.Evaluate(r)
		res.Actor = actor
		prev, existed := c.store.Update(res)
		c.reporter.Report(report.Event{
			Result:   res,
			Previous: prev.Status,
			Existed:  existed,
			Actor:    actor,
			Trigger:  trigger,
		})
	}
	c.updateNodeStatus()
}

func (c *Coordinator) updateNodeStatus() {
	cur := c.store.NodeStatus()
	c.mu.Lock()
	prev := c.nodeStat
	c.nodeStat = cur
	c.mu.Unlock()
	c.reporter.ReportNode(prev, cur)
	if c.sink != nil {
		c.sink.Publish(cur, c.store.DriftedRuleIDs())
	}
}

func countsToMap(counts map[engine.Status]int) map[string]int {
	out := make(map[string]int, len(counts))
	for k, v := range counts {
		out[string(k)] = v
	}
	return out
}
