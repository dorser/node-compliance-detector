// Package report turns rule evaluations into the detector's outputs: structured JSON
// event logs and Prometheus metrics. (Publishing these as Kubernetes NodeConditions
// via Node Problem Detector is a documented, deferred next step; see README.)
package report

import (
	"log/slog"

	"github.com/dorser/node-compliance-detector/internal/engine"
)

// Trigger describes what caused an evaluation.
const (
	TriggerBaseline = "baseline"
	TriggerFsnotify = "fsnotify"
	TriggerPeriodic = "periodic"
)

// Event is a single evaluation outcome together with the context needed to report it.
type Event struct {
	// Result is the rule evaluation outcome.
	Result engine.RuleResult
	// Previous is the rule's status before this evaluation (StatusUnknown if new).
	Previous engine.Status
	// Existed indicates whether Previous is meaningful (i.e. the rule had a prior result).
	Existed bool
	// Actor identifies who triggered the change, when known (from the fsnotify gadget).
	Actor string
	// Trigger is one of the Trigger* constants.
	Trigger string
}

// Reporter emits evaluation events as logs and metrics.
type Reporter struct {
	log     *slog.Logger
	metrics *Metrics
}

// NewReporter returns a Reporter. metrics may be nil to disable metrics.
func NewReporter(log *slog.Logger, metrics *Metrics) *Reporter {
	if log == nil {
		log = slog.Default()
	}
	return &Reporter{log: log, metrics: metrics}
}

// Report logs the event at a severity reflecting the status transition and updates
// metrics. New drift is logged at WARN; recovery and steady state at INFO; evaluation
// errors at ERROR.
func (r *Reporter) Report(ev Event) {
	r.metrics.observe(ev)

	attrs := []any{
		slog.String("rule_id", ev.Result.RuleID),
		slog.String("title", ev.Result.Title),
		slog.String("target", ev.Result.Target),
		slog.String("status", string(ev.Result.Status)),
		slog.String("trigger", ev.Trigger),
	}
	if ev.Existed {
		attrs = append(attrs, slog.String("previous_status", string(ev.Previous)))
	}
	if ev.Actor != "" {
		attrs = append(attrs, slog.String("actor", ev.Actor))
	}
	if len(ev.Result.Findings) > 0 {
		attrs = append(attrs, slog.Any("findings", ev.Result.Findings))
	}
	if ev.Result.State.SHA256 != "" {
		attrs = append(attrs, slog.String("sha256", ev.Result.State.SHA256))
	}

	switch {
	case isNewDrift(ev):
		r.log.Warn("compliance drift detected", attrs...)
	case ev.Result.Status == engine.StatusError:
		r.log.Error("compliance check error", attrs...)
	case ev.Existed && ev.Previous != engine.StatusCompliant && ev.Result.Status == engine.StatusCompliant:
		r.log.Info("compliance restored", attrs...)
	default:
		r.log.Info("compliance evaluated", attrs...)
	}
}

// ReportNode records the aggregate node verdict in metrics and logs changes.
func (r *Reporter) ReportNode(prev, cur engine.Status) {
	r.metrics.setNode(cur)
	if prev != cur {
		r.log.Info("node compliance status changed",
			slog.String("previous", string(prev)),
			slog.String("current", string(cur)),
		)
	}
}

// Overflow records an inotify queue overflow in metrics.
func (r *Reporter) Overflow() { r.metrics.incOverflow() }

// isNewDrift reports whether the event represents a transition into non-compliance.
func isNewDrift(ev Event) bool {
	if ev.Result.Status == engine.StatusCompliant {
		return false
	}
	// New rule that starts non-compliant, or a compliant->non-compliant transition.
	if !ev.Existed {
		return true
	}
	return ev.Previous == engine.StatusCompliant
}
