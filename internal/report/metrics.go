package report

import (
	"github.com/dorser/node-compliance-detector/internal/engine"
	"github.com/prometheus/client_golang/prometheus"
)

// Metrics holds the Prometheus collectors the detector exposes.
type Metrics struct {
	ruleCompliant    *prometheus.GaugeVec
	driftEvents      *prometheus.CounterVec
	evaluations      *prometheus.CounterVec
	nodeCompliant    prometheus.Gauge
	inotifyOverflows prometheus.Counter
}

// NewMetrics creates and registers the detector's collectors on reg.
func NewMetrics(reg prometheus.Registerer) *Metrics {
	m := &Metrics{
		ruleCompliant: prometheus.NewGaugeVec(prometheus.GaugeOpts{
			Namespace: "node_compliance",
			Name:      "rule_compliant",
			Help:      "1 if the rule is compliant, 0 if drifted or errored.",
		}, []string{"rule_id", "title"}),
		driftEvents: prometheus.NewCounterVec(prometheus.CounterOpts{
			Namespace: "node_compliance",
			Name:      "drift_events_total",
			Help:      "Count of transitions into a non-compliant state, per rule.",
		}, []string{"rule_id"}),
		evaluations: prometheus.NewCounterVec(prometheus.CounterOpts{
			Namespace: "node_compliance",
			Name:      "evaluations_total",
			Help:      "Count of rule evaluations, labelled by what triggered them.",
		}, []string{"trigger"}),
		nodeCompliant: prometheus.NewGauge(prometheus.GaugeOpts{
			Namespace: "node_compliance",
			Name:      "node_compliant",
			Help:      "1 if all rules on the node are compliant, 0 otherwise.",
		}),
		inotifyOverflows: prometheus.NewCounter(prometheus.CounterOpts{
			Namespace: "node_compliance",
			Name:      "inotify_overflows_total",
			Help:      "Count of inotify queue overflows (events were dropped; a rescan was forced).",
		}),
	}
	reg.MustRegister(m.ruleCompliant, m.driftEvents, m.evaluations, m.nodeCompliant, m.inotifyOverflows)
	return m
}

// observe records a single evaluation in the metrics.
func (m *Metrics) observe(ev Event) {
	if m == nil {
		return
	}
	compliant := 0.0
	if ev.Result.Status == engine.StatusCompliant {
		compliant = 1.0
	}
	m.ruleCompliant.WithLabelValues(ev.Result.RuleID, ev.Result.Title).Set(compliant)
	m.evaluations.WithLabelValues(ev.Trigger).Inc()
	if isNewDrift(ev) {
		m.driftEvents.WithLabelValues(ev.Result.RuleID).Inc()
	}
}

// setNode records the aggregate node verdict.
func (m *Metrics) setNode(status engine.Status) {
	if m == nil {
		return
	}
	v := 0.0
	if status == engine.StatusCompliant {
		v = 1.0
	}
	m.nodeCompliant.Set(v)
}

// incOverflow records an inotify queue overflow.
func (m *Metrics) incOverflow() {
	if m == nil {
		return
	}
	m.inotifyOverflows.Inc()
}
