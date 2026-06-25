package report

import (
	"context"
	"encoding/json"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/dorser/node-compliance-detector/internal/engine"
	"github.com/prometheus/client_golang/prometheus"
	"github.com/prometheus/client_golang/prometheus/testutil"
)

func ev(status, prev engine.Status, existed bool) Event {
	return Event{
		Result:   engine.RuleResult{RuleID: "r", Title: "t", Target: "/x", Status: status},
		Previous: prev,
		Existed:  existed,
		Trigger:  TriggerFsnotify,
	}
}

func TestIsNewDrift(t *testing.T) {
	cases := []struct {
		name string
		e    Event
		want bool
	}{
		{"compliant", ev(engine.StatusCompliant, engine.StatusDrifted, true), false},
		{"new drift no prev", ev(engine.StatusDrifted, engine.StatusUnknown, false), true},
		{"compliant->drifted", ev(engine.StatusDrifted, engine.StatusCompliant, true), true},
		{"drifted->drifted", ev(engine.StatusDrifted, engine.StatusDrifted, true), false},
		{"error->drifted", ev(engine.StatusDrifted, engine.StatusError, true), false},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			if got := isNewDrift(c.e); got != c.want {
				t.Errorf("isNewDrift = %v, want %v", got, c.want)
			}
		})
	}
}

func TestReporterUpdatesMetrics(t *testing.T) {
	reg := prometheus.NewRegistry()
	m := NewMetrics(reg)
	r := NewReporter(slog.New(slog.NewTextHandler(io.Discard, nil)), m)

	// New drift: gauge 0, drift counter 1, evaluations 1.
	r.Report(ev(engine.StatusDrifted, engine.StatusCompliant, true))
	if v := testutil.ToFloat64(m.ruleCompliant.WithLabelValues("r", "t")); v != 0 {
		t.Errorf("rule_compliant = %v, want 0", v)
	}
	if v := testutil.ToFloat64(m.driftEvents.WithLabelValues("r")); v != 1 {
		t.Errorf("drift_events_total = %v, want 1", v)
	}

	// Recovery: gauge back to 1, no new drift counted.
	r.Report(ev(engine.StatusCompliant, engine.StatusDrifted, true))
	if v := testutil.ToFloat64(m.ruleCompliant.WithLabelValues("r", "t")); v != 1 {
		t.Errorf("rule_compliant = %v, want 1", v)
	}
	if v := testutil.ToFloat64(m.driftEvents.WithLabelValues("r")); v != 1 {
		t.Errorf("drift_events_total = %v, want still 1", v)
	}

	r.ReportNode(engine.StatusCompliant, engine.StatusDrifted)
	if v := testutil.ToFloat64(m.nodeCompliant); v != 0 {
		t.Errorf("node_compliant = %v, want 0", v)
	}
	r.Overflow()
	if v := testutil.ToFloat64(m.inotifyOverflows); v != 1 {
		t.Errorf("inotify_overflows_total = %v, want 1", v)
	}
}

func TestNilMetricsSafe(t *testing.T) {
	// A reporter with nil metrics must not panic.
	r := NewReporter(slog.New(slog.NewTextHandler(io.Discard, nil)), nil)
	r.Report(ev(engine.StatusDrifted, engine.StatusCompliant, true))
	r.ReportNode(engine.StatusCompliant, engine.StatusDrifted)
	r.Overflow()
}

// stubProvider implements StatusProvider for the /status handler test.
type stubProvider struct{}

func (stubProvider) NodeStatus() engine.Status { return engine.StatusDrifted }
func (stubProvider) Snapshot() []engine.RuleResult {
	return []engine.RuleResult{{
		RuleID: "cis-4.1.9", Target: "/var/lib/kubelet/config.yaml",
		Status: engine.StatusDrifted, Actor: "chmod pid=1 uid=0",
		Findings: []string{"mode 0644 is more permissive than max 0600"},
	}}
}

func TestHandlerEndpoints(t *testing.T) {
	reg := prometheus.NewRegistry()
	NewMetrics(reg)
	h := handler(reg, stubProvider{})

	for _, path := range []string{"/healthz", "/readyz"} {
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, path, nil))
		if rec.Code != http.StatusOK {
			t.Errorf("%s = %d, want 200", path, rec.Code)
		}
	}

	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/status", nil))
	if rec.Code != http.StatusOK {
		t.Fatalf("/status = %d, want 200", rec.Code)
	}
	var resp statusResponse
	if err := json.Unmarshal(rec.Body.Bytes(), &resp); err != nil {
		t.Fatalf("decode /status: %v", err)
	}
	if resp.Node != "drifted" || len(resp.Rules) != 1 || resp.Rules[0].Actor != "chmod pid=1 uid=0" {
		t.Errorf("unexpected /status body: %+v", resp)
	}

	rec = httptest.NewRecorder()
	h.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/metrics", nil))
	if rec.Code != http.StatusOK {
		t.Errorf("/metrics = %d, want 200", rec.Code)
	}
}

func TestServerStartShutsDownOnContextCancel(t *testing.T) {
	reg := prometheus.NewRegistry()
	NewMetrics(reg)
	srv := NewServer("127.0.0.1:0", reg, stubProvider{})

	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	go func() { done <- srv.Start(ctx) }()
	time.Sleep(80 * time.Millisecond) // let it bind
	cancel()

	select {
	case err := <-done:
		if err != nil {
			t.Errorf("Start returned %v on cancel, want nil", err)
		}
	case <-time.After(3 * time.Second):
		t.Fatal("Start did not return after context cancel")
	}
}

func TestNewReporterNilLogger(t *testing.T) {
	// A nil logger must fall back to the default rather than panic.
	r := NewReporter(nil, nil)
	r.Report(ev(engine.StatusCompliant, engine.StatusCompliant, true))
}

func TestReportSeverityBranches(t *testing.T) {
	reg := prometheus.NewRegistry()
	m := NewMetrics(reg)
	r := NewReporter(slog.New(slog.NewTextHandler(io.Discard, nil)), m)

	// Error status (ERROR branch), recovery (restored branch), and steady compliant.
	r.Report(ev(engine.StatusError, engine.StatusCompliant, true))
	r.Report(ev(engine.StatusCompliant, engine.StatusDrifted, true))
	r.Report(ev(engine.StatusCompliant, engine.StatusCompliant, true))
}
