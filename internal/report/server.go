package report

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"time"

	"github.com/dorser/node-compliance-detector/internal/engine"
	"github.com/prometheus/client_golang/prometheus"
	"github.com/prometheus/client_golang/prometheus/promhttp"
)

// StatusProvider exposes the current compliance state for the /status endpoint.
type StatusProvider interface {
	NodeStatus() engine.Status
	Snapshot() []engine.RuleResult
}

// Server serves Prometheus metrics, health probes, and a JSON status snapshot.
type Server struct {
	httpd *http.Server
}

// NewServer builds an HTTP server on addr exposing /metrics (from reg), /healthz,
// /readyz, and /status (from provider).
func NewServer(addr string, reg *prometheus.Registry, provider StatusProvider) *Server {
	return &Server{httpd: &http.Server{
		Addr:              addr,
		Handler:           handler(reg, provider),
		ReadHeaderTimeout: 5 * time.Second,
	}}
}

// handler builds the HTTP routes. It is separated from NewServer so it can be tested
// with httptest without binding a socket.
func handler(reg *prometheus.Registry, provider StatusProvider) http.Handler {
	mux := http.NewServeMux()
	mux.Handle("/metrics", promhttp.HandlerFor(reg, promhttp.HandlerOpts{}))
	mux.HandleFunc("/healthz", func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte("ok"))
	})
	mux.HandleFunc("/readyz", func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte("ok"))
	})
	mux.HandleFunc("/status", func(w http.ResponseWriter, _ *http.Request) {
		snap := provider.Snapshot()
		out := statusResponse{
			Node:      string(provider.NodeStatus()),
			Timestamp: time.Now().UTC(),
			Rules:     make([]ruleStatus, 0, len(snap)),
		}
		for _, r := range snap {
			out.Rules = append(out.Rules, ruleStatus{
				ID:       r.RuleID,
				Title:    r.Title,
				Target:   r.Target,
				Status:   string(r.Status),
				Actor:    r.Actor,
				Findings: r.Findings,
			})
		}
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(out)
	})
	return mux
}

type statusResponse struct {
	Node      string       `json:"node"`
	Timestamp time.Time    `json:"timestamp"`
	Rules     []ruleStatus `json:"rules"`
}

type ruleStatus struct {
	ID       string   `json:"id"`
	Title    string   `json:"title,omitempty"`
	Target   string   `json:"target"`
	Status   string   `json:"status"`
	Actor    string   `json:"actor,omitempty"`
	Findings []string `json:"findings,omitempty"`
}

// Start runs the server until the context is cancelled, then shuts it down.
func (s *Server) Start(ctx context.Context) error {
	errCh := make(chan error, 1)
	go func() {
		if err := s.httpd.ListenAndServe(); err != nil && !errors.Is(err, http.ErrServerClosed) {
			errCh <- err
			return
		}
		errCh <- nil
	}()

	select {
	case <-ctx.Done():
		shutdownCtx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		return s.httpd.Shutdown(shutdownCtx)
	case err := <-errCh:
		return err
	}
}
