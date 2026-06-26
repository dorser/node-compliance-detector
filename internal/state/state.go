// Package state holds the detector's in-memory compliance state: the latest
// evaluation result per rule, plus aggregation helpers (per-node verdict, per-file
// verdict, and status counts) used by the reporter and metrics.
package state

import (
	"sort"
	"sync"

	"github.com/dorser/node-compliance-detector/internal/engine"
)

// Store is a concurrency-safe map of ruleID -> latest RuleResult.
type Store struct {
	mu      sync.RWMutex
	results map[string]engine.RuleResult
}

// New returns an empty Store.
func New() *Store {
	return &Store{results: make(map[string]engine.RuleResult)}
}

// Update records the latest result for a rule and returns the previous result (if
// any) so callers can detect status transitions.
func (s *Store) Update(r engine.RuleResult) (prev engine.RuleResult, existed bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	prev, existed = s.results[r.RuleID]
	s.results[r.RuleID] = r
	return prev, existed
}

// Retain drops results for any rule whose ID is not in keep. It is used on policy
// reload so the store (and thus /status, metrics, and the node verdict) forgets rules
// that are no longer part of the policy.
func (s *Store) Retain(keep map[string]struct{}) {
	s.mu.Lock()
	defer s.mu.Unlock()
	for id := range s.results {
		if _, ok := keep[id]; !ok {
			delete(s.results, id)
		}
	}
}

// Get returns the latest result for a rule.
func (s *Store) Get(id string) (engine.RuleResult, bool) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	r, ok := s.results[id]
	return r, ok
}

// Snapshot returns all results sorted by rule ID.
func (s *Store) Snapshot() []engine.RuleResult {
	s.mu.RLock()
	defer s.mu.RUnlock()
	out := make([]engine.RuleResult, 0, len(s.results))
	for _, r := range s.results {
		out = append(out, r)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].RuleID < out[j].RuleID })
	return out
}

// DriftedRuleIDs returns the IDs of all rules currently in the drifted state, sorted.
func (s *Store) DriftedRuleIDs() []string {
	s.mu.RLock()
	defer s.mu.RUnlock()
	var out []string
	for id, r := range s.results {
		if r.Status == engine.StatusDrifted {
			out = append(out, id)
		}
	}
	sort.Strings(out)
	return out
}

// NodeStatus aggregates all rule results into a single node verdict: drifted if any
// rule drifted, else error if any errored, else compliant (unknown if empty).
func (s *Store) NodeStatus() engine.Status {
	s.mu.RLock()
	defer s.mu.RUnlock()
	statuses := make([]engine.Status, 0, len(s.results))
	for _, r := range s.results {
		statuses = append(statuses, r.Status)
	}
	return aggregate(statuses)
}

// Counts returns the number of rules in each status.
func (s *Store) Counts() map[engine.Status]int {
	s.mu.RLock()
	defer s.mu.RUnlock()
	counts := make(map[engine.Status]int)
	for _, r := range s.results {
		counts[r.Status]++
	}
	return counts
}

// AggregateStatus reduces a set of results to a single verdict using the same
// precedence as NodeStatus (drifted > error > compliant).
func AggregateStatus(results []engine.RuleResult) engine.Status {
	statuses := make([]engine.Status, 0, len(results))
	for _, r := range results {
		statuses = append(statuses, r.Status)
	}
	return aggregate(statuses)
}

func aggregate(statuses []engine.Status) engine.Status {
	if len(statuses) == 0 {
		return engine.StatusUnknown
	}
	var anyError bool
	for _, s := range statuses {
		switch s {
		case engine.StatusDrifted:
			return engine.StatusDrifted
		case engine.StatusError:
			anyError = true
		}
	}
	if anyError {
		return engine.StatusError
	}
	return engine.StatusCompliant
}
