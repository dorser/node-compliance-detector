package state

import (
	"testing"

	"github.com/dorser/node-compliance-detector/internal/engine"
)

func res(id, target string, status engine.Status) engine.RuleResult {
	return engine.RuleResult{RuleID: id, Target: target, Status: status}
}

func TestUpdateAndGet(t *testing.T) {
	s := New()
	if _, ok := s.Get("a"); ok {
		t.Fatal("empty store should not have results")
	}

	prev, existed := s.Update(res("a", "/x", engine.StatusCompliant))
	if existed {
		t.Error("first update should report existed=false")
	}
	_ = prev

	prev, existed = s.Update(res("a", "/x", engine.StatusDrifted))
	if !existed || prev.Status != engine.StatusCompliant {
		t.Errorf("second update prev=%v existed=%v, want compliant/true", prev.Status, existed)
	}
	got, ok := s.Get("a")
	if !ok || got.Status != engine.StatusDrifted {
		t.Errorf("Get = %v ok=%v, want drifted", got.Status, ok)
	}
}

func TestNodeStatusPrecedence(t *testing.T) {
	s := New()
	if s.NodeStatus() != engine.StatusUnknown {
		t.Errorf("empty NodeStatus = %s, want unknown", s.NodeStatus())
	}
	s.Update(res("a", "/x", engine.StatusCompliant))
	s.Update(res("b", "/y", engine.StatusCompliant))
	if s.NodeStatus() != engine.StatusCompliant {
		t.Errorf("all compliant = %s, want compliant", s.NodeStatus())
	}
	s.Update(res("c", "/z", engine.StatusError))
	if s.NodeStatus() != engine.StatusError {
		t.Errorf("with error = %s, want error", s.NodeStatus())
	}
	s.Update(res("d", "/w", engine.StatusDrifted))
	if s.NodeStatus() != engine.StatusDrifted {
		t.Errorf("with drift = %s, want drifted (drift outranks error)", s.NodeStatus())
	}
}

func TestCounts(t *testing.T) {
	s := New()
	s.Update(res("a", "/x", engine.StatusCompliant))
	s.Update(res("b", "/y", engine.StatusDrifted))
	s.Update(res("c", "/z", engine.StatusDrifted))
	counts := s.Counts()
	if counts[engine.StatusCompliant] != 1 || counts[engine.StatusDrifted] != 2 {
		t.Errorf("counts = %v", counts)
	}
}

func TestSnapshotSorted(t *testing.T) {
	s := New()
	s.Update(res("c", "/z", engine.StatusCompliant))
	s.Update(res("a", "/x", engine.StatusCompliant))
	s.Update(res("b", "/y", engine.StatusCompliant))
	snap := s.Snapshot()
	if len(snap) != 3 || snap[0].RuleID != "a" || snap[1].RuleID != "b" || snap[2].RuleID != "c" {
		t.Errorf("snapshot not sorted by rule id: %v", snap)
	}
}

func TestDriftedRuleIDs(t *testing.T) {
	s := New()
	s.Update(res("r3", "/z", engine.StatusCompliant))
	s.Update(res("r1", "/x", engine.StatusDrifted))
	s.Update(res("r2", "/y", engine.StatusDrifted))
	got := s.DriftedRuleIDs()
	if len(got) != 2 || got[0] != "r1" || got[1] != "r2" {
		t.Errorf("DriftedRuleIDs = %v, want sorted [r1 r2]", got)
	}
}

func TestAggregateStatus(t *testing.T) {
	if AggregateStatus(nil) != engine.StatusUnknown {
		t.Error("empty aggregate should be unknown")
	}
	results := []engine.RuleResult{
		res("a", "/x", engine.StatusCompliant),
		res("b", "/x", engine.StatusError),
	}
	if AggregateStatus(results) != engine.StatusError {
		t.Errorf("aggregate = %s, want error", AggregateStatus(results))
	}
	results = append(results, res("c", "/x", engine.StatusDrifted))
	if AggregateStatus(results) != engine.StatusDrifted {
		t.Errorf("aggregate = %s, want drifted", AggregateStatus(results))
	}
}

func TestRetain(t *testing.T) {
	s := New()
	s.Update(engine.RuleResult{RuleID: "a", Status: engine.StatusCompliant})
	s.Update(engine.RuleResult{RuleID: "b", Status: engine.StatusDrifted})
	s.Retain(map[string]struct{}{"b": {}})
	if _, ok := s.Get("a"); ok {
		t.Error("rule a should have been dropped by Retain")
	}
	if _, ok := s.Get("b"); !ok {
		t.Error("rule b should have been retained")
	}
}
