package engine

import (
	"fmt"
	"io"
	"os"
	"reflect"
	"strings"
	"sync"
	"syscall"
	"time"

	"github.com/dorser/node-compliance-detector/internal/policy"
	"sigs.k8s.io/yaml"
)

// Status is the verdict for a rule evaluation.
type Status string

const (
	// StatusCompliant means all declared checks passed.
	StatusCompliant Status = "compliant"
	// StatusDrifted means at least one declared check failed.
	StatusDrifted Status = "drifted"
	// StatusError means a check could not be evaluated (e.g. unreadable file).
	StatusError Status = "error"
	// StatusUnknown is the zero value, before any evaluation.
	StatusUnknown Status = "unknown"
)

// RuleResult is the outcome of evaluating a single rule.
type RuleResult struct {
	RuleID      string
	Title       string
	Target      string
	Status      Status
	Findings    []string
	State       FileState
	Actor       string // who triggered the change, when known (set by the coordinator)
	EvaluatedAt time.Time
}

// Compliant reports whether the result is StatusCompliant.
func (r RuleResult) Compliant() bool { return r.Status == StatusCompliant }

// Evaluator evaluates rules against probed file state. It is safe for concurrent use.
type Evaluator struct {
	prober Prober
	now    func() time.Time

	mu       sync.Mutex
	baseline map[string]string // ruleID -> captured baseline sha256
}

// New returns an Evaluator backed by the given Prober.
func New(prober Prober) *Evaluator {
	return &Evaluator{
		prober:   prober,
		now:      time.Now,
		baseline: make(map[string]string),
	}
}

// Evaluate probes the rule's target and checks it against every declared assertion.
func (e *Evaluator) Evaluate(r policy.Rule) RuleResult {
	res := RuleResult{
		RuleID:      r.ID,
		Title:       r.Title,
		Target:      r.Target,
		EvaluatedAt: e.now(),
	}

	state, err := e.prober.Probe(r.Target)
	res.State = state
	if err != nil {
		res.Status = StatusError
		res.Findings = []string{fmt.Sprintf("probe error: %v", err)}
		return res
	}

	c := r.Checks
	var drifts, errs []string

	// Existence.
	if c.Exists != nil {
		switch {
		case *c.Exists && !state.Exists:
			drifts = append(drifts, "target does not exist but is required")
		case !*c.Exists && state.Exists:
			drifts = append(drifts, "target exists but must be absent")
		}
	}

	// If the target is absent we cannot evaluate state-dependent checks. Absence is
	// compliant when explicitly allowed (exists:false) or when the target is optional;
	// otherwise it is drift.
	if !state.Exists {
		if c.Exists != nil && !*c.Exists {
			res.finalize(drifts, errs)
			return res
		}
		if c.Optional {
			res.finalize(drifts, errs)
			return res
		}
		if hasStateChecks(c) {
			drifts = append(drifts, "target does not exist")
		}
		res.finalize(drifts, errs)
		return res
	}

	// Permission bound: compliant when actual perm bits are a subset of mode_max.
	if maxPerm, ok, _ := c.ModeMaxValue(); ok {
		if state.Mode&^maxPerm != 0 {
			drifts = append(drifts, fmt.Sprintf("mode %#o is more permissive than max %#o", state.Mode, maxPerm))
		}
	}

	// Ownership.
	if c.Owner != "" {
		if want, ok := expectedUID(c.Owner); !ok {
			errs = append(errs, fmt.Sprintf("cannot resolve owner %q", c.Owner))
		} else if state.UID != want {
			drifts = append(drifts, fmt.Sprintf("owner is %s, want %s", numericOrName(state.Owner, state.UID), c.Owner))
		}
	}
	if c.Group != "" {
		if want, ok := expectedGID(c.Group); !ok {
			errs = append(errs, fmt.Sprintf("cannot resolve group %q", c.Group))
		} else if state.GID != want {
			drifts = append(drifts, fmt.Sprintf("group is %s, want %s", numericOrName(state.Group, state.GID), c.Group))
		}
	}

	// Content hash (pinned or baseline-captured).
	if c.ContentHash != "" {
		switch {
		case state.IsDir:
			errs = append(errs, "content_hash declared but target is not a regular file")
		case state.HashSkipped:
			// An unexpectedly large config file is itself anomalous; flag rather than
			// spend unbounded work hashing it.
			drifts = append(drifts, fmt.Sprintf("file is %d bytes, exceeds %d-byte hash limit", state.Size, maxHashBytes))
		case state.SHA256 == "":
			errs = append(errs, "content_hash declared but file is not readable")
		default:
			if d := e.checkHash(r.ID, c.ContentHash, state.SHA256); d != "" {
				drifts = append(drifts, d)
			}
		}
	}

	// Semantic content matchers (YAML/JSON keys).
	if len(c.ContentMatch) > 0 {
		d, eMsgs := evalContentMatch(r.Target, c.ContentMatch)
		drifts = append(drifts, d...)
		errs = append(errs, eMsgs...)
	}

	// Directory allow-list.
	if len(c.AllowedChildren) > 0 {
		if state.ChildrenTruncated {
			drifts = append(drifts, fmt.Sprintf("directory has more than %d entries", maxDirEntries))
		}
		allowed := make(map[string]struct{}, len(c.AllowedChildren))
		for _, name := range c.AllowedChildren {
			allowed[name] = struct{}{}
		}
		for _, child := range state.Children {
			if _, ok := allowed[child]; !ok {
				drifts = append(drifts, fmt.Sprintf("unexpected child %q", child))
			}
		}
	}

	res.finalize(drifts, errs)
	return res
}

// checkHash compares observed against the rule's content_hash spec, lazily capturing
// a baseline on first sight when the spec is policy.BaselineHash. It returns a drift
// message or "" when compliant.
func (e *Evaluator) checkHash(ruleID, spec, observed string) string {
	if spec != policy.BaselineHash {
		if !strings.EqualFold(spec, observed) {
			return fmt.Sprintf("content hash %s does not match pinned %s", short(observed), short(spec))
		}
		return ""
	}
	e.mu.Lock()
	defer e.mu.Unlock()
	base, ok := e.baseline[ruleID]
	if !ok {
		e.baseline[ruleID] = observed
		return ""
	}
	if base != observed {
		return fmt.Sprintf("content changed since baseline (%s -> %s)", short(base), short(observed))
	}
	return ""
}

// SetBaseline pre-seeds a baseline hash for a rule. It is currently unused but kept
// as the seam a future persistent-baseline store (in the detector's own storage, not
// on monitored files) would use to avoid re-anchoring on restart.
func (e *Evaluator) SetBaseline(ruleID, hash string) {
	if hash == "" {
		return
	}
	e.mu.Lock()
	e.baseline[ruleID] = hash
	e.mu.Unlock()
}

// evalContentMatch reads the target and checks each matcher against the decoded
// document. The read is bounded by maxHashBytes (matching the prober's hashing cap, so
// an attacker who balloons a watched config file cannot OOM the detector) and uses
// O_NOFOLLOW so a target swapped for a symlink is not followed off the intended path.
func evalContentMatch(path string, matchers []policy.ContentMatch) (drifts, errs []string) {
	f, err := os.OpenFile(path, os.O_RDONLY|syscall.O_NOFOLLOW, 0)
	if err != nil {
		return nil, []string{fmt.Sprintf("content_match: open %s: %v", path, err)}
	}
	defer f.Close()
	data, err := io.ReadAll(io.LimitReader(f, maxHashBytes+1))
	if err != nil {
		return nil, []string{fmt.Sprintf("content_match: read %s: %v", path, err)}
	}
	if int64(len(data)) > maxHashBytes {
		return []string{fmt.Sprintf("file exceeds %d-byte content_match limit", maxHashBytes)}, nil
	}
	var doc interface{}
	if err := yaml.Unmarshal(data, &doc); err != nil {
		return nil, []string{fmt.Sprintf("content_match: parse %s: %v", path, err)}
	}
	for _, m := range matchers {
		got, found := navigate(doc, strings.Split(m.Path, "."))
		if !found {
			drifts = append(drifts, fmt.Sprintf("key %q not found", m.Path))
			continue
		}
		if !valuesEqual(got, m.Equals) {
			drifts = append(drifts, fmt.Sprintf("key %q is %v, want %v", m.Path, got, m.Equals))
		}
	}
	return drifts, errs
}

// navigate walks a dotted key path through a decoded YAML/JSON document.
func navigate(doc interface{}, keys []string) (interface{}, bool) {
	cur := doc
	for _, k := range keys {
		m, ok := cur.(map[string]interface{})
		if !ok {
			return nil, false
		}
		cur, ok = m[k]
		if !ok {
			return nil, false
		}
	}
	return cur, true
}

// valuesEqual compares two decoded values, normalizing numeric types so that an
// integer in the policy matches a float-decoded value from the document.
func valuesEqual(a, b interface{}) bool {
	return reflect.DeepEqual(normalizeNumber(a), normalizeNumber(b))
}

func normalizeNumber(v interface{}) interface{} {
	switch n := v.(type) {
	case int:
		return float64(n)
	case int32:
		return float64(n)
	case int64:
		return float64(n)
	case uint:
		return float64(n)
	case uint64:
		return float64(n)
	case float32:
		return float64(n)
	default:
		return v
	}
}

func hasStateChecks(c policy.Checks) bool {
	if c.ModeMax != "" || c.Owner != "" || c.Group != "" || c.ContentHash != "" {
		return true
	}
	return len(c.ContentMatch) > 0 || len(c.AllowedChildren) > 0
}

func (r *RuleResult) finalize(drifts, errs []string) {
	r.Findings = append(append([]string{}, drifts...), errs...)
	switch {
	case len(drifts) > 0:
		r.Status = StatusDrifted
	case len(errs) > 0:
		r.Status = StatusError
	default:
		r.Status = StatusCompliant
	}
}

func short(h string) string {
	if len(h) <= 12 {
		return h
	}
	return h[:12]
}
