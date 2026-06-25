package engine

import (
	"crypto/sha256"
	"encoding/hex"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/dorser/node-compliance-detector/internal/policy"
)

type fakeProber struct{ states map[string]FileState }

func (f fakeProber) Probe(p string) (FileState, error) { return f.states[p], nil }

func ptrBool(b bool) *bool { return &b }

func rule(id string, c policy.Checks) policy.Rule {
	return policy.Rule{ID: id, Target: "/t", Checks: c}
}

func TestModeAndOwnership(t *testing.T) {
	fp := fakeProber{states: map[string]FileState{
		"/t": {Path: "/t", Exists: true, Mode: 0o644, UID: 0, GID: 0, Owner: "root", Group: "root"},
	}}
	e := New(fp)

	res := e.Evaluate(rule("perm", policy.Checks{ModeMax: "0600", Owner: "root", Group: "root"}))
	if res.Status != StatusDrifted {
		t.Fatalf("status = %s, want drifted (0644 > 0600); findings=%v", res.Status, res.Findings)
	}

	fp.states["/t"] = FileState{Path: "/t", Exists: true, Mode: 0o600, UID: 0, GID: 0, Owner: "root", Group: "root"}
	res = e.Evaluate(rule("perm2", policy.Checks{ModeMax: "0600", Owner: "root", Group: "root", Exists: ptrBool(true)}))
	if res.Status != StatusCompliant {
		t.Fatalf("status = %s, want compliant; findings=%v", res.Status, res.Findings)
	}
}

func TestExistence(t *testing.T) {
	fp := fakeProber{states: map[string]FileState{}} // /t absent
	e := New(fp)

	if res := e.Evaluate(rule("absent-ok", policy.Checks{Exists: ptrBool(false)})); res.Status != StatusCompliant {
		t.Errorf("absent with exists:false = %s, want compliant", res.Status)
	}
	if res := e.Evaluate(rule("absent-bad", policy.Checks{Exists: ptrBool(true)})); res.Status != StatusDrifted {
		t.Errorf("absent with exists:true = %s, want drifted", res.Status)
	}
	if res := e.Evaluate(rule("absent-mode", policy.Checks{ModeMax: "0600"})); res.Status != StatusDrifted {
		t.Errorf("absent with mode check = %s, want drifted", res.Status)
	}
}

func TestContentHashBaseline(t *testing.T) {
	fp := fakeProber{states: map[string]FileState{
		"/t": {Path: "/t", Exists: true, Mode: 0o600, SHA256: "aaa"},
	}}
	e := New(fp)
	r := rule("hash", policy.Checks{ContentHash: policy.BaselineHash})

	if res := e.Evaluate(r); res.Status != StatusCompliant {
		t.Fatalf("baseline capture = %s, want compliant", res.Status)
	}
	fp.states["/t"] = FileState{Path: "/t", Exists: true, Mode: 0o600, SHA256: "bbb"}
	if res := e.Evaluate(r); res.Status != StatusDrifted {
		t.Fatalf("changed content = %s, want drifted", res.Status)
	}
}

func TestContentHashPinned(t *testing.T) {
	fp := fakeProber{states: map[string]FileState{
		"/t": {Path: "/t", Exists: true, Mode: 0o600, SHA256: "deadbeef"},
	}}
	e := New(fp)
	if res := e.Evaluate(rule("pin-ok", policy.Checks{ContentHash: "deadbeef"})); res.Status != StatusCompliant {
		t.Errorf("matching pin = %s, want compliant", res.Status)
	}
	if res := e.Evaluate(rule("pin-bad", policy.Checks{ContentHash: "cafe"})); res.Status != StatusDrifted {
		t.Errorf("mismatched pin = %s, want drifted", res.Status)
	}
}

func TestOptionalAbsentIsCompliant(t *testing.T) {
	fp := fakeProber{states: map[string]FileState{}} // /t absent
	e := New(fp)
	// Optional file that is absent: state checks skipped, compliant.
	r := rule("opt", policy.Checks{Optional: true, ModeMax: "0600", Owner: "root"})
	if res := e.Evaluate(r); res.Status != StatusCompliant {
		t.Errorf("optional absent = %s, want compliant; findings=%v", res.Status, res.Findings)
	}

	// Optional file that IS present and violating: evaluated normally.
	fp.states["/t"] = FileState{Path: "/t", Exists: true, Mode: 0o644}
	if res := e.Evaluate(rule("opt2", policy.Checks{Optional: true, ModeMax: "0600"})); res.Status != StatusDrifted {
		t.Errorf("optional present+violating = %s, want drifted", res.Status)
	}
}

func TestHashSkippedOversize(t *testing.T) {
	fp := fakeProber{states: map[string]FileState{
		"/t": {Path: "/t", Exists: true, Mode: 0o600, Size: maxHashBytes + 1, HashSkipped: true},
	}}
	e := New(fp)
	res := e.Evaluate(rule("big", policy.Checks{ContentHash: policy.BaselineHash}))
	if res.Status != StatusDrifted {
		t.Fatalf("oversize file = %s, want drifted; findings=%v", res.Status, res.Findings)
	}
}

func TestDirChildrenTruncated(t *testing.T) {
	fp := fakeProber{states: map[string]FileState{
		"/t": {Path: "/t", Exists: true, IsDir: true, Children: []string{"a.yaml"}, ChildrenTruncated: true},
	}}
	e := New(fp)
	r := policy.Rule{ID: "dir", Target: "/t", Type: policy.TargetDir,
		Checks: policy.Checks{AllowedChildren: []string{"a.yaml"}}}
	res := e.Evaluate(r)
	if res.Status != StatusDrifted {
		t.Fatalf("truncated dir = %s, want drifted; findings=%v", res.Status, res.Findings)
	}
}

func TestAllowedChildren(t *testing.T) {
	fp := fakeProber{states: map[string]FileState{
		"/t": {Path: "/t", Exists: true, IsDir: true, Children: []string{"a.yaml", "evil.yaml"}},
	}}
	e := New(fp)
	r := policy.Rule{ID: "dir", Target: "/t", Type: policy.TargetDir,
		Checks: policy.Checks{AllowedChildren: []string{"a.yaml"}}}
	res := e.Evaluate(r)
	if res.Status != StatusDrifted {
		t.Fatalf("status = %s, want drifted", res.Status)
	}
	if len(res.Findings) != 1 || res.Findings[0] != `unexpected child "evil.yaml"` {
		t.Errorf("findings = %v", res.Findings)
	}
}

func TestContentMatch(t *testing.T) {
	dir := t.TempDir()
	cfg := filepath.Join(dir, "config.yaml")
	body := "readOnlyPort: 0\nauthentication:\n  anonymous:\n    enabled: false\nauthorization:\n  mode: Webhook\n"
	if err := os.WriteFile(cfg, []byte(body), 0o600); err != nil {
		t.Fatal(err)
	}
	e := New(NewFSProber())

	good := policy.Rule{ID: "ro", Target: cfg, Checks: policy.Checks{ContentMatch: []policy.ContentMatch{
		{Path: "readOnlyPort", Equals: 0},
		{Path: "authentication.anonymous.enabled", Equals: false},
		{Path: "authorization.mode", Equals: "Webhook"},
	}}}
	if res := e.Evaluate(good); res.Status != StatusCompliant {
		t.Fatalf("status = %s, want compliant; findings=%v", res.Status, res.Findings)
	}

	bad := policy.Rule{ID: "ro-bad", Target: cfg, Checks: policy.Checks{ContentMatch: []policy.ContentMatch{
		{Path: "readOnlyPort", Equals: 10250},
		{Path: "missing.key", Equals: 1},
	}}}
	res := e.Evaluate(bad)
	if res.Status != StatusDrifted {
		t.Fatalf("status = %s, want drifted", res.Status)
	}
	if len(res.Findings) != 2 {
		t.Errorf("expected 2 findings, got %v", res.Findings)
	}
}

func TestFSProberRegularFile(t *testing.T) {
	dir := t.TempDir()
	f := filepath.Join(dir, "config.yaml")
	content := []byte("readOnlyPort: 0\n")
	if err := os.WriteFile(f, content, 0o600); err != nil {
		t.Fatal(err)
	}
	_ = os.Chmod(f, 0o600)

	st, err := NewFSProber().Probe(f)
	if err != nil {
		t.Fatal(err)
	}
	if !st.Exists || st.IsDir || st.Mode != 0o600 || st.Size != int64(len(content)) {
		t.Errorf("unexpected state: %+v", st)
	}
	sum := sha256.Sum256(content)
	if st.SHA256 != hex.EncodeToString(sum[:]) {
		t.Errorf("sha256 = %s, want %s", st.SHA256, hex.EncodeToString(sum[:]))
	}
}

func TestFSProberDirectorySorted(t *testing.T) {
	dir := t.TempDir()
	for _, n := range []string{"c", "a", "b"} {
		if err := os.WriteFile(filepath.Join(dir, n), nil, 0o600); err != nil {
			t.Fatal(err)
		}
	}
	st, err := NewFSProber().Probe(dir)
	if err != nil {
		t.Fatal(err)
	}
	if !st.IsDir || st.ChildrenTruncated {
		t.Fatalf("unexpected dir state: %+v", st)
	}
	if len(st.Children) != 3 || st.Children[0] != "a" || st.Children[2] != "c" {
		t.Errorf("children not sorted: %v", st.Children)
	}
}

func TestFSProberMissing(t *testing.T) {
	st, err := NewFSProber().Probe("/no/such/path/xyz")
	if err != nil || st.Exists {
		t.Errorf("missing probe = %+v err=%v, want exists=false nil-err", st, err)
	}
}

func TestFSProberHashSkippedSparse(t *testing.T) {
	dir := t.TempDir()
	f := filepath.Join(dir, "big")
	fh, err := os.Create(f)
	if err != nil {
		t.Fatal(err)
	}
	// Sparse file just over the hash cap (no real disk usage).
	if err := fh.Truncate(maxHashBytes + 1); err != nil {
		fh.Close()
		t.Fatal(err)
	}
	fh.Close()

	st, err := NewFSProber().Probe(f)
	if err != nil {
		t.Fatal(err)
	}
	if !st.HashSkipped || st.SHA256 != "" {
		t.Errorf("oversize file: HashSkipped=%v sha=%q, want skipped/empty", st.HashSkipped, st.SHA256)
	}
}

func TestExpectedIDResolution(t *testing.T) {
	if uid, ok := expectedUID("0"); !ok || uid != 0 {
		t.Errorf("expectedUID(0) = %d,%v", uid, ok)
	}
	if uid, ok := expectedUID("root"); !ok || uid != 0 {
		t.Errorf("expectedUID(root) = %d,%v", uid, ok)
	}
	if _, ok := expectedUID(""); ok {
		t.Error("expectedUID(\"\") should be ok=false")
	}
	if _, ok := expectedUID("definitely-not-a-user-zzz"); ok {
		t.Error("expectedUID(unknown) should be ok=false")
	}
	if gid, ok := expectedGID("0"); !ok || gid != 0 {
		t.Errorf("expectedGID(0) = %d,%v", gid, ok)
	}
	if _, ok := expectedGID("definitely-not-a-group-zzz"); ok {
		t.Error("expectedGID(unknown) should be ok=false")
	}
}

func TestContentMatchParseError(t *testing.T) {
	dir := t.TempDir()
	f := filepath.Join(dir, "bad.yaml")
	if err := os.WriteFile(f, []byte("::: not yaml ::\n\t- broken"), 0o600); err != nil {
		t.Fatal(err)
	}
	e := New(NewFSProber())
	r := policy.Rule{ID: "bad", Target: f, Checks: policy.Checks{
		ContentMatch: []policy.ContentMatch{{Path: "x", Equals: 1}},
	}}
	res := e.Evaluate(r)
	if res.Status != StatusError {
		t.Errorf("status = %s, want error (parse failure); findings=%v", res.Status, res.Findings)
	}
}

func TestRuleResultCompliant(t *testing.T) {
	if !(RuleResult{Status: StatusCompliant}).Compliant() {
		t.Error("compliant result should report Compliant()=true")
	}
	if (RuleResult{Status: StatusDrifted}).Compliant() {
		t.Error("drifted result should report Compliant()=false")
	}
}

func TestSetBaselineSeedsComparison(t *testing.T) {
	fp := fakeProber{states: map[string]FileState{
		"/t": {Path: "/t", Exists: true, Mode: 0o600, SHA256: "current"},
	}}
	e := New(fp)
	e.SetBaseline("hash", "deadbeefcafe")
	res := e.Evaluate(rule("hash", policy.Checks{ContentHash: policy.BaselineHash}))
	if res.Status != StatusDrifted {
		t.Fatalf("status = %s, want drifted (current != seeded baseline)", res.Status)
	}
}

func TestNumericOrNameInOwnerMessage(t *testing.T) {
	// Named owner: message uses the name.
	fp := fakeProber{states: map[string]FileState{
		"/t": {Path: "/t", Exists: true, Mode: 0o600, UID: 1000, Owner: "alice"},
	}}
	res := New(fp).Evaluate(rule("o", policy.Checks{Owner: "root"}))
	if res.Status != StatusDrifted || res.Findings[0] != "owner is alice, want root" {
		t.Errorf("named owner finding = %v", res.Findings)
	}
	// Unresolved owner: message falls back to the numeric uid.
	fp.states["/t"] = FileState{Path: "/t", Exists: true, Mode: 0o600, UID: 1000, Owner: ""}
	res = New(fp).Evaluate(rule("o2", policy.Checks{Owner: "root"}))
	if res.Status != StatusDrifted || res.Findings[0] != "owner is 1000, want root" {
		t.Errorf("numeric owner finding = %v", res.Findings)
	}
}

func TestValuesEqualNumericNormalization(t *testing.T) {
	cases := []struct {
		a, b interface{}
		want bool
	}{
		{int(5), float64(5), true},
		{int64(5), float64(5), true},
		{uint64(5), float64(5), true},
		{float32(1.5), float64(1.5), true},
		{int(5), float64(6), false},
		{"x", "x", true},
		{true, true, true},
	}
	for _, c := range cases {
		if got := valuesEqual(c.a, c.b); got != c.want {
			t.Errorf("valuesEqual(%v,%v) = %v, want %v", c.a, c.b, got, c.want)
		}
	}
}

func TestContentMatchOversizeFlagged(t *testing.T) {
	// A content_match target ballooned past the hash cap must be flagged, not read
	// fully into memory (the prober's cap must apply to content_match too).
	dir := t.TempDir()
	cfg := filepath.Join(dir, "config.yaml")
	f, err := os.Create(cfg)
	if err != nil {
		t.Fatal(err)
	}
	if err := f.Truncate(maxHashBytes + 1); err != nil { // sparse: instant, no 50MiB write
		t.Fatal(err)
	}
	f.Close()

	e := New(NewFSProber())
	r := policy.Rule{ID: "big", Target: cfg, Checks: policy.Checks{ContentMatch: []policy.ContentMatch{
		{Path: "readOnlyPort", Equals: 0},
	}}}
	res := e.Evaluate(r)
	if res.Status != StatusDrifted {
		t.Fatalf("status = %s, want drifted for oversize content_match", res.Status)
	}
	joined := strings.Join(res.Findings, " ")
	if !strings.Contains(joined, "content_match limit") {
		t.Errorf("expected an oversize content_match finding, got %v", res.Findings)
	}
}

func TestContentMatchSymlinkNotFollowed(t *testing.T) {
	// If a watched target is swapped for a symlink, content_match must not follow it
	// off the intended path (O_NOFOLLOW); it reports an error rather than reading the
	// link's destination.
	dir := t.TempDir()
	secret := filepath.Join(dir, "secret.yaml")
	if err := os.WriteFile(secret, []byte("authorization:\n  mode: AlwaysAllow\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	link := filepath.Join(dir, "config.yaml")
	if err := os.Symlink(secret, link); err != nil {
		t.Fatal(err)
	}
	drifts, errs := evalContentMatch(link, []policy.ContentMatch{{Path: "authorization.mode", Equals: "Webhook"}})
	if len(errs) == 0 {
		t.Fatalf("expected an open error for a symlinked target, got drifts=%v errs=%v", drifts, errs)
	}
	if len(drifts) != 0 {
		t.Errorf("symlinked target should not yield content-based drift, got %v", drifts)
	}
}

func TestHashFileOversizeCap(t *testing.T) {
	// hashFile must enforce the cap during the read (not only via the stat'd size), so
	// a file that grew past the cap is reported as oversize rather than hashed in full.
	dir := t.TempDir()
	big := filepath.Join(dir, "big")
	f, err := os.Create(big)
	if err != nil {
		t.Fatal(err)
	}
	if err := f.Truncate(maxHashBytes + 1); err != nil {
		t.Fatal(err)
	}
	f.Close()

	sum, oversize, err := hashFile(big)
	if err != nil {
		t.Fatal(err)
	}
	if !oversize {
		t.Fatal("expected oversize=true for a file beyond the hash cap")
	}
	if sum != "" {
		t.Errorf("expected no hash for an oversize file, got %q", sum)
	}
}
