package vz

import (
	"encoding/json"
	"errors"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/charliek/shed/internal/config"
	"github.com/charliek/shed/internal/gate"
	"github.com/charliek/shed/internal/gate/control"
	"github.com/charliek/shed/internal/gate/policy"
	"github.com/charliek/shed/internal/vznet/helper"
)

// Plan 045 on VZ: each state a gated shed's helper is given carries what
// the lifecycle attaches (its credentials in its own policy, their values
// or keep, its CA), at launch and on every push; after a state that asked
// to keep, the names the helper holds are reported; a repush applies
// changed values; a teardown says the helper (and the values) are gone.
// An open shed's launch carries nothing new.
func TestFenceGateCredentials(t *testing.T) {
	srv := &config.ServerConfig{Network: &config.NetworkConfig{RuleSets: map[string]config.RuleSetConfig{
		"apis": {Allow: []config.RuleEntryConfig{{Host: "api.example.test"}}},
	}}}
	e := newFenceEnv(t, srv)
	var mu sync.Mutex
	keep := true
	var held [][]string
	var gone []string
	cred := []policy.Credential{{Name: "github", Placeholder: "shedgate_" + strings.Repeat("a", 32),
		Rules: []policy.CredentialRule{{Host: "api.example.test", Header: "Authorization", Scheme: policy.SchemeBearer}}}}
	e.f.gateAttach = func(sh *config.Shed) *control.ShedGate {
		mu.Lock()
		defer mu.Unlock()
		g := &control.ShedGate{Credentials: cred, CA: &gate.CAMaterial{Cert: "cert", Key: "key"}}
		if keep {
			g.Values = &gate.CredentialSet{Keep: true}
		} else {
			g.Values = &gate.CredentialSet{Values: []gate.CredentialValue{{Name: "github", Value: "sentinel-gate-value-0123456789"}}}
		}
		return g
	}
	e.f.gateHeld = func(sh *config.Shed, names []string) {
		mu.Lock()
		held = append(held, names)
		mu.Unlock()
	}
	e.f.gateGone = func(name string, _ time.Time) {
		mu.Lock()
		gone = append(gone, name)
		mu.Unlock()
	}
	e.f.gateEnv = []string{"SHED_GATE_TEST={}"}
	box := e.addShed("box", config.NetworkProfileGated, fenceT0)
	box.Shed.NetworkRules = []string{"apis"}
	if _, err := e.startShed("box"); err != nil {
		t.Fatal(err)
	}
	if env := e.helpers.options[0].Env; len(env) != 1 {
		t.Fatalf("launch env %v", env)
	}
	rec, err := readFenceRecord(e.recordPath("box", fenceT0))
	if err != nil {
		t.Fatal(err)
	}
	conn := e.helpers.conn(rec.Holder.PID)
	s := conn.sent()
	if len(s) != 1 || s[0].Credentials == nil || !s[0].Credentials.Keep || s[0].CA == nil {
		t.Fatalf("launch state %+v", s)
	}
	pol, err := policy.Parse(s[0].Policy)
	if err != nil || len(pol.Credentials) != 1 || len(pol.Allow) != 1 {
		t.Fatalf("launch policy %s (%v)", s[0].Policy, err)
	}
	mu.Lock()
	if len(held) != 1 || len(held[0]) != 0 {
		t.Fatalf("held after launch %v", held)
	}
	keep = false
	mu.Unlock()

	// The values arrive: a repush, applied, carrying them.
	running := *box.Shed
	running.Status = config.StatusRunning
	if err := e.f.repush(e.ctx, &running); err != nil {
		t.Fatal(err)
	}
	s = conn.sent()
	if last := s[len(s)-1]; last.Credentials == nil || last.Credentials.Keep || len(last.Credentials.Values) != 1 {
		t.Fatalf("repushed state %+v", last.Credentials)
	}
	// A server restart: the values unknown again, the holder still has
	// them; the adoption-style push asks to keep and reports github held.
	mu.Lock()
	keep = true
	mu.Unlock()
	if err := e.f.repush(e.ctx, &running); err != nil {
		t.Fatal(err)
	}
	mu.Lock()
	last := held[len(held)-1]
	mu.Unlock()
	if strings.Join(last, ",") != "github" {
		t.Fatalf("held after a keep %v", last)
	}
	// No value is in the record.
	raw, _ := json.Marshal(rec)
	if strings.Contains(string(raw), "sentinel") {
		t.Fatal("a value in the launch record")
	}
	if err := e.f.teardown(e.ctx, "box", fenceT0, true); err != nil {
		t.Fatal(err)
	}
	mu.Lock()
	defer mu.Unlock()
	if strings.Join(gone, ",") != "box" {
		t.Fatalf("gone %v", gone)
	}
}

// An isolated shed's state never carries gate members, whatever attach
// would say.
func TestFenceIsolatedCarriesNoGateMembers(t *testing.T) {
	e := newFenceEnv(t, &config.ServerConfig{})
	e.f.gateAttach = func(*config.Shed) *control.ShedGate {
		return &control.ShedGate{Values: &gate.CredentialSet{Keep: true}}
	}
	st, _ := e.f.buildState(&config.Shed{Name: "iso", CreatedAt: fenceT0, NetworkProfile: config.NetworkProfileIsolated}, 1, nil)
	if st.Credentials != nil || st.CA != nil {
		t.Fatalf("isolated state %+v", st)
	}
}

// gcredFence is a fence whose gated shed box runs, its pushes asking the
// helper to keep the values (a server restart), every report of held names
// recorded.
func gcredFence(t *testing.T) (*fenceEnv, *fakeConn, *config.Shed, func() [][]string) {
	t.Helper()
	srv := &config.ServerConfig{Network: &config.NetworkConfig{RuleSets: map[string]config.RuleSetConfig{
		"apis": {Allow: []config.RuleEntryConfig{{Host: "api.example.test"}}},
	}}}
	e := newFenceEnv(t, srv)
	var mu sync.Mutex
	var held [][]string
	cred := []policy.Credential{{Name: "github", Placeholder: "shedgate_" + strings.Repeat("a", 32),
		Rules: []policy.CredentialRule{{Host: "api.example.test", Header: "Authorization", Scheme: policy.SchemeBearer}}}}
	e.f.gateAttach = func(sh *config.Shed) *control.ShedGate {
		return &control.ShedGate{Credentials: cred, Values: &gate.CredentialSet{Keep: true}}
	}
	e.f.gateHeld = func(sh *config.Shed, names []string) {
		mu.Lock()
		held = append(held, names)
		mu.Unlock()
	}
	box := e.addShed("box", config.NetworkProfileGated, fenceT0)
	box.Shed.NetworkRules = []string{"apis"}
	if _, err := e.startShed("box"); err != nil {
		t.Fatal(err)
	}
	rec, err := readFenceRecord(e.recordPath("box", fenceT0))
	if err != nil {
		t.Fatal(err)
	}
	running := *box.Shed
	running.Status = config.StatusRunning
	return e, e.helpers.conn(rec.Holder.PID), &running, func() [][]string {
		mu.Lock()
		defer mu.Unlock()
		return slices.Clone(held)
	}
}

// Plan 045 P2 on VZ (C2 final F6): a keep state the holder stored while
// its child was absent reports no held names then (nothing is applied);
// once the holder's status shows that generation applied, the names its
// child holds are reported, once.
func TestFenceKeepAppliedLaterReportsHeld(t *testing.T) {
	e, conn, sh, held := gcredFence(t)
	before := len(held())
	conn.mu.Lock()
	conn.setStateErr = &control.Error{Code: helper.CodeNoChild, Message: "no stack child"}
	conn.mu.Unlock()
	if err := e.f.repush(e.ctx, sh); err == nil {
		t.Fatal("a state stored with no child reported active")
	}
	if n := len(held()); n != before {
		t.Fatalf("held reported before the state applied: %v", held())
	}
	// The child is back and applied the stored state, holding github.
	conn.mu.Lock()
	conn.setStateErr = nil
	conn.applied = conn.stored
	conn.held = []string{"github"}
	conn.mu.Unlock()
	e.f.retry(e.ctx)
	got := held()
	if len(got) != before+1 || strings.Join(got[len(got)-1], ",") != "github" {
		t.Fatalf("held after the stored keep state applied: %v", got)
	}
	e.f.retry(e.ctx)
	if len(held()) != before+1 {
		t.Fatal("held reported twice")
	}
}

// Plan 045 P2 on VZ (round 3 item 7): a state carrying a list of values
// is reported pushed (gatePushed, with what gateAttach gave) once its
// child applied it: at once when applied, and, when the holder stored it
// with no child, only once its status shows it applied, once.
func TestFenceListAppliedReportsPushed(t *testing.T) {
	e, conn, sh, _ := gcredFence(t)
	var mu sync.Mutex
	var pushed []uint64
	seq := uint64(7)
	e.f.gateAttach = func(sh *config.Shed) *control.ShedGate {
		mu.Lock()
		defer mu.Unlock()
		return &control.ShedGate{Values: &gate.CredentialSet{Values: []gate.CredentialValue{{Name: "github", Value: "sentinel-gate-value-0123456789"}}}, Seq: seq}
	}
	e.f.gatePushed = func(_ *config.Shed, g *control.ShedGate) {
		mu.Lock()
		pushed = append(pushed, g.Seq)
		mu.Unlock()
	}
	got := func() []uint64 {
		mu.Lock()
		defer mu.Unlock()
		return slices.Clone(pushed)
	}
	if err := e.f.repush(e.ctx, sh); err != nil {
		t.Fatal(err)
	}
	if p := got(); !slices.Equal(p, []uint64{7}) {
		t.Fatalf("pushed after an applied list: %v", p)
	}
	mu.Lock()
	seq = 8
	mu.Unlock()
	conn.mu.Lock()
	conn.setStateErr = &control.Error{Code: helper.CodeNoChild, Message: "no stack child"}
	conn.mu.Unlock()
	if err := e.f.repush(e.ctx, sh); err == nil {
		t.Fatal("a state stored with no child reported active")
	}
	if p := got(); len(p) != 1 {
		t.Fatalf("pushed reported before the stored state applied: %v", p)
	}
	conn.mu.Lock()
	conn.setStateErr = nil
	conn.applied = conn.stored
	conn.mu.Unlock()
	e.f.retry(e.ctx)
	e.f.retry(e.ctx)
	if p := got(); !slices.Equal(p, []uint64{7, 8}) {
		t.Fatalf("pushed after the stored list applied: %v", p)
	}
}

// Plan 045 P13 on VZ (C2 final F2): quarantine gives the live helper
// none's state (no gate credentials, nothing forwarded); closeHelper
// stops the helper alone and closes the shed's network.
func TestFenceQuarantineAndCloseHelper(t *testing.T) {
	e, conn, sh, _ := gcredFence(t)
	if err := e.f.quarantine(e.ctx, sh); err != nil {
		t.Fatal(err)
	}
	s := conn.sent()
	if last := s[len(s)-1]; last.Mode != helper.ModeNone || last.Credentials != nil || last.CA != nil {
		t.Fatalf("quarantine state %+v", last)
	}
	rec, _ := readFenceRecord(e.recordPath("box", fenceT0))
	unlock := e.locks.Acquire("box")
	err := e.f.closeHelper(e.ctx, "box", fenceT0)
	unlock()
	if err != nil {
		t.Fatal(err)
	}
	if e.procs.alive(rec.Holder.PID) {
		t.Fatal("the helper outlived closeHelper")
	}
	if st := e.entryState("box", fenceT0); st != fenceClosed {
		t.Fatalf("entry state %v", st)
	}
	if err := e.f.repush(e.ctx, sh); err == nil {
		t.Fatal("a closed shed took a push")
	}
}

// Round 4 item 4: a list of values is reported pushed only once a child
// applied it into an active policy: a child that applies it closed
// (policy_active false), whether it answers the push or its status shows a
// stored state applied, holds none of them.
func TestFenceInactiveListNotReportedPushed(t *testing.T) {
	e, conn, sh, _ := gcredFence(t)
	var mu sync.Mutex
	var pushed []uint64
	e.f.gateAttach = func(sh *config.Shed) *control.ShedGate {
		return &control.ShedGate{Values: &gate.CredentialSet{Values: []gate.CredentialValue{{Name: "github", Value: "sentinel-gate-value-0123456789"}}}, Seq: 3}
	}
	e.f.gatePushed = func(_ *config.Shed, g *control.ShedGate) {
		mu.Lock()
		pushed = append(pushed, g.Seq)
		mu.Unlock()
	}
	got := func() []uint64 {
		mu.Lock()
		defer mu.Unlock()
		return slices.Clone(pushed)
	}
	conn.mu.Lock()
	conn.inactive = true
	conn.mu.Unlock()
	if err := e.f.repush(e.ctx, sh); err == nil {
		t.Fatal("an inactive state reported active")
	}
	if p := got(); len(p) != 0 {
		t.Fatalf("pushed reported for an inactive policy: %v", p)
	}
	conn.mu.Lock()
	conn.setStateErr = &control.Error{Code: helper.CodeNoChild, Message: "no stack child"}
	conn.mu.Unlock()
	if err := e.f.repush(e.ctx, sh); err == nil {
		t.Fatal("a state stored with no child reported active")
	}
	conn.mu.Lock()
	conn.setStateErr = nil
	conn.applied = conn.stored
	conn.mu.Unlock()
	e.f.retry(e.ctx)
	e.f.retry(e.ctx)
	if p := got(); len(p) != 0 {
		t.Fatalf("pushed reported for a stored state applied inactive: %v", p)
	}
	conn.mu.Lock()
	conn.inactive = false
	conn.mu.Unlock()
	if err := e.f.repush(e.ctx, sh); err != nil {
		t.Fatal(err)
	}
	if p := got(); !slices.Equal(p, []uint64{3}) {
		t.Fatalf("pushed after an active policy: %v", p)
	}
}

// Round 4 item 5: closeHelper with no entry stops nothing: nil when no
// helper is known for the incarnation, an error (503) when its
// restricted-launch record, or the records directory, cannot be read (a
// helper may run that nothing stopped).
func TestFenceCloseHelperUnreadableRecordFails(t *testing.T) {
	e := newFenceEnv(t, nil)
	key := fenceKey("box", fenceT0)
	if err := e.f.closeHelper(e.ctx, "box", fenceT0); err != nil {
		t.Fatalf("no helper known: %v", err)
	}
	e.f.mu.Lock()
	e.f.unreadable = map[string]string{key: "unexpected end of JSON input"}
	e.f.mu.Unlock()
	if err := e.f.closeHelper(e.ctx, "box", fenceT0); !errors.Is(err, config.ErrNetworkEnforcementUnavailableSentinel) {
		t.Fatalf("its record unreadable: %v, want 503", err)
	}
	e.f.mu.Lock()
	e.f.unreadable = map[string]string{}
	e.f.listErr = "permission denied"
	e.f.mu.Unlock()
	if err := e.f.closeHelper(e.ctx, "box", fenceT0); !errors.Is(err, config.ErrNetworkEnforcementUnavailableSentinel) {
		t.Fatalf("the records unreadable: %v, want 503", err)
	}
}

// Round 4 item 6: while a stored state waits for a child to apply it, the
// gate state names the holder's reason (its child's error) once the
// status read shows it, not only that it is not applied yet.
func TestFenceStoredStateShowsTheChildError(t *testing.T) {
	e, conn, sh, _ := gcredFence(t)
	conn.mu.Lock()
	conn.setStateErr = &control.Error{Code: helper.CodeNoChild, Message: "no stack child"}
	conn.childErr = "the stack child exited: exec format error"
	conn.mu.Unlock()
	if err := e.f.repush(e.ctx, sh); err == nil {
		t.Fatal("a state stored with no child reported active")
	}
	e.f.retry(e.ctx)
	state, reason, ok := e.f.gateShedState(sh)
	if !ok || state != config.GateStateDown || !strings.Contains(reason, "exec format error") {
		t.Fatalf("gate state %q %q %v", state, reason, ok)
	}
}

// Branch review (neon #9): a helper found gone with its child while the
// VM runs (a closed fence, at adoption) says its values are gone, as a
// teardown does: the server keeps none and shows none held.
func TestFenceClosedAtAdoptionSaysTheValuesAreGone(t *testing.T) {
	e := newFenceEnv(t, nil)
	var mu sync.Mutex
	var gone []string
	e.f.gateGone = func(name string, _ time.Time) {
		mu.Lock()
		gone = append(gone, name)
		mu.Unlock()
	}
	e.addShed("box", config.NetworkProfileIsolated, fenceT0)
	if _, err := e.startShed("box"); err != nil {
		t.Fatal(err)
	}
	rec, _ := readFenceRecord(e.recordPath("box", fenceT0))
	holder := rec.Holder.PID
	procs := e.procs
	procs.mu.Lock()
	procs.procs[holder].diesWith = nil
	procs.mu.Unlock()
	procs.kill(holder)
	e.helpers.conn(holder).Close()
	waitFor(t, "closed", func() bool { return e.entryState("box", fenceT0) == fenceClosed })
	waitFor(t, "gone", func() bool {
		mu.Lock()
		defer mu.Unlock()
		return slices.Equal(gone, []string{"box"})
	})
}

// Branch re-review G1 on VZ: a state that withheld the shed's gate
// credentials is reported (gatePushed, Withheld) once its child applied
// it, and not when the helper did not apply it.
func TestFenceWithheldAppliedReportsPushed(t *testing.T) {
	e, conn, sh, _ := gcredFence(t)
	var mu sync.Mutex
	var pushed []bool
	e.f.gateAttach = func(*config.Shed) *control.ShedGate { return &control.ShedGate{Withheld: true} }
	e.f.gatePushed = func(_ *config.Shed, g *control.ShedGate) {
		mu.Lock()
		pushed = append(pushed, g.Withheld)
		mu.Unlock()
	}
	got := func() []bool {
		mu.Lock()
		defer mu.Unlock()
		return slices.Clone(pushed)
	}
	conn.mu.Lock()
	conn.setStateErr = &control.Error{Code: helper.CodeNoChild, Message: "no stack child"}
	conn.mu.Unlock()
	if err := e.f.repush(e.ctx, sh); err == nil {
		t.Fatal("a state stored with no child reported active")
	}
	if p := got(); len(p) != 0 {
		t.Fatalf("withholding reported before it applied: %v", p)
	}
	conn.mu.Lock()
	conn.setStateErr = nil
	conn.mu.Unlock()
	if err := e.f.repush(e.ctx, sh); err != nil {
		t.Fatal(err)
	}
	if p := got(); !slices.Equal(p, []bool{true}) {
		t.Fatalf("withholding reported %v once applied", p)
	}
}
