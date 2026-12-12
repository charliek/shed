package lifecycle

import (
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/charliek/shed/internal/backend"
	"github.com/charliek/shed/internal/config"
	"github.com/charliek/shed/internal/delivery"
	"github.com/charliek/shed/internal/gate/control"
	"github.com/charliek/shed/internal/gate/policy"
	"github.com/charliek/shed/internal/gatecred"
	"github.com/charliek/shed/internal/netrules"
)

var t0 = time.Date(2026, 12, 1, 10, 0, 0, 0, time.UTC)

const sentinel = "sentinel-gate-value-0123456789"

// fakeRunner is the guest's agent: it records each install.
type fakeRunner struct {
	mu    sync.Mutex
	runs  int
	certs []string
	fail  bool
}

func (r *fakeRunner) Run(_ context.Context, argv []string, stdin io.Reader, _ io.Writer, _ int) (int, error) {
	b, _ := io.ReadAll(stdin)
	r.mu.Lock()
	defer r.mu.Unlock()
	r.runs++
	if !slices.Equal(argv, gatecred.InstallArgv()) {
		return 2, nil
	}
	r.certs = append(r.certs, string(b))
	if r.fail {
		return 1, nil
	}
	return 0, nil
}

func (r *fakeRunner) count() int {
	r.mu.Lock()
	defer r.mu.Unlock()
	return r.runs
}

// fakeHost is a backend with one shed. last is what the last push carried
// for it; closes counts Close calls (closeErr fails them).
type fakeHost struct {
	mu       sync.Mutex
	locks    sync.Mutex
	cur      *Current
	pushes   int
	pushErr  error
	last     *control.ShedGate
	closes   int
	closeErr error
	// curErr fails Current (an unreadable record) while curFails > 0.
	curErr   error
	curFails int
	// pushFailN fails that many pushes first (with pushFailErr).
	pushFailN   int
	pushFailErr error
	// block, when set, holds each push until it is closed; pushing is
	// told when one waits. ctxErrs are the pushes' context errors at
	// their end.
	block   chan struct{}
	pushing chan struct{}
	ctxErrs []error
	m       *Manager
	// beforeAttach, when set, runs at the start of each push, before the
	// push's Attach.
	beforeAttach func()
	// onLock, when set, runs at each Lock before the lock is taken.
	onLock func()
	// onUnlock, when set, runs once, at the next unlock, after the lock
	// is released (then it is cleared).
	onUnlock func()
	// onCurrent, when set, is given each Current's context.
	onCurrent func(ctx context.Context)
}

func (h *fakeHost) Lock(string) func() {
	h.mu.Lock()
	onLock := h.onLock
	h.mu.Unlock()
	if onLock != nil {
		onLock()
	}
	h.locks.Lock()
	return func() {
		h.locks.Unlock()
		h.mu.Lock()
		after := h.onUnlock
		h.onUnlock = nil
		h.mu.Unlock()
		if after != nil {
			after()
		}
	}
}
func (h *fakeHost) Current(ctx context.Context, inc gatecred.Incarnation) (*Current, error) {
	h.mu.Lock()
	onCurrent := h.onCurrent
	h.mu.Unlock()
	if onCurrent != nil {
		onCurrent(ctx)
	}
	h.mu.Lock()
	defer h.mu.Unlock()
	if h.curFails > 0 {
		h.curFails--
		return nil, h.curErr
	}
	if h.cur == nil || !Inc(h.cur.Shed).Same(inc) {
		return nil, nil
	}
	cp := *h.cur
	return &cp, nil
}
func (h *fakeHost) Push(ctx context.Context, sh *config.Shed) error {
	h.mu.Lock()
	before := h.beforeAttach
	h.mu.Unlock()
	if before != nil {
		before()
	}
	g := h.m.Attach(sh)
	h.mu.Lock()
	block, pushing := h.block, h.pushing
	h.mu.Unlock()
	if block != nil {
		if pushing != nil {
			pushing <- struct{}{}
		}
		<-block
	}
	h.mu.Lock()
	defer h.mu.Unlock()
	h.pushes++
	h.ctxErrs = append(h.ctxErrs, ctx.Err())
	if h.pushFailN > 0 {
		h.pushFailN--
		return h.pushFailErr
	}
	if h.pushErr != nil {
		return h.pushErr
	}
	h.last = g
	// As the backends do once the gate acknowledged the state.
	h.m.Pushed(sh, g)
	return nil
}
func (h *fakeHost) Close(context.Context, *config.Shed) error {
	h.mu.Lock()
	defer h.mu.Unlock()
	h.closes++
	return h.closeErr
}
func (h *fakeHost) counts() (pushes, closes int) {
	h.mu.Lock()
	defer h.mu.Unlock()
	return h.pushes, h.closes
}

// fakeRequester records requests and answers them as told.
type fakeRequester struct {
	mu     sync.Mutex
	reqs   []gatecred.ValuesRequest
	values []gatecred.Value
	fail   bool
	hold   bool
	// failN fails that many requests first.
	failN int
	// beforeSend, when set, runs before the request's final dispatch (as
	// the real requester's wait for a slot), which asks its Live.
	beforeSend func()
	// sent counts the requests that passed their final dispatch.
	sent int
	// periodic is Periodic's answer.
	periodic bool
}

func (r *fakeRequester) Periodic(string, string) bool {
	r.mu.Lock()
	defer r.mu.Unlock()
	return r.periodic
}

func (r *fakeRequester) RequestValues(ctx context.Context, req gatecred.ValuesRequest) error {
	r.mu.Lock()
	r.reqs = append(r.reqs, req)
	fail, hold, values, before := r.fail, r.hold, r.values, r.beforeSend
	if r.failN > 0 {
		r.failN--
		fail = true
	}
	r.mu.Unlock()
	if before != nil {
		before()
	}
	if req.Live != nil && !req.Live() {
		return fmt.Errorf("not sent: %w", gatecred.ErrStale)
	}
	r.mu.Lock()
	r.sent++
	r.mu.Unlock()
	if fail {
		return errors.New("source offline")
	}
	if hold {
		return nil
	}
	return req.Apply(ctx, values, nil, nil)
}

func (r *fakeRequester) reasons() []string {
	r.mu.Lock()
	defer r.mu.Unlock()
	var out []string
	for _, q := range r.reqs {
		out = append(out, q.Reason)
	}
	return out
}

func testCfg() *config.ServerConfig {
	return &config.ServerConfig{Network: &config.NetworkConfig{RuleSets: map[string]config.RuleSetConfig{
		"apis":  {Allow: []config.RuleEntryConfig{{Host: "api.example.test"}, {Host: "model.example.test"}}},
		"paths": {Allow: []config.RuleEntryConfig{{Host: "docs.example.test", Paths: []string{"/v1/*"}}}},
	}}}
}

type env struct {
	t     *testing.T
	root  string
	host  *fakeHost
	agent *fakeRunner
	req   *fakeRequester
	m     *Manager
	sh    *config.Shed
	org   string
	pres  bool
	// known: the account service's list is trusted (Presence's known).
	known bool
	logs  *strings.Builder
	logMu *sync.Mutex
}

func newEnv(t *testing.T, profile string, rules ...string) *env {
	t.Helper()
	e := &env{t: t, root: t.TempDir(), org: delivery.OriginLocal, pres: true, known: true, logs: &strings.Builder{}}
	e.sh = &config.Shed{Name: "box", CreatedAt: t0, User: "alice", NetworkProfile: profile, NetworkRules: rules,
		Status: config.StatusRunning, IPAddress: "172.30.0.5"}
	if err := os.MkdirAll(filepath.Join(e.root, "box"), 0o700); err != nil {
		t.Fatal(err)
	}
	e.restartServer()
	return e
}

// restartServer is a new server process over the same files: a new store
// and manager, the values unknown.
func (e *env) restartServer() {
	store := gatecred.NewStore(func(name string) string { return filepath.Join(e.root, name) })
	e.agent = &fakeRunner{}
	e.host = &fakeHost{cur: &Current{Shed: e.sh, ID: "id1", Origin: delivery.OriginLocal, Agent: e.agent}}
	if e.logMu == nil {
		e.logMu = &sync.Mutex{}
	}
	mu := e.logMu
	cfg := testCfg()
	e.m = New(store, cfg, netrules.Static(cfg), e.host, func(f string, a ...any) {
		mu.Lock()
		fmt.Fprintf(e.logs, f+"\n", a...)
		mu.Unlock()
	})
	e.host.m = e.m
	// No retries unless a test sets them; close retries at once.
	e.m.retry = nil
	e.m.closeRetry = []time.Duration{time.Millisecond, time.Millisecond}
	e.req = &fakeRequester{}
	e.m.SetRequester(e.req)
	e.m.SetOrigin(func(string) string { return e.org })
	e.m.SetPresence(func(string) (bool, bool) { return e.pres, e.known })
}

func (e *env) replace(names ...string) {
	e.t.Helper()
	var metas []gatecred.Meta
	for _, n := range names {
		host := n + ".example.test"
		if n == "github" {
			host = "api.example.test"
		}
		metas = append(metas, gatecred.Meta{Name: n, Placeholder: "shedgate_" + (n + strings.Repeat("a", 32))[:32],
			Rules: []policy.CredentialRule{{Host: host, Header: "Authorization", Scheme: policy.SchemeBearer}}})
	}
	if err := e.m.Store().Replace(Inc(e.sh), gatecred.Owner{User: "alice", Origin: delivery.OriginLocal}, "", metas); err != nil {
		e.t.Fatal(err)
	}
}

// boot is the shed's boot now (as a backend reads it under the start's
// lock for AfterStart).
func (e *env) boot() uint64 { return e.m.Store().BootOf(Inc(e.sh)) }

func (e *env) cur() *Current {
	c, _ := e.host.Current(context.Background(), Inc(e.sh))
	return c
}

func (e *env) files() []string {
	ents, _ := os.ReadDir(filepath.Join(e.root, "box"))
	var out []string
	for _, x := range ents {
		out = append(out, x.Name())
	}
	return out
}

func lineState(lines []config.ShedGateCredential, name string) string {
	for _, l := range lines {
		if l.Name == name {
			if l.Reason != "" {
				return l.State + "/" + l.Reason
			}
			return l.State
		}
	}
	return ""
}

// An open shed: no CA, no install, no request, no push member, no file.
func TestOpenShedDoesNoNewWork(t *testing.T) {
	e := newEnv(t, config.NetworkProfileOpen)
	if err := e.m.Prepare(e.sh, true); err != nil {
		t.Fatal(err)
	}
	if err := e.m.PrepareGuest(context.Background(), e.cur()); err != nil {
		t.Fatal(err)
	}
	e.m.AfterStart(context.Background(), Inc(e.sh), e.boot())
	e.m.Wait()
	if g := e.m.Attach(e.sh); g != nil {
		t.Fatalf("an open shed's push carries %+v", g)
	}
	if err := e.m.EnsureTermination(context.Background(), e.cur(), false); err != nil {
		t.Fatal(err)
	}
	if e.agent.count() != 0 || len(e.req.reasons()) != 0 || e.host.pushes != 0 || len(e.files()) != 0 {
		t.Fatalf("installs %d requests %v pushes %d files %v", e.agent.count(), e.req.reasons(), e.host.pushes, e.files())
	}
}

// A gated shed whose rule sets do not terminate gets no CA either.
func TestGatedNonTerminatingHasNoCA(t *testing.T) {
	e := newEnv(t, config.NetworkProfileGated, "apis")
	if err := e.m.Prepare(e.sh, true); err != nil {
		t.Fatal(err)
	}
	if err := e.m.PrepareGuest(context.Background(), e.cur()); err != nil {
		t.Fatal(err)
	}
	if e.m.Attach(e.sh) != nil || e.agent.count() != 0 {
		t.Fatal("a non-terminating shed got a CA or an install")
	}
	if _, _, ok := e.m.Store().CA(Inc(e.sh)); ok {
		t.Fatal("CA made")
	}
}

// Rule sets alone terminate: the CA is made for the first push and
// installed after the agent is up; an install failure fails the create.
func TestRulesTerminationAtCreate(t *testing.T) {
	e := newEnv(t, config.NetworkProfileGated, "paths")
	if err := e.m.Prepare(e.sh, true); err != nil {
		t.Fatal(err)
	}
	g := e.m.Attach(e.sh)
	if g == nil || g.CA == nil || g.Credentials != nil || g.Values != nil {
		t.Fatalf("push carries %+v", g)
	}
	if err := e.m.PrepareGuest(context.Background(), e.cur()); err != nil {
		t.Fatal(err)
	}
	if e.agent.count() != 1 || !strings.Contains(e.agent.certs[0], "BEGIN CERTIFICATE") {
		t.Fatalf("install %d", e.agent.count())
	}
	// Installed once per boot.
	if err := e.m.PrepareGuest(context.Background(), e.cur()); err != nil || e.agent.count() != 1 {
		t.Fatalf("second install: %v %d", err, e.agent.count())
	}
	// Another boot whose install fails: the create fails.
	e.m.Store().Drop(Inc(e.sh))
	e.agent.fail = true
	err := e.m.PrepareGuest(context.Background(), e.cur())
	if !errors.Is(err, gatecred.ErrInstall) {
		t.Fatalf("install failure: %v", err)
	}
}

// Gate credentials at delivery (the stage-1 seam), then a start's request,
// its answer and the pushes that carry it.
func TestCredentialLifecycle(t *testing.T) {
	e := newEnv(t, config.NetworkProfileGated, "apis")
	ctx := context.Background()
	if err := e.m.Prepare(e.sh, true); err != nil {
		t.Fatal(err)
	}
	e.replace("github", "model")
	if err := e.m.EnsureTermination(ctx, e.cur(), false); err != nil {
		t.Fatal(err)
	}
	if e.host.pushes != 1 || e.agent.count() != 1 {
		t.Fatalf("pushes %d installs %d", e.host.pushes, e.agent.count())
	}
	// At create the values are known: none were loaded, so the push
	// carries an empty set, never keep (A6).
	g := e.m.Attach(e.sh)
	if g == nil || len(g.Credentials) != 2 || g.Values == nil || g.Values.Keep || len(g.Values.Values) != 0 || g.CA == nil {
		t.Fatalf("after delivery the push carries %+v", g)
	}
	if got := lineState(e.m.Lines(e.sh), "github"); got != config.GateCredentialMissing {
		t.Fatalf("github %q", got)
	}

	// A start: values dropped, CA installed, a start request whose answer
	// is pushed.
	e.req.values = []gatecred.Value{{Name: "github", Value: sentinel}}
	if err := e.m.Prepare(e.sh, false); err != nil {
		t.Fatal(err)
	}
	e.m.AfterStart(ctx, Inc(e.sh), e.boot())
	e.m.Wait()
	if got := e.req.reasons(); !slices.Equal(got, []string{gatecred.ReasonStart}) {
		t.Fatalf("requests %v", got)
	}
	if e.agent.count() != 2 {
		t.Fatalf("installs %d", e.agent.count())
	}
	g = e.m.Attach(e.sh)
	if g.Values == nil || g.Values.Keep || len(g.Values.Values) != 1 || string(g.Values.Values[0].Value) != sentinel {
		t.Fatalf("the answer is not carried: %+v", g.Values)
	}
	lines := e.m.Lines(e.sh)
	if lineState(lines, "github") != config.GateCredentialHeld || lineState(lines, "model") != config.GateCredentialMissing {
		t.Fatalf("lines %+v", lines)
	}
	// Nothing printed, on disk or in a line carries the value.
	if strings.Contains(fmt.Sprintf("%v %+v", g, lines), sentinel) || strings.Contains(e.logText(), sentinel) {
		t.Fatal("a value printed")
	}
	for _, f := range e.files() {
		b, _ := os.ReadFile(filepath.Join(e.root, "box", f))
		if strings.Contains(string(b), sentinel) {
			t.Fatalf("a value in %s", f)
		}
	}

	// The gate restarted while the server lives: the supervisor's replay
	// carries the set (loaded), not keep.
	if g := e.m.Attach(e.sh); g.Values.Keep {
		t.Fatal("a replay while loaded asks to keep")
	}

	// The server restarted while the gate lives: keep, and the gate
	// reports it holds github and model: no refresh.
	e.restartServer()
	g = e.m.Attach(e.sh)
	if !g.Values.Keep {
		t.Fatal("after a server restart the push does not ask to keep")
	}
	e.m.Held(e.sh, []string{"github", "model"})
	e.m.Wait()
	if len(e.req.reasons()) != 0 {
		t.Fatalf("a refresh while the gate holds everything: %v", e.req.reasons())
	}
	if lineState(e.m.Lines(e.sh), "github") != config.GateCredentialHeld {
		t.Fatal("held not reported from the gate's status")
	}

	// Both restarted: the gate holds nothing; one refresh, answered.
	e.restartServer()
	e.req.values = []gatecred.Value{{Name: "github", Value: sentinel}, {Name: "model", Value: sentinel}}
	e.m.Held(e.sh, nil)
	e.m.Held(e.sh, nil)
	e.m.Wait()
	if got := e.req.reasons(); !slices.Equal(got, []string{gatecred.ReasonRefresh}) {
		t.Fatalf("requests %v", got)
	}
	if loaded, v := e.m.Store().Values(Inc(e.sh)); !loaded || len(v) != 2 {
		t.Fatalf("values %v %v", loaded, v)
	}

	// A stop drops them (§3.4): known to be none, never keep.
	e.m.Drop(Inc(e.sh))
	if loaded, v := e.m.Store().Values(Inc(e.sh)); !loaded || len(v) != 0 {
		t.Fatalf("after a stop: loaded %v values %d", loaded, len(v))
	}
}

// After a stop (and a reset, which runs on a stopped shed: A6), the next
// boot's first push carries an empty set, never keep; network show says
// missing until the start request's answer lands, which is then pushed;
// the install runs again.
func TestBootAfterStopNeverKeeps(t *testing.T) {
	for _, reset := range []bool{false, true} {
		t.Run(fmt.Sprintf("reset=%v", reset), func(t *testing.T) {
			e := newEnv(t, config.NetworkProfileGated, "apis", "paths")
			ctx := context.Background()
			if err := e.m.Prepare(e.sh, true); err != nil {
				t.Fatal(err)
			}
			e.replace("github")
			b := e.m.Store().Begin(Inc(e.sh))
			e.m.Store().Load(Inc(e.sh), b, []gatecred.Value{{Name: "github", Value: sentinel}})
			if err := e.m.PrepareGuest(ctx, e.cur()); err != nil {
				t.Fatal(err)
			}
			installs := e.agent.count()
			// Stop.
			e.m.Drop(Inc(e.sh))
			if reset {
				e.host.cur.ResetGen++
			}
			// Start: the answer is held back until the first push is seen.
			e.req.hold = true
			if err := e.m.Prepare(e.sh, false); err != nil {
				t.Fatal(err)
			}
			g := e.m.Attach(e.sh)
			if g == nil || g.Values == nil || g.Values.Keep || len(g.Values.Values) != 0 {
				t.Fatalf("the boot's first push carries %+v", g.Values)
			}
			e.m.AfterStart(ctx, Inc(e.sh), e.boot())
			e.m.Wait()
			if got := lineState(e.m.Lines(e.sh), "github"); got != config.GateCredentialMissing {
				t.Fatalf("before the answer github is %q", got)
			}
			if e.agent.count() != installs+1 {
				t.Fatalf("the install did not run again: %d", e.agent.count())
			}
			if err := e.req.reqs[0].Apply(ctx, []gatecred.Value{{Name: "github", Value: sentinel}}, nil, nil); err != nil {
				t.Fatal(err)
			}
			if got := lineState(e.m.Lines(e.sh), "github"); got != config.GateCredentialHeld {
				t.Fatalf("after the answer github is %q", got)
			}
			if e.host.last == nil || e.host.last.Values == nil || len(e.host.last.Values.Values) != 1 {
				t.Fatalf("the answer was not pushed: %+v", e.host.last)
			}
		})
	}
}

// Plan 045 C3's order at create: Replace, Begin and Load, then
// EnsureTermination, whose push carries the loaded values (not keep, not
// an empty set).
func TestEnsureTerminationAfterLoadPushesValues(t *testing.T) {
	e := newEnv(t, config.NetworkProfileGated, "apis")
	ctx := context.Background()
	if err := e.m.Prepare(e.sh, true); err != nil {
		t.Fatal(err)
	}
	e.replace("github")
	seq := e.m.Store().Begin(Inc(e.sh))
	if !e.m.Store().Load(Inc(e.sh), seq, []gatecred.Value{{Name: "github", Value: sentinel}}) {
		t.Fatal("not loaded")
	}
	if p, _ := e.host.counts(); p != 0 {
		t.Fatal("Load pushed")
	}
	if err := e.m.EnsureTermination(ctx, e.cur(), false); err != nil {
		t.Fatal(err)
	}
	v := e.host.last.Values
	if v == nil || v.Keep || len(v.Values) != 1 || string(v.Values[0].Value) != sentinel {
		t.Fatalf("EnsureTermination pushed %+v", v)
	}
}

// A start whose source does not answer: missing (source offline); whose
// install fails: ca_not_installed, and the start is not refused. Each case
// on a fresh shed.
func TestStartFailures(t *testing.T) {
	for _, tc := range []struct {
		name         string
		rules        []string
		sourceFails  bool
		installFails bool
		want         string
	}{
		{"source offline", []string{"apis"}, true, false, config.GateCredentialMissing + "/" + config.GateCredentialReasonSourceOffline},
		{"install fails", []string{"apis", "paths"}, false, true, config.GateCredentialCANotInstalled},
	} {
		t.Run(tc.name, func(t *testing.T) {
			e := newEnv(t, config.NetworkProfileGated, tc.rules...)
			ctx := context.Background()
			e.replace("github")
			e.req.fail = tc.sourceFails
			e.agent.fail = tc.installFails
			if err := e.m.Prepare(e.sh, false); err != nil {
				t.Fatal(err)
			}
			e.m.AfterStart(ctx, Inc(e.sh), e.boot())
			e.m.Wait()
			if got := lineState(e.m.Lines(e.sh), "github"); got != tc.want {
				t.Fatalf("github %q, want %q", got, tc.want)
			}
		})
	}
}

// A request that gets no answer is retried after each wait while the shed
// runs and nothing newer was asked or applied; it stops at the last wait,
// at an answer, at a stop, and when the manager closes.
func TestFailedRequestRetried(t *testing.T) {
	short := []time.Duration{time.Millisecond, time.Millisecond, time.Millisecond}
	t.Run("bounded", func(t *testing.T) {
		e := newEnv(t, config.NetworkProfileGated, "apis")
		e.m.retry = short
		e.replace("github")
		e.req.fail = true
		e.m.Prepare(e.sh, false)
		e.m.AfterStart(context.Background(), Inc(e.sh), e.boot())
		e.m.Wait()
		if got := e.req.reasons(); len(got) != 1+len(short) || got[len(got)-1] != gatecred.ReasonStart {
			t.Fatalf("requests %v", got)
		}
	})
	t.Run("answered on a retry", func(t *testing.T) {
		e := newEnv(t, config.NetworkProfileGated, "apis")
		e.m.retry = short
		e.replace("github")
		e.req.failN = 1
		e.req.values = []gatecred.Value{{Name: "github", Value: sentinel}}
		e.m.Prepare(e.sh, false)
		e.m.AfterStart(context.Background(), Inc(e.sh), e.boot())
		e.m.Wait()
		if got := e.req.reasons(); len(got) != 2 {
			t.Fatalf("requests %v", got)
		}
		if lineState(e.m.Lines(e.sh), "github") != config.GateCredentialHeld {
			t.Fatal("not held after the retry's answer")
		}
	})
	t.Run("stopped meanwhile", func(t *testing.T) {
		e := newEnv(t, config.NetworkProfileGated, "apis")
		e.m.retry = []time.Duration{50 * time.Millisecond}
		e.replace("github")
		e.req.fail = true
		e.m.Prepare(e.sh, false)
		e.m.AfterStart(context.Background(), Inc(e.sh), e.boot())
		for deadline := time.Now().Add(10 * time.Second); len(e.req.reasons()) == 0; {
			if time.Now().After(deadline) {
				t.Fatal("no request")
			}
			time.Sleep(time.Millisecond)
		}
		e.m.Drop(Inc(e.sh))
		e.m.Wait()
		if got := e.req.reasons(); len(got) > 1 {
			t.Fatalf("retried after a stop: %v", got)
		}
	})
	t.Run("server stopping", func(t *testing.T) {
		e := newEnv(t, config.NetworkProfileGated, "apis")
		e.m.retry = []time.Duration{time.Hour}
		e.replace("github")
		e.req.fail = true
		e.m.Prepare(e.sh, false)
		e.m.AfterStart(context.Background(), Inc(e.sh), e.boot())
		for deadline := time.Now().Add(10 * time.Second); len(e.req.reasons()) == 0; {
			if time.Now().After(deadline) {
				t.Fatal("no request")
			}
			time.Sleep(time.Millisecond)
		}
		e.m.Close()
		done := make(chan struct{})
		go func() { e.m.Wait(); close(done) }()
		select {
		case <-done:
		case <-time.After(10 * time.Second):
			t.Fatal("a retry outlived the manager's close")
		}
		if got := e.req.reasons(); len(got) != 1 {
			t.Fatalf("requests %v", got)
		}
	})
}

// A stale answer (an older request, a reset since, another incarnation) is
// not applied.
func TestStaleAnswers(t *testing.T) {
	e := newEnv(t, config.NetworkProfileGated, "apis")
	ctx := context.Background()
	e.replace("github")
	e.req.hold = true
	e.m.Prepare(e.sh, false)
	e.m.AfterStart(ctx, Inc(e.sh), e.boot())
	e.m.Wait()
	first := e.req.reqs[0]
	e.m.Held(e.sh, nil) // asked already: nothing
	e.m.Wait()
	if len(e.req.reqs) != 1 {
		t.Fatalf("requests %d", len(e.req.reqs))
	}
	// A reset since the request.
	e.host.cur.ResetGen++
	if err := first.Apply(ctx, []gatecred.Value{{Name: "github", Value: sentinel}}, nil, nil); !errors.Is(err, gatecred.ErrStale) {
		t.Fatalf("across a reset: %v", err)
	}
	e.host.cur.ResetGen--
	// A stop since the request.
	e.m.Drop(Inc(e.sh))
	if err := first.Apply(ctx, []gatecred.Value{{Name: "github", Value: sentinel}}, nil, nil); !errors.Is(err, gatecred.ErrStale) {
		t.Fatalf("across a stop: %v", err)
	}
	// Another incarnation now.
	e.host.cur = &Current{Shed: &config.Shed{Name: "box", CreatedAt: t0.Add(time.Hour), User: "alice", NetworkProfile: config.NetworkProfileGated}, ID: "id2"}
	if err := first.Apply(ctx, nil, nil, nil); !errors.Is(err, gatecred.ErrStale) {
		t.Fatalf("another incarnation: %v", err)
	}
}

// An owner change: the push that found it carries none of the credentials,
// and they and their values are cleared under the shed's lock (the check
// made again on its current record, branch re-review G2): another user,
// the user's origin changed, an account-service user no longer on the
// list.
func TestOwnerChangeClears(t *testing.T) {
	for _, tc := range []struct {
		name   string
		change func(e *env)
	}{
		{"assigned", func(e *env) { e.sh.User = "bob" }},
		{"origin changed", func(e *env) { e.org = delivery.OriginDirectory }},
		{"service client", func(e *env) { e.sh.Owner = "ci" }},
	} {
		t.Run(tc.name, func(t *testing.T) {
			e := newEnv(t, config.NetworkProfileGated, "apis")
			e.replace("github")
			b := e.m.Store().Begin(Inc(e.sh))
			e.m.Store().Load(Inc(e.sh), b, []gatecred.Value{{Name: "github", Value: sentinel}})
			tc.change(e)
			if g := e.m.Attach(e.sh); g != nil && (len(g.Credentials) != 0 || g.Values != nil) {
				t.Fatalf("after %s the push carries %+v", tc.name, g)
			}
			e.m.Wait()
			if _, m, _ := e.m.Store().Credentials(Inc(e.sh)); len(m) != 0 {
				t.Fatal("metadata kept")
			}
			if loaded, v := e.m.Store().Values(Inc(e.sh)); !loaded || len(v) != 0 {
				t.Fatalf("values kept: loaded %v, %d values", loaded, len(v))
			}
			if _, closes := e.host.counts(); closes != 0 {
				t.Fatal("closed although the push went through")
			}
			// The push after the clear carries nothing of them (no member:
			// the gate drops the shed's values).
			if p, _ := e.host.counts(); p == 0 || e.host.last != nil {
				t.Fatalf("pushes %d, the last carries %+v", p, e.host.last)
			}
		})
	}
	t.Run("removed from the list", func(t *testing.T) {
		e := newEnv(t, config.NetworkProfileGated, "apis")
		e.org = delivery.OriginDirectory
		if err := e.m.Store().Replace(Inc(e.sh), gatecred.Owner{User: "alice", Origin: delivery.OriginDirectory}, "", []gatecred.Meta{{
			Name: "github", Placeholder: "shedgate_" + strings.Repeat("b", 32),
			Rules: []policy.CredentialRule{{Host: "api.example.test", Header: "Authorization", Scheme: policy.SchemeBearer}}}}); err != nil {
			t.Fatal(err)
		}
		if g := e.m.Attach(e.sh); g == nil || len(g.Credentials) != 1 {
			t.Fatal("a listed user's credentials dropped")
		}
		e.pres = false
		if g := e.m.Attach(e.sh); g != nil && len(g.Credentials) != 0 {
			t.Fatal("a removed user's credentials pushed")
		}
		e.m.Wait()
		if loaded, v := e.m.Store().Values(Inc(e.sh)); !loaded || len(v) != 0 {
			t.Fatal("values kept")
		}
	})
}

// Plan 045 P13 fails closed: an owner change whose push the gate does not
// take closes the shed at its gate, and assign's ClearOwner returns the
// error; when the close fails too, the error says so.
func TestOwnerChangeFailsClosed(t *testing.T) {
	ctx := context.Background()
	setup := func(t *testing.T) *env {
		e := newEnv(t, config.NetworkProfileGated, "apis")
		e.replace("github")
		b := e.m.Store().Begin(Inc(e.sh))
		e.m.Store().Load(Inc(e.sh), b, []gatecred.Value{{Name: "github", Value: sentinel}})
		e.host.pushErr = errors.New("state too large")
		return e
	}
	t.Run("assign", func(t *testing.T) {
		e := setup(t)
		err := e.m.ClearOwner(ctx, e.sh)
		if err == nil || !strings.Contains(err.Error(), "closed at its gate") {
			t.Fatalf("ClearOwner: %v", err)
		}
		if _, closes := e.host.counts(); closes != 1 {
			t.Fatalf("closes %d", closes)
		}
		if loaded, v := e.m.Store().Values(Inc(e.sh)); !loaded || len(v) != 0 {
			t.Fatal("values kept")
		}
	})
	t.Run("assign, close fails", func(t *testing.T) {
		e := setup(t)
		e.host.closeErr = errors.New("helper gone silent")
		err := e.m.ClearOwner(ctx, e.sh)
		if err == nil || !strings.Contains(err.Error(), "could not be closed") {
			t.Fatalf("ClearOwner: %v", err)
		}
	})
	t.Run("assign, push taken", func(t *testing.T) {
		e := setup(t)
		e.host.pushErr = nil
		if err := e.m.ClearOwner(ctx, e.sh); err != nil {
			t.Fatal(err)
		}
		if p, c := e.host.counts(); p != 1 || c != 0 {
			t.Fatalf("pushes %d closes %d", p, c)
		}
	})
	t.Run("stopped shed", func(t *testing.T) {
		e := setup(t)
		e.sh.Status = config.StatusStopped
		if err := e.m.ClearOwner(ctx, e.sh); err != nil {
			t.Fatal(err)
		}
		if p, c := e.host.counts(); p != 0 || c != 0 {
			t.Fatalf("pushes %d closes %d", p, c)
		}
	})
	for _, tc := range []struct {
		name   string
		change func(e *env)
	}{
		{"found at a push: origin changed", func(e *env) { e.org = delivery.OriginDirectory }},
		{"found at a push: removed from the list", func(e *env) {
			e.pres = false
			e.org = delivery.OriginDirectory
			e.host.cur.Origin = delivery.OriginDirectory
		}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			e := setup(t)
			if tc.name == "found at a push: removed from the list" {
				if err := e.m.Store().Replace(Inc(e.sh), gatecred.Owner{User: "alice", Origin: delivery.OriginDirectory}, "", []gatecred.Meta{{
					Name: "github", Placeholder: "shedgate_" + strings.Repeat("b", 32),
					Rules: []policy.CredentialRule{{Host: "api.example.test", Header: "Authorization", Scheme: policy.SchemeBearer}}}}); err != nil {
					t.Fatal(err)
				}
			}
			tc.change(e)
			// The push that finds the change fails.
			if err := e.host.Push(ctx, e.sh); err == nil {
				t.Fatal("push did not fail")
			}
			e.m.Wait()
			if _, closes := e.host.counts(); closes != 1 {
				t.Fatalf("closes %d", closes)
			}
			if !strings.Contains(e.logText(), "closed at its gate") {
				t.Fatalf("no error logged: %s", e.logText())
			}
		})
	}
}

// A credential whose hosts the rule sets do not allow; one on an open
// shed.
func TestLineStates(t *testing.T) {
	e := newEnv(t, config.NetworkProfileGated, "paths")
	e.replace("github")
	e.m.Store().EnsureCA(Inc(e.sh))
	if got := lineState(e.m.Lines(e.sh), "github"); got != config.GateCredentialHostNotAllowed {
		t.Fatalf("github %q", got)
	}
	e.sh.NetworkProfile = config.NetworkProfileOpen
	if got := lineState(e.m.Lines(e.sh), "github"); got != config.GateCredentialPlaceholderOnly {
		t.Fatalf("github %q", got)
	}
	if l := e.m.Lines(e.sh); len(l[0].NotAllowed) != 0 {
		t.Fatalf("an open shed's line names hosts not allowed: %v", l[0].NotAllowed)
	}
}

// A3's shape: one credential on five hosts, two of them allowed. Its line
// has its own state (missing here) and names each host not allowed; with
// none allowed, host_not_allowed names them all.
func TestLineStatesMixedHosts(t *testing.T) {
	e := newEnv(t, config.NetworkProfileGated, "apis")
	bearer := func(h string) policy.CredentialRule {
		return policy.CredentialRule{Host: h, Header: "Authorization", Scheme: policy.SchemeBearer}
	}
	metas := []gatecred.Meta{{Name: "github", Placeholder: "shedgate_" + strings.Repeat("d", 32), Rules: []policy.CredentialRule{
		bearer("api.example.test"), bearer("model.example.test"), bearer("codeload.example.test"),
		bearer("uploads.example.test"), bearer("gist.example.test")}},
		{Name: "other", Placeholder: "shedgate_" + strings.Repeat("e", 32), Rules: []policy.CredentialRule{bearer("elsewhere.example.test")}}}
	if err := e.m.Store().Replace(Inc(e.sh), gatecred.Owner{User: "alice", Origin: delivery.OriginLocal}, "", metas); err != nil {
		t.Fatal(err)
	}
	e.m.Store().Drop(Inc(e.sh))
	if _, err := e.m.Store().EnsureCA(Inc(e.sh)); err != nil {
		t.Fatal(err)
	}
	lines := e.m.Lines(e.sh)
	if lineState(lines, "github") != config.GateCredentialMissing {
		t.Fatalf("github %+v", lines[0])
	}
	if want := []string{"codeload.example.test", "uploads.example.test", "gist.example.test"}; !slices.Equal(lines[0].NotAllowed, want) {
		t.Fatalf("not allowed %v, want %v", lines[0].NotAllowed, want)
	}
	if lineState(lines, "other") != config.GateCredentialHostNotAllowed || !slices.Equal(lines[1].NotAllowed, []string{"elsewhere.example.test"}) {
		t.Fatalf("other %+v", lines[1])
	}
}

// Two sheds on one manager keep their own credentials and values (P3).
func TestTwoShedsKeepTheirOwn(t *testing.T) {
	e := newEnv(t, config.NetworkProfileGated, "apis")
	e.replace("github")
	other := &config.Shed{Name: "other", CreatedAt: t0, User: "alice", NetworkProfile: config.NetworkProfileGated, NetworkRules: []string{"apis"}}
	if err := os.MkdirAll(filepath.Join(e.root, "other"), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := e.m.Store().Replace(Inc(other), gatecred.Owner{User: "alice", Origin: delivery.OriginLocal}, "", []gatecred.Meta{{
		Name: "model", Placeholder: "shedgate_" + strings.Repeat("c", 32),
		Rules: []policy.CredentialRule{{Host: "model.example.test", Header: "Authorization", Scheme: policy.SchemeBearer}}}}); err != nil {
		t.Fatal(err)
	}
	a, b := e.m.Attach(e.sh), e.m.Attach(other)
	if a.Credentials[0].Name != "github" || b.Credentials[0].Name != "model" {
		t.Fatalf("crossed: %+v %+v", a.Credentials, b.Credentials)
	}
}

// Plan 045 A4 (C2 final F1): a manager with no origin function yet (a
// push before shed-server wired it) pushes no gate credentials and clears
// nothing; once it is set, they are pushed again.
func TestUnsetOriginFailsClosed(t *testing.T) {
	e := newEnv(t, config.NetworkProfileGated, "apis")
	e.replace("github")
	store := gatecred.NewStore(func(name string) string { return filepath.Join(e.root, name) })
	cfg := testCfg()
	m := New(store, cfg, netrules.Static(cfg), e.host, func(f string, a ...any) { fmt.Fprintf(e.logs, f+"\n", a...) })
	e.host.m = m
	if g := m.Attach(e.sh); g != nil && (len(g.Credentials) != 0 || g.Values != nil) {
		t.Fatalf("with no origin function the push carries %+v", g)
	}
	if _, metas, _ := store.Credentials(Inc(e.sh)); len(metas) != 1 {
		t.Fatal("the metadata was cleared with no origin function")
	}
	if !strings.Contains(e.logText(), "no origin or presence function") {
		t.Fatalf("not logged: %s", e.logText())
	}
	m.SetOrigin(func(string) string { return delivery.OriginLocal })
	if g := m.Attach(e.sh); g == nil || len(g.Credentials) != 1 || g.Values == nil || !g.Values.Keep {
		t.Fatalf("with the origin set the push carries %+v", g)
	}
	m.Wait()
}

// C2 final F1: after a server restart, the first push checks the owner
// with the origin as configured now: a local user's credentials, for a
// name now the account service's, are cleared and no keep is sent; an
// account-service user's, still listed, are kept and keep is sent.
func TestOwnerCheckedAtTheFirstPushAfterARestart(t *testing.T) {
	t.Run("local user now from the account service", func(t *testing.T) {
		e := newEnv(t, config.NetworkProfileGated, "apis")
		e.replace("github")
		e.restartServer()
		e.org = delivery.OriginDirectory
		if g := e.m.Attach(e.sh); g != nil && (len(g.Credentials) != 0 || g.Values != nil) {
			t.Fatalf("the first push carries %+v", g)
		}
		e.m.Wait()
		if _, metas, _ := e.m.Store().Credentials(Inc(e.sh)); len(metas) != 0 {
			t.Fatal("metadata kept")
		}
	})
	t.Run("account-service user still listed", func(t *testing.T) {
		e := newEnv(t, config.NetworkProfileGated, "apis")
		e.org = delivery.OriginDirectory
		e.host.cur.Origin = delivery.OriginDirectory
		if err := e.m.Store().Replace(Inc(e.sh), gatecred.Owner{User: "alice", Origin: delivery.OriginDirectory}, "", []gatecred.Meta{{
			Name: "github", Placeholder: "shedgate_" + strings.Repeat("b", 32),
			Rules: []policy.CredentialRule{{Host: "api.example.test", Header: "Authorization", Scheme: policy.SchemeBearer}}}}); err != nil {
			t.Fatal(err)
		}
		e.restartServer()
		e.org = delivery.OriginDirectory
		g := e.m.Attach(e.sh)
		if g == nil || len(g.Credentials) != 1 || g.Values == nil || !g.Values.Keep {
			t.Fatalf("the first push carries %+v", g)
		}
		if _, metas, _ := e.m.Store().Credentials(Inc(e.sh)); len(metas) != 1 {
			t.Fatal("an account-service user's metadata was cleared at a restart")
		}
	})
}

// C2 final F4: the implicit user (no name) owns gate credentials exactly
// on a server with no user list and no account service; elsewhere a shed
// with no user is unassigned and its credentials are cleared.
func TestImplicitUser(t *testing.T) {
	for _, tc := range []struct {
		name string
		cfg  func(c *config.ServerConfig)
		keep bool
	}{
		{"no user list", func(*config.ServerConfig) {}, true},
		{"a user list", func(c *config.ServerConfig) {
			c.Auth = &config.AuthConfig{Users: map[string]config.UserConfig{"alice": {}}}
		}, false},
		{"an account service", func(c *config.ServerConfig) {
			c.Auth = &config.AuthConfig{Directory: &config.DirectoryConfig{URL: "https://accounts.example.test"}}
		}, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			e := newEnv(t, config.NetworkProfileGated, "apis")
			tc.cfg(e.m.cfg)
			e.sh.User = ""
			if err := e.m.Store().Replace(Inc(e.sh), gatecred.Owner{Origin: delivery.OriginLocal}, "", []gatecred.Meta{{
				Name: "github", Placeholder: "shedgate_" + strings.Repeat("c", 32),
				Rules: []policy.CredentialRule{{Host: "api.example.test", Header: "Authorization", Scheme: policy.SchemeBearer}}}}); err != nil {
				t.Fatal(err)
			}
			b := e.m.Store().Begin(Inc(e.sh))
			e.m.Store().Load(Inc(e.sh), b, []gatecred.Value{{Name: "github", Value: sentinel}})
			g := e.m.Attach(e.sh)
			kept := g != nil && len(g.Credentials) == 1 && g.Values != nil && len(g.Values.Values) == 1
			if kept != tc.keep {
				t.Fatalf("kept %v, want %v (%+v)", kept, tc.keep, g)
			}
			e.m.Wait()
		})
	}
	// Round 3 item 10: with no config the server's kind cannot be told:
	// no implicit user (fail closed).
	if (&Manager{}).implicitUser() {
		t.Error("a manager with no config has the implicit user")
	}
}

// C2 final F2: closeLater whose read of the shed's record fails retries,
// logging each failure; one that keeps failing closes the shed at its
// gate from the record the clear was found with.
func TestCloseLaterRecordUnreadable(t *testing.T) {
	for _, tc := range []struct {
		name   string
		fails  int
		closes int
	}{
		{"read again", 1, 0},
		{"never readable", 100, 1},
	} {
		t.Run(tc.name, func(t *testing.T) {
			e := newEnv(t, config.NetworkProfileGated, "apis")
			e.replace("github")
			e.host.mu.Lock()
			e.host.curErr, e.host.curFails = errors.New("EIO"), tc.fails
			e.host.mu.Unlock()
			e.sh.User = "bob" // an owner change found at a push
			if g := e.m.Attach(e.sh); g != nil && len(g.Credentials) != 0 {
				t.Fatal("pushed after an owner change")
			}
			e.m.Wait()
			if _, closes := e.host.counts(); closes != tc.closes {
				t.Fatalf("closes %d, want %d", closes, tc.closes)
			}
			if !strings.Contains(e.logText(), "cannot be read") {
				t.Fatalf("the failed read was not logged: %s", e.logText())
			}
			if tc.closes == 0 {
				if p, _ := e.host.counts(); p == 0 {
					t.Fatal("no push once the record read")
				}
			}
		})
	}
}

// C2 final F5: a retry is checked again under the shed's lock: once a
// newer request was made (a delivery) while it waited, it is not sent.
func TestRetryNotSentAfterANewerRequest(t *testing.T) {
	e := newEnv(t, config.NetworkProfileGated, "apis")
	e.m.retry = []time.Duration{20 * time.Millisecond}
	e.replace("github")
	e.req.fail = true
	e.m.Prepare(e.sh, false)
	e.m.AfterStart(context.Background(), Inc(e.sh), e.boot())
	for deadline := time.Now().Add(10 * time.Second); len(e.req.reasons()) == 0; {
		if time.Now().After(deadline) {
			t.Fatal("no request")
		}
		time.Sleep(time.Millisecond)
	}
	// A delivery takes the lock, begins and loads (the timer may fire
	// meanwhile: the retry waits on the lock, then sees it is stale).
	unlock := e.host.Lock("box")
	time.Sleep(40 * time.Millisecond)
	seq := e.m.Store().Begin(Inc(e.sh))
	e.m.Store().Load(Inc(e.sh), seq, []gatecred.Value{{Name: "github", Value: sentinel}})
	unlock()
	e.m.Wait()
	if got := e.req.reasons(); len(got) != 1 {
		t.Fatalf("requests %v", got)
	}
}

// C2 final F5: Close cancels a request in flight and waits for it.
func TestCloseCancelsInFlight(t *testing.T) {
	e := newEnv(t, config.NetworkProfileGated, "apis")
	e.replace("github")
	started := make(chan struct{})
	e.m.SetRequester(blockingRequester{started: started})
	e.m.Prepare(e.sh, false)
	e.m.AfterStart(context.Background(), Inc(e.sh), e.boot())
	<-started
	done := make(chan struct{})
	go func() { e.m.Close(); close(done) }()
	select {
	case <-done:
	case <-time.After(10 * time.Second):
		t.Fatal("Close did not cancel the request in flight")
	}
}

type blockingRequester struct{ started chan struct{} }

func (blockingRequester) Periodic(string, string) bool { return false }

func (r blockingRequester) RequestValues(ctx context.Context, _ gatecred.ValuesRequest) error {
	close(r.started)
	<-ctx.Done()
	return ctx.Err()
}

// C2 final F6: an answer whose push fails is loaded but not reported
// held (missing, not_pushed), and the request stays due: it is retried,
// and the retry's answer, pushed, is held.
func TestFailedPushIsNotHeld(t *testing.T) {
	e := newEnv(t, config.NetworkProfileGated, "apis")
	e.m.retry = []time.Duration{time.Millisecond}
	e.replace("github")
	e.req.values = []gatecred.Value{{Name: "github", Value: sentinel}}
	e.host.mu.Lock()
	e.host.pushErr = errors.New("gate restarting")
	e.host.mu.Unlock()
	e.req.hold = true
	e.m.Prepare(e.sh, false)
	e.m.AfterStart(context.Background(), Inc(e.sh), e.boot())
	e.m.Wait()
	first := e.req.reqs[0]
	if err := first.Apply(context.Background(), e.req.values, nil, nil); err == nil {
		t.Fatal("a failed push applied without error")
	}
	if got := lineState(e.m.Lines(e.sh), "github"); got != config.GateCredentialMissing+"/"+config.GateCredentialReasonNotPushed {
		t.Fatalf("github %q", got)
	}
	if !e.m.Store().Pending(Inc(e.sh), first.Seq) {
		t.Fatal("the request is not due after its push failed")
	}
	// Retried (the requester answers this time) and pushed.
	e.host.mu.Lock()
	e.host.pushErr = nil
	e.host.mu.Unlock()
	e.req.mu.Lock()
	e.req.hold = false
	e.req.mu.Unlock()
	e.m.request(Inc(e.sh), e.boot(), gatecred.ReasonStart, e.m.Busy(Inc(e.sh)))
	e.m.Wait()
	if got := lineState(e.m.Lines(e.sh), "github"); got != config.GateCredentialHeld {
		t.Fatalf("after the retry github %q", got)
	}
}

// waitDone fails the test unless fn returns within 10 s.
func waitDone(t *testing.T, what string, fn func()) {
	t.Helper()
	done := make(chan struct{})
	go func() { fn(); close(done) }()
	select {
	case <-done:
	case <-time.After(10 * time.Second):
		t.Fatalf("%s did not end", what)
	}
}

// waitLog waits for the manager's log to hold sub.
func (e *env) waitLog(sub string) {
	e.t.Helper()
	for deadline := time.Now().Add(10 * time.Second); ; {
		if strings.Contains(e.logText(), sub) {
			return
		}
		if time.Now().After(deadline) {
			e.t.Fatalf("the log never held %q:\n%s", sub, e.logText())
		}
		time.Sleep(time.Millisecond)
	}
}

func (e *env) logText() string {
	e.logMu.Lock()
	defer e.logMu.Unlock()
	return e.logs.String()
}

// onDisk is how many gate credentials the shed's file names (a store of
// its own reads it).
func (e *env) onDisk() int {
	e.t.Helper()
	_, metas, err := gatecred.NewStore(func(name string) string { return filepath.Join(e.root, name) }).Credentials(Inc(e.sh))
	if err != nil {
		e.t.Fatal(err)
	}
	return len(metas)
}

// Round 3 item 1: an owner change whose clear cannot be written (a
// read-only instance directory) clears the record in memory all the same:
// the push after it carries nothing, no further fail-closed push is armed
// (a bounded number of pushes), and the write is made once it can be.
func TestClearUnwritableFailsClosedInMemory(t *testing.T) {
	if os.Geteuid() == 0 {
		t.Skip("root writes into a read-only directory")
	}
	e := newEnv(t, config.NetworkProfileGated, "apis")
	e.replace("github")
	b := e.m.Store().Begin(Inc(e.sh))
	e.m.Store().Load(Inc(e.sh), b, []gatecred.Value{{Name: "github", Value: sentinel}})
	dir := filepath.Join(e.root, "box")
	if err := os.Chmod(dir, 0o500); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.Chmod(dir, 0o700) })
	e.sh.User = "bob" // an owner change, found at a push
	_ = e.host.Push(context.Background(), e.sh)
	waitDone(t, "the fail-closed push", e.m.Wait)
	if p, _ := e.host.counts(); p != 2 {
		t.Fatalf("pushes %d after one owner change, want 2 (the one that found it, and closeLater's)", p)
	}
	if e.host.last != nil {
		t.Fatalf("the last push carries %+v", e.host.last)
	}
	if _, metas, _ := e.m.Store().Credentials(Inc(e.sh)); len(metas) != 0 {
		t.Fatal("the credentials stay in memory after a clear that could not be written")
	}
	if n := e.onDisk(); n != 1 {
		t.Fatalf("the read-only file names %d credentials, want the old 1", n)
	}
	if !strings.Contains(e.logText(), "could not be cleared on disk") {
		t.Fatalf("the failed write was not logged:\n%s", e.logText())
	}
	if err := os.Chmod(dir, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := e.m.Store().WritePending(Inc(e.sh)); err != nil {
		t.Fatal(err)
	}
	if n := e.onDisk(); n != 0 {
		t.Fatalf("the pending clear was not written: %d credentials on disk", n)
	}
}

// Round 3 item 1: at most one closeLater runs per incarnation; owner
// changes found while it waits make it run once more, never in parallel.
func TestCloseLaterOnePerIncarnation(t *testing.T) {
	e := newEnv(t, config.NetworkProfileGated, "apis")
	e.sh.User = "bob"
	unlock := e.host.Lock("box")
	for range 3 {
		e.replace("github") // alice's, while the shed is bob's
		if g := e.m.Attach(e.sh); g != nil && len(g.Credentials) != 0 {
			t.Fatal("pushed after an owner change")
		}
	}
	e.m.mu.Lock()
	busy := len(e.m.closeBusy)
	e.m.mu.Unlock()
	if busy != 1 {
		t.Fatalf("closeLater in flight for %d incarnations", busy)
	}
	unlock()
	waitDone(t, "closeLater", e.m.Wait)
	if p, _ := e.host.counts(); p != 2 {
		t.Fatalf("closeLater pushed %d times for three changes found while it waited, want 2", p)
	}
}

// Round 3 item 2 (the lead's ruling): a list from the account service that
// is not trusted (none yet, or past its trust time, here also across a
// server restart) is not a removal: the user's gate credentials are
// withheld from every push (no credentials, no values) and stay on disk
// and in memory, status says so (missing, owner_unknown), and it is
// logged once. A trusted list with the user pushes them again; a trusted
// list without the user clears them.
func TestUntrustedListWithholds(t *testing.T) {
	e := newEnv(t, config.NetworkProfileGated, "apis")
	e.org = delivery.OriginDirectory
	directoryMeta := func() {
		t.Helper()
		if err := e.m.Store().Replace(Inc(e.sh), gatecred.Owner{User: "alice", Origin: delivery.OriginDirectory}, "", []gatecred.Meta{{
			Name: "github", Placeholder: "shedgate_" + strings.Repeat("b", 32),
			Rules: []policy.CredentialRule{{Host: "api.example.test", Header: "Authorization", Scheme: policy.SchemeBearer}}}}); err != nil {
			t.Fatal(err)
		}
	}
	directoryMeta()
	b := e.m.Store().Begin(Inc(e.sh))
	e.m.Store().Load(Inc(e.sh), b, []gatecred.Value{{Name: "github", Value: sentinel}})
	if _, err := e.m.Store().EnsureCA(Inc(e.sh)); err != nil {
		t.Fatal(err)
	}
	withheld := func(when string) {
		t.Helper()
		g := e.m.Attach(e.sh)
		if g != nil && (len(g.Credentials) != 0 || g.Values != nil) {
			t.Fatalf("%s: the push carries %+v", when, g)
		}
		// The gate acknowledged it, as the backends report.
		e.m.Pushed(e.sh, g)
		if n := e.onDisk(); n != 1 {
			t.Fatalf("%s: %d credentials on disk, want 1", when, n)
		}
		if got := lineState(e.m.Lines(e.sh), "github"); got != config.GateCredentialMissing+"/"+config.GateCredentialReasonOwnerUnknown {
			t.Fatalf("%s: github %q", when, got)
		}
	}
	e.known = false
	// Branch re-review G1: before the gate acknowledged a push without
	// them, it still holds the values, and status says so.
	if g := e.m.Attach(e.sh); g == nil || !g.Withheld || len(g.Credentials) != 0 || g.Values != nil {
		t.Fatalf("untrusted: the push carries %+v", g)
	}
	if got := lineState(e.m.Lines(e.sh), "github"); got != config.GateCredentialHeld {
		t.Fatalf("untrusted, not acknowledged: github %q, want held (the gate still has it)", got)
	}
	withheld("untrusted")
	withheld("untrusted, again")
	if loaded, v := e.m.Store().Values(Inc(e.sh)); !loaded || len(v) != 1 {
		t.Fatal("the values were cleared while the list was untrusted")
	}
	if n := strings.Count(e.logText(), "is not trusted now"); n != 1 {
		t.Fatalf("logged %d times:\n%s", n, e.logText())
	}
	// A server start whose kept copy is past its trust time.
	e.restartServer()
	withheld("after a restart, untrusted")
	// A pull: trusted, with the user. Until a push carries them, the gate
	// holds none of them, and status says why.
	e.known = true
	if got := lineState(e.m.Lines(e.sh), "github"); got != config.GateCredentialMissing+"/"+config.GateCredentialReasonOwnerUnknown {
		t.Fatalf("trusted, before a push: github %q", got)
	}
	if g := e.m.Attach(e.sh); g == nil || len(g.Credentials) != 1 || g.Values == nil || !g.Values.Keep {
		t.Fatalf("trusted with the user: the push carries %+v", g)
	}
	if got := lineState(e.m.Lines(e.sh), "github"); got == config.GateCredentialMissing+"/"+config.GateCredentialReasonOwnerUnknown {
		t.Fatalf("trusted, after a push that carries them: github %q", got)
	}
	// Trusted, without the user: a removal.
	e.pres = false
	if g := e.m.Attach(e.sh); g != nil && (len(g.Credentials) != 0 || g.Values != nil) {
		t.Fatalf("trusted without the user: the push carries %+v", g)
	}
	waitDone(t, "closeLater", e.m.Wait)
	if n := e.onDisk(); n != 0 {
		t.Fatalf("trusted without the user: %d credentials on disk", n)
	}
	if _, closes := e.host.counts(); closes != 0 {
		t.Fatal("closed although no push failed")
	}
	e.m.Close()
}

// Round 3 item 3a: a closeLater waiting to read its shed's record again
// when the server stops makes its last try at once (here it closes the
// shed at its gate), and Close waits for it.
func TestCloseLaterFinalTryAtTheStop(t *testing.T) {
	e := newEnv(t, config.NetworkProfileGated, "apis")
	e.replace("github")
	e.m.closeRetry = []time.Duration{time.Hour}
	e.host.mu.Lock()
	e.host.curErr, e.host.curFails = errors.New("EIO"), 1000
	e.host.mu.Unlock()
	e.sh.User = "bob"
	if g := e.m.Attach(e.sh); g != nil && len(g.Credentials) != 0 {
		t.Fatal("pushed after an owner change")
	}
	e.waitLog("reading it again")
	waitDone(t, "Close", e.m.Close)
	if _, closes := e.host.counts(); closes != 1 {
		t.Fatalf("closes %d at the stop, want 1", closes)
	}
	if !strings.Contains(e.logText(), "closed at its gate") {
		t.Fatalf("not logged:\n%s", e.logText())
	}
}

// Round 3 items 3c and 4: once Close was called, an answer is not applied
// (stale: nothing loaded or pushed), no request or fail-closed push is
// started (logged), and Wait returns at once.
func TestNoWorkAfterClose(t *testing.T) {
	e := newEnv(t, config.NetworkProfileGated, "apis")
	e.replace("github")
	e.req.hold = true
	e.m.Prepare(e.sh, false)
	e.m.AfterStart(context.Background(), Inc(e.sh), e.boot())
	e.m.Wait()
	first := e.req.reqs[0]
	e.m.Close()
	p0, _ := e.host.counts()
	if err := first.Apply(context.Background(), []gatecred.Value{{Name: "github", Value: sentinel}}, nil, nil); !errors.Is(err, gatecred.ErrStale) {
		t.Fatalf("Apply after Close = %v, want ErrStale", err)
	}
	if loaded, v := e.m.Store().Values(Inc(e.sh)); !loaded || len(v) != 0 {
		t.Fatal("an answer was loaded after Close")
	}
	if p, _ := e.host.counts(); p != p0 {
		t.Fatal("an answer was pushed after Close")
	}
	e.restartServer()
	e.replace("github")
	e.m.Close()
	e.m.Held(e.sh, nil)
	e.sh.User = "bob"
	if g := e.m.Attach(e.sh); g != nil && len(g.Credentials) != 0 {
		t.Fatal("pushed after an owner change")
	}
	waitDone(t, "Wait", e.m.Wait)
	if n := len(e.req.reasons()); n != 0 {
		t.Fatalf("%d requests after Close", n)
	}
	if p, _ := e.host.counts(); p != 0 {
		t.Fatalf("pushes %d after Close", p)
	}
	if !strings.Contains(e.logText(), "as the server stops") {
		t.Fatalf("the fail-closed push not made was not logged:\n%s", e.logText())
	}
}

// Round 3 item 3c: a push of an answer's values under way when the server
// stops runs to its end with a live context (a cancelled push would stop
// the Firecracker gate), and Close waits for it.
func TestCloseDuringAPushKeepsItsContext(t *testing.T) {
	e := newEnv(t, config.NetworkProfileGated, "apis")
	e.replace("github")
	e.req.values = []gatecred.Value{{Name: "github", Value: sentinel}}
	e.host.mu.Lock()
	e.host.block = make(chan struct{})
	e.host.pushing = make(chan struct{}, 1)
	e.host.mu.Unlock()
	e.m.Prepare(e.sh, false)
	e.m.AfterStart(context.Background(), Inc(e.sh), e.boot())
	<-e.host.pushing
	closed := make(chan struct{})
	go func() { e.m.Close(); close(closed) }()
	select {
	case <-closed:
		t.Fatal("Close returned while a push was under way")
	case <-time.After(50 * time.Millisecond):
	}
	close(e.host.block)
	select {
	case <-closed:
	case <-time.After(10 * time.Second):
		t.Fatal("Close did not return after the push")
	}
	e.host.mu.Lock()
	errs := slices.Clone(e.host.ctxErrs)
	e.host.mu.Unlock()
	if len(errs) != 1 || errs[0] != nil {
		t.Fatalf("the push's context at its end: %v", errs)
	}
	if got := lineState(e.m.Lines(e.sh), "github"); got != config.GateCredentialHeld {
		t.Fatalf("github %q", got)
	}
}

// Round 3 item 8: the real retry path of a failed push: RequestValues
// returns Apply's push error, which is logged as such (not as no answer,
// and not offline); the request stays due, the retry loop asks again, and
// that answer, pushed, is held.
func TestFailedPushRetriedByTheRetryLoop(t *testing.T) {
	e := newEnv(t, config.NetworkProfileGated, "apis")
	e.m.retry = []time.Duration{time.Millisecond}
	e.replace("github")
	e.req.values = []gatecred.Value{{Name: "github", Value: sentinel}}
	e.host.mu.Lock()
	e.host.pushFailN, e.host.pushFailErr = 1, errors.New("gate restarting")
	e.host.mu.Unlock()
	e.m.Prepare(e.sh, false)
	e.m.AfterStart(context.Background(), Inc(e.sh), e.boot())
	waitDone(t, "the requests", e.m.Wait)
	if got := e.req.reasons(); len(got) != 2 {
		t.Fatalf("requests %v, want the start request and its retry", got)
	}
	if got := lineState(e.m.Lines(e.sh), "github"); got != config.GateCredentialHeld {
		t.Fatalf("github %q after the retry", got)
	}
	logs := e.logText()
	if !strings.Contains(logs, "was answered, but the gate did not take the values") || strings.Contains(logs, "got no answer") {
		t.Fatalf("log:\n%s", logs)
	}
	if strings.Contains(logs, sentinel) {
		t.Fatal("a value in the log")
	}
}

// Round 3 item 7: values whose push failed are held again once a later
// push the gate acknowledges carried them (a backend's replay: Pushed with
// what Attach gave). A later request that got no answer does not hide the
// push (C6 item 5): the current values are loaded and only their push
// failed, so not_pushed is what the gate lacks, not the source.
func TestPushedClearsNotPushed(t *testing.T) {
	e := newEnv(t, config.NetworkProfileGated, "apis")
	e.replace("github")
	e.req.hold = true
	e.host.mu.Lock()
	e.host.pushErr = errors.New("gate restarting")
	e.host.mu.Unlock()
	e.m.Prepare(e.sh, false)
	e.m.AfterStart(context.Background(), Inc(e.sh), e.boot())
	e.m.Wait()
	first := e.req.reqs[0]
	if err := first.Apply(context.Background(), []gatecred.Value{{Name: "github", Value: sentinel}}, nil, nil); err == nil {
		t.Fatal("a failed push applied without error")
	}
	if got := lineState(e.m.Lines(e.sh), "github"); got != config.GateCredentialMissing+"/"+config.GateCredentialReasonNotPushed {
		t.Fatalf("github %q", got)
	}
	// A later request got no answer: the values loaded still await their
	// push, and that is what is shown.
	seq := e.m.Store().Begin(Inc(e.sh))
	e.m.Store().Failed(Inc(e.sh), seq)
	if st, _ := e.m.Store().Snapshot(Inc(e.sh)); !st.Offline {
		t.Fatal("the later request's failure was not recorded")
	}
	if got := lineState(e.m.Lines(e.sh), "github"); got != config.GateCredentialMissing+"/"+config.GateCredentialReasonNotPushed {
		t.Fatalf("github %q after a later request failed", got)
	}
	// The backend's replay carries the loaded values and is acknowledged.
	g := e.m.Attach(e.sh)
	if g == nil || g.Values == nil || len(g.Values.Values) != 1 {
		t.Fatalf("the replay carries %+v", g)
	}
	e.m.Pushed(e.sh, g)
	if st, _ := e.m.Store().Snapshot(Inc(e.sh)); st.Unpushed || !slices.Contains(st.Held, "github") {
		t.Fatalf("after an acknowledged push of the values: %+v", st)
	}
	// A keep state, or one of other values, takes nothing back.
	e.m.Store().Unpushed(Inc(e.sh), g.Seq)
	e.m.Pushed(e.sh, &control.ShedGate{Values: g.Values, Seq: g.Seq - 1})
	if st, _ := e.m.Store().Snapshot(Inc(e.sh)); !st.Unpushed {
		t.Fatal("a push of older values took the failed push back")
	}
}

// replaceDirectory gives the shed one gate credential of an account-service
// user, and makes the shed and the server's origin answer that origin.
func (e *env) replaceDirectory() {
	e.t.Helper()
	e.org = delivery.OriginDirectory
	e.host.mu.Lock()
	e.host.cur.Origin = delivery.OriginDirectory
	e.host.mu.Unlock()
	if err := e.m.Store().Replace(Inc(e.sh), gatecred.Owner{User: "alice", Origin: delivery.OriginDirectory}, "", []gatecred.Meta{{
		Name: "github", Placeholder: "shedgate_" + strings.Repeat("b", 32),
		Rules: []policy.CredentialRule{{Host: "api.example.test", Header: "Authorization", Scheme: policy.SchemeBearer}}}}); err != nil {
		e.t.Fatal(err)
	}
}

func (e *env) lastPush() (int, *control.ShedGate) {
	e.host.mu.Lock()
	defer e.host.mu.Unlock()
	return e.host.pushes, e.host.last
}

// Round 4 item 1 (the lead's ruling): a running shed whose gate
// credentials a push withheld while the account service's list was not
// trusted is pushed again, in the background, once a trusted list is
// published (ListPublished), and that push carries them. While the list is
// still not trusted, and once nothing is withheld, ListPublished pushes
// nothing.
func TestListPublishedPushesWithheldAgain(t *testing.T) {
	e := newEnv(t, config.NetworkProfileGated, "apis")
	e.replaceDirectory()
	b := e.m.Store().Begin(Inc(e.sh))
	e.m.Store().Load(Inc(e.sh), b, []gatecred.Value{{Name: "github", Value: sentinel}})
	e.known = false
	if err := e.host.Push(context.Background(), e.sh); err != nil {
		t.Fatal(err)
	}
	if _, g := e.lastPush(); g != nil && (len(g.Credentials) != 0 || g.Values != nil) {
		t.Fatalf("untrusted: the push carries %+v", g)
	}
	e.m.ListPublished()
	waitDone(t, "ListPublished", e.m.Wait)
	if n, _ := e.lastPush(); n != 1 {
		t.Fatalf("%d pushes while the list is still not trusted", n)
	}
	e.known = true
	e.m.ListPublished()
	waitDone(t, "ListPublished", e.m.Wait)
	n, g := e.lastPush()
	if n != 2 || g == nil || len(g.Credentials) != 1 || g.Values == nil || len(g.Values.Values) != 1 || string(g.Values.Values[0].Value) != sentinel {
		t.Fatalf("after a trusted list: %d pushes, the last carries %+v", n, g)
	}
	e.m.ListPublished()
	waitDone(t, "ListPublished", e.m.Wait)
	if n, _ := e.lastPush(); n != 2 {
		t.Fatalf("%d pushes with nothing withheld", n)
	}
	if len(e.req.reasons()) != 0 {
		t.Fatalf("requests %v: the values were known", e.req.reasons())
	}
	e.m.Close()
}

// Round 4 item 1: a start while the list is not trusted sends no request
// and makes no CA (the gate credentials are withheld); once a trusted list
// is published the CA is made, pushed and installed in the guest, and the
// start request owed is sent, and its answer pushed.
func TestStartWhileUntrustedRequestsOnceTrusted(t *testing.T) {
	e := newEnv(t, config.NetworkProfileGated, "apis")
	e.replaceDirectory()
	e.req.values = []gatecred.Value{{Name: "github", Value: sentinel}}
	e.known = false
	if err := e.m.Prepare(e.sh, false); err != nil {
		t.Fatal(err)
	}
	if err := e.host.Push(context.Background(), e.sh); err != nil {
		t.Fatal(err)
	}
	e.m.AfterStart(context.Background(), Inc(e.sh), e.boot())
	waitDone(t, "AfterStart", e.m.Wait)
	if got := e.req.reasons(); len(got) != 0 {
		t.Fatalf("requests %v while the list is not trusted", got)
	}
	if _, _, ok := e.m.Store().CA(Inc(e.sh)); ok || e.agent.count() != 0 {
		t.Fatal("a CA was made or installed while the list was not trusted")
	}
	e.known = true
	e.m.ListPublished()
	waitDone(t, "ListPublished", e.m.Wait)
	if got := e.req.reasons(); !slices.Equal(got, []string{gatecred.ReasonStart}) {
		t.Fatalf("requests %v once trusted, want one start request\n%s", got, e.logText())
	}
	if _, g := e.lastPush(); g == nil || g.CA == nil || g.Values == nil || len(g.Values.Values) != 1 || string(g.Values.Values[0].Value) != sentinel {
		t.Fatalf("the last push carries %+v", g)
	}
	if e.agent.count() == 0 {
		t.Fatal("the CA was not installed in the guest once trusted")
	}
	e.m.ListPublished()
	waitDone(t, "ListPublished", e.m.Wait)
	if got := e.req.reasons(); len(got) != 1 {
		t.Fatalf("requests %v: the owed request was sent twice", got)
	}
	e.m.Close()
}

// Round 4 item 2 (plan 043 Q2): a caller's cancel (a client's Ctrl-C on
// `shed assign` or a start) never reaches a push: on Firecracker a push cut
// off halfway stops the gate. EnsureTermination's and ClearOwner's pushes
// run with live contexts of their own.
func TestCallerCancelNeverReachesAPush(t *testing.T) {
	e := newEnv(t, config.NetworkProfileGated, "apis")
	e.replace("github")
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if err := e.m.EnsureTermination(ctx, e.cur(), false); err != nil {
		t.Fatal(err)
	}
	if err := e.m.ClearOwner(ctx, e.sh); err != nil {
		t.Fatal(err)
	}
	e.host.mu.Lock()
	errs := slices.Clone(e.host.ctxErrs)
	e.host.mu.Unlock()
	if len(errs) != 2 || errs[0] != nil || errs[1] != nil {
		t.Fatalf("the pushes' contexts: %v", errs)
	}
	e.m.Close()
}

// Round 4 item 3: Close waits closeDrainTimeout at most in all. A request
// waiting for its shed's lock is not waited for past it, and not logged; a
// fail-closed push (closeLater) still running then is logged.
func TestCloseDrainIsCapped(t *testing.T) {
	if closeDrainTimeout > 20*time.Second {
		t.Fatalf("closeDrainTimeout %s does not fit the stop windows", closeDrainTimeout)
	}
	e := newEnv(t, config.NetworkProfileGated, "apis")
	e.replace("github")
	e.restartServer()
	e.m.drain = 200 * time.Millisecond
	unlock := e.host.Lock(e.sh.Name)
	e.m.Held(e.sh, nil) // values unknown after the restart: a refresh request
	start := time.Now()
	e.m.Close()
	if d := time.Since(start); d > 5*time.Second {
		t.Fatalf("Close took %s", d)
	}
	if strings.Contains(e.logText(), "ERROR") {
		t.Fatalf("a request waiting for its lock was logged:\n%s", e.logText())
	}
	unlock()
	waitDone(t, "the request", e.m.Wait)
	if len(e.req.reasons()) != 0 {
		t.Fatal("a request was sent after Close")
	}

	e.restartServer()
	e.m.drain = 200 * time.Millisecond
	unlock = e.host.Lock(e.sh.Name)
	e.sh.User = "bob"
	if g := e.m.Attach(e.sh); g != nil && len(g.Credentials) != 0 {
		t.Fatal("pushed after an owner change")
	}
	start = time.Now()
	e.m.Close()
	if d := time.Since(start); d > 5*time.Second {
		t.Fatalf("Close took %s", d)
	}
	if !strings.Contains(e.logText(), "ERROR: gate credentials: a fail-closed push") {
		t.Fatalf("the fail-closed push cut short was not logged:\n%s", e.logText())
	}
	unlock()
	waitDone(t, "closeLater", e.m.Wait)
}

// Round 5 item 1: whether a start's request is sent or owed is decided
// once, by AfterStart under the shed's lock. Trust that returns between
// Prepare and AfterStart (either order with ListPublished's push) gives one
// start request; trust that ends between them owes it, and once trusted
// again it is sent, once, and the CA is installed in the guest.
func TestStartRequestDecidedOnceAtAfterStart(t *testing.T) {
	t.Run("trust returns, ListPublished first", func(t *testing.T) {
		e := newEnv(t, config.NetworkProfileGated, "apis")
		e.replaceDirectory()
		e.req.values = []gatecred.Value{{Name: "github", Value: sentinel}}
		e.known = false
		if err := e.m.Prepare(e.sh, false); err != nil {
			t.Fatal(err)
		}
		if err := e.host.Push(context.Background(), e.sh); err != nil {
			t.Fatal(err)
		}
		e.known = true
		e.m.ListPublished()
		waitDone(t, "ListPublished", e.m.Wait)
		e.m.AfterStart(context.Background(), Inc(e.sh), e.boot())
		waitDone(t, "AfterStart", e.m.Wait)
		if got := e.req.reasons(); !slices.Equal(got, []string{gatecred.ReasonStart}) {
			t.Fatalf("requests %v, want one start request", got)
		}
		e.m.Close()
	})
	t.Run("trust returns, contended", func(t *testing.T) {
		e := newEnv(t, config.NetworkProfileGated, "apis")
		e.replaceDirectory()
		e.req.hold = true
		e.known = false
		if err := e.m.Prepare(e.sh, false); err != nil {
			t.Fatal(err)
		}
		if err := e.host.Push(context.Background(), e.sh); err != nil {
			t.Fatal(err)
		}
		e.known = true
		unlock := e.host.Lock(e.sh.Name) // the start still holds it
		e.m.ListPublished()
		done := make(chan struct{})
		go func() { e.m.AfterStart(context.Background(), Inc(e.sh), e.boot()); close(done) }()
		unlock()
		<-done
		waitDone(t, "all", e.m.Wait)
		if got := e.req.reasons(); !slices.Equal(got, []string{gatecred.ReasonStart}) {
			t.Fatalf("requests %v, want one start request", got)
		}
		e.m.Close()
	})
	t.Run("trust ends", func(t *testing.T) {
		e := newEnv(t, config.NetworkProfileGated, "apis")
		e.replaceDirectory()
		e.req.values = []gatecred.Value{{Name: "github", Value: sentinel}}
		if err := e.m.Prepare(e.sh, false); err != nil {
			t.Fatal(err)
		}
		if err := e.host.Push(context.Background(), e.sh); err != nil {
			t.Fatal(err)
		}
		e.known = false
		e.m.AfterStart(context.Background(), Inc(e.sh), e.boot())
		waitDone(t, "AfterStart", e.m.Wait)
		if got := e.req.reasons(); len(got) != 0 {
			t.Fatalf("requests %v while the list is not trusted", got)
		}
		if len(e.m.Store().Withheld()) != 1 {
			t.Fatal("the start's request was not owed")
		}
		e.known = true
		e.m.ListPublished()
		waitDone(t, "ListPublished", e.m.Wait)
		if got := e.req.reasons(); !slices.Equal(got, []string{gatecred.ReasonStart}) {
			t.Fatalf("requests %v once trusted, want one start request", got)
		}
		if e.agent.count() == 0 || e.m.Store().Installed(Inc(e.sh)) == "" {
			t.Fatal("the CA was not installed in the guest once trusted")
		}
		if loaded, v := e.m.Store().Values(Inc(e.sh)); !loaded || len(v) != 1 {
			t.Fatal("the answer was not loaded")
		}
		e.m.Close()
	})
}

// gatedRequester holds each request until release is closed (nil: none),
// then applies its values.
type gatedRequester struct {
	mu      sync.Mutex
	reasons []string
	release chan struct{}
	sent    chan struct{}
	values  []gatecred.Value
	errs    []error
}

func (*gatedRequester) Periodic(string, string) bool { return false }

func (r *gatedRequester) RequestValues(ctx context.Context, req gatecred.ValuesRequest) error {
	r.mu.Lock()
	r.reasons = append(r.reasons, req.Reason)
	rel := r.release
	r.mu.Unlock()
	r.sent <- struct{}{}
	if rel != nil {
		<-rel
	}
	err := req.Apply(ctx, r.values, nil, nil)
	r.mu.Lock()
	r.errs = append(r.errs, err)
	r.mu.Unlock()
	return err
}

// Round 5 item 2: an answer that arrives after the list's trust time
// ended (sent while trusted) is not loaded, and not lost: the request is
// owed, and once the list is trusted again it is sent again, with its
// reason, and its answer pushed.
func TestAnswerWhileUntrustedIsOwed(t *testing.T) {
	e := newEnv(t, config.NetworkProfileGated, "apis")
	e.replaceDirectory()
	rq := &gatedRequester{release: make(chan struct{}), sent: make(chan struct{}, 8),
		values: []gatecred.Value{{Name: "github", Value: sentinel}}}
	e.m.SetRequester(rq)
	if err := e.m.Prepare(e.sh, false); err != nil {
		t.Fatal(err)
	}
	if err := e.host.Push(context.Background(), e.sh); err != nil {
		t.Fatal(err)
	}
	e.m.AfterStart(context.Background(), Inc(e.sh), e.boot())
	<-rq.sent
	e.known = false
	close(rq.release)
	waitDone(t, "the request", e.m.Wait)
	if loaded, v := e.m.Store().Values(Inc(e.sh)); loaded && len(v) != 0 {
		t.Fatal("an answer was loaded while the list was not trusted")
	}
	if got := e.m.Store().Withheld(); len(got) != 1 {
		t.Fatalf("Withheld = %v: the request was lost", got)
	}
	rq.mu.Lock()
	rq.release = nil
	rq.mu.Unlock()
	e.known = true
	e.m.ListPublished()
	waitDone(t, "ListPublished", e.m.Wait)
	rq.mu.Lock()
	reasons := slices.Clone(rq.reasons)
	rq.mu.Unlock()
	if !slices.Equal(reasons, []string{gatecred.ReasonStart, gatecred.ReasonStart}) {
		t.Fatalf("requests %v, want the start request sent again", reasons)
	}
	if _, g := e.lastPush(); g == nil || g.Values == nil || len(g.Values.Values) != 1 || string(g.Values.Values[0].Value) != sentinel {
		t.Fatalf("the last push carries %+v", g)
	}
	e.m.Close()
}

// Round 5 item 3: a trusted publication that lands between a push's owner
// check (which read the list as not trusted) and its record that the
// credentials are withheld does not leave them withheld: the writer sees
// that ListPublished was called since its check and revalidates the shed
// (and the publication's own scan, which checks every shed of the account
// service's users, waits for the shed's lock and finds them withheld).
// One push follows, carrying them.
func TestWithheldRecordedAfterTheScanIsRevalidated(t *testing.T) {
	e := newEnv(t, config.NetworkProfileGated, "apis")
	e.replaceDirectory()
	b := e.m.Store().Begin(Inc(e.sh))
	e.m.Store().Load(Inc(e.sh), b, []gatecred.Value{{Name: "github", Value: sentinel}})
	first := true
	e.m.SetPresence(func(string) (bool, bool) {
		if first {
			// The owner check reads the list as not trusted; the trusted
			// publication lands before the record.
			first = false
			e.m.ListPublished()
			return true, false
		}
		return true, true
	})
	// The push is made under the shed's lock, as a lifecycle operation's.
	unlock := e.host.Lock(e.sh.Name)
	err := e.host.Push(context.Background(), e.sh)
	_, g := e.lastPush()
	unlock()
	if err != nil {
		t.Fatal(err)
	}
	if g != nil && len(g.Credentials) != 0 {
		t.Fatalf("the first push carries %+v", g)
	}
	waitDone(t, "the revalidation", e.m.Wait)
	n, g := e.lastPush()
	if n != 2 || g == nil || len(g.Credentials) != 1 || g.Values == nil || len(g.Values.Values) != 1 {
		t.Fatalf("%d pushes, the last carries %+v: the credentials stayed withheld", n, g)
	}
	e.m.Close()
}

// Round 5 item 4: ListPublished (run in the directory's publication hook)
// never waits on the store, whose lock is held across its disk writes.
func TestListPublishedNeverWaitsOnTheStore(t *testing.T) {
	root := t.TempDir()
	if err := os.MkdirAll(filepath.Join(root, "box"), 0o700); err != nil {
		t.Fatal(err)
	}
	var stall atomic.Bool
	entered := make(chan struct{}, 1)
	release := make(chan struct{})
	store := gatecred.NewStore(func(name string) string {
		if stall.Load() {
			entered <- struct{}{}
			<-release
		}
		return filepath.Join(root, name)
	})
	cfg := testCfg()
	m := New(store, cfg, netrules.Static(cfg), &fakeHost{}, nil)
	stall.Store(true)
	written := make(chan error, 1)
	go func() {
		written <- store.Replace(gatecred.Incarnation{Name: "box", CreatedAt: t0}, gatecred.Owner{User: "alice", Origin: delivery.OriginLocal}, "", nil)
	}()
	<-entered // a write holds the store's lock, stalled
	done := make(chan struct{})
	go func() { m.ListPublished(); close(done) }()
	select {
	case <-done:
	case <-time.After(2 * time.Second):
		t.Fatal("ListPublished waited on the store's write")
	}
	stall.Store(false)
	close(release)
	if err := <-written; err != nil {
		t.Fatal(err)
	}
	waitDone(t, "the scan", m.Wait)
	m.Close()
}

// Round 5 item 9 (plan 045 P12): a start by a script key or a service
// client loads no values: the CA is still installed, no start request is
// sent, and none is owed while the list is not trusted (so a trusted list
// later sends none for that start), with a warning that the credentials
// stay missing. A person's start (an ordinary key, an admin) and the
// server's own (no principal) ask, or owe the request while withheld.
func TestStartLoadsValuesOnlyForAPerson(t *testing.T) {
	for _, tt := range []struct {
		name  string
		p     *backend.Principal
		loads bool
	}{
		{"ordinary key", &backend.Principal{Kind: backend.PrincipalUser, User: "alice"}, true},
		{"admin", &backend.Principal{Kind: backend.PrincipalUser, User: "ops", Admin: true}, true},
		{"no principal", nil, true},
		{"script key", &backend.Principal{Kind: backend.PrincipalUser, User: "alice", Script: true}, false},
		{"service client", ptr(backend.ClientPrincipal("ci")), false},
	} {
		for _, trusted := range []bool{true, false} {
			name := tt.name + ", trusted"
			if !trusted {
				name = tt.name + ", withheld"
			}
			t.Run(name, func(t *testing.T) {
				e := newEnv(t, config.NetworkProfileGated, "apis")
				e.replaceDirectory()
				e.req.values = []gatecred.Value{{Name: "github", Value: sentinel}}
				var mu sync.Mutex
				var warnings []string
				ctx := backend.ContextWithProgress(context.Background(), func(ev backend.ProgressEvent) {
					if ev.Warning {
						mu.Lock()
						warnings = append(warnings, ev.Message)
						mu.Unlock()
					}
				})
				if tt.p != nil {
					ctx = backend.WithPrincipal(ctx, *tt.p)
				}
				if err := e.m.Prepare(e.sh, false); err != nil {
					t.Fatal(err)
				}
				e.known = trusted
				if err := e.host.Push(context.Background(), e.sh); err != nil {
					t.Fatal(err)
				}
				e.m.AfterStart(ctx, Inc(e.sh), e.boot())
				waitDone(t, "AfterStart", e.m.Wait)
				if !trusted {
					if got := e.req.reasons(); len(got) != 0 {
						t.Fatalf("requests %v while withheld", got)
					}
					e.known = true
					e.m.ListPublished()
					waitDone(t, "ListPublished", e.m.Wait)
				}
				got := e.req.reasons()
				if tt.loads && !slices.Equal(got, []string{gatecred.ReasonStart}) {
					t.Fatalf("requests %v, want one start request", got)
				}
				if !tt.loads {
					if len(got) != 0 {
						t.Fatalf("requests %v for a start that loads no values", got)
					}
					if _, owed := e.m.Store().TakeOwed(Inc(e.sh)); owed || len(e.m.Store().Withheld()) != 0 {
						t.Fatal("a request is owed for a start that loads no values")
					}
					mu.Lock()
					w := strings.Join(warnings, "\n")
					mu.Unlock()
					if !strings.Contains(w, "gate credentials stay missing") {
						t.Fatalf("warnings %q", w)
					}
				}
				if e.m.Store().Installed(Inc(e.sh)) == "" {
					t.Fatal("the CA was not installed in the guest")
				}
				e.m.Close()
			})
		}
	}
}

func ptr[T any](v T) *T { return &v }

// Branch review #4: every publication of the account service's list checks
// the gated sheds of its users again, not only a trusted one after a
// withheld push. A running shed whose gate holds its user's values:
//
//   - its list's trust time ends (an untrusted publication): pushed without
//     them, the values kept in memory (withheld, never cleared); a second
//     untrusted publication pushes nothing more;
//   - a trusted list with the user: pushed again, carrying them;
//   - a trusted list without the user (a removal): cleared, and pushed
//     without them.
func TestEveryPublicationChecksTheServicesSheds(t *testing.T) {
	e := newEnv(t, config.NetworkProfileGated, "apis")
	e.replaceDirectory()
	b := e.m.Store().Begin(Inc(e.sh))
	e.m.Store().Load(Inc(e.sh), b, []gatecred.Value{{Name: "github", Value: sentinel}})
	carries := func(g *control.ShedGate) bool {
		return g != nil && len(g.Credentials) == 1 && g.Values != nil && len(g.Values.Values) == 1 && string(g.Values.Values[0].Value) == sentinel
	}
	none := func(g *control.ShedGate) bool { return g == nil || (len(g.Credentials) == 0 && g.Values == nil) }
	publish := func() {
		t.Helper()
		e.m.ListPublished()
		waitDone(t, "ListPublished", e.m.Wait)
	}
	if err := e.host.Push(context.Background(), e.sh); err != nil {
		t.Fatal(err)
	}
	if _, g := e.lastPush(); !carries(g) {
		t.Fatalf("the first push carries %+v", g)
	}
	// A trusted publication with the user, nothing withheld: no push.
	publish()
	if n, _ := e.lastPush(); n != 1 {
		t.Fatalf("%d pushes after a trusted list that changes nothing", n)
	}
	// The trust time ends.
	e.known = false
	publish()
	n, g := e.lastPush()
	if n != 2 || !none(g) {
		t.Fatalf("after the trust time ended: %d pushes, the last carries %+v", n, g)
	}
	if loaded, v := e.m.Store().Values(Inc(e.sh)); !loaded || len(v) != 1 || e.onDisk() != 1 {
		t.Fatal("the values or the metadata were cleared while the list was not trusted")
	}
	publish()
	if n, _ := e.lastPush(); n != 2 {
		t.Fatalf("%d pushes after a second untrusted list", n)
	}
	// Trusted again, with the user.
	e.known = true
	publish()
	if n, g := e.lastPush(); n != 3 || !carries(g) {
		t.Fatalf("after a trusted list with the user: %d pushes, the last carries %+v", n, g)
	}
	// Trusted, without the user: a removal.
	e.pres = false
	publish()
	n, g = e.lastPush()
	if n < 4 || !none(g) {
		t.Fatalf("after a trusted list without the user: %d pushes, the last carries %+v", n, g)
	}
	if loaded, v := e.m.Store().Values(Inc(e.sh)); !loaded || len(v) != 0 || e.onDisk() != 0 {
		t.Fatalf("after the removal %d values held, %d credentials on disk", len(v), e.onDisk())
	}
	if _, closes := e.host.counts(); closes != 0 {
		t.Fatal("closed although no push failed")
	}
	e.m.Close()
}

// Branch review #4, re-review G1: the values count as withheld from the
// gate only once it acknowledged a push without them. When the push that
// withholds them at the end of the trust time fails, the shed is closed at
// its gate (it holds none of them then); when the close fails too, the
// push is tried again until one is acknowledged. Meanwhile status says
// the gate still holds them.
func TestWithholdingPushRetriedAtTheNextPublication(t *testing.T) {
	setup := func(t *testing.T) *env {
		e := newEnv(t, config.NetworkProfileGated, "apis")
		e.replaceDirectory()
		b := e.m.Store().Begin(Inc(e.sh))
		e.m.Store().Load(Inc(e.sh), b, []gatecred.Value{{Name: "github", Value: sentinel}})
		if _, err := e.m.Store().EnsureCA(Inc(e.sh)); err != nil {
			t.Fatal(err)
		}
		if err := e.host.Push(context.Background(), e.sh); err != nil {
			t.Fatal(err)
		}
		e.known = false
		e.host.mu.Lock()
		e.host.pushFailN, e.host.pushFailErr = 1, errors.New("the gate is busy")
		e.host.mu.Unlock()
		return e
	}
	withheld := config.GateCredentialMissing + "/" + config.GateCredentialReasonOwnerUnknown
	t.Run("closed when the push fails", func(t *testing.T) {
		e := setup(t)
		e.m.ListPublished()
		waitDone(t, "ListPublished", e.m.Wait)
		if pushes, closes := e.host.counts(); pushes != 2 || closes != 1 {
			t.Fatalf("%d pushes, %d closes; want 2 and 1", pushes, closes)
		}
		if got := lineState(e.m.Lines(e.sh), "github"); got != withheld {
			t.Fatalf("closed: github %q", got)
		}
		// The gate holds none of them: the next publication pushes none.
		e.m.ListPublished()
		waitDone(t, "ListPublished", e.m.Wait)
		if pushes, _ := e.host.counts(); pushes != 2 {
			t.Fatalf("%d pushes after a close", pushes)
		}
		e.m.Close()
	})
	t.Run("retried when the close fails too", func(t *testing.T) {
		e := setup(t)
		e.m.withholdRetry = 300 * time.Millisecond
		e.host.mu.Lock()
		e.host.closeErr = errors.New("the gate does not answer")
		e.host.mu.Unlock()
		e.m.ListPublished()
		deadline := time.Now().Add(5 * time.Second)
		for {
			if pushes, closes := e.host.counts(); pushes == 2 && closes == 1 {
				break
			}
			if time.Now().After(deadline) {
				t.Fatal("the withholding push and the close were not tried")
			}
			time.Sleep(time.Millisecond)
		}
		// Neither was acknowledged: the gate still holds the value.
		if got := lineState(e.m.Lines(e.sh), "github"); got != config.GateCredentialHeld {
			t.Fatalf("before the retry: github %q, want held", got)
		}
		waitDone(t, "the retry", e.m.Wait)
		n, g := e.lastPush()
		if n != 3 || g == nil || !g.Withheld || len(g.Credentials) != 0 || g.Values != nil {
			t.Fatalf("%d pushes, the last carries %+v", n, g)
		}
		if got := lineState(e.m.Lines(e.sh), "github"); got != withheld {
			t.Fatalf("after the retry: github %q", got)
		}
		e.m.Close()
	})
}

// Branch review (neon #1): `shed network show` never reports a removed or
// previous owner's gate credentials as held: from the moment the owner
// check fails (before the next push clears them) the shed shows none.
func TestLinesHideAChangedOwnersCredentials(t *testing.T) {
	t.Run("removed from the account service's list", func(t *testing.T) {
		e := newEnv(t, config.NetworkProfileGated, "apis")
		e.replaceDirectory()
		b := e.m.Store().Begin(Inc(e.sh))
		e.m.Store().Load(Inc(e.sh), b, []gatecred.Value{{Name: "github", Value: sentinel}})
		if _, err := e.m.Store().EnsureCA(Inc(e.sh)); err != nil {
			t.Fatal(err)
		}
		if got := lineState(e.m.Lines(e.sh), "github"); got != config.GateCredentialHeld {
			t.Fatalf("before the removal github %q", got)
		}
		e.pres = false
		if lines := e.m.Lines(e.sh); len(lines) != 0 {
			t.Fatalf("after the removal the shed shows %+v", lines)
		}
		e.m.Close()
	})
	t.Run("another user", func(t *testing.T) {
		e := newEnv(t, config.NetworkProfileGated, "apis")
		e.replace("github")
		b := e.m.Store().Begin(Inc(e.sh))
		e.m.Store().Load(Inc(e.sh), b, []gatecred.Value{{Name: "github", Value: sentinel}})
		if _, err := e.m.Store().EnsureCA(Inc(e.sh)); err != nil {
			t.Fatal(err)
		}
		other := *e.sh
		other.User = "bob"
		if lines := e.m.Lines(&other); len(lines) != 0 {
			t.Fatalf("bob's shed shows alice's %+v", lines)
		}
		e.m.Close()
	})
}

// parkedRequester parks each request at a point (before its final
// dispatch, or after it) until the test says how it ends.
type parkedRequester struct {
	afterSend bool
	parked    chan gatecred.ValuesRequest
	end       chan func(gatecred.ValuesRequest) error
	sent      atomic.Int32 // requests dispatched (past their last Live check)
}

func (*parkedRequester) Periodic(string, string) bool { return false }

func (r *parkedRequester) RequestValues(ctx context.Context, req gatecred.ValuesRequest) error {
	if r.afterSend && req.Live != nil && !req.Live() {
		return fmt.Errorf("not sent: %w", gatecred.ErrStale)
	}
	if r.afterSend {
		r.sent.Add(1)
	}
	r.parked <- req
	end := <-r.end
	if !r.afterSend {
		if req.Live != nil && !req.Live() {
			return fmt.Errorf("not sent: %w", gatecred.ErrStale)
		}
		r.sent.Add(1)
	}
	return end(req)
}

// Branch review (neon #4): a start or refresh request that read the shed's
// credentials before a provision replaced them never undoes the
// provision: its answer (for the old set) is not applied over the new set,
// a request not yet sent is not sent, and its failure does not report the
// shed's source offline once the provision's answer is in.
func TestRefreshNeverUndoesAProvision(t *testing.T) {
	for _, tc := range []string{"answered after", "failed after", "not sent before"} {
		t.Run(tc, func(t *testing.T) {
			e := newEnv(t, config.NetworkProfileGated, "apis")
			e.replace("github")
			e.restartServer() // the values unknown: a refresh is asked
			pr := &parkedRequester{afterSend: tc != "not sent before", parked: make(chan gatecred.ValuesRequest, 1),
				end: make(chan func(gatecred.ValuesRequest) error, 1)}
			e.m.SetRequester(pr)
			inc := Inc(e.sh)
			// A provision's request is dispatched first (numbered 1); the
			// refresh is asked while it is out (numbered 2).
			unlock := e.host.Lock(e.sh.Name)
			seq, err := e.m.Store().Asking(inc, e.boot(), "alice")
			unlock()
			if err != nil {
				t.Fatal(err)
			}
			e.m.Held(e.sh, nil)
			var req gatecred.ValuesRequest
			select {
			case req = <-pr.parked:
			case <-time.After(5 * time.Second):
				t.Fatal("no refresh was asked")
			}
			if len(req.Credentials) != 1 {
				t.Fatalf("the refresh read %d credentials", len(req.Credentials))
			}
			// The provision's answer, meanwhile: github and model.
			unlock = e.host.Lock(e.sh.Name)
			model := gatecred.Meta{Name: "model", Placeholder: "shedgate_" + strings.Repeat("m", 32),
				Rules: []policy.CredentialRule{{Host: "model.example.test", Header: "x-api-key", Scheme: policy.SchemeRaw}}}
			_, metas, _ := e.m.Store().Credentials(inc)
			metas = append(metas, model)
			if loaded, _, _, err := e.m.Store().ReplaceAndLoad(inc, gatecred.Owner{User: "alice", Origin: delivery.OriginLocal}, "", metas, seq,
				[]gatecred.Value{{Name: "github", Value: sentinel}, {Name: "model", Value: sentinel + "m"}}); err != nil || !loaded {
				t.Fatalf("the provision: loaded %v err %v", loaded, err)
			}
			unlock()
			// The request the refresh made is no longer live: a request
			// not yet dispatched is never sent (asserted apart from Apply
			// refusing its answer, below).
			if req.Live == nil || req.Live() {
				t.Fatal("the refresh's request is still live after the provision replaced the set")
			}
			switch tc {
			case "failed after":
				pr.end <- func(gatecred.ValuesRequest) error { return errors.New("source offline") }
			default:
				pr.end <- func(r gatecred.ValuesRequest) error {
					err := r.Apply(context.Background(), []gatecred.Value{{Name: "github", Value: sentinel + "old"}}, nil, nil)
					if !errors.Is(err, gatecred.ErrStale) {
						t.Errorf("the old request's answer: %v, want stale", err)
					}
					return err
				}
			}
			waitDone(t, "the refresh", e.m.Wait)
			if want := map[bool]int32{true: 0, false: 1}[tc == "not sent before"]; pr.sent.Load() != want {
				t.Fatalf("%d request(s) dispatched, want %d", pr.sent.Load(), want)
			}
			loaded, v := e.m.Store().Values(inc)
			if !loaded || len(v) != 2 || string(v[0].Value) != sentinel || string(v[1].Value) != sentinel+"m" {
				t.Fatalf("after the refresh the values are %v", v)
			}
			if st, _ := e.m.Store().Snapshot(inc); st.Offline {
				t.Fatal("the shed reads source_offline although the provision's answer is in")
			}
			e.m.Close()
		})
	}
}

// Branch re-review G2: a push built from an older record of the shed (the
// one the gate's supervisor kept from before an assign, while the new
// owner's provision wrote theirs) carries none of the credentials and
// clears nothing: the owner check is made again under the shed's lock on
// its current record, which passes, and the shed is pushed again with it,
// carrying them.
func TestStaleRecordNeverClearsTheNewOwnersCredentials(t *testing.T) {
	e := newEnv(t, config.NetworkProfileGated, "apis")
	e.sh.User = "bob" // the current record: assigned to bob
	inc := Inc(e.sh)
	if err := e.m.Store().Replace(inc, gatecred.Owner{User: "bob", Origin: delivery.OriginLocal}, "", []gatecred.Meta{{
		Name: "github", Placeholder: "shedgate_" + strings.Repeat("c", 32),
		Rules: []policy.CredentialRule{{Host: "api.example.test", Header: "Authorization", Scheme: policy.SchemeBearer}}}}); err != nil {
		t.Fatal(err)
	}
	b := e.m.Store().Begin(inc)
	e.m.Store().Load(inc, b, []gatecred.Value{{Name: "github", Value: sentinel}})
	stale := *e.sh
	stale.User = "" // the record from before the assign
	if g := e.m.Attach(&stale); g != nil && (len(g.Credentials) != 0 || g.Values != nil) {
		t.Fatalf("a push from the older record carries %+v", g)
	}
	waitDone(t, "the check on the current record", e.m.Wait)
	if _, m, _ := e.m.Store().Credentials(inc); len(m) != 1 {
		t.Fatalf("bob's credentials cleared by a push from an older record (%d left)", len(m))
	}
	if loaded, v := e.m.Store().Values(inc); !loaded || len(v) != 1 {
		t.Fatalf("bob's values cleared: loaded %v, %d", loaded, len(v))
	}
	n, g := e.lastPush()
	if n == 0 || g == nil || len(g.Credentials) != 1 || g.Values == nil || len(g.Values.Values) != 1 {
		t.Fatalf("the shed was not pushed again with its current record: %d pushes, the last carries %+v", n, g)
	}
	if _, closes := e.host.counts(); closes != 0 {
		t.Fatal("closed")
	}
	e.m.Close()
}

// withheldEnv is a gated shed of an account-service user whose value the
// gate holds (pushed and acknowledged), its list then no longer trusted.
func withheldEnv(t *testing.T) *env {
	t.Helper()
	e := newEnv(t, config.NetworkProfileGated, "apis")
	e.replaceDirectory()
	b := e.m.Store().Begin(Inc(e.sh))
	e.m.Store().Load(Inc(e.sh), b, []gatecred.Value{{Name: "github", Value: sentinel}})
	if _, err := e.m.Store().EnsureCA(Inc(e.sh)); err != nil {
		t.Fatal(err)
	}
	if err := e.host.Push(context.Background(), e.sh); err != nil {
		t.Fatal(err)
	}
	e.known = false
	return e
}

// Round 4, G6: when the list is trusted again between the publication's
// check and the push's own owner check, the push carries the values: the
// shed is not closed (nothing was to be withheld), whether that push went
// through or failed.
func TestWithholdNeverClosesAfterTrustReturned(t *testing.T) {
	for _, fails := range []bool{false, true} {
		t.Run(fmt.Sprintf("push fails=%v", fails), func(t *testing.T) {
			e := withheldEnv(t)
			e.host.mu.Lock()
			e.host.beforeAttach = func() { e.known = true }
			if fails {
				e.host.pushFailN, e.host.pushFailErr = 1, errors.New("the gate is busy")
			}
			e.host.mu.Unlock()
			e.m.ListPublished()
			waitDone(t, "ListPublished", e.m.Wait)
			if _, closes := e.host.counts(); closes != 0 {
				t.Fatalf("closed %d time(s) after a push that carried the values", closes)
			}
			e.m.Close()
		})
	}
}

// Round 4, G7: a shed whose gate holds none of the values (a VZ helper
// gone: gateGone drops them, as a stop does) is neither pushed nor closed
// by an untrusted publication: nothing is there to withhold.
func TestUntrustedPublicationLeavesAShedThatHoldsNone(t *testing.T) {
	e := withheldEnv(t)
	e.m.Drop(Inc(e.sh)) // the fence's gateGone
	e.host.mu.Lock()
	e.host.pushErr = errors.New("the shed's network helper is gone")
	before := e.host.pushes
	e.host.mu.Unlock()
	e.m.ListPublished()
	waitDone(t, "ListPublished", e.m.Wait)
	pushes, closes := e.host.counts()
	if pushes != before || closes != 0 {
		t.Fatalf("%d push(es), %d close(s) for a shed whose gate holds none", pushes-before, closes)
	}
	e.m.Close()
}

// Round 4, G8: when the push that carries the values again (the list
// trusted again) fails, they stay withheld: status does not say held, and
// the next publication pushes them again.
func TestUnwithholdingPushFailureIsRetried(t *testing.T) {
	e := withheldEnv(t)
	e.m.ListPublished() // withheld, acknowledged
	waitDone(t, "ListPublished", e.m.Wait)
	if w, _, _ := e.m.Store().WithheldState(Inc(e.sh)); !w {
		t.Fatal("not withheld")
	}
	e.known = true
	e.host.mu.Lock()
	e.host.pushFailN, e.host.pushFailErr = 1, errors.New("the gate is busy")
	e.host.mu.Unlock()
	e.m.ListPublished()
	waitDone(t, "ListPublished", e.m.Wait)
	if got := lineState(e.m.Lines(e.sh), "github"); got == config.GateCredentialHeld {
		t.Fatal("held although the push that carries it failed")
	}
	e.m.ListPublished()
	waitDone(t, "ListPublished", e.m.Wait)
	n, g := e.lastPush()
	if g == nil || g.Values == nil || len(g.Values.Values) != 1 {
		t.Fatalf("not pushed again: %d pushes, the last carries %+v", n, g)
	}
	if got := lineState(e.m.Lines(e.sh), "github"); got != config.GateCredentialHeld {
		t.Fatalf("after the retry: github %q", got)
	}
	e.m.Close()
}
