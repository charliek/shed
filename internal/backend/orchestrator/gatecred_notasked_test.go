package orchestrator

import (
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/charliek/shed/internal/config"
	"github.com/charliek/shed/internal/delivery"
	"github.com/charliek/shed/internal/delivery/deliverytest"
	"github.com/charliek/shed/internal/gatecred"
	"github.com/charliek/shed/internal/gatecred/lifecycle"
	"github.com/charliek/shed/internal/netrules"
)

// Plan 045 P12, C6 fix 2: not_asked means only that no request for the
// values was made since a start that asked for none. A person's provision
// clears it once its request is answered or definitely gets none (the
// source not connected), so the status then reads source_offline or held
// (delivered), after a server restart too.
func TestProvisionAskingClearsNotAsked(t *testing.T) {
	g := newGateFixture(t, config.NetworkProfileGated, gateAnswer(false))
	g.f.shed.NetworkRules = []string{"apis"}
	cfg := &config.ServerConfig{Network: &config.NetworkConfig{RuleSets: map[string]config.RuleSetConfig{
		"apis": {Allow: []config.RuleEntryConfig{{Host: "api.git.example.test"}, {Host: "api.model.example.test"}}},
	}}}
	inc := g.inc()
	// lines is the status of the two credentials as network show reports
	// them, read through a lifecycle manager over store.
	lines := func(store *gatecred.Store) []string {
		t.Helper()
		m := lifecycle.New(store, cfg, netrules.Static(cfg), nil, nil)
		m.SetOrigin(func(string) string { return delivery.OriginLocal })
		var out []string
		for _, l := range m.Lines(g.f.shed) {
			s := l.Name + ":" + l.State
			if l.Reason != "" {
				s += "/" + l.Reason
			}
			out = append(out, s)
		}
		return out
	}
	want := func(store *gatecred.Store, state string) {
		t.Helper()
		got := lines(store)
		if len(got) != 2 || got[0] != "github:"+state || got[1] != "model-key:"+state {
			t.Fatalf("lines %v, want both %s", got, state)
		}
	}
	if _, err := g.store.EnsureCA(inc); err != nil {
		t.Fatal(err)
	}

	// Delivered: held.
	if err := g.provision(t); err != nil {
		t.Fatal(err)
	}
	want(g.store, config.GateCredentialHeld)

	// A script key's start (lifecycle.AfterStart): the values dropped, none
	// asked for.
	g.store.Boot(inc, false)
	if err := g.store.SetNotAsked(inc, true); err != nil {
		t.Fatal(err)
	}
	missing := config.GateCredentialMissing + "/"
	want(g.store, missing+config.GateCredentialReasonNotAsked)

	// A person's provision while the source is not connected asks, and the
	// request does not reach the source: source_offline, not not_asked.
	g.src.Set("alice", deliverytest.Offline, nil)
	if err := g.provision(t); err != nil {
		t.Fatal(err)
	}
	if g.f.rec.Steps.Stage1 != (delivery.Step{State: delivery.StepFailed, Reason: delivery.ReasonSourceOffline}) {
		t.Fatalf("stage 1 %+v", g.f.rec.Steps.Stage1)
	}
	want(g.store, missing+config.GateCredentialReasonSourceOffline)

	// A server restart: the cleared mark was persisted (a refresh asks
	// again), and a provision still offline reads source_offline.
	g.store = gatecred.NewStore(func(string) string { return g.dir })
	g.f.gcred = g.store
	if st, err := g.store.Snapshot(inc); err != nil || st.NotAsked {
		t.Fatalf("after a restart: not asked %v, %v", st.NotAsked, err)
	}
	if err := g.provision(t); err != nil {
		t.Fatal(err)
	}
	want(g.store, missing+config.GateCredentialReasonSourceOffline)

	// The source connected again: delivered, held.
	g.src.Set("alice", deliverytest.Answer, gateAnswer(false))
	if err := g.provision(t); err != nil {
		t.Fatal(err)
	}
	want(g.store, config.GateCredentialHeld)
}

// A run that asks nothing (a script key's: not applicable) leaves the mark.
func TestProvisionNotAskingKeepsNotAsked(t *testing.T) {
	g := newGateFixture(t, config.NetworkProfileGated, gateAnswer(false))
	if err := g.provision(t); err != nil {
		t.Fatal(err)
	}
	inc := g.inc()
	g.store.Boot(inc, false)
	if err := g.store.SetNotAsked(inc, true); err != nil {
		t.Fatal(err)
	}
	g.src.Set("alice", deliverytest.Unbound, nil)
	if err := g.provision(t); err != nil {
		t.Fatal(err)
	}
	if st, err := g.store.Snapshot(inc); err != nil || !st.NotAsked || st.Offline {
		t.Fatalf("not asked %v, offline %v, %v", st.NotAsked, st.Offline, err)
	}
}

// notAskedFixture is a gated shed whose gate credentials were delivered,
// then started by a script key: a new boot, its values dropped and none
// asked for (the mark written).
func notAskedFixture(t *testing.T) *gateFixture {
	t.Helper()
	g := newGateFixture(t, config.NetworkProfileGated, gateAnswer(false))
	if err := g.provision(t); err != nil {
		t.Fatal(err)
	}
	g.scriptStart(t)
	return g
}

// scriptStart is a stop and a start by a script key, as the backends make
// them: the boot moves, and the mark is written (StartMark).
func (g *gateFixture) scriptStart(t *testing.T) {
	t.Helper()
	g.store.Drop(g.inc())
	g.store.Boot(g.inc(), false)
	if err := g.store.SetNotAsked(g.inc(), true); err != nil {
		t.Error(err)
	}
}

// onDisk is the shed's gate-credential state as a server started now reads
// it.
func (g *gateFixture) onDisk(t *testing.T) gatecred.State {
	t.Helper()
	st, err := gatecred.NewStore(func(string) string { return g.dir }).Snapshot(g.inc())
	if err != nil {
		t.Fatal(err)
	}
	return st
}

// C6 item 1: a provision whose request is out while the shed is stopped
// and started again by a script key ends at its next step: the answer
// (for the boot that is gone) is dropped, no value is loaded, nothing is
// pushed, and the new boot keeps its not_asked mark.
func TestProvisionAcrossARestartOfTheShed(t *testing.T) {
	g := newGateFixture(t, config.NetworkProfileGated, nil)
	answer := gateAnswer(false)
	restarted := false
	g.src.Set("alice", deliverytest.Answer, func(req *delivery.Request) []byte {
		if g.provisionsAsked() == 2 && !restarted {
			restarted = true
			g.scriptStart(t)
		}
		return answer(req)
	})
	if err := g.provision(t); err != nil {
		t.Fatal(err)
	}
	pushes := len(g.log.list())
	err := g.provision(t)
	if !restarted {
		t.Fatal("the shed was not restarted during the request")
	}
	if !errors.Is(err, config.ErrShedNotRunningSentinel) || !strings.Contains(err.Error(), "started again") {
		t.Fatalf("provision across a restart: %v", err)
	}
	if loaded, values := g.store.Values(g.inc()); !loaded || len(values) != 0 {
		t.Fatalf("values after the dropped answer: loaded %v, %d", loaded, len(values))
	}
	if got := g.log.list()[pushes:]; len(got) != 0 {
		t.Fatalf("after the dropped answer: %v", got)
	}
	if st := g.onDisk(t); !st.NotAsked {
		t.Fatal("the new boot's not_asked mark was cleared by the old boot's provision")
	}
}

// provisionsAsked is how many requests the source was offered.
func (g *gateFixture) provisionsAsked() int { return len(g.src.Requests()) }

// C6 item 1: a provision begun in one boot that reaches its dispatch in
// another asks nothing, and leaves the new boot's mark.
func TestProvisionDispatchInAnotherBoot(t *testing.T) {
	g := notAskedFixture(t)
	asked := g.provisionsAsked()
	g.f.mu.Lock()
	base := g.f.loads
	g.f.mu.Unlock()
	g.f.onLoad = func(n int) {
		// The provision's first load (its admission) is in the old boot;
		// its dispatch's (the next) in a new one, started by a script key.
		if n == base+2 {
			g.scriptStart(t)
		}
	}
	err := g.provision(t)
	if !errors.Is(err, config.ErrShedNotRunningSentinel) || !strings.Contains(err.Error(), "started again") {
		t.Fatalf("provision: %v", err)
	}
	if got := g.provisionsAsked(); got != asked {
		t.Fatalf("the source was asked (%d requests, %d before)", got, asked)
	}
	if st := g.onDisk(t); !st.NotAsked {
		t.Fatal("the mark was cleared")
	}
}

// C6 item 3 (round 2): the mark stays while a provision's request is out,
// and a provision refused (busy) while it is out leaves it; the answer
// clears it.
func TestProvisionRefusedAtAdmissionKeepsNotAsked(t *testing.T) {
	g := notAskedFixture(t)
	gate := make(chan struct{})
	g.src.SetGate("alice", gate)
	asked := g.provisionsAsked()
	first := make(chan error, 1)
	go func() { first <- g.provision(t) }()
	deadline := time.Now().Add(5 * time.Second)
	for g.provisionsAsked() == asked {
		if time.Now().After(deadline) {
			t.Fatal("the first provision's request was not sent")
		}
		time.Sleep(time.Millisecond)
	}
	if st := g.onDisk(t); !st.NotAsked {
		t.Fatal("the first provision's dispatch cleared the mark before an answer")
	}
	err := g.provision(t)
	if !errors.Is(err, config.ErrProvisionBusySentinel) {
		t.Fatalf("second provision: %v", err)
	}
	if st := g.onDisk(t); !st.NotAsked {
		t.Fatal("a provision refused at admission cleared the mark")
	}
	close(gate)
	if err := <-first; err != nil {
		t.Fatalf("first provision: %v", err)
	}
	if st := g.onDisk(t); st.NotAsked {
		t.Fatal("the answered provision left the mark")
	}
}

// failWrites makes every write of the store's files fail (an injected
// fault: the test holds as root too), until the test ends or it is called
// with false.
func (g *gateFixture) failWrites(t *testing.T, on bool) {
	t.Helper()
	if !on {
		g.store.SetWriteFault(nil)
		return
	}
	g.store.SetWriteFault(func(string) error { return errors.New("injected write failure") })
	t.Cleanup(func() { g.store.SetWriteFault(nil) })
}

// C6 items 3 and 6, round 2 item 5: a clear that cannot be written once the
// request got no answer ends the provision with that error; the mark stays,
// on disk and in memory, and no source_offline is recorded for it.
func TestProvisionClearWriteFailure(t *testing.T) {
	g := notAskedFixture(t)
	g.src.Set("alice", deliverytest.Offline, nil)
	g.failWrites(t, true)
	err := g.provision(t)
	if err == nil || !strings.Contains(err.Error(), "could not be saved") || !strings.Contains(err.Error(), "injected") {
		t.Fatalf("provision with an unwritable record: %v", err)
	}
	if st, _ := g.store.Snapshot(g.inc()); !st.NotAsked || st.Offline {
		t.Fatalf("in memory: not asked %v, offline %v", st.NotAsked, st.Offline)
	}
	if st := g.onDisk(t); !st.NotAsked {
		t.Fatal("the mark was cleared on disk")
	}
}

// C6 round 2, item 1: Asking reads the record, and a record that cannot be
// read (here: forgotten in memory, and a directory in its place on disk)
// ends the provision before anything is asked, whatever the mark in
// memory.
func TestProvisionUnreadableRecordAsksNothing(t *testing.T) {
	g := notAskedFixture(t)
	asked := g.provisionsAsked()
	g.store.Forget(g.inc())
	file := filepath.Join(g.dir, gatecred.FileName)
	if err := os.Remove(file); err != nil {
		t.Fatal(err)
	}
	if err := os.Mkdir(file, 0o700); err != nil {
		t.Fatal(err)
	}
	err := g.provision(t)
	if err == nil || !strings.Contains(err.Error(), "could not be read") {
		t.Fatalf("provision with an unreadable record: %v", err)
	}
	if got := g.provisionsAsked(); got != asked {
		t.Fatal("the source was asked")
	}
}

// C6 round 2, item 1: a binding gone between the dispatch and the ask
// (the source finds the request not applicable) leaves the mark: nothing
// was asked.
func TestProvisionUnboundAtTheAskKeepsNotAsked(t *testing.T) {
	g := notAskedFixture(t)
	asked := g.provisionsAsked()
	g.f.mu.Lock()
	base := g.f.loads
	g.f.mu.Unlock()
	g.f.onLoad = func(n int) {
		// The provision's first load is its admission; its dispatch's (the
		// next) unbinds the user's machine, after the service's check.
		if n == base+2 {
			g.src.Set("alice", deliverytest.Unbound, nil)
		}
	}
	if err := g.provision(t); err != nil {
		t.Fatal(err)
	}
	if g.f.rec.Steps.Stage1 != (delivery.Step{State: delivery.StepSkipped, Reason: delivery.ReasonNotApplicable}) {
		t.Fatalf("stage 1 %+v", g.f.rec.Steps.Stage1)
	}
	if got := g.provisionsAsked(); got != asked {
		t.Fatal("the source was asked")
	}
	if st, _ := g.store.Snapshot(g.inc()); !st.NotAsked {
		t.Fatal("the mark was cleared in memory")
	}
	if st := g.onDisk(t); !st.NotAsked {
		t.Fatal("the mark was cleared on disk")
	}
}

// recoveryRequester records the requests a recovered manager sends.
type recoveryRequester struct {
	mu   sync.Mutex
	sent []string
}

func (*recoveryRequester) Periodic(string, string) bool { return false }

func (r *recoveryRequester) RequestValues(_ context.Context, q gatecred.ValuesRequest) error {
	r.mu.Lock()
	r.sent = append(r.sent, q.Reason)
	r.mu.Unlock()
	// Stale: not retried, so the manager's work ends here.
	return fmt.Errorf("not answered in this test: %w", gatecred.ErrStale)
}

func (r *recoveryRequester) count() int {
	r.mu.Lock()
	defer r.mu.Unlock()
	return len(r.sent)
}

// recoveryHost is a restarted server's view of the running shed, for its
// gate-credential manager.
type recoveryHost struct {
	mu sync.Mutex
	g  *gateFixture
}

func (h *recoveryHost) Lock(string) func() { h.mu.Lock(); return h.mu.Unlock }
func (h *recoveryHost) Current(context.Context, gatecred.Incarnation) (*lifecycle.Current, error) {
	return &lifecycle.Current{Shed: h.g.f.shed, ID: h.g.f.id, Origin: delivery.OriginLocal}, nil
}
func (h *recoveryHost) Push(context.Context, *config.Shed) error  { return nil }
func (h *recoveryHost) Close(context.Context, *config.Shed) error { return nil }

// recover is a server restarted now over the shed's files: its manager is
// given the gate's report of no names held (the gate kept none), and
// returns how many requests it sent for them.
func (g *gateFixture) recover(t *testing.T) int {
	t.Helper()
	cfg := &config.ServerConfig{}
	m := lifecycle.New(gatecred.NewStore(func(string) string { return g.dir }), cfg, netrules.Static(cfg), &recoveryHost{g: g}, nil)
	m.SetOrigin(func(string) string { return delivery.OriginLocal })
	req := &recoveryRequester{}
	m.SetRequester(req)
	m.Held(g.f.shed, nil)
	m.Wait()
	m.Close()
	return req.count()
}

// C6 round 2, items 1 and 5: a server restarted while a provision's
// request is out (dispatched, not answered) keeps the boot suppressed: its
// manager, given the gate's report, asks for no values. Once the answer
// was applied, a restart's manager asks again.
func TestProvisionRestartAtDispatch(t *testing.T) {
	g := notAskedFixture(t)
	answer := gateAnswer(false)
	var atAsk *gatecred.State
	recovered := -1
	g.src.Set("alice", deliverytest.Answer, func(req *delivery.Request) []byte {
		st := g.onDisk(t)
		atAsk = &st
		recovered = g.recover(t)
		return answer(req)
	})
	if err := g.provision(t); err != nil {
		t.Fatal(err)
	}
	if atAsk == nil || !atAsk.NotAsked {
		t.Fatalf("on disk at the ask: %+v", atAsk)
	}
	if recovered != 0 {
		t.Fatalf("a server restarted while the request was out sent %d requests", recovered)
	}
	if st := g.onDisk(t); st.NotAsked {
		t.Fatal("the answer left the mark")
	}
	if n := g.recover(t); n != 1 {
		t.Fatalf("a server restarted after the answer sent %d requests, want 1", n)
	}
}

// C6 round 2, item 2: a provision's answer is applied as its request's,
// numbered at dispatch: a refresh answered while the provision's request
// was out is newer, and the provision's answer replaces neither the
// metadata nor the values, and pushes nothing.
func TestProvisionOlderAnswerKeepsNewerValues(t *testing.T) {
	g := newGateFixture(t, config.NetworkProfileGated, gateAnswer(false))
	if err := g.provision(t); err != nil {
		t.Fatal(err)
	}
	inc := g.inc()
	before := g.placeholders(t)
	pushes := len(g.log.list())
	newer := []gatecred.Value{{Name: "github", Value: "fixture-newer-value-0001"}}
	answer := gateAnswer(true)
	g.src.Set("alice", deliverytest.Answer, func(req *delivery.Request) []byte {
		// A refresh begun and applied while the provision's request is out.
		seq := g.store.Begin(inc)
		if !g.store.Load(inc, seq, newer) {
			t.Error("the refresh's answer was not loaded")
		}
		return answer(req)
	})
	err := g.provision(t)
	if !errors.Is(err, gatecred.ErrStale) {
		t.Fatalf("provision: %v", err)
	}
	if loaded, values := g.store.Values(inc); !loaded || len(values) != 1 || values[0] != newer[0] {
		t.Fatalf("values after the older answer: loaded %v, %d", loaded, len(values))
	}
	if after := g.placeholders(t); len(after) != len(before) {
		t.Fatalf("metadata replaced by the older answer: %v, was %v", after, before)
	}
	if got := g.log.list()[pushes:]; slices.Contains(got, "ensure") {
		t.Fatalf("pushed after the older answer: %v", got)
	}
}
