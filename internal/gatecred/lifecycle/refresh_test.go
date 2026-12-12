package lifecycle

import (
	"context"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/charliek/shed/internal/config"
	"github.com/charliek/shed/internal/delivery"
	"github.com/charliek/shed/internal/gate/policy"
	"github.com/charliek/shed/internal/gatecred"
)

// The refresh timer (plan 048 H6: D3, P-d, P-f, P-g; A5, A6, A7, A15,
// Z8, Z10), driven pass by pass (refreshStep) on a fake clock and a fixed
// jitter, or a tick at a time (tickNow).

const ival = 10 * time.Minute

// refreshEnv is a running gated shed of the account-service person alice,
// whose source is on the timer (Periodic), with a fake clock.
type refreshEnv struct {
	*env
	now time.Time
	r   *refresher
}

func newRefreshEnv(t *testing.T) *refreshEnv {
	t.Helper()
	e := newEnv(t, config.NetworkProfileGated, "apis")
	e.org = delivery.OriginDirectory
	e.host.cur.Origin = delivery.OriginDirectory
	if err := e.m.Prepare(e.sh, true); err != nil {
		t.Fatal(err)
	}
	re := &refreshEnv{env: e, now: t0}
	re.wire()
	return re
}

// wire gives the manager the fake clock, a jitter of half its range, and
// a requester that is on the timer and answers github.
func (re *refreshEnv) wire() {
	re.m.now = func() time.Time { return re.now }
	re.m.jitter = func(d time.Duration) time.Duration { return d / 2 }
	re.req.periodic = true
	re.req.values = []gatecred.Value{{Name: "github", Value: sentinel}}
	re.r = newRefresher(ival)
}

// create is a delivery's metadata for the shed: alice's github, under the
// directory origin, answered by the account service.
// The push installs the CA in the guest (the github rule terminates).
func (re *refreshEnv) create() {
	re.t.Helper()
	re.createNamed(re.sh.Name)
	if err := re.m.EnsureTermination(context.Background(), re.cur(), false); err != nil {
		re.t.Fatal(err)
	}
}

func (re *refreshEnv) createNamed(name string) {
	re.t.Helper()
	if err := os.MkdirAll(filepath.Join(re.root, name), 0o700); err != nil {
		re.t.Fatal(err)
	}
	metas := []gatecred.Meta{{Name: "github", Placeholder: "shedgate_" + strings.Repeat("g", 32),
		Rules: []policy.CredentialRule{{Host: "api.example.test", Header: "Authorization", Scheme: policy.SchemeBearer}}}}
	inc := gatecred.Incarnation{Name: name, CreatedAt: t0}
	if err := re.m.Store().Replace(inc, gatecred.Owner{User: "alice", Origin: delivery.OriginDirectory}, gatecred.SourceService, metas); err != nil {
		re.t.Fatal(err)
	}
	if name != re.sh.Name {
		// Running at its gate, as Prepare's boot makes it (re.sh's is).
		re.m.Store().Boot(inc, false)
	}
}

// step is one pass of the loop at the fake clock's time; it waits for the
// ticks it started.
func (re *refreshEnv) step() time.Duration {
	w := re.m.refreshStep(re.r)
	re.m.Wait()
	return w
}

// tickNow is one tick of the shed, in this goroutine.
func (re *refreshEnv) tickNow() uint64 {
	seq, _ := re.m.requestOnce(Inc(re.sh), re.boot(), gatecred.ReasonRefresh, 0, true)
	return seq
}

// sent counts the requests that reached the requester.
func (re *refreshEnv) sent() int {
	re.req.mu.Lock()
	defer re.req.mu.Unlock()
	return len(re.req.reqs)
}

func (re *refreshEnv) due() *dueTick { return re.r.due[incKey(Inc(re.sh))] }

// TestRefreshCreatedShedTicks (A5, B27): a shed created after the loop's
// first scan, and never stopped, is first seen by a later scan, is due
// [0.75, 1.25) × interval later, and ticks then and every interval after,
// one refresh request each.
func TestRefreshCreatedShedTicks(t *testing.T) {
	re := newRefreshEnv(t)
	re.step()
	re.now = re.now.Add(time.Minute)
	re.create()
	re.now = re.now.Add(re.r.scan)
	re.step()
	at := re.now.Add(ival) // 0.75 × interval + half of 0.5 × interval
	if d := re.due(); d == nil || !d.at.Equal(at) {
		t.Fatalf("due %+v, want at %s", d, at)
	}
	re.now = at.Add(-time.Second)
	re.step()
	if n := re.sent(); n != 0 {
		t.Fatalf("%d requests before the shed was due", n)
	}
	re.now = at
	re.step()
	if got := re.req.reasons(); !slices.Equal(got, []string{gatecred.ReasonRefresh}) {
		t.Fatalf("requests %v", got)
	}
	if got := lineState(re.m.Lines(re.sh), "github"); got != config.GateCredentialHeld {
		t.Fatalf("github %q after the tick", got)
	}
	re.now = re.now.Add(ival)
	re.step()
	if n := re.sent(); n != 2 {
		t.Fatalf("%d requests after a second interval, want 2", n)
	}
}

// TestRefreshDueTimes (P-d): in the loop's first scan an incarnation is
// due in [0, interval) (the adopted sheds' spread); one seen later, or in
// a new boot, and after every tick, in [0.75, 1.25) × interval.
func TestRefreshDueTimes(t *testing.T) {
	for _, j := range []struct {
		name   string
		jitter func(d time.Duration) time.Duration
	}{{"low", func(time.Duration) time.Duration { return 1 }}, {"high", func(d time.Duration) time.Duration { return d - 1 }}} {
		t.Run(j.name, func(t *testing.T) {
			re := newRefreshEnv(t)
			var asked []time.Duration
			re.m.jitter = func(d time.Duration) time.Duration { asked = append(asked, d); return j.jitter(d) }
			re.create()
			start := re.now
			re.step()
			d := re.due()
			if d == nil || d.at.Before(start) || !d.at.Before(start.Add(ival)) || !slices.Equal(asked, []time.Duration{ival}) {
				t.Fatalf("first scan: due %+v (jitter asked %v), want in [0, %s)", d, asked, ival)
			}
			inRange := func(what string, from time.Time) {
				t.Helper()
				d := re.due()
				lo, hi := from.Add(ival*3/4), from.Add(ival*5/4)
				if d == nil || d.at.Before(lo) || !d.at.Before(hi) || asked[len(asked)-1] != ival/2 {
					t.Fatalf("%s: due %+v (jitter asked %v), want in [%s, %s)", what, d, asked, lo, hi)
				}
			}
			// The tick.
			re.now = d.at
			re.step()
			if re.sent() != 1 {
				t.Fatalf("%d requests at the due time", re.sent())
			}
			inRange("after the tick", re.now)
			// A stop and a start: another boot, first seen again.
			re.now = re.now.Add(time.Minute)
			bootBefore := re.due().Boot
			re.m.Store().Drop(Inc(re.sh))
			re.m.Store().Boot(Inc(re.sh), false)
			re.step()
			if re.due().Boot == bootBefore {
				t.Fatal("the new boot was not seen")
			}
			inRange("in a new boot", re.now)
		})
	}
}

// TestRefreshStoppedShedSendsNothing: a stopped shed's entry goes at the
// next scan (a push built for it after its stop does not bring it back),
// and it sends nothing; its next start lists it again.
func TestRefreshStoppedShedSendsNothing(t *testing.T) {
	re := newRefreshEnv(t)
	re.create()
	re.step()
	at := re.due().at
	re.host.mu.Lock()
	re.host.cur = nil
	re.host.mu.Unlock()
	re.m.Store().Drop(Inc(re.sh))
	if g := re.m.Attach(re.sh); g == nil {
		t.Fatal("no push built for the shed")
	}
	re.now = at.Add(re.r.scan)
	re.step()
	if d := re.due(); d != nil {
		t.Fatalf("a stopped shed is still scheduled: %+v", d)
	}
	if n := re.sent(); n != 0 {
		t.Fatalf("a stopped shed sent %d requests", n)
	}
	re.m.Store().Boot(Inc(re.sh), false)
	re.now = re.now.Add(re.r.scan)
	re.step()
	if re.due() == nil {
		t.Fatal("the started shed is not scheduled")
	}
}

// TestRefreshOnlyRunningGated (an open shed pays nothing): a thousand
// stopped and open sheds holding credentials of account-service people are
// never scheduled; the one running gated shed ticks at its own interval,
// and no line says sheds wait.
func TestRefreshOnlyRunningGated(t *testing.T) {
	re := newRefreshEnv(t)
	re.create()
	st := re.m.Store()
	for i := range 1000 {
		name := fmt.Sprintf("s%04d", i)
		re.createNamed(name)
		inc := gatecred.Incarnation{Name: name, CreatedAt: t0}
		if i%2 == 0 {
			st.Drop(inc) // stopped
			continue
		}
		// Open: its start's Prepare drops it, and it is never pushed.
		open := &config.Shed{Name: name, CreatedAt: t0, User: "alice", NetworkProfile: config.NetworkProfileOpen, Status: config.StatusRunning}
		if err := re.m.Prepare(open, false); err != nil {
			t.Fatal(err)
		}
		if re.m.Attach(open) != nil {
			t.Fatal("an open shed's push carries gate state")
		}
	}
	re.step()
	if len(re.r.due) != 1 || re.due() == nil {
		t.Fatalf("%d sheds scheduled, want only the running gated one", len(re.r.due))
	}
	first := re.due().at
	re.now = first
	re.step()
	re.now = first.Add(ival)
	re.step()
	if n := re.sent(); n != 2 || len(re.r.due) != 1 {
		t.Fatalf("%d requests, %d scheduled", n, len(re.r.due))
	}
	if strings.Contains(re.logs.String(), "wait to be asked") {
		t.Fatalf("log %q", re.logs.String())
	}
}

// TestRefreshLoopWaitsAndClose: the loop's first scan waits for ready (the
// start-up adoption's end); Close ends the loop; a second StartRefresh,
// and one after Close, start nothing.
func TestRefreshLoopWaitsAndClose(t *testing.T) {
	re := newRefreshEnv(t)
	re.m.now = time.Now
	re.m.jitter = func(time.Duration) time.Duration { return 0 }
	re.m.drain = time.Second
	re.create()
	ready := make(chan struct{})
	re.m.StartRefresh(40*time.Millisecond, ready)
	re.m.StartRefresh(40*time.Millisecond, nil)
	time.Sleep(150 * time.Millisecond)
	if n := re.sent(); n != 0 {
		t.Fatalf("%d requests before ready", n)
	}
	close(ready)
	deadline := time.Now().Add(5 * time.Second)
	for re.sent() < 2 && time.Now().Before(deadline) {
		time.Sleep(5 * time.Millisecond)
	}
	if n := re.sent(); n < 2 {
		t.Fatalf("%d requests after ready, want ticks", n)
	}
	re.m.Close()
	if !waitOn(&re.m.wg, time.After(time.Second)) {
		t.Fatal("the loop did not end at Close")
	}
	n := re.sent()
	re.m.StartRefresh(40*time.Millisecond, nil)
	time.Sleep(100 * time.Millisecond)
	if !waitOn(&re.m.wg, time.After(time.Second)) || re.sent() != n {
		t.Fatal("StartRefresh after Close started a loop")
	}
}

// TestRefreshTickFollowsAFailedTick (A6): a tick with no answer marks the
// shed source_offline, and the next tick is sent (the store's sequence
// numbers are never the test).
func TestRefreshTickFollowsAFailedTick(t *testing.T) {
	re := newRefreshEnv(t)
	re.create()
	re.req.failN = 1
	var busy bool
	re.req.beforeSend = func() { busy = re.m.inFlight(Inc(re.sh)) }
	if re.tickNow() == 0 {
		t.Fatal("the first tick was not sent")
	}
	if !busy || re.m.inFlight(Inc(re.sh)) {
		t.Fatalf("the tick was in flight while out: %v; after: %v", busy, re.m.inFlight(Inc(re.sh)))
	}
	if got := lineState(re.m.Lines(re.sh), "github"); got != sourceOff {
		t.Fatalf("after a failed tick github %q", got)
	}
	if re.tickNow() == 0 || re.sent() != 2 {
		t.Fatalf("the tick after a failed one: %d requests", re.sent())
	}
	if got := lineState(re.m.Lines(re.sh), "github"); got != config.GateCredentialHeld {
		t.Fatalf("github %q", got)
	}
}

// TestRefreshWaitsForAStartChain (A6): a start's request chain is in
// flight for its whole life: a tick meanwhile sends nothing; once the
// chain ends, ticks are sent again.
func TestRefreshWaitsForAStartChain(t *testing.T) {
	re := newRefreshEnv(t)
	re.create()
	hold, in := make(chan struct{}), make(chan struct{})
	var first atomic.Bool
	re.req.beforeSend = func() {
		if first.CompareAndSwap(false, true) {
			close(in)
			<-hold
		}
	}
	re.m.request(Inc(re.sh), re.boot(), gatecred.ReasonStart, re.m.Busy(Inc(re.sh)))
	<-in
	if seq := re.tickNow(); seq != 0 || re.sent() != 1 {
		t.Fatalf("a tick during the start chain: seq %d, %d requests", seq, re.sent())
	}
	close(hold)
	re.m.Wait()
	if seq := re.tickNow(); seq == 0 || !slices.Equal(re.req.reasons(), []string{gatecred.ReasonStart, gatecred.ReasonRefresh}) {
		t.Fatalf("after the chain: seq %d, requests %v", seq, re.req.reasons())
	}
}

// TestRefreshBusyBeforeTheChainsGoroutine (Z8): the chain counts as in
// flight before its goroutine runs, so a tick that takes the shed's lock
// first still sends nothing.
func TestRefreshBusyBeforeTheChainsGoroutine(t *testing.T) {
	re := newRefreshEnv(t)
	re.create()
	unlock := re.host.Lock(re.sh.Name)
	re.m.request(Inc(re.sh), re.boot(), gatecred.ReasonStart, re.m.Busy(Inc(re.sh)))
	if !re.m.inFlight(Inc(re.sh)) {
		unlock()
		re.m.Wait()
		t.Fatal("the chain is not in flight before its goroutine takes the lock")
	}
	unlock()
	re.m.Wait()
	if got := re.req.reasons(); !slices.Equal(got, []string{gatecred.ReasonStart}) {
		t.Fatalf("requests %v", got)
	}
	if re.m.inFlight(Inc(re.sh)) {
		t.Fatal("still in flight after the chain ended")
	}
}

// TestRefreshTickAfterTheDecisionToAsk (Z8, sol's H6 review 1): the
// start's AfterStart, and the request owed while the list was not trusted
// (sent when it is again), decide under the shed's lock to ask; a tick that
// takes the lock the moment it is released (the host's unlock hook) sends
// nothing: the request is in flight from that decision on.
func TestRefreshTickAfterTheDecisionToAsk(t *testing.T) {
	for _, path := range []string{"start", "trust returns"} {
		t.Run(path, func(t *testing.T) {
			re := newRefreshEnv(t)
			re.create()
			inc := Inc(re.sh)
			var tick uint64
			arm := func() {
				re.host.mu.Lock()
				re.host.onUnlock = func() { tick = re.tickNow() }
				re.host.mu.Unlock()
			}
			if path == "start" {
				arm()
				re.m.AfterStart(context.Background(), inc, re.boot())
			} else {
				re.known = false
				re.m.AfterStart(context.Background(), inc, re.boot())
				if _, _, owed := re.m.Store().WithheldState(inc); !owed {
					t.Fatal("set-up: the start's request is not owed")
				}
				re.known = true
				arm()
				re.m.ListPublished()
			}
			re.m.Wait()
			if tick != 0 || !slices.Equal(re.req.reasons(), []string{gatecred.ReasonStart}) {
				t.Fatalf("the tick at the unlock: seq %d; requests %v", tick, re.req.reasons())
			}
			if re.m.inFlight(inc) {
				t.Fatal("still in flight after the chain")
			}
		})
	}
}

// TestRefreshNoFlightLeftWhenNoneStarts: a start whose request cannot be
// started (the manager closed) leaves nothing in flight.
func TestRefreshNoFlightLeftWhenNoneStarts(t *testing.T) {
	re := newRefreshEnv(t)
	re.create()
	re.m.Close()
	re.m.AfterStart(context.Background(), Inc(re.sh), re.boot())
	if re.m.inFlight(Inc(re.sh)) || re.sent() != 0 {
		t.Fatalf("in flight %v, %d requests", re.m.inFlight(Inc(re.sh)), re.sent())
	}
}

// restarted is the env after a server restart while the shed and its gate
// run: the values unknown, so a push asks the gate to keep and Held
// decides (plan 045 G10).
func (re *refreshEnv) restarted() {
	re.t.Helper()
	re.restartServer()
	re.host.cur.Origin = delivery.OriginDirectory
	re.wire()
	if loaded, _ := re.m.Store().Values(Inc(re.sh)); loaded {
		re.t.Fatal("set-up: values known after the restart")
	}
}

// TestRefreshHeldAndATick (sol's H6 re-review): Held decides to ask
// (HeldAt) within a push, without the shed's lock; a tick that takes the
// lock before Held's goroutine does is seen by that goroutine's decision,
// made again under the lock: in flight (the tick's request out), or
// answered (its values applied). One request is out at a time, and only
// the tick's is sent.
func TestRefreshHeldAndATick(t *testing.T) {
	for _, tc := range []struct {
		name string
		out  bool // the tick's request is still out when Held's goroutine takes the lock
	}{{"tick in flight", true}, {"tick answered", false}} {
		t.Run(tc.name, func(t *testing.T) {
			re := newRefreshEnv(t)
			re.create()
			re.restarted()
			var n atomic.Int32
			first, second, release := make(chan struct{}), make(chan struct{}), make(chan struct{})
			if tc.out {
				re.req.beforeSend = func() {
					switch n.Add(1) {
					case 1:
						close(first)
					case 2:
						close(second)
					}
					<-release
				}
			}
			paused, resume := make(chan struct{}), make(chan struct{})
			re.m.heldWait = func() { close(paused); <-resume }
			re.m.Held(re.sh, nil) // decided: github is missing
			<-paused
			tick := make(chan uint64, 1)
			if tc.out {
				go func() { tick <- re.tickNow() }()
				<-first
			} else {
				tick <- re.tickNow()
			}
			close(resume)
			held := make(chan struct{})
			go func() { re.m.Wait(); close(held) }()
			select {
			case <-held:
			case <-second:
				close(release)
				t.Fatal("Held sent a second request while the tick's was out")
			}
			close(release)
			if seq := <-tick; seq == 0 {
				t.Fatal("the tick sent nothing")
			}
			re.m.Wait()
			if got := re.req.reasons(); !slices.Equal(got, []string{gatecred.ReasonRefresh}) {
				t.Fatalf("requests %v, want the tick's only", got)
			}
			if loaded, v := re.m.Store().Values(Inc(re.sh)); !loaded || len(v) != 1 {
				t.Fatalf("values %v %v", loaded, v)
			}
			if re.m.inFlight(Inc(re.sh)) {
				t.Fatal("still in flight")
			}
		})
	}
}

// TestRefreshHeldBurstOneChain: a burst of Held calls for one shed (each
// push's status) while its values are unknown starts one chain: one
// request, while the first is out and after.
func TestRefreshHeldBurstOneChain(t *testing.T) {
	re := newRefreshEnv(t)
	re.create()
	re.restarted()
	first, release := make(chan struct{}), make(chan struct{})
	var n atomic.Int32
	re.req.beforeSend = func() {
		if n.Add(1) == 1 {
			close(first)
		}
		<-release
	}
	var wg sync.WaitGroup
	for range 20 {
		wg.Add(1)
		go func() { defer wg.Done(); re.m.Held(re.sh, []string{"other"}) }()
	}
	wg.Wait()
	<-first
	for range 20 {
		re.m.Held(re.sh, nil) // while the first is out
	}
	close(release)
	re.m.Wait()
	for range 20 {
		re.m.Held(re.sh, nil) // after it was answered
	}
	re.m.Wait()
	if got := re.req.reasons(); !slices.Equal(got, []string{gatecred.ReasonRefresh}) {
		t.Fatalf("requests %v, want one", got)
	}
}

// TestRefreshHeldCloseWhileWaiting: Close while Held's goroutine waits
// for the shed's lock: Close waits for it (it is tracked), and it sends
// nothing and leaves nothing in flight.
func TestRefreshHeldCloseWhileWaiting(t *testing.T) {
	re := newRefreshEnv(t)
	re.create()
	re.restarted()
	unlock := re.host.Lock(re.sh.Name)
	waiting := make(chan struct{})
	re.m.heldWait = func() { close(waiting) }
	re.m.Held(re.sh, nil)
	<-waiting
	closed := make(chan struct{})
	go func() { re.m.Close(); close(closed) }()
	for !re.m.closing() {
		time.Sleep(time.Millisecond)
	}
	select {
	case <-closed:
		unlock()
		t.Fatal("Close returned while Held's goroutine waited on the shed's lock")
	case <-time.After(100 * time.Millisecond):
	}
	unlock()
	<-closed
	if n := re.sent(); n != 0 || re.m.inFlight(Inc(re.sh)) {
		t.Fatalf("%d requests, in flight %v", n, re.m.inFlight(Inc(re.sh)))
	}
}

// TestRefreshDuringAProvision (A6): from a provision's dispatch (Asking,
// with Busy raised under the shed's lock, as GateAsking does) to its
// answer, a tick sends nothing, and the provision's answer applies.
func TestRefreshDuringAProvision(t *testing.T) {
	re := newRefreshEnv(t)
	re.create()
	inc := Inc(re.sh)
	st := re.m.Store()
	unlock := re.host.Lock(re.sh.Name)
	seq, err := st.Asking(inc, re.boot(), "alice")
	if err != nil {
		t.Fatal(err)
	}
	done := re.m.Busy(inc)
	unlock()
	if s := re.tickNow(); s != 0 || re.sent() != 0 {
		t.Fatalf("a tick during the provision: seq %d, %d requests", s, re.sent())
	}
	owner, metas, _ := st.Credentials(inc)
	if !st.Current(inc, seq) {
		t.Fatal("the provision's request is stale")
	}
	loaded, _, _, err := st.ReplaceAndLoad(inc, owner, "", metas, seq, []gatecred.Value{{Name: "github", Value: sentinel}})
	if err != nil || !loaded {
		t.Fatalf("the provision's answer: loaded %v, %v", loaded, err)
	}
	done()
	done() // idempotent
	if s := re.tickNow(); s == 0 {
		t.Fatal("no tick after the provision settled")
	}
}

// TestRefreshSkips (P-g): a shed marked not_asked, and a person bound to a
// machine (Periodic false), send nothing.
func TestRefreshSkips(t *testing.T) {
	for _, c := range []struct {
		name string
		set  func(t *testing.T, re *refreshEnv)
	}{
		{"not asked", func(t *testing.T, re *refreshEnv) {
			if err := re.m.Store().SetNotAsked(Inc(re.sh), true); err != nil {
				t.Fatal(err)
			}
		}},
		{"not on the timer", func(_ *testing.T, re *refreshEnv) { re.req.periodic = false }},
	} {
		t.Run(c.name, func(t *testing.T) {
			re := newRefreshEnv(t)
			re.create()
			c.set(t, re)
			if s := re.tickNow(); s != 0 || re.sent() != 0 {
				t.Fatalf("seq %d, %d requests", s, re.sent())
			}
		})
	}
}

// TestRefreshScriptStartAcrossTrustLoss (A7): a shed a script key started
// is not_asked: a tick while the list is not trusted owes nothing, and
// neither the list's return nor a tick after it asks; its values stay
// missing.
func TestRefreshScriptStartAcrossTrustLoss(t *testing.T) {
	re := newRefreshEnv(t)
	re.create()
	re.start(scriptKey())
	re.known = false
	if s := re.tickNow(); s != 0 {
		t.Fatal("a tick was sent while the list was not trusted")
	}
	if _, _, owed := re.m.Store().WithheldState(Inc(re.sh)); owed {
		t.Fatal("a tick owed a request")
	}
	re.known = true
	re.m.ListPublished()
	re.m.Wait()
	re.tickNow()
	if n := re.sent(); n != 0 {
		t.Fatalf("%d requests for a shed a script key started", n)
	}
	if loaded, vs := re.m.Store().Values(Inc(re.sh)); loaded && len(vs) != 0 {
		t.Fatalf("values loaded: %d", len(vs))
	}
	if got := lineState(re.m.Lines(re.sh), "github"); got != config.GateCredentialMissing+"/"+config.GateCredentialReasonNotAsked {
		t.Fatalf("github %q", got)
	}
}

// TestRefreshUntrustedOwesNothing (A7): a person's shed's tick while the
// list is not trusted sends nothing and owes nothing, so the list's
// return asks nobody; the next tick asks.
func TestRefreshUntrustedOwesNothing(t *testing.T) {
	re := newRefreshEnv(t)
	re.create()
	re.known = false
	if s := re.tickNow(); s != 0 {
		t.Fatal("a tick was sent while the list was not trusted")
	}
	if _, _, owed := re.m.Store().WithheldState(Inc(re.sh)); owed {
		t.Fatal("a tick owed a request")
	}
	re.known = true
	re.m.ListPublished()
	re.m.Wait()
	if n := re.sent(); n != 0 {
		t.Fatalf("the list's return sent %d requests", n)
	}
	if re.tickNow() == 0 {
		t.Fatal("the next tick was not sent")
	}
}

// TestRefreshTrustLostWhileOut (Z8): the list stops being trusted while a
// tick is out: its answer is not loaded and nothing is owed. A start's
// request in the same case owes (unchanged).
func TestRefreshTrustLostWhileOut(t *testing.T) {
	re := newRefreshEnv(t)
	re.create()
	inc := Inc(re.sh)
	re.req.beforeSend = func() { re.known = false }
	re.tickNow()
	if re.sent() != 1 {
		t.Fatalf("%d requests", re.sent())
	}
	if loaded, vs := re.m.Store().Values(inc); loaded && len(vs) != 0 {
		t.Fatal("the tick's answer was loaded")
	}
	if _, _, owed := re.m.Store().WithheldState(inc); owed {
		t.Fatal("the tick owed a request")
	}
	// The same for a start's request (no retries in tests): owed.
	re.known = true
	seq, _ := re.m.requestOnce(inc, re.boot(), gatecred.ReasonStart, 0, false)
	if seq == 0 {
		t.Fatal("the start's request was not sent")
	}
	if _, _, owed := re.m.Store().WithheldState(inc); !owed {
		t.Fatal("the start's request was not owed")
	}
}

// TestRefreshCap (Z10): at most 8 ticks start in any second and 8 are out
// at once; the rest stay due (oldest first next time), and one line an
// hour says how many wait.
func TestRefreshCap(t *testing.T) {
	re := newRefreshEnv(t)
	re.m.jitter = func(time.Duration) time.Duration { return 0 }
	var locks atomic.Int32
	re.host.onLock = func() { locks.Add(1) }
	for i := range 20 {
		re.createNamed("s" + string(rune('a'+i)))
	}
	waitLines := func() int { return strings.Count(re.logs.String(), "wait to be asked for their values again") }
	if w := re.step(); w != time.Second || locks.Load() != 8 {
		t.Fatalf("first second: %d ticks, wait %s", locks.Load(), w)
	}
	if !strings.Contains(re.logs.String(), "12 running gated shed(s) wait") || waitLines() != 1 {
		t.Fatalf("log %q", re.logs.String())
	}
	re.now = re.now.Add(500 * time.Millisecond)
	re.step()
	if locks.Load() != 8 || waitLines() != 1 {
		t.Fatalf("within the same second: %d ticks, %d lines", locks.Load(), waitLines())
	}
	re.now = re.now.Add(500 * time.Millisecond)
	re.step()
	if locks.Load() != 16 {
		t.Fatalf("second second: %d ticks", locks.Load())
	}
	// No free slot: nothing starts, the rest stay due.
	for range refreshAtOnce {
		re.r.slots <- struct{}{}
	}
	re.now = re.now.Add(time.Second)
	re.step()
	if locks.Load() != 16 {
		t.Fatalf("with no free slot: %d ticks", locks.Load())
	}
	for range refreshAtOnce {
		<-re.r.slots
	}
	re.now = re.now.Add(time.Second)
	if w := re.step(); locks.Load() != 20 || w == time.Second {
		t.Fatalf("third pass: %d ticks, wait %s", locks.Load(), w)
	}
	if waitLines() != 1 {
		t.Fatalf("%d wait lines within the hour", waitLines())
	}
}

// TestRefreshOutageAcrossStopAndStart (A15): reasons an answer gave do not
// outlive a stop: after a start under an outage the credentials read
// source_offline, not the last answer's not_in_answer.
func TestRefreshOutageAcrossStopAndStart(t *testing.T) {
	h := newHostedEnv(t)
	h.ask(answerWith(gateOf("github")))
	if got := h.states(); got != [2]string{held, notInAnswer} {
		t.Fatalf("set-up: %v", got)
	}
	inc := Inc(h.sh)
	h.m.Store().Drop(inc)
	h.m.Store().Boot(inc, true)
	h.stub.set(statusOnly(delivery.HostedOffline))
	h.m.request(inc, h.boot(), gatecred.ReasonStart, h.m.Busy(inc))
	h.m.Wait()
	if got := h.states(); got != [2]string{sourceOff, sourceOff} {
		t.Fatalf("after a stop and a start under an outage: %v", got)
	}
}
