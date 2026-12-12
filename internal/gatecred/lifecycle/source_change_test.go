package lifecycle

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"sync"
	"testing"
	"time"

	"github.com/charliek/shed/internal/config"
	"github.com/charliek/shed/internal/delivery"
	"github.com/charliek/shed/internal/gatecred"
)

// A person's source changing hands (plan 048 A10, Z5): SourceChanged
// unloads before it returns, then pushes and asks the source now chosen
// once; start-up compares an adopted shed's recorded source.

var machine1 = gatecred.SourceMachine("m1")

const (
	missingOffline = config.GateCredentialMissing + "/" + config.GateCredentialReasonSourceOffline
	missingNotAsk  = config.GateCredentialMissing + "/" + config.GateCredentialReasonNotAsked
)

// newHandOffEnv is a running gated shed of the person alice whose github
// value the account service gave (held), with no retries.
func newHandOffEnv(t *testing.T) *refreshEnv {
	t.Helper()
	re := newRefreshEnv(t)
	re.create()
	if re.tickNow() == 0 {
		t.Fatal("set-up: no value asked for")
	}
	if got := lineState(re.m.Lines(re.sh), "github"); got != config.GateCredentialHeld {
		t.Fatalf("set-up: github %q", got)
	}
	re.req.mu.Lock()
	re.req.reqs = nil
	re.req.mu.Unlock()
	return re
}

// recordSource is the shed's record's source on disk.
func (re *refreshEnv) recordSource() string {
	re.t.Helper()
	data, err := os.ReadFile(filepath.Join(re.root, re.sh.Name, gatecred.FileName))
	if err != nil {
		re.t.Fatal(err)
	}
	var rec struct {
		Source *string `json:"source"`
	}
	if err := json.Unmarshal(data, &rec); err != nil {
		re.t.Fatal(err)
	}
	if rec.Source == nil {
		return "<none>"
	}
	return *rec.Source
}

func (re *refreshEnv) requests() []gatecred.ValuesRequest {
	re.req.mu.Lock()
	defer re.req.mu.Unlock()
	return append([]gatecred.ValuesRequest(nil), re.req.reqs...)
}

// TestSourceChangedUnloadsBeforeItReturns (Z5 b): with the shed's lock
// held elsewhere (so nothing in the background can run), SourceChanged has
// already taken the values from the store, made them read missing
// (source_offline) and written the record's new source when it returns:
// the route that changed the binding answers after that. Once the lock is
// free the shed is pushed with an empty set (never keep) and one refresh
// asks the source now chosen; until it answers the credential reads
// missing (source_offline), and its answer is held.
func TestSourceChangedUnloadsBeforeItReturns(t *testing.T) {
	re := newHandOffEnv(t)
	re.req.hold = true
	pushes, _ := re.host.counts()
	re.host.locks.Lock()
	re.m.SourceChanged("alice", machine1)
	if loaded, v := re.m.Store().Values(Inc(re.sh)); !loaded || len(v) != 0 {
		t.Fatalf("SourceChanged returned with the values loaded %v, %d of them", loaded, len(v))
	}
	if got := lineState(re.m.Lines(re.sh), "github"); got != missingOffline {
		t.Fatalf("github %q when SourceChanged returned", got)
	}
	if got := re.recordSource(); got != machine1 {
		t.Fatalf("the record names %q when SourceChanged returned", got)
	}
	if p, _ := re.host.counts(); p != pushes || len(re.requests()) != 0 {
		t.Fatal("the push or the request did not wait for the shed's lock")
	}
	re.host.locks.Unlock()
	re.m.Wait()
	p, closes := re.host.counts()
	re.host.mu.Lock()
	last := re.host.last
	re.host.mu.Unlock()
	if p != pushes+1 || closes != 0 || last == nil || last.Values == nil || last.Values.Keep || len(last.Values.Values) != 0 {
		t.Fatalf("pushes %d (was %d), closes %d, last %+v: want one push of an empty set", p, pushes, closes, last)
	}
	reqs := re.requests()
	if len(reqs) != 1 || reqs[0].Reason != gatecred.ReasonRefresh {
		t.Fatalf("requests %+v, want one refresh", reqs)
	}
	if got := lineState(re.m.Lines(re.sh), "github"); got != missingOffline {
		t.Fatalf("github %q before the new source answers", got)
	}
	if err := reqs[0].Apply(context.Background(), []gatecred.Value{{Name: "github", Value: sentinel + "new"}}, nil, nil); err != nil {
		t.Fatal(err)
	}
	if _, v := re.m.Store().Values(Inc(re.sh)); len(v) != 1 || v[0].Value != sentinel+"new" ||
		lineState(re.m.Lines(re.sh), "github") != config.GateCredentialHeld {
		t.Fatalf("the new source's answer: %v, github %q", v, lineState(re.m.Lines(re.sh), "github"))
	}
}

// noSourceFirst is a requester whose first answer is ErrNoGateSource (a
// machine just bound, not connected yet), then the value.
type noSourceFirst struct {
	mu   sync.Mutex
	reqs []gatecred.ValuesRequest
	// lines are the shed's lines read at each request.
	lines []string
	read  func() string
}

func (r *noSourceFirst) Periodic(string, string) bool { return false }
func (r *noSourceFirst) RequestValues(ctx context.Context, req gatecred.ValuesRequest) error {
	r.mu.Lock()
	r.reqs = append(r.reqs, req)
	r.lines = append(r.lines, r.read())
	n := len(r.reqs)
	r.mu.Unlock()
	if n == 1 {
		return fmt.Errorf("not sent: %w", delivery.ErrNoGateSource)
	}
	return req.Apply(ctx, []gatecred.Value{{Name: "github", Value: sentinel}}, nil, nil)
}

// TestSourceChangedChainRetries (A10): the one chain to the source now
// chosen is the usual one: a machine just bound and not connected answers
// ErrNoGateSource, which is a failed request (missing, source_offline) and
// retried; the retry's answer is held.
func TestSourceChangedChainRetries(t *testing.T) {
	re := newHandOffEnv(t)
	re.m.retry = []time.Duration{time.Millisecond}
	req := &noSourceFirst{read: func() string { return lineState(re.m.Lines(re.sh), "github") }}
	re.m.SetRequester(req)
	re.m.SourceChanged("alice", machine1)
	re.m.Wait()
	req.mu.Lock()
	reqs, lines := req.reqs, req.lines
	req.mu.Unlock()
	if len(reqs) != 2 || reqs[0].Reason != gatecred.ReasonRefresh || reqs[1].Reason != gatecred.ReasonRefresh {
		t.Fatalf("requests %+v, want a refresh and its retry", reqs)
	}
	if lines[1] != missingOffline {
		t.Fatalf("github %q between the failure and the retry", lines[1])
	}
	if got := lineState(re.m.Lines(re.sh), "github"); got != config.GateCredentialHeld {
		t.Fatalf("github %q after the retry", got)
	}
}

// TestSourceChangedNotAskedShed (A10 as carried): a shed started by a
// script key or a service client (not_asked) loses its values and is
// pushed, but gets no request.
func TestSourceChangedNotAskedShed(t *testing.T) {
	re := newHandOffEnv(t)
	if err := re.m.Store().SetNotAsked(Inc(re.sh), true); err != nil {
		t.Fatal(err)
	}
	pushes, _ := re.host.counts()
	re.m.SourceChanged("alice", machine1)
	re.m.Wait()
	if p, _ := re.host.counts(); p != pushes+1 {
		t.Fatalf("pushes %d, want %d", p, pushes+1)
	}
	if n := len(re.requests()); n != 0 {
		t.Fatalf("%d requests for a not_asked shed", n)
	}
	if loaded, v := re.m.Store().Values(Inc(re.sh)); !loaded || len(v) != 0 || lineState(re.m.Lines(re.sh), "github") != missingNotAsk {
		t.Fatalf("values %v, github %q", v, lineState(re.m.Lines(re.sh), "github"))
	}
}

// TestSourceChangedStoppedShed: a stopped shed's record names the new
// source, and it gets no push and no request (its next start asks).
func TestSourceChangedStoppedShed(t *testing.T) {
	re := newHandOffEnv(t)
	re.m.Store().Drop(Inc(re.sh))
	re.host.mu.Lock()
	re.host.cur = nil
	re.host.mu.Unlock()
	pushes, _ := re.host.counts()
	re.m.SourceChanged("alice", gatecred.SourceService)
	re.m.Wait()
	if p, _ := re.host.counts(); p != pushes || len(re.requests()) != 0 {
		t.Fatalf("a stopped shed: %d pushes (was %d), %d requests", p, pushes, len(re.requests()))
	}
	if got := re.recordSource(); got != gatecred.SourceService {
		t.Fatalf("record source %q", got)
	}
}

// TestSourceChangedPushFailureCloses (A10, Z6): when the gate does not take
// the push without the values, the shed is closed at its gate, and nothing
// is asked.
func TestSourceChangedPushFailureCloses(t *testing.T) {
	re := newHandOffEnv(t)
	re.host.mu.Lock()
	re.host.pushErr = errors.New("gate down")
	re.host.mu.Unlock()
	re.m.SourceChanged("alice", machine1)
	re.m.Wait()
	if _, closes := re.host.counts(); closes != 1 {
		t.Fatalf("closes %d, want 1", closes)
	}
	if n := len(re.requests()); n != 0 {
		t.Fatalf("%d requests after the shed was closed", n)
	}
}

// TestSourceChangedOldAnswerIsStale (Z5): a request out to the old source
// when the source changes is stale: its line is no longer sent (Live), and
// its answer, arriving after the change, is not applied; the new source's
// is.
func TestSourceChangedOldAnswerIsStale(t *testing.T) {
	re := newHandOffEnv(t)
	re.req.hold = true
	if re.tickNow() == 0 {
		t.Fatal("set-up: no tick")
	}
	old := re.requests()[0]
	re.m.SourceChanged("alice", machine1)
	re.m.Wait()
	reqs := re.requests()
	if len(reqs) != 2 {
		t.Fatalf("%d requests, want the old one and the new source's", len(reqs))
	}
	if old.Live() {
		t.Fatal("the old source's request is still live")
	}
	if err := old.Apply(context.Background(), []gatecred.Value{{Name: "github", Value: sentinel + "old"}}, nil, nil); !errors.Is(err, gatecred.ErrStale) {
		t.Fatalf("the old source's answer = %v, want stale", err)
	}
	if _, v := re.m.Store().Values(Inc(re.sh)); len(v) != 0 {
		t.Fatalf("the old source's answer was applied: %d values", len(v))
	}
	if err := reqs[1].Apply(context.Background(), []gatecred.Value{{Name: "github", Value: sentinel + "new"}}, nil, nil); err != nil {
		t.Fatal(err)
	}
	if _, v := re.m.Store().Values(Inc(re.sh)); len(v) != 1 || v[0].Value != sentinel+"new" {
		t.Fatalf("values %v after the new source's answer", v)
	}
}

// TestSourceChangedAtStartUp (Z5 c): after a server restart, the first push
// of an adopted shed whose record names another source than its owner's
// now carries an empty set (never keep), the record then names the current
// source, and once that push is acknowledged the shed is asked once. A record of the
// same source, and one without the member (before v0.17) whose person is
// bound to a machine, are kept: the push asks the gate to keep its values,
// and nothing is asked.
func TestSourceChangedAtStartUp(t *testing.T) {
	for _, c := range []struct {
		name     string
		recorded string
		current  string
		unloaded bool
	}{
		{"service, now bound", gatecred.SourceService, machine1, true},
		{"machine, now unbound", machine1, gatecred.SourceService, true},
		{"before v0.17, now unbound", "", gatecred.SourceService, true},
		{"the same", machine1, machine1, false},
		{"before v0.17, bound", "", machine1, false},
	} {
		t.Run(c.name, func(t *testing.T) {
			re := newHandOffEnv(t)
			_, metas, _ := re.m.Store().Credentials(Inc(re.sh))
			if err := re.m.Store().Replace(Inc(re.sh), gatecred.Owner{User: "alice", Origin: delivery.OriginDirectory}, c.recorded, metas); err != nil {
				t.Fatal(err)
			}
			re.restartServer()
			re.host.cur.Origin = delivery.OriginDirectory
			re.wire()
			re.req.hold = true
			var asked []string
			re.m.SetSourceOf(func(user string) (string, bool) { asked = append(asked, user); return c.current, true })
			// The adoption's first push.
			if err := re.host.Push(context.Background(), re.sh); err != nil {
				t.Fatal(err)
			}
			re.host.mu.Lock()
			first := re.host.last
			re.host.mu.Unlock()
			re.m.Wait()
			pushes, _ := re.host.counts()
			reqs := re.requests()
			if !c.unloaded {
				if first == nil || first.Values == nil || !first.Values.Keep || pushes != 1 || len(reqs) != 0 || re.recordSource() != orNone(c.recorded) {
					t.Fatalf("kept: first push %+v, %d pushes, %d requests, record %q", first, pushes, len(reqs), re.recordSource())
				}
				return
			}
			if first == nil || first.Values == nil || first.Values.Keep || len(first.Values.Values) != 0 {
				t.Fatalf("the adoption's push %+v: want an empty set", first)
			}
			// The adoption's acknowledged push delivers the removal; the
			// hand-off asks once (and may push the empty set once more if
			// it ran before that acknowledgement).
			if pushes < 1 || pushes > 2 || len(reqs) != 1 || reqs[0].Reason != gatecred.ReasonRefresh || re.recordSource() != c.current || re.pending() {
				t.Fatalf("%d pushes, requests %+v, record %q", pushes, reqs, re.recordSource())
			}
			if got := lineState(re.m.Lines(re.sh), "github"); got != missingOffline {
				t.Fatalf("github %q", got)
			}
			// A later push compares nothing again: the values are known.
			if err := re.host.Push(context.Background(), re.sh); err != nil {
				t.Fatal(err)
			}
			re.m.Wait()
			if len(re.requests()) != 1 || len(asked) != 1 {
				t.Fatalf("a later push asked again (%d requests, compared %d times)", len(re.requests()), len(asked))
			}
		})
	}
}

func orNone(s string) string {
	if s == "" {
		return "<none>"
	}
	return s
}

// pending is whether the shed's record has a source change's removal
// pending, as the store reads it.
func (re *refreshEnv) pending() bool {
	re.t.Helper()
	st, err := re.m.Store().Snapshot(Inc(re.sh))
	if err != nil {
		re.t.Fatal(err)
	}
	return st.RemovalPending
}

// TestStopBeforeTheRemovalReachedTheGate (H6b review, grok 1): the server
// stops after a source change unloaded the store (the record names the new
// source) and before the gate took the shed's state without the values.
// The next server's adoption push carries the empty set, never keep, even
// though the record's source is its owner's; its acknowledgement ends the
// removal, and the shed is asked once. A server after that
// one keeps the values (keep).
func TestStopBeforeTheRemovalReachedTheGate(t *testing.T) {
	for _, c := range []struct{ name, from, to string }{
		{"bind", gatecred.SourceService, machine1},
		{"move", machine1, gatecred.SourceMachine("m2")},
		{"unbind", machine1, gatecred.SourceService},
	} {
		t.Run(c.name, func(t *testing.T) {
			re := newHandOffEnv(t)
			_, metas, _ := re.m.Store().Credentials(Inc(re.sh))
			if err := re.m.Store().Replace(Inc(re.sh), gatecred.Owner{User: "alice", Origin: delivery.OriginDirectory}, c.from, metas); err != nil {
				t.Fatal(err)
			}
			re.m.Store().Load(Inc(re.sh), re.m.Store().Begin(Inc(re.sh)), []gatecred.Value{{Name: "github", Value: sentinel}})
			old, oldHost := re.m, re.host
			pushes, _ := oldHost.counts()
			// The hand-off cannot take the shed's lock before the stop.
			oldHost.locks.Lock()
			old.SourceChanged("alice", c.to)
			if !re.pending() || re.recordSource() != c.to {
				t.Fatalf("after the change: pending %v, record %q", re.pending(), re.recordSource())
			}
			stopped := make(chan struct{})
			go func() { old.Close(); close(stopped) }()
			for !old.closing() {
				time.Sleep(time.Millisecond)
			}
			oldHost.locks.Unlock()
			<-stopped
			if p, _ := oldHost.counts(); p != pushes {
				t.Fatalf("the stopping server pushed %d times", p-pushes)
			}

			re.restartServer()
			re.host.cur.Origin = delivery.OriginDirectory
			re.wire()
			re.req.hold = true
			re.m.SetSourceOf(func(string) (string, bool) { return c.to, true })
			if err := re.host.Push(context.Background(), re.sh); err != nil {
				t.Fatal(err)
			}
			re.host.mu.Lock()
			first := re.host.last
			re.host.mu.Unlock()
			if first == nil || first.Values == nil || first.Values.Keep || len(first.Values.Values) != 0 {
				t.Fatalf("the adoption's push %+v: want an empty set", first)
			}
			re.m.Wait()
			// The adoption's push delivers the removal; the worker it
			// starts may push the same empty set once more if it runs
			// before that push's acknowledgement (no lock orders them).
			re.host.mu.Lock()
			last := re.host.last
			re.host.mu.Unlock()
			if p, _ := re.host.counts(); p < 1 || p > 2 || last == nil || last.Values == nil || last.Values.Keep || len(last.Values.Values) != 0 {
				t.Fatalf("%d pushes, last %+v: want the adoption's (and at most one more), all of the empty set", p, last)
			}
			if reqs := re.requests(); len(reqs) != 1 || reqs[0].Reason != gatecred.ReasonRefresh {
				t.Fatalf("requests %+v, want one refresh", reqs)
			}
			if re.pending() || re.recordSource() != c.to {
				t.Fatalf("after the acknowledged push: pending %v, record %q", re.pending(), re.recordSource())
			}

			// The next server keeps what the gate holds.
			re.restartServer()
			re.host.cur.Origin = delivery.OriginDirectory
			re.wire()
			re.m.SetSourceOf(func(string) (string, bool) { return c.to, true })
			if err := re.host.Push(context.Background(), re.sh); err != nil {
				t.Fatal(err)
			}
			re.host.mu.Lock()
			last = re.host.last
			re.host.mu.Unlock()
			if last == nil || last.Values == nil || !last.Values.Keep {
				t.Fatalf("a server after the removal pushed %+v, want keep", last)
			}
		})
	}
}

// TestPendingRemovalOfAStoppedShed (H6b review, grok 1): a stopped shed
// gets no push from a source change; its removal stays pending (across a
// server restart) until its next start's first push is acknowledged.
func TestPendingRemovalOfAStoppedShed(t *testing.T) {
	re := newHandOffEnv(t)
	re.m.Store().Drop(Inc(re.sh))
	re.host.mu.Lock()
	re.host.cur = nil
	re.host.mu.Unlock()
	re.m.SourceChanged("alice", machine1)
	re.m.Wait()
	if !re.pending() {
		t.Fatal("a stopped shed's removal is not pending")
	}
	re.restartServer()
	re.host.cur.Origin = delivery.OriginDirectory
	re.wire()
	if !re.pending() {
		t.Fatal("the next server does not read the removal pending")
	}
	// Its start: a new boot, and the boot's first push.
	re.m.Store().Boot(Inc(re.sh), false)
	if err := re.host.Push(context.Background(), re.sh); err != nil {
		t.Fatal(err)
	}
	re.host.mu.Lock()
	last := re.host.last
	re.host.mu.Unlock()
	if last == nil || last.Values == nil || last.Values.Keep || re.pending() {
		t.Fatalf("the start's push %+v, pending %v", last, re.pending())
	}
}

// TestHandOffRetriesAnUnreadableRecord (H6b review, grok 2): a hand-off
// whose read of the shed fails is made again after the request chain's
// delays: the push without the values follows once the record reads, then
// the one request, and the removal is done.
func TestHandOffRetriesAnUnreadableRecord(t *testing.T) {
	re := newHandOffEnv(t)
	re.m.retry = []time.Duration{time.Millisecond, time.Millisecond}
	re.req.hold = true
	pushes, _ := re.host.counts()
	re.host.mu.Lock()
	re.host.curErr, re.host.curFails = errors.New("metadata unreadable"), 2
	re.host.mu.Unlock()
	re.m.SourceChanged("alice", machine1)
	re.m.Wait()
	re.host.mu.Lock()
	last := re.host.last
	re.host.mu.Unlock()
	if p, _ := re.host.counts(); p != pushes+1 || last == nil || last.Values == nil || last.Values.Keep || len(last.Values.Values) != 0 {
		t.Fatalf("pushes %d (was %d), last %+v: want one push of an empty set", p, pushes, last)
	}
	if reqs := re.requests(); len(reqs) != 1 || re.pending() {
		t.Fatalf("requests %d, pending %v", len(reqs), re.pending())
	}
}

// TestHandOffRetriesARefusedPushAndClose (H6b review, CodeRabbit): a push
// and a close the gate both refuse are tried again, past the last delay,
// until the push is taken; no request goes out before it, one after, and
// the removal is done.
func TestHandOffRetriesARefusedPushAndClose(t *testing.T) {
	re := newHandOffEnv(t)
	re.m.retry = []time.Duration{time.Millisecond}
	re.req.hold = true
	re.host.mu.Lock()
	re.host.pushFailN, re.host.pushFailErr, re.host.closeErr = 3, errors.New("gate refused"), errors.New("close refused")
	re.host.onCurrent = func(context.Context) {
		if n := len(re.requests()); n != 0 {
			t.Errorf("%d requests before the push was taken", n)
		}
	}
	re.host.mu.Unlock()
	re.m.SourceChanged("alice", machine1)
	re.m.Wait()
	if _, closes := re.host.counts(); closes != 3 {
		t.Fatalf("closes %d, want one per refused push", closes)
	}
	if reqs := re.requests(); len(reqs) != 1 || re.pending() {
		t.Fatalf("requests %d, pending %v", len(reqs), re.pending())
	}
}

// TestHandOffAfterAnApplyOfTheOldSource (H6b review): an answer of the
// replaced source applied just before the change, its push still out
// under the shed's lock when the change unloads the store, cannot leave
// the gate holding its values: the hand-off's push follows it under the
// same lock, carries the empty set, and its acknowledgement (not the
// apply's) ends the removal.
func TestHandOffAfterAnApplyOfTheOldSource(t *testing.T) {
	re := newHandOffEnv(t)
	re.req.hold = true
	if re.tickNow() == 0 {
		t.Fatal("set-up: no tick")
	}
	old := re.requests()[0]
	block, pushing := make(chan struct{}), make(chan struct{}, 4)
	re.host.mu.Lock()
	re.host.block, re.host.pushing = block, pushing
	re.host.mu.Unlock()
	applied := make(chan error, 1)
	go func() {
		applied <- old.Apply(context.Background(), []gatecred.Value{{Name: "github", Value: sentinel + "old"}}, nil, nil)
	}()
	<-pushing // the apply's push, built with the old value, waits
	re.m.SourceChanged("alice", machine1)
	if !re.pending() {
		t.Fatal("the removal is not pending")
	}
	re.host.mu.Lock()
	re.host.pushing = nil
	re.host.mu.Unlock()
	close(block)
	if err := <-applied; err != nil {
		t.Fatalf("the apply = %v", err)
	}
	re.m.Wait()
	re.host.mu.Lock()
	last := re.host.last
	re.host.mu.Unlock()
	if last == nil || last.Values == nil || last.Values.Keep || len(last.Values.Values) != 0 {
		t.Fatalf("the gate's last state %+v: want the empty set", last)
	}
	if re.pending() {
		t.Fatal("the removal is still pending")
	}
	if reqs := re.requests(); len(reqs) != 2 {
		t.Fatalf("%d requests, want the old source's and one to the new", len(reqs))
	}
}

// workers is the number of hand-off workers registered.
func (re *refreshEnv) workers() int {
	re.m.hmu.Lock()
	defer re.m.hmu.Unlock()
	return len(re.m.handOffs)
}

// TestHandOffBurstIsOneWorker (H6b re-review, sol 4): ten source changes
// of the person while the shed's lock is held start one worker, which
// delivers the latest removal with one push and asks once.
func TestHandOffBurstIsOneWorker(t *testing.T) {
	re := newHandOffEnv(t)
	re.req.hold = true
	pushes, _ := re.host.counts()
	re.host.locks.Lock()
	for i := range 10 {
		re.m.SourceChanged("alice", gatecred.SourceMachine(fmt.Sprintf("m%d", i)))
	}
	if n := re.workers(); n != 1 {
		t.Fatalf("%d workers for ten changes", n)
	}
	re.host.locks.Unlock()
	re.m.Wait()
	if p, _ := re.host.counts(); p != pushes+1 {
		t.Fatalf("%d pushes, want one", p-pushes)
	}
	if reqs := re.requests(); len(reqs) != 1 || re.pending() || re.workers() != 0 {
		t.Fatalf("requests %d, pending %v, workers %d", len(reqs), re.pending(), re.workers())
	}
	if re.recordSource() != gatecred.SourceMachine("m9") {
		t.Fatalf("record %q", re.recordSource())
	}
}

// TestHandOffReadsPastTheOldBudget (H6b re-review, sol 2): reads that fail
// for more tries than the request chain has delays are tried again (the
// last delay repeated) until the record reads; the removal is delivered
// and the new source asked once.
func TestHandOffReadsPastTheOldBudget(t *testing.T) {
	re := newHandOffEnv(t)
	re.m.retry = []time.Duration{time.Millisecond, time.Millisecond}
	re.req.hold = true
	pushes, _ := re.host.counts()
	re.host.mu.Lock()
	re.host.curErr, re.host.curFails = errors.New("metadata unreadable"), 8
	re.host.mu.Unlock()
	re.m.SourceChanged("alice", machine1)
	re.m.Wait()
	re.host.mu.Lock()
	last := re.host.last
	re.host.mu.Unlock()
	if p, _ := re.host.counts(); p != pushes+1 || last == nil || last.Values == nil || last.Values.Keep || len(last.Values.Values) != 0 {
		t.Fatalf("pushes %d (was %d), last %+v: want one push of the empty set", p, pushes, last)
	}
	if reqs := re.requests(); len(reqs) != 1 || re.pending() {
		t.Fatalf("requests %d, pending %v", len(reqs), re.pending())
	}
}

// TestHandOffClosedIsNeverReopened (H6b re-review, sol 3, 4): pushes and
// closes the gate refuses are tried again, past the delays, with a change
// arriving meanwhile joining the same worker; once a close is taken the
// removal is done and nothing is asked. Later changes in the same boot
// push nothing (a push would put the shed back at its gate), even with the
// gate taking pushes again, and clear their marks.
func TestHandOffClosedIsNeverReopened(t *testing.T) {
	re := newHandOffEnv(t)
	re.m.retry = []time.Duration{time.Millisecond}
	re.host.mu.Lock()
	re.host.pushErr, re.host.closeErr = errors.New("gate refused"), errors.New("close refused")
	calls := 0
	re.host.onCurrent = func(context.Context) {
		re.host.mu.Lock()
		calls++
		n := calls
		if n == 4 {
			re.host.closeErr = nil
		}
		re.host.mu.Unlock()
		if n == 2 {
			// A change during a try (under the shed's lock).
			re.m.SourceChanged("alice", gatecred.SourceMachine("m2"))
		}
	}
	re.host.mu.Unlock()
	re.m.SourceChanged("alice", machine1)
	re.m.Wait()
	pushes, closes := re.host.counts()
	if closes != 4 || re.pending() || len(re.requests()) != 0 || re.workers() != 0 {
		t.Fatalf("closes %d (want 4), pending %v, requests %d, workers %d", closes, re.pending(), len(re.requests()), re.workers())
	}
	re.host.mu.Lock()
	re.host.pushErr, re.host.onCurrent = nil, nil
	re.host.mu.Unlock()
	re.m.SourceChanged("alice", gatecred.SourceMachine("m3"))
	re.m.SourceChanged("alice", gatecred.SourceService)
	re.m.Wait()
	if p, c := re.host.counts(); p != pushes || c != closes {
		t.Fatalf("after the close: %d more pushes, %d more closes", p-pushes, c-closes)
	}
	if re.pending() || len(re.requests()) != 0 || re.recordSource() != gatecred.SourceService {
		t.Fatalf("after the close: pending %v, requests %d, record %q", re.pending(), len(re.requests()), re.recordSource())
	}
}

// TestHandOffStopKeepsTheMark (H6b re-review): a worker waiting to try
// again (the gate refusing push and close) ends at the server's stop:
// Close drains it at once, not at its drain timeout, the worker is gone,
// and the removal stays pending on disk for the next server.
func TestHandOffStopKeepsTheMark(t *testing.T) {
	re := newHandOffEnv(t)
	re.m.retry = []time.Duration{time.Hour}
	re.m.drain = 10 * time.Second
	re.host.mu.Lock()
	re.host.pushErr, re.host.closeErr = errors.New("gate refused"), errors.New("close refused")
	re.host.mu.Unlock()
	re.m.SourceChanged("alice", machine1)
	for {
		if _, closes := re.host.counts(); closes == 1 {
			break
		}
		time.Sleep(time.Millisecond)
	}
	start := time.Now()
	re.m.Close()
	if d := time.Since(start); d > 2*time.Second {
		t.Fatalf("Close took %v: the worker was not drained", d)
	}
	waited := make(chan struct{})
	go func() { re.m.Wait(); close(waited) }()
	select {
	case <-waited:
	case <-time.After(2 * time.Second):
		t.Fatal("the worker still runs after Close")
	}
	if re.workers() != 0 {
		t.Fatal("the worker is still registered")
	}
	re.restartServer()
	if !re.pending() {
		t.Fatal("the removal is not pending for the next server")
	}
}

// TestUnloadWriteFailureKeepsTheMark (H6b re-review, sol 1): a source
// change whose record write fails keeps the removal pending in memory; a
// later write of the record (a delivery's, from the new source) carries
// it, so after a stop the next server's adoption pushes the empty set,
// never keep.
func TestUnloadWriteFailureKeepsTheMark(t *testing.T) {
	re := newHandOffEnv(t)
	inc := Inc(re.sh)
	old, oldHost := re.m, re.host
	oldHost.locks.Lock()
	old.Store().SetWriteFault(func(path string) error {
		if filepath.Base(path) == gatecred.FileName {
			return errors.New("disk full")
		}
		return nil
	})
	old.SourceChanged("alice", machine1)
	old.Store().SetWriteFault(nil)
	if re.recordSource() != gatecred.SourceService {
		t.Fatalf("set-up: the failed write wrote %q", re.recordSource())
	}
	_, metas, _ := old.Store().Credentials(inc)
	if loaded, _, _, err := old.Store().ReplaceAndLoad(inc, gatecred.Owner{User: "alice", Origin: delivery.OriginDirectory}, machine1, metas,
		old.Store().Begin(inc), []gatecred.Value{{Name: "github", Value: sentinel + "new"}}); err != nil || !loaded {
		t.Fatalf("the new source's delivery: %v, %v", loaded, err)
	}
	if !re.pending() || re.recordSource() != machine1 {
		t.Fatalf("on disk after the delivery: pending %v, source %q", re.pending(), re.recordSource())
	}
	stopped := make(chan struct{})
	go func() { old.Close(); close(stopped) }()
	for !old.closing() {
		time.Sleep(time.Millisecond)
	}
	oldHost.locks.Unlock()
	<-stopped

	re.restartServer()
	re.host.cur.Origin = delivery.OriginDirectory
	re.wire()
	re.req.hold = true
	re.m.SetSourceOf(func(string) (string, bool) { return machine1, true })
	if err := re.host.Push(context.Background(), re.sh); err != nil {
		t.Fatal(err)
	}
	re.host.mu.Lock()
	first := re.host.last
	re.host.mu.Unlock()
	if first == nil || first.Values == nil || first.Values.Keep || len(first.Values.Values) != 0 {
		t.Fatalf("the adoption's push %+v: want the empty set", first)
	}
	re.m.Wait()
	if len(re.requests()) != 1 || re.pending() {
		t.Fatalf("requests %d, pending %v", len(re.requests()), re.pending())
	}
}

// TestUnloadWriteFailureWrittenByTheWorker (H6b re-review, sol 1): with no
// other write of the record after a source change's failed one, the
// hand-off worker writes the removal pending (WritePending) at its first
// try, even while the gate refuses its push and close.
func TestUnloadWriteFailureWrittenByTheWorker(t *testing.T) {
	re := newHandOffEnv(t)
	re.m.retry = []time.Duration{time.Hour}
	re.host.mu.Lock()
	re.host.pushErr, re.host.closeErr = errors.New("gate refused"), errors.New("close refused")
	re.host.mu.Unlock()
	re.host.locks.Lock()
	re.m.Store().SetWriteFault(func(path string) error {
		if filepath.Base(path) == gatecred.FileName {
			return errors.New("disk full")
		}
		return nil
	})
	re.m.SourceChanged("alice", machine1)
	re.m.Store().SetWriteFault(nil)
	re.host.locks.Unlock()
	for {
		if _, closes := re.host.counts(); closes == 1 {
			break
		}
		time.Sleep(time.Millisecond)
	}
	// The record on disk, as the next server reads it.
	data, err := os.ReadFile(filepath.Join(re.root, re.sh.Name, gatecred.FileName))
	if err != nil {
		t.Fatal(err)
	}
	var rec struct {
		Source         string `json:"source"`
		RemovalPending bool   `json:"removal_pending"`
	}
	if err := json.Unmarshal(data, &rec); err != nil {
		t.Fatal(err)
	}
	if !rec.RemovalPending || rec.Source != machine1 {
		t.Fatalf("on disk: %+v", rec)
	}
}

// TestHandOffWithheldPushDeliversTheRemoval: while the account service's
// list is not trusted, the hand-off's push withholds the shed's gate
// credentials (it carries none of them); its acknowledgement delivers the
// removal, so the worker ends instead of pushing on, and the request is
// owed, not sent.
func TestHandOffWithheldPushDeliversTheRemoval(t *testing.T) {
	re := newHandOffEnv(t)
	re.m.retry = []time.Duration{time.Millisecond}
	re.known = false
	pushes, _ := re.host.counts()
	re.m.SourceChanged("alice", machine1)
	for deadline := time.Now().Add(5 * time.Second); re.workers() != 0; time.Sleep(time.Millisecond) {
		if time.Now().After(deadline) {
			t.Fatalf("the worker still runs (pending %v): the withholding push did not deliver the removal", re.pending())
		}
	}
	re.m.Wait()
	re.host.mu.Lock()
	last := re.host.last
	re.host.mu.Unlock()
	if p, _ := re.host.counts(); p != pushes+1 || last == nil || !last.Withheld {
		t.Fatalf("pushes %d (was %d), last %+v: want one withholding push", p, pushes, last)
	}
	if re.pending() || re.workers() != 0 || len(re.requests()) != 0 {
		t.Fatalf("pending %v, workers %d, requests %d", re.pending(), re.workers(), len(re.requests()))
	}
}

// TestHandOffLeavesAProvisionInFlight (plan 048 P1 review): a provision
// numbered after the source change (its gate step in flight, Busy) while
// the hand-off worker waits for the shed's lock: the worker delivers the
// removal and waits while the provision is in flight; the provision's
// answer applies (a second request's answer would have made it stale),
// and the worker then asks nothing: the provision's request is the one
// request to the source now chosen.
func TestHandOffLeavesAProvisionInFlight(t *testing.T) {
	re := newHandOffEnv(t)
	inc := Inc(re.sh)
	re.m.retry = []time.Duration{time.Millisecond}
	tries := re.countTries()
	re.host.locks.Lock()
	re.m.SourceChanged("alice", machine1)
	// The provision's GateAsking, under the shed's lock, after the unload.
	seq, err := re.m.Store().Asking(inc, re.boot(), "alice")
	if err != nil {
		t.Fatal(err)
	}
	done := re.m.Busy(inc)
	re.host.locks.Unlock()
	<-tries
	<-tries
	if re.pending() {
		t.Fatal("the removal was not delivered")
	}
	// The provision's gate step, under the shed's lock: its answer applies.
	re.host.locks.Lock()
	owner, metas, err := re.m.Store().Credentials(inc)
	if err != nil {
		t.Fatal(err)
	}
	loaded, _, _, err := re.m.Store().ReplaceAndLoad(inc, owner, machine1, metas, seq, []gatecred.Value{{Name: "github", Value: sentinel + "new"}})
	done()
	re.host.locks.Unlock()
	if err != nil || !loaded {
		t.Fatalf("the provision's answer: loaded %v, err %v", loaded, err)
	}
	re.m.Wait()
	if n := len(re.requests()); n != 0 {
		t.Fatalf("the hand-off sent %d request(s) beside the provision's", n)
	}
}

// TestHandOffAfterAProvisionThatAskedNobody (plan 048 P1 re-review, sol
// 1): a provision numbered after the source change whose request is then
// found not applicable (Service.request's choice again) and never sent:
// nothing was applied since the unload, so once it is no longer in flight
// the hand-off asks the source now chosen, exactly once.
func TestHandOffAfterAProvisionThatAskedNobody(t *testing.T) {
	re := newHandOffEnv(t)
	inc := Inc(re.sh)
	re.m.retry = []time.Duration{time.Millisecond}
	re.req.hold = true
	tries := re.countTries()
	re.host.locks.Lock()
	re.m.SourceChanged("alice", machine1)
	if _, err := re.m.Store().Asking(inc, re.boot(), "alice"); err != nil {
		t.Fatal(err)
	}
	done := re.m.Busy(inc)
	re.host.locks.Unlock()
	<-tries
	<-tries
	if n := len(re.requests()); n != 0 {
		t.Fatalf("%d request(s) while the provision is in flight", n)
	}
	// Not applicable: the run ends with nothing asked and nothing applied.
	done()
	re.m.Wait()
	reqs := re.requests()
	if len(reqs) != 1 || reqs[0].Reason != gatecred.ReasonRefresh {
		t.Fatalf("requests %+v, want the hand-off's one refresh", reqs)
	}
}

// countTries is told each Current the shed's host reads (a hand-off try
// begins with one).
func (re *refreshEnv) countTries() <-chan struct{} {
	tries := make(chan struct{}, 64)
	re.host.mu.Lock()
	re.host.onCurrent = func(context.Context) {
		select {
		case tries <- struct{}{}:
		default:
		}
	}
	re.host.mu.Unlock()
	return tries
}

// TestHandOffAsksPastAStaleRequestInFlight (plan 048 P1 review): a request
// in flight (Busy) that was numbered before the source change is stale (its
// answer, from the source replaced, is never applied), so it answers
// nothing: the hand-off waits for it to end, then asks the source now
// chosen, once.
func TestHandOffAsksPastAStaleRequestInFlight(t *testing.T) {
	re := newHandOffEnv(t)
	inc := Inc(re.sh)
	re.m.retry = []time.Duration{time.Millisecond}
	re.req.hold = true
	// A start's chain, numbered and in flight before the change.
	done := re.m.Busy(inc)
	old := re.m.Store().Begin(inc)
	tried := make(chan struct{}, 1)
	re.host.mu.Lock()
	re.host.onCurrent = func(context.Context) {
		select {
		case tried <- struct{}{}:
		default:
		}
	}
	re.host.mu.Unlock()
	re.m.SourceChanged("alice", machine1)
	// The worker's tries while the stale request is in flight ask nothing.
	<-tried
	<-tried
	if n := len(re.requests()); n != 0 {
		t.Fatalf("%d request(s) while the stale one is in flight", n)
	}
	done()
	re.m.Wait()
	reqs := re.requests()
	if len(reqs) != 1 || reqs[0].Seq <= old {
		t.Fatalf("requests %+v, want one numbered after the stale %d", reqs, old)
	}
}

// TestHandOffAndAStartBetweenBusyAndBegin (plan 048 P1 review, grok 2): a
// start's chain that raised Busy and released the shed's lock before the
// source change, and numbers its request only after it: the hand-off asks
// nothing, so exactly one request goes out, the start's, numbered after
// the unload (to the source now chosen), and its answer applies.
func TestHandOffAndAStartBetweenBusyAndBegin(t *testing.T) {
	re := newHandOffEnv(t)
	inc := Inc(re.sh)
	re.m.retry = []time.Duration{time.Millisecond}
	boot := re.boot()
	tries := make(chan struct{}, 8)
	re.host.mu.Lock()
	re.host.onCurrent = func(context.Context) {
		select {
		case tries <- struct{}{}:
		default:
		}
	}
	re.host.mu.Unlock()
	done := re.m.Busy(inc)
	re.m.SourceChanged("alice", machine1)
	// The worker's first try is over once its second begins (it waits for
	// the start); a worker that asked at its first try has none.
	<-tries
	select {
	case <-tries:
	case <-time.After(2 * time.Second):
	}
	re.m.request(inc, boot, gatecred.ReasonStart, done)
	re.m.Wait()
	reqs := re.requests()
	if len(reqs) != 1 || reqs[0].Reason != gatecred.ReasonStart {
		t.Fatalf("requests %+v, want the start's alone", reqs)
	}
	if _, v := re.m.Store().Values(inc); len(v) != 1 || lineState(re.m.Lines(re.sh), "github") != config.GateCredentialHeld {
		t.Fatalf("the start's answer was not applied: %v, github %q", v, lineState(re.m.Lines(re.sh), "github"))
	}
}

// TestHandOffCloseHoldsAgainstTheOtherAskers (plan 048 P1 review): a shed
// a hand-off closed at its gate (the push refused, the close taken) is not
// put back by a tick, nor by the answer to a request numbered before the
// close, nor a publication of the list with a request owed: nothing is
// sent or pushed. A person's provision whose push the gate takes puts it
// back (EnsureTermination), and so does a new boot (a start), whose
// request is sent.
func TestHandOffCloseHoldsAgainstTheOtherAskers(t *testing.T) {
	for _, reopen := range []string{"start", "provision"} {
		t.Run(reopen, func(t *testing.T) {
			re := newHandOffEnv(t)
			inc := Inc(re.sh)
			re.host.mu.Lock()
			re.host.pushErr = errors.New("gate refused")
			re.host.mu.Unlock()
			re.host.locks.Lock()
			re.m.SourceChanged("alice", machine1)
			// A request numbered after the change and before the close.
			early := re.m.Store().Begin(inc)
			re.host.locks.Unlock()
			re.m.Wait()
			pushes, closes := re.host.counts()
			if closes != 1 || len(re.requests()) != 0 {
				t.Fatalf("set-up: closes %d, requests %d", closes, len(re.requests()))
			}
			re.host.mu.Lock()
			re.host.pushErr = nil
			re.host.mu.Unlock()
			if seq := re.tickNow(); seq != 0 || len(re.requests()) != 0 {
				t.Fatalf("a tick after the close: seq %d, %d requests", seq, len(re.requests()))
			}
			if err := re.m.apply(context.Background(), inc, "id1", 0, re.boot(), early, gatecred.ReasonRefresh, false,
				[]gatecred.Value{{Name: "github", Value: sentinel + "new"}}, nil, nil); !errors.Is(err, gatecred.ErrStale) {
				t.Fatalf("an answer after the close = %v, want stale", err)
			}
			// An owed request, at a publication of the list: neither sent
			// nor pushed (it stays owed).
			re.m.Store().Owe(inc, gatecred.ReasonRefresh)
			re.m.ListPublished()
			re.m.Wait()
			if n := len(re.requests()); n != 0 {
				t.Fatalf("an owed request after the close: %d sent", n)
			}
			if p, _ := re.host.counts(); p != pushes {
				t.Fatalf("%d push(es) after the close", p-pushes)
			}
			switch reopen {
			case "start":
				re.m.Drop(inc)
				if err := re.m.Prepare(re.sh, false); err != nil {
					t.Fatal(err)
				}
				re.m.AfterStart(context.Background(), inc, re.boot())
				re.m.Wait()
				if n := len(re.requests()); n != 1 {
					t.Fatalf("the start sent %d request(s), want 1", n)
				}
			case "provision":
				if err := re.m.EnsureTermination(context.Background(), re.cur(), false); err != nil {
					t.Fatal(err)
				}
			}
			before := len(re.requests())
			if seq := re.tickNow(); seq == 0 || len(re.requests()) != before+1 {
				t.Fatalf("a tick after the %s: seq %d, %d new request(s)", reopen, seq, len(re.requests())-before)
			}
		})
	}
}

// TestProvisionDuringAPendingRemoval (plan 048 P1 review, grok 1): a
// hand-off worker in its retry wait (the gate refused its push and its
// close), then a provision whose answer has no gate credentials and whose
// push the gate refuses too: the provision clears nothing of the mark (on
// disk or in memory) and, its replace taking away what the gate may still
// hold, tries to close the shed (refused: its error); the worker then
// pushes the shed's state without the values, and only the gate's
// acknowledgement of it clears the mark.
func TestProvisionDuringAPendingRemoval(t *testing.T) {
	re := newHandOffEnv(t)
	inc := Inc(re.sh)
	re.m.retry = []time.Duration{time.Millisecond}
	tried := make(chan struct{}, 1)
	re.host.mu.Lock()
	re.host.pushErr, re.host.closeErr = errors.New("gate refused"), errors.New("close refused")
	re.host.onCurrent = func(context.Context) {
		select {
		case tried <- struct{}{}:
		default:
		}
	}
	re.host.mu.Unlock()
	re.m.SourceChanged("alice", machine1)
	<-tried
	// The provision's step, under the shed's lock.
	re.host.locks.Lock()
	_, closes := re.host.counts()
	st := re.m.Store()
	seq, err := st.Asking(inc, re.boot(), "alice")
	if err != nil {
		t.Fatal(err)
	}
	_, applied, removes, err := st.ReplaceAndLoad(inc, gatecred.Owner{User: "alice", Origin: delivery.OriginDirectory}, machine1, nil, seq, nil)
	if err != nil || !removes {
		t.Fatalf("the provision's replace: removes %v, err %v", removes, err)
	}
	if err := re.m.EnsureTermination(context.Background(), re.cur(), removes); err == nil {
		t.Fatal("the provision's refused push and close reported success")
	}
	st.Unpushed(inc, applied)
	if _, c := re.host.counts(); c != closes+1 {
		t.Fatalf("the provision closed %d time(s), want 1", c-closes)
	}
	data, err := os.ReadFile(filepath.Join(re.root, re.sh.Name, gatecred.FileName))
	if err != nil {
		t.Fatal(err)
	}
	var rec struct {
		RemovalPending bool `json:"removal_pending"`
	}
	if err := json.Unmarshal(data, &rec); err != nil {
		t.Fatal(err)
	}
	if !re.pending() || !rec.RemovalPending {
		t.Fatalf("after the provision: pending %v in memory, %v on disk", re.pending(), rec.RemovalPending)
	}
	// The gate takes pushes again; the worker delivers the removal.
	re.host.mu.Lock()
	re.host.pushErr, re.host.closeErr, re.host.onCurrent = nil, nil, nil
	pushes := re.host.pushes
	re.host.mu.Unlock()
	re.host.locks.Unlock()
	re.m.Wait()
	re.host.mu.Lock()
	last, p := re.host.last, re.host.pushes
	re.host.mu.Unlock()
	if re.pending() || p == pushes || last == nil || last.Values == nil || last.Values.Keep || len(last.Values.Values) != 0 {
		t.Fatalf("after the worker: pending %v, %d push(es), last %+v", re.pending(), p-pushes, last)
	}
}

// TestCloseLaterLeavesAHandOffClose (plan 048 P1 re-review, sol 2): a
// closeLater (an owner check's push) queued during a hand-off whose push
// the gate refuses and whose close it takes: once it runs, the shed is
// closed at its gate already, and it neither pushes nor closes it again.
func TestCloseLaterLeavesAHandOffClose(t *testing.T) {
	re := newHandOffEnv(t)
	var once sync.Once
	re.host.mu.Lock()
	// The worker's push fails; any later one would be taken.
	re.host.pushFailN, re.host.pushFailErr = 1, errors.New("gate refused")
	re.host.onCurrent = func(context.Context) {
		// In the worker's try, under the shed's lock.
		once.Do(func() { re.m.closeLater(re.sh) })
	}
	pushes, closes := re.host.pushes, re.host.closes
	re.host.mu.Unlock()
	re.m.SourceChanged("alice", machine1)
	re.m.Wait()
	if p, c := re.host.counts(); p != pushes+1 || c != closes+1 {
		t.Fatalf("%d push(es) and %d close(s), want the hand-off's one failed push and one close", p-pushes, c-closes)
	}
}

// diskPending is whether the shed's record on disk has a removal pending.
func (re *refreshEnv) diskPending() bool {
	re.t.Helper()
	data, err := os.ReadFile(filepath.Join(re.root, re.sh.Name, gatecred.FileName))
	if err != nil {
		re.t.Fatal(err)
	}
	var rec struct {
		RemovalPending bool `json:"removal_pending"`
	}
	if err := json.Unmarshal(data, &rec); err != nil {
		re.t.Fatal(err)
	}
	return rec.RemovalPending
}

// waitCloses waits until the host has counted n closes.
func (re *refreshEnv) waitCloses(n int) {
	re.t.Helper()
	for deadline := time.Now().Add(10 * time.Second); ; {
		if _, c := re.host.counts(); c >= n {
			return
		}
		if time.Now().After(deadline) {
			re.t.Fatalf("never %d close(s)", n)
		}
		time.Sleep(time.Millisecond)
	}
}

// TestAnswerDuringAPendingRemovalCloses (plan 048 P1 review, CodeRabbit
// 16; re-review item 2): a source change whose push and close the gate
// refused (the hand-off worker waits to try again), then an answer to a
// request numbered after it, applied while the removal is still pending,
// whose push the gate refuses: the gate may still hold the replaced
// source's value, so the shed is closed at its gate (pushOrClose), whether
// the answer gives github or not. That close is the removal's
// (closedForRemoval): the mark is cleared, and the worker, woken with the
// gate taking pushes again, ends without pushing (a push would put the
// shed back at its gate).
func TestAnswerDuringAPendingRemovalCloses(t *testing.T) {
	for _, c := range []struct {
		name   string
		values []gatecred.Value
	}{
		{"github absent", nil},
		{"github given", []gatecred.Value{{Name: "github", Value: sentinel + "new"}}},
	} {
		t.Run(c.name, func(t *testing.T) {
			re := newHandOffEnv(t)
			inc := Inc(re.sh)
			re.m.retry = []time.Duration{time.Hour}
			re.m.drain = 10 * time.Second
			re.host.mu.Lock()
			re.host.pushErr, re.host.closeErr = errors.New("gate refused"), errors.New("close refused")
			re.host.mu.Unlock()
			re.m.SourceChanged("alice", machine1)
			re.waitCloses(1)
			re.host.mu.Lock()
			re.host.closeErr = nil
			re.host.mu.Unlock()
			seq := re.m.Store().Begin(inc)
			if err := re.m.apply(context.Background(), inc, "id1", 0, re.boot(), seq, gatecred.ReasonRefresh, true, c.values, nil, nil); !errors.Is(err, errNotPushed) {
				t.Fatalf("the answer = %v, want not pushed", err)
			}
			pushes, closes := re.host.counts()
			if closes != 2 {
				t.Fatalf("closes %d, want the worker's and the answer's", closes)
			}
			if re.pending() || re.diskPending() {
				t.Fatalf("after the answer's close, the mark: %v in memory, %v on disk", re.pending(), re.diskPending())
			}
			re.host.mu.Lock()
			re.host.pushErr = nil
			re.host.mu.Unlock()
			re.m.handOffLater(inc, re.boot()) // wakes the waiting worker
			waitDone(t, "the woken worker", re.m.Wait)
			if p, c := re.host.counts(); p != pushes || c != closes || re.workers() != 0 {
				t.Fatalf("the worker pushed %d, closed %d after the answer's close; workers %d", p-pushes, c-closes, re.workers())
			}
		})
	}
}

// TestRemovalNotTakenIsRetried (plan 048 P1 review, CodeRabbit 13): a
// tick's answer that takes github away, whose push and close the gate both
// refuse: the removal is pending, on disk too, and the hand-off worker
// pushes again, with no answer from the source, until the gate takes the
// state without github; the mark is then cleared, and the source is asked
// nothing more (the answer was applied after the latest unload).
func TestRemovalNotTakenIsRetried(t *testing.T) {
	re := newHandOffEnv(t)
	re.m.retry = []time.Duration{time.Millisecond}
	re.req.mu.Lock()
	re.req.values = nil
	re.req.mu.Unlock()
	re.host.mu.Lock()
	re.host.pushErr, re.host.closeErr = errors.New("gate refused"), errors.New("close refused")
	re.host.mu.Unlock()
	if re.tickNow() == 0 {
		t.Fatal("no tick")
	}
	if !re.pending() || !re.diskPending() {
		t.Fatalf("after the refused push and close: pending %v in memory, %v on disk", re.pending(), re.diskPending())
	}
	re.waitCloses(2) // the worker's first try was refused too
	// The gate takes pushes and closes again, under the shed's lock: each
	// try holds it from its read to its push and close, so none sees its
	// push refused and its close taken (a close would deliver the removal
	// in the push's place, and nothing would push the empty set).
	re.host.locks.Lock()
	re.host.mu.Lock()
	re.host.pushErr, re.host.closeErr = nil, nil
	closes := re.host.closes
	re.host.mu.Unlock()
	re.host.locks.Unlock()
	waitDone(t, "the hand-off", re.m.Wait)
	re.host.mu.Lock()
	last, c := re.host.last, re.host.closes
	re.host.mu.Unlock()
	if last == nil || last.Values == nil || last.Values.Keep || len(last.Values.Values) != 0 || c != closes {
		t.Fatalf("the gate's last state %+v, %d close(s) after the gate took them again: want the empty set pushed, no close", last, c-closes)
	}
	if re.pending() || re.diskPending() || re.workers() != 0 {
		t.Fatalf("pending %v in memory, %v on disk, workers %d", re.pending(), re.diskPending(), re.workers())
	}
	if n := len(re.requests()); n != 1 {
		t.Fatalf("%d requests, want the tick's alone", n)
	}
}

// TestHandOffWakesOnAJoin (plan 048 P1 review, CodeRabbit 10): a worker
// waiting its delay (an hour) after the gate refused its push and close
// does not try again while nothing new comes; a source change joining it
// wakes it at once, and, the gate taking pushes again, it delivers the
// latest removal and asks once.
func TestHandOffWakesOnAJoin(t *testing.T) {
	re := newHandOffEnv(t)
	re.m.retry = []time.Duration{time.Hour}
	re.req.hold = true
	tries := re.countTries()
	re.host.mu.Lock()
	re.host.pushErr, re.host.closeErr = errors.New("gate refused"), errors.New("close refused")
	re.host.mu.Unlock()
	re.m.SourceChanged("alice", machine1)
	<-tries
	re.waitCloses(1)
	select {
	case <-tries:
		t.Fatal("the worker tried again with nothing new")
	case <-time.After(100 * time.Millisecond):
	}
	re.host.mu.Lock()
	re.host.pushErr, re.host.closeErr = nil, nil
	re.host.mu.Unlock()
	re.m.SourceChanged("alice", gatecred.SourceMachine("m2"))
	waitDone(t, "the woken hand-off", re.m.Wait)
	if re.pending() || re.workers() != 0 || re.recordSource() != gatecred.SourceMachine("m2") {
		t.Fatalf("pending %v, workers %d, record %q", re.pending(), re.workers(), re.recordSource())
	}
	if reqs := re.requests(); len(reqs) != 1 {
		t.Fatalf("%d requests, want one to the new source", len(reqs))
	}
}

// TestHandOffCloseStopsAStartChain (plan 048 P1 review, CodeRabbit 11): a
// start's chain that raised Busy before a hand-off closed the shed at its
// gate (the push refused, the close taken) sends nothing in that boot.
func TestHandOffCloseStopsAStartChain(t *testing.T) {
	re := newHandOffEnv(t)
	inc := Inc(re.sh)
	boot := re.boot()
	done := re.m.Busy(inc)
	re.host.mu.Lock()
	re.host.pushErr = errors.New("gate refused")
	re.host.mu.Unlock()
	re.m.SourceChanged("alice", machine1)
	re.m.Wait()
	if _, closes := re.host.counts(); closes != 1 {
		t.Fatalf("set-up: closes %d", closes)
	}
	re.host.mu.Lock()
	re.host.pushErr = nil
	re.host.mu.Unlock()
	re.m.request(inc, boot, gatecred.ReasonStart, done)
	re.m.Wait()
	if n := len(re.requests()); n != 0 {
		t.Fatalf("the start's chain sent %d request(s) after the close", n)
	}
}

// TestSourceConnectedAsksAnOfflineShed (plan 048 P1 review, CodeRabbit 1):
// a bind while the machine is not connected: the hand-off's ask fails
// (source_offline) and its retries are over. When a machine's stream of
// another user connects, or one of alice's while a request for the shed is
// in flight, nothing is asked; when alice's connects, the shed is asked
// once and the answer held; a later connection asks nothing more.
func TestSourceConnectedAsksAnOfflineShed(t *testing.T) {
	re := newHandOffEnv(t)
	inc := Inc(re.sh)
	re.m.retry = nil
	re.req.mu.Lock()
	re.req.fail = true
	re.req.mu.Unlock()
	re.m.SourceChanged("alice", machine1)
	re.m.Wait()
	if n := len(re.requests()); n != 1 || lineState(re.m.Lines(re.sh), "github") != missingOffline {
		t.Fatalf("set-up: %d requests, github %q", n, lineState(re.m.Lines(re.sh), "github"))
	}
	re.req.mu.Lock()
	re.req.fail = false
	re.req.mu.Unlock()
	for _, step := range []struct {
		name, user string
		inFlight   bool
		asked      int
		state      string
	}{
		{"another user", "bob", false, 0, missingOffline},
		{"a request in flight", "alice", true, 0, missingOffline},
		{"the machine connects", "alice", false, 1, config.GateCredentialHeld},
		{"again, the values held", "alice", false, 0, config.GateCredentialHeld},
	} {
		t.Run(step.name, func(t *testing.T) {
			before := len(re.requests())
			done := func() {}
			if step.inFlight {
				done = re.m.Busy(inc)
			}
			re.m.SourceConnected(step.user)
			re.m.Wait()
			done()
			if n := len(re.requests()) - before; n != step.asked {
				t.Fatalf("%d request(s), want %d", n, step.asked)
			}
			if got := lineState(re.m.Lines(re.sh), "github"); got != step.state {
				t.Fatalf("github %q, want %q", got, step.state)
			}
		})
	}
}

// TestConnectDuringTheLastAttempt (plan 048 P1 re-review, item 1): a
// machine's stream that connects while the hand-off's chain is in its last
// attempt (no source) asks nothing then (a request is in flight) but is
// marked on the shed; once that attempt fails and the chain ends, one more
// request goes out, and its answer is held.
func TestConnectDuringTheLastAttempt(t *testing.T) {
	re := newHandOffEnv(t)
	inc := Inc(re.sh)
	re.m.retry = []time.Duration{time.Millisecond}
	calls := 0
	re.req.mu.Lock()
	re.req.failN = 2
	re.req.beforeSend = func() {
		re.req.mu.Lock()
		calls++
		n := calls
		re.req.mu.Unlock()
		if n != 2 {
			return
		}
		// The last attempt, in flight: the stream connects.
		re.m.SourceConnected("alice")
		for deadline := time.Now().Add(2 * time.Second); !re.m.Store().Reconnected(inc) && time.Now().Before(deadline); {
			time.Sleep(time.Millisecond)
		}
	}
	re.req.mu.Unlock()
	re.m.SourceChanged("alice", machine1)
	waitDone(t, "the chains", re.m.Wait)
	if n := len(re.requests()); n != 3 {
		t.Fatalf("%d requests, want the chain's two and one after the connect", n)
	}
	if got := lineState(re.m.Lines(re.sh), "github"); got != config.GateCredentialHeld {
		t.Fatalf("github %q", got)
	}
	if re.m.Store().Reconnected(inc) {
		t.Fatal("the mark is still set")
	}
}

// TestHandOffCloseWhileARequestWaitsForASlot (plan 048 P1 re-review, item
// 3): a request numbered after a source change, before the hand-off closed
// the shed at its gate, that waits for its slot while the worker's close
// is taken: it is not dispatched (Live).
func TestHandOffCloseWhileARequestWaitsForASlot(t *testing.T) {
	re := newHandOffEnv(t)
	inc := Inc(re.sh)
	re.m.retry = []time.Duration{time.Hour}
	re.m.drain = 10 * time.Second
	re.host.mu.Lock()
	re.host.pushErr, re.host.closeErr = errors.New("gate refused"), errors.New("close refused")
	re.host.mu.Unlock()
	re.m.SourceChanged("alice", machine1)
	re.waitCloses(1) // the worker waits to try again
	re.host.mu.Lock()
	re.host.closeErr = nil
	re.host.mu.Unlock()
	re.req.mu.Lock()
	before := re.req.sent
	re.req.beforeSend = func() {
		// Waiting for its slot: the worker tries again, and its close is
		// taken.
		re.m.handOffLater(inc, re.boot())
		re.waitCloses(2)
	}
	re.req.mu.Unlock()
	if seq, _ := re.m.requestOnce(inc, re.boot(), gatecred.ReasonStart, 0, false); seq == 0 {
		t.Fatal("the request was not numbered")
	}
	re.req.mu.Lock()
	sent := re.req.sent - before
	re.req.mu.Unlock()
	if sent != 0 {
		t.Fatalf("%d request(s) dispatched after the close", sent)
	}
	re.m.Close()
}
