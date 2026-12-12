package lifecycle

import (
	"context"
	"errors"
	"slices"
	"strings"
	"sync"
	"testing"

	"github.com/charliek/shed/internal/backend"
	"github.com/charliek/shed/internal/config"
	"github.com/charliek/shed/internal/gatecred"
)

// Plan 045 P12 across a server restart (C3 review round 2, item 2): a
// start by a script key asks for no values, and neither does the refresh
// the gate's report asks for after a server restart: the shed's metadata
// records it, and its status says why. A person's start then asks, and a
// restart after it asks again.
func TestNotAskedOutlivesARestart(t *testing.T) {
	for _, who := range []backend.Principal{
		{Kind: backend.PrincipalUser, User: "alice", Script: true},
		{Kind: backend.PrincipalClient, Client: "ci"},
	} {
		t.Run(string(who.Kind), func(t *testing.T) {
			e := newEnv(t, config.NetworkProfileGated, "apis")
			e.replace("github")
			e.req.values = []gatecred.Value{{Name: "github", Value: sentinel}}
			start := func(p backend.Principal) {
				t.Helper()
				e.start(backend.WithPrincipal(context.Background(), p))
			}
			restart := func() {
				e.m.Close()
				e.restartServer()
				e.req.values = []gatecred.Value{{Name: "github", Value: sentinel}}
				// The gate, given an empty set, reports no names.
				e.m.Held(e.sh, nil)
				e.m.Wait()
			}

			start(who)
			restart()
			if got := e.req.reasons(); len(got) != 0 {
				t.Fatalf("requests after the restart: %v", got)
			}
			if loaded, _ := e.m.Store().Values(Inc(e.sh)); loaded {
				t.Fatal("values loaded for a shed whose start asked for none")
			}
			if got := lineState(e.m.Lines(e.sh), "github"); got != config.GateCredentialMissing+"/"+config.GateCredentialReasonNotAsked {
				t.Fatalf("github %q", got)
			}

			start(backend.Principal{Kind: backend.PrincipalUser, User: "alice"})
			if got := e.req.reasons(); !slices.Equal(got, []string{gatecred.ReasonStart}) {
				t.Fatalf("a person's start: requests %v", got)
			}
			restart()
			if got := e.req.reasons(); !slices.Equal(got, []string{gatecred.ReasonRefresh}) {
				t.Fatalf("after a person's start and a restart: requests %v", got)
			}
		})
	}
}

// TestProvisionClearsNotAsked: a create or provision (Replace) after a
// script key's start clears the record, so a refresh after a restart asks.
func TestProvisionClearsNotAsked(t *testing.T) {
	e := newEnv(t, config.NetworkProfileGated, "apis")
	e.replace("github")
	e.start(scriptKey())
	e.replace("github")
	e.m.Close()
	e.restartServer()
	e.req.values = []gatecred.Value{{Name: "github", Value: sentinel}}
	e.m.Held(e.sh, nil)
	e.m.Wait()
	if got := e.req.reasons(); !slices.Equal(got, []string{gatecred.ReasonRefresh}) {
		t.Fatalf("requests %v", got)
	}
}

// scriptKey is a start's context by alice's script key.
func scriptKey() context.Context {
	return backend.WithPrincipal(context.Background(), backend.Principal{Kind: backend.PrincipalUser, User: "alice", Script: true})
}

// start is a start as the backends make it, with ctx's principal: under the
// shed's lock, StartMark and Prepare before the boot is published, then
// AfterStart for the boot it began (read under the lock).
func (e *env) start(ctx context.Context) {
	e.t.Helper()
	if err := e.m.StartMark(ctx, e.sh); err != nil {
		e.t.Fatal(err)
	}
	if err := e.m.Prepare(e.sh, false); err != nil {
		e.t.Fatal(err)
	}
	e.m.AfterStart(ctx, Inc(e.sh), e.boot())
	e.m.Wait()
}

// C6 fix 2: not_asked never hides source_offline. A script key's start
// marks the shed not_asked; a person's provision then asks (Asking) and
// its request gets no answer (the run then clears the mark, Asked, and
// records the failure, Failed with the provision's number): source_offline. After a server
// restart the gate's report asks for a refresh, which gets no answer
// either: source_offline again, never not_asked. (The orchestrator's
// provision tests drive the same through a real delivery run.)
func TestProvisionOfflineIsNotNotAsked(t *testing.T) {
	e := newEnv(t, config.NetworkProfileGated, "apis")
	e.replace("github")
	e.start(scriptKey())
	missing := config.GateCredentialMissing + "/"
	if got := lineState(e.m.Lines(e.sh), "github"); got != missing+config.GateCredentialReasonNotAsked {
		t.Fatalf("after a script key's start: github %q", got)
	}

	seq, err := e.m.Store().Asking(Inc(e.sh), e.boot(), "alice")
	if err != nil {
		t.Fatal(err)
	}
	// No answer: a definite failure settles the request (Asked).
	if err := e.m.Store().Asked(Inc(e.sh), e.boot()); err != nil {
		t.Fatal(err)
	}
	e.m.Store().Failed(Inc(e.sh), seq)
	if got := lineState(e.m.Lines(e.sh), "github"); got != missing+config.GateCredentialReasonSourceOffline {
		t.Fatalf("after a provision with the source offline: github %q", got)
	}

	e.m.Close()
	e.restartServer()
	e.req.fail = true
	e.m.Held(e.sh, nil)
	e.m.Wait()
	if got := e.req.reasons(); !slices.Equal(got, []string{gatecred.ReasonRefresh}) {
		t.Fatalf("after the restart: requests %v", got)
	}
	if got := lineState(e.m.Lines(e.sh), "github"); got != missing+config.GateCredentialReasonSourceOffline {
		t.Fatalf("after the restart: github %q", got)
	}
}

// person is a start's context by alice's own key.
func person() context.Context {
	return backend.WithPrincipal(context.Background(), backend.Principal{Kind: backend.PrincipalUser, User: "alice"})
}

// C6 item 2: a script key's start records that it asks for no values
// before its boot is published (StartMark): a server that stops before
// AfterStart runs (the VM survives it) leaves a boot no refresh asks for.
func TestStartMarkBeforeAfterStart(t *testing.T) {
	e := newEnv(t, config.NetworkProfileGated, "apis")
	e.replace("github")
	e.start(person())
	// A script key's start; the server stops before its AfterStart.
	if err := e.m.StartMark(scriptKey(), e.sh); err != nil {
		t.Fatal(err)
	}
	if err := e.m.Prepare(e.sh, false); err != nil {
		t.Fatal(err)
	}
	e.m.Close()
	e.restartServer()
	e.m.Held(e.sh, nil)
	e.m.Wait()
	if got := e.req.reasons(); len(got) != 0 {
		t.Fatalf("requests after the restart: %v", got)
	}
	if got := lineState(e.m.Lines(e.sh), "github"); got != config.GateCredentialMissing+"/"+config.GateCredentialReasonNotAsked {
		t.Fatalf("github %q", got)
	}
}

// C6 item 2: a script key's start whose mark cannot be written fails
// (fail closed); a person's start whose clear cannot be written goes on.
// The write failure is injected (SetWriteFault), so the test holds as root
// too.
func TestStartMarkWriteFailure(t *testing.T) {
	e := newEnv(t, config.NetworkProfileGated, "apis")
	e.replace("github")
	failing := func(on bool) {
		if on {
			e.m.Store().SetWriteFault(func(string) error { return errors.New("injected write failure") })
		} else {
			e.m.Store().SetWriteFault(nil)
		}
	}
	failing(true)
	if err := e.m.StartMark(scriptKey(), e.sh); err == nil || !strings.Contains(err.Error(), "could not be saved") {
		t.Fatalf("a script key's start with an unwritable record: %v", err)
	}
	if err := e.m.StartMark(backend.WithPrincipal(context.Background(), backend.Principal{Kind: backend.PrincipalClient, Client: "ci"}), e.sh); err == nil {
		t.Fatal("a service client's start with an unwritable record did not fail")
	}
	failing(false)
	if err := e.m.StartMark(scriptKey(), e.sh); err != nil {
		t.Fatal(err)
	}
	failing(true)
	if err := e.m.StartMark(person(), e.sh); err != nil {
		t.Fatalf("a person's start: %v", err)
	}
	if !strings.Contains(e.logText(), "Warning: shed box") {
		t.Fatalf("log:\n%s", e.logText())
	}
}

// C6 item 1: a start's AfterStart that runs once the shed was stopped and
// started again (by a script key) does nothing for the new boot: no
// install, no request, and its mark stays.
func TestAfterStartForAnEarlierBoot(t *testing.T) {
	e := newEnv(t, config.NetworkProfileGated, "paths")
	e.replace("github")
	ctx := person()
	if err := e.m.StartMark(ctx, e.sh); err != nil {
		t.Fatal(err)
	}
	if err := e.m.Prepare(e.sh, false); err != nil {
		t.Fatal(err)
	}
	boot := e.boot()
	// Stopped, and started again by a script key, before it runs.
	e.m.Drop(Inc(e.sh))
	if err := e.m.StartMark(scriptKey(), e.sh); err != nil {
		t.Fatal(err)
	}
	if err := e.m.Prepare(e.sh, false); err != nil {
		t.Fatal(err)
	}
	e.m.AfterStart(ctx, Inc(e.sh), boot)
	e.m.Wait()
	if got := e.req.reasons(); len(got) != 0 {
		t.Fatalf("requests %v for a boot that asked for none", got)
	}
	if e.m.Store().Installed(Inc(e.sh)) != "" {
		t.Fatal("the earlier start installed the CA in the new boot")
	}
	if st, _ := e.m.Store().Snapshot(Inc(e.sh)); !st.NotAsked {
		t.Fatal("the new boot's mark was cleared")
	}
	if !strings.Contains(e.logText(), "stopped or started again") {
		t.Fatalf("log:\n%s", e.logText())
	}
}

// C6 item 1: a request asked for in one boot (a start's, a refresh's) is
// not sent once the shed is in another, and an answer that comes for an
// earlier boot is dropped: nothing loaded, nothing pushed.
func TestRequestForAnEarlierBoot(t *testing.T) {
	e := newEnv(t, config.NetworkProfileGated, "apis")
	e.replace("github")
	e.start(person())
	e.req.mu.Lock()
	e.req.reqs = nil
	e.req.mu.Unlock()
	boot := e.boot()
	e.m.Drop(Inc(e.sh))
	if err := e.m.Prepare(e.sh, false); err != nil {
		t.Fatal(err)
	}
	e.m.request(Inc(e.sh), boot, gatecred.ReasonRefresh, e.m.Busy(Inc(e.sh)))
	e.m.Wait()
	if got := e.req.reasons(); len(got) != 0 {
		t.Fatalf("requests %v for an earlier boot", got)
	}

	// An answer out across a stop and a start.
	e.req.hold = true
	e.m.request(Inc(e.sh), e.boot(), gatecred.ReasonRefresh, e.m.Busy(Inc(e.sh)))
	e.m.Wait()
	if len(e.req.reqs) != 1 {
		t.Fatalf("requests %v", e.req.reasons())
	}
	e.m.Drop(Inc(e.sh))
	if err := e.m.Prepare(e.sh, false); err != nil {
		t.Fatal(err)
	}
	pushes, _ := e.host.counts()
	values := []gatecred.Value{{Name: "github", Value: sentinel}}
	if err := e.req.reqs[0].Apply(context.Background(), values, nil, nil); !errors.Is(err, gatecred.ErrStale) {
		t.Fatalf("an answer for an earlier boot: %v", err)
	}
	if values[0].Value != "" {
		t.Fatal("the dropped answer's value was kept")
	}
	if loaded, got := e.m.Store().Values(Inc(e.sh)); !loaded || len(got) != 0 {
		t.Fatalf("values after the dropped answer: %v %d", loaded, len(got))
	}
	if now, _ := e.host.counts(); now != pushes {
		t.Fatal("the dropped answer was pushed")
	}
	if strings.Contains(e.logText(), sentinel) {
		t.Fatal("a value in the log")
	}
}

// C6 round 2, item 4: a start request whose shed is stopped and started
// again (by a script key) while it waits for its slot is checked at its
// final dispatch (ValuesRequest.Live) and dropped unsent: nothing applied,
// no failure recorded, no retry, and the new boot keeps its mark.
func TestRequestDroppedAtFinalDispatchAfterARestart(t *testing.T) {
	e := newEnv(t, config.NetworkProfileGated, "apis")
	e.replace("github")
	e.req.values = []gatecred.Value{{Name: "github", Value: sentinel}}
	var once sync.Once
	e.req.beforeSend = func() {
		once.Do(func() {
			unlock := e.host.Lock("box")
			defer unlock()
			e.m.Drop(Inc(e.sh))
			if err := e.m.StartMark(scriptKey(), e.sh); err != nil {
				t.Error(err)
			}
			if err := e.m.Prepare(e.sh, false); err != nil {
				t.Error(err)
			}
		})
	}
	e.start(person())
	if got := e.req.reasons(); !slices.Equal(got, []string{gatecred.ReasonStart}) {
		t.Fatalf("requests %v", got)
	}
	e.req.mu.Lock()
	sent := e.req.sent
	e.req.mu.Unlock()
	if sent != 0 {
		t.Fatal("the request was sent for a boot that is gone")
	}
	if loaded, values := e.m.Store().Values(Inc(e.sh)); !loaded || len(values) != 0 {
		t.Fatalf("values after the dropped request: loaded %v, %d", loaded, len(values))
	}
	st, _ := e.m.Store().Snapshot(Inc(e.sh))
	if st.Offline || !st.NotAsked {
		t.Fatalf("offline %v, not asked %v", st.Offline, st.NotAsked)
	}
	if strings.Contains(e.logText(), "got no answer") {
		t.Fatalf("log:\n%s", e.logText())
	}
}
