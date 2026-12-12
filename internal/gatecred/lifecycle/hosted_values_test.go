package lifecycle

import (
	"context"
	"errors"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/charliek/shed/internal/config"
	"github.com/charliek/shed/internal/delivery"
	"github.com/charliek/shed/internal/delivery/deliverytest"
	"github.com/charliek/shed/internal/gate/policy"
	"github.com/charliek/shed/internal/gatecred"
)

// Start and refresh from the hosted source (plan 048 H5), through the
// real delivery requester and this manager: what each reply of the
// account service does at the gate and in `shed network show`.

// hostedStub is the account service as the hosted source reaches it.
// reply nil blocks each call until its context ends (in is told when one
// is in).
type hostedStub struct {
	mu    sync.Mutex
	reply func(req *delivery.Request) (delivery.HostedStatus, []byte)
	reqs  []*delivery.Request
	in    chan struct{}
}

func (h *hostedStub) Deliver(ctx context.Context, line []byte) (delivery.HostedStatus, []byte) {
	req, refusal := delivery.ParseRequest(line)
	h.mu.Lock()
	h.reqs = append(h.reqs, req)
	reply, in := h.reply, h.in
	h.mu.Unlock()
	if refusal != nil {
		return delivery.HostedRefused, nil
	}
	if reply == nil {
		if in != nil {
			in <- struct{}{}
		}
		<-ctx.Done()
		return delivery.HostedOffline, nil
	}
	return reply(req)
}

func (*hostedStub) NotDelivering() bool { return false }

func (h *hostedStub) set(reply func(*delivery.Request) (delivery.HostedStatus, []byte)) {
	h.mu.Lock()
	h.reply = reply
	h.mu.Unlock()
}

func (h *hostedStub) calls() []*delivery.Request {
	h.mu.Lock()
	defer h.mu.Unlock()
	return slices.Clone(h.reqs)
}

// noMachine binds no machine: a directory user's source is the service.
type noMachine struct{}

func (noMachine) DeliveryBound(string) (delivery.SourceMachine, bool) {
	return delivery.SourceMachine{}, false
}
func (noMachine) DeliveryStream(string) (delivery.Stream, bool) { return nil, false }
func (noMachine) DeliveryCurrent(string, string, uint64) bool   { return false }
func (noMachine) DeliveryBinding(string) (string, uint64, bool) { return "", 0, false }

// hostedValue is the value the stub gives name.
func hostedValue(name string) string { return "fixture-hosted-value-0123456789-" + name }

// gateOf is an answer's gate member: each name with the shed's rules
// (e.replace's), or with another host when prefixed "other:".
func gateOf(names ...string) string {
	parts := []string{}
	for _, n := range names {
		other := strings.HasPrefix(n, "other:")
		n = strings.TrimPrefix(n, "other:")
		host := n + ".example.test"
		if n == "github" {
			host = "api.example.test"
		}
		if other {
			host = "elsewhere.example.test"
		}
		parts = append(parts, `{"name":"`+n+`","value":"`+hostedValue(n)+`","rules":[{"host":"`+host+`","header":"Authorization","scheme":"bearer"}]}`)
	}
	return "[" + strings.Join(parts, ",") + "]"
}

// valuesBody is a version 3 answer to id with that gate member ("" none).
func valuesBody(id, gate string) []byte {
	b := `{"version":3,"id":"` + id + `","items":[],"problems":[]`
	if gate != "" {
		b += `,"gate":` + gate
	}
	return []byte(b + "}")
}

// answerWith answers with that gate member ("" none).
func answerWith(gate string) func(*delivery.Request) (delivery.HostedStatus, []byte) {
	return func(req *delivery.Request) (delivery.HostedStatus, []byte) {
		return delivery.HostedAnswer, valuesBody(req.ID, gate)
	}
}

func statusOnly(st delivery.HostedStatus) func(*delivery.Request) (delivery.HostedStatus, []byte) {
	return func(*delivery.Request) (delivery.HostedStatus, []byte) { return st, nil }
}

// hostedEnv is a running gated shed of the directory user alice, with
// gate credentials github and model, whose start and refresh requests go
// through a real delivery service to the stub.
type hostedEnv struct {
	*env
	svc  *delivery.Service
	stub *hostedStub
}

func newHostedEnv(t *testing.T) *hostedEnv {
	t.Helper()
	e := newEnv(t, config.NetworkProfileGated, "apis", "paths")
	e.org = delivery.OriginDirectory
	e.host.cur.Origin = delivery.OriginDirectory
	if err := e.m.Prepare(e.sh, true); err != nil {
		t.Fatal(err)
	}
	var metas []gatecred.Meta
	for _, n := range []string{"github", "model"} {
		host := n + ".example.test"
		if n == "github" {
			host = "api.example.test"
		}
		metas = append(metas, gatecred.Meta{Name: n, Placeholder: "shedgate_" + (n + strings.Repeat("a", 32))[:32],
			Rules: []policy.CredentialRule{{Host: host, Header: "Authorization", Scheme: policy.SchemeBearer}}})
	}
	if err := e.m.Store().Replace(Inc(e.sh), gatecred.Owner{User: "alice", Origin: delivery.OriginDirectory}, "", metas); err != nil {
		t.Fatal(err)
	}
	h := &hostedEnv{env: e, stub: &hostedStub{}}
	h.svc = delivery.NewService(noMachine{}, time.Minute)
	h.svc.SetOrigin(func(string) string { return delivery.OriginDirectory })
	h.svc.SetHosted(h.stub)
	h.wire()
	return h
}

// wire gives the manager the real requester over the service.
func (h *hostedEnv) wire() {
	h.host.cur.Origin = delivery.OriginDirectory
	h.m.SetRequester(delivery.NewValuesRequester(h.svc, func(name string) (delivery.RequestShed, error) {
		return delivery.RequestShed{Name: name, ID: "id1", Backend: delivery.BackendFirecracker}, nil
	}))
}

// restart is a new server process over the same files, the shed still
// running: its values are not known (the gate may hold any of them).
func (h *hostedEnv) restart() {
	h.restartServer()
	h.wire()
}

// ask sends one refresh request and waits for it to end.
func (h *hostedEnv) ask(reply func(*delivery.Request) (delivery.HostedStatus, []byte)) {
	h.t.Helper()
	h.stub.set(reply)
	h.m.request(Inc(h.sh), h.boot(), gatecred.ReasonRefresh, h.m.Busy(Inc(h.sh)))
	h.m.Wait()
}

// states are github's and model's lines.
func (h *hostedEnv) states() [2]string {
	lines := h.m.Lines(h.sh)
	return [2]string{lineState(lines, "github"), lineState(lines, "model")}
}

const (
	held         = config.GateCredentialHeld
	notInAnswer  = config.GateCredentialMissing + "/" + config.GateCredentialReasonNotInAnswer
	bindChanged  = config.GateCredentialMissing + "/" + config.GateCredentialReasonBindingChanged
	notPushed    = config.GateCredentialMissing + "/" + config.GateCredentialReasonNotPushed
	sourceOff    = config.GateCredentialMissing + "/" + config.GateCredentialReasonSourceOffline
	missingPlain = config.GateCredentialMissing
)

func (h *hostedEnv) values() []string {
	loaded, vs := h.m.Store().Values(Inc(h.sh))
	if !loaded {
		return []string{"<unknown>"}
	}
	var out []string
	for _, v := range vs {
		out = append(out, v.Name+"="+string(v.Value))
	}
	return out
}

// TestHostedRefreshAppliesTheAnswer: the request reaches the service in
// version 3 with reason refresh; an answer replaces the values, a name it
// lacks reads not_in_answer and one it binds otherwise binding_changed
// (its value not taken); the push carries what was applied.
func TestHostedRefreshAppliesTheAnswer(t *testing.T) {
	h := newHostedEnv(t)
	h.ask(answerWith(gateOf("github", "model")))
	calls := h.stub.calls()
	if len(calls) != 1 || calls[0].Version != delivery.VersionGate || calls[0].Reason != delivery.ReasonRefresh || calls[0].User != "alice" || calls[0].Shed.ID != "id1" {
		t.Fatalf("calls %+v", calls)
	}
	if got := h.states(); got != [2]string{held, held} {
		t.Fatalf("after a full answer: %v", got)
	}
	h.ask(answerWith(gateOf("github")))
	if got := h.states(); got != [2]string{held, notInAnswer} {
		t.Fatalf("after an answer without model: %v", got)
	}
	h.ask(answerWith(gateOf("other:github", "model")))
	if got := h.states(); got != [2]string{bindChanged, held} {
		t.Fatalf("after an answer that binds github elsewhere: %v", got)
	}
	if got := h.values(); !slices.Equal(got, []string{"model=" + hostedValue("model")}) {
		t.Fatalf("values %v: github's new binding's value was taken", got)
	}
	if h.host.last == nil || h.host.last.Values == nil || len(h.host.last.Values.Values) != 1 {
		t.Fatalf("the push carries %+v", h.host.last)
	}
}

// TestHostedNothingForThisPersonClears (A3): not applicable and a 200
// with "gate": [] remove every value, at the gate too: each reads
// not_in_answer.
func TestHostedNothingForThisPersonClears(t *testing.T) {
	for name, reply := range map[string]func(*delivery.Request) (delivery.HostedStatus, []byte){
		"not applicable": statusOnly(delivery.HostedNotApplicable),
		"gate []":        answerWith("[]"),
	} {
		t.Run(name, func(t *testing.T) {
			h := newHostedEnv(t)
			h.ask(answerWith(gateOf("github", "model")))
			h.ask(reply)
			if got := h.states(); got != [2]string{notInAnswer, notInAnswer} {
				t.Fatalf("states %v", got)
			}
			if got := h.values(); len(got) != 0 {
				t.Fatalf("values %v", got)
			}
			if h.host.last == nil || h.host.last.Values == nil || h.host.last.Values.Keep || len(h.host.last.Values.Values) != 0 {
				t.Fatalf("the push carries %+v", h.host.last)
			}
		})
	}
}

// TestHostedNoAnswerKeeps (Z3, §3.2.7): offline (503, 429, unreachable),
// refused (SERVER_DISABLED), a timeout and a 200 without a gate member
// keep the values the gate holds: a held one stays held, the request is
// marked failed (a missing one reads source_offline, unless an answer gave
// it a reason of its own), and nothing is pushed.
func TestHostedNoAnswerKeeps(t *testing.T) {
	for name, reply := range map[string]func(*delivery.Request) (delivery.HostedStatus, []byte){
		"offline":          statusOnly(delivery.HostedOffline),
		"refused":          statusOnly(delivery.HostedRefused),
		"timeout":          statusOnly(delivery.HostedTimeout),
		"200 without gate": answerWith(""),
	} {
		t.Run(name, func(t *testing.T) {
			h := newHostedEnv(t)
			h.ask(reply)
			if got := h.states(); got != [2]string{sourceOff, sourceOff} {
				t.Fatalf("before any answer: %v", got)
			}
			h.ask(answerWith(gateOf("github")))
			pushes, closes := h.host.counts()
			h.ask(reply)
			if got := h.states(); got != [2]string{held, notInAnswer} {
				t.Fatalf("after the answer and a failed request: %v", got)
			}
			if got := h.values(); !slices.Equal(got, []string{"github=" + hostedValue("github")}) {
				t.Fatalf("values %v", got)
			}
			if p, c := h.host.counts(); p != pushes || c != closes {
				t.Fatalf("pushes %d closes %d, were %d %d", p, c, pushes, closes)
			}
		})
	}
}

// TestHostedEndedIsStale (A14): a stop or delete of the shed (EndShed)
// and the server's shutdown (the delivery service's Close) end the call:
// stale, not failed (no source_offline), nothing applied or pushed.
func TestHostedEndedIsStale(t *testing.T) {
	for _, end := range []string{"stop", "delete", "shutdown"} {
		t.Run(end, func(t *testing.T) {
			h := newHostedEnv(t)
			h.stub.in = make(chan struct{}, 1)
			h.stub.set(nil)
			pushes, _ := h.host.counts()
			h.m.request(Inc(h.sh), h.boot(), gatecred.ReasonRefresh, h.m.Busy(Inc(h.sh)))
			<-h.stub.in
			if end == "shutdown" {
				h.svc.Close()
			} else {
				h.svc.EndShed(h.sh.Name, "id1")
			}
			h.m.Wait()
			if got := h.states(); got != [2]string{missingPlain, missingPlain} {
				t.Fatalf("states %v: an ended call was taken as a failure or applied", got)
			}
			if got := h.values(); len(got) != 0 {
				t.Fatalf("values %v", got)
			}
			if p, _ := h.host.counts(); p != pushes {
				t.Fatalf("%d pushes", p-pushes)
			}
			if len(h.stub.calls()) != 1 {
				t.Fatalf("%d calls", len(h.stub.calls()))
			}
		})
	}
}

// TestHostedRemovalNotPushedCloses (Z6): an answer that takes away a
// value (a name absent, a binding changed, an empty set) whose push the
// gate refuses closes the shed at its gate, and an outage after it changes
// nothing; an answer that only adds or replaces values keeps not_pushed
// and closes nothing.
func TestHostedRemovalNotPushedCloses(t *testing.T) {
	for name, c := range map[string]struct {
		first, second string
		closes        int
	}{
		"a name absent":       {gateOf("github", "model"), gateOf("github"), 1},
		"a binding changed":   {gateOf("github", "model"), gateOf("other:github", "model"), 1},
		"an empty set":        {gateOf("github", "model"), "[]", 1},
		"a name added":        {gateOf("github"), gateOf("github", "model"), 0},
		"values replaced":     {gateOf("github", "model"), gateOf("model", "github"), 0},
		"values not known":    {"restart", gateOf("github"), 1},
		"nothing at the gate": {"[]", "[]", 0},
	} {
		t.Run(name, func(t *testing.T) {
			h := newHostedEnv(t)
			if c.first == "restart" {
				h.restart()
				if got := h.values(); !slices.Equal(got, []string{"<unknown>"}) {
					t.Fatalf("after a restart the values are %v", got)
				}
			} else {
				h.ask(answerWith(c.first))
			}
			h.host.mu.Lock()
			h.host.pushErr = errors.New("the gate refused the state")
			h.host.mu.Unlock()
			pushes, closes := h.host.counts()
			h.ask(answerWith(c.second))
			p, cl := h.host.counts()
			if cl-closes != c.closes || p-pushes != 1 {
				t.Fatalf("%d closes, %d pushes; want %d closes, 1 push", cl-closes, p-pushes, c.closes)
			}
			if got := h.states(); got != [2]string{notPushed, notPushed} {
				t.Fatalf("states %v", got)
			}
			values := h.values()
			// An outage after it: nothing pushed, nothing closed, the values
			// as the answer left them.
			h.ask(statusOnly(delivery.HostedOffline))
			if p2, cl2 := h.host.counts(); p2 != p || cl2 != cl {
				t.Fatalf("the outage pushed %d, closed %d", p2-p, cl2-cl)
			}
			if got := h.values(); !slices.Equal(got, values) {
				t.Fatalf("values %v, were %v", got, values)
			}
		})
	}
}

// TestHostedReasonsLife (A15): the reasons an answer gives live until a
// stop or new boot, a clear, a delivery's replace or the next answer.
func TestHostedReasonsLife(t *testing.T) {
	for _, op := range []string{"stop", "boot", "clear", "replace", "answer"} {
		t.Run(op, func(t *testing.T) {
			h := newHostedEnv(t)
			h.ask(answerWith(gateOf("other:github")))
			if got := h.states(); got != [2]string{bindChanged, notInAnswer} {
				t.Fatalf("set-up: %v", got)
			}
			inc := Inc(h.sh)
			st := h.m.Store()
			switch op {
			case "stop":
				st.Drop(inc)
			case "boot":
				st.Boot(inc, true)
			case "clear":
				if err := st.Clear(inc); err != nil {
					t.Fatal(err)
				}
			case "replace":
				owner, metas, _ := st.Credentials(inc)
				if err := st.Replace(inc, owner, "", metas); err != nil {
					t.Fatal(err)
				}
			case "answer":
				h.ask(answerWith(gateOf("github", "model")))
			}
			s, err := st.Snapshot(inc)
			if err != nil {
				t.Fatal(err)
			}
			if s.NotInAnswer != nil || s.BindingChanged != nil {
				t.Fatalf("after %s the reasons are %v and %v", op, s.NotInAnswer, s.BindingChanged)
			}
			for _, l := range h.m.Lines(h.sh) {
				if l.Reason == config.GateCredentialReasonNotInAnswer || l.Reason == config.GateCredentialReasonBindingChanged {
					t.Fatalf("after %s: %s reads %s", op, l.Name, l.Reason)
				}
			}
		})
	}
}

// TestHostedLinesPrecedence (P-e, A15): for a missing credential,
// not_pushed comes first, then not_asked, then the credential's own
// reason, then source_offline.
func TestHostedLinesPrecedence(t *testing.T) {
	h := newHostedEnv(t)
	inc := Inc(h.sh)
	st := h.m.Store()
	h.ask(answerWith(gateOf("other:github")))
	// A request that got no answer since: the reasons still read.
	h.ask(statusOnly(delivery.HostedOffline))
	if got := h.states(); got != [2]string{bindChanged, notInAnswer} {
		t.Fatalf("offline under the reasons: %v", got)
	}
	if err := st.SetNotAsked(inc, true); err != nil {
		t.Fatal(err)
	}
	notAsked := config.GateCredentialMissing + "/" + config.GateCredentialReasonNotAsked
	if got := h.states(); got != [2]string{notAsked, notAsked} {
		t.Fatalf("not asked over the reasons: %v", got)
	}
	_, _, seq := st.Loaded(inc)
	st.Unpushed(inc, seq)
	if got := h.states(); got != [2]string{notPushed, notPushed} {
		t.Fatalf("not pushed over not asked: %v", got)
	}
}

// TestHostedEndedWhileApplyWaitsIsStale (A14, sol's H5 review): the
// answer is in and passed the requester's checks, and its Apply waits for
// the shed's lock; a stop or delete of the shed that leaves its boot as it
// was (one that failed) or the delivery service's shutdown ends the
// request then. Once the lock is free nothing is loaded or pushed, and the
// request is stale, not failed.
func TestHostedEndedWhileApplyWaitsIsStale(t *testing.T) {
	for _, end := range []string{"stop", "delete", "shutdown"} {
		t.Run(end, func(t *testing.T) {
			h := newHostedEnv(t)
			waiting := make(chan struct{}, 1)
			answer := answerWith(gateOf("github", "model"))
			// The call holds the shed's lock as it answers, and from then on
			// each Lock says it is waiting.
			h.stub.set(func(req *delivery.Request) (delivery.HostedStatus, []byte) {
				h.host.locks.Lock()
				h.host.mu.Lock()
				h.host.onLock = func() {
					select {
					case waiting <- struct{}{}:
					default:
					}
				}
				h.host.mu.Unlock()
				return answer(req)
			})
			pushes, closes := h.host.counts()
			h.m.request(Inc(h.sh), h.boot(), gatecred.ReasonRefresh, h.m.Busy(Inc(h.sh)))
			select {
			case <-waiting:
			case <-time.After(5 * time.Second):
				t.Fatal("the answer's Apply never waited for the shed's lock")
			}
			if end == "shutdown" {
				h.svc.Close()
			} else {
				h.svc.EndShed(h.sh.Name, "id1")
			}
			h.host.locks.Unlock()
			h.m.Wait()
			if got := h.values(); len(got) != 0 {
				t.Fatalf("values %v: the answer was loaded after its request ended", got)
			}
			if p, c := h.host.counts(); p != pushes || c != closes {
				t.Fatalf("%d pushes, %d closes after the request ended", p-pushes, c-closes)
			}
			if got := h.states(); got != [2]string{missingPlain, missingPlain} {
				t.Fatalf("states %v: the ended request was applied or taken as a failure", got)
			}
		})
	}
}

// TestDeadlineWhileApplyWaitsIsFailed (sol's H5 re-review): an answer,
// from a machine or from the account service, whose Apply waits for the
// shed's lock until the request's deadline has passed is not loaded or
// pushed; the request failed (Failed: source_offline), not stale, so the
// chain's retry is sent, and its answer is applied.
func TestDeadlineWhileApplyWaitsIsFailed(t *testing.T) {
	for _, source := range []string{"machine", "hosted"} {
		t.Run(source, func(t *testing.T) {
			var e *env
			second := make(chan struct{}, 1)
			release := make(chan struct{})
			var reqCtx atomic.Pointer[context.Context]
			var n atomic.Int32
			// The first answer holds the shed's lock until the request's
			// deadline has passed (its context, read by requestOnce's
			// Current, is done); the second waits for release.
			answer := func(id string) []byte {
				if n.Add(1) == 1 {
					ctx := *reqCtx.Load()
					e.host.locks.Lock()
					go func() {
						<-ctx.Done()
						e.host.locks.Unlock()
					}()
					return valuesBody(id, gateOf("github"))
				}
				second <- struct{}{}
				<-release
				return valuesBody(id, gateOf("github", "model"))
			}
			if source == "machine" {
				e = newEnv(t, config.NetworkProfileGated, "apis", "paths")
				if err := e.m.Prepare(e.sh, true); err != nil {
					t.Fatal(err)
				}
				e.replace("github", "model")
				src := deliverytest.NewSource()
				svc := delivery.NewService(src, time.Minute)
				src.Attach(svc)
				src.SetVersion("alice", delivery.VersionGate)
				src.Set("alice", deliverytest.Answer, func(req *delivery.Request) []byte { return answer(req.ID) })
				e.m.SetRequester(delivery.NewValuesRequester(svc, func(name string) (delivery.RequestShed, error) {
					return delivery.RequestShed{Name: name, ID: "id1", Backend: delivery.BackendFirecracker}, nil
				}))
			} else {
				h := newHostedEnv(t)
				e = h.env
				h.stub.set(func(req *delivery.Request) (delivery.HostedStatus, []byte) {
					return delivery.HostedAnswer, answer(req.ID)
				})
			}
			e.m.requestTimeout = 300 * time.Millisecond
			e.m.retry = []time.Duration{time.Millisecond}
			e.host.mu.Lock()
			e.host.onCurrent = func(ctx context.Context) {
				reqCtx.CompareAndSwap(nil, &ctx)
			}
			e.host.mu.Unlock()
			pushes, closes := e.host.counts()
			e.m.request(Inc(e.sh), e.boot(), gatecred.ReasonRefresh, e.m.Busy(Inc(e.sh)))
			select {
			case <-second:
			case <-time.After(5 * time.Second):
				t.Fatal("no retry was sent: the late answer ended the chain")
			}
			// Between the failure and the retry's answer: nothing of the
			// late answer was loaded or pushed, and the failure shows.
			if loaded, vs := e.m.Store().Values(Inc(e.sh)); !loaded || len(vs) != 0 {
				t.Fatalf("values %v %v: the late answer was loaded", loaded, vs)
			}
			if p, c := e.host.counts(); p != pushes || c != closes {
				t.Fatalf("%d pushes, %d closes for the late answer", p-pushes, c-closes)
			}
			lines := e.m.Lines(e.sh)
			if got := lineState(lines, "github"); got != sourceOff {
				t.Fatalf("github is %q after the request failed, want %q", got, sourceOff)
			}
			close(release)
			e.m.Wait()
			lines = e.m.Lines(e.sh)
			if lineState(lines, "github") != held || lineState(lines, "model") != held {
				t.Fatalf("after the retry's answer: %v", lines)
			}
		})
	}
}
