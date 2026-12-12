package delivery

import (
	"context"
	"fmt"
	"sync"
	"testing"
	"time"
)

// Who is asked by source policy (plan 042, section 3.4): the choice is made
// once, where Request calls source, and is never switched in flight.

// countingHosted is an account service that counts its calls and answers
// source_refused, so a result it gave names the service; gate, when set,
// holds each call until it is closed (entered is told first).
type countingHosted struct {
	mu      sync.Mutex
	calls   int
	entered chan struct{}
	gate    chan struct{}
}

func (h *countingHosted) Deliver(context.Context, []byte) (HostedStatus, []byte) {
	h.mu.Lock()
	h.calls++
	entered, gate := h.entered, h.gate
	h.mu.Unlock()
	if entered != nil {
		entered <- struct{}{}
	}
	if gate != nil {
		<-gate
	}
	return HostedRefused, nil
}

func (h *countingHosted) NotDelivering() bool { return false }

func (h *countingHosted) count() int {
	h.mu.Lock()
	defer h.mu.Unlock()
	return h.calls
}

// policyService is a Service over pin whose users all have policy policy,
// with h as the account service.
func policyService(pin Pin, policy string, h Hosted) *Service {
	svc := NewService(pin, 5*time.Second)
	svc.SetOrigin(func(string) string { return OriginDirectory })
	svc.SetSourcePolicy(func(string) string { return policy })
	svc.SetHosted(h)
	return svc
}

// steppingPin is fakePin whose binding reads (DeliveryBound and
// DeliveryBinding) run step before the n-th (counted from 1): the windows
// between the choice of the source, its choice made again before the ask
// (plan 048 Z5), and the machine source's own read of the binding.
type steppingPin struct {
	*fakePin
	mu    sync.Mutex
	reads int
	at    int
	step  func()
}

func (p *steppingPin) DeliveryBound(user string) (SourceMachine, bool) {
	p.read()
	return p.fakePin.DeliveryBound(user)
}

func (p *steppingPin) DeliveryBinding(user string) (string, uint64, bool) {
	p.read()
	return p.fakePin.DeliveryBinding(user)
}

// read counts one read of the binding, running step before the at-th.
func (p *steppingPin) read() {
	p.mu.Lock()
	p.reads++
	fire := p.reads == p.at && p.step != nil
	p.mu.Unlock()
	if fire {
		p.step()
	}
}

// TestSourceByPolicy: the machine source for a local user (bound or not),
// the hosted source for a person on a remote-backend server (even with a
// binding), and for a person elsewhere the machine source exactly while a
// machine is bound. With no policy function the origin decides, as before.
func TestSourceByPolicy(t *testing.T) {
	for _, tc := range []struct {
		policy string
		bound  bool
		hosted bool
	}{
		{PolicyMachine, false, false},
		{PolicyMachine, true, false},
		{PolicyServiceOrMachine, false, true},
		{PolicyServiceOrMachine, true, false},
		{PolicyService, false, true},
		{PolicyService, true, true},
		{"unknown", true, true},
	} {
		pin := newFakePin()
		if tc.bound {
			pin.connect("ada")
		}
		svc := policyService(pin, tc.policy, &countingHosted{})
		_, hosted := svc.source(params("ada", "a")).(hostedSource)
		if hosted != tc.hosted {
			t.Errorf("policy %s, bound %v: hosted = %v, want %v", tc.policy, tc.bound, hosted, tc.hosted)
		}
		if !svc.Applicable(params("ada", "a")) && tc.hosted {
			t.Errorf("policy %s, bound %v: not applicable", tc.policy, tc.bound)
		}
	}
	svc := NewService(newFakePin(), time.Second)
	svc.SetOrigin(func(u string) string { return map[bool]string{true: OriginDirectory, false: OriginLocal}[u == "ada"] })
	if svc.Policy("ada") != PolicyService || svc.Policy("root") != PolicyMachine {
		t.Errorf("with no policy function: %s, %s", svc.Policy("ada"), svc.Policy("root"))
	}
}

// TestBoundPersonIsAnsweredByTheMachine: a bound person's request goes to
// their machine and the account service is not called; bound and offline it
// is source_offline at once, and the account service is not called either.
func TestBoundPersonIsAnsweredByTheMachine(t *testing.T) {
	pin := newFakePin()
	st := pin.connect("ada")
	hosted := &countingHosted{}
	svc := policyService(pin, PolicyServiceOrMachine, hosted)
	ch := requestAsync(svc, params("ada", "a"))
	o := st.next(t)
	answer(t, svc, st, o)
	r := resultOf(t, ch)
	if r.Outcome != OutcomeAccepted || r.Source == nil || r.Source.MachineID != testMachine {
		t.Fatalf("Request = %+v, want accepted from the machine", r)
	}
	st.end()
	r, err := svc.Request(context.Background(), params("ada", "b"))
	if err != nil || r.Reason != ReasonSourceOffline || r.Source == nil || r.Source.MachineID != testMachine {
		t.Fatalf("offline = %+v, %v; want source_offline naming the machine", r, err)
	}
	if hosted.count() != 0 {
		t.Fatalf("the account service was called %d times", hosted.count())
	}
}

// TestNoSwitchInFlight: a binding cleared after the choice of the machine
// source was made again (plan 048 Z5) and before its own read is
// not_applicable, with the account service not called; a binding moved in
// that window sends the request to the machine bound now (its gate step
// is then stale: the move's SourceChanged); and a binding made during a
// hosted call leaves that call's result alone. The reads: the choice (1),
// the run's check of the machine source (2), the choice again (3), the
// machine source's own (4).
func TestNoSwitchInFlight(t *testing.T) {
	t.Run("cleared", func(t *testing.T) {
		pin := &steppingPin{fakePin: newFakePin(), at: 4}
		st := pin.connect("ada")
		pin.step = func() {
			pin.fakePin.mu.Lock()
			pin.bound["ada"] = false
			pin.fakePin.mu.Unlock()
		}
		hosted := &countingHosted{}
		svc := policyService(pin, PolicyServiceOrMachine, hosted)
		r, err := svc.Request(context.Background(), params("ada", "a"))
		if err != nil || r.Outcome != OutcomeNotRequested || r.Reason != ReasonNotApplicable || r.Source != nil {
			t.Fatalf("Request = %+v, %v; want not_applicable", r, err)
		}
		if hosted.count() != 0 {
			t.Fatal("the account service was asked")
		}
		select {
		case o := <-st.out:
			t.Fatalf("request %s was sent", o.ID)
		default:
		}
	})
	t.Run("moved", func(t *testing.T) {
		pin := &steppingPin{fakePin: newFakePin(), at: 4}
		old := pin.connect("ada")
		var moved *fakeStream
		// stepped is closed once the move has installed the new stream.
		stepped := make(chan struct{})
		pin.step = func() {
			pin.fakePin.mu.Lock()
			defer pin.fakePin.mu.Unlock()
			pin.gen = 2
			moved = newFakeStream()
			moved.gen = 2
			pin.streams["ada"] = moved
			close(stepped)
		}
		hosted := &countingHosted{}
		svc := policyService(pin, PolicyServiceOrMachine, hosted)
		ch := requestAsync(svc, params("ada", "a"))
		select {
		case <-stepped:
		case o := <-old.out:
			t.Fatalf("request %s went to the old stream", o.ID)
		case <-time.After(5 * time.Second):
			t.Fatal("the move never ran")
		}
		pin.fakePin.mu.Lock()
		got := moved
		pin.fakePin.mu.Unlock()
		o := got.next(t)
		select {
		case o := <-old.out:
			t.Fatalf("request %s went to the old stream", o.ID)
		default:
		}
		answer(t, svc, got, o)
		if res := resultOf(t, ch); res.Outcome != OutcomeAccepted {
			t.Fatalf("Request = %+v", res)
		}
		if hosted.count() != 0 {
			t.Fatal("the account service was asked")
		}
	})
	t.Run("bound during a hosted call", func(t *testing.T) {
		pin := newFakePin()
		hosted := &countingHosted{entered: make(chan struct{}, 1), gate: make(chan struct{})}
		svc := policyService(pin, PolicyServiceOrMachine, hosted)
		ch := requestAsync(svc, params("ada", "a"))
		select {
		case <-hosted.entered:
		case <-time.After(5 * time.Second):
			t.Fatal("the account service was never asked")
		}
		st := pin.connect("ada")
		close(hosted.gate)
		r := resultOf(t, ch)
		if r.Reason != ReasonSourceRefused || r.Source == nil || r.Source.Kind != ServiceSource().Kind {
			t.Fatalf("Request = %+v; want the account service's answer", r)
		}
		select {
		case o := <-st.out:
			t.Fatalf("request %s was also sent to the machine", o.ID)
		default:
		}
		// The next request goes to the machine.
		ch = requestAsync(svc, params("ada", "b"))
		o := st.next(t)
		answer(t, svc, st, o)
		if r := resultOf(t, ch); r.Outcome != OutcomeAccepted || hosted.count() != 1 {
			t.Fatalf("the next request = %+v (%d hosted calls)", r, hosted.count())
		}
	})
}

// answer claims o for st's owner and answers it with no items.
func answer(t *testing.T, svc *Service, st *fakeStream, o Outgoing) {
	t.Helper()
	c, err := svc.Claim(o.ID, owner(st, "ada"))
	if err != nil {
		t.Fatalf("Claim = %v", err)
	}
	if r, err := c.Judge(answerBody(o.ID, "")); r != nil || err != nil {
		t.Fatalf("Judge = %v, %v", r, err)
	}
}

// TestUnbindBeforeTheChoiceReachesTheService: a person's binding read as
// bound by the run's preliminary check and gone by Request's choice still
// makes a request, and the account service answers it: the preliminary
// check reads no binding for a person, so it cannot disagree with the
// choice.
func TestUnbindBeforeTheChoiceReachesTheService(t *testing.T) {
	pin := &steppingPin{fakePin: newFakePin(), at: 2}
	st := pin.connect("ada")
	pin.step = func() {
		pin.fakePin.mu.Lock()
		pin.bound["ada"] = false
		pin.fakePin.mu.Unlock()
	}
	hosted := &countingHosted{}
	svc := policyService(pin, PolicyServiceOrMachine, hosted)
	// The check as the run makes it, with the binding there, then the
	// unbind (the next read of the binding, which is Request's choice).
	if !svc.Applicable(params("ada", "a")) {
		t.Fatal("Applicable = false for a person")
	}
	if _, ok := pin.DeliveryBound("ada"); !ok {
		t.Fatal("set-up: the binding was gone before the choice")
	}
	r, err := svc.Request(context.Background(), params("ada", "a"))
	if err != nil || r.Reason != ReasonSourceRefused || r.Source == nil || r.Source.Kind != ServiceSource().Kind {
		t.Fatalf("Request = %+v, %v; want the account service's answer", r, err)
	}
	if hosted.count() != 1 {
		t.Fatalf("the account service was asked %d times", hosted.count())
	}
	select {
	case o := <-st.out:
		t.Fatalf("request %s was sent to the machine", o.ID)
	default:
	}
}

// TestValuesRequesterPeriodic (plan 048 D3): on the refresh timer exactly
// while the account service answers the person: not a local user, not a
// person bound to a machine, not a shed recorded under another origin.
func TestValuesRequesterPeriodic(t *testing.T) {
	for _, tc := range []struct {
		policy, origin string
		bound          bool
		want           bool
	}{
		{PolicyMachine, OriginDirectory, false, false},
		{PolicyServiceOrMachine, OriginDirectory, false, true},
		{PolicyServiceOrMachine, OriginDirectory, true, false},
		{PolicyService, OriginDirectory, true, true},
		{PolicyService, OriginLocal, false, false},
	} {
		t.Run(fmt.Sprintf("%s/%s/bound=%v", tc.policy, tc.origin, tc.bound), func(t *testing.T) {
			pin := newFakePin()
			if tc.bound {
				pin.connect("ada")
			}
			v := NewValuesRequester(policyService(pin, tc.policy, &countingHosted{}), nil)
			if got := v.Periodic("ada", tc.origin); got != tc.want {
				t.Errorf("policy %s, origin %s, bound %v: Periodic = %v, want %v", tc.policy, tc.origin, tc.bound, got, tc.want)
			}
		})
	}
	if (&ValuesRequester{}).Periodic("ada", OriginDirectory) {
		t.Error("a requester with no service is on the timer")
	}
}
