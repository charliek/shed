package delivery

import (
	"context"
	"sync"
	"testing"
	"time"
)

// A delivery in flight across a change of its person's source (plan 048
// Z5): the source is chosen again once the request is numbered (the
// dispatch hook), and another one ends it unsent, as an unbind in between
// does.

// readingPin is fakePin that tells afterChoice once its n-th
// DeliveryBinding read (a choice of the source) has returned.
type readingPin struct {
	*fakePin
	mu          sync.Mutex
	reads       int
	at          int
	afterChoice chan struct{}
}

func (p *readingPin) DeliveryBinding(user string) (string, uint64, bool) {
	id, gen, ok := p.fakePin.DeliveryBinding(user)
	p.mu.Lock()
	p.reads++
	fire := p.reads == p.at
	p.mu.Unlock()
	if fire {
		close(p.afterChoice)
	}
	return id, gen, ok
}

// requestWith runs request with dispatch in the background.
func requestWith(s *Service, p Params, dispatch func(context.Context) error) <-chan Result {
	ch := make(chan Result, 1)
	go func() {
		r, err := s.request(context.Background(), p, dispatch)
		if err != nil {
			r = Result{Reason: StepReason("error: " + err.Error())}
		}
		ch <- r
	}()
	return ch
}

// TestSourceChangedWhileWaitingForASlot: a person's provision chosen for
// the account service waits for its slot (the user's one slot is held by
// another request) while the person binds a machine; once it has its slot
// and is numbered (dispatch), its source chosen again is the machine: it
// ends not_applicable with nobody asked (the account service once, for the
// other request; nothing offered on the machine's stream). Without the
// change it is asked.
func TestSourceChangedWhileWaitingForASlot(t *testing.T) {
	for _, change := range []bool{true, false} {
		name := "bound while waiting"
		if !change {
			name = "unchanged"
		}
		t.Run(name, func(t *testing.T) {
			setVar(t, &maxActivePerUser, 1)
			// Reads: the first request's choice (1) and its choice again
			// (2), then the waiting one's choice (3).
			pin := &readingPin{fakePin: newFakePin(), at: 3, afterChoice: make(chan struct{})}
			hosted := &countingHosted{entered: make(chan struct{}, 2), gate: make(chan struct{})}
			svc := policyService(pin, PolicyServiceOrMachine, hosted)
			first := requestAsync(svc, params("ada", "a"))
			select {
			case <-hosted.entered:
			case <-time.After(5 * time.Second):
				t.Fatal("the first request never reached the account service")
			}
			var mu sync.Mutex
			dispatched := 0
			waiting := requestWith(svc, params("ada", "b"), func(context.Context) error {
				mu.Lock()
				dispatched++
				mu.Unlock()
				return nil
			})
			select {
			case <-pin.afterChoice:
			case <-time.After(5 * time.Second):
				t.Fatal("the waiting request never chose its source")
			}
			var st *fakeStream
			if change {
				st = pin.connect("ada")
			}
			// The first request ends and frees the slot; no later call waits.
			hosted.mu.Lock()
			g := hosted.gate
			hosted.gate = nil
			hosted.mu.Unlock()
			close(g)
			resultOf(t, first)
			r := resultOf(t, waiting)
			mu.Lock()
			n := dispatched
			mu.Unlock()
			if n != 1 {
				t.Fatalf("dispatched %d times, want once (numbered before the choice is made again)", n)
			}
			if !change {
				if r.Source == nil || r.Source.Kind != SourceKindService || hosted.count() != 2 {
					t.Fatalf("Request = %+v (%d hosted calls); want the account service asked", r, hosted.count())
				}
				return
			}
			if r.Outcome != OutcomeNotRequested || r.Reason != ReasonNotApplicable || r.Source != nil || r.RequestID != "" {
				t.Fatalf("Request = %+v; want not_applicable, nobody asked", r)
			}
			if hosted.count() != 1 {
				t.Fatalf("the account service was asked %d times, want once (the other request)", hosted.count())
			}
			select {
			case o := <-st.out:
				t.Fatalf("request %s was offered to the machine just bound", o.ID)
			default:
			}
		})
	}
}

// TestSourceChangedAfterNumbering: a change made between the request's
// numbering (dispatch) and its ask also ends it unsent, whatever the
// change: a bind from the account service, an unbind to it, a move to
// another binding generation (the same machine bound again counts). A
// local user's request is unchanged: the machine bound when it asks
// answers.
func TestSourceChangedAfterNumbering(t *testing.T) {
	for _, c := range []struct {
		name   string
		policy string
		bound  bool
		change func(p *fakePin)
		asked  bool
	}{
		{"bind", PolicyServiceOrMachine, false, func(p *fakePin) { p.bound["ada"] = true }, false},
		{"unbind", PolicyServiceOrMachine, true, func(p *fakePin) { p.bound["ada"] = false }, false},
		{"bound again", PolicyServiceOrMachine, true, func(p *fakePin) { p.gen = 2 }, false},
		{"none", PolicyServiceOrMachine, true, func(*fakePin) {}, true},
		{"a local user's move", PolicyMachine, true, func(p *fakePin) { p.gen = 2 }, true},
	} {
		t.Run(c.name, func(t *testing.T) {
			pin := newFakePin()
			old := pin.connect("ada")
			if !c.bound {
				pin.bound["ada"] = false
			}
			hosted := &countingHosted{}
			svc := policyService(pin, c.policy, hosted)
			var moved *fakeStream
			changed := make(chan struct{})
			ch := requestWith(svc, params("ada", "a"), func(context.Context) error {
				pin.mu.Lock()
				defer pin.mu.Unlock()
				defer close(changed)
				c.change(pin)
				if pin.gen == 2 {
					moved = newFakeStream()
					moved.gen = 2
					pin.streams["ada"] = moved
				}
				return nil
			})
			select {
			case <-changed:
			case <-time.After(5 * time.Second):
				t.Fatal("the request was never numbered")
			}
			if !c.asked {
				r := resultOf(t, ch)
				if r.Outcome != OutcomeNotRequested || r.Reason != ReasonNotApplicable || hosted.count() != 0 {
					t.Fatalf("Request = %+v (%d hosted calls); want not_applicable, nobody asked", r, hosted.count())
				}
				for _, st := range []*fakeStream{old, moved} {
					if st == nil {
						continue
					}
					select {
					case o := <-st.out:
						t.Fatalf("request %s was offered", o.ID)
					default:
					}
				}
				return
			}
			st := old
			if moved != nil {
				st = moved
			}
			o := st.next(t)
			answer(t, svc, st, o)
			if r := resultOf(t, ch); r.Outcome != OutcomeAccepted {
				t.Fatalf("Request = %+v", r)
			}
		})
	}
}

// TestSourceOf (plan 048 Z5, D3): who answers a person now, as a gate
// record names it, follows their binding, and a bound person is not on the
// refresh timer; a local user is not compared at all, and a person on a
// remote-backend server is always answered by the account service.
func TestSourceOf(t *testing.T) {
	for _, c := range []struct {
		name   string
		policy string
		origin string
		steps  []sourceStep
	}{
		{"a person binds and unbinds", PolicyServiceOrMachine, OriginDirectory, []sourceStep{{nil, "service"}, {ptr(true), "machine:" + testMachine}, {ptr(false), "service"}}},
		{"a local user", PolicyMachine, OriginLocal, []sourceStep{{nil, ""}, {ptr(true), ""}}},
		{"a person on a remote-backend server", PolicyService, OriginDirectory, []sourceStep{{nil, "service"}, {ptr(true), "service"}}},
	} {
		t.Run(c.name, func(t *testing.T) {
			pin := newFakePin()
			svc := policyService(pin, c.policy, &countingHosted{})
			svc.SetOrigin(func(string) string { return c.origin })
			v := NewValuesRequester(svc, nil)
			for i, step := range c.steps {
				switch {
				case step.bind == nil:
				case *step.bind:
					pin.connect("ada")
				default:
					pin.mu.Lock()
					pin.bound["ada"] = false
					pin.mu.Unlock()
				}
				got, ok := svc.SourceOf("ada")
				if got != step.want || ok != (step.want != "") {
					t.Fatalf("step %d: SourceOf = %q, %v; want %q", i, got, ok, step.want)
				}
				if c.origin == OriginDirectory && v.Periodic("ada", OriginDirectory) != (step.want == "service") {
					t.Fatalf("step %d: Periodic %v with the source %q", i, v.Periodic("ada", OriginDirectory), step.want)
				}
			}
		})
	}
}

// sourceStep binds ada (bind true), unbinds them (false) or neither (nil),
// then wants SourceOf to read want ("": not compared, ok false).
type sourceStep struct {
	bind *bool
	want string
}

func ptr[T any](v T) *T { return &v }
