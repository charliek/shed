package plugin

import (
	"context"
	"errors"
	"fmt"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/charliek/shed/internal/delivery"
	"github.com/charliek/shed/internal/source"
	"github.com/charliek/shed/internal/source/fake"
)

// The pin by source policy (plan 042, section 3.3): a local user's machine
// is bound by first connect (delivery.PolicyMachine), a person's on a
// Firecracker or VZ directory server is remembered and bound only by Move
// (delivery.PolicyServiceOrMachine), and a person's on a remote-backend
// server is refused everywhere (delivery.PolicyService).

// policyPinned is pinned with every user's source policy policy.
func policyPinned(t *testing.T, policy string) (*Registry, *fake.Bindings) {
	t.Helper()
	reg, _, b := pinned(t)
	reg.SetSourcePolicy(func(string) string { return policy })
	return reg, b
}

// TestPinAdmissionByPolicy is the admission table: for each policy, with no
// binding and with machine 1 bound, a new machine, a remembered one and the
// bound one, through both subscribe paths.
func TestPinAdmissionByPolicy(t *testing.T) {
	type want int
	const (
		admitted want = iota
		notBoundTo1
		isService
	)
	ctx := context.Background()
	for _, path := range []struct {
		name string
		do   func(reg *Registry, m source.Machine) error
	}{
		{"subscribe", func(reg *Registry, m source.Machine) error {
			key := uk("alice", "ns-"+m.ID[28:])
			l, err := reg.Subscribe(ctx, key, m)
			if err == nil {
				reg.Unregister(key, l.Token)
			}
			return err
		}},
		{"delivery stream", func(reg *Registry, m source.Machine) error {
			s, err := reg.SubscribeDelivery(ctx, "alice", m, "")
			if err == nil {
				reg.UnregisterDelivery(s)
			}
			return err
		}},
	} {
		for _, tc := range []struct {
			policy  string
			bound   bool   // machine 1 is bound first
			machine int    // 1 bound (or remembered when unbound), 2 remembered, 3 new
			want    want   // the answer
			binds   string // the binding after ("" none)
		}{
			{delivery.PolicyMachine, false, 3, admitted, mach(3).ID},
			{delivery.PolicyMachine, true, 3, notBoundTo1, mach(1).ID},
			{delivery.PolicyMachine, true, 2, notBoundTo1, mach(1).ID},
			{delivery.PolicyMachine, true, 1, admitted, mach(1).ID},
			{delivery.PolicyServiceOrMachine, false, 3, isService, ""},
			{delivery.PolicyServiceOrMachine, false, 1, isService, ""},
			{delivery.PolicyServiceOrMachine, true, 3, notBoundTo1, mach(1).ID},
			{delivery.PolicyServiceOrMachine, true, 2, notBoundTo1, mach(1).ID},
			{delivery.PolicyServiceOrMachine, true, 1, admitted, mach(1).ID},
			{delivery.PolicyService, false, 3, isService, ""},
		} {
			name := path.name + "/" + tc.policy + map[bool]string{true: "/bound", false: "/unbound"}[tc.bound] +
				"/" + []string{"", "the bound machine", "a remembered machine", "a new machine"}[tc.machine]
			t.Run(name, func(t *testing.T) {
				reg, b := policyPinned(t, tc.policy)
				// Machines 1 and 2 are remembered, machine 1 bound when asked,
				// as each policy's own path records them (a local user with
				// records has a binding, so an unbound one has none).
				switch tc.policy {
				case delivery.PolicyMachine:
					if tc.bound {
						if _, err := reg.Subscribe(ctx, uk("alice", "setup"), mach(1)); err != nil {
							t.Fatal(err)
						}
						_, _ = reg.Subscribe(ctx, uk("alice", "setup"), mach(2))
					}
				case delivery.PolicyServiceOrMachine:
					for _, n := range []int{1, 2} {
						if _, err := reg.SubscribeDelivery(ctx, "alice", mach(n), ""); err != ErrSourceIsService {
							t.Fatalf("set-up: presenting machine %d = %v", n, err)
						}
					}
					if tc.bound {
						if _, err := reg.Move(ctx, "alice", mach(1).ID, "user alice"); err != nil {
							t.Fatal(err)
						}
					}
				}
				err := path.do(reg, mach(tc.machine))
				switch tc.want {
				case admitted:
					if err != nil {
						t.Fatalf("err = %v, want admitted", err)
					}
				case notBoundTo1:
					notBound(t, "admission", err, mach(1))
				case isService:
					if err != ErrSourceIsService {
						t.Fatalf("err = %v, want ErrSourceIsService", err)
					}
				}
				bd, ok := b.Get("alice")
				if got := map[bool]string{true: bd.MachineID(), false: ""}[ok]; got != tc.binds {
					t.Fatalf("bound to %q, want %q", got, tc.binds)
				}
				remembered := false
				for _, m := range b.Machines("alice") {
					remembered = remembered || m.ID == mach(tc.machine).ID
				}
				if remembered != (tc.policy != delivery.PolicyService) {
					t.Fatalf("machine %d remembered = %v", tc.machine, remembered)
				}
				if _, ok := b.Origin("alice"); ok == (tc.policy == delivery.PolicyService) {
					t.Fatalf("an entry exists = %v", ok)
				}
				if reg.ServiceAnswers("alice") != (tc.policy != delivery.PolicyMachine && tc.binds == "") {
					t.Fatalf("ServiceAnswers = %v", reg.ServiceAnswers("alice"))
				}
			})
		}
	}
}

// TestPinUnboundPersonRetriesSpendNothing: twenty identical presentations
// of an unbound person's remembered machine spend no token and write
// nothing; one changing its key fingerprint is throttled once the user's
// budget is spent, and answered with the throttle, not the 409.
func TestPinUnboundPersonRetriesSpendNothing(t *testing.T) {
	now := time.Date(2026, 11, 28, 9, 0, 0, 0, time.UTC)
	setVar(t, &pinNow, func() time.Time { return now })
	setVar(t, &admitBurst, 3)
	setVar(t, &admitRefill, time.Minute)
	reg, b := policyPinned(t, delivery.PolicyServiceOrMachine)
	buf := logged(t)
	ctx := context.Background()
	if _, err := reg.SubscribeDelivery(ctx, "alice", mach(1), ""); err != ErrSourceIsService {
		t.Fatalf("first presentation = %v", err)
	}
	if !strings.Contains(buf.String(), `machine `+mach(1).ID+` ("machine-1") is remembered for "alice"; the account service answers until it is chosen`) {
		t.Fatalf("the new machine was not logged:\n%s", buf.String())
	}
	writes := b.Writes()
	for i := 0; i < 20; i++ {
		if _, err := reg.SubscribeDelivery(ctx, "alice", mach(1), ""); err != ErrSourceIsService {
			t.Fatalf("presentation %d = %v", i, err)
		}
		if _, err := reg.Subscribe(ctx, uk("alice", "ssh-agent"), mach(1)); err != ErrSourceIsService {
			t.Fatalf("subscribe %d = %v", i, err)
		}
	}
	if b.Writes() != writes {
		t.Fatalf("identical presentations wrote %d times", b.Writes()-writes)
	}
	// Two tokens are left of three (the first presentation spent one).
	var th *ThrottledError
	for i := 0; i < 3; i++ {
		m := mach(1)
		m.KeyFingerprint = "SHA256:rotated-" + string(rune('a'+i))
		_, err := reg.SubscribeDelivery(ctx, "alice", m, "")
		switch {
		case i < 2 && err != ErrSourceIsService:
			t.Fatalf("key change %d = %v, want ErrSourceIsService", i, err)
		case i == 2 && !errors.As(err, &th):
			t.Fatalf("key change past the budget = %v, want ThrottledError", err)
		}
	}
	// The unchanged machine is still answered 409, spending nothing.
	m := mach(1)
	m.KeyFingerprint = "SHA256:rotated-b"
	if _, err := reg.SubscribeDelivery(ctx, "alice", m, ""); err != ErrSourceIsService {
		t.Fatalf("the unchanged machine past the budget = %v", err)
	}
}

// TestPinMoveAndUnbindByPolicy: Move and UnbindIf per policy. A person's
// Move binds a machine remembered for them (only for them); their unbind
// clears the binding and keeps the machines, closes the bound machine's
// streams, and with no binding changes nothing. A local user's is as
// before; a remote-backend person's is refused.
func TestPinMoveAndUnbindByPolicy(t *testing.T) {
	ctx := context.Background()
	t.Run(delivery.PolicyServiceOrMachine, func(t *testing.T) {
		reg, b := policyPinned(t, delivery.PolicyServiceOrMachine)
		buf := logged(t)
		if _, err := reg.Move(ctx, "alice", mach(1).ID, "user alice"); !errors.Is(err, source.ErrUnknownMachine) {
			t.Fatalf("Move to an unknown machine = %v", err)
		}
		for _, u := range []struct {
			user string
			n    int
		}{{"alice", 1}, {"alice", 2}, {"bob", 3}} {
			if _, err := reg.SubscribeDelivery(ctx, u.user, mach(u.n), ""); err != ErrSourceIsService {
				t.Fatal(err)
			}
		}
		if _, err := reg.Move(ctx, "alice", mach(3).ID, "admin root"); !errors.Is(err, source.ErrUnknownMachine) {
			t.Fatalf("Move to bob's machine = %v", err)
		}
		// Unbind with no binding: nothing changes, nothing is forgotten.
		w := b.Writes()
		if res, err := reg.UnbindIf(ctx, "alice", "", "user alice"); err != nil || res.Unbound {
			t.Fatalf("UnbindIf with no binding = %+v, %v", res, err)
		}
		if b.Writes() != w || len(b.Machines("alice")) != 2 {
			t.Fatal("an unbind with no binding changed the store")
		}
		mv, err := reg.Move(ctx, "alice", mach(1).ID, "user alice")
		if err != nil || !mv.Moved || mv.Binding.MachineID() != mach(1).ID {
			t.Fatalf("Move = %+v, %v", mv, err)
		}
		if !strings.Contains(buf.String(), `Credential source: machine `+mach(1).ID+` ("machine-1") now answers for "alice" instead of the account service`) {
			t.Fatalf("the bind was not logged:\n%s", buf.String())
		}
		if reg.ServiceAnswers("alice") || !reg.ServiceAnswers("bob") {
			t.Fatal("ServiceAnswers after the bind is wrong")
		}
		// A stream held by the bound machine ends at the unbind.
		st, err := reg.SubscribeDelivery(ctx, "alice", mach(1), "")
		if err != nil {
			t.Fatalf("the bound machine's stream = %v", err)
		}
		l := sub(t, reg, uk("alice", "ssh-agent"), mach(1))
		if _, err := reg.UnbindIf(ctx, "alice", mach(2).ID, "user alice"); err != ErrSourceMoved {
			t.Fatalf("UnbindIf naming another machine = %v", err)
		}
		res, err := reg.UnbindIf(ctx, "alice", mach(1).ID, "user alice")
		if err != nil || !res.Unbound || res.Forgotten != 0 || res.Previous.ID != mach(1).ID || res.Closed != 2 {
			t.Fatalf("UnbindIf = %+v, %v", res, err)
		}
		if !doneClosed(st.Done()) || !isClosed(l) {
			t.Fatal("a stream outlived the unbind")
		}
		if _, ok := reg.DeliveryStream("alice"); ok {
			t.Fatal("the delivery stream is still registered")
		}
		if len(b.Machines("alice")) != 2 || !reg.ServiceAnswers("alice") {
			t.Fatal("the machines were forgotten, or the service does not answer again")
		}
		if !strings.Contains(buf.String(), `Credential source: the account service answers for "alice" again`) {
			t.Fatalf("the unbind was not logged:\n%s", buf.String())
		}
		// The machine reconnecting does not bind it again.
		if _, err := reg.SubscribeDelivery(ctx, "alice", mach(1), ""); err != ErrSourceIsService {
			t.Fatalf("reconnecting after the unbind = %v", err)
		}
	})
	t.Run(delivery.PolicyService, func(t *testing.T) {
		reg, b := policyPinned(t, delivery.PolicyService)
		if _, err := reg.Move(ctx, "alice", mach(1).ID, "admin root"); err != ErrSourceIsService {
			t.Fatalf("Move = %v", err)
		}
		if _, err := reg.UnbindIf(ctx, "alice", "", "admin root"); err != ErrSourceIsService {
			t.Fatalf("UnbindIf = %v", err)
		}
		if _, ok := b.Origin("alice"); ok || !reg.ServiceAnswers("alice") {
			t.Fatal("a record was made, or the service does not answer")
		}
	})
	t.Run(delivery.PolicyMachine, func(t *testing.T) {
		reg, b := policyPinned(t, delivery.PolicyMachine)
		sub(t, reg, uk("alice", "ssh-agent"), mach(1))
		if _, err := reg.Subscribe(ctx, uk("alice", "x"), mach(2)); err == nil {
			t.Fatal("set-up")
		}
		if _, err := reg.Move(ctx, "alice", mach(2).ID, "user alice"); err != nil {
			t.Fatal(err)
		}
		res, err := reg.UnbindIf(ctx, "alice", "", "user alice")
		if err != nil || !res.Unbound || res.Forgotten != 2 {
			t.Fatalf("UnbindIf = %+v, %v", res, err)
		}
		if _, ok := b.Origin("alice"); ok || reg.ServiceAnswers("alice") {
			t.Fatal("a local user's unbind kept the entry, or the service answers")
		}
	})
}

// doneClosed reports whether done is closed.
func doneClosed(done <-chan struct{}) bool {
	select {
	case <-done:
		return true
	default:
		return false
	}
}

// sourceChange is one call of the registry's source-change hook, with what
// the hook saw while it ran.
type sourceChange struct {
	user, machine string
	// bound is the user's binding as the hook read it ("" none); gateHeld:
	// the user's gate was held (the hook runs inside Move or UnbindIf, so
	// before a route answers).
	bound    string
	gateHeld bool
}

// watchSourceChanges records every call of reg's source-change hook.
func watchSourceChanges(reg *Registry, b *fake.Bindings) func() []sourceChange {
	var mu sync.Mutex
	var calls []sourceChange
	reg.SetSourceChanged(func(user, machineID string) {
		c := sourceChange{user: user, machine: machineID}
		if bd, ok := b.Get(user); ok {
			c.bound = bd.MachineID()
		}
		g := reg.gate(user)
		select {
		case g.sem <- struct{}{}:
			<-g.sem
		default:
			c.gateHeld = true
		}
		mu.Lock()
		calls = append(calls, c)
		mu.Unlock()
	})
	return func() []sourceChange {
		mu.Lock()
		defer mu.Unlock()
		out := calls
		calls = nil
		return out
	}
}

// TestPinSourceChangedHook (plan 048 A10, Z5): a person's bind from the
// account service, a move between machines and an unbind each tell the
// hook once, under the person's gate, with the store already changed, and
// before Move or UnbindIf returns; a move to the machine already bound, a
// refused move (unknown machine, a failed store write), an unbind naming
// another machine and one with no binding tell nobody, and neither does a
// local user's move or unbind, nor a remote-backend person's refusal.
func TestPinSourceChangedHook(t *testing.T) {
	ctx := context.Background()
	t.Run(delivery.PolicyServiceOrMachine, func(t *testing.T) {
		reg, b := policyPinned(t, delivery.PolicyServiceOrMachine)
		calls := watchSourceChanges(reg, b)
		for _, n := range []int{1, 2} {
			if _, err := reg.SubscribeDelivery(ctx, "alice", mach(n), ""); err != ErrSourceIsService {
				t.Fatal(err)
			}
		}
		expect := func(what string, want ...sourceChange) {
			t.Helper()
			got := calls()
			if len(got) != len(want) {
				t.Fatalf("%s: the hook was called %d times (%+v), want %d", what, len(got), got, len(want))
			}
			for i := range want {
				if got[i] != want[i] {
					t.Fatalf("%s: call %+v, want %+v", what, got[i], want[i])
				}
			}
		}
		m1, m2 := mach(1).ID, mach(2).ID
		if _, err := reg.Move(ctx, "alice", m1, "user alice"); err != nil {
			t.Fatal(err)
		}
		expect("a bind from the account service", sourceChange{"alice", m1, m1, true})
		if mv, err := reg.Move(ctx, "alice", m1, "user alice"); err != nil || mv.Moved {
			t.Fatalf("a move to the bound machine = %+v, %v", mv, err)
		}
		expect("a move to the machine already bound")
		if _, err := reg.Move(ctx, "alice", mach(9).ID, "user alice"); !errors.Is(err, source.ErrUnknownMachine) {
			t.Fatalf("a move to an unknown machine = %v", err)
		}
		expect("a move to an unknown machine")
		b.FailWrites(errors.New("disk full"))
		if _, err := reg.Move(ctx, "alice", m2, "user alice"); err == nil {
			t.Fatal("a move whose store write failed succeeded")
		}
		b.FailWrites(nil)
		expect("a move whose store write failed")
		if _, err := reg.Move(ctx, "alice", m2, "user alice"); err != nil {
			t.Fatal(err)
		}
		expect("a move between machines", sourceChange{"alice", m2, m2, true})
		if _, err := reg.UnbindIf(ctx, "alice", m1, "user alice"); err != ErrSourceMoved {
			t.Fatalf("an unbind naming another machine = %v", err)
		}
		expect("an unbind naming another machine")
		if res, err := reg.UnbindIf(ctx, "alice", m2, "user alice"); err != nil || !res.Unbound {
			t.Fatalf("the unbind = %+v, %v", res, err)
		}
		expect("an unbind", sourceChange{"alice", "", "", true})
		if res, err := reg.Unbind(ctx, "alice", "user alice"); err != nil || res.Unbound {
			t.Fatalf("an unbind with no binding = %+v, %v", res, err)
		}
		expect("an unbind with no binding")
	})
	t.Run(delivery.PolicyMachine, func(t *testing.T) {
		reg, b := policyPinned(t, delivery.PolicyMachine)
		calls := watchSourceChanges(reg, b)
		sub(t, reg, uk("alice", "ssh-agent"), mach(1))
		if _, err := reg.Subscribe(ctx, uk("alice", "x"), mach(2)); err == nil {
			t.Fatal("set-up")
		}
		if _, err := reg.Move(ctx, "alice", mach(2).ID, "user alice"); err != nil {
			t.Fatal(err)
		}
		if _, err := reg.Unbind(ctx, "alice", "user alice"); err != nil {
			t.Fatal(err)
		}
		if got := calls(); len(got) != 0 {
			t.Fatalf("a local user's move and unbind called the hook: %+v", got)
		}
	})
	t.Run(delivery.PolicyService, func(t *testing.T) {
		reg, b := policyPinned(t, delivery.PolicyService)
		calls := watchSourceChanges(reg, b)
		if _, err := reg.Move(ctx, "alice", mach(1).ID, "admin root"); err != ErrSourceIsService {
			t.Fatalf("Move = %v", err)
		}
		if _, err := reg.UnbindIf(ctx, "alice", "", "admin root"); err != ErrSourceIsService {
			t.Fatalf("UnbindIf = %v", err)
		}
		if got := calls(); len(got) != 0 {
			t.Fatalf("a refused move called the hook: %+v", got)
		}
	})
}

// TestDeliveryConnectedHook (plan 048 P1 review, CodeRabbit 1): the bound
// machine's delivery stream of version 3 tells the hook once, under the
// person's gate, with the stream already registered; a refused stream (a
// person whose source is the account service), a duplicate and a stream of
// version 2 tell nobody.
func TestDeliveryConnectedHook(t *testing.T) {
	ctx := context.Background()
	reg, _ := policyPinned(t, delivery.PolicyServiceOrMachine)
	var mu sync.Mutex
	var calls []string
	reg.SetDeliveryConnected(func(user string) {
		_, registered := reg.DeliveryStream(user)
		g := reg.gate(user)
		held := false
		select {
		case g.sem <- struct{}{}:
			<-g.sem
		default:
			held = true
		}
		mu.Lock()
		calls = append(calls, fmt.Sprintf("%s registered=%v gate=%v", user, registered, held))
		mu.Unlock()
	})
	var stream *DeliveryStream
	for _, step := range []struct {
		name string
		do   func() error
		want []string
	}{
		{"refused: the account service answers", func() error {
			if _, err := reg.SubscribeDeliveryVersion(ctx, "alice", mach(1), "", delivery.VersionGate); err != ErrSourceIsService {
				return fmt.Errorf("subscribe = %v", err)
			}
			return nil
		}, nil},
		{"version 3, bound", func() error {
			if _, err := reg.Move(ctx, "alice", mach(1).ID, "user alice"); err != nil {
				return err
			}
			var err error
			stream, err = reg.SubscribeDeliveryVersion(ctx, "alice", mach(1), "", delivery.VersionGate)
			return err
		}, []string{"alice registered=true gate=true"}},
		{"a duplicate", func() error {
			if _, err := reg.SubscribeDeliveryVersion(ctx, "alice", mach(1), "", delivery.VersionGate); !errors.Is(err, ErrDuplicateStream) {
				return fmt.Errorf("subscribe = %v", err)
			}
			return nil
		}, nil},
		{"version 2", func() error {
			reg.UnregisterDelivery(stream)
			_, err := reg.SubscribeDeliveryVersion(ctx, "alice", mach(1), "", delivery.Version)
			return err
		}, nil},
	} {
		t.Run(step.name, func(t *testing.T) {
			if err := step.do(); err != nil {
				t.Fatal(err)
			}
			mu.Lock()
			got := calls
			calls = nil
			mu.Unlock()
			if !slices.Equal(got, step.want) {
				t.Fatalf("the hook was told %q, want %q", got, step.want)
			}
		})
	}
}
