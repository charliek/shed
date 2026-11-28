package plugin

import (
	"context"
	"errors"
	"strings"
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
