package orchestrator

import (
	"context"
	"sync"
	"testing"
	"time"

	"github.com/charliek/shed/internal/config"
	"github.com/charliek/shed/internal/delivery"
	"github.com/charliek/shed/internal/delivery/deliverytest"
	"github.com/charliek/shed/internal/gatecred"
	"github.com/charliek/shed/internal/lockmap"
)

// A run's request for the gate credentials' values counts as in flight
// (GateBusy, plan 048 A6) from its dispatch (GateAsking, under the shed's
// lock) to its answer (GateSettled), or to the run's end when it never
// settles: a create has no Release (S-1).

// busyCount is a GateBusy that counts.
type busyCount struct {
	mu          sync.Mutex
	now, raised int
}

func (b *busyCount) gateBusy() func() {
	b.mu.Lock()
	b.now++
	b.raised++
	b.mu.Unlock()
	var once sync.Once
	return func() {
		once.Do(func() {
			b.mu.Lock()
			b.now--
			b.mu.Unlock()
		})
	}
}

func (b *busyCount) counts() (now, raised int) {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.now, b.raised
}

// TestProvisionBusyFromDispatchToAnswer: in flight while the source is
// asked, not once the answer is in (GateSettled, before the gate seam).
func TestProvisionBusyFromDispatchToAnswer(t *testing.T) {
	var b busyCount
	var during int
	g := newGateFixture(t, config.NetworkProfileGated, func(req *delivery.Request) []byte {
		during, _ = b.counts()
		return gateAnswer(false)(req)
	})
	g.f.gateBusy = b.gateBusy
	atSeam := -1
	ensure := g.f.ensure
	g.f.ensure = func(ctx context.Context, removes bool) error {
		atSeam, _ = b.counts()
		return ensure(ctx, removes)
	}
	if err := g.provision(t); err != nil {
		t.Fatal(err)
	}
	if now, raised := b.counts(); during != 1 || atSeam != 0 || now != 0 || raised != 1 {
		t.Fatalf("in flight %d while asked, %d at the gate seam (after GateSettled), %d after (raised %d)", during, atSeam, now, raised)
	}
}

// blockingHosted holds each call until its context ends (in is told).
type blockingHosted struct{ in chan struct{} }

func (h blockingHosted) Deliver(ctx context.Context, _ []byte) (delivery.HostedStatus, []byte) {
	h.in <- struct{}{}
	<-ctx.Done()
	return delivery.HostedOffline, nil
}

func (blockingHosted) NotDelivering() bool { return false }

// statusHosted answers every call with one status.
type statusHosted delivery.HostedStatus

func (s statusHosted) Deliver(context.Context, []byte) (delivery.HostedStatus, []byte) {
	return delivery.HostedStatus(s), nil
}

func (statusHosted) NotDelivering() bool { return false }

// TestCreateNeverSettledLeavesNoBusy (S-1): a create's request that is
// numbered and never settled (its shed stopped during the gate step, or
// the account service has nothing for this person) is not in flight once
// the run ends, so the shed ticks after.
func TestCreateNeverSettledLeavesNoBusy(t *testing.T) {
	for _, tc := range []struct {
		name   string
		hosted delivery.Hosted
		stop   bool
	}{
		{"stopped during the gate step", blockingHosted{in: make(chan struct{})}, true},
		{"not applicable", statusHosted(delivery.HostedNotApplicable), false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			svc := delivery.NewService(deliverytest.NewSource(), 10*time.Second)
			svc.SetOrigin(func(string) string { return delivery.OriginDirectory })
			svc.SetHosted(tc.hosted)
			b := newMockBackend()
			b.service, b.agent = svc, deliverytest.NewAgent()
			req := config.CreateShedRequest{Name: "box", User: "alice"}
			fl := b.local(req)
			fl.shed.NetworkProfile = config.NetworkProfileGated
			fl.origin = delivery.OriginDirectory
			dir := t.TempDir()
			fl.gcred = gatecred.NewStore(func(string) string { return dir })
			var bc busyCount
			fl.gateBusy = bc.gateBusy
			done := make(chan error, 1)
			go func() { _, err := createAll(context.Background(), b, req); done <- err }()
			if tc.stop {
				<-tc.hosted.(blockingHosted).in
				if now, _ := bc.counts(); now != 1 {
					t.Errorf("in flight %d during the gate step", now)
				}
				svc.EndShed("box", fl.id)
			}
			if err := <-done; err != nil {
				t.Fatal(err)
			}
			if now, raised := bc.counts(); now != 0 || raised != 1 {
				t.Fatalf("in flight %d after the run (raised %d)", now, raised)
			}
		})
	}
}

// panickingHosted panics in its call (after the run's GateAsking).
type panickingHosted struct{}

func (panickingHosted) Deliver(context.Context, []byte) (delivery.HostedStatus, []byte) {
	panic("fixture: the account service's client panicked")
}

func (panickingHosted) NotDelivering() bool { return false }

// TestProvisionPanicLeavesNoBusy (sol's H6 review 3): a run that panics
// between its dispatch and its answer, recovered by its caller, leaves no
// request in flight.
func TestProvisionPanicLeavesNoBusy(t *testing.T) {
	svc := delivery.NewService(deliverytest.NewSource(), 10*time.Second)
	svc.SetOrigin(func(string) string { return delivery.OriginDirectory })
	svc.SetHosted(panickingHosted{})
	dir := t.TempDir()
	sh := running()
	sh.User = "alice"
	sh.NetworkProfile = config.NetworkProfileGated
	var bc busyCount
	f := &fakeLocal{shed: sh, id: "abc", writer: deliverytest.NewAgent(), origin: delivery.OriginDirectory,
		gcred: gatecred.NewStore(func(string) string { return dir }), gateBusy: bc.gateBusy}
	recovered := func() (r any) {
		defer func() { r = recover() }()
		var busy lockmap.NamedMutexMap
		_, _ = provision(f, svc, &busy)
		return nil
	}()
	if recovered == nil {
		t.Fatal("set-up: the run did not panic")
	}
	if now, raised := bc.counts(); now != 0 || raised != 1 {
		t.Fatalf("in flight %d after the recovered panic (raised %d)", now, raised)
	}
}
