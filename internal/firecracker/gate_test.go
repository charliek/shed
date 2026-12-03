//go:build linux

package firecracker

import (
	"context"
	"errors"
	"fmt"
	"net/netip"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/charliek/shed/internal/backend"
	"github.com/charliek/shed/internal/config"
	"github.com/charliek/shed/internal/netpolicy"
)

// fakeGate is a gateRunner that records each call with what the client's
// other state was at that moment.
type fakeGate struct {
	mu       sync.Mutex
	calls    []string
	open     bool
	addErr   error
	rmErr    error
	replaced map[netip.Addr]*config.Shed
	onRemove func(addr netip.Addr)
	onAdd    func(addr netip.Addr)
}

func (g *fakeGate) record(s string) {
	g.mu.Lock()
	defer g.mu.Unlock()
	g.calls = append(g.calls, s)
}

func (g *fakeGate) Adopt(context.Context) error { g.record("adopt"); return nil }

func (g *fakeGate) Replace(_ context.Context, sheds map[netip.Addr]*config.Shed) error {
	g.mu.Lock()
	g.replaced = sheds
	g.calls = append(g.calls, fmt.Sprintf("replace %d", len(sheds)))
	g.mu.Unlock()
	return nil
}

func (g *fakeGate) Add(_ context.Context, addr netip.Addr, sh *config.Shed) error {
	g.record("add " + addr.String() + " " + sh.Name)
	if g.onAdd != nil {
		g.onAdd(addr)
	}
	if g.addErr != nil {
		return g.addErr
	}
	g.mu.Lock()
	g.open = true
	g.mu.Unlock()
	return nil
}

func (g *fakeGate) Remove(_ context.Context, addr netip.Addr) error {
	g.record("remove " + addr.String())
	if g.onRemove != nil {
		g.onRemove(addr)
	}
	return g.rmErr
}

func (g *fakeGate) Open() bool {
	g.mu.Lock()
	defer g.mu.Unlock()
	return g.open
}

func (g *fakeGate) ShedState(netip.Addr) (string, string) { return "", "" }
func (g *fakeGate) Close()                                {}

func (g *fakeGate) callList() []string {
	g.mu.Lock()
	defer g.mu.Unlock()
	return slices.Clone(g.calls)
}

// R15: at delete, the gate forgets the shed (acknowledged) before its
// network-policy entry goes and before its TAP and address are released.
func TestGateForgetsTheShedBeforeItsAddressIsReleased(t *testing.T) {
	c, cfg := newP9TeardownClient(t)
	f, _ := withFakeNetpol(c, netpolicy.Open)
	meta := writeNetInstance(t, cfg.InstanceDir, "gated1", config.StatusStopped, "gated", 0)
	c.RegisterInstance(meta.Name, meta.CID, meta.IPAddress)
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	c.StartNetworkPolicy(ctx)
	g := &fakeGate{open: true}
	c.gate = g
	f.mu.Lock()
	applied := len(f.scripts)
	f.mu.Unlock()
	var atRemove struct {
		guarded, ipHeld bool
		applies         int
	}
	g.onRemove = func(netip.Addr) {
		atRemove.guarded = c.netpol.IsGuarded("gated1")
		c.mu.Lock()
		_, atRemove.ipHeld = c.usedIPs[meta.IPAddress]
		c.mu.Unlock()
		f.mu.Lock()
		atRemove.applies = len(f.scripts)
		f.mu.Unlock()
	}

	if err := c.DeleteShed(context.Background(), "gated1"); err != nil {
		t.Fatal(err)
	}
	if got := g.callList(); len(got) != 1 || got[0] != "remove "+meta.IPAddress {
		t.Fatalf("gate calls = %v", got)
	}
	if !atRemove.guarded || !atRemove.ipHeld || atRemove.applies != applied {
		t.Errorf("when the gate was told: fence entry %v, address held %v, applies %d (before %d); want all still in place",
			atRemove.guarded, atRemove.ipHeld, atRemove.applies, applied)
	}
	// And after: the entry and the address are gone.
	if c.netpol.IsGuarded("gated1") {
		t.Error("the fence entry outlived the delete")
	}
	c.mu.Lock()
	_, held := c.usedIPs[meta.IPAddress]
	c.mu.Unlock()
	if held {
		t.Error("the address outlived the delete")
	}
}

// R15: when the gate neither acknowledges nor can be stopped, the delete is
// refused and nothing is released.
func TestDeleteKeepsTheAddressWhileTheGateMayHoldIt(t *testing.T) {
	c, cfg := newP9TeardownClient(t)
	_, _ = withFakeNetpol(c, netpolicy.Open)
	meta := writeNetInstance(t, cfg.InstanceDir, "gated1", config.StatusStopped, "gated", 0)
	c.RegisterInstance(meta.Name, meta.CID, meta.IPAddress)
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	c.StartNetworkPolicy(ctx)
	c.gate = &fakeGate{rmErr: fmt.Errorf("%w: the gate did not acknowledge and could not be stopped", config.ErrNetworkEnforcementUnavailableSentinel)}

	err := c.DeleteShed(context.Background(), "gated1")
	if !errors.Is(err, config.ErrNetworkEnforcementUnavailableSentinel) {
		t.Fatalf("DeleteShed = %v, want 503", err)
	}
	if !c.netpol.IsGuarded("gated1") {
		t.Error("the fence entry was removed")
	}
	c.mu.Lock()
	_, held := c.usedIPs[meta.IPAddress]
	c.mu.Unlock()
	if !held {
		t.Error("the address was released")
	}
	if _, err := LoadMetadata(cfg.InstanceDir, "gated1"); err != nil {
		t.Errorf("the shed's record is gone: %v", err)
	}
}

// Open and isolated sheds never reach the gate.
func TestOnlyGatedShedsReachTheGate(t *testing.T) {
	c, cfg := newP9TeardownClient(t)
	_, _ = withFakeNetpol(c, netpolicy.Open)
	for i, mode := range []string{"open", "isolated", "none"} {
		writeNetInstance(t, cfg.InstanceDir, mode, config.StatusStopped, mode, i)
	}
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	c.StartNetworkPolicy(ctx)
	g := &fakeGate{}
	c.gate = g
	for _, mode := range []string{"open", "isolated", "none"} {
		meta, err := LoadMetadata(cfg.InstanceDir, mode)
		if err != nil {
			t.Fatal(err)
		}
		if err := c.ensureGuardedForStart(context.Background(), meta); err != nil {
			t.Fatal(err)
		}
		if err := c.DeleteShed(context.Background(), mode); err != nil {
			t.Fatal(err)
		}
	}
	if got := g.callList(); len(got) != 0 {
		t.Errorf("gate calls for non-gated sheds: %v", got)
	}
}

// At start, a gated shed's policy is at the gate before its TAP comes up;
// when the gate cannot take it, the start fails (503) with the TAP down.
func TestGatedStartWaitsForTheGate(t *testing.T) {
	c, cfg := newP9TeardownClient(t)
	_, links := withFakeNetpol(c, netpolicy.Open)
	meta := writeNetInstance(t, cfg.InstanceDir, "gated1", config.StatusStopped, "gated", 0)
	g := &fakeGate{}
	c.gate = g
	var linksAtAdd int
	g.onAdd = func(netip.Addr) { linksAtAdd = len(*links) }
	if err := c.ensureGuardedForStart(context.Background(), meta); err != nil {
		t.Fatal(err)
	}
	if got := g.callList(); len(got) != 1 || got[0] != "add "+meta.IPAddress+" gated1" {
		t.Fatalf("gate calls = %v", got)
	}
	if linksAtAdd != 0 || len(*links) != 1 || (*links)[0] != "fc-tap-0 up" {
		t.Errorf("links = %v (at add: %d); want the TAP up only after the gate took it", *links, linksAtAdd)
	}

	// A start that unwinds takes the shed from the gate again.
	cleanup := backend.NewCleanup()
	c.registerGateCleanup(cleanup, meta)
	cleanup.Run()
	if got := g.callList(); got[len(got)-1] != "remove "+meta.IPAddress {
		t.Errorf("gate calls after the unwind = %v", got)
	}

	*links = nil
	g.addErr = fmt.Errorf("%w: the gate: its user \"shed-gate\" does not exist", config.ErrNetworkEnforcementUnavailableSentinel)
	err := c.ensureGuardedForStart(context.Background(), meta)
	if !errors.Is(err, config.ErrNetworkEnforcementUnavailableSentinel) || !strings.Contains(err.Error(), "shed-gate") {
		t.Fatalf("start = %v, want 503 with the reason", err)
	}
	if len(*links) != 0 {
		t.Errorf("links = %v; the TAP must stay down", *links)
	}

	// With no gate at all, a gated start is refused too.
	c.gate = nil
	if err := c.ensureGuardedForStart(context.Background(), meta); !errors.Is(err, config.ErrNetworkEnforcementUnavailableSentinel) {
		t.Errorf("start with no gate = %v", err)
	}
}

// At server start the gate is adopted and given the running gated sheds
// only.
func TestServerStartGivesTheGateTheRunningGatedSheds(t *testing.T) {
	c, cfg := newP9TeardownClient(t)
	_, _ = withFakeNetpol(c, netpolicy.Open)
	writeNetInstance(t, cfg.InstanceDir, "run-gated", config.StatusRunning, "gated", 0)
	writeNetInstance(t, cfg.InstanceDir, "stop-gated", config.StatusStopped, "gated", 1)
	writeNetInstance(t, cfg.InstanceDir, "run-iso", config.StatusRunning, "isolated", 2)
	g := &fakeGate{}
	c.gate = g
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	c.StartNetworkPolicy(ctx)
	if got := strings.Join(g.callList(), ","); got != "adopt,replace 1" {
		t.Fatalf("gate calls = %s", got)
	}
	sh := g.replaced[netip.MustParseAddr("172.30.0.2")]
	if sh == nil || sh.Name != "run-gated" || sh.NetworkProfile != "gated" {
		t.Errorf("replaced = %+v", g.replaced)
	}
}

// The gate's callbacks: closed sets the gated sheds' TAPs down (and no
// other); open raises them only when the fence allows it.
func TestGateCallbacksMoveOnlyGatedTAPs(t *testing.T) {
	c, cfg := newP9TeardownClient(t)
	_, links := withFakeNetpol(c, netpolicy.Open)
	writeNetInstance(t, cfg.InstanceDir, "gated1", config.StatusRunning, "gated", 0)
	writeNetInstance(t, cfg.InstanceDir, "iso", config.StatusRunning, "isolated", 1)
	g := &fakeGate{}
	c.gate = g
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	c.StartNetworkPolicy(ctx)
	// The gate does not hold the state yet: the gated TAP was not raised.
	if got := strings.Join(*links, ","); got != "fc-tap-1 up" {
		t.Fatalf("links at start = %q", got)
	}
	*links = nil
	g.open = true
	c.setGatedTAPs(true)
	if got := strings.Join(*links, ","); got != "fc-tap-0 up" {
		t.Errorf("links on open = %q", got)
	}
	*links = nil
	c.setGatedTAPs(false)
	if got := strings.Join(*links, ","); got != "fc-tap-0 down" {
		t.Errorf("links on closed = %q", got)
	}
	// While the fence has set the guarded TAPs down, the gate opening does
	// not raise them.
	*links = nil
	c.netpolSt.mu.Lock()
	c.netpolSt.tapsDown = true
	c.netpolSt.mu.Unlock()
	c.setGatedTAPs(true)
	if len(*links) != 0 {
		t.Errorf("links = %v; raised while the fence is down", *links)
	}
	// And the fence coming back raises a gated TAP only while the gate is
	// open.
	g.open = false
	c.setGuardedTAPs(true)
	if got := strings.Join(*links, ","); got != "fc-tap-1 up" {
		t.Errorf("links = %q", got)
	}
}

// A gated TAP whose raise fails (after the gate acknowledged a state) is
// kept pending and retried by the watch, which raises it only while the
// gate and the fence allow it; a lowering clears what was pending.
func TestAFailedGatedRaiseIsRetried(t *testing.T) {
	c, cfg := newP9TeardownClient(t)
	_, links := withFakeNetpol(c, netpolicy.Open)
	writeNetInstance(t, cfg.InstanceDir, "gated1", config.StatusRunning, "gated", 0)
	g := &fakeGate{}
	c.gate = g
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	c.StartNetworkPolicy(ctx)

	var mu sync.Mutex
	failUp := 1 // the next raise of fc-tap-0 fails
	record := c.setLinkState
	c.setLinkState = func(name string, up bool) error {
		mu.Lock()
		defer mu.Unlock()
		if up && name == "fc-tap-0" && failUp > 0 {
			failUp--
			return errors.New("transient netlink failure")
		}
		return record(name, up)
	}
	linksNow := func() string {
		mu.Lock()
		defer mu.Unlock()
		return strings.Join(*links, ",")
	}

	*links = nil
	g.mu.Lock()
	g.open = true
	g.mu.Unlock()
	c.setGatedTAPs(true) // the gate acknowledged: the raise fails
	if got := linksNow(); got != "" {
		t.Fatalf("links = %q", got)
	}
	c.netpolSt.mu.Lock()
	pending := c.netpolSt.gatedPending["fc-tap-0"]
	c.netpolSt.mu.Unlock()
	if !pending {
		t.Fatal("the failed raise is not pending")
	}
	// While the gate does not hold the state, the retry raises nothing.
	g.mu.Lock()
	g.open = false
	g.mu.Unlock()
	c.retryGatedTAPs()
	if got := linksNow(); got != "" {
		t.Errorf("raised while the gate is not open: %q", got)
	}
	// Nor while the fence has the guarded TAPs down.
	g.mu.Lock()
	g.open = true
	g.mu.Unlock()
	c.netpolSt.mu.Lock()
	c.netpolSt.tapsDown = true
	c.netpolSt.mu.Unlock()
	c.retryGatedTAPs()
	if got := linksNow(); got != "" {
		t.Errorf("raised while the fence is down: %q", got)
	}
	c.netpolSt.mu.Lock()
	c.netpolSt.tapsDown = false
	c.netpolSt.mu.Unlock()

	// The watch retries it (its timer runs fast while a raise is pending).
	go c.networkPolicyLoop(ctx, 10*time.Millisecond, time.Hour)
	deadline := time.Now().Add(5 * time.Second)
	for linksNow() != "fc-tap-0 up" {
		if time.Now().After(deadline) {
			t.Fatalf("the watch did not retry the raise: links = %q", linksNow())
		}
		time.Sleep(10 * time.Millisecond)
	}
	c.netpolSt.mu.Lock()
	left := len(c.netpolSt.gatedPending)
	c.netpolSt.mu.Unlock()
	if left != 0 {
		t.Errorf("still pending after the raise: %d", left)
	}

	// A lowering replaces a pending raise: nothing raises it afterwards.
	mu.Lock()
	failUp = 1
	*links = nil
	mu.Unlock()
	c.setGatedTAPs(true)  // fails again: pending
	c.setGatedTAPs(false) // the gate stops holding the state
	c.retryGatedTAPs()
	if got := linksNow(); got != "fc-tap-0 down" {
		t.Errorf("links = %q; want only the lowering", got)
	}
}
