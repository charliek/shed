//go:build linux

package firecracker

import (
	"context"
	"errors"
	"fmt"
	"net/netip"
	"os"
	"path/filepath"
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
	// replaceErr fails Replace; onReplace runs after Replace records its
	// call (outside the lock), with the number of sheds and its result, as
	// the supervisor's callbacks run inside it (OnOpen on an
	// acknowledgement, OnClosed on a failure).
	replaceErr error
	onReplace  func(n int, err error)
	// states are ShedState's answers, by address (state, reason), for the
	// shed named in held at that address (any shed when held has none).
	states map[netip.Addr][2]string
	held   map[netip.Addr]*config.Shed
	// availErr is Hold's refusal; holds counts the holds not released.
	availErr error
	holds    int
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
	err, hook := g.replaceErr, g.onReplace
	g.mu.Unlock()
	if hook != nil {
		hook(len(sheds), err)
	}
	return err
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

func (g *fakeGate) ShedState(addr netip.Addr, sh *config.Shed) (string, string) {
	g.mu.Lock()
	defer g.mu.Unlock()
	if h := g.held[addr]; h != nil && (sh == nil || h.Name != sh.Name || !h.CreatedAt.Equal(sh.CreatedAt)) {
		return "", ""
	}
	st := g.states[addr]
	return st[0], st[1]
}
func (g *fakeGate) Hold(context.Context) (func(), error) {
	g.mu.Lock()
	defer g.mu.Unlock()
	if g.availErr != nil {
		return nil, g.availErr
	}
	g.holds++
	return func() {
		g.mu.Lock()
		defer g.mu.Unlock()
		g.holds--
	}, nil
}

func (g *fakeGate) Close() {}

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
	// The address is the quarantine's now (addressQuarantine), not the
	// shed's.
	c.mu.Lock()
	owner := c.usedIPs[meta.IPAddress]
	c.mu.Unlock()
	if owner != reservedOwner("gated1") {
		t.Errorf("the address's owner after the delete is %q, want the quarantine", owner)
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

// At start, a gated shed's TAP is set down first and comes up only after
// the fence's rules with it are verified and the gate acknowledged its
// policy (R15); when the gate cannot take it, the start fails (503) with
// the TAP down.
func TestGatedStartWaitsForTheGate(t *testing.T) {
	c, cfg := newP9TeardownClient(t)
	f, links := withFakeNetpol(c, netpolicy.Open)
	meta := writeNetInstance(t, cfg.InstanceDir, "gated1", config.StatusStopped, "gated", 0)
	g := &fakeGate{}
	c.gate = g
	var linksAtAdd []string
	var guardedAtAdd, verifiedAtAdd bool
	g.onAdd = func(netip.Addr) {
		linksAtAdd = slices.Clone(*links)
		guardedAtAdd = c.netpol.IsGuarded("gated1")
		verifiedAtAdd = c.netpol.Verified()
		// The gate acknowledging an earlier state (its callback) does not
		// raise a TAP its start holds.
		g.mu.Lock()
		g.open = true
		g.mu.Unlock()
		c.setGatedTAPs(true)
		c.setGuardedTAPs(true)
		c.retryGatedTAPs()
	}
	if err := c.ensureGuardedForStart(context.Background(), meta); err != nil {
		t.Fatal(err)
	}
	if got := g.callList(); len(got) != 1 || got[0] != "add "+meta.IPAddress+" gated1" {
		t.Fatalf("gate calls = %v", got)
	}
	if !guardedAtAdd || !verifiedAtAdd || !strings.Contains(f.last(t), "elements = { 172.30.0.2 }") {
		t.Errorf("at the gate's add: fence entry %v, verified %v; want the fence first", guardedAtAdd, verifiedAtAdd)
	}
	if strings.Join(linksAtAdd, ",") != "fc-tap-0 down" || strings.Join(*links, ",") != "fc-tap-0 down,fc-tap-0 up" {
		t.Errorf("links = %v (at add: %v); want the TAP down first and up only after the gate took it", *links, linksAtAdd)
	}
	c.netpolSt.mu.Lock()
	held := len(c.netpolSt.gatedStarting)
	c.netpolSt.mu.Unlock()
	if held != 0 {
		t.Error("the start still holds the TAP")
	}

	// A start that unwinds takes the shed from the gate again.
	cleanup := backend.NewCleanup()
	c.registerGateCleanup(cleanup, meta)
	cleanup.Run()
	if got := g.callList(); got[len(got)-1] != "remove "+meta.IPAddress {
		t.Errorf("gate calls after the unwind = %v", got)
	}

	*links = nil
	g.onAdd = nil
	g.addErr = fmt.Errorf("%w: the gate: its user \"shed-gate\" does not exist", config.ErrNetworkEnforcementUnavailableSentinel)
	err := c.ensureGuardedForStart(context.Background(), meta)
	if !errors.Is(err, config.ErrNetworkEnforcementUnavailableSentinel) || !strings.Contains(err.Error(), "shed-gate") {
		t.Fatalf("start = %v, want 503 with the reason", err)
	}
	if strings.Join(*links, ",") != "fc-tap-0 down" {
		t.Errorf("links = %v; the TAP must be set down and stay down", *links)
	}
	c.netpolSt.mu.Lock()
	held = len(c.netpolSt.gatedStarting)
	c.netpolSt.mu.Unlock()
	if held != 0 {
		t.Error("a failed start still holds the TAP")
	}

	// With no gate at all, a gated start is refused too.
	c.gate = nil
	if err := c.ensureGuardedForStart(context.Background(), meta); !errors.Is(err, config.ErrNetworkEnforcementUnavailableSentinel) {
		t.Errorf("start with no gate = %v", err)
	}
}

// A gated start whose fence tables cannot be verified (the listing after
// the apply fails) leaves the TAP down although the gate acknowledged it;
// the watch raises it once the tables verify.
func TestGatedStartWaitsForTheFenceVerification(t *testing.T) {
	c, cfg := newP9TeardownClient(t)
	f, links := withFakeNetpol(c, netpolicy.Open)
	meta := writeNetInstance(t, cfg.InstanceDir, "gated1", config.StatusStopped, "gated", 0)
	g := &fakeGate{}
	c.gate = g
	c.netpolSt.mu.Lock()
	c.netpolSt.gatedUp = true // the gate's callback asked for them up
	c.netpolSt.mu.Unlock()
	f.mu.Lock()
	f.listErr = errors.New("cannot list")
	f.mu.Unlock()
	if err := c.ensureGuardedForStart(context.Background(), meta); err != nil {
		t.Fatal(err)
	}
	if c.netpol.Verified() {
		t.Fatal("the fake verified a listing that failed")
	}
	if got := strings.Join(*links, ","); got != "fc-tap-0 down" {
		t.Fatalf("links = %q; the TAP came up before the fence verified", got)
	}
	c.retryGatedTAPs()
	if got := strings.Join(*links, ","); got != "fc-tap-0 down" {
		t.Fatalf("links = %q; the retry raised it before the fence verified", got)
	}
	f.mu.Lock()
	f.listErr = nil
	f.mu.Unlock()
	c.checkNetworkPolicy(context.Background()) // reapplies and verifies
	if !c.netpol.Verified() {
		t.Fatal("not verified after the watch's reapply")
	}
	c.retryGatedTAPs()
	if got := strings.Join(*links, ","); got != "fc-tap-0 down,fc-tap-0 up" {
		t.Errorf("links = %q; want the TAP up once the fence verified", got)
	}
}

// A gated create: the TAP (created down) is held by the create from
// AllocateNetwork, the fence's entry goes in, and the VM's start puts the
// policy at the gate and only then raises the TAP; a create that unwinds
// takes the shed from the gate again.
func TestGatedCreateRaisesTheTAPAfterTheGate(t *testing.T) {
	c, _ := newP9TeardownClient(t)
	_, links := withFakeNetpol(c, netpolicy.Open)
	g := &fakeGate{}
	c.gate = g
	meta := &Metadata{Name: "new1", TAPDevice: "fc-tap-3", IPAddress: "172.30.0.5", CID: 103, NetworkProfile: "gated"}
	if err := c.closeStartingGatedTAP(meta); err != nil {
		t.Fatal(err)
	}
	cleanup := backend.NewCleanup()
	if err := c.guardNewShed(context.Background(), meta.Name, netpolicy.Gated, meta.TAPDevice, meta.CID, meta.IPAddress, cleanup); err != nil {
		t.Fatal(err)
	}
	// Anything raising the gated TAPs meanwhile leaves it down.
	g.mu.Lock()
	g.open = true
	g.mu.Unlock()
	c.setGatedTAPs(true)
	c.setGuardedTAPs(true)
	if got := strings.Join(*links, ","); got != "fc-tap-3 down" {
		t.Fatalf("links before the gate = %q", got)
	}
	var linksAtAdd string
	g.onAdd = func(netip.Addr) { linksAtAdd = strings.Join(*links, ",") }
	if err := c.startGatedShed(context.Background(), meta, cleanup); err != nil {
		t.Fatal(err)
	}
	if linksAtAdd != "fc-tap-3 down" || strings.Join(*links, ",") != "fc-tap-3 down,fc-tap-3 up" {
		t.Errorf("links = %v (at add: %q)", *links, linksAtAdd)
	}
	cleanup.Run()
	if got := g.callList(); got[len(got)-1] != "remove "+meta.IPAddress || c.netpol.IsGuarded("new1") {
		t.Errorf("after the unwind: gate calls %v, fence entry %v", got, c.netpol.IsGuarded("new1"))
	}
	// Open, isolated and none creates never reach the gate.
	n := len(g.callList())
	for _, mode := range []string{"open", "isolated", "none"} {
		if err := c.startGatedShed(context.Background(), &Metadata{Name: mode, NetworkProfile: mode}, backend.NewCleanup()); err != nil {
			t.Fatal(err)
		}
	}
	if len(g.callList()) != n {
		t.Errorf("gate calls for other modes: %v", g.callList()[n:])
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
	// The gate does not hold the state yet: the gated TAP was set down
	// and not raised.
	if got := strings.Join(*links, ","); got != "fc-tap-0 down,fc-tap-1 up" {
		t.Fatalf("links at start = %q", got)
	}
	*links = nil
	g.open = true
	c.gateAcknowledged()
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
	c.gateAcknowledged() // the raise fails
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

// The gate's own traffic is held for the uid and resolvers read at start:
// they are rendered in the fence, the gate is given exactly those
// resolvers, and a gate under another uid (or with no user at start) is
// refused.
func TestGateEgressFromStart(t *testing.T) {
	dir := t.TempDir()
	rc := filepath.Join(dir, "resolv.conf")
	if err := os.WriteFile(rc, []byte("nameserver 127.0.0.53\nnameserver 10.0.0.2\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	oldU, oldR := gateEgressLookupUser, gateEgressResolvConf
	t.Cleanup(func() { gateEgressLookupUser, gateEgressResolvConf = oldU, oldR })
	gateEgressResolvConf = rc
	gateEgressLookupUser = func(string) (uint32, error) { return 997, nil }
	e := resolveGateEgress(&config.ServerConfig{Name: "lab-dev"})
	if e.why != "" || e.uid != 997 || len(e.upstreams) != 2 || e.upstreams[0].String() != "127.0.0.53:53" {
		t.Fatalf("egress = %+v", e)
	}
	if got := strings.Join(e.args(), " "); got != "--upstream 127.0.0.53:53 --upstream 10.0.0.2:53" {
		t.Errorf("args = %s", got)
	}
	if err := e.mayStart(997); err != nil {
		t.Errorf("mayStart(997) = %v", err)
	}
	if err := e.mayStart(998); err == nil {
		t.Error("a gate as another uid may start")
	}
	gateEgressLookupUser = func(string) (uint32, error) { return 0, errors.New("unknown user") }
	e = resolveGateEgress(&config.ServerConfig{Name: "lab-dev"})
	if e.uid != 0 || e.why == "" || e.mayStart(997) == nil {
		t.Errorf("no user at start: egress = %+v; a gate may start", e)
	}
	// No resolver: the gate is given an unreachable one, never resolv.conf's.
	gateEgressLookupUser = func(string) (uint32, error) { return 997, nil }
	gateEgressResolvConf = filepath.Join(dir, "missing")
	e = resolveGateEgress(&config.ServerConfig{Name: "lab-dev"})
	if got := strings.Join(e.args(), " "); got != "--upstream 0.0.0.0:53" {
		t.Errorf("args with no resolver = %s", got)
	}
}

// tapRecorder replaces c's TAP device calls, recording them.
func tapRecorder(c *Client) func() []string {
	var mu sync.Mutex
	var calls []string
	c.tapCreate = func(name string, up bool) error {
		mu.Lock()
		defer mu.Unlock()
		calls = append(calls, fmt.Sprintf("create %s up=%v", name, up))
		return nil
	}
	c.tapDelete = func(name string) error {
		mu.Lock()
		defer mu.Unlock()
		calls = append(calls, "delete "+name)
		return nil
	}
	return func() []string {
		mu.Lock()
		defer mu.Unlock()
		return slices.Clone(calls)
	}
}

// gatedCreateUpToTheGate runs a gated create's network allocation and its
// gate step (the gate's Add) into cleanup, as the orchestrator does.
func gatedCreateUpToTheGate(t *testing.T, c *Client, name string, cleanup *backend.Cleanup) *Metadata {
	t.Helper()
	res, err := (&fcCreator{c: c}).AllocateNetwork(context.Background(), config.CreateShedRequest{Name: name, Network: "gated"}, cleanup)
	if err != nil {
		t.Fatalf("allocate: %v", err)
	}
	n := res.(fcNet)
	meta := &Metadata{Name: name, CreatedAt: time.Now(), CID: n.cid, IPAddress: n.ipAddress, TAPDevice: n.tapDevice, NetworkProfile: "gated"}
	c.RegisterInstance(meta.Name, meta.CID, meta.IPAddress)
	_ = c.startGatedShed(context.Background(), meta, cleanup)
	return meta
}

// R15 in a failed create: the gate's removal is registered before its Add
// is sent (an Add that fails after sending may have reached it), and when
// the removal is neither acknowledged nor followed by a verified stop, the
// fence entry, the TAP and the address are kept and reserved (on disk, so a
// restart keeps it); the watch retries the removal, and once it is
// acknowledged they go, the address after its quarantine.
func TestAFailedGatedCreateKeepsTheAddressUntilTheGateForgetsIt(t *testing.T) {
	c, cfg := newP9TeardownClient(t)
	_, _ = withFakeNetpol(c, netpolicy.Open)
	taps := tapRecorder(c)
	now := time.Now()
	c.clock = func() time.Time { return now }
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	c.StartNetworkPolicy(ctx)
	g := &fakeGate{
		addErr: fmt.Errorf("%w: the gate did not acknowledge", config.ErrNetworkEnforcementUnavailableSentinel),
		rmErr:  fmt.Errorf("%w: the gate did not acknowledge and could not be stopped", config.ErrNetworkEnforcementUnavailableSentinel),
	}
	c.gate = g

	cleanup := backend.NewCleanup()
	meta := gatedCreateUpToTheGate(t, c, "g", cleanup)
	cleanup.Run()
	if got := g.callList(); !slices.Contains(got, "remove "+meta.IPAddress) {
		t.Fatalf("the failed Add was not followed by a removal: %v", got)
	}
	c.mu.Lock()
	owner, held := c.usedIPs[meta.IPAddress]
	c.mu.Unlock()
	if !held || owner != reservedOwner("g") {
		t.Errorf("the address is %q (held %v), want reserved", owner, held)
	}
	if slices.Contains(taps(), "delete "+meta.TAPDevice) {
		t.Errorf("the TAP was deleted with the gate's removal unacknowledged: %v", taps())
	}
	if !c.netpol.IsGuarded("g") {
		t.Error("the fence entry was removed with the gate's removal unacknowledged")
	}
	// A restart keeps the reservation.
	c2 := &Client{cfg: cfg, usedIPs: map[string]string{}}
	c2.loadReservations()
	if c2.usedIPs[meta.IPAddress] != reservedOwner("g") {
		t.Errorf("after a restart the address is %q, want reserved", c2.usedIPs[meta.IPAddress])
	}
	// The address is not given to another shed.
	if _, ip, err := c.AllocateNetwork("next"); err != nil || ip == meta.IPAddress {
		t.Errorf("the next allocation = %s, %v; want another address", ip, err)
	}

	// The watch retries; once acknowledged: the fence entry and TAP go,
	// and the address only after the quarantine.
	g.mu.Lock()
	g.rmErr = nil
	g.mu.Unlock()
	c.retryReservations(ctx)
	if c.netpol.IsGuarded("g") || !slices.Contains(taps(), "delete "+meta.TAPDevice) {
		t.Errorf("after the acknowledged retry: fence entry %v, TAP calls %v", c.netpol.IsGuarded("g"), taps())
	}
	c.mu.Lock()
	owner = c.usedIPs[meta.IPAddress]
	c.mu.Unlock()
	if owner != reservedOwner("g") {
		t.Errorf("released before the quarantine ended (%q)", owner)
	}
	now = now.Add(addressQuarantine)
	c.retryReservations(ctx)
	c.mu.Lock()
	_, held = c.usedIPs[meta.IPAddress]
	c.mu.Unlock()
	if held {
		t.Error("still reserved after the quarantine")
	}
	if left := c.reservations(); len(left) != 0 {
		t.Errorf("reservations left: %+v", left)
	}
}

// A failed create whose gate removal is acknowledged releases its fence
// entry and TAP, and its address after the quarantine.
func TestAFailedGatedCreateQuarantinesItsAddress(t *testing.T) {
	c, _ := newP9TeardownClient(t)
	_, _ = withFakeNetpol(c, netpolicy.Open)
	taps := tapRecorder(c)
	now := time.Now()
	c.clock = func() time.Time { return now }
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	c.StartNetworkPolicy(ctx)
	g := &fakeGate{addErr: fmt.Errorf("%w: no", config.ErrNetworkEnforcementUnavailableSentinel)}
	c.gate = g
	cleanup := backend.NewCleanup()
	meta := gatedCreateUpToTheGate(t, c, "g", cleanup)
	cleanup.Run()
	if c.netpol.IsGuarded("g") || !slices.Contains(taps(), "delete "+meta.TAPDevice) {
		t.Errorf("fence entry %v, TAP calls %v; want both gone", c.netpol.IsGuarded("g"), taps())
	}
	c.mu.Lock()
	owner := c.usedIPs[meta.IPAddress]
	c.mu.Unlock()
	if owner != reservedOwner("g") {
		t.Errorf("the address is %q right after the rollback, want quarantined", owner)
	}
}

// After a gated shed's delete (the gate acknowledged), its address is not
// given to another shed until the quarantine ends (addressQuarantine): what
// it sent may still be queued at the gate.
func TestADeletedGatedShedsAddressIsQuarantined(t *testing.T) {
	c, cfg := newP9TeardownClient(t)
	_, _ = withFakeNetpol(c, netpolicy.Open)
	tapRecorder(c)
	now := time.Now()
	c.clock = func() time.Time { return now }
	meta := writeNetInstance(t, cfg.InstanceDir, "gated1", config.StatusStopped, "gated", 0)
	c.RegisterInstance(meta.Name, meta.CID, meta.IPAddress)
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	c.StartNetworkPolicy(ctx)
	c.gate = &fakeGate{}
	if err := c.DeleteShed(ctx, "gated1"); err != nil {
		t.Fatal(err)
	}
	for i := 0; i < 3; i++ {
		_, ip, err := c.AllocateNetwork(fmt.Sprintf("next%d", i))
		if err != nil {
			t.Fatal(err)
		}
		if ip == meta.IPAddress {
			t.Fatalf("the address %s was handed out within the quarantine", ip)
		}
	}
	now = now.Add(addressQuarantine - time.Second)
	c.retryReservations(ctx)
	c.mu.Lock()
	owner := c.usedIPs[meta.IPAddress]
	c.mu.Unlock()
	if owner != reservedOwner("gated1") {
		t.Fatalf("released before the quarantine ended (%q)", owner)
	}
	now = now.Add(time.Second)
	c.retryReservations(ctx)
	c.mu.Lock()
	_, held := c.usedIPs[meta.IPAddress]
	c.mu.Unlock()
	if held {
		t.Error("still reserved after the quarantine")
	}
}
