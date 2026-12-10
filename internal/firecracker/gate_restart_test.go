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
	"sync/atomic"
	"testing"
	"time"

	"github.com/charliek/shed/internal/config"
	"github.com/charliek/shed/internal/netpolicy"
)

// eventLog orders the link changes, the nft rule applies and set edits,
// and the gate's calls of one test.
type eventLog struct {
	mu     sync.Mutex
	events []string
}

func (e *eventLog) add(s string) {
	e.mu.Lock()
	defer e.mu.Unlock()
	e.events = append(e.events, s)
}

func (e *eventLog) list() []string {
	e.mu.Lock()
	defer e.mu.Unlock()
	return slices.Clone(e.events)
}

// index is the position of the first event with prefix (-1 when none).
func (e *eventLog) index(prefix string) int {
	return slices.IndexFunc(e.list(), func(s string) bool { return strings.HasPrefix(s, prefix) })
}

// watchEvents records every link change (and keeps each TAP's state, all
// up to begin with: a surviving VM's TAP) and every nft apply and edit of
// c, and the gate's Replace calls.
func watchEvents(c *Client, f *fakeNFT, g *fakeGate) (*eventLog, map[string]bool) {
	log := &eventLog{}
	up := map[string]bool{"fc-tap-0": true, "fc-tap-1": true, "fc-tap-2": true}
	var mu sync.Mutex
	c.setLinkState = func(name string, on bool) error {
		mu.Lock()
		up[name] = on
		mu.Unlock()
		state := "down"
		if on {
			state = "up"
		}
		log.add("link " + name + " " + state)
		return nil
	}
	f.onRun = func(stdin string, args []string) {
		switch {
		case len(args) > 0 && args[0] == "-f" && strings.HasPrefix(stdin, "flush set "):
			log.add("nft edit")
		case len(args) > 0 && args[0] == "-f":
			log.add("nft apply")
		}
	}
	prev := g.onReplace
	g.onReplace = func(n int, err error) {
		log.add(fmt.Sprintf("gate replace %d err=%v", n, err))
		if prev != nil {
			prev(n, err)
		}
	}
	return log, up
}

// keepGatedTables makes sheds' tables (a gated one among them) the ones
// the previous process left.
func keepGatedTables(t *testing.T, f *fakeNFT, sheds ...netpolicy.Shed) {
	t.Helper()
	script, err := netpolicy.Render(netpolicy.Config{ServerName: "test", Bridge: "fc-br0", Gateway: "172.30.0.1", Gate: netpolicy.GatePorts{HTTP: 15080, TLS: 15443, TCP: 15000, DNS: 15353}}, sheds)
	if err != nil {
		t.Fatal(err)
	}
	f.mu.Lock()
	defer f.mu.Unlock()
	f.installed, f.script = true, script
}

// tryRaising runs every path that raises guarded or gated TAPs outside a
// start: the fence's recovery, the gate's retry, and the watch.
func tryRaising(c *Client) {
	c.setGuardedTAPs(true)
	c.retryGatedTAPs()
	for i := 0; i < 3; i++ {
		c.checkNetworkPolicy(context.Background())
	}
}

// At server start (the only time the gate's ports change, with the
// config), a gated shed that survived the last process has its TAP up. It
// is set down before any rule is applied, and comes up only after the
// fence verifies and the gate acknowledges a state since: not while the
// gate's acknowledgement is delayed (even when the gate claims an earlier
// state), not after the gate fails to take it, whatever else tries to
// raise the guarded TAPs meanwhile.
func TestGatedTAPsStayDownFromServerStartUntilTheGateAcks(t *testing.T) {
	for _, tc := range []string{"delayed ack", "failed ack"} {
		t.Run(tc, func(t *testing.T) {
			c, cfg := newP9TeardownClient(t)
			f, _ := withFakeNetpol(c, netpolicy.Open)
			writeNetInstance(t, cfg.InstanceDir, "g", config.StatusRunning, "gated", 0)
			writeNetInstance(t, cfg.InstanceDir, "iso", config.StatusRunning, "isolated", 1)
			fakeVM(t, c, 4100, 900, "", "g", "fc-tap-0")
			fakeVM(t, c, 4101, 901, "", "iso", "fc-tap-1")
			// The gate claims a state from before (Open), but the start's
			// Replace is not acknowledged: delayed, or failed (the
			// supervisor's OnClosed).
			g := &fakeGate{open: true}
			if tc == "failed ack" {
				g.replaceErr = errors.New("the gate could not bind its ports")
				g.onReplace = func(int, error) {
					g.mu.Lock()
					g.open = false
					g.mu.Unlock()
					c.setGatedTAPs(false)
				}
			}
			c.gate = g
			events, up := watchEvents(c, f, g)
			ctx, cancel := context.WithCancel(context.Background())
			defer cancel()
			c.StartNetworkPolicy(ctx)

			down, apply := events.index("link fc-tap-0 down"), events.index("nft apply")
			if down < 0 || apply < 0 || down > apply {
				t.Fatalf("the gated TAP was not set down before the rules were applied: %v", events.list())
			}
			if !c.netpol.Verified() {
				t.Fatal("the fence did not verify")
			}
			tryRaising(c)
			if i := events.index("link fc-tap-0 up"); i >= 0 || up["fc-tap-0"] {
				t.Fatalf("the gated TAP came up before the gate acknowledged: %v", events.list())
			}
			if !up["fc-tap-1"] {
				t.Errorf("the isolated shed's TAP is down: %v", events.list())
			}
			// The acknowledgement (late, or the restarted gate's) raises it.
			g.mu.Lock()
			g.open = true
			g.mu.Unlock()
			ack := len(events.list())
			c.gateAcknowledged()
			if i := events.index("link fc-tap-0 up"); i < ack || !up["fc-tap-0"] {
				t.Fatalf("the acknowledgement did not raise the gated TAP: %v", events.list())
			}
		})
	}
}

// Entering and leaving the held state: the gated shed's TAP goes down
// before the held rules are kept or applied, stays down while held (even
// though the gate acknowledged the readable sheds' state), goes down again
// before the hold's end rebuilds the tables, and comes up only once the
// gate acknowledges the complete state after that rebuild.
func TestGatedTAPsStayDownThroughAHoldUntilTheGateAcks(t *testing.T) {
	c, cfg := newP9TeardownClient(t)
	f, _ := withFakeNetpol(c, netpolicy.Open)
	gm := writeNetInstance(t, cfg.InstanceDir, "g", config.StatusRunning, "gated", 0)
	lost := writeNetInstance(t, cfg.InstanceDir, "lost", config.StatusRunning, "none", 1)
	keepGatedTables(t, f, networkPolicyShed(gm, netpolicy.Gated), networkPolicyShed(lost, netpolicy.None))
	writeCorruptInstance(t, cfg.InstanceDir, "lost")
	fakeVM(t, c, 4100, 900, "", "g", "fc-tap-0")
	fakeVM(t, c, 4101, 901, "", "lost", "fc-tap-1")

	g := &fakeGate{}
	var ackMu sync.Mutex
	ack := true // the start's Replace is acknowledged
	g.onReplace = func(n int, err error) {
		ackMu.Lock()
		a := ack
		ackMu.Unlock()
		if a && err == nil && n > 0 {
			g.mu.Lock()
			g.open = true
			g.mu.Unlock()
			c.gateAcknowledged()
		}
	}
	c.gate = g
	events, up := watchEvents(c, f, g)
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	c.StartNetworkPolicy(ctx)
	if c.netpol.Held() == "" {
		t.Fatal("not held")
	}
	down := events.index("link fc-tap-0 down")
	if down < 0 {
		t.Fatalf("the gated TAP was not set down at the hold: %v", events.list())
	}
	for _, e := range events.list()[:down] {
		if strings.HasPrefix(e, "nft ") {
			t.Fatalf("rules were applied or edited before the gated TAP went down: %v", events.list())
		}
	}
	if events.index("gate replace 1") < 0 {
		t.Fatalf("the gate was not given the readable gated shed: %v", events.list())
	}
	tryRaising(c)
	if events.index("link fc-tap-0 up") >= 0 || up["fc-tap-0"] {
		t.Fatalf("the gated TAP came up while held: %v", events.list())
	}

	// The hold ends; the gate's acknowledgement of the complete state is
	// delayed.
	ackMu.Lock()
	ack = false
	ackMu.Unlock()
	writeNetInstance(t, cfg.InstanceDir, "lost", config.StatusRunning, "none", 1)
	before := len(events.list())
	tickUntilReleased(t, c)
	after := events.list()[before:]
	downAt := slices.Index(after, "link fc-tap-0 down")
	applyAt := slices.Index(after, "nft apply")
	if downAt < 0 || applyAt < 0 || downAt > applyAt {
		t.Fatalf("the gated TAP was not set down before the hold's end rebuilt the tables: %v", after)
	}
	tryRaising(c)
	if slices.Contains(events.list()[before:], "link fc-tap-0 up") || up["fc-tap-0"] {
		t.Fatalf("the gated TAP came up after the hold ended without the gate's acknowledgement: %v", events.list()[before:])
	}
	if !up["fc-tap-1"] {
		t.Errorf("the none shed's TAP is not up again once the hold ended: %v", events.list()[before:])
	}
	g.mu.Lock()
	g.open = true
	g.mu.Unlock()
	c.gateAcknowledged()
	if !up["fc-tap-0"] {
		t.Fatalf("the acknowledgement did not raise the gated TAP: %v", events.list()[before:])
	}
}

// Lowering the surviving gated TAPs is a prerequisite of the apply that
// redirects them: a gated TAP that cannot be set down (it stays up) holds
// the rules. With the previous tables there, they are kept as they are (no
// apply); with neither table there, the held apply fences that shed as none
// (it is not redirected). Each watch tick lowers it again before going on;
// once it is down, the rules are rebuilt with its redirect, and it comes up
// only after the gate acknowledges.
func TestAFailedGatedLoweringHoldsTheRules(t *testing.T) {
	for _, tc := range []string{"tables kept", "no tables"} {
		t.Run(tc, func(t *testing.T) {
			c, cfg := newP9TeardownClient(t)
			f, _ := withFakeNetpol(c, netpolicy.Open)
			gm := writeNetInstance(t, cfg.InstanceDir, "g", config.StatusRunning, "gated", 0)
			iso := writeNetInstance(t, cfg.InstanceDir, "iso", config.StatusRunning, "isolated", 1)
			fakeVM(t, c, 4100, 900, "", "g", "fc-tap-0")
			fakeVM(t, c, 4101, 901, "", "iso", "fc-tap-1")
			if tc == "tables kept" {
				keepGatedTables(t, f, networkPolicyShed(gm, netpolicy.Gated), networkPolicyShed(iso, netpolicy.Isolated))
			}
			g := &fakeGate{}
			c.gate = g
			events, up := watchEvents(c, f, g)
			var mu sync.Mutex
			failDown := true
			record := c.setLinkState
			c.setLinkState = func(name string, on bool) error {
				mu.Lock()
				fail := failDown && name == "fc-tap-0" && !on
				mu.Unlock()
				if fail {
					events.add("link fc-tap-0 down failed")
					return errors.New("transient netlink failure")
				}
				return record(name, on)
			}
			ctx, cancel := context.WithCancel(context.Background())
			defer cancel()
			c.StartNetworkPolicy(ctx)
			for i := 0; i < 3; i++ {
				c.checkNetworkPolicy(context.Background())
			}
			switch tc {
			case "tables kept":
				if n := nftApplies(f); n != 0 {
					t.Fatalf("%d rule set(s) applied while the gated TAP is up: %v", n, events.list())
				}
			case "no tables":
				for i, script := range f.scripts {
					if strings.Contains(script, "set gated4") || strings.Contains(script, "dnat ip to") {
						t.Fatalf("apply %d redirects while the gated TAP is up:\n%s", i, script)
					}
				}
				if !strings.Contains(f.last(t), "set closed4 {\n\t\ttype ipv4_addr\n\t\telements = { 172.30.0.2 }") {
					t.Fatalf("the gated shed whose TAP is up is not fenced as none:\n%s", f.last(t))
				}
			}
			if c.netpol.Held() == "" {
				t.Fatal("the hold ended while the gated TAP could not be set down")
			}
			if held := c.netpol.Held(); !strings.Contains(held, "fc-tap-0") {
				t.Fatalf("held = %q, want the rules held for the TAP that could not be set down", held)
			}
			if !up["fc-tap-0"] || slices.Contains(events.list(), "link fc-tap-0 down") {
				t.Fatalf("events = %v", events.list())
			}

			// The lowering succeeds: the next ticks set it down, then rebuild
			// with its redirect; it stays down until the gate acknowledges.
			mu.Lock()
			failDown = false
			mu.Unlock()
			before := len(events.list())
			applies := nftApplies(f)
			tickUntilReleased(t, c)
			after := events.list()[before:]
			downAt := slices.Index(after, "link fc-tap-0 down")
			applyAt := slices.Index(after, "nft apply")
			if downAt < 0 || applyAt < 0 || downAt > applyAt || nftApplies(f) == applies {
				t.Fatalf("the rebuild did not follow the lowering: %v", after)
			}
			if !strings.Contains(f.last(t), "set gated4 {\n\t\ttype ipv4_addr\n\t\telements = { 172.30.0.2 }") {
				t.Fatalf("the rebuild does not redirect the gated shed:\n%s", f.last(t))
			}
			if up["fc-tap-0"] {
				t.Fatalf("the gated TAP came up before the gate acknowledged: %v", after)
			}
			g.mu.Lock()
			g.open = true
			g.mu.Unlock()
			c.gateAcknowledged()
			if !up["fc-tap-0"] {
				t.Fatalf("the acknowledgement did not raise the gated TAP: %v", events.list()[before:])
			}
		})
	}
}

// A gated shed whose VMM exited on its own (recordStaleStopped) is taken
// from the gate's state, under its incarnation: retried while the gate
// does not acknowledge, and not once that incarnation runs again.
func TestAStaleStoppedGatedShedLeavesTheGate(t *testing.T) {
	c, cfg := newP9TeardownClient(t)
	withFakeNetpol(c, netpolicy.Open)
	meta := writeNetInstance(t, cfg.InstanceDir, "g", config.StatusRunning, "gated", 0)
	meta.PID = 999999 // no such process: the VMM is gone
	if err := meta.Save(cfg.InstanceDir); err != nil {
		t.Fatal(err)
	}
	g := &fakeGate{rmErr: errors.New("no acknowledgement")}
	c.gate = g
	removes := func() int {
		n := 0
		for _, call := range g.callList() {
			if call == "remove 172.30.0.2" {
				n++
			}
		}
		return n
	}
	c.recordStaleStopped("g", meta, false)
	if cur, _ := LoadMetadata(cfg.InstanceDir, "g"); cur.Status != config.StatusStopped {
		t.Fatalf("status = %s", cur.Status)
	}
	deadline := time.Now().Add(5 * time.Second)
	for removes() == 0 {
		if time.Now().After(deadline) {
			t.Fatalf("the gate was not asked to forget the shed: %v", g.callList())
		}
		time.Sleep(10 * time.Millisecond)
	}
	// The first try recordStaleStopped started asks the gate under the
	// shed's lock, and may still hold it (a pass skips a held lock rather
	// than wait); wait for it to finish so the explicit pass below is not
	// a skipped one.
	c.shedLocks.Acquire("g")()
	// Not acknowledged: the retry loop's tick retries it, until it is.
	n := removes()
	c.retryGateStale(context.Background())
	if removes() <= n {
		t.Fatalf("the failed removal was not retried: %v", g.callList())
	}
	// A shed whose lock a lifecycle change holds is skipped, not waited
	// for.
	unlock := c.shedLocks.Acquire("g")
	n = removes()
	c.retryGateStale(context.Background())
	unlock()
	if removes() != n {
		t.Errorf("retried under a held shed lock: %v", g.callList())
	}
	g.mu.Lock()
	g.rmErr = nil
	g.mu.Unlock()
	c.retryGateStale(context.Background())
	n = removes()
	c.retryGateStale(context.Background())
	if removes() != n {
		t.Errorf("retried after the gate acknowledged: %v", g.callList())
	}

	// Started again before the retry: the gate keeps it.
	c.queueGateStale("g", meta.CreatedAt)
	cur, _ := LoadMetadata(cfg.InstanceDir, "g")
	cur.Status = config.StatusRunning
	if err := cur.Save(cfg.InstanceDir); err != nil {
		t.Fatal(err)
	}
	n = removes()
	c.retryGateStale(context.Background())
	if removes() != n {
		t.Errorf("removed a shed that runs again: %v", g.callList())
	}
	c.netpolSt.mu.Lock()
	left := len(c.netpolSt.gateStale)
	c.netpolSt.mu.Unlock()
	if left != 0 {
		t.Errorf("still pending: %d", left)
	}
}

// A gated shed whose VMM exited, found while its lock is held (a read
// under the lock, as a delivery or an assign makes, or the read's own try
// of it), leaves the gate as soon as the lock is free, without a retry
// tick (none runs here): the retry waits for the lock rather than skip it.
// What it finds then decides: the same incarnation still stopped is taken
// from the gate; one started again, deleted or replaced since is not.
func TestAStaleGatedShedLeavesTheGateOnceItsLockIsFree(t *testing.T) {
	for _, tc := range []struct {
		name    string
		between func(t *testing.T, dir string, meta *Metadata)
		removes int
	}{
		{"still stopped", func(*testing.T, string, *Metadata) {}, 1},
		{"started again", func(t *testing.T, dir string, meta *Metadata) {
			cur, err := LoadMetadata(dir, "g")
			if err != nil {
				t.Fatal(err)
			}
			cur.Status = config.StatusRunning
			if err := cur.Save(dir); err != nil {
				t.Fatal(err)
			}
		}, 0},
		{"deleted", func(t *testing.T, dir string, meta *Metadata) {
			if err := os.RemoveAll(filepath.Join(dir, "g")); err != nil {
				t.Fatal(err)
			}
		}, 0},
		{"recreated", func(t *testing.T, dir string, meta *Metadata) {
			if err := os.RemoveAll(filepath.Join(dir, "g")); err != nil {
				t.Fatal(err)
			}
			again := writeNetInstance(t, dir, "g", config.StatusStopped, "gated", 0)
			again.CreatedAt = meta.CreatedAt.Add(time.Second)
			if err := again.Save(dir); err != nil {
				t.Fatal(err)
			}
		}, 0},
	} {
		t.Run(tc.name, func(t *testing.T) {
			c, cfg, meta, g := newStaleGatedShed(t)
			removes, pending := staleGateProbes(c, g)
			// The caller holds the lock, and keeps it a while after the
			// read: the retry the read started meets it held.
			unlock := c.shedLocks.Acquire("g")
			c.recordStaleStopped("g", meta, true)
			if cur, _ := LoadMetadata(cfg.InstanceDir, "g"); cur.Status != config.StatusStopped {
				t.Fatalf("status = %s", cur.Status)
			}
			time.Sleep(50 * time.Millisecond)
			if n := removes(); n != 0 {
				unlock()
				t.Fatalf("the gate was asked to forget the shed under a held lock: %v", g.callList())
			}
			tc.between(t, cfg.InstanceDir, meta)
			unlock()
			deadline := time.Now().Add(5 * time.Second)
			for pending() != 0 {
				if time.Now().After(deadline) {
					t.Fatalf("the shed is still queued for the gate after its lock was freed (gate calls %v)", g.callList())
				}
				time.Sleep(5 * time.Millisecond)
			}
			if n := removes(); n != tc.removes {
				t.Errorf("removes = %d, want %d: %v", n, tc.removes, g.callList())
			}
			// A retry pass that read the queue before the entry was
			// dropped, and has the lock now, does not ask the gate again.
			unlock = c.shedLocks.Acquire("g")
			c.forgetGateStale(context.Background(), "g", meta.CreatedAt)
			unlock()
			if n := removes(); n != tc.removes {
				t.Errorf("a late pass asked the gate again: removes = %d, want %d: %v", n, tc.removes, g.callList())
			}
		})
	}
}

// newStaleGatedShed is a gated shed g recorded running whose VMM is gone,
// on a client with a gate that acknowledges.
func newStaleGatedShed(t *testing.T) (*Client, *config.FirecrackerConfig, *Metadata, *fakeGate) {
	t.Helper()
	c, cfg := newP9TeardownClient(t)
	withFakeNetpol(c, netpolicy.Open)
	meta := writeNetInstance(t, cfg.InstanceDir, "g", config.StatusRunning, "gated", 0)
	meta.PID = 999999 // no such process: the VMM is gone
	if err := meta.Save(cfg.InstanceDir); err != nil {
		t.Fatal(err)
	}
	g := &fakeGate{}
	c.gate = g
	return c, cfg, meta, g
}

// staleGateProbes count the gate's removals of g's address and the sheds
// queued for the gate.
func staleGateProbes(c *Client, g *fakeGate) (removes, pending func() int) {
	removes = func() int {
		n := 0
		for _, call := range g.callList() {
			if call == "remove 172.30.0.2" {
				n++
			}
		}
		return n
	}
	pending = func() int {
		c.netpolSt.mu.Lock()
		defer c.netpolSt.mu.Unlock()
		return len(c.netpolSt.gateStale)
	}
	return removes, pending
}

// A gated shed found stopped by a read while a held rules' recovery holds
// the lifecycle lock (from its check of the scan to the gate's push) is
// taken from the gate only after that push: the scan may have read it
// running, and a removal before the push would be undone with nothing left
// queued to take it out again. Neither the first try nor a tick's pass
// removes it meanwhile.
func TestAStaleGatedShedLeavesTheGateAfterARecoverysPush(t *testing.T) {
	c, _, meta, g := newStaleGatedShed(t)
	removes, pending := staleGateProbes(c, g)
	c.netpolSt.lifecycleMu.Lock()
	locked := true
	defer func() {
		if locked {
			c.netpolSt.lifecycleMu.Unlock()
		}
	}()
	c.recordStaleStopped("g", meta, false)
	c.retryGateStale(context.Background())
	time.Sleep(50 * time.Millisecond)
	if n := removes(); n != 0 {
		t.Fatalf("the gate was asked to forget the shed during the recovery: %v", g.callList())
	}
	if n := pending(); n != 1 {
		t.Fatalf("pending = %d during the recovery, want 1", n)
	}
	// The recovery's push, from the scan that read g running.
	addr := netip.MustParseAddr("172.30.0.2")
	if err := g.Replace(context.Background(), map[netip.Addr]*config.Shed{addr: metadataToShed(meta)}); err != nil {
		t.Fatal(err)
	}
	locked = false
	c.netpolSt.lifecycleMu.Unlock()
	deadline := time.Now().Add(5 * time.Second)
	for pending() != 0 {
		if time.Now().After(deadline) {
			t.Fatalf("the shed is still queued for the gate after the recovery (gate calls %v)", g.callList())
		}
		time.Sleep(5 * time.Millisecond)
	}
	if calls := g.callList(); !slices.Equal(calls, []string{"replace 1", "remove 172.30.0.2"}) {
		t.Errorf("gate calls = %v, want the push and then the removal", calls)
	}
}

// A read whose save of the stopped record fails queues nothing for the
// gate and starts no retry: the record still says running, so a retry
// would read it running and drop the entry, and every read while the disk
// refuses would start another. The next read that can save queues it.
func TestAFailedStaleSaveQueuesNothingForTheGate(t *testing.T) {
	if os.Geteuid() == 0 {
		t.Skip("root writes into a read-only directory")
	}
	c, cfg, meta, g := newStaleGatedShed(t)
	removes, pending := staleGateProbes(c, g)
	dir := InstanceDir(cfg.InstanceDir, "g")
	if err := os.Chmod(dir, 0o500); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.Chmod(dir, 0o755) })
	// Under the caller's lock: a retry started here would wait for it,
	// with its entry still queued.
	unlock := c.shedLocks.Acquire("g")
	c.recordStaleStopped("g", meta, true)
	if cur, _ := LoadMetadata(cfg.InstanceDir, "g"); cur.Status != config.StatusRunning {
		unlock()
		t.Fatalf("status = %s, want the record unchanged", cur.Status)
	}
	if n := pending(); n != 0 {
		unlock()
		t.Fatalf("pending = %d after a failed save, want 0", n)
	}
	unlock()
	if err := os.Chmod(dir, 0o755); err != nil {
		t.Fatal(err)
	}
	c.recordStaleStopped("g", meta, false)
	deadline := time.Now().Add(5 * time.Second)
	for pending() != 0 {
		if time.Now().After(deadline) {
			t.Fatalf("the shed is still queued for the gate (gate calls %v)", g.callList())
		}
		time.Sleep(5 * time.Millisecond)
	}
	if n := removes(); n != 1 {
		t.Errorf("removes = %d, want 1: %v", n, g.callList())
	}
}

// A tick's pass takes the lifecycle lock for reading one shed at a time: a
// held rules' recovery that asks for it during a removal waits for that
// removal only, and the pass ends there, the rest left queued for the next
// tick.
func TestAStaleGatePassYieldsToARecovery(t *testing.T) {
	c, cfg := newP9TeardownClient(t)
	withFakeNetpol(c, netpolicy.Open)
	a := writeNetInstance(t, cfg.InstanceDir, "a", config.StatusStopped, "gated", 0)
	b := writeNetInstance(t, cfg.InstanceDir, "b", config.StatusStopped, "gated", 1)
	c.queueGateStale("a", a.CreatedAt)
	c.queueGateStale("b", b.CreatedAt)
	g := &fakeGate{}
	c.gate = g
	_, pending := staleGateProbes(c, g)
	removes := func() int {
		n := 0
		for _, call := range g.callList() {
			if strings.HasPrefix(call, "remove ") {
				n++
			}
		}
		return n
	}
	recovering := make(chan struct{})
	var once sync.Once
	g.onRemove = func(netip.Addr) {
		once.Do(func() {
			// During the first removal a recovery asks for the lifecycle
			// lock for writing; go on once it is waiting (no reader can
			// take the lock then).
			go func() {
				c.netpolSt.lifecycleMu.Lock()
				close(recovering)
			}()
			for c.netpolSt.lifecycleMu.TryRLock() {
				c.netpolSt.lifecycleMu.RUnlock()
				time.Sleep(time.Millisecond)
			}
		})
	}
	c.retryGateStale(context.Background())
	select {
	case <-recovering:
	case <-time.After(5 * time.Second):
		t.Fatal("the recovery did not get the lifecycle lock")
	}
	if n, p := removes(), pending(); n != 1 || p != 1 {
		t.Errorf("removes = %d, pending = %d, want 1 and 1 (the pass ends at the recovery): %v", n, p, g.callList())
	}
	c.netpolSt.lifecycleMu.Unlock()
	// The next tick takes the rest.
	c.retryGateStale(context.Background())
	if n, p := removes(), pending(); n != 2 || p != 0 {
		t.Errorf("after the next pass: removes = %d, pending = %d, want 2 and 0: %v", n, p, g.callList())
	}
}

// The gate's retry passes never delay the table watch: with a gated shed's
// removal queued (its VM exited) and a reservation pending, both while a
// lifecycle change holds their sheds' locks and the gate does not answer,
// the watch still repairs a lost table on its next tick.
func TestAHeldShedLockDoesNotDelayATableRepair(t *testing.T) {
	c, cfg := newP9TeardownClient(t)
	f, _ := withFakeNetpol(c, netpolicy.Open)
	tapRecorder(c)
	iso := writeNetInstance(t, cfg.InstanceDir, "iso", config.StatusRunning, "isolated", 0)
	gm := writeNetInstance(t, cfg.InstanceDir, "g", config.StatusStopped, "gated", 1)
	_ = iso
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	c.StartNetworkPolicy(ctx)
	_, _ = reserveFailedCreate(t, c, "r")
	g := &fakeGate{rmErr: errors.New("no acknowledgement")}
	c.gate = g
	c.queueGateStale("g", gm.CreatedAt)
	// A long lifecycle change holds both sheds' locks.
	unlockG := c.shedLocks.Acquire("g")
	defer unlockG()
	unlockR := c.shedLocks.Acquire("r")
	defer unlockR()
	repaired := make(chan struct{})
	go func() {
		defer close(repaired)
		// Two watch runs: the first meets the queued retries, the second
		// must still run and repair.
		c.checkNetworkPolicy(ctx)
		f.mu.Lock()
		f.installed = false
		f.mu.Unlock()
		c.checkNetworkPolicy(ctx)
	}()
	select {
	case <-repaired:
	case <-time.After(3 * time.Second):
		t.Fatal("the watch's repair waited on a held shed lock")
	}
	retried := make(chan struct{})
	go func() {
		defer close(retried)
		c.retryGateStale(ctx)
		c.retryReservations(ctx)
	}()
	select {
	case <-retried:
	case <-time.After(3 * time.Second):
		t.Fatal("the retry passes waited on a held shed lock")
	}
	f.mu.Lock()
	installed := f.installed
	f.mu.Unlock()
	if !installed {
		t.Error("the lost tables were not repaired")
	}
}

// A held rebuild's recovery holds every lifecycle change from its fence
// apply until the gate has its push: a delete of a gated shed meanwhile
// (the gate's removal acknowledged, the address released) would otherwise
// be undone by the push, which gives the address its old policy again.
func TestNoLifecycleChangeBetweenTheRecoverysApplyAndItsPush(t *testing.T) {
	c, cfg := newP9TeardownClient(t)
	f, _ := withFakeNetpol(c, netpolicy.Open)
	gm := writeNetInstance(t, cfg.InstanceDir, "g", config.StatusRunning, "gated", 0)
	lost := writeNetInstance(t, cfg.InstanceDir, "lost", config.StatusRunning, "none", 1)
	gone := writeNetInstance(t, cfg.InstanceDir, "gone", config.StatusStopped, "gated", 2)
	c.RegisterInstance(gone.Name, gone.CID, gone.IPAddress)
	keepGatedTables(t, f, networkPolicyShed(gm, netpolicy.Gated), networkPolicyShed(lost, netpolicy.None))
	writeCorruptInstance(t, cfg.InstanceDir, "lost")
	fakeVM(t, c, 4100, 900, "", "g", "fc-tap-0")
	fakeVM(t, c, 4101, 901, "", "lost", "fc-tap-1")

	g := &fakeGate{}
	inPush := make(chan struct{})
	release := make(chan struct{})
	var pausing atomic.Bool
	g.onReplace = func(int, error) {
		if pausing.CompareAndSwap(true, false) {
			close(inPush)
			<-release
		}
	}
	c.gate = g
	watchEvents(c, f, g)
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	c.StartNetworkPolicy(ctx)
	if c.netpol.Held() == "" {
		t.Fatal("not held")
	}

	// The hold ends; the recovery is paused after its apply, at its push.
	writeNetInstance(t, cfg.InstanceDir, "lost", config.StatusRunning, "none", 1)
	pausing.Store(true)
	recovered := make(chan struct{})
	go func() {
		defer close(recovered)
		tickUntilReleased(t, c)
	}()
	select {
	case <-inPush:
	case <-time.After(10 * time.Second):
		t.Fatal("the recovery never pushed")
	}
	if c.netpol.Held() != "" {
		t.Fatal("still held at the push: the case proves nothing")
	}
	deleted := make(chan error, 1)
	go func() { deleted <- c.DeleteShed(context.Background(), "gone") }()
	time.Sleep(300 * time.Millisecond)
	removedDuringPush := slices.Contains(g.callList(), "remove "+gone.IPAddress)
	c.mu.Lock()
	_, ipHeld := c.usedIPs[gone.IPAddress]
	c.mu.Unlock()
	close(release)
	<-recovered
	if err := <-deleted; err != nil {
		t.Fatalf("delete after the push: %v", err)
	}
	if removedDuringPush || !ipHeld {
		t.Fatalf("a delete ran between the recovery's apply and its push (gate removal %v, address still held %v): %v", removedDuringPush, ipHeld, g.callList())
	}
	calls := g.callList()
	if r, rm := slices.Index(calls, "replace 1"), slices.Index(calls, "remove "+gone.IPAddress); r < 0 || rm < r {
		t.Errorf("gate calls = %v; want the recovery's push, then the delete's removal", calls)
	}
}

// A lifecycle change after the held scan read the records makes the scan
// stale: the recovery discards it and ends the hold on a fresh one.
func TestARecoveryDiscardsAScanOlderThanALifecycleChange(t *testing.T) {
	c, cfg := newP9TeardownClient(t)
	f, _ := withFakeNetpol(c, netpolicy.Open)
	gm := writeNetInstance(t, cfg.InstanceDir, "g", config.StatusRunning, "gated", 0)
	lost := writeNetInstance(t, cfg.InstanceDir, "lost", config.StatusRunning, "none", 1)
	keepGatedTables(t, f, networkPolicyShed(gm, netpolicy.Gated), networkPolicyShed(lost, netpolicy.None))
	writeCorruptInstance(t, cfg.InstanceDir, "lost")
	fakeVM(t, c, 4100, 900, "", "g", "fc-tap-0")
	fakeVM(t, c, 4101, 901, "", "lost", "fc-tap-1")
	g := &fakeGate{}
	c.gate = g
	watchEvents(c, f, g)
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	c.StartNetworkPolicy(ctx)
	writeNetInstance(t, cfg.InstanceDir, "lost", config.StatusRunning, "none", 1)
	// The scan reads the records, then a lifecycle change finishes before
	// the recovery looks at the scan.
	c.netpolSt.mu.Lock()
	c.netpolSt.beforeScan = nil
	c.netpolSt.mu.Unlock()
	scan, ok := c.heldScanResult()
	for !ok {
		scan, ok = c.heldScanResult()
	}
	c.acquireCreateLock("other")()
	c.netpolSt.mu.Lock()
	ch := make(chan heldScan, 1)
	ch <- scan
	c.netpolSt.scan = ch
	c.netpolSt.mu.Unlock()
	// The stale scan is not used: the records are read again under the
	// lifecycle lock, and the hold ends on that scan.
	c.netpolSt.mu.Lock()
	c.netpolSt.beforeScan = func() {
		if c.netpolSt.lifecycleMu.TryRLock() {
			c.netpolSt.lifecycleMu.RUnlock()
			t.Error("a rescan ran without the lifecycle lock held")
		}
	}
	c.netpolSt.mu.Unlock()
	if !c.retryHeldRebuild(ctx) {
		t.Fatal("the hold did not end on a scan read again under the lifecycle lock")
	}
}

// Lifecycle changes that always overlap (one starts before the last ends)
// never leave the lifecycle lock free: the recovery's blocking writer
// request makes new ones wait, and the hold ends.
func TestARecoveryIsNotStarvedByOverlappingLifecycleChanges(t *testing.T) {
	c, cfg := newP9TeardownClient(t)
	f, _ := withFakeNetpol(c, netpolicy.Open)
	gm := writeNetInstance(t, cfg.InstanceDir, "g", config.StatusRunning, "gated", 0)
	lost := writeNetInstance(t, cfg.InstanceDir, "lost", config.StatusRunning, "none", 1)
	keepGatedTables(t, f, networkPolicyShed(gm, netpolicy.Gated), networkPolicyShed(lost, netpolicy.None))
	writeCorruptInstance(t, cfg.InstanceDir, "lost")
	g := &fakeGate{}
	c.gate = g
	watchEvents(c, f, g)
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	c.StartNetworkPolicy(ctx)
	writeNetInstance(t, cfg.InstanceDir, "lost", config.StatusRunning, "none", 1)
	c.netpolSt.mu.Lock()
	c.netpolSt.beforeScan = nil
	c.netpolSt.mu.Unlock()
	// Two streams of changes on other sheds, staggered: at every moment
	// one holds the lifecycle lock for reading.
	stop := make(chan struct{})
	var wg sync.WaitGroup
	first := c.acquireCreateLock("busy-0")
	for i := 0; i < 2; i++ {
		wg.Add(1)
		go func(i int) {
			defer wg.Done()
			if i == 1 {
				time.Sleep(10 * time.Millisecond)
			}
			for {
				select {
				case <-stop:
					return
				default:
				}
				unlock := c.acquireCreateLock(fmt.Sprintf("busy-%d", i+1))
				time.Sleep(20 * time.Millisecond)
				unlock()
			}
		}(i)
	}
	time.Sleep(15 * time.Millisecond)
	first()
	deadline := time.Now().Add(5 * time.Second)
	for c.netpol.Held() != "" && time.Now().Before(deadline) {
		c.checkNetworkPolicy(ctx)
		time.Sleep(5 * time.Millisecond)
	}
	close(stop)
	wg.Wait()
	if c.netpol.Held() != "" {
		t.Fatal("the recovery was starved by overlapping lifecycle changes")
	}
}

// A crashed gated shed found by a read (recordStaleStopped) is a lifecycle
// change: a held scan that read it running before is discarded, so the
// recovery does not push it back to the gate after its removal was queued.
func TestACrashFoundByAReadMakesAHeldScanStale(t *testing.T) {
	c, cfg := newP9TeardownClient(t)
	f, _ := withFakeNetpol(c, netpolicy.Open)
	gm := writeNetInstance(t, cfg.InstanceDir, "g", config.StatusRunning, "gated", 0)
	lost := writeNetInstance(t, cfg.InstanceDir, "lost", config.StatusRunning, "none", 1)
	keepGatedTables(t, f, networkPolicyShed(gm, netpolicy.Gated), networkPolicyShed(lost, netpolicy.None))
	writeCorruptInstance(t, cfg.InstanceDir, "lost")
	fakeVM(t, c, 4101, 901, "", "lost", "fc-tap-1")
	g := &fakeGate{}
	c.gate = g
	watchEvents(c, f, g)
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	// Held at start, with no watch or retry loop: the recovery below is
	// the only one, and nothing else asks for the lifecycle lock.
	c.networkPolicyAtStart(ctx)
	writeNetInstance(t, cfg.InstanceDir, "lost", config.StatusRunning, "none", 1)
	c.netpolSt.mu.Lock()
	c.netpolSt.beforeScan = nil
	c.netpolSt.mu.Unlock()
	scan, ok := c.heldScanResult()
	for !ok {
		scan, ok = c.heldScanResult()
	}
	// The scan read g as running; its VM has since gone (no process), and
	// a read finds it.
	cur, err := LoadMetadata(cfg.InstanceDir, "g")
	if err != nil {
		t.Fatal(err)
	}
	c.recordStaleStopped("g", cur, false)
	if m, _ := LoadMetadata(cfg.InstanceDir, "g"); m.Status != config.StatusStopped {
		t.Fatalf("g = %s, want stopped", m.Status)
	}
	// The read's first try of the gate's removal holds the lifecycle lock
	// for reading while it runs, as a lifecycle change would (a recovery
	// meanwhile is taken by a later tick); wait for it to finish.
	_, pending := staleGateProbes(c, g)
	deadline := time.Now().Add(5 * time.Second)
	for pending() != 0 {
		if time.Now().After(deadline) {
			t.Fatalf("the first try did not finish (gate calls %v)", g.callList())
		}
		time.Sleep(time.Millisecond)
	}
	// The queue drains before the first try releases the lifecycle lock:
	// wait until it can be taken for writing, so the recovery below finds it free.
	for !c.netpolSt.lifecycleMu.TryLock() {
		if time.Now().After(deadline) {
			t.Fatal("the first try did not release the lifecycle lock")
		}
		time.Sleep(time.Millisecond)
	}
	c.netpolSt.lifecycleMu.Unlock()
	c.netpolSt.mu.Lock()
	ch := make(chan heldScan, 1)
	ch <- scan
	c.netpolSt.scan = ch
	c.netpolSt.mu.Unlock()
	// The scan that read g running is not pushed: the recovery reads the
	// records again, and the gate's state has no g.
	if !c.retryHeldRebuild(ctx) {
		t.Fatal("the hold did not end")
	}
	g.mu.Lock()
	pushed := g.replaced
	g.mu.Unlock()
	for _, sh := range pushed {
		if sh.Name == "g" {
			t.Fatalf("the recovery pushed g, which a read found stopped since its scan: %v", g.callList())
		}
	}
}

// The network route's fence, for each shed alone: a readable isolated
// shed whose entry the kept tables vouch for stays open through a hold (its
// TAP is up); one whose TAP the hold set down is closed (rules_held); the
// guarded TAPs set down for a failed check close them all
// (fence_unverified); a gated shed waits for the gate (tap_down); another
// server holding the tables' name closes every one (tables_claimed). The
// reason is always a code: no shed name, pid, TAP or server name.
func TestFenceShedState(t *testing.T) {
	c, cfg := newP9TeardownClient(t)
	f, _ := withFakeNetpol(c, netpolicy.Open)
	gm := writeNetInstance(t, cfg.InstanceDir, "g", config.StatusRunning, "gated", 0)
	iso := writeNetInstance(t, cfg.InstanceDir, "iso", config.StatusRunning, "isolated", 1)
	open := writeNetInstance(t, cfg.InstanceDir, "o", config.StatusRunning, "open", 2)
	lost := writeNetInstance(t, cfg.InstanceDir, "lost", config.StatusRunning, "none", 3)
	keepGatedTables(t, f, networkPolicyShed(gm, netpolicy.Gated), networkPolicyShed(iso, netpolicy.Isolated), networkPolicyShed(lost, netpolicy.None))
	writeCorruptInstance(t, cfg.InstanceDir, "lost")
	g := &fakeGate{}
	c.gate = g
	watchEvents(c, f, g)
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	c.StartNetworkPolicy(ctx)
	var reasons []string
	state := func(m *Metadata) (string, string, bool) {
		st, why, ok := c.FenceShedState(metadataToShed(m))
		if why != "" {
			reasons = append(reasons, why)
		}
		return st, why, ok
	}
	if c.netpol.Held() == "" {
		t.Fatal("not held")
	}
	if st, why, ok := state(iso); !ok || st != config.FenceStateOpen {
		t.Errorf("isolated shed vouched for while held = %q %q %v, want open (its TAP is up)", st, why, ok)
	}
	c.quarantineTAP(iso.TAPDevice)
	if st, why, _ := state(iso); st != config.FenceStateClosed || why != config.FenceReasonRulesHeld {
		t.Errorf("isolated shed set down while held = %q %q", st, why)
	}
	if _, _, ok := state(open); ok {
		t.Error("an open shed has a fence state")
	}
	writeNetInstance(t, cfg.InstanceDir, "lost", config.StatusRunning, "none", 3)
	tickUntilReleased(t, c)
	if st, why, _ := state(iso); st != config.FenceStateOpen {
		t.Errorf("isolated shed once verified = %q %q", st, why)
	}
	if st, why, _ := state(gm); st != config.FenceStateClosed || why != config.FenceReasonTAPDown {
		t.Errorf("gated shed before the gate acknowledged = %q %q", st, why)
	}
	g.mu.Lock()
	g.open = true
	g.mu.Unlock()
	c.gateAcknowledged()
	if st, why, _ := state(gm); st != config.FenceStateOpen {
		t.Errorf("gated shed once the gate acknowledged = %q %q", st, why)
	}
	c.setGuardedTAPs(false)
	if st, why, _ := state(iso); st != config.FenceStateClosed || why != config.FenceReasonFenceUnverified {
		t.Errorf("isolated shed with the guarded TAPs down = %q %q", st, why)
	}
	c.setGuardedTAPs(true)
	c.netpol.ReleaseClaim()
	other, err := netpolicy.ClaimTables(c.netpolLockDir, c.netpol.TableName(), "other-server")
	if err != nil {
		t.Fatal(err)
	}
	if err := c.netpol.Claim(c.netpolLockDir); err == nil {
		t.Fatal("a second claim of the same table name succeeded")
	}
	other.Release()
	if st, why, _ := state(iso); st != config.FenceStateClosed || why != config.FenceReasonTablesClaimed {
		t.Errorf("isolated shed while another server holds the tables' name = %q %q", st, why)
	}
	stopped := *gm
	stopped.Status = config.StatusStopped
	if _, _, ok := state(&stopped); ok {
		t.Error("a stopped shed has a fence state")
	}
	for _, r := range reasons {
		if !slices.Contains(config.FenceReasons, r) {
			t.Errorf("reason %q is not a code", r)
		}
		for _, leak := range []string{"iso", "lost", "tap-", "other-server", "pid"} {
			if strings.Contains(r, leak) {
				t.Errorf("reason %q carries %q", r, leak)
			}
		}
	}
}
