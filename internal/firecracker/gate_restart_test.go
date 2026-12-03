//go:build linux

package firecracker

import (
	"context"
	"errors"
	"fmt"
	"slices"
	"strings"
	"sync"
	"testing"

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
