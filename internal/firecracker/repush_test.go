//go:build linux

package firecracker

import (
	"context"
	"net/netip"
	"slices"
	"sync"
	"testing"
	"time"

	"github.com/charliek/shed/internal/config"
	"github.com/charliek/shed/internal/netpolicy"
)

// The Firecracker backend's RulesChanged (plan 047 §3.3.8): never blocks,
// one re-push at a time, calls coalesced to the newest generation, and no
// lock of the client held while it works.

// appliedLog records the generations a client reports.
type appliedLog struct {
	mu  sync.Mutex
	got []uint64
}

func (l *appliedLog) applied(gen uint64) {
	l.mu.Lock()
	defer l.mu.Unlock()
	l.got = append(l.got, gen)
}

func (l *appliedLog) list() []uint64 {
	l.mu.Lock()
	defer l.mu.Unlock()
	return slices.Clone(l.got)
}

// repushes counts the gate's Repush calls.
func repushes(g *fakeGate) int {
	n := 0
	for _, c := range g.callList() {
		if c == "repush" {
			n++
		}
	}
	return n
}

// returnsAtOnce fails the test when call does not return within a short
// bound.
func returnsAtOnce(t *testing.T, what string, call func()) {
	t.Helper()
	done := make(chan struct{})
	go func() {
		call()
		close(done)
	}()
	select {
	case <-done:
	case <-time.After(time.Second):
		t.Fatalf("%s blocked", what)
	}
}

func waitFor(t *testing.T, what string, cond func() bool) {
	t.Helper()
	deadline := time.Now().Add(5 * time.Second)
	for !cond() {
		if time.Now().After(deadline) {
			t.Fatalf("timed out waiting for %s", what)
		}
		time.Sleep(5 * time.Millisecond)
	}
}

// RulesChanged returns at once while a re-push is under way, and the calls
// that came meanwhile are run as one more re-push, not one each.
func TestRulesChangedCoalesces(t *testing.T) {
	for _, tt := range []struct {
		name string
		// later are the generations changed while the first re-push runs.
		later []uint64
		// want is how many re-pushes run in all, and newest the generation
		// the last one runs for.
		want   int
		newest uint64
	}{
		{"no change while it runs", nil, 1, 1},
		{"one change while it runs", []uint64{2}, 2, 2},
		{"three changes while it runs", []uint64{2, 3, 4}, 2, 4},
	} {
		t.Run(tt.name, func(t *testing.T) {
			g := &fakeGate{}
			entered := make(chan struct{}, 8)
			release := make(chan struct{})
			g.onRepush = func() {
				entered <- struct{}{}
				<-release
			}
			c := &Client{gate: g}
			returnsAtOnce(t, "the first RulesChanged", func() { c.RulesChanged(1) })
			<-entered
			for _, gen := range tt.later {
				returnsAtOnce(t, "a RulesChanged while a re-push runs", func() { c.RulesChanged(gen) })
			}
			// One at a time: no other re-push starts while the first runs.
			time.Sleep(100 * time.Millisecond)
			if n := repushes(g); n != 1 {
				t.Fatalf("%d re-pushes run at once, want 1", n)
			}
			close(release)
			for range tt.want - 1 {
				<-entered
			}
			waitFor(t, "the loop to end", func() bool {
				c.repush.mu.Lock()
				defer c.repush.mu.Unlock()
				return !c.repush.busy
			})
			time.Sleep(50 * time.Millisecond)
			if n := repushes(g); n != tt.want {
				t.Errorf("%d re-pushes for %d calls, %d of them while one ran; want %d", n, 1+len(tt.later), len(tt.later), tt.want)
			}
			c.repush.mu.Lock()
			newest := c.repush.newest
			c.repush.mu.Unlock()
			if newest != tt.newest {
				t.Errorf("newest generation %d, want %d", newest, tt.newest)
			}
		})
	}
}

// With no gate on the server no gated shed runs, so the newest generation
// is reported at once; after Close nothing more runs.
func TestRulesChangedWithNoGate(t *testing.T) {
	for _, tt := range []struct {
		name   string
		closed bool
		want   []uint64
	}{
		{"reported", false, []uint64{7}},
		{"closed", true, nil},
	} {
		t.Run(tt.name, func(t *testing.T) {
			log := &appliedLog{}
			c := &Client{rulesApplied: log.applied}
			if tt.closed {
				c.closeRepush()
			}
			c.RulesChanged(7)
			if tt.want != nil {
				waitFor(t, "the report", func() bool { return len(log.list()) > 0 })
			} else {
				time.Sleep(50 * time.Millisecond)
			}
			if got := log.list(); !slices.Equal(got, tt.want) {
				t.Errorf("reported %v, want %v", got, tt.want)
			}
		})
	}
}

// The re-push takes neither the lifecycle lock nor a shed's lock: it goes
// on while a gated shed's removal after its VM exited (retryGateStaleOnce,
// which holds the lifecycle lock for reading and the shed's lock) waits
// for the gate, and while a held rules' recovery waits to take the
// lifecycle lock for writing behind it. Nothing deadlocks, and the removal
// completes after.
func TestRepushTakesNoLifecycleOrShedLock(t *testing.T) {
	for _, tt := range []struct {
		name string
		// writer: a writer waits for the lifecycle lock behind the removal.
		writer bool
	}{
		{"the removal holds the locks", false},
		{"a writer waits for the lifecycle lock behind the removal", true},
	} {
		t.Run(tt.name, func(t *testing.T) {
			c, cfg := newP9TeardownClient(t)
			withFakeNetpol(c, netpolicy.Open)
			meta := writeNetInstance(t, cfg.InstanceDir, "g", config.StatusStopped, "gated", 0)
			inRemove := make(chan struct{})
			release := make(chan struct{})
			var once sync.Once
			g := &fakeGate{onRemove: func(netip.Addr) {
				once.Do(func() { close(inRemove) })
				<-release
			}}
			c.gate = g
			c.queueGateStale("g", meta.CreatedAt)
			removed := make(chan struct{})
			go func() {
				c.retryGateStaleOnce(context.Background(), "g", meta.CreatedAt)
				close(removed)
			}()
			<-inRemove
			wrote := make(chan struct{})
			if tt.writer {
				// A writer waiting for the lifecycle lock: from here no
				// reader gets it until the removal is done.
				go func() {
					c.netpolSt.lifecycleMu.Lock()
					// Taken once the removal is done.
					close(wrote)
					c.netpolSt.lifecycleMu.Unlock()
				}()
				waitFor(t, "the writer to wait", func() bool {
					if c.netpolSt.lifecycleMu.TryRLock() {
						c.netpolSt.lifecycleMu.RUnlock()
						return false
					}
					return true
				})
			} else {
				close(wrote)
			}
			returnsAtOnce(t, "RulesChanged", func() { c.RulesChanged(1) })
			waitFor(t, "the re-push while the removal holds the shed's lock", func() bool { return repushes(g) == 1 })
			close(release)
			<-removed
			<-wrote
			calls := g.callList()
			if i, j := slices.Index(calls, "repush"), slices.Index(calls, "remove 172.30.0.2"); i < 0 || j < 0 {
				t.Errorf("calls %v, want the re-push and the removal", calls)
			}
		})
	}
}
