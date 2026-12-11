//go:build linux

package firecracker

import (
	"context"
	"sync"

	"github.com/charliek/shed/internal/backend"
)

// rulesRepush is the Firecracker backend's fan-out of a change of the rules
// from the account service (plan 047 §3.3.8): at most one goroutine runs a
// re-push at a time, and calls that arrive while it runs are coalesced into
// one more, for the newest generation only (as the gate credentials'
// revalidate coalesces).
//
// Lock order. The goroutine holds none of this client's locks while it
// works: it calls the gate supervisor's Repush, which takes only the
// supervisor's own lock (and, under it, the callbacks every push runs: the
// gate credentials' Attach and Pushed, and Applied). It never takes
// lifecycleMu or a shed's lock. Every lifecycle change, the held rules'
// recovery and a gated shed's removal after its VM exited
// (retryGateStaleOnce: lifecycleMu for reading, then the shed's lock, then
// the supervisor's lock through Remove) take those in the order
// lifecycleMu, shed lock, supervisor lock; the re-push enters at the last
// one alone, so it closes no cycle with any of them. And it cannot reorder
// against that removal: Repush pushes the supervisor's own set of running
// gated sheds, read under its lock, never a scan taken earlier, so a
// removal before it stays removed and one after it removes.
type rulesRepush struct {
	mu sync.Mutex
	// busy: the goroutine runs; again: a call came while it ran.
	busy, again bool
	// newest is the newest generation asked for.
	newest uint64
	// closed: the client is closing; nothing more is started.
	closed bool
}

// RulesChanged is backend.RulesRepusher: the publication hook's call for
// generation gen. It never blocks.
func (c *Client) RulesChanged(gen uint64) {
	c.repush.mu.Lock()
	defer c.repush.mu.Unlock()
	if c.repush.closed {
		return
	}
	if gen > c.repush.newest {
		c.repush.newest = gen
	}
	if c.repush.busy {
		c.repush.again = true
		return
	}
	c.repush.busy = true
	go c.repushLoop()
}

// repushLoop runs re-pushes until no call is left.
func (c *Client) repushLoop() {
	for {
		c.repush.mu.Lock()
		gen, closed := c.repush.newest, c.repush.closed
		c.repush.again = false
		c.repush.mu.Unlock()
		if !closed {
			c.repushOnce(gen)
		}
		c.repush.mu.Lock()
		if !c.repush.again || c.repush.closed {
			c.repush.busy = false
			c.repush.mu.Unlock()
			return
		}
		c.repush.mu.Unlock()
	}
}

// repushOnce pushes the running gated sheds' state again from a new
// snapshot of the catalog: the supervisor reports the generation it was
// built from (Config.Applied). With no gate on this server no gated shed
// runs (each start fails), so generation gen holds at once.
func (c *Client) repushOnce(gen uint64) {
	if c.gate == nil {
		c.reportRules(gen)
		return
	}
	c.gate.Repush(context.Background())
}

// reportRules tells the server that this backend acknowledged generation
// gen (nil: no one is told).
func (c *Client) reportRules(gen uint64) {
	if c.rulesApplied != nil {
		c.rulesApplied(gen)
	}
}

// closeRepush stops any further re-push from starting (Close).
func (c *Client) closeRepush() {
	c.repush.mu.Lock()
	defer c.repush.mu.Unlock()
	c.repush.closed = true
}

// RulesChanged is backend.RulesRepusher (the client's).
func (b *FirecrackerBackend) RulesChanged(gen uint64) { b.client.RulesChanged(gen) }

var _ backend.RulesRepusher = (*FirecrackerBackend)(nil)
