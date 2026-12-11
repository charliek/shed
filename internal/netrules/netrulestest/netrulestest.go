// Package netrulestest is the rule-set catalog's test double: a catalog of
// a server linked to an account service whose layer a test sets, and may
// switch at any moment (between an admission and a launch, say).
package netrulestest

import (
	"sync/atomic"

	"github.com/charliek/shed/internal/config"
	"github.com/charliek/shed/internal/netrules"
)

// Catalog answers each Snapshot from the layer set last. Its Snapshots
// counts the snapshots taken.
type Catalog struct {
	cfg       *config.ServerConfig
	layer     atomic.Pointer[netrules.Layer]
	snapshots atomic.Int64
	before    atomic.Pointer[func()]
}

// New is a catalog over cfg answering l.
func New(cfg *config.ServerConfig, l netrules.Layer) *Catalog {
	c := &Catalog{cfg: cfg}
	c.Set(l)
	return c
}

// Set makes every later snapshot l's.
func (c *Catalog) Set(l netrules.Layer) { c.layer.Store(&l) }

// BeforeNext runs fn once, inside the next Snapshot and before it reads the
// layer (a test's way to hold a snapshot, or to change the layer, at that
// moment).
func (c *Catalog) BeforeNext(fn func()) { c.before.Store(&fn) }

// Snapshot is the layer set last over the config.
func (c *Catalog) Snapshot() *netrules.Snapshot {
	c.snapshots.Add(1)
	if fn := c.before.Swap(nil); fn != nil {
		(*fn)()
	}
	return netrules.Linked(c.cfg, *c.layer.Load())
}

// Snapshots is how many snapshots have been taken.
func (c *Catalog) Snapshots() int64 { return c.snapshots.Load() }

// Known is a server that has received published rules, holds a trusted
// list naming every user, and publishes p for people (and no rule sets).
func Known(p netrules.People) netrules.Layer {
	return netrules.Layer{
		Published: &netrules.Member{Version: 1, Revision: 1, RuleSets: map[string]netrules.RuleSet{}, People: p},
		Received:  true, Trusted: true, HasUser: everyone,
	}
}

// Untrusted is a server that has received published rules and whose list
// is no longer trusted (its trust time ended): settings unknown.
func Untrusted() netrules.Layer {
	return netrules.Layer{Received: true}
}

// Marker is a server whose last pull's rules were refused with none kept
// (the refusal marker), with a trusted list naming every user: settings
// unknown.
func Marker() netrules.Layer {
	return netrules.Layer{Received: true, Marker: true, Trusted: true, HasUser: everyone}
}

// NothingReceived is a server linked to an account service that has never
// received published rules, with a trusted list naming every user: today's
// order.
func NothingReceived() netrules.Layer {
	return netrules.Layer{Trusted: true, HasUser: everyone}
}

func everyone(string) bool { return true }
