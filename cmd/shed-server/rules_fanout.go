package main

import (
	"fmt"
	"sync"

	"github.com/charliek/shed/internal/backend"
	"github.com/charliek/shed/internal/config"
	"github.com/charliek/shed/internal/directory"
	"github.com/charliek/shed/internal/netrules"
)

// serverRules is what serve wires the rules from: the one rule-set catalog
// the API, the guard and every backend read (plan 047 §3.3.1), the fan-out
// of a change of the rules to the backends, and the backend's slot in it.
// On a server linked to an account service (dir, its runtime) the catalog
// is the runtime's, carrying the published layer, which the server
// enforces as it states (netrules.StatedVersion, newDirectoryUsers); on a
// standalone server (dir nil) it is the config's alone
// (netrules.Static), and nothing fans out. A linked Firecracker or VZ
// server's backend must push a change to its running sheds (its slot's
// attach refuses one that does not); the remote one acknowledges each
// generation at once by design (§3.3.10).
func serverRules(cfg *config.ServerConfig, dir *directory.Runtime) (netrules.Catalog, *rulesFanout, *rulesSlot) {
	catalog := netrules.Static(cfg)
	var rt rulesRuntime
	if dir != nil {
		catalog, rt = dir.Rules(cfg), dir
	}
	fan := newRulesFanout(rt)
	if dir != nil && (cfg.DefaultBackend == config.BackendFirecracker || cfg.DefaultBackend == config.BackendVZ) {
		fan.mustRepush = cfg.DefaultBackend
	}
	return catalog, fan, fan.slot()
}

// rulesRuntime is what the fan-out asks of the directory runtime (plan 047
// §3.3.8, §3.3.11): a generation for each change, and the report that one
// is acknowledged by every backend. Both take only the runtime's leaf lock.
type rulesRuntime interface {
	NextRulesGeneration(p directory.Publication) uint64
	RulesApplied(gen uint64) bool
}

// rulesIdentity is what a publication's rules are compared on (ruling B3):
// whether the list is trusted, the digest of the rules member it holds,
// whether the server has received published rules, and whether the refusal
// marker exists. The revision is not part of it (A13).
type rulesIdentity struct {
	trusted  bool
	digest   [32]byte
	received bool
	marker   bool
}

// rulesFanout carries each change of the rules from the account service to
// the backends (plan 047 §3.3.8): the publication hook calls published,
// which on any change of the identity takes the runtime's next generation
// and asks every backend that pushes rules (backend.RulesRepusher) to push
// again; each backend reports the generations it acknowledged through the
// backend.RulesApplied of its slot. The revision a generation stands for
// is in force once every backend has reported it while it is still the
// newest: the runtime drops an older one. A backend that pushes nothing
// (remote) counts as having acknowledged every generation at once.
//
// Locks: mu is held for bookkeeping only, never across a backend's call
// (RulesChanged is called after it is released), and the runtime's leaf
// lock is the only one taken under it. A backend's report may come with
// the backend's own locks held (the gate supervisor's); the publication
// hook holds the lookup's publication lock. Neither path takes the other's
// lock, so the order is: the backend's or the lookup's lock, then mu, then
// the runtime's leaf lock.
type rulesFanout struct {
	// rt is the runtime (nil: a server with no account service, where
	// nothing fans out and every report is dropped).
	rt rulesRuntime
	// mustRepush names the backend of a linked server whose backend must
	// be a backend.RulesRepusher ("": any may acknowledge at once).
	mustRepush string

	mu    sync.Mutex
	slots []*rulesSlot
	// seen: a publication was compared; last is its identity. A
	// generation the runtime refused clears seen, so the next publication
	// starts a new one even with the same identity.
	seen bool
	last rulesIdentity
	// newest is the newest generation started (0: none), and told the
	// newest one told to the runtime as acknowledged by every backend
	// (taken or refused: it is told once).
	newest, told uint64
}

// rulesSlot is one backend's place in the fan-out.
type rulesSlot struct {
	f *rulesFanout
	// repusher is the backend (nil: one that pushes nothing, or none
	// attached yet).
	repusher backend.RulesRepusher
	// reported is the newest generation it reported.
	reported uint64
}

// newRulesFanout is the fan-out of rt (nil: none).
func newRulesFanout(rt rulesRuntime) *rulesFanout {
	return &rulesFanout{rt: rt}
}

// slot reserves a backend's place before it is built: its applied is the
// backend.RulesApplied the backend is constructed with.
func (f *rulesFanout) slot() *rulesSlot {
	f.mu.Lock()
	defer f.mu.Unlock()
	s := &rulesSlot{f: f}
	f.slots = append(f.slots, s)
	return s
}

// attach gives the slot its backend, once built: one that is not a
// backend.RulesRepusher pushes nothing and acknowledges each generation at
// once. On a linked Firecracker or VZ server that is refused (fail
// closed): the server would state a revision in force that its running
// sheds do not hold, so serve does not start. Nothing is attached then.
func (s *rulesSlot) attach(be any) error {
	r, ok := be.(backend.RulesRepusher)
	if !ok && s.f.mustRepush != "" {
		return fmt.Errorf("the %s backend (%T) does not push a change of the organization's rules to its running sheds; "+
			"a server linked to an account service would state rules in force that they do not hold, so it does not start",
			s.f.mustRepush, be)
	}
	s.f.mu.Lock()
	defer s.f.mu.Unlock()
	s.repusher = r
	return nil
}

// applied is the slot's backend.RulesApplied: its backend acknowledged
// generation gen (and every older one).
func (s *rulesSlot) applied(gen uint64) {
	f := s.f
	f.mu.Lock()
	defer f.mu.Unlock()
	if gen > s.reported {
		s.reported = gen
	}
	f.settleLocked()
}

// published is the publication hook's part: on a change of the rules'
// identity (or the first publication), a new generation, and every backend
// that pushes rules asked to push again. It never blocks.
func (f *rulesFanout) published(p directory.Publication) {
	if f == nil || f.rt == nil {
		return
	}
	id := rulesIdentity{trusted: p.Trusted, digest: p.RulesDigest, received: p.RulesReceived, marker: p.RulesMarker}
	f.mu.Lock()
	if f.seen && id == f.last {
		f.mu.Unlock()
		return
	}
	f.seen, f.last = true, id
	gen := f.rt.NextRulesGeneration(p)
	f.newest = gen
	var push []backend.RulesRepusher
	for _, s := range f.slots {
		if s.repusher != nil {
			push = append(push, s.repusher)
		}
	}
	// With no backend to push, the generation is acknowledged now.
	f.settleLocked()
	f.mu.Unlock()
	for _, r := range push {
		r.RulesChanged(gen)
	}
}

// settleLocked tells the runtime that the newest generation is
// acknowledged, once every backend that pushes rules has reported it (or a
// later one), and only once per generation. A generation the runtime
// refuses (the rules it stands for are no longer held trusted: a backend
// may have built its state from the layer after their trust time ended)
// stays unsettled: it is not told again, and the next publication starts a
// new one, whatever its identity.
func (f *rulesFanout) settleLocked() {
	if f.rt == nil || f.newest == 0 || f.told == f.newest {
		return
	}
	for _, s := range f.slots {
		if s.repusher != nil && s.reported < f.newest {
			return
		}
	}
	f.told = f.newest
	if !f.rt.RulesApplied(f.newest) {
		f.seen = false
	}
}
