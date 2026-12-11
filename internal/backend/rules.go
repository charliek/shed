package backend

// RulesRepusher is a backend that pushes its running gated sheds' state
// again when the rules from the account service change (plan 047 §3.3.8):
// the server's publication hook calls RulesChanged with the fan-out
// generation gen it started for the change. It never blocks: the work runs
// in the backend's own goroutine, one at a time, and calls that arrive
// while it runs are coalesced to the newest generation. The backend tells
// the RulesApplied it was built with once it has acknowledged gen (or a
// later one). A backend that does not implement it (remote) has nothing to
// push, and counts as having acknowledged every generation at once.
//
// Used only by the server's own wiring on the raw backend, never through a
// Guard.
type RulesRepusher interface {
	RulesChanged(gen uint64)
}

// RulesApplied is what a backend is given at construction to report that
// it acknowledged generation gen: every running gated shed's state built
// from a snapshot of the rule-set catalog of generation gen or later was
// acknowledged, or each shed it could not update is verified to have no
// network. It may be called with the backend's own locks held, so it must
// not block and must not call back into the backend.
type RulesApplied func(gen uint64)
