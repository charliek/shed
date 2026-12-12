package plugin

// The pin on the bus: admission by machine per user, moves, and the per-user
// gate. The design, the rules and the lock order are in the note at the top
// of registry.go.

import (
	"context"
	"errors"
	"fmt"
	"log"
	"sort"
	"time"

	"github.com/charliek/shed/internal/delivery"
	"github.com/charliek/shed/internal/source"
)

var (
	// ErrMachineRequired is returned by Register on a registry with source
	// bindings: a listener is registered only through Subscribe, which names
	// the machine.
	ErrMachineRequired = errors.New("the credential bus admits a listener only for a named machine")
	// ErrNotPinned is returned by Subscribe and Move on a registry with no
	// source bindings.
	ErrNotPinned = errors.New("the credential bus has no source bindings")
	// ErrDuplicateStream is returned by Subscribe when the user's bound
	// machine already holds a listener for the namespace. Nothing is
	// replaced: the existing stream stays until it ends or its write
	// deadline reaps it, and the machine's next subscribe then succeeds.
	ErrDuplicateStream = errors.New("this machine already holds a subscription to the namespace")
	// ErrBindingStore wraps a failure of the source binding store during an
	// admission: nothing was admitted or registered.
	ErrBindingStore = errors.New("the credential source bindings could not be saved")
)

// NotBoundError is a refusal of a machine that is not its user's credential
// source: a subscribe (Subscribe) or an answer (Bridge.BeginResponseFrom)
// from another machine, or one that was the source before a move.
type NotBoundError struct {
	User string
	// Bound is the user's bound machine (zero if the user has no binding).
	Bound source.Machine
}

func (e *NotBoundError) Error() string {
	if e.Bound.ID == "" {
		return fmt.Sprintf("machine is not the credential source%s: no machine is", forUser(e.User))
	}
	return fmt.Sprintf("machine is not the credential source%s: machine %s (%q) is", forUser(e.User), e.Bound.ID, e.Bound.Name)
}

// ThrottledError is a refusal of an admission that would have written the
// binding store (a new machine id, or a changed name or key fingerprint for
// the bound machine; a known machine that is not the source is refused
// before this and writes nothing) when the user has made too many such
// admissions lately.
// Nothing was asked of the store. It is retryable after RetryAfter.
type ThrottledError struct {
	User       string
	RetryAfter time.Duration
}

func (e *ThrottledError) Error() string {
	return fmt.Sprintf("too many new or changed machines%s; retry after %s", forUser(e.User), e.RetryAfter)
}

// Admission rate limit, per user: a token bucket of admitBurst admissions
// that write the store, one more every admitRefill. An admission that writes
// is a full durable rewrite of the store under its one lock, so without a
// bound one user's misbehaving broker (cycling ids or names) would keep the
// disk, and every other user's admission, waiting. A real machine writes
// once when it first connects and again only when its name or key changes
// while it is the source (a refused machine's retries write nothing), so a
// user's several machines and an upgrade fit well within the burst.
// Vars so tests can change them.
var (
	admitBurst  = 8
	admitRefill = 15 * time.Second
	// pinNow is the clock of the rate limit.
	pinNow = time.Now
)

// maxRefusalsLogged bounds how many machines one user's refusal log
// remembers between two changes of the binding; past it the set starts over
// (so a refused machine may be logged once more).
const maxRefusalsLogged = 2 * source.MaxMachinesPerUser

// userGate is one user's gate: the per-user critical section. sem holds one
// token while the gate is held; it is a channel so that a waiter can give up
// with its request's context or its deadline. Every field below is guarded
// by holding the gate.
type userGate struct {
	sem chan struct{}

	// The admission rate limit.
	tokens     int
	refilledAt time.Time
	throttled  bool // a throttle has been logged since the last admitted write

	// refused is the machines whose refusal has been logged since the
	// binding was last at refusedGen.
	refusedGen uint64
	refused    map[string]bool
}

// gate returns user's gate, making it on first use. Users are the server's
// configured names (and the implicit user), so the map is bounded by the
// configuration.
func (r *Registry) gate(user string) *userGate {
	r.gatesMu.Lock()
	defer r.gatesMu.Unlock()
	g := r.gates[user]
	if g == nil {
		g = &userGate{sem: make(chan struct{}, 1), tokens: admitBurst, refilledAt: pinNow()}
		r.gates[user] = g
	}
	return g
}

// lock takes the gate, waiting no longer than ctx lives.
func (g *userGate) lock(ctx context.Context) error {
	select {
	case g.sem <- struct{}{}:
		return nil
	default:
	}
	if gateWaitHook != nil {
		gateWaitHook()
	}
	select {
	case g.sem <- struct{}{}:
		return nil
	case <-ctx.Done():
		return ctx.Err()
	}
}

// lockBy takes the gate, waiting no later than deadline; it reports whether
// it did.
func (g *userGate) lockBy(deadline time.Time) bool {
	select {
	case g.sem <- struct{}{}:
		return true
	default:
	}
	if gateWaitHook != nil {
		gateWaitHook()
	}
	wait := time.Until(deadline)
	if wait <= 0 {
		select {
		case g.sem <- struct{}{}:
			return true
		default:
			return false
		}
	}
	timer := time.NewTimer(wait)
	defer timer.Stop()
	select {
	case g.sem <- struct{}{}:
		return true
	case <-timer.C:
		return false
	}
}

func (g *userGate) unlock() { <-g.sem }

// take spends one admission that writes, and reports how long to wait when
// there is none to spend. The caller holds the gate.
func (g *userGate) take(now time.Time) (wait time.Duration, ok bool) {
	if admitRefill > 0 {
		if n := int(now.Sub(g.refilledAt) / admitRefill); n > 0 {
			g.tokens += n
			g.refilledAt = g.refilledAt.Add(time.Duration(n) * admitRefill)
		}
	}
	if g.tokens >= admitBurst {
		g.tokens = admitBurst
		g.refilledAt = now
	}
	if g.tokens > 0 {
		g.tokens--
		g.throttled = false
		return 0, true
	}
	wait = admitRefill - now.Sub(g.refilledAt)
	if wait <= 0 {
		wait = time.Second
	}
	return wait, false
}

// logRefusal logs that user's machine m was refused, once per machine until
// the user's binding changes (a refused broker retries every few seconds).
// The caller holds the gate.
func (g *userGate) logRefusal(user string, b source.Binding, m source.Machine, what string, bound source.Machine) {
	if g.refused == nil || g.refusedGen != b.Generation {
		g.refused = map[string]bool{}
		g.refusedGen = b.Generation
	}
	if g.refused[m.ID] {
		return
	}
	if len(g.refused) >= maxRefusalsLogged {
		g.refused = map[string]bool{}
	}
	g.refused[m.ID] = true
	log.Printf("credential bus: refused %s from %s%s: the user's credential source is %s; logged once until the binding changes",
		what, machineLabel(m), forUser(user), machineLabel(bound))
}

// machineLabel names m in a log line: its id, and its name when known.
func machineLabel(m source.Machine) string {
	if m.Name == "" {
		return "machine " + m.ID
	}
	return fmt.Sprintf("machine %s (%q)", m.ID, m.Name)
}

// knownMachine is user's machine id as the store remembers it (with its
// name), or just the id when the store has no record of it. The store's
// reads take no lock, so it may be called under the user's gate or r.mu.
func knownMachine(b source.Bindings, user, id string) source.Machine {
	for _, m := range b.Machines(user) {
		if m.ID == id {
			return m
		}
	}
	return source.Machine{ID: id}
}

// SetBindings gives the registry its source bindings: from then on a
// listener is registered only through Subscribe, every message is stamped
// with the machine it is delivered to, and an answer is accepted only from
// its user's bound machine. shed-server calls it once at start-up, before
// any listener can register.
func (r *Registry) SetBindings(b source.Bindings) {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.bindings = b
}

// ErrSourceIsService refuses a machine of a user the account service
// answers for (plan 040, section 3.2; plan 042, section 3.3): for policy
// delivery.PolicyService (a directory user on a remote-backend server) no
// machine is admitted, remembered, bound, moved to, unbound or answered
// from, on the bus's listener routes and on the delivery routes alike; for
// policy delivery.PolicyServiceOrMachine with no binding, a machine that
// presents itself is remembered and refused with it (it is bound only by
// Move).
var ErrSourceIsService = errors.New("the account service is this user's credential source: no machine is bound for them")

// SetSourcePolicy tells the registry each user's source policy
// (delivery.PolicyMachine, PolicyServiceOrMachine or PolicyService, by the
// server's static configuration): it decides how a machine is admitted
// (bound by first connect, remembered only, or refused), moved to and
// unbound. shed-server calls it once at start-up, before any listener can
// register; nil (the default) is PolicyMachine for everyone.
func (r *Registry) SetSourcePolicy(policy func(user string) string) {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.sourcePolicy = policy
}

// SetSourceChanged sets who is told that a person's credential source
// changed (plan 048 A10, Z5): a Move that bound a machine instead of the
// account service or moved the binding to another machine, and an unbind
// that gave the person back to the account service, each for a user of
// policy delivery.PolicyServiceOrMachine. f gets the user and the machine
// now bound ("" for the account service). It is called under the user's
// gate, after the store changed and the old machine's streams and requests
// went, and before Move or UnbindIf returns, so before a route answers: it
// must not take the user's gate or block on a source. A local user
// (delivery.PolicyMachine), a refused move and a move to the machine
// already bound tell nobody. shed-server calls it once at start-up; nil
// (the default) tells nobody.
func (r *Registry) SetSourceChanged(f func(user, machineID string)) {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.sourceChanged = f
}

// tellSourceChanged runs the SetSourceChanged function, outside r.mu.
func (r *Registry) tellSourceChanged(user, machineID string) {
	r.mu.Lock()
	f := r.sourceChanged
	r.mu.Unlock()
	if f != nil {
		f(user, machineID)
	}
}

// policy is user's source policy. An answer the function does not know is
// PolicyService: no machine answers for a name the server cannot place.
func (r *Registry) policy(user string) string {
	r.mu.Lock()
	f := r.sourcePolicy
	r.mu.Unlock()
	if f == nil {
		return delivery.PolicyMachine
	}
	switch p := f(user); p {
	case delivery.PolicyMachine, delivery.PolicyServiceOrMachine:
		return p
	}
	return delivery.PolicyService
}

// ServiceAnswers reports whether the account service answers user's
// credential requests now: their policy is delivery.PolicyService, or it is
// delivery.PolicyServiceOrMachine and they have no bound machine. It is the
// one predicate every refusal of a user's machine (409 SOURCE_IS_SERVICE)
// uses. The binding is read without the user's gate, so a bind or an unbind
// may land just after it.
func (r *Registry) ServiceAnswers(user string) bool {
	switch r.policy(user) {
	case delivery.PolicyMachine:
		return false
	case delivery.PolicyServiceOrMachine:
		b := r.pin()
		if b == nil {
			return true
		}
		_, bound := b.Get(user)
		return !bound
	}
	return true
}

// pin returns the source bindings, nil when there are none.
func (r *Registry) pin() source.Bindings {
	r.mu.Lock()
	defer r.mu.Unlock()
	return r.bindings
}

// Bindings returns the registry's source bindings, nil when there are none.
func (r *Registry) Bindings() source.Bindings { return r.pin() }

// notBoundLocked is the refusal naming user's binding as it is now. The
// store's reads take no lock, so it may be called under r.mu.
func (r *Registry) notBoundLocked(user string) error {
	return &NotBoundError{User: user, Bound: boundMachine(r.bindings, user)}
}

// boundMachine is user's bound machine as the store remembers it (zero when
// the user has no binding). The binding and the machine are read at one
// moment (Bindings.Bound): a caller without the user's gate may race an
// unbind, and must never see a binding without its machine.
func boundMachine(b source.Bindings, user string) source.Machine {
	_, m, ok := b.Bound(user)
	if !ok {
		return source.Machine{}
	}
	return m
}

// wouldWrite reports whether admitting m for user writes the store: the user
// has no binding, m's id is new for the user, or its name or key fingerprint
// changed. Exact when called under user's gate, which every change of the
// user's records (but start-up steps) runs under.
func wouldWrite(b source.Bindings, user string, m source.Machine) bool {
	if _, ok := b.Get(user); !ok {
		return true
	}
	return rememberWouldWrite(b, user, m)
}

// rememberWouldWrite reports whether remembering m for user (Remember, which
// never binds) writes the store: m's id is new for the user, or its name or
// key fingerprint changed. Unlike wouldWrite, having no binding is not a
// write: an unbound person's machine that keeps presenting itself unchanged
// spends nothing. Exact under user's gate, as wouldWrite.
func rememberWouldWrite(b source.Bindings, user string, m source.Machine) bool {
	for _, k := range b.Machines(user) {
		if k.ID == m.ID {
			return k.Name != m.Name || k.KeyFingerprint != m.KeyFingerprint
		}
	}
	return true
}

// Test hooks (nil in production). subscribeAdmittedHook runs in Subscribe
// once the store has admitted the machine, with the user's gate still held
// and before the listener is registered; moveStoredHook runs in Move once
// the store has moved the binding, with the gate still held and before the
// other machines' listeners are closed.
// gateWaitHook runs when a caller finds a user's gate held and is about to
// wait for it.
var (
	subscribeAdmittedHook func(key ListenerKey, m source.Machine)
	moveStoredHook        func(user string)
	gateWaitHook          func()
)

// Subscribe admits machine m for the caller's user (key.User) and registers
// it as the user's listener for key.Namespace. m.ID must be a valid machine
// id and m.Name a valid name (the caller validates the request's headers);
// m.KeyFingerprint is the caller's key, recorded and shown, never matched.
//
// Under the user's gate: the bound machine already holding the namespace (a
// listener of it at the binding's current generation) is refused as a
// duplicate before anything else, with nothing asked of the store or spent
// from the rate limit; a machine the store already remembers for the user,
// that is not the bound one, is then refused as not bound, also with nothing
// spent and nothing written (the store only notes, in memory, that it was
// seen); an admission that would write the store is then spent from the
// user's rate limit (*ThrottledError when there is none); the store admits
// or refuses the machine (binding it when the user has none, remembering it
// when it is new); and an admitted machine's listener is registered, under
// r.mu, only while its binding is still current. It returns *NotBoundError
// for a machine that is not the user's source, ErrDuplicateStream when the
// machine already holds the namespace, an error wrapping ErrBindingStore when
// the store failed (nothing is registered), ErrBusClosed after Close,
// ErrNotPinned with no source bindings, and ctx's error when the gate was not
// had before ctx ended.
//
// What the recorded key fingerprint (and name) of a machine means: what the
// machine presented in the last of its subscribes that was accepted, or, for
// a machine that has never been accepted, in its first subscribe (the one
// that made the store remember it, refused as not bound). A machine that is
// not the source keeps what it was recorded with while it is refused,
// whatever it presents on its retries; its record is brought up to date only
// when it is next accepted, after the binding is moved to it. A subscribe
// refused as a duplicate, throttled, or refused before admission changes
// neither. One machine id can legitimately present two keys: its daemon and
// its desktop app share the machine's id and may have enrolled separately.
// The recorded key of the bound machine is then the key of the last of its
// subscriptions that was accepted, and it changes (and the change is logged)
// only when the other process is accepted for a namespace the machine did
// not hold.
func (r *Registry) Subscribe(ctx context.Context, key ListenerKey, m source.Machine) (*Listener, error) {
	if err := ValidateNamespace(key.Namespace); err != nil {
		return nil, err
	}
	b := r.pin()
	if b == nil {
		return nil, ErrNotPinned
	}
	g := r.gate(key.User)
	if err := g.lock(ctx); err != nil {
		return nil, err
	}
	defer g.unlock()

	// The bound machine already holding the namespace is a duplicate, and is
	// answered as one before anything is asked of the store or spent from the
	// rate limit: a refused duplicate changes no record. (Two processes of one
	// machine, its daemon and its desktop app, that enrolled with different
	// keys and each hold a namespace would otherwise rewrite the recorded key
	// on every retry of the other's namespace, and spend the user's budget on
	// it.) Exact under the gate: only Subscribe registers a listener on a
	// registry with bindings, and only under its user's gate.
	if r.holdsCurrent(key, m.ID) {
		return nil, fmt.Errorf("namespace %q: %w", key.Namespace, ErrDuplicateStream)
	}
	gen, err := r.admitLocked(g, b, key.User, m, fmt.Sprintf("a subscription to %q", key.Namespace))
	if err != nil {
		return nil, err
	}
	if subscribeAdmittedHook != nil {
		subscribeAdmittedHook(key, m)
	}
	return r.register(key, stamp{machine: m.ID, name: m.Name, gen: gen}, func() bool { return b.Current(key.User, m.ID, gen) })
}

// admitLocked is the admission Subscribe and SubscribeDelivery share, run
// under user's gate g once the caller has refused a duplicate. By the user's
// source policy (plan 042, section 3.3):
//
//   - delivery.PolicyService: ErrSourceIsService, with nothing recorded.
//   - delivery.PolicyMachine: a machine the store already remembers for the
//     user that is not the bound one is refused before anything is spent
//     from the rate limit; an admission that would write the store is spent
//     from the user's rate limit (*ThrottledError when there is none); the
//     store admits or refuses the machine (Admit, which binds the first
//     machine to connect).
//   - delivery.PolicyServiceOrMachine: the same early refusal first; then a
//     token is spent only when remembering the machine would write the
//     store (a new id, or a changed name or key fingerprint:
//     rememberWouldWrite); then the store remembers it (Remember, which
//     never binds). With no binding the answer is ErrSourceIsService; with
//     one, the machine is admitted if it is the bound one and refused as
//     not bound otherwise. Nothing here can bind.
//
// It returns the binding generation the machine was admitted under. what
// names the request in a refusal's log line.
func (r *Registry) admitLocked(g *userGate, b source.Bindings, user string, m source.Machine, what string) (uint64, error) {
	// A machine of a user only the account service answers for is never
	// admitted, and not even remembered.
	policy := r.policy(user)
	if policy == delivery.PolicyService {
		return 0, ErrSourceIsService
	}
	// A machine the store already remembers for the user that is not the
	// bound one is refused here, also before anything is spent from the rate
	// limit and without Admit: what it presents now is not recorded, and only
	// its in-memory last-seen time is kept fresh (so a machine that keeps
	// retrying is not the one forgotten at the machine limit). Otherwise two
	// processes of a refused machine that enrolled with different keys would
	// rewrite its recorded key on every retry, each a full durable write that
	// spends the user's budget. Exact under the gate: the binding and the
	// user's machines change only under it (or at start-up).
	if bd, ok := b.Get(user); ok && bd.MachineID() != m.ID && b.Seen(user, m.ID) {
		bound := boundMachine(b, user)
		g.logRefusal(user, bd, m, what, bound)
		return 0, &NotBoundError{User: user, Bound: bound}
	}
	if policy == delivery.PolicyServiceOrMachine {
		return r.rememberLocked(g, b, user, m, what)
	}
	if wouldWrite(b, user, m) {
		if wait, ok := g.take(pinNow()); !ok {
			if !g.throttled {
				g.throttled = true
				log.Printf("credential bus: admissions that change the source records%s are being throttled (machine %s, %q, and any other new or changed machine; retry after %s); logged once until one is admitted",
					forUser(user), m.ID, m.Name, wait.Round(time.Second))
			}
			return 0, &ThrottledError{User: user, RetryAfter: wait}
		}
	}
	d, err := b.Admit(user, delivery.OriginLocal, m)
	if err != nil {
		return 0, fmt.Errorf("%w: %v", ErrBindingStore, err)
	}
	logAdmission(user, d)
	if !d.Admitted {
		g.logRefusal(user, d.Binding, d.Machine, what, d.Bound)
		return 0, &NotBoundError{User: user, Bound: d.Bound}
	}
	return d.Binding.Generation, nil
}

// rememberLocked is admitLocked's path for policy
// delivery.PolicyServiceOrMachine, after the early refusal: the store
// remembers m (spending a token only when that writes) and never binds it.
// The caller holds user's gate.
func (r *Registry) rememberLocked(g *userGate, b source.Bindings, user string, m source.Machine, what string) (uint64, error) {
	if rememberWouldWrite(b, user, m) {
		if wait, ok := g.take(pinNow()); !ok {
			if !g.throttled {
				g.throttled = true
				log.Printf("credential bus: admissions that change the source records%s are being throttled (machine %s, %q, and any other new or changed machine; retry after %s); logged once until one is admitted",
					forUser(user), m.ID, m.Name, wait.Round(time.Second))
			}
			return 0, &ThrottledError{User: user, RetryAfter: wait}
		}
	}
	d, err := b.Remember(user, delivery.OriginDirectory, m)
	if err != nil {
		return 0, fmt.Errorf("%w: %v", ErrBindingStore, err)
	}
	logAdmission(user, d)
	if d.Binding.MachineID() == "" {
		return 0, ErrSourceIsService
	}
	if !d.Admitted {
		g.logRefusal(user, d.Binding, d.Machine, what, d.Bound)
		return 0, &NotBoundError{User: user, Bound: d.Bound}
	}
	return d.Binding.Generation, nil
}

// holdsCurrent reports whether key is held by a listener of machine that is
// still its user's binding at the generation the listener was admitted under.
func (r *Registry) holdsCurrent(key ListenerKey, machine string) bool {
	r.mu.Lock()
	defer r.mu.Unlock()
	l := r.listeners[key]
	return l != nil && l.MachineID == machine && r.stampCurrentLocked(key.User, l.MachineID, l.Generation)
}

// logAdmission logs what an admission changed: a new binding, a new machine
// remembered (with or without a binding), and a changed name or key
// fingerprint for a known machine. Names are quoted, so a name holding
// quotes or control-like text cannot forge a log line.
func logAdmission(user string, d source.Decision) {
	m := d.Machine
	switch {
	case d.NewlyBound:
		log.Printf("credential bus: machine %s (%q, key %q) is now the credential source%s (the first machine to connect)", m.ID, m.Name, m.KeyFingerprint, forUser(user))
	case d.NewMachine && d.Binding.MachineID() == "":
		log.Printf("credential bus: machine %s (%q) is remembered for %q; the account service answers until it is chosen", m.ID, m.Name, user)
	case d.NewMachine:
		log.Printf("credential bus: new machine %s (%q, key %q) presented itself%s; it is not the source (machine %s, %q, is)", m.ID, m.Name, m.KeyFingerprint, forUser(user), d.Bound.ID, d.Bound.Name)
	}
	if d.NameChanged {
		log.Printf("credential bus: machine %s%s changed its name from %q to %q", m.ID, forUser(user), d.PreviousName, m.Name)
	}
	if d.KeyFingerprintChanged {
		log.Printf("credential bus: machine %s (%q)%s now connects with key %q (was %q)", m.ID, m.Name, forUser(user), m.KeyFingerprint, d.PreviousKeyFingerprint)
	}
	for _, e := range d.Evicted {
		log.Printf("credential bus: forgot machine %s (%q)%s, the least recently seen, to stay within %d machines", e.ID, e.Name, forUser(user), source.MaxMachinesPerUser)
	}
}

// SourcesView is one user's credential sources as one moment shows them: the
// binding, the machines the store remembers for the user, and which of them
// hold listeners. It is read under the user's gate (Sources, and Move after
// its clean-up), so the binding and the listeners are of the same moment, and
// only the bound machine, at the binding's generation, is ever listed as
// connected.
type SourcesView struct {
	User string
	// Binding is nil when the user has no binding.
	Binding *source.Binding
	// Machines are the machines the store remembers for the user.
	Machines []source.Machine
	// Connected maps the id of a machine holding listeners of the user, or
	// the user's delivery stream, to the namespaces (request types) it
	// holds, sorted (empty for a machine that holds only the delivery
	// stream). It never names a machine but the bound one.
	Connected map[string][]string
	// Delivery reports whether the bound machine holds the user's delivery
	// stream.
	Delivery bool
}

// MoveResult is what Move did and the user's sources as the move left them,
// read inside the same hold of the user's gate.
type MoveResult struct {
	source.Move
	View SourcesView
}

// Sources returns user's sources, read under the user's gate: the per-user
// critical section that admissions, registrations and moves run in, so the
// answer never mixes the binding of one side of a move with the listeners of
// the other. ctx bounds the wait for the gate (an admission or a move holding
// it may be waiting for the store's disk); its error is returned when the
// gate was not had in time. ErrNotPinned with no source bindings.
func (r *Registry) Sources(ctx context.Context, user string) (SourcesView, error) {
	b := r.pin()
	if b == nil {
		return SourcesView{}, ErrNotPinned
	}
	g := r.gate(user)
	if err := g.lock(ctx); err != nil {
		return SourcesView{}, err
	}
	defer g.unlock()
	return r.view(b, user), nil
}

// view reads user's sources. The caller holds user's gate. Only listeners
// stamped with the binding's machine and generation count as connected
// (under the gate there are no others; the check keeps the view's promise
// even so).
func (r *Registry) view(b source.Bindings, user string) SourcesView {
	v := SourcesView{User: user, Machines: b.Machines(user), Connected: map[string][]string{}}
	bd, ok := b.Get(user)
	if !ok {
		return v
	}
	v.Binding = &bd
	id := bd.MachineID()
	r.mu.Lock()
	for _, l := range r.listeners {
		if l.User == user && l.MachineID == id && l.Generation == bd.Generation {
			v.Connected[id] = append(v.Connected[id], l.Namespace)
		}
	}
	if d := r.deliveries[user]; d != nil && d.machine.MachineID == id && d.gen == bd.Generation {
		v.Delivery = true
		if v.Connected[id] == nil {
			v.Connected[id] = []string{}
		}
	}
	r.mu.Unlock()
	for _, ns := range v.Connected {
		sort.Strings(ns)
	}
	return v
}

// Move moves user's binding to machineID, a machine the store remembers for
// the user (source.ErrUnknownMachine otherwise), recording by as the mover,
// and then, still under the user's gate, closes every listener of the user
// that is not the new binding's (its handler's stream ends) and drops every
// request of the user delivered to another machine or at another
// generation: the old machine can neither be sent them again nor answer
// them, and no other machine inherits them. Another user's listeners and
// requests are untouched. Moving to the machine already bound changes
// nothing. The result's View is the user's sources read after that clean-up,
// before the gate is released: the state this move produced, never a later
// one. The store's errors are returned as they are. ctx bounds the wait for
// the gate.
//
// A user of policy delivery.PolicyService is refused (ErrSourceIsService).
// For one of policy delivery.PolicyServiceOrMachine with no binding, the
// move binds the machine (a remembered one of theirs, as for anyone), which
// then answers instead of the account service.
//
// The routes that call it (and decide who may move) are not part of this
// package.
func (r *Registry) Move(ctx context.Context, user, machineID, by string) (MoveResult, error) {
	b := r.pin()
	if b == nil {
		return MoveResult{}, ErrNotPinned
	}
	policy := r.policy(user)
	if policy == delivery.PolicyService {
		return MoveResult{}, ErrSourceIsService
	}
	g := r.gate(user)
	if err := g.lock(ctx); err != nil {
		return MoveResult{}, err
	}
	defer g.unlock()

	mv, err := b.Use(user, machineID, by)
	if err != nil {
		return MoveResult{}, err
	}
	if moveStoredHook != nil {
		moveStoredHook(user)
	}
	closed, dropped := r.retainOnly(user, mv.Binding.MachineID(), mv.Binding.Generation)
	g.refused = nil
	if mv.Moved && policy == delivery.PolicyServiceOrMachine {
		// A person's source changed: the values the old one gave their
		// sheds go before the route answers (plan 048 Z5).
		r.tellSourceChanged(user, mv.Binding.MachineID())
	}
	switch {
	case mv.Moved && policy == delivery.PolicyServiceOrMachine && mv.From.ID == "":
		log.Printf("Credential source: machine %s (%q) now answers for %q instead of the account service (bound by %q)",
			mv.To.ID, mv.To.Name, user, by)
	case mv.Moved:
		log.Printf("credential bus: the credential source%s moved from machine %s (%q) to machine %s (%q) by %q; closed %d stream(s) and dropped %d request(s) of other machines",
			forUser(user), mv.From.ID, mv.From.Name, mv.To.ID, mv.To.Name, by, closed, dropped)
	}
	return MoveResult{Move: mv, View: r.view(b, user)}, nil
}

// UnbindResult is what Unbind did.
type UnbindResult struct {
	// Unbound is false when the user had no binding: nothing changed.
	Unbound bool
	// Previous is the machine that was bound (zero when none was: an entry
	// that only remembered machines).
	Previous source.Machine
	// Forgotten is how many remembered machines were forgotten (every one the
	// entry held, bound or not; 0 for a user of policy
	// delivery.PolicyServiceOrMachine, whose machines are kept).
	Forgotten int
	// Closed and Dropped count the user's streams closed and requests
	// dropped.
	Closed, Dropped int
}

// Unbind clears user's binding (`shed source unbind`): the store forgets the
// user's binding and the machines it remembers for the user (Bindings.Drop:
// the user's whole entry), and then, still
// under the user's gate, every listener and the delivery stream of the user
// are closed and every request of the user is dropped, as a move closes the
// old machine's. None of them is current any more, and a stale listener left
// registered would hold its namespace against the next machine's subscribe.
// A user with no binding changes nothing. by is the mover, logged.
//
// The user then has no source: a create asks none (delivery is
// not_applicable) and the first machine of the user to connect next is bound,
// as on a first start. A machine that was connected reconnects on its next
// retry, so unless it has stopped it becomes the source again. ctx bounds the
// wait for the gate. ErrNotPinned with no source bindings.
//
// By the user's source policy (plan 042, section 3.3): the above is policy
// delivery.PolicyMachine. For delivery.PolicyServiceOrMachine only the
// binding is cleared (Bindings.ClearBinding: the machines are kept, so one
// can be chosen again), the streams and requests go as above, and the
// account service answers again; no machine is bound by reconnecting. For
// delivery.PolicyService it is ErrSourceIsService.
func (r *Registry) Unbind(ctx context.Context, user, by string) (UnbindResult, error) {
	return r.UnbindIf(ctx, user, "", by)
}

// ErrSourceMoved refuses an UnbindIf whose user's binding names another
// machine than the one the caller named: nothing changed.
var ErrSourceMoved = errors.New("the credential source is another machine now: nothing was cleared")

// UnbindIf is Unbind, compare-and-clear: with machineID non-empty the binding
// is cleared only while it still names that machine, checked under the
// user's gate (which every change of the user's records but start-up steps
// runs under, so no move or first-connect bind can land between the check
// and the clearing). A binding naming another machine is ErrSourceMoved and
// nothing changes; a user with no binding changes nothing, as for Unbind.
// An empty machineID is Unbind.
func (r *Registry) UnbindIf(ctx context.Context, user, machineID, by string) (UnbindResult, error) {
	b := r.pin()
	if b == nil {
		return UnbindResult{}, ErrNotPinned
	}
	policy := r.policy(user)
	if policy == delivery.PolicyService {
		return UnbindResult{}, ErrSourceIsService
	}
	g := r.gate(user)
	if err := g.lock(ctx); err != nil {
		return UnbindResult{}, err
	}
	defer g.unlock()

	if policy == delivery.PolicyServiceOrMachine {
		return r.clearLocked(g, b, user, machineID, by)
	}
	var res UnbindResult
	if bd, ok := b.Get(user); ok {
		if machineID != "" && bd.MachineID() != machineID {
			return UnbindResult{}, ErrSourceMoved
		}
		res.Previous = boundMachine(b, user)
	}
	// Every machine the entry remembers goes with it, bound or not (an
	// entry may remember machines and have no binding).
	res.Forgotten = len(b.Machines(user))
	dropped, err := b.Drop(user)
	if err != nil {
		return UnbindResult{}, err
	}
	res.Unbound = dropped
	if !dropped {
		return UnbindResult{}, nil
	}
	res.Closed, res.Dropped = r.retainOnly(user, "", 0)
	g.refused = nil
	if res.Previous.ID == "" {
		log.Printf("credential bus: the remembered machines%s (no credential source was bound) were cleared by %q; forgot %d machine(s), closed %d stream(s) and dropped %d request(s); the next machine to connect becomes the source",
			forUser(user), by, res.Forgotten, res.Closed, res.Dropped)
		return res, nil
	}
	log.Printf("credential bus: the credential source%s (machine %s, %q) was cleared by %q; forgot %d machine(s), closed %d stream(s) and dropped %d request(s); the next machine to connect becomes the source",
		forUser(user), res.Previous.ID, res.Previous.Name, by, res.Forgotten, res.Closed, res.Dropped)
	return res, nil
}

// clearLocked is UnbindIf for a user of policy
// delivery.PolicyServiceOrMachine: with no binding nothing changes; with one
// that names another machine than machineID (when given) it is
// ErrSourceMoved; otherwise the binding is cleared, the machines kept, and
// the user's streams closed and requests dropped. The caller holds user's
// gate.
func (r *Registry) clearLocked(g *userGate, b source.Bindings, user, machineID, by string) (UnbindResult, error) {
	bd, ok := b.Get(user)
	if !ok {
		return UnbindResult{}, nil
	}
	if machineID != "" && bd.MachineID() != machineID {
		return UnbindResult{}, ErrSourceMoved
	}
	res := UnbindResult{Previous: boundMachine(b, user)}
	cleared, err := b.ClearBinding(user)
	if err != nil {
		return UnbindResult{}, err
	}
	if !cleared {
		return UnbindResult{}, nil
	}
	res.Unbound = true
	res.Closed, res.Dropped = r.retainOnly(user, "", 0)
	g.refused = nil
	// The account service answers again: the values the machine gave go
	// before the route answers (plan 048 Z5).
	r.tellSourceChanged(user, "")
	log.Printf("Credential source: the account service answers for %q again: machine %s (%q) was cleared by %q; closed %d stream(s) and dropped %d request(s)",
		user, res.Previous.ID, res.Previous.Name, by, res.Closed, res.Dropped)
	return res, nil
}

// retainOnly closes every listener and the delivery stream of user not
// stamped (machine, gen) and frees every pending request of user not stamped
// with them, and reports how many streams it closed and requests it freed.
func (r *Registry) retainOnly(user, machine string, gen uint64) (closed, dropped int) {
	r.mu.Lock()
	defer r.mu.Unlock()
	for _, l := range r.listeners {
		if l.User == user && (l.MachineID != machine || l.Generation != gen) {
			r.removeLocked(l)
			closed++
		}
	}
	for _, m := range r.pending {
		if m.user == user && (m.machine != machine || m.gen != gen) {
			r.freeLocked(m)
			dropped++
		}
	}
	// The delivery stream of another machine or generation is closed too:
	// its pending delivery requests fail with it (they are bound to it).
	if d := r.deliveries[user]; d != nil && (d.machine.MachineID != machine || d.gen != gen) {
		r.removeDeliveryLocked(d)
		closed++
	}
	return closed, dropped
}

// ConnectedMachine is one machine holding listeners of a user.
type ConnectedMachine struct {
	ID   string
	Name string
	// Namespaces are the request types (namespaces) it holds, sorted.
	Namespaces []string
}

// Connected returns the machines that hold listeners of user, by id, each
// with the namespaces it holds: what a status route shows.
func (r *Registry) Connected(user string) []ConnectedMachine {
	r.mu.Lock()
	byID := map[string]*ConnectedMachine{}
	for _, l := range r.listeners {
		if l.User != user {
			continue
		}
		c := byID[l.MachineID]
		if c == nil {
			c = &ConnectedMachine{ID: l.MachineID, Name: l.MachineName}
			byID[l.MachineID] = c
		}
		c.Namespaces = append(c.Namespaces, l.Namespace)
	}
	r.mu.Unlock()
	out := make([]ConnectedMachine, 0, len(byID))
	for _, c := range byID {
		sort.Strings(c.Namespaces)
		out = append(out, *c)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].ID < out[j].ID })
	return out
}

// Close ends the bus for shutdown: every listener and delivery stream is
// removed (its handler's stream ends) and nothing registers from then on (ErrBusClosed). Pending
// requests are left to go with the process.
func (r *Registry) Close() {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.closed = true
	for _, l := range r.listeners {
		r.removeLocked(l)
	}
	for _, d := range r.deliveries {
		r.removeDeliveryLocked(d)
	}
}
