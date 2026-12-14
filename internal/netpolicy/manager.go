package netpolicy

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"os/exec"
	"slices"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/charliek/shed/internal/config"
)

// Runner runs nft with stdin and args and returns its combined output.
type Runner interface {
	Run(ctx context.Context, stdin string, args ...string) ([]byte, error)
}

// availability is implemented by a Runner that can tell, without running
// anything, whether its binary exists. The Manager uses it so a server that
// needs no rules makes no calls at all when nft is missing.
type availability interface {
	Available() bool
}

// ExecRunner runs Bin with Prefix followed by the nft arguments. The default
// (Bin "nft", no prefix) runs nft directly; the network-namespace test uses
// Bin "ip" with Prefix "netns exec <ns> nft".
type ExecRunner struct {
	Bin    string
	Prefix []string
}

// Run implements Runner.
func (r ExecRunner) Run(ctx context.Context, stdin string, args ...string) ([]byte, error) {
	bin := r.Bin
	if bin == "" {
		bin = "nft"
	}
	cmd := exec.CommandContext(ctx, bin, append(append([]string(nil), r.Prefix...), args...)...)
	if stdin != "" {
		cmd.Stdin = strings.NewReader(stdin)
	}
	var out bytes.Buffer
	cmd.Stdout = &out
	cmd.Stderr = &out
	err := cmd.Run()
	return out.Bytes(), err
}

// Available reports whether the binary is on PATH (or the path exists).
func (r ExecRunner) Available() bool {
	bin := r.Bin
	if bin == "" {
		bin = "nft"
	}
	_, err := exec.LookPath(bin)
	return err == nil
}

// applyTimeout bounds one nft invocation on the ordinary path (a create,
// start, delete or 9P change, and the slow watch). nft -f of two small tables
// takes milliseconds; this only keeps a wedged nft from holding the apply
// slot (and so every create and start) forever.
const applyTimeout = 15 * time.Second

// SlowCheckLimit bounds the slow watch's check and reapply (no none or
// gated shed): the ordinary apply's limit.
const SlowCheckLimit = applyTimeout

// FastCheckLimit bounds the fast watch's check (waiting for the apply slot
// and listing both tables) and, separately, its reapply: when a none or
// gated shed's table is missing or changed, the repair, or the cut-off,
// comes within seconds.
const FastCheckLimit = 2 * time.Second

// budget bounds the nft calls of one operation: each call runs for at most
// each, and when until is set every call ends by then, however many there
// are (one deadline for a whole held recovery).
type budget struct {
	each  time.Duration
	until time.Time
}

// perCall bounds each nft call by limit.
func perCall(limit time.Duration) budget { return budget{each: limit} }

// within bounds every nft call together by limit from now.
func within(limit time.Duration) budget {
	return budget{each: limit, until: time.Now().Add(limit)}
}

// ctx is the context of one nft call: not cancelled with parent (a request
// that ends must not abort an apply half way), and ended by the budget.
func (b budget) ctx(parent context.Context) (context.Context, context.CancelFunc) {
	d := b.each
	if !b.until.IsZero() {
		d = min(d, time.Until(b.until))
	}
	return context.WithTimeout(context.WithoutCancel(parent), d)
}

// reference is what the kernel held right after the last successful apply:
// each table's stateless listing (`nft -s list table <family> <name>`).
type reference struct {
	bridge, inet string
}

// Manager holds the desired per-shed state of one server's rule set and
// applies it. Every change re-renders and applies both tables in full, in one
// transaction, so the kernel always ends up holding the latest state that
// applied. Applies are serialized by an apply slot (applySem); the state
// lock (mu) is never held across an nft call, so the table watch can always
// read the state, and cut the guarded sheds off, without waiting for an
// apply that hangs.
//
// A failed apply leaves the desired state changed and marks it pending (the
// next successful apply, or the watch's repair, installs it); callers decide
// what a failure means (a create or start fails, a delete only logs). A
// failed apply is one transaction that did not commit, so the kernel may
// still hold an older, more permissive rule set: Pending, not Present, is
// what says the kernel holds the desired state. Errors wrap
// config.ErrNetworkEnforcementUnavailableSentinel.
//
// After every successful apply the Manager records each table's listing; the
// watch (Check) compares the kernel with it, so a deleted table, a flushed
// chain or set and a removed element are all repaired.
//
// A Manager is held (Hold) when the server could not read every shed at
// start: nothing is rendered from that partial state, and every change that
// would re-render the rules is refused until a complete Rebuild ends the
// hold.
type Manager struct {
	cfg            Config
	runner         Runner
	defaultProfile Profile

	// applySem is the apply slot: one token, taken around every nft call
	// that changes the tables or records their listing. A channel, so the
	// watch can wait for it with a deadline.
	applySem chan struct{}

	mu    sync.Mutex
	sheds map[string]Shed // guarded sheds only
	// open are the open sheds, by name, whose addresses are bound to their
	// TAPs (the bridge table's open sets); never in sheds.
	open map[string]Shed
	// pending is set when the last apply or teardown failed: the kernel may
	// hold an older rule set than the desired state (or tables that should
	// be gone).
	pending bool
	// failure is why the last apply or teardown failed ("" after one that
	// succeeded).
	failure string
	// ref is the listing recorded after the last successful apply, or nil
	// when there is none to compare with.
	ref *reference
	// held is why the desired state is not known ("" when it is).
	held string
	// heldTAPs are the TAPs set down when the tables change while held: the
	// readable guarded sheds' (and, after a failed recovery, those of the
	// complete state it tried).
	heldTAPs []string

	// changed is signalled (without blocking) whenever the desired state or
	// the hold may have changed, so the table watch can pick its interval
	// again (Changed).
	changed chan struct{}

	// claim is this server's host-wide claim on its table name (Claim);
	// unclaimed is why it has none when Claim failed: then the Manager
	// never applies, repairs or deletes the tables (they may be another
	// server's), and every guarded change is refused (503).
	claim     *Claim
	unclaimed string

	// fenceTAPs are the kept tables' TAPs when the hold began (FenceTAPs).
	fenceTAPs []string

	// refCfg is the configuration the tables in ref were rendered with
	// (the gate's resolvers can change between a render and a later
	// verification: SetGateUpstreams).
	refCfg Config
	// bound is set once tables holding an open shed's binding were
	// applied and verified, and cleared when the tables are torn down:
	// from then on a check that cannot verify the binding (nft gone
	// included) is an error, never a quiet tick.
	bound bool
	// seq orders, on one counter, each verification of an open shed's
	// binding (VerifyOpenBinding's answer, numbered before it reads the
	// kernel) and each check that found the binding not in force (lostAt):
	// an admission verified before a loss was seen, or while it was being
	// recorded, is not trusted after it.
	seq uint64
	// lostAt is seq when a check last found the tables not in force (0:
	// never).
	lostAt uint64
}

// ErrBindingsUnverifiable is Check's error when open sheds' bindings were
// in force and can no longer be checked at all (nft gone, or the table
// name no longer this server's): the caller closes what relied on them.
var ErrBindingsUnverifiable = errors.New("the open sheds' address bindings were applied but can no longer be verified")

// nextSeq takes the next number of the binding sequence.
func (m *Manager) nextSeq() uint64 {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.seq++
	return m.seq
}

// lost records that a check found the tables not in force (LostAt) and
// returns err.
func (m *Manager) lost(err error) error {
	if err != nil {
		m.mu.Lock()
		m.seq++
		m.lostAt = m.seq
		m.mu.Unlock()
	}
	return err
}

// MarkLost records a loss of the open sheds' bindings found outside Check
// (the bridge learning from link-local frames) and returns its number.
func (m *Manager) MarkLost() uint64 {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.seq++
	m.lostAt = m.seq
	return m.lostAt
}

// LostAt is the number of the last check that found the tables not in
// force (or of MarkLost; 0: none). A verification VerifyOpenBinding
// answered with a smaller number came before it and no longer counts.
func (m *Manager) LostAt() uint64 {
	m.mu.Lock()
	defer m.mu.Unlock()
	return m.lostAt
}

// Claim takes the host-wide claim on this server's table name (ClaimTables,
// in dir) and keeps it for the Manager's life. Without it (another server
// whose name gives the same table name holds it, or the lock cannot be
// taken) the Manager touches no table and refuses guarded modes; the error
// says why, for the log.
func (m *Manager) Claim(dir string) error { return m.claimTables(dir, false) }

// ClaimOverriding is Claim that takes the tables whoever owns them (a
// teardown's --force): the owner file is not checked.
func (m *Manager) ClaimOverriding(dir string) error { return m.claimTables(dir, true) }

// claimTables takes the claim, then checks the tables' owner: tables that
// exist and that another server owns (OwnedError) are not this server's
// to touch, and the claim is given up again. Otherwise this server is
// written as their owner.
func (m *Manager) claimTables(dir string, override bool) error {
	if dir == "" {
		dir = DefaultLockDir
	}
	c, err := ClaimTables(dir, m.TableName(), m.cfg.ServerName)
	if err == nil && m.cfg.Owner != "" && c.f != nil {
		err = m.checkOwner(dir, override)
		if err != nil {
			c.Release()
		}
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	if err != nil {
		m.unclaimed = err.Error()
		return err
	}
	m.claim, m.unclaimed = c, ""
	return nil
}

// checkOwner checks the tables' owner (the claim held) and writes this
// server as it. A listing that fails counts as tables that exist.
func (m *Manager) checkOwner(dir string, override bool) error {
	table := m.TableName()
	owner, err := readOwner(dir, table)
	if err != nil {
		return fmt.Errorf("the tables' owner file: %w", err)
	}
	if owner != "" && owner != m.cfg.Owner && !override {
		ctx, cancel := context.WithTimeout(context.Background(), applyTimeout)
		defer cancel()
		present := false
		for _, family := range []string{"bridge", "inet"} {
			_, ok, lerr := m.listTable(ctx, family)
			if lerr != nil || ok {
				present = true
			}
		}
		if present {
			return &OwnedError{Table: table, Owner: owner, Self: m.cfg.Owner, Path: ownerPath(dir, table)}
		}
	}
	if owner != m.cfg.Owner {
		if err := writeOwner(dir, table, m.cfg.Owner); err != nil {
			return fmt.Errorf("write the tables' owner file: %w", err)
		}
	}
	return nil
}

// ForgetOwner removes the tables' owner file (a teardown, once the tables
// are deleted).
func (m *Manager) ForgetOwner(dir string) error {
	if dir == "" {
		dir = DefaultLockDir
	}
	return removeOwner(dir, m.TableName())
}

// ReleaseClaim gives the claim on the table name up (a teardown's, when it
// is done).
func (m *Manager) ReleaseClaim() {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.claim.Release()
	m.claim = nil
}

// Unclaimed is why the Manager holds no claim on its table name ("" when
// it does, or never tried).
func (m *Manager) Unclaimed() string {
	m.mu.Lock()
	defer m.mu.Unlock()
	return m.unclaimed
}

// unavailableWhy is why guarded modes cannot be enforced (available false).
func (m *Manager) unavailableWhy() string {
	if why := m.Unclaimed(); why != "" {
		return why
	}
	return "nft is not installed; it is needed to enforce non-open network modes"
}

// NewManager returns a Manager for cfg that applies through runner (nil: nft
// on PATH). defaultProfile is the server's network.default_profile; a non-open
// default means the tables are needed even with no guarded shed yet.
func NewManager(cfg Config, runner Runner, defaultProfile Profile) *Manager {
	if runner == nil {
		runner = ExecRunner{}
	}
	if defaultProfile == "" {
		defaultProfile = Open
	}
	return &Manager{cfg: cfg, runner: runner, defaultProfile: defaultProfile, sheds: map[string]Shed{}, open: map[string]Shed{}, applySem: make(chan struct{}, 1), changed: make(chan struct{}, 1)}
}

// Changed is signalled whenever the guarded sheds or the hold may have
// changed (a pending signal is not repeated): the table watch then reads
// FastWatch again, so a server whose last none or gated shed went stops
// waking every second, and one that gains one starts at once.
func (m *Manager) Changed() <-chan struct{} { return m.changed }

func (m *Manager) notify() {
	select {
	case m.changed <- struct{}{}:
	default:
	}
}

// TableName is the name of this server's two tables.
func (m *Manager) TableName() string { return TableName(m.cfg.ServerName) }

// config is the configuration the next render uses (the gate's resolvers
// change with the host's resolv.conf: SetGateUpstreams).
func (m *Manager) config() Config {
	m.mu.Lock()
	defer m.mu.Unlock()
	cfg := m.cfg
	cfg.GateUpstreams = slices.Clone(m.cfg.GateUpstreams)
	cfg.GateTestUpstreams = slices.Clone(m.cfg.GateTestUpstreams)
	return cfg
}

// GateUpstreams are the resolvers the rendered fence lets the gate reach.
func (m *Manager) GateUpstreams() []netip.AddrPort {
	m.mu.Lock()
	defer m.mu.Unlock()
	return slices.Clone(m.cfg.GateUpstreams)
}

// SetGateUpstreams replaces the resolvers the gate may reach (the host's
// resolv.conf changed): the next apply (Reapply, or the end of a hold)
// renders them; the tables in place keep the old ones until then. It
// reports whether they changed.
func (m *Manager) SetGateUpstreams(ups []netip.AddrPort) bool {
	m.mu.Lock()
	defer m.mu.Unlock()
	if slices.Equal(m.cfg.GateUpstreams, ups) {
		return false
	}
	m.cfg.GateUpstreams = slices.Clone(ups)
	return true
}

// Needed reports whether this server needs its tables: a shed exists (every
// shed's address is bound, an open one's too), or the default profile is not
// open.
func (m *Manager) Needed() bool {
	m.mu.Lock()
	defer m.mu.Unlock()
	return m.neededLocked()
}

func (m *Manager) neededLocked() bool {
	return len(m.sheds) > 0 || len(m.open) > 0 || m.defaultProfile.Guarded()
}

// bindingsOnlyLocked reports whether the tables are needed for nothing but
// open sheds' address bindings: no guarded shed, and an open default.
func (m *Manager) bindingsOnlyLocked() bool {
	return len(m.sheds) == 0 && !m.defaultProfile.Guarded()
}

// OpenBinding returns nil when open shed name's address binding was in
// force at the last apply: the tables that hold it were applied, listed and
// verified, nothing has failed since, and the rules are not held. Otherwise
// it says why not. It reads the Manager's record only, never the kernel: a
// host directory is served only on VerifyOpenBinding's word.
func (m *Manager) OpenBinding(name string) error {
	if !m.available() {
		return errors.New(m.bindingUnavailableWhy())
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	_, ok := m.open[name]
	switch {
	case m.held != "":
		return fmt.Errorf("the network rules are held: %s", m.held)
	case !ok:
		return errors.New("no address binding was applied for it")
	case m.pending && m.failure != "":
		return errors.New(m.failure)
	case m.pending:
		return fmt.Errorf("the last apply of tables %s failed", m.TableName())
	case m.ref == nil:
		return fmt.Errorf("tables %s were applied but could not be listed and verified", m.TableName())
	}
	return nil
}

// VerifyOpenBinding returns nil when open shed name's address binding is in
// force in the kernel now: both tables are listed, are what the last apply
// left, and hold the shed's binding (its TAP, MAC and address in every open
// set; the open chains and the prerouting and postrouting hooks, each rule
// where a current rule set has it), checked against the configuration that
// apply rendered. When they are not (a table deleted or changed since, an
// apply that failed, or a listing that does not verify), the desired state
// is applied again and the listing after it checked the same way. Otherwise
// it says why the binding is not in force: the caller then serves the shed
// no host directory, since without the binding another shed could connect
// to its 9P servers as it. It never trusts the Manager's record of an
// earlier apply alone.
//
// at is the verification's place in the binding sequence, taken before the
// tables are read: a loss recorded while they are, or later (LostAt greater
// than at), outdates it.
func (m *Manager) VerifyOpenBinding(ctx context.Context, name string) (at uint64, err error) {
	if !m.available() {
		return 0, errors.New(m.bindingUnavailableWhy())
	}
	cctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), applyTimeout)
	defer cancel()
	if !m.acquireBy(cctx) {
		return 0, fmt.Errorf("an apply of tables %s has run for more than %s", m.TableName(), applyTimeout)
	}
	defer m.release()
	m.mu.Lock()
	s, ok := m.open[name]
	held, pending, ref, refCfg := m.held, m.pending, m.ref, m.refCfg
	m.mu.Unlock()
	switch {
	case held != "":
		return 0, fmt.Errorf("the network rules are held: %s", held)
	case !ok:
		return 0, errors.New("no address binding was applied for it")
	}
	// Numbered before the kernel is read: a loss recorded while it is
	// (MarkLost, or a check that could not take the slot) is numbered
	// after the answer and outdates it.
	at = m.nextSeq()
	if !pending && ref != nil {
		got, _, err := m.list(cctx)
		if err == nil && ref.differs(got, m.TableName()) == "" && verifyShed(refCfg, s, got, countRules) == "" {
			return at, nil
		}
	}
	// Not listed, not as the last apply left them, not verified, or no
	// apply succeeded: apply the desired state again, then check the listing
	// taken after it against the configuration that apply rendered.
	if err := m.applyHeld(ctx, perCall(applyTimeout)); err != nil {
		return 0, err
	}
	m.mu.Lock()
	ref, refCfg = m.ref, m.refCfg
	m.mu.Unlock()
	if ref == nil {
		return 0, fmt.Errorf("tables %s were applied again but could not be listed and verified", m.TableName())
	}
	if what := verifyShed(refCfg, s, *ref, countRules); what != "" {
		return 0, fmt.Errorf("tables %s do not bind it after they were applied again: %s", m.TableName(), what)
	}
	return at, nil
}

// OpenNames returns the open sheds in the desired state (those whose
// addresses the tables bind), sorted.
func (m *Manager) OpenNames() []string {
	m.mu.Lock()
	defer m.mu.Unlock()
	out := make([]string, 0, len(m.open))
	for name := range m.open {
		out = append(out, name)
	}
	sort.Strings(out)
	return out
}

// OpenSheds returns the open sheds in the desired state (their TAP, MAC and
// address), sorted by name: those named, or every one when none is.
func (m *Manager) OpenSheds(names ...string) []Shed {
	m.mu.Lock()
	defer m.mu.Unlock()
	var out []Shed
	if len(names) == 0 {
		for _, s := range m.open {
			out = append(out, s)
		}
	}
	for _, name := range names {
		if s, ok := m.open[name]; ok {
			out = append(out, s)
		}
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Name < out[j].Name })
	return out
}

// BindingsAvailable returns nil when this server can bind open sheds'
// addresses at all (nft is there, its table name is its own, and the rules
// are not held), and otherwise says why not: then no open shed can be served
// a host directory.
func (m *Manager) BindingsAvailable() error {
	if !m.available() {
		return errors.New(m.bindingUnavailableWhy())
	}
	if held := m.Held(); held != "" {
		return fmt.Errorf("the network rules are held: %s", held)
	}
	return nil
}

// bindingUnavailableWhy is why open sheds' addresses cannot be bound
// (available false).
func (m *Manager) bindingUnavailableWhy() string {
	if why := m.Unclaimed(); why != "" {
		return why
	}
	return "nft is not installed; it is needed to bind each shed's address to its TAP"
}

// FastWatch reports whether the table watch should run every second: a
// strict shed (none or gated) is in the desired state, or the Manager is
// held (an unreadable shed may be one).
func (m *Manager) FastWatch() bool {
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.held != "" {
		return true
	}
	for _, s := range m.sheds {
		if s.Profile.Strict() {
			return true
		}
	}
	return false
}

// Held returns why the Manager is held ("" when it is not).
func (m *Manager) Held() string {
	m.mu.Lock()
	defer m.mu.Unlock()
	return m.held
}

// HeldTAPs returns the TAPs to set down when the tables change while held.
func (m *Manager) HeldTAPs() []string {
	m.mu.Lock()
	defer m.mu.Unlock()
	return slices.Clone(m.heldTAPs)
}

// IsGuarded reports whether name is a guarded shed in the desired state.
func (m *Manager) IsGuarded(name string) bool {
	m.mu.Lock()
	defer m.mu.Unlock()
	_, ok := m.sheds[name]
	return ok
}

// Guarded returns the guarded sheds in the desired state, sorted by name.
func (m *Manager) Guarded() []Shed {
	m.mu.Lock()
	defer m.mu.Unlock()
	out := make([]Shed, 0, len(m.sheds))
	for _, s := range m.sheds {
		s.P9Ports = slices.Clone(s.P9Ports)
		out = append(out, s)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Name < out[j].Name })
	return out
}

// EachGuarded calls fn for each guarded shed in the desired state, sorted by
// name, holding the state lock for the whole walk: no entry can be removed
// (and so, since a delete removes the entry before it deletes the TAP, no
// guarded shed's TAP can be deleted and its name reused) while fn acts on it.
// The lock is never held across an nft call, so the walk never waits for an
// apply. fn must not call the Manager.
func (m *Manager) EachGuarded(fn func(Shed)) {
	m.mu.Lock()
	defer m.mu.Unlock()
	names := make([]string, 0, len(m.sheds))
	for name := range m.sheds {
		names = append(names, name)
	}
	sort.Strings(names)
	for _, name := range names {
		s := m.sheds[name]
		s.P9Ports = slices.Clone(s.P9Ports)
		fn(s)
	}
}

// heldErrLocked is the refusal of a change while held.
func (m *Manager) heldErrLocked() error {
	return m.enforcementErr("the network rules are held: %s; nothing that changes them is done until every shed can be read", m.held)
}

// Upsert sets a shed's entry (all of it, ports included) and applies. An
// open shed's entry is its address binding only (no ports); it is applied
// like any other, unchanged or not (a start never takes an earlier apply on
// trust). Refused while held. An open shed whose TAP, MAC or address cannot
// be rendered is refused and left out of the state, so it cannot stop the
// guarded sheds' rules from applying.
func (m *Manager) Upsert(ctx context.Context, s Shed) error {
	if !s.Profile.Guarded() {
		return m.upsertOpen(ctx, s)
	}
	m.mu.Lock()
	if m.held != "" {
		defer m.mu.Unlock()
		return m.heldErrLocked()
	}
	s.P9Ports = slices.Clone(s.P9Ports)
	delete(m.open, s.Name)
	m.sheds[s.Name] = s
	m.mu.Unlock()
	m.notify()
	return m.apply(ctx)
}

// upsertOpen is Upsert of an open shed.
func (m *Manager) upsertOpen(ctx context.Context, s Shed) error {
	s.P9Ports = nil
	if _, err := checkShed(s); err != nil {
		return m.enforcementErr("%v", err)
	}
	m.mu.Lock()
	if m.held != "" {
		defer m.mu.Unlock()
		return m.heldErrLocked()
	}
	delete(m.sheds, s.Name)
	m.open[s.Name] = s
	m.mu.Unlock()
	m.notify()
	return m.apply(ctx)
}

// Remove drops a shed's entry and applies. Removing a shed that has none
// changes nothing and runs nothing; removing a guarded one is refused while
// held. An open shed's entry is dropped while held without an apply (the
// hold's end renders the complete state), and without nft (no binding can
// be in place).
func (m *Manager) Remove(ctx context.Context, name string) error {
	m.mu.Lock()
	_, guarded := m.sheds[name]
	_, open := m.open[name]
	if !guarded && !open {
		m.mu.Unlock()
		return nil
	}
	if guarded && m.held != "" {
		defer m.mu.Unlock()
		return m.heldErrLocked()
	}
	delete(m.sheds, name)
	delete(m.open, name)
	if !guarded && m.held != "" {
		m.mu.Unlock()
		return nil
	}
	m.mu.Unlock()
	m.notify()
	if !guarded && !m.available() {
		m.mu.Lock()
		m.pending = m.neededLocked()
		m.mu.Unlock()
		return nil
	}
	return m.apply(ctx)
}

// SetP9Ports sets a guarded shed's 9P server ports and applies when they
// changed. A shed that is not guarded is ignored; a change of a guarded one is
// refused while held.
func (m *Manager) SetP9Ports(ctx context.Context, name string, ports []uint16) error {
	m.mu.Lock()
	s, ok := m.sheds[name]
	if !ok {
		m.mu.Unlock()
		return nil
	}
	next := slices.Clone(ports)
	slices.Sort(next)
	cur := slices.Clone(s.P9Ports)
	slices.Sort(cur)
	if slices.Equal(cur, next) {
		m.mu.Unlock()
		return nil
	}
	if m.held != "" {
		defer m.mu.Unlock()
		return m.heldErrLocked()
	}
	s.P9Ports = next
	m.sheds[name] = s
	m.mu.Unlock()
	return m.apply(ctx)
}

// setState replaces the desired state with sheds: the guarded ones, and the
// open ones whose binding can be rendered (one that cannot is left out, so
// it gets no binding and cannot stop the rest from applying).
func (m *Manager) setStateLocked(sheds []Shed) {
	m.sheds = map[string]Shed{}
	m.open = map[string]Shed{}
	for _, s := range sheds {
		if s.Profile.Guarded() {
			s.P9Ports = slices.Clone(s.P9Ports)
			m.sheds[s.Name] = s
			continue
		}
		if _, err := checkShed(s); err != nil {
			continue
		}
		s.P9Ports = nil
		m.open[s.Name] = s
	}
}

// Rebuild replaces the whole desired state with sheds (an open one's entry is
// its address binding), which must be every shed of the server, ends a hold, and brings
// the kernel in line: when the tables are needed they are applied; when they
// are not, stale tables of this server are deleted. With nft missing and
// nothing needed it runs nothing and succeeds.
func (m *Manager) Rebuild(ctx context.Context, sheds []Shed) error {
	m.acquire()
	defer m.release()
	m.mu.Lock()
	m.setStateLocked(sheds)
	m.held, m.heldTAPs, m.fenceTAPs = "", nil, nil
	m.mu.Unlock()
	m.notify()
	return m.rebuildHeld(ctx, perCall(applyTimeout))
}

// rebuildHeld brings the kernel in line with the desired state, its nft
// calls bounded by b; the caller holds the apply slot.
func (m *Manager) rebuildHeld(ctx context.Context, b budget) error {
	m.mu.Lock()
	needed := m.neededLocked()
	m.mu.Unlock()
	if needed {
		return m.applyHeld(ctx, b)
	}
	if !m.available() {
		m.setApplied(false, nil)
		return nil
	}
	present, err := m.anyPresent(ctx, b)
	if err != nil {
		// Stale tables may be there: the watch retries the teardown.
		m.setApplied(true, nil)
		return err
	}
	if !present {
		m.setApplied(false, nil)
		return nil
	}
	return m.teardownHeld(ctx, b)
}

// EndHold is the table watch's Rebuild of a held Manager: sheds (every shed
// of the server) become the desired state and are applied, and the hold ends
// only once the applied tables have been listed and verified. The whole
// recovery (waiting for the apply slot, the apply and the listing) has one
// deadline, limit from now (the watch's repair limit, not an ordinary
// apply's). The Manager stays held throughout, so no guarded change is
// admitted (Upsert and the rest are refused) while the recovery runs. When
// the apply fails or runs out of time, or its listing cannot be made or
// does not hold what was applied (a table lost meanwhile included), the
// recovery has failed: the Manager stays held (with no reference, so the
// next check cannot vouch for anything) and every TAP it would set down on
// a change (HeldTAPs, now including the complete state's guarded TAPs) is
// the caller's to set down; the next tick retries.
func (m *Manager) EndHold(ctx context.Context, sheds []Shed, limit time.Duration) error {
	b := within(limit)
	sctx, cancel := b.ctx(ctx)
	ok := m.acquireBy(sctx)
	cancel()
	if !ok {
		return m.enforcementErr("an apply of tables %s has run for more than %s", m.TableName(), limit)
	}
	defer m.release()
	m.mu.Lock()
	reason := m.held
	if reason == "" {
		reason = "the rules could not be rebuilt"
	}
	m.setStateLocked(sheds)
	m.mu.Unlock()
	err := m.rebuildHeld(ctx, b)
	m.mu.Lock()
	if err == nil && m.neededLocked() && m.ref == nil {
		// Applied, but the listing could not be made in time: nothing
		// vouches for the tables, so the recovery has not happened.
		err = m.enforcementErr("tables %s were applied but could not be listed and verified within %s", m.TableName(), limit)
	}
	if err == nil {
		m.held, m.heldTAPs, m.fenceTAPs = "", nil, nil
	} else {
		m.held = reason
		taps := slices.Clone(m.heldTAPs)
		for _, s := range m.sheds {
			taps = append(taps, s.TAP)
		}
		m.heldTAPs = unionSorted(taps, nil)
		m.ref = nil
	}
	m.mu.Unlock()
	m.notify()
	return err
}

// HoldResult is what Hold found and did.
type HoldResult struct {
	// TablesKept: this server's tables, both or the one that was present,
	// were kept as they are.
	TablesKept bool
	// Applied: neither table was present, and the readable guarded sheds'
	// rules were applied.
	Applied bool
	// Unverified are the TAPs of readable guarded sheds whose rules the
	// kept tables do not all hold (an element, a set, a chain or a rule
	// missing or not the current one): their policy cannot be verified, so
	// the caller sets them down until a complete Rebuild.
	Unverified []string
	// FenceTAPs are the TAPs the kept tables fence (FenceTAPs).
	FenceTAPs []string
}

// FenceTAPs are the TAPs this server's kept tables fenced when the hold
// began (every TAP in their sets: guarded, closed and gated, and the
// address bindings), whatever the readable records say: a shed whose
// record cannot be read is among them. They are in HeldTAPs too, so a
// change to the held tables sets them down with the readable ones; the
// caller sets down at once those no readable record explains while it
// cannot tell which VMs are its own. Empty when not held or no table was
// kept.
func (m *Manager) FenceTAPs() []string {
	m.mu.Lock()
	defer m.mu.Unlock()
	return slices.Clone(m.fenceTAPs)
}

// fenceTAPs reads the TAPs out of the bridge table of a listing.
func fenceTAPs(ref reference, table string) []string {
	b, ok := parseTable(ref.bridge, "bridge", table)
	if !ok {
		return nil
	}
	var taps []string
	for _, name := range []string{"guarded_ports", "closed_ports", "gated_ports", "addr4"} {
		set := b.sets[name]
		if set == nil {
			continue
		}
		for _, e := range set.elems {
			first, _, _ := strings.Cut(e, " . ")
			if tap := strings.Trim(strings.TrimSpace(first), `"`); tap != "" {
				taps = append(taps, tap)
			}
		}
	}
	return unionSorted(taps, nil)
}

// Hold makes the Manager held for reason: the server could not list its
// sheds, read one's metadata, or account for one of its VM processes, so
// sheds (the readable ones) are not the whole state. Nothing is rendered
// from it while either of this server's tables is present: what is there is
// kept as it is, and its listing becomes the reference the watch compares
// with (a table absent then must stay absent); each readable guarded shed
// whose rules the kept tables do not all hold (verifyKeptShed; every one,
// when a table is gone) is reported Unverified. Only when neither table is
// present (both can be lost only while the server was down) are the
// readable guarded sheds' rules applied, which loses nothing. The TAPs set
// down when the held tables change (HeldTAPs) are the readable guarded
// sheds'. Upsert, Remove and SetP9Ports of a guarded shed are refused until
// a complete Rebuild or EndHold.
//
// An error means the kernel's state could not be read or the readable rules
// could not be applied; the Manager is held all the same.
func (m *Manager) Hold(ctx context.Context, sheds []Shed, reason string) (HoldResult, error) {
	if reason == "" {
		reason = "the sheds could not all be read"
	}
	m.acquire()
	defer m.release()
	m.mu.Lock()
	m.setStateLocked(sheds)
	m.held = reason
	m.ref = nil
	m.fenceTAPs = nil
	m.pending = false
	needed := m.neededLocked()
	var readableTAPs []string
	for _, s := range m.sheds {
		readableTAPs = append(readableTAPs, s.TAP)
	}
	m.heldTAPs = unionSorted(readableTAPs, nil)
	m.mu.Unlock()
	m.notify()

	var res HoldResult
	if !m.available() {
		if needed {
			return res, m.enforcementErr("%s", m.unavailableWhy())
		}
		return res, nil
	}
	lctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), applyTimeout)
	ref, _, err := m.list(lctx)
	cancel()
	if err != nil {
		return res, err
	}
	if ref.bridge != "" || ref.inet != "" {
		// One table or both survived: keep what is there (rendering the
		// readable sheds would replace both tables, losing the rules of
		// the unreadable ones). A shed is verified only when both tables
		// hold its rules, so with one table gone every readable guarded
		// shed is Unverified.
		//
		// Except the sets whose elements only grant access: host_allow,
		// its bridge copy for closed sheds (closed_host_allow) and allow4
		// are set to exactly what is true now (the 9P listeners registered
		// now, none after a restart, and the configured allow_cidrs). A
		// kept host_allow could still allow a port whose listener went with
		// the old process, and that the kernel may give another shed's 9P
		// listener; removing an element only takes access away, which is
		// always safe while held.
		//
		// The TAPs the kept tables fence are recorded first, from the
		// listing as found: a reset or a listing after it that fails still
		// leaves them held (the caller's fallback when it cannot tell which
		// VMs are its own).
		res.FenceTAPs = fenceTAPs(ref, m.TableName())
		m.mu.Lock()
		m.fenceTAPs = res.FenceTAPs
		m.heldTAPs = unionSorted(m.heldTAPs, res.FenceTAPs)
		m.mu.Unlock()
		lctx, cancel = context.WithTimeout(context.WithoutCancel(ctx), applyTimeout)
		ref, err = m.resetGrantingSets(lctx, ref, sheds)
		cancel()
		if err != nil {
			return res, err
		}
		m.mu.Lock()
		m.ref = &ref
		m.mu.Unlock()
		res.TablesKept = true
		for _, s := range sheds {
			if !s.Profile.Guarded() {
				continue
			}
			if verifyKeptShed(m.config(), s, ref) != "" {
				res.Unverified = append(res.Unverified, s.TAP)
			}
		}
		sort.Strings(res.Unverified)
		return res, nil
	}
	if !needed {
		return res, nil
	}
	if err := m.applyHeld(ctx, perCall(applyTimeout)); err != nil {
		return res, err
	}
	m.mu.Lock()
	verified := m.ref != nil
	m.mu.Unlock()
	if !verified {
		// The rules went in but could not be listed and verified: the
		// guarded TAPs are not raised on that.
		return res, m.enforcementErr("tables %s were applied for the readable sheds but could not be listed and verified afterwards", m.TableName())
	}
	res.Applied = true
	return res, nil
}

// Reapply re-renders and applies the current desired state, or retries a
// teardown that failed. It does nothing when the tables are not needed and
// nothing is pending, and is refused while held.
func (m *Manager) Reapply(ctx context.Context) error {
	m.acquire()
	defer m.release()
	m.mu.Lock()
	held, needed, pending := m.held, m.neededLocked(), m.pending
	if held != "" {
		defer m.mu.Unlock()
		return m.heldErrLocked()
	}
	m.mu.Unlock()
	if !needed && !pending {
		return nil
	}
	return m.applyHeld(ctx, perCall(applyTimeout))
}

// ErrHeldTablesChanged is Check's error when this server's tables changed
// (or went) while the Manager is held: the caller sets HeldTAPs down.
var ErrHeldTablesChanged = errors.New("the network-policy tables changed while the rules are held")

// Check is one run of the table watch. It compares both tables with the
// listing recorded after the last successful apply and reapplies on any
// difference (a missing table, a flushed chain or set, a removed element),
// or when an earlier apply failed. limit bounds the check (waiting for the
// apply slot and listing both tables) and, separately, the reapply; an apply
// that holds the slot longer is not waited for. repaired says what was
// repaired ("" when nothing was). An error means the desired tables could
// not be confirmed: the caller sets the guarded TAPs down.
//
// While held nothing is reapplied: a difference from the kept (or applied)
// tables is ErrHeldTablesChanged, and the caller sets HeldTAPs down.
func (m *Manager) Check(ctx context.Context, limit time.Duration) (repaired string, err error) {
	m.mu.Lock()
	held, pending, needed, ref, bound := m.held, m.pending, m.neededLocked(), m.ref, m.bound
	heldTAPs := len(m.heldTAPs) > 0
	m.mu.Unlock()
	if held != "" && ref == nil {
		return "", m.lost(m.heldUnverified(heldTAPs))
	}
	if held == "" && !pending && !needed {
		return "", nil
	}
	if held == "" && m.bindingsOnly() && !m.available() {
		if !bound {
			// Only open sheds' bindings are wanted, none was ever in
			// force, and none can be applied (no nft, or the table name
			// is not this server's): nothing to repair and nothing to set
			// down; those sheds are served no host directory
			// (VerifyOpenBinding), and the server's start and doctor say
			// why.
			return "", nil
		}
		// A binding was in force and can no longer be checked: an error
		// on every tick (the caller closes the open sheds' host
		// directories each time; it need not log each one).
		return "", m.lost(m.setFailed(fmt.Errorf("%w: %w: %s", config.ErrNetworkEnforcementUnavailableSentinel, ErrBindingsUnverifiable, m.bindingUnavailableWhy())))
	}
	if why := m.Unclaimed(); why != "" {
		// The tables may be another server's: not listed, not repaired.
		return "", m.lost(m.enforcementErr("%s", why))
	}
	cctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), limit)
	defer cancel()
	if !m.acquireBy(cctx) {
		return "", m.lost(m.enforcementErr("an apply of tables %s has run for more than %s", m.TableName(), limit))
	}
	defer m.release()
	// A failure found under the slot is numbered before the slot is given
	// up, so no verification can come between it and its number.
	defer func() { _ = m.lost(err) }()
	// Read again under the slot: an apply may have finished meanwhile.
	m.mu.Lock()
	held, pending, needed, ref = m.held, m.pending, m.neededLocked(), m.ref
	m.mu.Unlock()
	switch {
	case held != "":
		if ref == nil {
			return "", m.heldUnverified(heldTAPs)
		}
		got, _, err := m.list(cctx)
		if err != nil {
			return "", err
		}
		if what := ref.changed(got, m.TableName()); what != "" {
			return "", fmt.Errorf("%w: %s", ErrHeldTablesChanged, what)
		}
		return "", nil
	case pending:
		repaired = "an earlier apply failed"
	case !needed:
		return "", nil
	case ref == nil:
		repaired = "no listing was recorded after the last apply"
	default:
		got, _, err := m.list(cctx)
		if err != nil {
			return "", err
		}
		repaired = ref.differs(got, m.TableName())
		if repaired == "" {
			return "", nil
		}
	}
	if err := m.applyHeld(ctx, perCall(limit)); err != nil {
		return repaired, err
	}
	m.mu.Lock()
	recorded := m.ref != nil || !m.neededLocked()
	m.mu.Unlock()
	if !recorded {
		return repaired, m.enforcementErr("tables %s were reapplied but could not be listed afterwards", m.TableName())
	}
	return repaired, nil
}

// heldUnverified is Check's answer while held with no reference: nothing to
// compare the kernel with, so when there are TAPs to protect (HeldTAPs)
// their policy cannot be verified and the caller sets them down.
func (m *Manager) heldUnverified(anyTAPs bool) error {
	if !anyTAPs {
		return nil
	}
	return fmt.Errorf("%w: tables %s could not be verified when the rules were held", ErrHeldTablesChanged, m.TableName())
}

// missing names the table r lacks.
func (r reference) missing(table string) string {
	switch {
	case r.bridge == "" && r.inet == "":
		return fmt.Sprintf("tables bridge and inet %s are missing", table)
	case r.bridge == "":
		return fmt.Sprintf("table bridge %s is missing", table)
	case r.inet == "":
		return fmt.Sprintf("table inet %s is missing", table)
	}
	return ""
}

// changed says how got differs from a held reference ("" when it does
// not). Unlike differs, a table absent from the reference may stay absent
// (one table survived the server's start); anything else is a change.
func (r *reference) changed(got reference, table string) string {
	for _, f := range []struct{ family, want, got string }{{"bridge", r.bridge, got.bridge}, {"inet", r.inet, got.inet}} {
		switch {
		case f.want == f.got:
		case f.got == "":
			return fmt.Sprintf("table %s %s is missing", f.family, table)
		case f.want == "":
			return fmt.Sprintf("table %s %s appeared", f.family, table)
		default:
			return fmt.Sprintf("table %s %s differs from what was kept", f.family, table)
		}
	}
	return ""
}

// differs says how got differs from the reference ("" when it does not).
func (r *reference) differs(got reference, table string) string {
	switch {
	case got.bridge == "":
		return fmt.Sprintf("table bridge %s is missing", table)
	case got.inet == "":
		return fmt.Sprintf("table inet %s is missing", table)
	case got.bridge != r.bridge:
		return fmt.Sprintf("table bridge %s differs from what was applied", table)
	case got.inet != r.inet:
		return fmt.Sprintf("table inet %s differs from what was applied", table)
	}
	return ""
}

// bindingsOnly is bindingsOnlyLocked under the state lock.
func (m *Manager) bindingsOnly() bool {
	m.mu.Lock()
	defer m.mu.Unlock()
	return m.bindingsOnlyLocked()
}

// Pending reports whether the last apply or teardown failed, so the kernel
// may not hold the desired state even when both tables exist.
func (m *Manager) Pending() bool {
	m.mu.Lock()
	defer m.mu.Unlock()
	return m.pending
}

// Verified reports whether the kernel's tables were listed and verified
// after the last apply and nothing is pending: the guarded TAPs may be up.
func (m *Manager) Verified() bool {
	m.mu.Lock()
	defer m.mu.Unlock()
	return m.ref != nil && !m.pending
}

// Present reports whether both of this server's tables exist.
func (m *Manager) Present(ctx context.Context) (bool, error) {
	m.acquire()
	defer m.release()
	lctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), applyTimeout)
	defer cancel()
	_, both, err := m.list(lctx)
	return both, err
}

// Teardown deletes this server's two tables, and no other. A missing table,
// or a missing nft binary, is success.
func (m *Manager) Teardown(ctx context.Context) error {
	m.acquire()
	defer m.release()
	if !m.available() {
		return nil
	}
	return m.teardownHeld(ctx, perCall(applyTimeout))
}

func (m *Manager) acquire() { m.applySem <- struct{}{} }

func (m *Manager) release() { <-m.applySem }

// acquireBy takes the apply slot unless ctx ends first.
func (m *Manager) acquireBy(ctx context.Context) bool {
	select {
	case m.applySem <- struct{}{}:
		return true
	case <-ctx.Done():
		return false
	}
}

func (m *Manager) available() bool {
	if m.Unclaimed() != "" {
		return false
	}
	if a, ok := m.runner.(availability); ok {
		return a.Available()
	}
	return true
}

func (m *Manager) enforcementErr(format string, args ...any) error {
	return fmt.Errorf("%w: %s", config.ErrNetworkEnforcementUnavailableSentinel, fmt.Sprintf(format, args...))
}

// apply takes the apply slot and brings the kernel to the latest desired
// state (ordinary path).
func (m *Manager) apply(ctx context.Context) error {
	m.acquire()
	defer m.release()
	return m.applyHeld(ctx, perCall(applyTimeout))
}

// setApplied records the outcome of an apply or teardown.
func (m *Manager) setApplied(pending bool, ref *reference) {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.pending = pending
	m.ref = ref
	if !pending {
		m.failure = ""
	}
}

// setFailed records an apply or teardown that failed with err, and returns
// err.
func (m *Manager) setFailed(err error) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.pending = true
	m.ref = nil
	m.failure = err.Error()
	return err
}

// applyHeld renders the latest desired state and applies it, or deletes the
// tables when nothing needs them; the caller holds the apply slot. b bounds
// the nft run and the listing recorded after it. A
// listing that fails leaves no reference (the watch reapplies), and does not
// fail the apply. A listing that lacks part of what was just applied (a
// reload that changed the tables between the apply and the listing) is not
// recorded as the reference: the apply fails and stays pending, so the
// watch reapplies.
func (m *Manager) applyHeld(ctx context.Context, b budget) error {
	m.mu.Lock()
	needed := m.neededLocked()
	bindingsOnly := m.bindingsOnlyLocked()
	sheds := make([]Shed, 0, len(m.sheds)+len(m.open))
	for _, s := range m.sheds {
		sheds = append(sheds, s)
	}
	for _, s := range m.open {
		sheds = append(sheds, s)
	}
	m.mu.Unlock()
	if !needed {
		// No shed and an open default: the tables go (when nft is there to
		// have installed them at all).
		if !m.available() {
			m.setApplied(false, nil)
			return nil
		}
		return m.teardownHeld(ctx, b)
	}
	if !m.available() {
		if bindingsOnly {
			return m.setFailed(m.enforcementErr("%s", m.bindingUnavailableWhy()))
		}
		return m.setFailed(m.enforcementErr("%s", m.unavailableWhy()))
	}
	cfg := m.config()
	script, err := Render(cfg, sheds)
	if err != nil {
		return m.setFailed(m.enforcementErr("%v", err))
	}
	actx, cancel := b.ctx(ctx)
	out, err := m.runner.Run(actx, script, "-f", "-")
	cancel()
	if err != nil {
		return m.setFailed(m.enforcementErr("nft -f: %v: %s", err, strings.TrimSpace(string(out))))
	}
	lctx, cancel := b.ctx(ctx)
	ref, both, lerr := m.list(lctx)
	cancel()
	if lerr != nil {
		// The kernel's state is unknown: no reference, and the watch
		// reapplies (and cuts off what it cannot verify).
		m.setApplied(false, nil)
		return nil
	}
	if !both {
		return m.setFailed(m.enforcementErr("tables %s went right after they were applied (%s)", m.TableName(), ref.missing(m.TableName())))
	}
	if what := verifyApplied(script, ref, m.TableName()); what != "" {
		return m.setFailed(m.enforcementErr("tables %s changed right after they were applied (%s)", m.TableName(), what))
	}
	m.mu.Lock()
	m.refCfg = cfg
	m.bound = m.bound || anyOpen(sheds)
	m.mu.Unlock()
	m.setApplied(false, &ref)
	return nil
}

// anyOpen reports whether sheds holds an open shed.
func anyOpen(sheds []Shed) bool {
	for _, s := range sheds {
		if !s.Profile.Guarded() {
			return true
		}
	}
	return false
}

func (m *Manager) teardownHeld(ctx context.Context, b budget) error {
	ctx, cancel := b.ctx(ctx)
	defer cancel()
	if out, err := m.runner.Run(ctx, RenderTeardown(m.cfg.ServerName), "-f", "-"); err != nil && !isNotFound(err) {
		return m.setFailed(m.enforcementErr("nft teardown: %v: %s", err, strings.TrimSpace(string(out))))
	}
	m.mu.Lock()
	m.bound = false
	m.mu.Unlock()
	m.setApplied(false, nil)
	return nil
}

func (m *Manager) anyPresent(ctx context.Context, b budget) (bool, error) {
	lctx, cancel := b.ctx(ctx)
	defer cancel()
	ref, _, err := m.list(lctx)
	if err != nil {
		return false, err
	}
	return ref.bridge != "" || ref.inet != "", nil
}

// list reads both tables' stateless listings (a missing table is ""); both
// is true when both exist. The stateless text listing (`nft -s list table`)
// is compared byte for byte: it carries every set element, chain and rule
// but no counters and no handles, so it changes exactly when the content
// does, and needs no parsing (a JSON listing carries handles and nft's own
// metadata, which would have to be stripped first).
func (m *Manager) list(ctx context.Context) (ref reference, both bool, err error) {
	for _, family := range []string{"bridge", "inet"} {
		out, ok, err := m.listTable(ctx, family)
		if err != nil {
			return reference{}, false, err
		}
		if !ok {
			continue
		}
		if family == "bridge" {
			ref.bridge = out
		} else {
			ref.inet = out
		}
	}
	return ref, ref.bridge != "" && ref.inet != "", nil
}

// listTable lists one table; ok is false when nft says it does not exist
// (isAbsent). Any other failure, an nft that cannot run at all, or one that
// does not answer before ctx ends, is an error carrying nft's diagnostic.
func (m *Manager) listTable(ctx context.Context, family string) (string, bool, error) {
	out, err := m.runner.Run(ctx, "", "-s", "list", "table", family, m.TableName())
	if ctx.Err() != nil {
		return "", false, m.enforcementErr("nft list table %s %s: no answer in time: %v", family, m.TableName(), ctx.Err())
	}
	if err == nil {
		text := string(out)
		if strings.TrimSpace(text) == "" {
			// An nft that printed nothing for a table that exists still
			// differs from any recorded listing.
			text = "\n"
		}
		return text, true, nil
	}
	if isAbsent(out, err) {
		return "", false, nil
	}
	return "", false, m.enforcementErr("nft list table %s %s: %v: %s", family, m.TableName(), err, strings.TrimSpace(string(out)))
}

// isAbsent reports whether a failed nft list said that the object it was
// asked for does not exist: nft ran, exited non-zero, and its diagnostic is
// ENOENT's ("No such file or directory", or "does not exist"). Any other
// failure (nft that cannot open its netlink socket, lacks the permission,
// or fails another way) is not absence: the kernel's state is unknown.
func isAbsent(out []byte, err error) bool {
	var exited interface{ ExitCode() int }
	if !errors.As(err, &exited) {
		return false
	}
	text := string(out)
	return strings.Contains(text, "No such file or directory") || strings.Contains(text, "does not exist")
}

// resetGrantingSets replaces, in the kept tables, the elements of the sets
// that only grant access: the inet table's host_allow (the readable guarded
// sheds' registered 9P ports) and allow4 (the configured allow_cidrs), and
// the bridge table's closed_host_allow (the readable closed sheds' 9P
// ports), each only when its table has it, in one transaction, and returns
// the listing after it. The listing must hold exactly those elements, or it
// is an error. The caller holds the apply slot.
func (m *Manager) resetGrantingSets(ctx context.Context, ref reference, sheds []Shed) (reference, error) {
	table := m.TableName()
	type setKey struct{ family, name string }
	want := map[setKey][]string{}
	var hostAllow, closedHostAllow []string
	for _, s := range sheds {
		if !s.Profile.Guarded() {
			continue
		}
		ip, err := ipv4(s.IP, "shed "+s.Name+" IP")
		if err != nil {
			return ref, m.enforcementErr("%v", err)
		}
		for _, p := range s.HostPorts() {
			e := fmt.Sprintf("%s . %d", ip, p)
			hostAllow = append(hostAllow, e)
			if s.Profile.Closed() {
				closedHostAllow = append(closedHostAllow, e)
			}
		}
	}
	if kept, ok := parseTable(ref.inet, "inet", table); ok {
		if _, ok := kept.sets["host_allow"]; ok {
			want[setKey{"inet", "host_allow"}] = hostAllow
		}
		if _, ok := kept.sets["allow4"]; ok {
			var nets []*net.IPNet
			for _, c := range m.cfg.AllowCIDRs {
				ip, n, err := net.ParseCIDR(strings.TrimSpace(c))
				if err != nil || ip.To4() == nil {
					return ref, m.enforcementErr("allow_cidrs entry %q is not an IPv4 CIDR", c)
				}
				nets = append(nets, n)
			}
			var elems []string
			for _, n := range uncoveredNets(nets) {
				elems = append(elems, n.String())
			}
			want[setKey{"inet", "allow4"}] = elems
		}
	}
	if kept, ok := parseTable(ref.bridge, "bridge", table); ok {
		if _, ok := kept.sets["closed_host_allow"]; ok {
			want[setKey{"bridge", "closed_host_allow"}] = closedHostAllow
		}
	}
	if len(want) == 0 {
		return ref, nil
	}
	keys := make([]setKey, 0, len(want))
	for k := range want {
		keys = append(keys, k)
	}
	sort.Slice(keys, func(i, j int) bool {
		return keys[i].family+" "+keys[i].name < keys[j].family+" "+keys[j].name
	})
	var script strings.Builder
	for _, k := range keys {
		fmt.Fprintf(&script, "flush set %s %s %s\n", k.family, table, k.name)
		if elems := want[k]; len(elems) > 0 {
			fmt.Fprintf(&script, "add element %s %s %s { %s }\n", k.family, table, k.name, strings.Join(elems, ", "))
		}
	}
	if out, err := m.runner.Run(ctx, script.String(), "-f", "-"); err != nil {
		return ref, m.enforcementErr("resetting the sets that grant access in the kept tables %s: %v: %s", table, err, strings.TrimSpace(string(out)))
	}
	got, _, err := m.list(ctx)
	if err != nil {
		return ref, err
	}
	for _, k := range keys {
		text := got.inet
		if k.family == "bridge" {
			text = got.bridge
		}
		have, ok := parseTable(text, k.family, table)
		if !ok {
			return got, m.enforcementErr("table %s %s went while its sets that grant access were reset", k.family, table)
		}
		gs := have.sets[k.name]
		if gs == nil || !sameElements(k.name == "allow4", want[k], gs.elems) {
			return got, m.enforcementErr("the kept table %s %s: set %s does not hold exactly what it was reset to", k.family, table, k.name)
		}
	}
	return got, nil
}

// sameElements reports whether got holds exactly want's elements (as values;
// an interval set's as the ranges they cover).
func sameElements(interval bool, want, got []string) bool {
	if interval {
		for _, e := range want {
			if !coveredBy(e, got) {
				return false
			}
		}
		for _, e := range got {
			if !coveredBy(e, want) {
				return false
			}
		}
		return true
	}
	norm := func(elems []string) []string {
		out := make([]string, 0, len(elems))
		for _, e := range elems {
			out = append(out, normElement(e))
		}
		slices.Sort(out)
		return slices.Compact(out)
	}
	return slices.Equal(norm(want), norm(got))
}

// unionSorted is the sorted union of a and b, without duplicates.
func unionSorted(a, b []string) []string {
	out := slices.Concat(a, b)
	slices.Sort(out)
	return slices.Compact(out)
}

func isNotFound(err error) bool {
	return errors.Is(err, exec.ErrNotFound)
}

// BindingProbe is what ProbeBindings found on this host: whether nft is
// installed, whether this server's bridge table is applied, the TAPs of the
// open sheds it binds, and what of the binding the live tables lack.
type BindingProbe struct {
	// NFT: the nft binary is installed.
	NFT bool
	// Present: this server's bridge table exists.
	Present bool
	// OpenTAPs are the TAPs in the bridge table's open_ports set (none when
	// it has no open shed).
	OpenTAPs []string
	// Problem says what of the binding the live tables lack ("" when they
	// hold it all): see bindingProblem.
	Problem string
	// Err is why a table could not be listed (nft ran and failed another
	// way than absence: not root, say); nil otherwise.
	Err error
}

// ProbeBindings lists this server's tables through runner (nil: nft on PATH)
// and reports whether open sheds' addresses are bound (shed-server doctor):
// the rules every binding needs, as this server renders them for cfg (its
// name, bridge, gateway, allowed ranges and gate ports; the gate's user and
// resolvers are not needed), and each of open (the open sheds that should
// be bound: the running ones) in them. It changes nothing.
func ProbeBindings(ctx context.Context, runner Runner, cfg Config, open []Shed) BindingProbe {
	if runner == nil {
		runner = ExecRunner{}
	}
	if a, ok := runner.(availability); ok && !a.Available() {
		return BindingProbe{}
	}
	m := NewManager(cfg, runner, Open)
	table := m.TableName()
	lctx, cancel := context.WithTimeout(ctx, applyTimeout)
	defer cancel()
	out, present, err := m.listTable(lctx, "bridge")
	res := BindingProbe{NFT: true, Present: present, Err: err}
	if err != nil || !present {
		return res
	}
	b, ok := parseTable(out, "bridge", table)
	if !ok {
		res.Problem = fmt.Sprintf("table bridge %s could not be read from nft's listing", table)
		return res
	}
	if set := b.sets["open_ports"]; set != nil {
		for _, e := range set.elems {
			res.OpenTAPs = append(res.OpenTAPs, strings.Trim(strings.TrimSpace(e), `"`))
		}
	}
	iout, ipresent, ierr := m.listTable(lctx, "inet")
	if ierr != nil {
		res.Err = ierr
		return res
	}
	if !ipresent {
		res.Problem = fmt.Sprintf("table inet %s is missing", table)
		return res
	}
	res.Problem = bindingProblem(cfg, reference{bridge: out, inet: iout}, open)
	return res
}

// bindingChains are the chains of each table that hold the open sheds'
// address binding, the hooks that reach them and the rules around them
// whose order matters to it: bridge prerouting (the VLAN drop and the
// address checks, on the configured bridge), the open TAPs' own chains,
// postrouting and to_open (where an open shed's traffic may go); inet input
// and forward (the TAP drops and the drops of the sheds' addresses from
// any other interface, before every accept).
var bindingChains = map[string][]string{
	"bridge": {"pre", "from_open", "verify_open_arp", "verify_open_ip", "post", "to_open"},
	"inet":   {"input", "forward"},
}

// bindingSets are the sets whose elements bindingProblem checks: each
// expected open shed's TAP, MAC and address in every one that holds them.
var bindingSets = map[string][]string{
	"bridge": {"open_ports", "open_ip4", "open_macs", "open_port_mac", "open_addr4"},
	"inet":   {"open_ports", "open4"},
}

// bindingProblem is ProbeBindings' check of the listed tables (ref): the
// binding's chains (bindingChains) as a current rule set for cfg renders
// them, every rule in order and every hook (sameRules, as a kept table is
// verified), with the closed, gated and open parts rendered when the live
// tables have them or an open shed is expected; and each of open in every
// open set (bindingSets). "" when they hold it all.
func bindingProblem(cfg Config, ref reference, open []Shed) string {
	table := TableName(cfg.ServerName)
	if what := ref.missing(table); what != "" {
		return what
	}
	force := ruleKinds{open: len(open) > 0}
	b, _ := parseTable(ref.bridge, "bridge", table)
	i, _ := parseTable(ref.inet, "inet", table)
	force.closed = b.sets["closed_ip4"] != nil || i.sets["closed4"] != nil
	force.gated = b.sets["gated_ports"] != nil || i.sets["gated4"] != nil
	force.open = force.open || b.sets["open_ports"] != nil || i.sets["open_ports"] != nil
	for _, s := range open {
		if _, err := checkShed(s); err != nil {
			return err.Error()
		}
	}
	script, err := render(cfg, open, force)
	if err != nil {
		return fmt.Sprintf("the rules cannot be rendered for this configuration: %v", err)
	}
	for _, f := range []struct {
		family string
		got    tableContents
	}{{"bridge", b}, {"inet", i}} {
		full, _ := parseTable(script, f.family, table)
		want := tableContents{sets: map[string]*setContents{}, chains: map[string][]string{}, hooks: map[string]string{}, family: f.family}
		for _, name := range bindingSets[f.family] {
			if set, ok := full.sets[name]; ok {
				want.sets[name] = set
			}
		}
		for _, name := range bindingChains[f.family] {
			if rules, ok := full.chains[name]; ok {
				want.chains[name] = rules
				want.hooks[name] = full.hooks[name]
			}
		}
		if what := want.lacks(f.got, sameRules); what != "" {
			return fmt.Sprintf("table %s %s: %s", f.family, table, what)
		}
	}
	return ""
}
