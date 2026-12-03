package netpolicy

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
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

// SlowCheckLimit bounds the slow watch's check and reapply (no closed shed):
// the ordinary apply's limit.
const SlowCheckLimit = applyTimeout

// FastCheckLimit bounds the fast watch's check (waiting for the apply slot
// and listing both tables) and, separately, its reapply: when a closed
// shed's table is missing or changed, the repair, or the cut-off, comes
// within seconds.
const FastCheckLimit = 2 * time.Second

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
	// pending is set when the last apply or teardown failed: the kernel may
	// hold an older rule set than the desired state (or tables that should
	// be gone).
	pending bool
	// ref is the listing recorded after the last successful apply, or nil
	// when there is none to compare with.
	ref *reference
	// held is why the desired state is not known ("" when it is).
	held string
	// heldTAPs are the TAPs set down when the tables change while held: the
	// kernel's addr4 TAPs at hold time and the readable guarded sheds'.
	heldTAPs []string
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
	return &Manager{cfg: cfg, runner: runner, defaultProfile: defaultProfile, sheds: map[string]Shed{}, applySem: make(chan struct{}, 1)}
}

// TableName is the name of this server's two tables.
func (m *Manager) TableName() string { return TableName(m.cfg.ServerName) }

// Needed reports whether this server needs its tables: a guarded shed exists,
// or the default profile is not open.
func (m *Manager) Needed() bool {
	m.mu.Lock()
	defer m.mu.Unlock()
	return m.neededLocked()
}

func (m *Manager) neededLocked() bool {
	return len(m.sheds) > 0 || m.defaultProfile.Guarded()
}

// FastWatch reports whether the table watch should run every second: a
// closed shed (none, or a stored gated one) is in the desired state, or the
// Manager is held (an unreadable shed may be one).
func (m *Manager) FastWatch() bool {
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.held != "" {
		return true
	}
	for _, s := range m.sheds {
		if s.Profile.Closed() {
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

// Upsert sets a shed's entry (all of it, ports included) and applies. An open
// shed is removed instead. Refused while held.
func (m *Manager) Upsert(ctx context.Context, s Shed) error {
	if !s.Profile.Guarded() {
		return m.Remove(ctx, s.Name)
	}
	m.mu.Lock()
	if m.held != "" {
		defer m.mu.Unlock()
		return m.heldErrLocked()
	}
	s.P9Ports = slices.Clone(s.P9Ports)
	m.sheds[s.Name] = s
	m.mu.Unlock()
	return m.apply(ctx)
}

// Remove drops a shed's entry and applies. Removing a shed that is not guarded
// changes nothing and runs nothing; removing a guarded one is refused while
// held.
func (m *Manager) Remove(ctx context.Context, name string) error {
	m.mu.Lock()
	if _, ok := m.sheds[name]; !ok {
		m.mu.Unlock()
		return nil
	}
	if m.held != "" {
		defer m.mu.Unlock()
		return m.heldErrLocked()
	}
	delete(m.sheds, name)
	m.mu.Unlock()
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

// setState replaces the desired state with the guarded sheds of sheds.
func (m *Manager) setStateLocked(sheds []Shed) {
	m.sheds = map[string]Shed{}
	for _, s := range sheds {
		if s.Profile.Guarded() {
			s.P9Ports = slices.Clone(s.P9Ports)
			m.sheds[s.Name] = s
		}
	}
}

// Rebuild replaces the whole desired state with sheds (open ones are
// ignored), which must be every shed of the server, ends a hold, and brings
// the kernel in line: when the tables are needed they are applied; when they
// are not, stale tables of this server are deleted. With nft missing and
// nothing needed it runs nothing and succeeds.
func (m *Manager) Rebuild(ctx context.Context, sheds []Shed) error {
	m.acquire()
	defer m.release()
	m.mu.Lock()
	m.setStateLocked(sheds)
	m.held, m.heldTAPs = "", nil
	needed := m.neededLocked()
	m.mu.Unlock()
	if needed {
		return m.applyHeld(ctx, applyTimeout)
	}
	if !m.available() {
		m.setApplied(false, nil)
		return nil
	}
	present, err := m.anyPresent(ctx)
	if err != nil {
		// Stale tables may be there: the watch retries the teardown.
		m.setApplied(true, nil)
		return err
	}
	if !present {
		m.setApplied(false, nil)
		return nil
	}
	return m.teardownHeld(ctx)
}

// HoldResult is what Hold found and did.
type HoldResult struct {
	// TablesKept: this server's tables, both or the one that was present,
	// were kept as they are.
	TablesKept bool
	// Applied: neither table was present, and the readable guarded sheds'
	// rules were applied.
	Applied bool
	// KernelTAPs are the TAPs in the kernel's bridge addr4 set before
	// anything was done (none when the bridge table was absent).
	KernelTAPs []string
	// Unverified are the TAPs of readable guarded sheds whose rules the
	// kept tables do not all hold (an element, a set or a chain's rules
	// missing): their policy cannot be verified, so the caller sets them
	// down until a complete Rebuild.
	Unverified []string
}

// Hold makes the Manager held for reason: the server could not list its
// sheds or read one's metadata, so sheds (the readable ones) are not the
// whole state. Nothing is rendered from it while either of this server's
// tables is present: what is there is kept as it is, and its listing becomes
// the reference the watch compares with (a table absent then must stay
// absent); each readable guarded shed whose rules the kept tables do not all
// hold (every one, when a table is gone) is reported Unverified. Only when
// neither table is present (both can be lost only while the server was
// down) are the readable guarded sheds' rules applied, which loses nothing.
// Either way the result
// carries the kernel's addr4 TAPs as found, so the caller can set down every
// TAP no readable shed accounts for. Upsert, Remove and SetP9Ports of a
// guarded shed are refused until a complete Rebuild.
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
	m.pending = false
	needed := m.neededLocked()
	var readableTAPs []string
	for _, s := range m.sheds {
		readableTAPs = append(readableTAPs, s.TAP)
	}
	m.heldTAPs = readableTAPs
	m.mu.Unlock()

	var res HoldResult
	if !m.available() {
		if needed {
			return res, m.enforcementErr("nft is not installed; it is needed to enforce non-open network modes")
		}
		return res, nil
	}
	lctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), applyTimeout)
	taps, err := m.kernelTAPs(lctx)
	cancel()
	if err != nil {
		return res, err
	}
	res.KernelTAPs = taps
	m.mu.Lock()
	m.heldTAPs = unionSorted(m.heldTAPs, taps)
	m.mu.Unlock()

	lctx, cancel = context.WithTimeout(context.WithoutCancel(ctx), applyTimeout)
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
		m.mu.Lock()
		m.ref = &ref
		m.mu.Unlock()
		res.TablesKept = true
		for _, s := range sheds {
			if !s.Profile.Guarded() {
				continue
			}
			// The rule set of this shed alone: everything in it must be in
			// the kept tables (which may hold more, for the unreadable
			// sheds).
			script, err := Render(m.cfg, []Shed{s})
			if err != nil || verifyListing(script, ref, m.TableName(), false) != "" {
				res.Unverified = append(res.Unverified, s.TAP)
			}
		}
		sort.Strings(res.Unverified)
		return res, nil
	}
	if !needed {
		return res, nil
	}
	if err := m.applyHeld(ctx, applyTimeout); err != nil {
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
	return m.applyHeld(ctx, applyTimeout)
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
	held, pending, needed, ref := m.held, m.pending, m.neededLocked(), m.ref
	heldTAPs := len(m.heldTAPs) > 0
	m.mu.Unlock()
	if held != "" && ref == nil {
		return "", m.heldUnverified(heldTAPs)
	}
	if held == "" && !pending && !needed {
		return "", nil
	}
	cctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), limit)
	defer cancel()
	if !m.acquireBy(cctx) {
		return "", m.enforcementErr("an apply of tables %s has run for more than %s", m.TableName(), limit)
	}
	defer m.release()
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
	if err := m.applyHeld(ctx, limit); err != nil {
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
// compare the kernel with, so when there are TAPs to protect (a readable
// guarded shed's, or one in the kernel's addr4 set at hold time) their
// policy cannot be verified and the caller sets them down.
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
	return m.teardownHeld(ctx)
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
	return m.applyHeld(ctx, applyTimeout)
}

// setApplied records the outcome of an apply or teardown.
func (m *Manager) setApplied(pending bool, ref *reference) {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.pending = pending
	m.ref = ref
}

// applyHeld renders the latest desired state and applies it, or deletes the
// tables when nothing needs them; the caller holds the apply slot. limit
// bounds the nft run and, separately, the listing recorded after it. A
// listing that fails leaves no reference (the watch reapplies), and does not
// fail the apply. A listing that lacks part of what was just applied (a
// reload that changed the tables between the apply and the listing) is not
// recorded as the reference: the apply fails and stays pending, so the
// watch reapplies.
func (m *Manager) applyHeld(ctx context.Context, limit time.Duration) error {
	m.mu.Lock()
	needed := m.neededLocked()
	sheds := make([]Shed, 0, len(m.sheds))
	for _, s := range m.sheds {
		sheds = append(sheds, s)
	}
	m.mu.Unlock()
	if !needed {
		// Nothing guarded and an open default: the tables go (when nft is
		// there to have installed them at all).
		if !m.available() {
			m.setApplied(false, nil)
			return nil
		}
		return m.teardownHeld(ctx)
	}
	if !m.available() {
		m.setApplied(true, nil)
		return m.enforcementErr("nft is not installed; it is needed to enforce non-open network modes")
	}
	script, err := Render(m.cfg, sheds)
	if err != nil {
		m.setApplied(true, nil)
		return m.enforcementErr("%v", err)
	}
	actx, cancel := context.WithTimeout(context.WithoutCancel(ctx), limit)
	out, err := m.runner.Run(actx, script, "-f", "-")
	cancel()
	if err != nil {
		m.setApplied(true, nil)
		return m.enforcementErr("nft -f: %v: %s", err, strings.TrimSpace(string(out)))
	}
	lctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), limit)
	ref, both, lerr := m.list(lctx)
	cancel()
	if lerr != nil {
		// The kernel's state is unknown: no reference, and the watch
		// reapplies (and cuts off what it cannot verify).
		m.setApplied(false, nil)
		return nil
	}
	if !both {
		m.setApplied(true, nil)
		return m.enforcementErr("tables %s went right after they were applied (%s)", m.TableName(), ref.missing(m.TableName()))
	}
	if what := verifyListing(script, ref, m.TableName(), true); what != "" {
		m.setApplied(true, nil)
		return m.enforcementErr("tables %s changed right after they were applied (%s)", m.TableName(), what)
	}
	m.setApplied(false, &ref)
	return nil
}

func (m *Manager) teardownHeld(ctx context.Context) error {
	ctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), applyTimeout)
	defer cancel()
	if out, err := m.runner.Run(ctx, RenderTeardown(m.cfg.ServerName), "-f", "-"); err != nil && !isNotFound(err) {
		m.setApplied(true, nil)
		return m.enforcementErr("nft teardown: %v: %s", err, strings.TrimSpace(string(out)))
	}
	m.setApplied(false, nil)
	return nil
}

func (m *Manager) anyPresent(ctx context.Context) (bool, error) {
	lctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), applyTimeout)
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

// kernelTAPs returns the TAP of every element of the kernel's bridge addr4
// set (`nft -j list set bridge <table> addr4`), sorted; none when nft says
// the bridge table or the set does not exist (isAbsent). Any other failure is
// an error.
func (m *Manager) kernelTAPs(ctx context.Context) ([]string, error) {
	out, err := m.runner.Run(ctx, "", "-j", "list", "set", "bridge", m.TableName(), "addr4")
	if ctx.Err() != nil {
		return nil, m.enforcementErr("nft list set bridge %s addr4: no answer in time: %v", m.TableName(), ctx.Err())
	}
	if err != nil {
		if isAbsent(out, err) {
			return nil, nil
		}
		return nil, m.enforcementErr("nft list set bridge %s addr4: %v: %s", m.TableName(), err, strings.TrimSpace(string(out)))
	}
	taps, err := ParseAddr4TAPs(out)
	if err != nil {
		return nil, m.enforcementErr("nft list set bridge %s addr4: %v", m.TableName(), err)
	}
	return taps, nil
}

// ParseAddr4TAPs reads the TAP names of an addr4 set from nft's JSON listing
// of it: each element is a concatenation whose first part is the TAP (an
// element with a timeout or a comment wraps it in "elem"/"val").
func ParseAddr4TAPs(data []byte) ([]string, error) {
	var doc struct {
		Nftables []map[string]json.RawMessage `json:"nftables"`
	}
	if err := json.Unmarshal(data, &doc); err != nil {
		return nil, fmt.Errorf("decode: %w", err)
	}
	seen := map[string]bool{}
	var out []string
	for _, obj := range doc.Nftables {
		raw, ok := obj["set"]
		if !ok {
			continue
		}
		var set struct {
			Elem []json.RawMessage `json:"elem"`
		}
		if err := json.Unmarshal(raw, &set); err != nil {
			return nil, fmt.Errorf("decode set: %w", err)
		}
		for _, e := range set.Elem {
			tap, err := elemTAP(e)
			if err != nil {
				return nil, err
			}
			if !seen[tap] {
				seen[tap] = true
				out = append(out, tap)
			}
		}
	}
	sort.Strings(out)
	return out, nil
}

func elemTAP(e json.RawMessage) (string, error) {
	var concat struct {
		Concat []json.RawMessage `json:"concat"`
		Elem   *struct {
			Val json.RawMessage `json:"val"`
		} `json:"elem"`
	}
	if err := json.Unmarshal(e, &concat); err != nil {
		return "", fmt.Errorf("decode element %s: %w", e, err)
	}
	if concat.Elem != nil {
		return elemTAP(concat.Elem.Val)
	}
	if len(concat.Concat) == 0 {
		return "", fmt.Errorf("element %s is not an ifname . MAC . address concatenation", e)
	}
	var tap string
	if err := json.Unmarshal(concat.Concat[0], &tap); err != nil || !ifnamePattern.MatchString(tap) {
		return "", fmt.Errorf("element %s does not start with an interface name", e)
	}
	return tap, nil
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
