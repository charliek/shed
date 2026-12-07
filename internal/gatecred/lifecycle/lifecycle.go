// Package lifecycle drives a shed's gate credentials and CA through its
// lifecycle on a Firecracker or VZ server (plan 045 C2): what each push to
// the shed's gate carries, the owner check before every push, start and
// refresh, the CA's making and renewal, the guest install, the start and
// refresh requests for values, and the status lines `shed network show`
// prints. The backends call it; internal/gatecred holds the state.
package lifecycle

import (
	"context"
	"errors"
	"fmt"
	"slices"
	"sync"
	"sync/atomic"
	"time"

	"github.com/charliek/shed/internal/backend"
	"github.com/charliek/shed/internal/config"
	"github.com/charliek/shed/internal/delivery"
	"github.com/charliek/shed/internal/gate"
	"github.com/charliek/shed/internal/gate/control"
	"github.com/charliek/shed/internal/gate/policy"
	"github.com/charliek/shed/internal/gatecred"
)

// Host is what the manager needs of a backend.
type Host interface {
	// Lock takes the shed's lifecycle lock; the caller runs unlock.
	Lock(name string) (unlock func())
	// Current reads the shed under its lock (held by the caller): nil, nil
	// when it is gone, is another incarnation or is not running.
	Current(ctx context.Context, inc gatecred.Incarnation) (*Current, error)
	// Push sends the shed's state to its gate (under its lock), with what
	// Attach gives for it, and returns once the gate applied it.
	Push(ctx context.Context, sh *config.Shed) error
	// Close takes the running shed away from its gate after a push
	// without its old gate credentials failed (plan 045 P13: an owner
	// change fails closed), under its lock: Firecracker removes the shed
	// from the gate (its traffic is refused until its next start); VZ
	// gives its helper none's state, and stops the shed when that fails
	// too. nil only once nothing of the old state forwards.
	Close(ctx context.Context, sh *config.Shed) error
}

// Current is a running shed as Host.Current reads it.
type Current struct {
	Shed *config.Shed
	// ID is the shed's permanent id.
	ID string
	// Origin is its recorded user origin (user_origin).
	Origin string
	// ResetGen is its reset generation.
	ResetGen uint64
	// Agent runs commands in the guest.
	Agent gatecred.Runner
}

// Manager is one server's gate-credential lifecycle.
type Manager struct {
	store *gatecred.Store
	cfg   *config.ServerConfig
	host  Host
	logf  func(format string, args ...any)

	mu      sync.Mutex
	origin  func(user string) string
	present func(user string) (present, known bool)
	req     gatecred.Requester

	// retry are the waits before each retry of a request that got no
	// answer (RetryDelays; tests shorten them); closeRetry the waits
	// before closeLater reads a shed's record again (CloseRetryDelays);
	// drain how long Close waits for the work in flight
	// (closeDrainTimeout). done ends the waits (Close), and ctx, cancelled
	// by Close, bounds the requests' wait for an answer.
	retry      []time.Duration
	closeRetry []time.Duration
	drain      time.Duration
	done       chan struct{}
	ctx        context.Context
	cancel     context.CancelFunc
	closeOnce  sync.Once
	// closed (under mu, set by Close before it waits): no work is started
	// from then on, so wg.Add never runs while Close waits.
	closed bool
	// closeBusy are the incarnations (incKey) with a closeLater in flight,
	// and closeAgain those for which another was asked meanwhile (with the
	// record it was asked with): it runs once more instead, so at most one
	// runs per incarnation.
	closeBusy  map[string]bool
	closeAgain map[string]*config.Shed
	// revalBusy are the incarnations with a push after the list became
	// trusted again (ListTrusted) in flight, and revalAgain those asked
	// for again meanwhile.
	revalBusy  map[string]bool
	revalAgain map[string]bool
	// trustEpoch counts ListTrusted's calls, each before its scan: a writer
	// that records an incarnation withheld or owed reads it before its
	// owner check and after the record, and when it moved, the scan may
	// have missed the record, so the writer revalidates that incarnation
	// itself (withheldAfter).
	trustEpoch atomic.Uint64
	// unsetLogged: the missing origin or presence function was logged
	// once; untrustedLogged: the untrusted list was, since the last answer
	// it gave.
	unsetLogged     bool
	untrustedLogged bool

	// closeWG counts the fail-closed work (closeLater), wg the rest (the
	// requests, the pushes after the list became trusted again): Close
	// waits for both, and reports only the first not ending.
	closeWG sync.WaitGroup
	wg      sync.WaitGroup
}

// RetryDelays are the waits before the retries of a start or refresh
// request that got no answer, while the shed runs and its values are
// still missing; after the last, nothing is asked until the next start or
// delivery.
var RetryDelays = []time.Duration{30 * time.Second, 2 * time.Minute, 10 * time.Minute}

// CloseRetryDelays are the waits before closeLater reads a shed's record
// again after a read failed; after the last it closes the shed at its gate
// from the record it was given.
var CloseRetryDelays = []time.Duration{time.Second, 5 * time.Second}

// closeTimeout bounds the fail-closed push after an owner change found at
// a push, and, on its own, the close after it; and the push of an
// answer's values.
const closeTimeout = 30 * time.Second

// closeDrainTimeout bounds how long Close waits for the work in flight. It
// runs after the trust checks at the stop (5 s each, before and after the
// front doors) and the front doors' drain (30 s at most), and on
// Firecracker the gate supervisor's Close follows it, waiting for a call
// to the gate under way (DefaultCloseWait, 5 s): 60 s in all at worst,
// within systemd's default stop window (90 s). launchd's stop_timeout
// (35 s) is shorter than the other steps' worst case alone, so there the
// drain runs only in what they leave. A fail-closed push or
// close cut short by the stop (or by a kill at the end of the window) is
// made again by the next server: its adoption's first push runs the owner
// check, which finds the change again (or the metadata already cleared),
// so it carries none of the old credentials; until then the gate (or a VZ
// helper), which outlives the server, keeps the state it holds.
const closeDrainTimeout = 15 * time.Second

// New returns a manager whose sheds' files are under store.
func New(store *gatecred.Store, cfg *config.ServerConfig, host Host, logf func(string, ...any)) *Manager {
	if logf == nil {
		logf = func(string, ...any) {}
	}
	ctx, cancel := context.WithCancel(context.Background())
	return &Manager{store: store, cfg: cfg, host: host, logf: logf, req: gatecred.NopRequester{},
		retry: RetryDelays, closeRetry: CloseRetryDelays, drain: closeDrainTimeout,
		done: make(chan struct{}), ctx: ctx, cancel: cancel,
		closeBusy: map[string]bool{}, closeAgain: map[string]*config.Shed{},
		revalBusy: map[string]bool{}, revalAgain: map[string]bool{}}
}

// Close stops the manager's work (the server is stopping); the backend
// calls it before it closes its gate. From then on no work is started (no
// request, retry or fail-closed push: one an owner change asks for is
// logged), the requests waiting for an answer are cancelled, and an answer
// that arrives is not applied. A fail-closed push and close already under
// way (closeLater) is not cancelled, and one waiting to read its shed's
// record again makes its last try at once. Close waits for all of it, for
// closeDrainTimeout at most in all (see there: what the stop cuts short is
// made again by the next server); a fail-closed push or close still
// running then is logged, a request (perhaps waiting for its shed's lock,
// to find the manager closed) is not.
func (m *Manager) Close() {
	if m == nil {
		return
	}
	m.closeOnce.Do(func() {
		m.mu.Lock()
		m.closed = true
		drain := m.drain
		m.mu.Unlock()
		close(m.done)
		m.cancel()
		t := time.NewTimer(drain)
		defer t.Stop()
		if !waitOn(&m.closeWG, t.C) {
			m.logf("ERROR: gate credentials: a fail-closed push or close of a shed whose owner changed had not ended at the server's stop; the next server's first push carries none of the old credentials")
			return
		}
		waitOn(&m.wg, t.C)
	})
}

// waitOn waits for wg until expired fires: whether wg was done first.
func waitOn(wg *sync.WaitGroup, expired <-chan time.Time) bool {
	done := make(chan struct{})
	go func() { wg.Wait(); close(done) }()
	select {
	case <-done:
		return true
	case <-expired:
		return false
	}
}

// track counts one piece of background work (wg), unless Close was
// called: then it reports false and nothing may be started.
func (m *Manager) track() bool {
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.closed {
		return false
	}
	m.wg.Add(1)
	return true
}

// incKey is inc as a map key.
func incKey(inc gatecred.Incarnation) string {
	return inc.Name + "\x00" + inc.CreatedAt.UTC().Format(time.RFC3339Nano)
}

// closing reports whether Close was called.
func (m *Manager) closing() bool {
	select {
	case <-m.done:
		return true
	default:
		return false
	}
}

// Store is the manager's store (internal/delivery writes metadata with
// Store.Replace).
func (m *Manager) Store() *gatecred.Store {
	if m == nil {
		return nil
	}
	return m.store
}

// SetOrigin sets where a user comes from now (delivery.Service.Origin).
// Until it is set, no shed's gate credentials are pushed (fail closed):
// shed-server sets it before the first push (startup adoption).
func (m *Manager) SetOrigin(origin func(user string) string) {
	m.mu.Lock()
	m.origin = origin
	m.mu.Unlock()
}

// SetPresence sets whether an account-service user is on the server's list
// of that service's users: present, when known is true (the list is held
// and trusted). known false (no list yet, or its trust time ended) is not
// a removal: that user's gate credentials are withheld from every push
// and nothing is cleared, until the list is trusted again. Until it is
// set, an account-service user's gate credentials are withheld too.
func (m *Manager) SetPresence(present func(user string) (present, known bool)) {
	m.mu.Lock()
	m.present = present
	m.mu.Unlock()
}

// SetRequester sets who asks a user's source for values (plan 045 C3;
// nil: nobody).
func (m *Manager) SetRequester(r gatecred.Requester) {
	m.mu.Lock()
	if r == nil {
		r = gatecred.NopRequester{}
	}
	m.req = r
	m.mu.Unlock()
}

// Wait waits for the background work (tests).
func (m *Manager) Wait() {
	m.closeWG.Wait()
	m.wg.Wait()
	m.closeWG.Wait()
}

// Inc is sh's incarnation.
func Inc(sh *config.Shed) gatecred.Incarnation {
	return gatecred.Incarnation{Name: sh.Name, CreatedAt: sh.CreatedAt}
}

func gated(sh *config.Shed) bool {
	return sh != nil && config.EffectiveNetworkProfile(sh.NetworkProfile) == config.NetworkProfileGated
}

// rules is sh's policy from its rule sets alone (ok false: none resolves).
func (m *Manager) rules(sh *config.Shed) (policy.Policy, bool) {
	pol, _, err := m.cfg.ResolveShedNetworkRules(sh)
	return pol, err == nil
}

// terminates reports whether sh's policy terminates a host: a paths or
// methods rule in its rule sets, or a gate credential (plan 045 G5).
func (m *Manager) terminates(sh *config.Shed, metas []gatecred.Meta) bool {
	if !gated(sh) {
		return false
	}
	if len(metas) > 0 {
		return true
	}
	pol, ok := m.rules(sh)
	return ok && pol.TerminatesAny()
}

// Terminates reports whether gated sh's policy terminates a host.
func (m *Manager) Terminates(sh *config.Shed) bool {
	if !gated(sh) {
		return false
	}
	_, metas, _ := m.store.Credentials(Inc(sh))
	return m.terminates(sh, metas)
}

// originOf is where user comes from now; ok is false while no origin
// function is set (the owner check cannot run).
func (m *Manager) originOf(user string) (origin string, ok bool) {
	m.mu.Lock()
	f := m.origin
	m.mu.Unlock()
	if f == nil {
		return "", false
	}
	if f(user) == delivery.OriginDirectory {
		return delivery.OriginDirectory, true
	}
	return delivery.OriginLocal, true
}

// isPresent reports whether an account-service user is on the list, and
// whether that is known (the list is held and trusted); set is false while
// no presence function is set.
func (m *Manager) isPresent(user string) (present, known, set bool) {
	m.mu.Lock()
	f := m.present
	m.mu.Unlock()
	if f == nil {
		return false, false, false
	}
	present, known = f(user)
	return present, known, true
}

// The owner check's answers.
type ownerAnswer int

const (
	ownerMatches ownerAnswer = iota
	ownerChanged
	// ownerUnknown: the check cannot run (no origin or presence function
	// yet): nothing is pushed, nothing is cleared.
	ownerUnknown
	// ownerUntrusted: the account service's list is not trusted now (none
	// held yet, or its trust time ended): not a removal, so nothing is
	// cleared, but nothing is pushed either until it is trusted again.
	ownerUntrusted
)

// ownerOK checks whether the credentials delivered for owner still belong
// to sh (plan 045 P13, A4): sh is a person's (a service client's never),
// that person's, whose origin is the one they were delivered under, and,
// from an account service, still on its list. The implicit user (the
// empty name) is a person exactly on a server with no user list and no
// account service; elsewhere a shed with no user is unassigned.
func (m *Manager) ownerOK(sh *config.Shed, owner gatecred.Owner) ownerAnswer {
	if sh.Owner != "" || owner.User != sh.User {
		return ownerChanged
	}
	if sh.User == "" && !m.implicitUser() {
		return ownerChanged
	}
	o, ok := m.originOf(sh.User)
	if !ok {
		return ownerUnknown
	}
	if o != owner.Origin {
		return ownerChanged
	}
	if o != delivery.OriginDirectory {
		return ownerMatches
	}
	present, known, set := m.isPresent(sh.User)
	switch {
	case !set:
		return ownerUnknown
	case !known:
		return ownerUntrusted
	case !present:
		return ownerChanged
	}
	return ownerMatches
}

// implicitUser reports whether the server has the implicit user: no user
// list and no account service. With no config it cannot tell: no.
func (m *Manager) implicitUser() bool {
	return m.cfg != nil && !m.cfg.UsersConfigured() && !m.cfg.DirectoryConfigured()
}

// credentials returns sh's metadata after the owner check: a mismatch
// clears the metadata and every value first (P13), so what follows
// carries none; while the check cannot run, or the account service's list
// is not trusted, none are returned (withheld) and nothing is cleared.
func (m *Manager) credentials(sh *config.Shed) (gatecred.Owner, []gatecred.Meta) {
	owner, metas, _ := m.checkedCredentials(sh)
	return owner, metas
}

// checkedCredentials is credentials with whether they were withheld (the
// metadata names some, and the owner check could not run).
func (m *Manager) checkedCredentials(sh *config.Shed) (gatecred.Owner, []gatecred.Meta, bool) {
	inc := Inc(sh)
	owner, metas, err := m.store.Credentials(inc)
	if err != nil {
		m.logf("Warning: gate credentials of %s: %v", sh.Name, err)
	}
	if len(metas) == 0 {
		return owner, metas, false
	}
	answer := m.ownerOK(sh, owner)
	if answer != ownerUntrusted && owner.Origin == delivery.OriginDirectory {
		m.mu.Lock()
		m.untrustedLogged = false
		m.mu.Unlock()
	}
	switch answer {
	case ownerMatches:
		return owner, metas, false
	case ownerUnknown:
		m.mu.Lock()
		first := !m.unsetLogged
		m.unsetLogged = true
		m.mu.Unlock()
		if first {
			m.logf("ERROR: gate credentials: the owner check has no origin or presence function yet; no shed's gate credentials are pushed until it has")
		}
		return gatecred.Owner{}, nil, true
	case ownerUntrusted:
		m.mu.Lock()
		first := !m.untrustedLogged
		m.untrustedLogged = true
		m.mu.Unlock()
		if first {
			m.logf("Warning: gate credentials: the account service's user list is not trusted now (none pulled yet, or its trust time ended); the gate credentials of its users' sheds are withheld from their gates, not cleared, until it is")
		}
		return gatecred.Owner{}, nil, true
	}
	if err := m.store.Clear(inc); err != nil {
		m.logf("Warning: gate credentials of %s could not be cleared on disk on an owner change (they are cleared in memory, and the write is tried again): %v", sh.Name, err)
	} else {
		m.logf("gate credentials of %s cleared: its user or the user's origin changed", sh.Name)
	}
	// The push that found it may fail and leave the old state at the gate:
	// it is pushed again under the shed's lock, and the shed taken from
	// its gate if that fails (fail closed).
	m.closeLater(sh)
	return gatecred.Owner{}, nil, false
}

// closeLater pushes a running shed whose gate credentials an owner change
// cleared, in the background under its lock, and closes it at its gate
// when the push fails (plan 045 P13). When its record cannot be read, it
// says so and reads again after each of the manager's close waits; after
// the last, or at once when the server stops meanwhile, it closes sh (the
// record the clear was found with) at its gate. At most one runs per
// incarnation: one asked for while another runs makes that one run once
// more. Close does not cancel it, and waits for it (closeDrainTimeout);
// once Close was called, none is started (logged). Its push and close have
// deadlines of their own, which no caller's cancel reaches.
func (m *Manager) closeLater(sh *config.Shed) {
	inc := Inc(sh)
	key := incKey(inc)
	m.mu.Lock()
	switch {
	case m.closed:
		m.mu.Unlock()
		m.logf("ERROR: shed %s: its old user's gate credentials were cleared as the server stops; the push that found it carried none, and no other is made before the stop (the next server's first push carries none)", inc.Name)
		return
	case m.closeBusy[key]:
		m.closeAgain[key] = sh
		m.mu.Unlock()
		return
	}
	m.closeBusy[key] = true
	m.closeWG.Add(1)
	m.mu.Unlock()
	go func() {
		defer m.closeWG.Done()
		for {
			m.closeRun(sh, inc)
			m.mu.Lock()
			next := m.closeAgain[key]
			if next == nil {
				delete(m.closeBusy, key)
				m.mu.Unlock()
				return
			}
			delete(m.closeAgain, key)
			m.mu.Unlock()
			sh = next
		}
	}()
}

// closeRun is one closeLater: its tries, until one is done.
func (m *Manager) closeRun(sh *config.Shed, inc gatecred.Incarnation) {
	for attempt := 0; ; attempt++ {
		last := attempt >= len(m.closeRetry) || m.closing()
		if m.closeOnce1(sh, inc, last) {
			return
		}
		t := time.NewTimer(m.closeRetry[attempt])
		select {
		case <-m.done:
			// The server stops: the last try now, never none.
			t.Stop()
			m.closeOnce1(sh, inc, true)
			return
		case <-t.C:
		}
	}
}

// closeOnce1 is one try of closeLater, under the shed's lock: whether it
// is done. last: a record that cannot be read closes sh at its gate.
func (m *Manager) closeOnce1(sh *config.Shed, inc gatecred.Incarnation, last bool) bool {
	unlock := m.host.Lock(inc.Name)
	defer unlock()
	// The deadline starts once the lock is held: a long wait for it never
	// turns into a push with no time left (which would close the shed).
	ctx, cancel := context.WithTimeout(context.Background(), closeTimeout)
	defer cancel()
	if err := m.store.WritePending(inc); err != nil {
		m.logf("Warning: shed %s: its cleared gate credentials still cannot be written (they stay cleared in memory): %v", inc.Name, err)
	}
	cur, err := m.host.Current(ctx, inc)
	if err == nil {
		if cur == nil || !gated(cur.Shed) {
			return true
		}
		if err := m.pushOrClose(ctx, cur.Shed); err != nil {
			m.logf("ERROR: shed %s: %v", inc.Name, err)
		}
		return true
	}
	if !last {
		m.logf("ERROR: shed %s: its old user's gate credentials were cleared, but its record cannot be read to push that (%v); reading it again", inc.Name, err)
		return false
	}
	if !gated(sh) {
		return true
	}
	if cerr := m.closeShed(ctx, sh); cerr != nil {
		m.logf("ERROR: shed %s: its record cannot be read (%v), and it could not be closed at its gate: %v", inc.Name, err, cerr)
	} else {
		m.logf("ERROR: shed %s: its record cannot be read (%v): closed at its gate, as its old user's gate credentials were cleared", inc.Name, err)
	}
	return true
}

// push runs Host.Push with a deadline of its own that the caller's cancel
// does not reach (a client gone, the server stopping): a push cut off
// halfway leaves what the gate holds unknown, and on Firecracker the gate
// is then stopped as a failed one (plan 043 Q2).
func (m *Manager) push(ctx context.Context, sh *config.Shed) error {
	pctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), closeTimeout)
	defer cancel()
	return m.host.Push(pctx, sh)
}

// closeShed runs Host.Close with a deadline of its own, so a push that
// spent its time never leaves the close with none.
func (m *Manager) closeShed(ctx context.Context, sh *config.Shed) error {
	cctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), closeTimeout)
	defer cancel()
	return m.host.Close(cctx, sh)
}

// pushOrClose pushes sh's state (its gate credentials cleared) and, when
// the gate does not take it, takes sh from its gate (Host.Close, with a
// deadline of its own). Under sh's lock.
func (m *Manager) pushOrClose(ctx context.Context, sh *config.Shed) error {
	perr := m.push(ctx, sh)
	if perr == nil {
		return nil
	}
	if cerr := m.closeShed(ctx, sh); cerr != nil {
		return fmt.Errorf("the gate did not take the shed's state without its old user's gate credentials (%v), and the shed could not be closed at its gate: %w", perr, cerr)
	}
	return fmt.Errorf("the gate did not take the shed's state without its old user's gate credentials (%v); the shed is closed at its gate (see the server log)", perr)
}

// ClearOwner removes sh's gate credentials and values for an owner change
// it is told of (`shed assign`, plan 045 P13), under sh's lock, before the
// change is saved: when sh runs gated, its state is pushed without them,
// and if the gate does not take it, sh is taken from its gate and the
// error returned (the change must then fail). nil only once the gate
// holds no state with the old credentials.
func (m *Manager) ClearOwner(ctx context.Context, sh *config.Shed) error {
	if m == nil {
		return nil
	}
	err := m.store.Clear(Inc(sh))
	if sh.Status == config.StatusRunning && gated(sh) {
		if perr := m.pushOrClose(ctx, sh); perr != nil {
			return perr
		}
	}
	if err != nil {
		return fmt.Errorf("its gate credentials could not be cleared: %w", err)
	}
	return nil
}

// Attach is what one push carries for sh besides its rule sets (plan 045
// P2, P3): its gate credentials' metadata, their values (or keep while
// they are unknown), and its CA while its policy terminates. nil for a
// shed that is not gated, or has neither. The owner check runs first.
func (m *Manager) Attach(sh *config.Shed) *control.ShedGate {
	if m == nil || !gated(sh) {
		return nil
	}
	inc := Inc(sh)
	epoch := m.trustEpoch.Load()
	_, metas, withheld := m.checkedCredentials(sh)
	m.store.SetWithheld(inc, withheld)
	if withheld {
		m.withheldAfter(inc, epoch)
	}
	g := &control.ShedGate{Credentials: gatecred.Credentials(metas)}
	if len(metas) > 0 {
		if loaded, values, seq := m.store.Loaded(inc); loaded {
			set := &gate.CredentialSet{Values: make([]gate.CredentialValue, 0, len(values))}
			for _, v := range values {
				set.Values = append(set.Values, gate.CredentialValue{Name: v.Name, Value: gate.Secret(v.Value)})
			}
			g.Values, g.Seq = set, seq
		} else {
			g.Values = &gate.CredentialSet{Keep: true}
		}
	}
	if cert, key, ok := m.store.CA(inc); ok && m.terminates(sh, metas) {
		g.CA = &gate.CAMaterial{Cert: cert, Key: gate.Secret(key)}
	}
	if g.Credentials == nil && g.Values == nil && g.CA == nil {
		return nil
	}
	return g
}

// ListTrusted is told that the account service's list is trusted (a
// publication of a trusted list; shed-server's publication hook): each
// running gated shed whose last push withheld its gate credentials, or
// that is owed a request because they were withheld, is pushed again in
// the background under its lock, as a delivery's first stage pushes
// (EnsureTermination: the CA made when the policy now terminates, the
// state pushed, the CA installed in the guest), and the request owed (a
// start's, or a refresh) is sent then. At most one runs per incarnation;
// none is started once Close was called. It never blocks, and never waits
// on the store (whose lock is held across its disk writes): it counts the
// call (trustEpoch) and takes a leaf lock to start one goroutine, which
// scans the store and starts the pushes.
func (m *Manager) ListTrusted() {
	if m == nil {
		return
	}
	m.trustEpoch.Add(1)
	if !m.track() {
		return
	}
	go func() {
		defer m.wg.Done()
		for _, inc := range m.store.Withheld() {
			m.revalidate(inc)
		}
	}()
}

// withheldAfter follows a record that inc's gate credentials are withheld
// (or a request owed), made after an owner check that read epoch
// (trustEpoch) first: when ListTrusted was called since, its scan may have
// run before the record, so inc is revalidated now.
func (m *Manager) withheldAfter(inc gatecred.Incarnation, epoch uint64) {
	if m.trustEpoch.Load() != epoch {
		m.revalidate(inc)
	}
}

// revalidate runs ListTrusted's work for inc in the background.
func (m *Manager) revalidate(inc gatecred.Incarnation) {
	key := incKey(inc)
	m.mu.Lock()
	switch {
	case m.closed:
		m.mu.Unlock()
		return
	case m.revalBusy[key]:
		m.revalAgain[key] = true
		m.mu.Unlock()
		return
	}
	m.revalBusy[key] = true
	m.wg.Add(1)
	m.mu.Unlock()
	go func() {
		defer m.wg.Done()
		for {
			m.revalidateOnce(inc)
			m.mu.Lock()
			if !m.revalAgain[key] {
				delete(m.revalBusy, key)
				m.mu.Unlock()
				return
			}
			delete(m.revalAgain, key)
			m.mu.Unlock()
		}
	}()
}

// revalidateOnce is one revalidate, under inc's lock.
func (m *Manager) revalidateOnce(inc gatecred.Incarnation) {
	unlock := m.host.Lock(inc.Name)
	if m.closing() {
		unlock()
		return
	}
	ctx, cancel := context.WithTimeout(context.Background(), closeTimeout)
	defer cancel()
	cur, err := m.host.Current(ctx, inc)
	if err != nil || cur == nil || !gated(cur.Shed) {
		unlock()
		return
	}
	if _, _, withheld := m.checkedCredentials(cur.Shed); withheld {
		// Not trusted again by now: the next trusted publication tries.
		unlock()
		return
	}
	if err := m.EnsureTermination(ctx, cur); err != nil {
		m.logf("Warning: shed %s: its gate credentials, withheld while the account service's user list was not trusted, were not all pushed again: %v", inc.Name, err)
	}
	// Taken under the lock: a start's AfterStart, which decides under it
	// whether its request is sent or owed, never sends one this took too.
	reason, owed := m.store.TakeOwed(inc)
	boot := m.store.BootOf(inc)
	unlock()
	if owed {
		m.request(inc, boot, reason)
	}
}

// Pushed takes an acknowledged push that carried g, what Attach gave for
// sh, with its values (not keep): when they are still the values applied,
// they are held again (a push of them that failed before no longer
// counts). The backends call it once the gate applied such a state.
func (m *Manager) Pushed(sh *config.Shed, g *control.ShedGate) {
	if m == nil || sh == nil || g == nil || g.Values == nil || g.Values.Keep {
		return
	}
	m.store.Pushed(Inc(sh), g.Seq)
}

// Held takes the names the gate holds for sh after a push that asked it
// to keep (plan 045 G10): when one of sh's credentials is missing and no
// request is out, a refresh request is sent in the background.
func (m *Manager) Held(sh *config.Shed, names []string) {
	if m == nil || !gated(sh) {
		return
	}
	inc := Inc(sh)
	if ask, boot := m.store.HeldAt(inc, names); ask {
		m.request(inc, boot, gatecred.ReasonRefresh)
	}
}

// StartMark records, with sh's metadata, whether the start made with ctx
// asks for its gate credentials' values (plan 045 P12): a script key's or
// a service client's asks for none (startLoadsValues), and from then no
// refresh asks for them either, after a server restart too. The backends
// call it under the shed's lifecycle lock before the boot is published as
// running (before Prepare), so a server that stops before AfterStart never
// leaves a boot that a refresh would ask for. An error is a suppression
// that could not be saved: the start fails (fail closed). A person's start
// clears the mark; a clear that cannot be saved is logged (the mark kept
// only means nothing is asked after a server restart) and the start goes
// on.
func (m *Manager) StartMark(ctx context.Context, sh *config.Shed) error {
	if m == nil || !gated(sh) {
		return nil
	}
	notAsked := !startLoadsValues(ctx)
	if err := m.store.SetNotAsked(Inc(sh), notAsked); err != nil {
		if notAsked {
			return fmt.Errorf("its gate credentials' state (a start that asks for no values) could not be saved: %w", err)
		}
		m.logf("Warning: shed %s: %v", sh.Name, err)
	}
	return nil
}

// Boot is inc's boot (gatecred.Store.BootOf): a backend reads it under the
// shed's lock once its start is done, and hands it to AfterStart.
func (m *Manager) Boot(inc gatecred.Incarnation) uint64 {
	if m == nil {
		return 0
	}
	return m.store.BootOf(inc)
}

// Prepare readies sh's gate state for the push that starts its boot, under
// its lifecycle lock: the values and the boot's state are dropped, the
// owner checked, and, when its policy terminates, its CA made if missing
// or renewed when near its end (plan 045 G5, P10). create is the boot of
// a create: a start (not a create) is followed by a start request when sh
// has credentials. An error is the CA's: a create fails on it, a start
// warns (AfterStart then reports ca_not_installed). Whether the start's
// request is sent or owed is AfterStart's to decide.
func (m *Manager) Prepare(sh *config.Shed, create bool) error {
	if m == nil {
		return nil
	}
	inc := Inc(sh)
	if !gated(sh) {
		m.store.Drop(inc)
		return nil
	}
	_, metas := m.credentials(sh)
	m.store.Boot(inc, !create && len(metas) > 0)
	if !m.terminates(sh, metas) {
		return nil
	}
	if _, err := m.store.EnsureCA(inc); err != nil {
		m.store.SetInstallFailed(inc)
		return err
	}
	return nil
}

// install gives the guest sh's CA unless it has it this boot.
func (m *Manager) install(ctx context.Context, cur *Current) error {
	inc := Inc(cur.Shed)
	cert, _, ok := m.store.CA(inc)
	if !ok {
		m.store.SetInstallFailed(inc)
		return gatecred.ErrInstall
	}
	if m.store.Installed(inc) == cert {
		return nil
	}
	if err := gatecred.Install(ctx, cur.Agent, cert); err != nil {
		m.store.SetInstallFailed(inc)
		return err
	}
	m.store.SetInstalled(inc, cert)
	return nil
}

// PrepareGuest is a create's install (plan 045 G6), after the agent is
// healthy and before delivery, under the shed's lock: when the rule sets
// alone terminate (a gate credential's termination is EnsureTermination's).
// Its error fails the create.
func (m *Manager) PrepareGuest(ctx context.Context, cur *Current) error {
	if m == nil || cur == nil || !gated(cur.Shed) {
		return nil
	}
	_, metas := m.credentials(cur.Shed)
	if !m.terminates(cur.Shed, metas) {
		return nil
	}
	return m.install(ctx, cur)
}

// EnsureTermination is the seam delivery's first stage calls (plan 045
// C3), under the shed's lock, after it wrote the shed's gate credentials
// (Store.Replace) and loaded the answer's values (Store.Begin, Load, which
// do not push): when the policy now terminates, the CA is made if needed;
// the shed's state is pushed to its gate (its credentials, the values
// loaded and the CA with it) and the CA installed in the guest. An error
// fails the delivery's stage (at create, the create).
func (m *Manager) EnsureTermination(ctx context.Context, cur *Current) error {
	if m == nil || cur == nil || !gated(cur.Shed) {
		return nil
	}
	sh := cur.Shed
	_, metas := m.credentials(sh)
	if m.terminates(sh, metas) {
		if _, err := m.store.EnsureCA(Inc(sh)); err != nil {
			return err
		}
	}
	if err := m.push(ctx, sh); err != nil {
		return err
	}
	if !m.terminates(sh, metas) {
		return nil
	}
	return m.install(ctx, cur)
}

// AfterStart is the start's stage after its lock is released (plan 045
// A1): under the lock again, the CA is installed in the guest when the
// policy terminates (a failure is a warning, and the shed's credentials
// report ca_not_installed; the start is never refused), then a start
// request for the values goes out in the background. While the user cannot
// be checked the request is owed instead (ListTrusted). A start by a
// script key or a service client (startLoadsValues) asks for no values
// and owes none: the CA alone, and a warning that they stay missing (the
// start recorded that with the metadata before its boot was published:
// StartMark). boot is the start's (Boot, read under the start's lock): a
// shed stopped or started again since is another boot, and nothing is done
// for it here.
func (m *Manager) AfterStart(ctx context.Context, inc gatecred.Incarnation, boot uint64) {
	if m == nil {
		return
	}
	unlock := m.host.Lock(inc.Name)
	cur, err := m.host.Current(ctx, inc)
	if err != nil || cur == nil || !gated(cur.Shed) {
		unlock()
		return
	}
	if m.store.BootOf(inc) != boot {
		unlock()
		m.logf("shed %s: stopped or started again since its start: that start's install and request for its gate credentials are dropped", inc.Name)
		return
	}
	loads := startLoadsValues(ctx)
	epoch := m.trustEpoch.Load()
	_, metas, withheld := m.checkedCredentials(cur.Shed)
	if withheld {
		// Decided here, under the lock, once per start: the request (and
		// the CA's install) is owed, and ListTrusted's push makes both
		// once the user can be checked (EnsureTermination, then the
		// request). A start that loads no values owes none: the CA alone
		// follows (ListTrusted's push of a withheld shed).
		if loads {
			m.store.Owe(inc, gatecred.ReasonStart)
			m.withheldAfter(inc, epoch)
		} else {
			backend.StatusWarning(ctx, startLoadsNoValues)
		}
		unlock()
		return
	}
	if m.terminates(cur.Shed, metas) {
		if err := m.install(ctx, cur); err != nil {
			backend.StatusWarning(ctx, "the gate's CA could not be installed in the shed: tools in it will not trust the gate (ca_not_installed); a restart tries again")
			m.logf("Warning: shed %s: %v", inc.Name, err)
		}
	}
	unlock()
	if len(metas) == 0 {
		return
	}
	if !loads {
		backend.StatusWarning(ctx, startLoadsNoValues)
		return
	}
	m.request(inc, boot, gatecred.ReasonStart)
}

// startLoadsNoValues is the warning of a start that asks for no values.
const startLoadsNoValues = "the shed's gate credentials stay missing: a start by a script key or a service client does not ask for their values (shed provision, or a start with a person's key, does)"

// startLoadsValues reports whether a start made with ctx asks for its gate
// credentials' values (plan 045 P12): a person's does, and the server's own
// (no principal); a script key's and a service client's do not, and owe
// none.
func startLoadsValues(ctx context.Context) bool {
	p, ok := backend.PrincipalFrom(ctx)
	return !ok || (p.Kind != backend.PrincipalClient && !p.Script)
}

// request asks inc's user's source for its values in the background, for
// boot (Store.BootOf, read under the shed's lock by the caller): once the
// shed is in another boot nothing is asked, and an answer is dropped. A
// request that gets no answer, or whose values the gate did not take, is
// retried after each of the manager's retry waits while the shed runs and
// nothing newer was asked or applied (Store.Pending), never once the
// manager is closed (and none is started then).
func (m *Manager) request(inc gatecred.Incarnation, boot uint64, reason string) {
	if !m.track() {
		return
	}
	go func() {
		defer m.wg.Done()
		var prev uint64
		for attempt := 0; ; attempt++ {
			seq, ok := m.requestOnce(inc, boot, reason, prev)
			if ok || seq == 0 || attempt >= len(m.retry) {
				return
			}
			prev = seq
			t := time.NewTimer(m.retry[attempt])
			select {
			case <-m.done:
				t.Stop()
				return
			case <-t.C:
			}
			if m.closing() || !m.store.Pending(inc, seq) {
				return
			}
		}
	}()
}

// requestOnce sends one request: its sequence number (0: none was sent,
// the shed is not one to ask for) and whether it was answered. prev is the
// request it retries (0: none): checked again under the shed's lock, so a
// retry is never sent once a newer request was made or applied, a stop or
// a boot made it stale, or the manager is closing; and none is sent once
// the shed is in a boot other than boot. The lock is released while the
// request waits for its slot: it is checked again at its final dispatch,
// and before its queued line is written (ValuesRequest.Live), and dropped
// unsent (stale) once its boot moved or a newer request was made.
func (m *Manager) requestOnce(inc gatecred.Incarnation, boot uint64, reason string, prev uint64) (uint64, bool) {
	m.mu.Lock()
	req := m.req
	m.mu.Unlock()
	ctx, cancel := context.WithTimeout(m.ctx, gatecred.RequestTimeout)
	defer cancel()
	unlock := m.host.Lock(inc.Name)
	if m.closing() || (prev != 0 && !m.store.Pending(inc, prev)) {
		unlock()
		return 0, false
	}
	if m.store.BootOf(inc) != boot {
		unlock()
		m.logf("shed %s: stopped or started again since its %s request for its gate credentials was asked for: not sent", inc.Name, reason)
		return 0, false
	}
	cur, err := m.host.Current(ctx, inc)
	if err != nil || cur == nil || !gated(cur.Shed) {
		unlock()
		return 0, false
	}
	epoch := m.trustEpoch.Load()
	owner, metas, withheld := m.checkedCredentials(cur.Shed)
	if withheld {
		// Sent once the user can be checked again (ListTrusted).
		m.store.Owe(inc, reason)
		m.withheldAfter(inc, epoch)
	}
	if len(metas) == 0 || cur.Origin != owner.Origin {
		unlock()
		return 0, false
	}
	names := make([]string, 0, len(metas))
	for _, x := range metas {
		names = append(names, x.Name)
	}
	seq := m.store.Begin(inc)
	id, resetGen := cur.ID, cur.ResetGen
	unlock()
	r := gatecred.ValuesRequest{
		Shed: inc, ID: id, User: owner.User, Origin: cur.Origin, Reason: reason, Seq: seq, Names: names,
		// At its final dispatch and before its queued line is written: the
		// shed still in boot, the request still the newest, the manager
		// not closing (the store's own lock only: it may run on the
		// stream's writer).
		Live: func() bool {
			return !m.closing() && m.store.BootOf(inc) == boot && m.store.Pending(inc, seq)
		},
		Apply: func(ctx context.Context, values []gatecred.Value) error {
			return m.apply(ctx, inc, id, resetGen, boot, seq, reason, values)
		},
	}
	if err := req.RequestValues(ctx, r); err != nil {
		switch {
		case errors.Is(err, errNotPushed):
			m.logf("shed %s: the %s request for its gate credentials was answered, but the gate did not take the values: %v", inc.Name, reason, err)
		case errors.Is(err, gatecred.ErrStale):
			// A stop, a boot, an owner change, a newer request or the
			// server's stop made it stale: nothing to retry.
			return seq, true
		case m.closing():
			// The server's stop cancelled the wait for the answer.
			return seq, false
		default:
			m.store.Failed(inc, seq)
			m.logf("shed %s: the %s request for its gate credentials got no answer", inc.Name, reason)
		}
		return seq, false
	}
	return seq, true
}

// errNotPushed marks apply's error when the values were loaded but the push
// that carried them failed (the request stays due).
var errNotPushed = errors.New("the values were loaded but not pushed to the gate")

// apply loads an answer's values and pushes them (ValuesRequest.Apply):
// never once the manager is closing (stale, nothing loaded or pushed). An
// answer that arrives while its user cannot be checked (the account
// service's list not trusted) is not loaded: the request, reason, still
// the one due, is owed and sent again once the user can be (ListTrusted).
// The push has its own deadline, which the server's stop does not cancel:
// a push cut off halfway would leave the gate's state unknown (on
// Firecracker, the gate is then stopped). An answer for a boot other than
// the shed's now (boot) is dropped: its values cleared, nothing loaded or
// pushed.
func (m *Manager) apply(ctx context.Context, inc gatecred.Incarnation, id string, resetGen, boot, seq uint64, reason string, values []gatecred.Value) error {
	unlock := m.host.Lock(inc.Name)
	defer unlock()
	if m.closing() {
		return gatecred.ErrStale
	}
	if m.store.BootOf(inc) != boot {
		clear(values)
		m.logf("shed %s: the answer to its %s request for its gate credentials came for an earlier boot: dropped", inc.Name, reason)
		return gatecred.ErrStale
	}
	pctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), closeTimeout)
	defer cancel()
	cur, err := m.host.Current(pctx, inc)
	if err != nil {
		return err
	}
	if cur == nil || cur.ID != id || cur.ResetGen != resetGen || !gated(cur.Shed) {
		return gatecred.ErrStale
	}
	epoch := m.trustEpoch.Load()
	owner, metas, withheld := m.checkedCredentials(cur.Shed)
	if withheld {
		// The list stopped being trusted while the request was out: the
		// answer is not loaded, and the request (still the one due) is
		// owed, sent again once the user can be checked (ListTrusted).
		if m.store.Pending(inc, seq) {
			m.store.Owe(inc, reason)
			m.withheldAfter(inc, epoch)
		}
		return gatecred.ErrStale
	}
	if len(metas) == 0 || cur.Origin != owner.Origin {
		return gatecred.ErrStale
	}
	if !m.store.Load(inc, seq, values) {
		return gatecred.ErrStale
	}
	if err := m.host.Push(pctx, cur.Shed); err != nil {
		// Loaded but maybe not at the gate: not reported held, and the
		// request stays due, so it is retried.
		m.store.Unpushed(inc, seq)
		return fmt.Errorf("%w: %w", errNotPushed, err)
	}
	return nil
}

// Clear removes sh's gate credentials for `shed assign` (plan 045 P13):
// the caller pushes the shed's state when it is running.
func (m *Manager) Clear(inc gatecred.Incarnation) error {
	if m == nil {
		return nil
	}
	return m.store.Clear(inc)
}

// Drop forgets inc's values (its stop).
func (m *Manager) Drop(inc gatecred.Incarnation) {
	if m != nil {
		m.store.Drop(inc)
	}
}

// Forget forgets inc (its delete).
func (m *Manager) Forget(inc gatecred.Incarnation) {
	if m != nil {
		m.store.Forget(inc)
	}
}

// Lines are sh's gate credentials as `shed network show` reports them: each
// one's name, hosts and state, never a value (plan 045 P2). A stopped
// shed's values are missing (a stop drops them).
func (m *Manager) Lines(sh *config.Shed) []config.ShedGateCredential {
	if m == nil || sh == nil {
		return nil
	}
	st, err := m.store.Snapshot(Inc(sh))
	if err != nil || len(st.Credentials) == 0 {
		return nil
	}
	isGated := gated(sh)
	var pol policy.Policy
	resolved := false
	withheld := false
	if isGated {
		pol, resolved = m.rules(sh)
		switch m.ownerOK(sh, st.Owner) {
		case ownerUnknown, ownerUntrusted:
			withheld = true
		case ownerMatches:
			// The check passes now, but the gate may still hold none of
			// them: the last push withheld them.
			withheld = st.Withheld
		}
	}
	out := make([]config.ShedGateCredential, 0, len(st.Credentials))
	for _, c := range st.Credentials {
		line := config.ShedGateCredential{Name: c.Name, Hosts: c.Hosts()}
		if isGated {
			line.NotAllowed = notAllowed(&pol, resolved, line.Hosts)
		}
		switch {
		case !isGated:
			line.State = config.GateCredentialPlaceholderOnly
		case len(line.NotAllowed) == len(line.Hosts):
			line.State = config.GateCredentialHostNotAllowed
		case withheld:
			line.State, line.Reason = config.GateCredentialMissing, config.GateCredentialReasonOwnerUnknown
		case st.InstallFailed || !st.HasCA:
			line.State = config.GateCredentialCANotInstalled
		case slices.Contains(st.Held, c.Name):
			line.State = config.GateCredentialHeld
		default:
			line.State = config.GateCredentialMissing
			switch {
			case st.Unpushed:
				// The current values are loaded and only their push
				// failed: a request's failure since (offline) does not
				// change what the gate lacks.
				line.Reason = config.GateCredentialReasonNotPushed
			case st.NotAsked:
				line.Reason = config.GateCredentialReasonNotAsked
			case st.Offline:
				// A later request got no answer: the current cause.
				line.Reason = config.GateCredentialReasonSourceOffline
			}
		}
		out = append(out, line)
	}
	return out
}

// notAllowed are the hosts pol does not allow on 443 (all of them when
// the shed's rules do not resolve).
func notAllowed(pol *policy.Policy, resolved bool, hosts []string) []string {
	var out []string
	for _, h := range hosts {
		if !resolved {
			out = append(out, h)
			continue
		}
		if _, ok := pol.Match(h, 443); !ok {
			out = append(out, h)
		}
	}
	return out
}
