//go:build linux

// Package supervisor runs a shed-server's gate (plan 043 §3.5): it starts
// shed-gate as the gate's unprivileged user when the first gated shed starts
// and stops it after the last, keeps a record of it, adopts it again after a
// server restart only when the record, the process, the socket's peer and
// the instance token all agree (R16), replaces a gate of another build,
// restarts one that dies (with a bounded backoff), and pushes the whole state
// (control.BuildSetState) after every change, one state at a time, waiting
// for the gate's acknowledgement.
//
// It fails closed. Whenever the gate does not hold the state the server
// wants (it is down, a push went unanswered, or the state is too large to
// send), the supervisor calls OnClosed, and the server sets the gated
// sheds' TAPs down; once a state is acknowledged it calls OnOpen. Remove
// returns only once the gate has acknowledged a state without the shed or
// is verifiably stopped, so the shed's address is never released while the
// gate may still hold its policy (R15).
//
// A gate of this server that it did not adopt and cannot verifiably stop (or
// a process table it cannot read to find one) is unresolved: it may hold any
// shed's policy, so until it is resolved no address is released (Remove
// refuses), no gate is started and the gated sheds stay closed; it is
// retried in the background. Every process is signalled only through a
// handle taken when it was identified (a pidfd, or the child's os.Process),
// never by a pid read again later.
//
// A change of the rules from the account service is pushed by Repush (plan
// 047 §3.3.8). Every push reports the fan-out generation of the catalog
// snapshot it was built from once the gate acknowledges it (Applied), and
// when the whole state is too large the sheds that name organization rule
// sets are left out (closed) rather than failing the gate for every shed.
package supervisor

import (
	"bufio"
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"maps"
	"net/netip"
	"os"
	"os/exec"
	"os/user"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"time"

	"github.com/charliek/shed/internal/config"
	"github.com/charliek/shed/internal/gate"
	"github.com/charliek/shed/internal/gate/channel"
	"github.com/charliek/shed/internal/gate/control"
	"github.com/charliek/shed/internal/gatepath"
	"github.com/charliek/shed/internal/netrules"
)

// InstanceEnv is the environment variable that carries the instance token
// to the gate (cmd/shed-gate reads it).
const InstanceEnv = "SHED_GATE_INSTANCE"

// Gate states for a shed (ShedState).
const (
	StateLoaded  = gate.ShedLoaded
	StateRefused = gate.ShedRefused
	// StateDown: the gate does not hold the server's current state (it is
	// not running, or a state was not acknowledged); the shed is closed.
	StateDown = "down"
)

// Defaults of the timing settings.
const (
	DefaultAckTimeout   = 10 * time.Second
	DefaultStartTimeout = 10 * time.Second
	DefaultStopGrace    = 2 * time.Second
	DefaultBackoffMin   = 500 * time.Millisecond
	DefaultBackoffMax   = 30 * time.Second
	// DefaultCloseWait bounds how long Close waits for a call to the gate
	// under way (its steps have bounds of their own, together up to about
	// a minute): past it the server's stop goes on, and the gate keeps
	// what it holds (plan 043 Q2).
	DefaultCloseWait = 5 * time.Second
	// stableAfter is how long a gate must have run for the backoff to start
	// again from its minimum after it fails.
	stableAfter = time.Minute
	// maxLogBytes is the size past which the gate's own log is rotated
	// (once, to <log>.1) when a gate starts.
	maxLogBytes = 4 << 20
)

// Config configures a supervisor.
type Config struct {
	// ServerName is the server's name: on the gate's command line, so a gate
	// can be told to be this server's (R16).
	ServerName string
	// Rules is the rule-set catalog the sheds' policies are resolved from
	// (control.BuildSetState): each push reads one snapshot of it.
	Rules netrules.Catalog
	// Build is the server's build (default channel.Build()); a gate of
	// another build is replaced.
	Build string
	// Binary is the shed-gate program (an absolute path).
	Binary string
	// User is the system user the gate runs as (network.gate.user).
	User string
	// ListenIP and Ports are where the gate listens: the bridge's gateway
	// and network.gate.ports.
	ListenIP netip.Addr
	Ports    gate.Ports
	// SocketPath is the control socket, in a directory of this server's
	// runtime directory that the supervisor makes and gives to the gate's
	// user.
	SocketPath string
	// RecordPath is the record, in the server's state directory.
	RecordPath string
	// AuditPath is the gate's audit log, in a directory the supervisor
	// makes and gives to the gate's user.
	AuditPath string
	// LogPath takes the gate's own output (opened by the server).
	LogPath string
	// ExtraArgs are added to the gate's command line (tests: --upstream).
	ExtraArgs []string

	// Env is added to the gate's environment (the gatetest build's
	// settings, plan 045 G16; nothing in a release).
	Env []string

	// Attach gives a shed's gate credentials, values and CA for each push
	// (plan 045 P2, P3; nil: none for any shed). Called with the
	// supervisor's lock held, for each running gated shed, on every push:
	// it must not call back into the supervisor.
	Attach func(sh *config.Shed) *control.ShedGate
	// OnHeld is told, after an acknowledged push that asked the gate to
	// keep a shed's values (plan 045 G10, P2), the credential names the
	// gate reports it holds for that shed (from status). Called with the
	// supervisor's lock held: it must not call back into the supervisor.
	OnHeld func(sh *config.Shed, names []string)
	// OnPushed is told, after an acknowledged push, for each shed whose
	// state carried its gate credentials' values (a list, not keep) and
	// that the gate did not refuse, what Attach gave it (plan 045 P2: the
	// values are held). Called with the supervisor's lock held: it must
	// not call back into the supervisor.
	OnPushed func(sh *config.Shed, g *control.ShedGate)

	// OnClosed is called when the gate stops holding the server's state
	// while gated sheds run: the server sets the gated sheds' TAPs down.
	// OnOpen is called after each acknowledged state: the server may set
	// them up. Both are called with the supervisor's lock held and must not
	// call back into it (Open is safe).
	OnClosed func(reason string)
	OnOpen   func()
	// Applied is told the fan-out generation of the rules (plan 047
	// §3.3.8, netrules.Snapshot.Gen) the gate now holds: after an
	// acknowledged push, the generation of the snapshot it was built from;
	// after a re-push skipped because the gate already holds that state,
	// the snapshot's; and once the gate is verifiably not running (every
	// gated shed then has no network), the catalog's current one. A gate
	// whose stop is not verified reports nothing. nil: none told. Called
	// with the supervisor's lock held: it must not block or call back into
	// the supervisor.
	Applied func(gen uint64)
	// Logf logs (default: nothing).
	Logf func(format string, args ...any)

	AckTimeout   time.Duration
	StartTimeout time.Duration
	StopGrace    time.Duration
	BackoffMin   time.Duration
	BackoffMax   time.Duration
	// CloseWait is how long Close waits for a call under way
	// (DefaultCloseWait).
	CloseWait time.Duration

	// Test seams.
	// ProcRoot is the process table ("" is /proc).
	ProcRoot string
	// MayStart, when set, is asked before a gate is started as uid: an
	// error refuses it (the server's fence holds another uid's traffic).
	MayStart func(uid uint32) error
	// LookupUser resolves User (default os/user).
	LookupUser func(name string) (uid, gid uint32, err error)
	// BuildState builds a set_state from one snapshot of Rules (default
	// control.BuildSetState).
	BuildState func(snap *netrules.Snapshot, id, generation uint64, sheds []control.StateShed) (*control.BuiltState, error)
	// Dial connects to the control socket (default channel.Dial).
	Dial func(ctx context.Context, path string) (*channel.Conn, error)
	// pin takes a handle on a process found in the process table (default:
	// a pidfd).
	pin pinFunc
	// child makes the handle of a gate this server started (default: its
	// os.Process, childProcess).
	child func(p *os.Process, exited <-chan struct{}) process
	// procAfterRead runs after each read of a process's file (tests).
	procAfterRead func(pid int, file string)
	// repushQueued runs in Repush before it takes the lock (tests).
	repushQueued func()
	// spawn starts the gate (default: exec, spawnGate).
	spawn func(ctx context.Context, s *Supervisor, uid, gid uint32, token string) (*spawned, error)
}

// Supervisor runs one server's gate. Its methods are safe for concurrent
// use; they make their changes one at a time.
type Supervisor struct {
	cfg   Config
	procs procTable
	logf  func(string, ...any)

	mu sync.Mutex
	// desired are the running gated sheds, by source address.
	desired map[netip.Addr]*config.Shed
	// dirty: desired has changed since the gate last acknowledged it.
	dirty bool
	// g is the gate this server may have running (nil: none, verifiably).
	g *running
	// gen is the last generation sent (or that the gate reported).
	gen uint64
	// holds are the addresses whose policy the gate may hold; holdsAll:
	// what the gate holds is not known (an adopted gate before its first
	// state, or a state that went unanswered).
	holds    map[netip.Addr]bool
	holdsAll bool
	// results are the gate's answers per shed of the last acknowledged
	// state.
	results map[netip.Addr]gate.ShedResult
	// excluded are the gated sheds the last acknowledged state left out
	// (closed) because, with the organization's rule sets they name, the
	// whole state is too large to send (plan 047 §3.3.8): by address, the
	// incarnation left out. Every push tries the whole state first, and
	// keeps them out only while it does not fit.
	excluded map[netip.Addr]string
	// logged keeps the warnings already logged (missing rule sets, refused
	// policies), by shed incarnation, so a push repeats none.
	logged map[string]bool
	// unresolved are gates of this server that it did not adopt and could
	// not verifiably stop, each held by its handle; unverified says why the
	// process table could not be searched for one. Either: a gate may hold
	// any shed's policy (see the package comment).
	unresolved []pinnedGate
	unverified string
	// suspects are processes the gate record names (by pid, start time,
	// user and control socket) that did not answer as that gate on its
	// socket (the peer's pid and user, hello with the recorded token):
	// they are never signalled, and while one runs a gate may hold any
	// shed's policy. Each is tried again (resolveLocked) until it answers
	// (then it is stopped) or exits.
	suspects []suspect
	// pending counts the creates holding the gate (Hold) before their
	// gated shed is added: while any does, the gate is kept running with
	// the state it has, empty included.
	pending int
	// Restart bookkeeping.
	attempts int
	upSince  time.Time
	closed   bool
	// closing is set first by Close, without the lock: no call starts
	// work once it is set, and nothing stops the gate.
	closing atomic.Bool

	open atomic.Bool
	wake chan struct{}
	quit chan struct{}
	wg   sync.WaitGroup
}

// running is a gate process of this server.
type running struct {
	id procIdent
	// proc is the handle taken when the gate was started or identified.
	proc     process
	instance string
	build    string
	conn     *channel.Conn
	// exited is closed when the process, started by this server, has been
	// reaped; nil for an adopted gate.
	exited  <-chan struct{}
	adopted bool
	failed  bool
	// acked is the digest of the sheds' states (stateDigest) this gate
	// last acknowledged (nil: none yet): a re-push that builds the same is
	// not sent.
	acked *[32]byte
}

// spawned is a gate the supervisor started, before it connected to it: its
// pid and start time (read before it could be reaped), and its handle.
type spawned struct {
	pid    int
	start  uint64
	proc   process
	exited <-chan struct{}
}

// New returns a supervisor; nothing runs until a gated shed is added (or a
// gate is adopted).
func New(cfg Config) (*Supervisor, error) {
	switch {
	case cfg.ServerName == "":
		return nil, errors.New("gate supervisor: no server name")
	case !cfg.ListenIP.Is4():
		return nil, errors.New("gate supervisor: the listen address is not IPv4")
	case cfg.SocketPath == "" || cfg.RecordPath == "" || cfg.AuditPath == "" || cfg.LogPath == "":
		return nil, errors.New("gate supervisor: a path is missing")
	case cfg.User == "":
		return nil, errors.New("gate supervisor: no gate user")
	case cfg.Rules == nil:
		return nil, errors.New("gate supervisor: no rule-set catalog")
	}
	if cfg.Build == "" {
		cfg.Build = channel.Build()
	}
	if cfg.ProcRoot == "" {
		cfg.ProcRoot = "/proc"
	}
	if cfg.LookupUser == nil {
		cfg.LookupUser = lookupUser
	}
	if cfg.BuildState == nil {
		cfg.BuildState = control.BuildSetState
	}
	if cfg.Dial == nil {
		cfg.Dial = channel.Dial
	}
	if cfg.OnClosed == nil {
		cfg.OnClosed = func(string) {}
	}
	if cfg.OnOpen == nil {
		cfg.OnOpen = func() {}
	}
	for _, d := range []struct {
		v   *time.Duration
		def time.Duration
	}{
		{&cfg.AckTimeout, DefaultAckTimeout}, {&cfg.StartTimeout, DefaultStartTimeout},
		{&cfg.StopGrace, DefaultStopGrace}, {&cfg.BackoffMin, DefaultBackoffMin}, {&cfg.BackoffMax, DefaultBackoffMax},
		{&cfg.CloseWait, DefaultCloseWait},
	} {
		if *d.v <= 0 {
			*d.v = d.def
		}
	}
	procs := procTable{root: cfg.ProcRoot, afterRead: cfg.procAfterRead}
	if cfg.pin == nil {
		cfg.pin = pidfdPin
	}
	if cfg.child == nil {
		cfg.child = func(p *os.Process, exited <-chan struct{}) process { return childProcess{p: p, exited: exited} }
	}
	if cfg.spawn == nil {
		cfg.spawn = spawnGate
	}
	logf := cfg.Logf
	if logf == nil {
		logf = func(string, ...any) {}
	}
	s := &Supervisor{
		cfg:     cfg,
		procs:   procs,
		logf:    logf,
		desired: map[netip.Addr]*config.Shed{},
		holds:   map[netip.Addr]bool{},
		logged:  map[string]bool{},
		wake:    make(chan struct{}, 1),
		quit:    make(chan struct{}),
	}
	s.wg.Add(1)
	go s.restarter()
	return s, nil
}

// unavailable wraps err as the network-enforcement-unavailable error the
// API answers 503.
func unavailable(format string, args ...any) error {
	return fmt.Errorf("%w: the gate: %s", config.ErrNetworkEnforcementUnavailableSentinel, fmt.Sprintf(format, args...))
}

// unavailableErr wraps err (kept for errors.As) the same way.
func unavailableErr(err error) error {
	if errors.Is(err, config.ErrNetworkEnforcementUnavailableSentinel) {
		return err
	}
	return fmt.Errorf("%w: the gate: %w", config.ErrNetworkEnforcementUnavailableSentinel, err)
}

// Open reports whether the gate holds the server's current state (the last
// state was acknowledged and the gate still runs). It takes no lock.
func (s *Supervisor) Open() bool { return s.open.Load() }

// ShedState is the gate's state for sh, the shed at addr: StateLoaded or
// StateRefused with the reason, StateDown when the gate does not hold the
// server's state, or "" when the shed at addr is not one the supervisor
// runs or is not sh's incarnation (its name and created_at). The caller
// loaded sh as one its caller may see; an address is reused once a shed
// stops, so another shed's state and reason are never answered for it.
func (s *Supervisor) ShedState(addr netip.Addr, sh *config.Shed) (state, reason string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	cur, ok := s.desired[addr]
	if !ok || cur == nil || sh == nil || cur.Name != sh.Name || !cur.CreatedAt.Equal(sh.CreatedAt) {
		return "", ""
	}
	if s.unresolvedLocked() {
		return StateDown, "an earlier gate of this server may still run"
	}
	if !s.open.Load() || s.dirty {
		return StateDown, "the gate does not hold this server's current state"
	}
	if inc, ok := s.excluded[addr]; ok && inc == s.incarnationLocked(addr) {
		return StateDown, ReasonOrganizationTooLarge
	}
	r, ok := s.results[addr]
	if !ok {
		return StateDown, "the gate has no state for this shed"
	}
	return r.State, r.Reason
}

// Hold is a gated shed's create asking, before it starts, that the gate
// run and hold the server's state: it starts the gate if none runs (as Add
// would), and returns once the gate has acknowledged the state, empty
// included. It fails (wrapping config.ErrNetworkEnforcementUnavailableSentinel)
// where Add would: the server is stopping, an earlier gate may still run, or
// the gate cannot start or does not acknowledge (handled as Add handles it).
//
// While a create holds the gate it is not stopped for having no gated shed.
// release ends the hold (once; later calls do nothing): with no other hold
// and no gated shed added, the gate is stopped again, so a create that
// failed before its shed was added leaves no gate running.
func (s *Supervisor) Hold(ctx context.Context) (release func(), err error) {
	if s.closing.Load() {
		return nil, unavailable("the server is stopping")
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.stoppingLocked() {
		return nil, unavailable("the server is stopping")
	}
	s.pending++
	healthy := s.g != nil && !s.g.failed && s.g.conn != nil && s.g.conn.Err() == nil
	if !healthy || s.dirty || !s.open.Load() {
		if err := s.syncLocked(ctx, true); err != nil {
			s.pending--
			s.failLocked(err.Error())
			return nil, unavailableErr(err)
		}
	}
	var once sync.Once
	return func() { once.Do(s.releaseHold) }, nil
}

// releaseHold ends one Hold.
func (s *Supervisor) releaseHold() {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.pending--
	if s.pending > 0 || len(s.desired) > 0 || s.stoppingLocked() || s.g == nil {
		return
	}
	if err := s.stopLocked("no gated shed is running"); err != nil {
		s.logf("ERROR: gate: %v", err)
		s.attempts++
		s.kick()
	}
}

// Running reports whether a gate of this server may be running.
func (s *Supervisor) Running() bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.g != nil
}

// PID is the running gate's pid (0 when none).
func (s *Supervisor) PID() int {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.g == nil {
		return 0
	}
	return s.g.id.pid
}

// Close stops the supervisor's own goroutines and closes its connection.
// It leaves the gate running (plan 043 Q2): the next server adopts it.
// From its first instruction no call starts work (Add, Hold, Replace and
// Remove refuse, and nothing stops the gate); a call under way is waited
// for CloseWait at most: past it Close returns, logged, with the
// connection left open (the process's exit ends it) and the gate keeping
// what it holds.
func (s *Supervisor) Close() {
	s.closing.Store(true)
	if !s.lockWithin(s.cfg.CloseWait) {
		s.logf("Warning: gate: a call to the gate was still under way after %s at the server's stop; the gate is left running with the state it holds", s.cfg.CloseWait)
		return
	}
	if s.closed {
		s.mu.Unlock()
		return
	}
	s.closed = true
	close(s.quit)
	if s.g != nil && s.g.conn != nil {
		s.g.conn.Close()
	}
	s.mu.Unlock()
	s.wg.Wait()
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.g != nil {
		s.g.proc.Release()
	}
	for _, u := range s.unresolved {
		u.proc.Release()
	}
	s.unresolved = nil
}

// lockWithin takes s.mu, waiting d at most: whether it was taken.
func (s *Supervisor) lockWithin(d time.Duration) bool {
	if s.mu.TryLock() {
		return true
	}
	deadline := time.Now().Add(d)
	t := time.NewTicker(10 * time.Millisecond)
	defer t.Stop()
	for range t.C {
		if s.mu.TryLock() {
			return true
		}
		if time.Now().After(deadline) {
			return false
		}
	}
	return false
}

// stoppingLocked: Close was called (the server is stopping); nothing
// starts work, and the gate is never stopped, from then on.
func (s *Supervisor) stoppingLocked() bool {
	return s.closed || s.closing.Load()
}

// unresolvedLocked reports whether a gate of this server may run that it
// neither runs nor has verifiably stopped.
func (s *Supervisor) unresolvedLocked() bool {
	return len(s.unresolved) > 0 || s.unverified != "" || len(s.suspects) > 0
}

// suspect is a process the gate record names that could not be
// authenticated as the gate (Supervisor.suspects).
type suspect struct {
	id       procIdent
	socket   string
	instance string
	why      string
}

// addSuspect keeps the recorded process rec names, which did not answer as
// its gate, and marks it durably. It is never signalled.
func (s *Supervisor) addSuspect(id procIdent, rec *Record, why string) {
	for i, u := range s.suspects {
		if u.id == id {
			s.suspects[i].why = why
			return
		}
	}
	s.suspects = append(s.suspects, suspect{id: id, socket: rec.Socket, instance: rec.Instance, why: why})
	s.logf("ERROR: gate: pid %d, which the gate record names, does not answer as this server's gate on %s (%s); it is not signalled, and no gated shed's address is released or traffic admitted until it answers or exits (retrying)", id.pid, rec.Socket, why)
	s.markLocked()
}

// isSuspect reports whether id is a suspect (the sweep leaves it alone).
func (s *Supervisor) isSuspect(id procIdent) bool {
	return slices.ContainsFunc(s.suspects, func(u suspect) bool { return u.id == id })
}

// Adopt is called once at server start, before Replace. It finds the gate
// the record names and adopts it only when all of these agree (R16): the
// process at the recorded pid has the recorded start time, is a shed-gate
// with the recorded control socket on its command line running as the
// recorded user (the configured gate user), the socket's peer is that pid
// and user, and hello answers the recorded instance token and this
// server's build and protocol. A recorded process that does not answer on
// its socket as that gate (peer, token) is never signalled: it is a
// suspect, unresolved until it answers or exits. A gate that answers but
// has other settings or another build is stopped; one whose record does not
// match is never signalled. Every other gate of this server (a shed-gate
// with this server's control socket on its command line, as the gate user;
// the socket's path is in the server's own runtime directory, so another
// server of the same name is not matched) is stopped too. A gate of this server that cannot
// be verifiably stopped (or a process that cannot be read) stays unresolved,
// with the record kept, and Adopt returns an error; it is retried in the
// background.
func (s *Supervisor) Adopt(ctx context.Context) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.stoppingLocked() {
		return unavailable("the server is stopping")
	}
	if s.g != nil {
		return nil
	}
	uid, _, uerr := s.cfg.LookupUser(s.cfg.User)
	rec, err := readRecord(s.cfg.RecordPath)
	// A record, readable or not, or the mark of an unresolved gate: a gate
	// of this server may run, so it is searched for. Neither is removed
	// before that search is verified.
	hadRecord := rec != nil || err != nil || markerExists(s.cfg.RecordPath)
	if err != nil {
		// An unreadable record names no process; the sweep below finds any
		// gate of this server. It is kept until that sweep is verified.
		s.logf("Warning: gate: %v; not adopting any gate", err)
	}
	if rec != nil {
		if g := s.adoptRecord(ctx, rec, uid, uerr); g != nil {
			s.g = g
			s.holdsAll = true
			s.watch(g)
			s.logf("Gate: adopted the running gate (pid %d, build %s)", g.id.pid, g.build)
		}
	}
	switch {
	case hadRecord && uerr == nil:
		// With no record, a gate of this server that runs anyway (its
		// record lost) is searched for before a gate is started
		// (ensureLocked) and before a gated shed's address is released
		// (Remove): an open-only server reads nothing more at start.
		_ = s.sweepLocked(uid)
	case hadRecord && rec == nil:
		// No readable record to name the gate's user, and no user to
		// search by.
		s.setUnverified(fmt.Sprintf("the gate record cannot be read and the gate user %q cannot be resolved (%v)", s.cfg.User, uerr))
	}
	if !s.unresolvedLocked() {
		s.clearMarkLocked()
		if s.g == nil {
			_ = removeRecord(s.cfg.RecordPath)
		}
	}
	if s.unresolvedLocked() {
		s.kick()
		return s.unresolvedErr()
	}
	return nil
}

// unresolvedErr describes the unresolved gates (503).
func (s *Supervisor) unresolvedErr() error {
	var parts []string
	for _, u := range s.unresolved {
		parts = append(parts, fmt.Sprintf("pid %d", u.id.pid))
	}
	for _, u := range s.suspects {
		parts = append(parts, fmt.Sprintf("pid %d, not verified as the gate (%s)", u.id.pid, u.why))
	}
	if s.unverified != "" {
		parts = append(parts, s.unverified)
	}
	return unavailable("an earlier gate of this server may still run and hold any shed's policy (%s); retrying", strings.Join(parts, "; "))
}

// addUnresolved keeps g (a gate of this server it could not stop) until it
// is verifiably stopped, and marks it durably.
func (s *Supervisor) addUnresolved(g pinnedGate) {
	for _, u := range s.unresolved {
		if u.id == g.id {
			g.proc.Release()
			return
		}
	}
	s.unresolved = append(s.unresolved, g)
	s.markLocked()
}

// setUnverified records why a gate of this server may run unseen, and
// marks it durably.
func (s *Supervisor) setUnverified(why string) {
	s.unverified = why
	s.markLocked()
}

// markLocked writes the durable mark of the unresolved state: a server
// started next searches for this server's gates even with no record.
func (s *Supervisor) markLocked() {
	var parts []string
	for _, u := range s.unresolved {
		parts = append(parts, fmt.Sprintf("pid %d", u.id.pid))
	}
	for _, u := range s.suspects {
		parts = append(parts, fmt.Sprintf("pid %d (not verified)", u.id.pid))
	}
	if s.unverified != "" {
		parts = append(parts, s.unverified)
	}
	if err := writeMarker(s.cfg.RecordPath, strings.Join(parts, "; ")); err != nil {
		s.logf("ERROR: gate: write %s: %v", markerPath(s.cfg.RecordPath), err)
	}
}

// clearMarkLocked removes the mark once nothing is unresolved.
func (s *Supervisor) clearMarkLocked() {
	if err := removeMarker(s.cfg.RecordPath); err != nil {
		s.logf("Warning: gate: remove %s: %v", markerPath(s.cfg.RecordPath), err)
	}
}

// searchLocked looks for a gate of this server that it does not run (the
// sweep), for a gated shed's removal with no gate running: its record may
// have been lost. A gate it cannot stop, or a search it cannot complete, is
// unresolved. A gate user that does not exist, with no record or mark,
// can run no gate.
func (s *Supervisor) searchLocked() error {
	uid, _, err := s.cfg.LookupUser(s.cfg.User)
	if err != nil {
		var unknown user.UnknownUserError
		rec, rerr := readRecord(s.cfg.RecordPath)
		if errors.As(err, &unknown) && rec == nil && rerr == nil && !markerExists(s.cfg.RecordPath) {
			return nil
		}
		s.setUnverified(fmt.Sprintf("the gate user %q cannot be resolved to search for an earlier gate (%v)", s.cfg.User, err))
		return s.unresolvedErr()
	}
	return s.sweepLocked(uid)
}

// adoptRecord checks the gate rec names and returns it when it can be
// adopted. A gate that is this server's by the record but cannot be adopted
// is stopped, and is unresolved when it cannot be.
func (s *Supervisor) adoptRecord(ctx context.Context, rec *Record, uid uint32, uerr error) *running {
	if rec.Server != s.cfg.ServerName {
		s.logf("Gate: the gate record is server %q's, not this server's; not adopted", rec.Server)
		return nil
	}
	pg, ok, err := s.procs.identify(s.cfg.pin, rec.PID, rec.Socket, rec.UID, rec.Start)
	if err != nil {
		s.setUnverified(fmt.Sprintf("cannot read pid %d, which the gate record names (%v)", rec.PID, err))
		s.logf("ERROR: gate: %s; not adopted, not signalled, and retried", s.unverified)
		return nil
	}
	if !ok {
		s.logf("Gate: the gate record names pid %d, which is gone or is not this server's gate; not adopted", rec.PID)
		return nil
	}
	id := pg.id
	// The process is the record's by its pid, start time, user and control
	// socket. It is signalled only once it answers as that gate on that
	// socket (the peer is its pid and user, and hello answers the recorded
	// token), whatever its settings: one that does not is left alone.
	conn, build, generation, hsReason, legacy := s.handshake(ctx, rec.Socket, id, rec.Instance)
	if hsReason != "" {
		pg.proc.Release()
		s.addSuspect(id, rec, hsReason)
		return nil
	}
	// From here the process is this server's gate, by its record and its
	// answer.
	reason := ""
	switch {
	case legacy:
		// It answered the recorded token in the earlier protocol (an
		// upgrade): this server cannot give it a state, so it is replaced.
		reason = fmt.Sprintf("it speaks control protocol %d and this server %d; replacing it", channel.LegacyProtocolVersion, control.ProtocolVersion)
	case uerr != nil:
		reason = fmt.Sprintf("the gate user %q cannot be resolved (%v)", s.cfg.User, uerr)
	case uid != rec.UID:
		reason = fmt.Sprintf("it runs as uid %d, and the gate user %q is now uid %d", rec.UID, s.cfg.User, uid)
	case rec.Socket != s.cfg.SocketPath:
		reason = fmt.Sprintf("its control socket %s is not the configured %s", rec.Socket, s.cfg.SocketPath)
	case rec.Listen != s.cfg.ListenIP.String() || rec.Ports != s.cfg.Ports:
		reason = fmt.Sprintf("it listens on %s %+v, and the config says %s %+v", rec.Listen, rec.Ports, s.cfg.ListenIP, s.cfg.Ports)
	case build != s.cfg.Build:
		reason = fmt.Sprintf("it is build %s and this server is build %s; replacing it", build, s.cfg.Build)
	case !slices.Equal(rec.Args, s.cfg.ExtraArgs):
		reason = fmt.Sprintf("it was started with %q and this server gives it %q (the host's resolvers changed); replacing it", rec.Args, s.cfg.ExtraArgs)
	}
	if reason != "" && conn != nil {
		conn.Close()
	}
	if reason != "" {
		s.logf("Gate: not adopting the gate (pid %d): %s; stopping it", rec.PID, reason)
		if ok, err := stopProcess(pg.proc, s.cfg.StopGrace); !ok {
			s.logf("ERROR: gate: could not stop pid %d (%v); it may hold any shed's policy, so no address is released until it is stopped (retrying)", rec.PID, err)
			s.addUnresolved(pg)
		} else {
			pg.proc.Release()
		}
		return nil
	}
	if generation > s.gen {
		s.gen = generation
	}
	return &running{id: id, proc: pg.proc, instance: rec.Instance, build: build, conn: conn, adopted: true}
}

// handshake connects to the gate at socket and checks that it is id: the
// socket's peer is id's pid and user, hello answers instance and the
// protocol. It returns the connection, the gate's build and last generation,
// or the reason it is not that gate (and no connection). legacy is a gate
// that is id by the same checks but speaks the earlier control protocol: it
// comes with no connection, and is only ever stopped.
func (s *Supervisor) handshake(ctx context.Context, socket string, id procIdent, instance string) (*channel.Conn, string, uint64, string, bool) {
	h := handshakeAt(ctx, s.cfg.Dial, s.cfg.AckTimeout, socket, filepath.Dir(s.cfg.SocketPath), id, instance)
	return h.conn, h.build, h.generation, h.reason, h.legacy
}

// shake is a handshake's outcome. answered is false when nothing answered
// on the socket (the connection failed).
type shake struct {
	conn       *channel.Conn
	build      string
	generation uint64
	reason     string
	answered   bool
	legacy     bool
}

// handshakeAt is handshake with its dialler and time limit. A gate that
// refuses the hello as a protocol it does not speak is asked again, on a
// new connection, in the earlier protocol (an upgrade left the earlier
// gate running), but only when its socket is in this deployment's runtime
// directory (home: the configured socket's directory), so a record copied
// from another deployment never has its gate authenticated or signalled
// that way: every check is made again (the peer's pid and user, the
// recorded token), and a gate that passes them is legacy.
func handshakeAt(ctx context.Context, dial func(context.Context, string) (*channel.Conn, error), limit time.Duration, socket, home string, id procIdent, instance string) shake {
	ctx, cancel := context.WithTimeout(ctx, limit)
	defer cancel()
	conn, err := dial(ctx, socket)
	if err != nil {
		return shake{reason: fmt.Sprintf("cannot connect to %s (%v)", socket, err)}
	}
	build, generation, reason, older := checkHandshake(ctx, conn, id, instance, control.ProtocolVersion)
	if older {
		if filepath.Clean(filepath.Dir(socket)) != filepath.Clean(home) {
			return shake{reason: fmt.Sprintf("it speaks control protocol %d on %s, outside this server's runtime directory %s", channel.LegacyProtocolVersion, socket, home), answered: true}
		}
		conn, err = dial(ctx, socket)
		if err != nil {
			return shake{reason: fmt.Sprintf("cannot connect to %s again (%v)", socket, err), answered: true}
		}
		_, _, reason, _ = checkHandshake(ctx, conn, id, instance, channel.LegacyProtocolVersion)
		if reason != "" {
			return shake{reason: reason, answered: true}
		}
		conn.Close()
		return shake{answered: true, legacy: true}
	}
	if reason != "" {
		return shake{reason: reason, answered: true}
	}
	return shake{conn: conn, build: build, generation: generation, answered: true}
}

// checkHandshake checks that conn is id's and answers instance in protocol
// (closing it when not). older is a gate whose peer is id's that refused
// protocol as one it does not speak (the connection closed, no reason).
// In the earlier protocol it asks hello only.
func checkHandshake(ctx context.Context, conn *channel.Conn, id procIdent, instance string, protocol int) (build string, generation uint64, reason string, older bool) {
	if p := conn.Peer(); p.PID != id.pid || p.UID != id.uid {
		conn.Close()
		return "", 0, fmt.Sprintf("the socket's peer is pid %d, uid %d, not pid %d, uid %d", p.PID, p.UID, id.pid, id.uid), false
	}
	hello, err := conn.HelloAs(ctx, protocol)
	if err != nil {
		conn.Close()
		var ce *control.Error
		if protocol == control.ProtocolVersion && errors.As(err, &ce) && ce.Code == control.CodeUnsupportedVersion {
			return "", 0, "", true
		}
		return "", 0, fmt.Sprintf("hello failed (%v)", err), false
	}
	if hello.Instance != instance {
		conn.Close()
		return "", 0, "it answered another instance token", false
	}
	if protocol != control.ProtocolVersion {
		return hello.Build, 0, "", false
	}
	st, err := conn.Status(ctx)
	if err != nil {
		conn.Close()
		return "", 0, fmt.Sprintf("status failed (%v)", err), false
	}
	return hello.Build, st.Generation, "", false
}

// sweepLocked stops every gate of this server (a shed-gate with this
// server's name, running as uid) other than the one it runs. A gate it
// cannot stop is kept unresolved; a process table it cannot read leaves the
// search unverified.
func (s *Supervisor) sweepLocked(uid uint32) error {
	gates, err := s.procs.serversGates(s.cfg.pin, s.cfg.SocketPath, uid)
	if err != nil {
		s.setUnverified(fmt.Sprintf("cannot read the process table for an earlier gate (%v)", err))
		s.logf("ERROR: gate: %s; retrying", s.unverified)
		return s.unresolvedErr()
	}
	s.unverified = ""
	for _, g := range gates {
		if (s.g != nil && s.g.id == g.id) || s.isSuspect(g.id) {
			g.proc.Release()
			continue
		}
		s.logf("Gate: pid %d is a gate of this server that it did not adopt; stopping it", g.id.pid)
		if ok, err := stopProcess(g.proc, s.cfg.StopGrace); !ok {
			s.logf("ERROR: gate: could not stop pid %d (%v); it may hold any shed's policy, so no address is released until it is stopped (retrying)", g.id.pid, err)
			s.addUnresolved(g)
			continue
		}
		g.proc.Release()
		s.dropUnresolved(g.id)
	}
	if s.unresolvedLocked() {
		return s.unresolvedErr()
	}
	return nil
}

// resolveSuspectsLocked tries each suspect again: one that is gone (or is
// no longer the recorded process) is dropped; one that now answers as the
// recorded gate on its socket is stopped (unresolved when it cannot be);
// one that still does not stays, never signalled.
func (s *Supervisor) resolveSuspectsLocked() {
	left := s.suspects[:0:0]
	for _, u := range s.suspects {
		pg, ok, err := s.procs.identify(s.cfg.pin, u.id.pid, u.socket, u.id.uid, u.id.start)
		if err != nil {
			left = append(left, u)
			continue
		}
		if !ok {
			s.logf("Gate: pid %d, which did not answer as the gate, is gone", u.id.pid)
			continue
		}
		conn, _, _, why, _ := s.handshake(context.Background(), u.socket, pg.id, u.instance)
		if why != "" {
			pg.proc.Release()
			u.why = why
			left = append(left, u)
			continue
		}
		if conn != nil {
			conn.Close()
		}
		s.logf("Gate: pid %d now answers as the recorded gate; stopping it", u.id.pid)
		if stopped, _ := stopProcess(pg.proc, s.cfg.StopGrace); stopped {
			pg.proc.Release()
		} else {
			s.addUnresolved(pg)
		}
	}
	s.suspects = left
}

// dropUnresolved forgets an unresolved gate that is gone.
func (s *Supervisor) dropUnresolved(id procIdent) {
	for i, u := range s.unresolved {
		if u.id == id {
			u.proc.Release()
			s.unresolved = slices.Delete(s.unresolved, i, i+1)
			return
		}
	}
}

// resolveLocked stops the unresolved gates again (through the handles
// taken when they were found) and repeats a search that could not read the
// process table. Once nothing is unresolved and no gate runs, the record
// goes. It returns an error while anything is unresolved.
func (s *Supervisor) resolveLocked() error {
	if !s.unresolvedLocked() {
		return nil
	}
	left := s.unresolved[:0:0]
	for _, u := range s.unresolved {
		if ok, _ := stopProcess(u.proc, s.cfg.StopGrace); ok {
			s.logf("Gate: the earlier gate (pid %d) is stopped", u.id.pid)
			u.proc.Release()
			continue
		}
		left = append(left, u)
	}
	s.unresolved = left
	s.resolveSuspectsLocked()
	if s.unverified != "" {
		uid, _, err := s.cfg.LookupUser(s.cfg.User)
		if err != nil {
			s.setUnverified(fmt.Sprintf("the gate user %q cannot be resolved to search for an earlier gate (%v)", s.cfg.User, err))
			return s.unresolvedErr()
		}
		if s.g == nil {
			// The record's process, read again (Adopt could not).
			if rec, _ := readRecord(s.cfg.RecordPath); rec != nil && rec.Server == s.cfg.ServerName {
				pg, ok, err := s.procs.identify(s.cfg.pin, rec.PID, rec.Socket, rec.UID, rec.Start)
				if err != nil {
					s.setUnverified(fmt.Sprintf("cannot read pid %d, which the gate record names (%v)", rec.PID, err))
					return s.unresolvedErr()
				}
				if ok {
					// Signalled only once it answers as the recorded gate.
					if conn, _, _, why, _ := s.handshake(context.Background(), rec.Socket, pg.id, rec.Instance); why != "" {
						pg.proc.Release()
						s.addSuspect(pg.id, rec, why)
					} else {
						if conn != nil {
							conn.Close()
						}
						if stopped, _ := stopProcess(pg.proc, s.cfg.StopGrace); stopped {
							pg.proc.Release()
						} else {
							s.addUnresolved(pg)
						}
					}
				}
			}
		}
		if err := s.sweepLocked(uid); err != nil {
			return err
		}
	}
	if s.unresolvedLocked() {
		return s.unresolvedErr()
	}
	s.logf("Gate: no earlier gate of this server runs any more")
	s.clearMarkLocked()
	if s.g == nil {
		_ = removeRecord(s.cfg.RecordPath)
		// Verifiably no gate of this server runs now: a generation fanned
		// out while one was unresolved (which Repush did not report) is
		// reported here, even with no gated shed left to push.
		s.reportDownLocked()
	}
	return nil
}

// Replace sets the whole state (at server start, the running gated sheds)
// and pushes it. On failure the gated sheds are closed (OnClosed) and the
// gate is restarted in the background.
func (s *Supervisor) Replace(ctx context.Context, sheds map[netip.Addr]*config.Shed) error {
	if s.closing.Load() {
		return unavailable("the server is stopping")
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.stoppingLocked() {
		// The gate outlives the server (plan 043 Q2): nothing is pushed
		// once the supervisor is closed.
		return unavailable("the server is stopping")
	}
	s.desired = maps.Clone(sheds)
	if s.desired == nil {
		s.desired = map[netip.Addr]*config.Shed{}
	}
	s.dirty = true
	if err := s.syncLocked(ctx, true); err != nil {
		s.failLocked(err.Error())
		return err
	}
	return nil
}

// Add adds or replaces a running gated shed at addr and pushes the state;
// it returns once the gate has acknowledged it. On failure the shed is not
// added. A state too large to send leaves the gate on its last acknowledged
// state (which does not admit the shed); any other failure closes the gated
// sheds and restarts the gate.
func (s *Supervisor) Add(ctx context.Context, addr netip.Addr, sh *config.Shed) error {
	if !addr.Is4() || sh == nil {
		return errors.New("gate: a shed needs an IPv4 address and a record")
	}
	if s.closing.Load() {
		return unavailable("the server is stopping")
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.stoppingLocked() {
		return unavailable("the server is stopping")
	}
	prev, had := s.desired[addr]
	s.desired[addr] = sh
	s.dirty = true
	// An Add makes no new exclusion: a shed whose state does not fit is
	// refused below (the exclusions already in force are kept).
	err := s.syncLocked(ctx, false)
	if err == nil {
		return nil
	}
	if had {
		s.desired[addr] = prev
	} else {
		delete(s.desired, addr)
	}
	var tooLarge *control.StateTooLargeError
	if errors.As(err, &tooLarge) && s.g != nil && !s.g.failed && s.g.conn.Err() == nil && !s.holdsAll {
		// Nothing was sent: the gate keeps the state it acknowledged, which
		// is the restored one.
		s.dirty = false
		s.logf("ERROR: gate: the state with shed %s cannot be sent (%v); the shed is not started, and the other gated sheds keep their state", sh.Name, err)
		return unavailableErr(err)
	}
	s.failLocked(err.Error())
	return unavailableErr(err)
}

// SetExtraArgs changes the gate's extra arguments (its resolvers, which the
// fence allows). A running gate started with others is replaced: it is
// stopped as a failed gate is (the gated sheds are closed until the new one
// holds the server's state), and started again with these.
func (s *Supervisor) SetExtraArgs(args []string) {
	if s.closing.Load() {
		return
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.stoppingLocked() || slices.Equal(s.cfg.ExtraArgs, args) {
		// Once closed, the gate is left as it runs (plan 043 Q2): the next
		// server reads the resolvers again.
		return
	}
	s.cfg.ExtraArgs = slices.Clone(args)
	if s.g != nil {
		s.failLocked("its resolvers changed (the host's resolv.conf); restarting it with the new ones")
	}
}

// Remove removes the shed at addr and pushes the state. It returns nil only
// once the gate has acknowledged a state without it, or the gate is
// verifiably stopped (or never held it): only then may the shed's address be
// released (R15). Otherwise it returns an error and the caller must not
// release the address.
func (s *Supervisor) Remove(ctx context.Context, addr netip.Addr) error {
	if s.closing.Load() {
		return unavailable("the server is stopping: the address %s is kept", addr)
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.stoppingLocked() {
		// The gate outlives the server (plan 043 Q2): nothing is pushed,
		// and the gate never stopped, once the supervisor is closed. The
		// address is kept.
		return unavailable("the server is stopping: the address %s is kept", addr)
	}
	if _, ok := s.desired[addr]; ok {
		delete(s.desired, addr)
		s.dirty = true
	}
	// An unresolved earlier gate may hold this address's policy: tried
	// again here, and while it lasts the address is kept.
	if err := s.resolveLocked(); err != nil {
		s.failLocked(err.Error())
		return fmt.Errorf("the address %s is kept: %w", addr, err)
	}
	if s.g == nil {
		// No gate runs that this server knows of: one whose record was lost
		// (or that is unreadable) may, so the address is released only after
		// a search that finds none, or stops it.
		if err := s.searchLocked(); err != nil {
			s.failLocked(err.Error())
			return fmt.Errorf("the address %s is kept: %w", addr, err)
		}
		return nil
	}
	mayHold := s.holdsAll || s.holds[addr]
	if !mayHold && !s.dirty {
		return nil
	}
	err := s.syncLocked(ctx, true)
	if err == nil {
		return nil
	}
	s.failLocked(err.Error())
	if s.unresolvedLocked() {
		return fmt.Errorf("the address %s is kept: %w", addr, s.unresolvedErr())
	}
	if s.g == nil || !mayHold {
		return nil
	}
	return unavailable("the gate did not acknowledge forgetting the shed at %s and could not be stopped: %v", addr, err)
}

// syncLocked makes the gate hold desired: with no shed it stops the gate;
// otherwise it starts one if none runs and pushes the whole state.
// mayExclude lets the push leave out the sheds that name organization rule
// sets when the whole state is too large (buildLocked).
func (s *Supervisor) syncLocked(ctx context.Context, mayExclude bool) error {
	// A caller's cancel (a client gone, the server stopping) never reaches
	// the gate (plan 043 Q2, plan 045): a call cut off halfway leaves what
	// the gate holds unknown, and the gate would be stopped as a failed one,
	// closing every gated shed. Its deadline goes with it: every step has
	// its own bound (StartTimeout, the handshake's, AckTimeout), and Close
	// waits CloseWait at most for a call under way.
	ctx = context.WithoutCancel(ctx)
	// No gate is started, and no state pushed, while an earlier gate may
	// still run.
	if err := s.resolveLocked(); err != nil {
		return err
	}
	if len(s.desired) == 0 && s.pending == 0 {
		s.dirty = false
		if s.g == nil {
			return nil
		}
		return s.stopLocked("no gated shed is running")
	}
	if s.g == nil || s.g.failed || s.g.conn == nil || s.g.conn.Err() != nil {
		// Check that the state can be sent before starting a gate for it.
		if _, _, err := s.buildLocked(s.cfg.Rules.Snapshot(), 0, s.gen+1, s.stateSheds(), mayExclude); err != nil {
			return err
		}
		if err := s.ensureLocked(ctx); err != nil {
			return err
		}
	}
	return s.pushLocked(ctx, mayExclude)
}

// stateSheds lists desired for BuildSetState.
func (s *Supervisor) stateSheds() []control.StateShed {
	out := make([]control.StateShed, 0, len(s.desired))
	for addr, sh := range s.desired {
		st := control.StateShed{Addr: addr, Shed: sh}
		if s.cfg.Attach != nil {
			st.Gate = s.cfg.Attach(sh)
		}
		out = append(out, st)
	}
	slices.SortFunc(out, func(a, b control.StateShed) int { return a.Addr.Compare(b.Addr) })
	return out
}

// pushLocked sends the whole state with a new generation and waits for the
// acknowledgement. A stale generation (the gate applied a newer one, from an
// earlier server) is answered once by reading the gate's generation and
// sending again. Every shed's policy, in each attempt, is resolved from one
// snapshot of the rule-set catalog, taken here: a change to the catalog
// while the push is under way is never half sent. The acknowledgement
// reports that snapshot's generation (Config.Applied).
func (s *Supervisor) pushLocked(ctx context.Context, mayExclude bool) error {
	return s.pushStateLocked(ctx, s.cfg.Rules.Snapshot(), s.stateSheds(), mayExclude)
}

// pushStateLocked is pushLocked for the snapshot snap and the sheds sheds
// (stateSheds) its caller has already taken.
func (s *Supervisor) pushStateLocked(ctx context.Context, snap *netrules.Snapshot, sheds []control.StateShed, mayExclude bool) error {
	for attempt := 0; ; attempt++ {
		gen := s.gen + 1
		var built *control.BuiltState
		var excluded map[netip.Addr]bool
		pctx, cancel := context.WithTimeout(ctx, s.cfg.AckTimeout)
		res, err := s.g.conn.SetState(pctx, func(id uint64) ([]byte, *control.SetStateParams, error) {
			b, out, err := s.buildLocked(snap, id, gen, sheds, mayExclude)
			if err != nil {
				return nil, nil, err
			}
			built, excluded = b, out
			s.gen = gen
			// Sent from here on: until it is answered the gate may hold
			// any of these.
			for addr := range b.Params.Sheds {
				s.holds[addr] = true
			}
			return b.Message, b.Params, nil
		})
		cancel()
		var cerr *control.Error
		if errors.As(err, &cerr) && cerr.Code == control.CodeStaleGeneration && attempt == 0 {
			sctx, cancel := context.WithTimeout(ctx, s.cfg.AckTimeout)
			st, serr := s.g.conn.Status(sctx)
			cancel()
			if serr != nil {
				s.holdsAll = true
				return serr
			}
			if st.Generation > s.gen {
				s.gen = st.Generation
			}
			continue
		}
		if err != nil {
			var tooLarge *control.StateTooLargeError
			if !errors.As(err, &tooLarge) {
				// Sent, perhaps applied: what the gate holds is unknown.
				s.holdsAll = true
			}
			return err
		}
		s.acknowledged(built, res, excluded, snap.Gen)
		s.reportPushedLocked(sheds, built, res)
		s.reportHeldLocked(ctx, built)
		return nil
	}
}

// ReasonOrganizationTooLarge is ShedState's reason for a gated shed left
// out of the gate's state (closed) because, with the organization's rule
// sets it names, the whole state is too large to send.
const ReasonOrganizationTooLarge = "the organization's rule sets do not fit in the gate's state"

// buildLocked builds the state for sheds from snap (Config.BuildState),
// and returns the addresses it left out with it (nil: none). When the
// whole state is too large to send, it is built again without the sheds
// that name organization rule sets (plan 047 §3.3.8): they are closed and
// the rest is sent. With mayExclude unset (an Add) only the incarnations
// already left out (excluded: every push keeps them out until the whole
// state fits again) are left out again: an Add makes no new exclusion, so a
// shed it adds that does not fit is refused. A state still too large
// without them is too large: the error is returned, as for any push.
func (s *Supervisor) buildLocked(snap *netrules.Snapshot, id, gen uint64, sheds []control.StateShed, mayExclude bool) (*control.BuiltState, map[netip.Addr]bool, error) {
	b, err := s.cfg.BuildState(snap, id, gen, sheds)
	var tooLarge *control.StateTooLargeError
	if err == nil || !errors.As(err, &tooLarge) {
		return b, nil, err
	}
	out := map[netip.Addr]bool{}
	rest := make([]control.StateShed, 0, len(sheds))
	for _, st := range sheds {
		if st.Shed != nil && len(st.Shed.NetworkRulesOrganization) > 0 && (mayExclude || s.wasExcludedLocked(st.Addr, st.Shed)) {
			out[st.Addr] = true
			continue
		}
		rest = append(rest, st)
	}
	if len(out) == 0 {
		return nil, nil, err
	}
	b, rerr := s.cfg.BuildState(snap, id, gen, rest)
	if rerr != nil {
		return nil, nil, rerr
	}
	return b, out, nil
}

// wasExcludedLocked reports whether the state the gate holds left out the
// incarnation sh of the shed at addr.
func (s *Supervisor) wasExcludedLocked(addr netip.Addr, sh *config.Shed) bool {
	inc, ok := s.excluded[addr]
	return ok && inc == incarnation(sh)
}

// stateDigest is a digest of the sheds' states a set_state carries
// (everything but its id and generation): two pushes with the same digest
// would leave the gate holding the same. ok is false when a state does not
// encode (never the case for a state that was sent).
func stateDigest(sheds map[netip.Addr]gate.ShedState) (sum [32]byte, ok bool) {
	addrs := slices.SortedFunc(maps.Keys(sheds), netip.Addr.Compare)
	h := sha256.New()
	for _, a := range addrs {
		raw, err := json.Marshal(sheds[a])
		if err != nil {
			return sum, false
		}
		fmt.Fprintf(h, "%s %d\n", a, len(raw))
		h.Write(raw)
	}
	copy(sum[:], h.Sum(nil))
	return sum, true
}

// reportLocked tells Config.Applied that generation gen is held (0, a
// catalog with no fan-out, is never told).
func (s *Supervisor) reportLocked(gen uint64) {
	if gen != 0 && s.cfg.Applied != nil {
		s.cfg.Applied(gen)
	}
}

// reportDownLocked reports the catalog's current generation when no gate
// of this server runs, verifiably (none it runs, and none unresolved):
// every gated shed then has no network, whatever the rules.
func (s *Supervisor) reportDownLocked() {
	if s.g != nil || s.unresolvedLocked() || s.cfg.Applied == nil {
		return
	}
	s.reportLocked(s.cfg.Rules.Snapshot().Gen)
}

// Repush pushes the running gated sheds' state again, built from a new
// snapshot of the rule-set catalog: the fan-out of a change of the rules
// from the account service (plan 047 §3.3.8), which the Firecracker
// backend's RulesChanged runs in its own goroutine. It never adds or
// removes a shed: the sheds are the ones Add, Remove and Replace gave,
// read under the supervisor's lock with each one's record (its
// incarnation) as they gave it, so it cannot undo a removal or push a
// shed's earlier incarnation, whenever it runs. It takes no lock but the
// supervisor's.
//
// A state equal to the one the gate last acknowledged is not sent, and the
// snapshot's generation is reported. When the whole state is too large,
// the sheds that name organization rule sets are left out (closed) and the
// rest is pushed; a gate that does not acknowledge, or a state still too
// large without them, is failed (failLocked), as any push is. A gate that
// is not running and healthy is left to the restarter, whose push reports
// the generation it is built from; one verifiably stopped reports the
// current generation now. Nothing is done once the server is stopping.
func (s *Supervisor) Repush(ctx context.Context) {
	if s.closing.Load() {
		return
	}
	if s.cfg.repushQueued != nil {
		s.cfg.repushQueued()
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.stoppingLocked() {
		return
	}
	ctx = context.WithoutCancel(ctx)
	healthy := s.g != nil && !s.g.failed && s.g.conn != nil && s.g.conn.Err() == nil
	switch {
	case s.unresolvedLocked():
		// An earlier gate may hold any state: nothing is reported until
		// the restarter has resolved it (resolveLocked reports when no gate
		// runs) and pushed.
		return
	case !healthy:
		s.reportDownLocked()
		return
	case len(s.desired) == 0 && s.pending == 0:
		// No gated shed runs, and nothing is pushed. A gate known to hold
		// no shed's policy has nothing to change; one that may hold some
		// (an adopted gate before its first state) reports when it is
		// given one or stopped.
		if !s.holdsAll && len(s.holds) == 0 {
			s.reportLocked(s.cfg.Rules.Snapshot().Gen)
		}
		return
	}
	snap := s.cfg.Rules.Snapshot()
	sheds := s.stateSheds()
	if s.g.acked != nil && !s.dirty && !s.holdsAll && s.open.Load() {
		b, excluded, err := s.buildLocked(snap, 0, s.gen+1, sheds, true)
		if err == nil {
			if sum, ok := stateDigest(b.Params.Sheds); ok && sum == *s.g.acked {
				// The gate holds this state already: what each shed's
				// state carries (its gate credentials) is held as it was
				// acknowledged.
				s.setExcludedLocked(excluded)
				s.reportPushedLocked(sheds, b, &control.SetStateResult{Sheds: s.results})
				s.reportLocked(snap.Gen)
				return
			}
		}
		// A build that fails fails again in the push below, which handles
		// it as any push does.
	}
	if err := s.pushStateLocked(ctx, snap, sheds, true); err != nil {
		s.failLocked(err.Error())
	}
}

// reportPushedLocked tells OnPushed, for each shed whose acknowledged
// state carried its values (not keep) or withheld them (branch re-review
// G1), and was not refused, what Attach gave it.
func (s *Supervisor) reportPushedLocked(sheds []control.StateShed, b *control.BuiltState, res *control.SetStateResult) {
	if s.cfg.OnPushed == nil {
		return
	}
	for _, st := range sheds {
		g := st.Gate
		if g == nil || (!g.Withheld && (g.Values == nil || g.Values.Keep)) {
			continue
		}
		if _, sent := b.Params.Sheds[st.Addr]; !sent {
			continue
		}
		if r, ok := res.Sheds[st.Addr]; ok && r.State == gate.ShedRefused {
			continue
		}
		s.cfg.OnPushed(st.Shed, g)
	}
}

// reportHeldLocked tells OnHeld, for each shed whose acknowledged state
// asked the gate to keep its values (plan 045 G10, P2), which credential
// names the gate holds for it: status names them, never a value. A status
// that fails reports nothing (the next push asks again).
func (s *Supervisor) reportHeldLocked(ctx context.Context, b *control.BuiltState) {
	if s.cfg.OnHeld == nil || s.g == nil || s.g.conn == nil {
		return
	}
	var keep []netip.Addr
	for addr, st := range b.Params.Sheds {
		if st.Credentials != nil && st.Credentials.Keep {
			keep = append(keep, addr)
		}
	}
	if len(keep) == 0 {
		return
	}
	// Never the caller's cancel: a read cut off would end the connection.
	sctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), s.cfg.AckTimeout)
	st, err := s.g.conn.Status(sctx)
	cancel()
	if err != nil {
		s.logf("Warning: gate: the gate's status after a push could not be read (%v); the gate credentials it holds are not known", err)
		return
	}
	slices.SortFunc(keep, func(a, b netip.Addr) int { return a.Compare(b) })
	for _, addr := range keep {
		sh := s.desired[addr]
		if sh == nil {
			continue
		}
		var names []string
		if gs, ok := st.Sheds[addr]; ok && gs.Identity.SameIncarnation(gate.ShedIdentity{Name: sh.Name, CreatedAt: sh.CreatedAt}) {
			names = gs.Credentials
		}
		s.cfg.OnHeld(sh, names)
	}
}

// acknowledged records an acknowledged state, built from a snapshot of
// generation rulesGen with the sheds at excluded left out, opens the gated
// sheds and reports the generation.
func (s *Supervisor) acknowledged(b *control.BuiltState, res *control.SetStateResult, excluded map[netip.Addr]bool, rulesGen uint64) {
	s.holds = map[netip.Addr]bool{}
	for addr := range b.Params.Sheds {
		s.holds[addr] = true
	}
	s.holdsAll = false
	s.results = maps.Clone(res.Sheds)
	s.dirty = false
	s.g.acked = nil
	if sum, ok := stateDigest(b.Params.Sheds); ok {
		s.g.acked = &sum
	}
	s.setExcludedLocked(excluded)
	// Each is logged once per shed incarnation (its name and creation time,
	// R7): a push, a restart of the gate or a stop and start of the shed
	// repeats none; a shed deleted and created again under the same name
	// and address is logged again.
	for addr, missing := range b.Missing {
		key := "missing\x00" + addr.String() + "\x00" + s.incarnationLocked(addr) + "\x00" + strings.Join(missing, ",")
		if !s.logged[key] {
			s.logged[key] = true
			s.logf("Warning: network: gated shed %s names rule set(s) %s that this server does not have; they give it nothing", s.nameLocked(addr), strings.Join(missing, ", "))
		}
	}
	for addr, err := range b.Unresolved {
		key := "unresolved\x00" + addr.String() + "\x00" + s.incarnationLocked(addr) + "\x00" + err.Error()
		if !s.logged[key] {
			s.logged[key] = true
			s.logf("ERROR: network: gated shed %s has no policy (%v); the gate keeps it closed", s.nameLocked(addr), err)
		}
	}
	for addr, r := range res.Sheds {
		if r.State != gate.ShedRefused {
			continue
		}
		key := "refused\x00" + addr.String() + "\x00" + s.incarnationLocked(addr) + "\x00" + r.Reason
		if !s.logged[key] {
			s.logged[key] = true
			s.logf("ERROR: network: the gate refused gated shed %s's policy (%s); it stays closed", s.nameLocked(addr), r.Reason)
		}
	}
	if s.upSince.IsZero() {
		s.upSince = time.Now()
	}
	s.open.Store(true)
	s.cfg.OnOpen()
	s.reportLocked(rulesGen)
}

// setExcludedLocked records the sheds the state the gate holds left out
// (buildLocked), each logged once per incarnation.
func (s *Supervisor) setExcludedLocked(excluded map[netip.Addr]bool) {
	s.excluded = nil
	for addr := range excluded {
		if s.excluded == nil {
			s.excluded = map[netip.Addr]string{}
		}
		inc := s.incarnationLocked(addr)
		s.excluded[addr] = inc
		key := "excluded\x00" + addr.String() + "\x00" + inc
		if !s.logged[key] {
			s.logged[key] = true
			s.logf("ERROR: network: gated shed %s is closed: %s (the whole state is over the gate's message limit with them); it stays closed until the state fits again", s.nameLocked(addr), ReasonOrganizationTooLarge)
		}
	}
}

// nameLocked is the name of the desired shed at addr ("" when none is).
func (s *Supervisor) nameLocked(addr netip.Addr) string {
	if sh := s.desired[addr]; sh != nil {
		return sh.Name
	}
	return ""
}

// incarnationLocked identifies the desired shed at addr across its stops
// and starts: its name and creation time.
func (s *Supervisor) incarnationLocked(addr netip.Addr) string {
	return incarnation(s.desired[addr])
}

// incarnation identifies sh across its stops and starts: its name and
// creation time ("" for none).
func incarnation(sh *config.Shed) string {
	if sh == nil {
		return ""
	}
	return sh.Name + "@" + sh.CreatedAt.UTC().Format(time.RFC3339Nano)
}

// failLocked handles a gate that does not hold the server's state: the gated
// sheds are closed (OnClosed), the gate is stopped (a gate that may hold an
// unwanted state must not keep it), and a restart is scheduled while gated
// sheds run.
func (s *Supervisor) failLocked(reason string) {
	wasOpen := s.open.Swap(false)
	if len(s.desired) > 0 || wasOpen {
		s.logf("ERROR: gate: %s; gated sheds are closed until the gate holds the server's state again", reason)
		s.cfg.OnClosed(reason)
	} else {
		// No gated shed runs (the first create failed to start the gate):
		// the reason is logged all the same, not only answered to the
		// caller.
		s.logf("ERROR: gate: %s", reason)
	}
	if s.g != nil {
		s.g.failed = true
		if err := s.stopLocked(reason); err != nil {
			s.logf("ERROR: gate: %v", err)
		}
	} else {
		// None runs (one could not be started): the gated sheds have no
		// network.
		s.reportDownLocked()
	}
	if !s.upSince.IsZero() && time.Since(s.upSince) >= stableAfter {
		s.attempts = 0
	}
	s.upSince = time.Time{}
	s.attempts++
	s.dirty = s.dirty || len(s.desired) > 0
	s.kick()
}

// stopLocked stops the gate and forgets it once it is verifiably gone; an
// error means it may still run (and still be held as running).
func (s *Supervisor) stopLocked(reason string) error {
	g := s.g
	if g == nil {
		return nil
	}
	g.failed = true
	if g.conn != nil {
		g.conn.Close()
	}
	ok, err := stopProcess(g.proc, s.cfg.StopGrace)
	if !ok {
		return fmt.Errorf("cannot stop the gate (pid %d): %v", g.id.pid, err)
	}
	s.logf("Gate: stopped (pid %d): %s", g.id.pid, reason)
	g.proc.Release()
	s.g = nil
	s.holds = map[netip.Addr]bool{}
	s.holdsAll = false
	s.results = nil
	s.excluded = nil
	s.open.Store(false)
	if !s.unresolvedLocked() {
		if err := removeRecord(s.cfg.RecordPath); err != nil {
			s.logf("Warning: gate: remove the record: %v", err)
		}
	}
	// Verifiably gone: no gated shed has a network until a gate holds a
	// state again.
	s.reportDownLocked()
	return nil
}

// kick wakes the restarter.
func (s *Supervisor) kick() {
	select {
	case s.wake <- struct{}{}:
	default:
	}
}

// backoff is the wait before the next restart.
func (s *Supervisor) backoff() time.Duration {
	d := s.cfg.BackoffMin
	for i := 1; i < s.attempts && d < s.cfg.BackoffMax; i++ {
		d *= 2
	}
	return min(d, s.cfg.BackoffMax)
}

// restarter brings the gate back while gated sheds run and it does not hold
// their state, waiting the backoff between attempts; it also stops a gate
// left running with no gated shed.
func (s *Supervisor) restarter() {
	defer s.wg.Done()
	timer := time.NewTimer(time.Hour)
	timer.Stop()
	for {
		select {
		case <-s.quit:
			timer.Stop()
			return
		case <-s.wake:
			s.mu.Lock()
			d := s.backoff()
			s.mu.Unlock()
			timer.Reset(d)
			continue
		case <-timer.C:
		}
		s.mu.Lock()
		if s.stoppingLocked() {
			s.mu.Unlock()
			return
		}
		healthy := s.g != nil && !s.g.failed && s.g.conn != nil && s.g.conn.Err() == nil
		switch {
		case len(s.desired) == 0 && s.pending == 0:
			var err error
			if s.g != nil {
				err = s.stopLocked("no gated shed is running")
			}
			if err == nil {
				err = s.resolveLocked()
			}
			if err != nil {
				s.logf("ERROR: gate: %v", err)
				s.attempts++
				timer.Reset(s.backoff())
			}
		case healthy && !s.dirty && s.open.Load():
		default:
			// Bounded by its steps' own limits (syncLocked takes no
			// deadline from its caller).
			err := s.syncLocked(context.Background(), true)
			if err != nil {
				s.failLocked(err.Error())
			} else {
				s.logf("Gate: running again (pid %d) and holding the state of %d gated shed(s)", s.g.id.pid, len(s.desired))
			}
		}
		s.mu.Unlock()
	}
}

// watch fails the gate over when its connection ends or (when this server
// started it) the process exits.
func (s *Supervisor) watch(g *running) {
	s.wg.Add(1)
	go func() {
		defer s.wg.Done()
		exited := g.exited
		var why string
		select {
		case <-s.quit:
			return
		case <-g.conn.Dead():
			why = fmt.Sprintf("the gate's control connection ended (%v)", g.conn.Err())
		case <-exited:
			why = fmt.Sprintf("the gate (pid %d) exited", g.id.pid)
		}
		s.mu.Lock()
		defer s.mu.Unlock()
		if s.stoppingLocked() || s.g != g || g.failed {
			return
		}
		s.failLocked(why)
	}()
}

// ensureLocked starts a gate when none runs (stopping a failed one first).
func (s *Supervisor) ensureLocked(ctx context.Context) error {
	if s.g != nil {
		if !s.g.failed && s.g.conn != nil && s.g.conn.Err() == nil {
			return nil
		}
		if err := s.stopLocked("its control connection failed"); err != nil {
			return unavailable("%v", err)
		}
	}
	uid, gid, err := s.cfg.LookupUser(s.cfg.User)
	if err != nil {
		return unavailable("its user %q does not exist (%v); run shed-server setup", s.cfg.User, err)
	}
	if uid == 0 || gid == 0 {
		return unavailable("its user %q is uid %d, gid %d: the gate never runs as root or with group root", s.cfg.User, uid, gid)
	}
	if s.cfg.MayStart != nil {
		if err := s.cfg.MayStart(uid); err != nil {
			return unavailable("it is not started: %v", err)
		}
	}
	if err := s.sweepLocked(uid); err != nil {
		return err
	}
	token, err := newToken()
	if err != nil {
		return unavailable("%v", err)
	}
	sp, err := s.cfg.spawn(ctx, s, uid, gid, token)
	if err != nil {
		if sp != nil {
			s.discardChildLocked(sp, uid)
		}
		return err
	}
	// The child is stopped through its own handle: never through its pid,
	// which another process may have by now.
	id := procIdent{pid: sp.pid, start: sp.start, uid: uid}
	conn, build, generation, reason, legacy := s.handshake(ctx, s.cfg.SocketPath, id, token)
	if legacy {
		reason = fmt.Sprintf("it speaks control protocol %d, and this server %d", channel.LegacyProtocolVersion, control.ProtocolVersion)
	}
	if reason != "" {
		s.discardChildLocked(sp, uid)
		return unavailable("the started gate (pid %d) is not usable: %s", sp.pid, reason)
	}
	if build != s.cfg.Build {
		s.logf("Warning: gate: %s is build %s and this server is build %s (an upgrade not yet followed by a server restart?)", s.cfg.Binary, build, s.cfg.Build)
	}
	if generation > s.gen {
		s.gen = generation
	}
	g := &running{id: id, proc: sp.proc, instance: token, build: build, conn: conn, exited: sp.exited}
	s.g = g
	s.holds = map[netip.Addr]bool{}
	s.holdsAll = false
	rec := &Record{
		Server: s.cfg.ServerName, PID: id.pid, Start: id.start, UID: uid, User: s.cfg.User,
		Instance: token, Build: build, Socket: s.cfg.SocketPath, Listen: s.cfg.ListenIP.String(),
		Ports: s.cfg.Ports, Args: slices.Clone(s.cfg.ExtraArgs), Binary: s.cfg.Binary, StartedAt: time.Now().UTC(),
	}
	if err := writeRecord(s.cfg.RecordPath, rec); err != nil {
		// Without its record the next server start cannot adopt it, and stops
		// it as a gate of this server it did not adopt.
		s.logf("Warning: gate: write the record %s: %v", s.cfg.RecordPath, err)
	}
	s.watch(g)
	s.logf("Gate: started (pid %d, user %s, build %s) on %s", id.pid, s.cfg.User, build, s.cfg.ListenIP)
	return nil
}

// discardChildLocked stops a gate this server started and cannot use,
// through the child's own handle, waiting a bounded time (StopGrace per
// signal). One whose exit cannot be verified is kept unresolved (it may hold
// any shed's policy) and retried in the background, so the supervisor's lock
// is never held waiting for it.
func (s *Supervisor) discardChildLocked(sp *spawned, uid uint32) {
	ok, err := stopProcess(sp.proc, s.cfg.StopGrace)
	if ok {
		sp.proc.Release()
		return
	}
	s.logf("ERROR: gate: could not verify that the gate it started (pid %d) stopped (%v); it may hold any shed's policy, so no address is released until it is stopped (retrying)", sp.pid, err)
	s.addUnresolved(pinnedGate{id: procIdent{pid: sp.pid, start: sp.start, uid: uid}, proc: sp.proc})
	s.kick()
}

// newToken is a random instance token.
func newToken() (string, error) {
	b := make([]byte, 16)
	if _, err := rand.Read(b); err != nil {
		return "", err
	}
	return hex.EncodeToString(b), nil
}

// teardownLookupUser is StopServersGate's user lookup; tests replace it.
var teardownLookupUser = lookupUser

// lookupUser resolves a user name to its uid and primary gid.
func lookupUser(name string) (uint32, uint32, error) {
	u, err := user.Lookup(name)
	if err != nil {
		return 0, 0, err
	}
	uid, err := strconv.ParseUint(u.Uid, 10, 32)
	if err != nil {
		return 0, 0, fmt.Errorf("user %s: uid %q", name, u.Uid)
	}
	gid, err := strconv.ParseUint(u.Gid, 10, 32)
	if err != nil {
		return 0, 0, fmt.Errorf("user %s: gid %q", name, u.Gid)
	}
	return uint32(uid), uint32(gid), nil
}

// openGateLog opens the gate's log for appending, rotating it once when it
// is large.
func openGateLog(path string) (*os.File, error) {
	if err := gatepath.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		return nil, err
	}
	if fi, err := os.Stat(path); err == nil && fi.Size() > maxLogBytes {
		_ = os.Rename(path, path+".1")
	}
	return os.OpenFile(path, os.O_WRONLY|os.O_CREATE|os.O_APPEND, 0o600)
}

// spawnGate starts shed-gate as uid:gid, detached (its own session, no
// parent-death signal), and waits for it to report that it listens.
func spawnGate(ctx context.Context, s *Supervisor, uid, gid uint32, token string) (*spawned, error) {
	cfg := &s.cfg
	if !filepath.IsAbs(cfg.Binary) {
		return nil, unavailable("the shed-gate program path %q is not absolute", cfg.Binary)
	}
	if fi, err := os.Stat(cfg.Binary); err != nil || fi.IsDir() {
		return nil, unavailable("the shed-gate program is not at %s (install it beside shed-server)", cfg.Binary)
	}
	var cred *syscall.Credential
	// groups are the groups the gate will hold besides gid.
	var groups []uint32
	switch euid := os.Geteuid(); {
	case euid == 0:
		cred = &syscall.Credential{Uid: uid, Gid: gid, Groups: []uint32{}}
	case uint32(euid) == uid:
		// Already the gate's user (tests, a server run unprivileged): it
		// keeps this process's groups.
		if gs, err := os.Getgroups(); err == nil {
			for _, g := range gs {
				groups = append(groups, uint32(g))
			}
		}
	default:
		return nil, unavailable("this server runs as uid %d and cannot start the gate as %s (uid %d)", euid, cfg.User, uid)
	}
	for _, d := range []string{filepath.Dir(cfg.SocketPath), filepath.Dir(cfg.AuditPath)} {
		// The way to d and d itself, made where missing; nothing that
		// exists is changed (an existing d of the wrong owner or mode is
		// an error naming it and the fix).
		if err := gatepath.PrepareGateDir(d, uid, gid); err != nil {
			return nil, unavailable("prepare %s: %v", d, err)
		}
		// The preflight: a gate that cannot reach its directory would only
		// fail inside its own start-up.
		if err := checkReach(cfg.User, d, uid, gid, groups); err != nil {
			return nil, unavailable("cannot start: %v", err)
		}
	}
	logFile, err := openGateLog(cfg.LogPath)
	if err != nil {
		return nil, unavailable("open its log: %v", err)
	}
	defer logFile.Close()
	// Where this start's output begins in the log, to quote it if the gate
	// exits without reporting.
	logStart, _ := logFile.Seek(0, io.SeekEnd)
	readyR, readyW, err := os.Pipe()
	if err != nil {
		return nil, unavailable("%v", err)
	}
	defer readyR.Close()
	p := cfg.Ports
	args := []string{
		"--server", cfg.ServerName,
		"--listen", cfg.ListenIP.String(),
		"--http", strconv.Itoa(p.HTTP), "--tls", strconv.Itoa(p.TLS),
		"--tcp", strconv.Itoa(p.TCP), "--dns", strconv.Itoa(p.DNS),
		"--control", cfg.SocketPath,
		"--audit", cfg.AuditPath,
		"--server-uid", strconv.Itoa(os.Geteuid()),
		"--ready-fd", "3",
	}
	args = append(args, cfg.ExtraArgs...)
	cmd := exec.Command(cfg.Binary, args...)
	cmd.Env = append([]string{InstanceEnv + "=" + token, "PATH=/usr/sbin:/usr/bin:/sbin:/bin"}, cfg.Env...)
	cmd.Dir = "/"
	cmd.Stdout = logFile
	cmd.Stderr = logFile
	cmd.ExtraFiles = []*os.File{readyW}
	cmd.SysProcAttr = &syscall.SysProcAttr{Setsid: true, Credential: cred}
	if err := cmd.Start(); err != nil {
		readyW.Close()
		return nil, unavailable("start %s: %v", cfg.Binary, err)
	}
	readyW.Close()
	// Its start time, read before anything reaps it: until then its pid
	// cannot be another process's.
	pid := cmd.Process.Pid
	start, serr := s.procs.startTime(pid)
	exited := make(chan struct{})
	go func() {
		_ = cmd.Wait()
		close(exited)
	}()
	// On every failure the child is returned with the error, for the caller
	// to stop through its handle with a bounded wait (discardChildLocked):
	// nothing here waits for it to exit.
	child := &spawned{pid: pid, start: start, proc: cfg.child(cmd.Process, exited), exited: exited}
	if serr != nil {
		return child, unavailable("read the started gate (pid %d): %v", pid, serr)
	}
	line := make(chan string, 1)
	go func() {
		l, _ := bufio.NewReader(readyR).ReadString('\n')
		line <- strings.TrimSpace(l)
	}()
	t := time.NewTimer(cfg.StartTimeout)
	defer t.Stop()
	select {
	case l := <-line:
		if l == "ready" {
			return child, nil
		}
		if l == "" {
			select {
			case <-exited:
				return child, unavailable("shed-gate exited at start%s (see %s)", quoteLogTail(cfg.LogPath, logStart), cfg.LogPath)
			case <-t.C:
				return child, unavailable("shed-gate closed its ready descriptor without reporting%s (see %s)", quoteLogTail(cfg.LogPath, logStart), cfg.LogPath)
			}
		}
		return child, unavailable("shed-gate did not start: %s", strings.TrimPrefix(l, "error: "))
	case <-t.C:
		return child, unavailable("shed-gate did not report ready within %s%s (see %s)", cfg.StartTimeout, quoteLogTail(cfg.LogPath, logStart), cfg.LogPath)
	case <-ctx.Done():
		return child, unavailable("start interrupted: %v", ctx.Err())
	}
}

// maxQuotedLog bounds what quoteLogTail quotes of the gate's output.
const maxQuotedLog = 400

// quoteLogTail is the last line the gate wrote to its log at or after
// offset, as ": <line>" for an error message, or "" when it wrote none.
func quoteLogTail(path string, offset int64) string {
	f, err := os.Open(path)
	if err != nil {
		return ""
	}
	defer f.Close()
	if fi, err := f.Stat(); err == nil && fi.Size()-offset > 64<<10 {
		offset = fi.Size() - 64<<10
	}
	if _, err := f.Seek(offset, io.SeekStart); err != nil {
		return ""
	}
	b, err := io.ReadAll(io.LimitReader(f, 64<<10))
	if err != nil {
		return ""
	}
	lines := strings.Split(strings.TrimSpace(string(b)), "\n")
	last := strings.TrimSpace(lines[len(lines)-1])
	if last == "" {
		return ""
	}
	if len(last) > maxQuotedLog {
		last = last[:maxQuotedLog] + "..."
	}
	return ": " + strconv.Quote(last)
}

// teardownDial and teardownHandshakeLimit are StopServersGate's control
// connection (tests replace the dialler).
var (
	teardownDial           = channel.Dial
	teardownHandshakeLimit = 5 * time.Second
)

// StopServersGate stops a server's gate for a teardown (the server not
// running): the process its record names, when the process matches the
// record (its pid, start time, user and a command line naming its control
// socket) and either answers on that socket as the recorded gate or
// nothing answers there, and every other gate of the server (a shed-gate
// with the server's control socket, socket, running as the gate user),
// each through a pidfd taken before it was identified. A recorded process
// that answers on its socket as something else is not signalled, and the
// teardown refuses, naming its pid. It removes the record once every one
// is verifiably stopped and reports the pids it stopped. A process that is
// not the server's is never signalled.
func StopServersGate(server, socket, gateUser, recordPath string) ([]int, error) {
	procs := procTable{root: "/proc"}
	var stopped []int
	var failed []string
	stop := func(g pinnedGate) {
		defer g.proc.Release()
		ok, err := stopProcess(g.proc, DefaultStopGrace)
		if ok {
			stopped = append(stopped, g.id.pid)
		} else {
			failed = append(failed, fmt.Sprintf("pid %d (%v)", g.id.pid, err))
		}
	}
	// An unreadable record names no process; it is removed with the rest.
	// The recorded gate (its pid, start time, user and control socket in
	// its command line, pinned by a pidfd) is signalled when it answers
	// as that gate on its socket (the peer is its pid and user, hello
	// answers the recorded token), or when nothing answers there. One that
	// answers as something else is left alone, and the teardown refuses.
	var refused []string
	skip := map[int]bool{}
	rec, _ := readRecord(recordPath)
	if rec != nil && rec.Server == server {
		g, ok, err := procs.identify(pidfdPin, rec.PID, rec.Socket, rec.UID, rec.Start)
		if err != nil {
			return nil, fmt.Errorf("read pid %d, which the gate record names: %w", rec.PID, err)
		}
		if ok {
			h := handshakeAt(context.Background(), teardownDial, teardownHandshakeLimit, rec.Socket, filepath.Dir(socket), g.id, rec.Instance)
			if h.conn != nil {
				h.conn.Close()
			}
			why, answered := h.reason, h.answered
			if why != "" && answered {
				g.proc.Release()
				skip[g.id.pid] = true
				refused = append(refused, fmt.Sprintf("pid %d, which the gate record names, answers on its control socket %s but not as the recorded gate (%s)", rec.PID, rec.Socket, why))
			} else {
				stop(g)
			}
		}
	}
	if uid, _, err := teardownLookupUser(gateUser); err == nil {
		gates, err := procs.serversGates(pidfdPin, socket, uid)
		if err != nil {
			return stopped, err
		}
		for _, g := range gates {
			if slices.Contains(stopped, g.id.pid) || skip[g.id.pid] {
				g.proc.Release()
				continue
			}
			stop(g)
		}
	}
	if len(refused) > 0 {
		return stopped, fmt.Errorf("%s: not signalled; find what it is, stop it yourself if it is this server's gate, and run the teardown again", strings.Join(refused, "; "))
	}
	if len(failed) > 0 {
		return stopped, fmt.Errorf("cannot stop %s", strings.Join(failed, ", "))
	}
	if err := removeMarker(recordPath); err != nil {
		return stopped, err
	}
	return stopped, removeRecord(recordPath)
}
