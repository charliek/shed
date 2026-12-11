package vz

// The VZ fence (plan 044 §3.4): the server side of a restricted VZ shed's
// network helper. A shed in isolated, gated or none gets its network from a
// per-shed helper (internal/vznet/helper) that vfkit's virtio-net device
// connects to; this file launches it, records it (P1), hands it the shed's
// state, tears it down (V14, P2), adopts it after a server restart (V15),
// watches it, and reports it (V17).
//
// Open sheds never reach it: their create, start, stop, delete and the
// resume walk make no call here (V2), and with no restricted shed the
// fence does no work at all (no watch, no resolver read).
//
// Portable (no build tag): its processes, its helpers, `scutil` and the
// shed's metadata are behind seams, so its logic is tested on Linux; the
// darwin wiring is fence_darwin.go.

import (
	"context"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"log"
	"net"
	"os"
	"path/filepath"
	"slices"
	"sync"
	"syscall"
	"time"

	"github.com/charliek/shed/internal/config"
	"github.com/charliek/shed/internal/gate"
	"github.com/charliek/shed/internal/gate/control"
	"github.com/charliek/shed/internal/netrules"
	"github.com/charliek/shed/internal/vznet/helper"
)

// fenceConn is one authenticated control connection to a helper
// (*helper.Client).
type fenceConn interface {
	Identity() helper.Identity
	SetShedState(ctx context.Context, st helper.ShedState) (*helper.ApplyResult, error)
	SetVfkit(ctx context.Context, v helper.VfkitIdentity) (*helper.Status, error)
	Status(ctx context.Context) (*helper.Status, error)
	ReplaceChild(ctx context.Context, path string) (*helper.Status, error)
	Stop(ctx context.Context) error
	Dead() <-chan struct{}
	Err() error
	Close()
}

// fenceHelpers starts and adopts helpers (helper.Launch and helper.Adopt).
type fenceHelpers interface {
	// Launch starts a holder and returns once it is bound and has passed
	// the challenge, with a kill that ends it through the process this
	// server started.
	Launch(ctx context.Context, o helper.LaunchOptions) (fenceConn, func(), error)
	// Adopt connects to and verifies a running holder (V13).
	Adopt(ctx context.Context, id helper.Identity) (fenceConn, error)
}

// systemHelpers are the real ones.
type systemHelpers struct{ procs helper.Procs }

func (s systemHelpers) Launch(ctx context.Context, o helper.LaunchOptions) (fenceConn, func(), error) {
	o.Procs = s.procs
	l, err := helper.Launch(ctx, o)
	if err != nil {
		return nil, nil, err
	}
	return l.Client, l.Kill, nil
}

func (s systemHelpers) Adopt(ctx context.Context, id helper.Identity) (fenceConn, error) {
	c, err := helper.Adopt(ctx, id, s.procs)
	if err != nil || c == nil {
		// Never a nil *helper.Client inside a non-nil fenceConn: callers
		// test the interface against nil.
		if err == nil {
			err = errors.New("vz-net helper: adoption returned no connection")
		}
		return nil, err
	}
	return c, nil
}

// fenceShed is what the fence needs of a shed's metadata.
type fenceShed struct {
	// Shed carries the name, id, created_at, the stored network mode (as
	// stored: an unknown one is not "open") and the rule sets.
	Shed     *config.Shed
	Running  bool
	PID      int
	GuestMAC net.HardwareAddr
}

// errFenceNoShed: the shed's metadata does not exist.
var errFenceNoShed = errors.New("no such shed")

// fenceConfig is the fence's configuration.
type fenceConfig struct {
	// RecordsDir is <state_dir>/vz-net.
	RecordsDir string
	// SocketDir and InstanceDir are the VZ socket_dir and instance_dir.
	SocketDir   string
	InstanceDir string
	// VsockPorts are the VMs' vsock ports (their host sockets are checked
	// for a restricted shed, V12).
	VsockPorts []uint32
	// Executable is the shed-server binary the helper runs from, and Build
	// this build's child build string (a child of another build is
	// replaced on adoption, V6).
	Executable string
	Build      string
	Server     *config.ServerConfig
	// Rules is the rule-set catalog a gated shed's policy is resolved from
	// (one snapshot per state built).
	Rules netrules.Catalog
	// StopTimeout is how long a graceful stop waits for vfkit.
	StopTimeout time.Duration
}

// fenceState is where an entry stands.
type fenceState int

const (
	// fenceLaunching: a start is under way (under the shed's lifecycle
	// lock; the shed is stopped until it ends).
	fenceLaunching fenceState = iota
	// fenceAdopting: after a server restart or a dropped connection, the
	// helper is being verified.
	fenceAdopting
	// fenceLive: a verified connection to the helper.
	fenceLive
	// fenceClosed: the holder and its child are verified gone while vfkit
	// runs: forwarding is known stopped until the shed restarts.
	fenceClosed
	// fenceKept: a teardown could not be verified (P2): everything is
	// kept, and the watch retries.
	fenceKept
)

// fenceEntry is one restricted launch.
type fenceEntry struct {
	rec   *fenceRecord
	state fenceState
	conn  fenceConn
	// kill ends a holder this server started (nil for an adopted one,
	// which is never signalled).
	kill func()
	// gen is the newest generation sent; apply the helper's answer to it.
	gen   uint64
	apply *helper.ApplyResult
	// policyErr is set when the shed's state could not be built as its
	// mode says (a gated policy that cannot be resolved, an unknown stored
	// mode): it was given none's.
	policyErr string
	// tearing: a teardown holds it.
	tearing bool
	// pushPending: the resolvers changed while its lock was busy.
	pushPending bool
	// upRev is the resolvers' revision its last state carried.
	upRev uint64
	// awaitApply: the holder stored gen but had not applied it (no child,
	// or not applied yet); apply is its answer then, and the watch reads
	// the holder's status until it shows gen applied.
	awaitApply bool
	// stale: the holder has not stored the server's current state (an
	// adoption's push not delivered, or a state the holder refused), so it
	// may still forward on an older one: the shed is P2's error until a
	// push is stored, which the watch retries.
	stale bool
	why   string
	// keepShed is the shed of a state that carried its gate credentials'
	// values (plan 045 P2: keep, or a list; keepGate is what gateAttach
	// gave), stored at keepGen but not yet applied (no child, or not
	// applied yet): once the holder's status shows keepGen applied, it is
	// reported as an applied push's is (gateHeld with the names its child
	// holds for keep, gatePushed for a list).
	keepShed *config.Shed
	keepGate *control.ShedGate
	keepGen  uint64
}

// fence is the server's VZ fence.
type fence struct {
	cfg fenceConfig
	// inBuild: this build has the VZ network helper
	// (config.VZFenceInBuild; tests set it on other platforms).
	inBuild bool

	helpers     fenceHelpers
	procs       helper.Procs
	signal      func(pid int, sig syscall.Signal) error
	scutil      func(ctx context.Context) (string, error)
	shedInfo    func(name string) (*fenceShed, error)
	markStopped func(name string, createdAt time.Time, pid int)
	lock        func(name string) func()
	tryLock     func(name string) (func(), bool)
	logf        func(format string, args ...any)
	now         func() time.Time

	policyTimeout time.Duration // a launch's wait for policy_active (V14: 5 s)
	launchTimeout time.Duration // a launch's wait for bound
	adoptTimeout  time.Duration // adoption's bound per helper (V15: 2 s)
	verifyTimeout time.Duration // a process's wait to be verified gone
	startDeadline time.Duration // the holder's own no-orphan deadline
	retryEvery    time.Duration // the watch's retry of kept teardowns
	resolverEvery time.Duration // the watch's resolver read (V11: 30 s)

	mu            sync.Mutex
	entries       map[string]*fenceEntry
	upstreams     []string
	upstreamsRead bool
	// upRev counts the changes of macOS's resolvers this fence has read: a
	// launch records the revision it sent, and is pushed the newer list
	// once it is live when they differ.
	upRev       uint64
	loopRunning bool
	bg          context.Context
	// unreadable are the records (by key) this server cannot read, and
	// listErr the records directory's own read failure: the launch each
	// names (every launch, for listErr) is not known torn down, so its
	// shed is P2's error, and its start, delete and teardown are refused
	// until the record reads (and is adopted) or is gone.
	unreadable map[string]string
	listErr    string

	// A gated shed's gate credentials and CA (plan 045; nil: none). Set
	// once by the client before the fence is used.
	//
	// gateAttach gives what each state carries for a shed besides its rule
	// sets; gateHeld is told the names the helper holds after a state
	// that asked it to keep the values, and gatePushed what a state that
	// carried a list of values carried, once applied; gateGone that a
	// shed's helper is gone (its values with it).
	gateAttach func(sh *config.Shed) *control.ShedGate
	gateHeld   func(sh *config.Shed, names []string)
	gatePushed func(sh *config.Shed, g *control.ShedGate)
	gateGone   func(name string, createdAt time.Time)
	// gateEnv is added to each helper's environment (the gatetest
	// build's settings, plan 045 G16; nothing in a release).
	gateEnv []string
}

// newFence returns a fence with the production seams; the caller sets the
// metadata and lock seams.
func newFence(cfg fenceConfig) *fence {
	procs := helper.SystemProcs()
	return &fence{
		cfg:     cfg,
		inBuild: config.VZFenceInBuild,
		helpers: systemHelpers{procs: procs},
		procs:   procs,
		signal:  func(pid int, sig syscall.Signal) error { return syscall.Kill(pid, sig) },
		scutil:  runScutilDNS,
		logf:    log.Printf,
		now:     time.Now,

		policyTimeout: 5 * time.Second,
		launchTimeout: 10 * time.Second,
		adoptTimeout:  2 * time.Second,
		verifyTimeout: 2 * time.Second,
		startDeadline: 30 * time.Second,
		retryEvery:    5 * time.Second,
		resolverEvery: 30 * time.Second,

		entries:    map[string]*fenceEntry{},
		unreadable: map[string]string{},
	}
}

// restrictedMode reports whether a stored network mode gets a helper: every
// non-empty mode but open (an unknown one included: it is never NAT).
func restrictedMode(mode string) bool {
	return mode != "" && mode != config.NetworkProfileOpen
}

// fenceUnavailable is the 503 NETWORK_ENFORCEMENT_UNAVAILABLE error.
func fenceUnavailable(format string, args ...any) error {
	return fmt.Errorf("%w: "+format, append([]any{config.ErrNetworkEnforcementUnavailableSentinel}, args...)...)
}

// fenceAuditFile is a gated shed's audit file in its instance directory,
// kept across stop and start and removed only with the shed (V17).
const fenceAuditFile = "network-audit.jsonl"

// fenceLogFile takes the helper's output, in the shed's instance directory.
const fenceLogFile = "vz-net.log"

func (f *fence) server() *config.ServerConfig {
	if f.cfg.Server != nil {
		return f.cfg.Server
	}
	return &config.ServerConfig{}
}

func (f *fence) background() context.Context {
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.bg != nil {
		return f.bg
	}
	return context.Background()
}

// auditPath is the gated shed name's audit file.
func (f *fence) auditPath(name string) string {
	return filepath.Join(f.cfg.InstanceDir, name, fenceAuditFile)
}

// nicArg is vfkit's --device value for a restricted shed's NIC: the helper's
// socket and the guest's MAC (P5).
func fenceNICArg(socketDir string, mac net.HardwareAddr) string {
	return "virtio-net,unixSocketPath=" + helper.NICPath(socketDir) + ",mac=" + mac.String()
}

func (f *fence) nicArg(name string, createdAt time.Time, mac net.HardwareAddr) string {
	return fenceNICArg(fenceSocketDir(f.cfg.SocketDir, fenceKey(name, createdAt)), mac)
}

// connDead reports whether a connection has ended.
func connDead(c fenceConn) bool {
	if c == nil {
		return true
	}
	select {
	case <-c.Dead():
		return true
	default:
		return false
	}
}

// blockedLocked is why the incarnation of key is not known free of a
// helper although no entry holds it: its record, or the records
// directory, cannot be read. "" when nothing blocks it. f.mu is held.
func (f *fence) blockedLocked(key string) string {
	if why := f.unreadable[key]; why != "" {
		return "its restricted-launch record cannot be read (" + why + ")"
	}
	if f.listErr != "" {
		return "the restricted-launch records cannot be read (" + f.listErr + ")"
	}
	return ""
}

// updateRecord writes a changed copy of e's record and installs it.
func (f *fence) updateRecord(e *fenceEntry, change func(r *fenceRecord)) error {
	f.mu.Lock()
	r := *e.rec
	f.mu.Unlock()
	change(&r)
	r.WrittenAt = f.now()
	if err := fenceRecordWrite(f.cfg.RecordsDir, &r); err != nil {
		return err
	}
	f.mu.Lock()
	e.rec = &r
	f.mu.Unlock()
	return nil
}

// childHint records the stack child an authenticated status names.
func (f *fence) childHint(e *fenceEntry, st *helper.Status) error {
	if st == nil || st.ChildPID <= 0 {
		return nil
	}
	f.mu.Lock()
	same := e.rec.Child != nil && e.rec.Child.PID == st.ChildPID && e.rec.Child.StartTime == st.ChildStart
	f.mu.Unlock()
	if same {
		return nil
	}
	return f.updateRecord(e, func(r *fenceRecord) { r.Child = &fenceProc{PID: st.ChildPID, StartTime: st.ChildStart} })
}

// ---------------------------------------------------------------------------
// Checks before anything is made
// ---------------------------------------------------------------------------

// precheck is NetworkPrechecker's: before a create commits a streamed
// answer, a restricted mode on a server that cannot run the helper, or whose
// socket_dir is too long for any restricted shed, is refused. Open modes are
// not checked.
func (f *fence) precheck(mode string) error {
	if !restrictedMode(mode) {
		return nil
	}
	if f == nil || !f.inBuild {
		return fenceUnavailable("this server has no VZ network helper (built for darwin/arm64 only)")
	}
	if _, err := os.Stat(f.cfg.Executable); err != nil {
		return fenceUnavailable("the VZ network helper's executable: %v", err)
	}
	return restrictedPathCheck(f.cfg.SocketDir, "", nil)
}

// checkCreate refuses a create of name while a restricted launch of a shed
// of this name is still recorded (its teardown kept): its files and
// sockets carry the name. strict (a restricted create, or one that would
// sweep a leftover of the name) is refused too while a record cannot be
// read, since that record may name it.
func (f *fence) checkCreate(name string, strict bool) error {
	if f == nil {
		return nil
	}
	f.mu.Lock()
	defer f.mu.Unlock()
	for _, e := range f.entries {
		if e.rec.Name == name {
			return fenceUnavailable("shed %s: a restricted launch of a shed of this name is still recorded (%s); the server retries its teardown", name, config.StatusReasonNetworkUnverified)
		}
	}
	if !strict {
		return nil
	}
	if f.listErr != "" {
		return fenceUnavailable("shed %s: %s: the restricted-launch records cannot be read (%s); the server retries", name, config.StatusReasonNetworkUnverified, f.listErr)
	}
	if len(f.unreadable) > 0 {
		return fenceUnavailable("shed %s: %s: %d restricted-launch record(s) cannot be read and may name it; the server retries", name, config.StatusReasonNetworkUnverified, len(f.unreadable))
	}
	return nil
}

// holds reports whether an entry holds the incarnation's launch, or its
// record cannot be read: either way its vfkit is the fence's to stop, by
// the recorded identity, or to refuse to stop (P2); never by a pid.
func (f *fence) holds(name string, createdAt time.Time) bool {
	if f == nil {
		return false
	}
	f.mu.Lock()
	defer f.mu.Unlock()
	key := fenceKey(name, createdAt)
	return f.entries[key] != nil || f.blockedLocked(key) != ""
}

// checkNoRecord refuses what (a start, a snapshot) of the incarnation while
// a restricted launch of it is recorded: a kept teardown (P2), or an
// adoption under way. A start would launch over a helper or a VM not
// verified gone.
func (f *fence) checkNoRecord(name string, createdAt time.Time, what string) error {
	if f == nil {
		return nil
	}
	f.mu.Lock()
	defer f.mu.Unlock()
	key := fenceKey(name, createdAt)
	if _, ok := f.entries[key]; ok {
		return fenceUnavailable("shed %s: %s: its last network helper is not verified gone, so no %s now; the server retries", name, config.StatusReasonNetworkUnverified, what)
	}
	if why := f.blockedLocked(key); why != "" {
		return fenceUnavailable("shed %s: %s: %s, so no %s now; the server retries", name, config.StatusReasonNetworkUnverified, why, what)
	}
	return nil
}

// ---------------------------------------------------------------------------
// Launch (V14)
// ---------------------------------------------------------------------------

// launch starts a restricted shed's helper, after its metadata (and
// created_at) exist and before vfkit: the record is written, the holder
// launched and bound, the state pushed and applied (policy_active within
// policyTimeout). The caller registers the teardown before calling it: on
// an error everything made is torn down by it. Every error wraps
// ErrNetworkEnforcementUnavailableSentinel: nothing falls back to NAT.
func (f *fence) launch(ctx context.Context, sh *fenceShed) error {
	if f == nil || !f.inBuild {
		return fenceUnavailable("this server has no VZ network helper")
	}
	name, created := sh.Shed.Name, sh.Shed.CreatedAt
	key := fenceKey(name, created)
	cred, err := helper.NewCredential()
	if err != nil {
		return fenceUnavailable("shed %s: the helper's credential: %v", name, err)
	}
	rec := &fenceRecord{
		Name:        name,
		CreatedAt:   created,
		ID:          sh.Shed.ID,
		Mode:        sh.Shed.NetworkProfile,
		Credential:  hex.EncodeToString(cred),
		SocketDir:   fenceSocketDir(f.cfg.SocketDir, key),
		InstanceDir: f.cfg.InstanceDir,
		WrittenAt:   f.now(),
	}
	// The entry is in place before the record is on disk, so a rescan
	// never takes a launch's record for one to adopt.
	e := &fenceEntry{rec: rec, state: fenceLaunching}
	f.mu.Lock()
	if _, exists := f.entries[key]; exists {
		f.mu.Unlock()
		return fenceUnavailable("shed %s: %s: a restricted launch of it is still recorded", name, config.StatusReasonNetworkUnverified)
	}
	if why := f.blockedLocked(key); why != "" {
		f.mu.Unlock()
		return fenceUnavailable("shed %s: %s: %s", name, config.StatusReasonNetworkUnverified, why)
	}
	f.entries[key] = e
	f.mu.Unlock()
	if err := fenceRecordWrite(f.cfg.RecordsDir, rec); err != nil {
		f.mu.Lock()
		if f.entries[key] == e {
			delete(f.entries, key)
		}
		f.mu.Unlock()
		return fenceUnavailable("shed %s: %v", name, err)
	}

	ups, rev := f.upstreamsNow(ctx)
	st, policyErr, g := f.buildStateGate(sh.Shed, 1, ups)
	if policyErr != "" {
		f.logf("ERROR: vz-net: shed %s: %s; it is given none's state (it reaches nothing)", name, policyErr)
	}
	audit := ""
	if sh.Shed.NetworkProfile == config.NetworkProfileGated {
		audit = f.auditPath(name)
	}
	logFile, _ := os.OpenFile(filepath.Join(f.cfg.InstanceDir, name, fenceLogFile), os.O_CREATE|os.O_WRONLY|os.O_APPEND, 0o600)
	lctx, cancel := context.WithTimeout(ctx, f.launchTimeout)
	conn, kill, err := f.helpers.Launch(lctx, helper.LaunchOptions{
		Executable:    f.cfg.Executable,
		SocketDir:     rec.SocketDir,
		GuestMAC:      sh.GuestMAC,
		AuditPath:     audit,
		StartDeadline: f.startDeadline,
		Credential:    cred,
		Log:           logFile,
		Env:           f.gateEnv,
	})
	cancel()
	if logFile != nil {
		_ = logFile.Close()
	}
	if err != nil {
		return fenceUnavailable("shed %s: the network helper did not start: %v", name, err)
	}
	f.mu.Lock()
	e.conn, e.kill = conn, kill
	f.mu.Unlock()

	pctx, cancel := context.WithTimeout(ctx, f.policyTimeout)
	defer cancel()
	status, err := conn.Status(pctx)
	if err != nil {
		return fenceUnavailable("shed %s: the network helper's status: %v", name, err)
	}
	id := conn.Identity()
	if err := f.updateRecord(e, func(r *fenceRecord) {
		r.Holder = &fenceProc{PID: id.PID, StartTime: id.StartTime, Argv: slices.Clone(id.Argv)}
		if status.ChildPID > 0 {
			r.Child = &fenceProc{PID: status.ChildPID, StartTime: status.ChildStart}
		}
	}); err != nil {
		return fenceUnavailable("shed %s: %v", name, err)
	}
	res, err := conn.SetShedState(pctx, st)
	if c := helper.Code(err); c == helper.CodeNoChild || c == helper.CodeNotApplied {
		// Stored, and applied by the child the holder restarts: waited
		// for within the same bound.
		res, err = f.awaitApplied(pctx, conn, st.Generation, err)
	}
	f.mu.Lock()
	e.gen, e.policyErr, e.upRev = st.Generation, policyErr, rev
	if res != nil {
		e.apply = res
	}
	f.mu.Unlock()
	if err != nil {
		return fenceUnavailable("shed %s: the network helper did not apply the shed's state within %s: %v", name, f.policyTimeout, err)
	}
	if !res.PolicyActive {
		return fenceUnavailable("shed %s: the network helper's state is not active (%s)", name, res.Error)
	}
	f.reportApplied(sh.Shed, g, res.Credentials, true)
	return nil
}

// reportApplied reports a state that carried a shed's gate credentials'
// values (g, what gateAttach gave) once its child applied it (plan 045
// G10, P2): for keep, gateHeld is told the names the child holds (held);
// for a list, gatePushed is told what it carried, only when the policy the
// child applied is active (active): a child that applied it closed holds
// none of them.
func (f *fence) reportApplied(sh *config.Shed, g *control.ShedGate, held []string, active bool) {
	if g != nil && g.Withheld {
		// A state that withheld them, applied (active or closed, the
		// child holds none): they count as withheld from now on.
		if f.gatePushed != nil {
			f.gatePushed(sh, g)
		}
		return
	}
	if g == nil || g.Values == nil {
		return
	}
	if g.Values.Keep {
		if f.gateHeld != nil {
			f.gateHeld(sh, slices.Clone(held))
		}
		return
	}
	if active && f.gatePushed != nil {
		f.gatePushed(sh, g)
	}
}

// repush sends a running restricted shed's state again, under its
// lifecycle lock, because what it carries changed (its gate credentials,
// their values or its CA: plan 045). It returns once the helper applied
// it.
func (f *fence) repush(ctx context.Context, sh *config.Shed) error {
	if f == nil {
		return fenceUnavailable("this server has no VZ network helper")
	}
	key := fenceKey(sh.Name, sh.CreatedAt)
	f.mu.Lock()
	e := f.entries[key]
	live := e != nil && e.state == fenceLive && e.conn != nil
	f.mu.Unlock()
	if !live {
		return fenceUnavailable("shed %s: its network helper is not running", sh.Name)
	}
	pctx, cancel := context.WithTimeout(ctx, f.policyTimeout)
	defer cancel()
	if err := f.pushState(pctx, e, sh); err != nil {
		return fenceUnavailable("shed %s: the network helper did not take the shed's state: %v", sh.Name, err)
	}
	f.mu.Lock()
	res := e.apply
	f.mu.Unlock()
	if res == nil || !res.PolicyActive {
		return fenceUnavailable("shed %s: the network helper's state is not active", sh.Name)
	}
	return nil
}

// quarantine gives a live helper none's state for sh (plan 045 P13: fail
// closed, before a stop): from then on it forwards nothing, and no state
// with gate credentials is held. Best effort, bounded by policyTimeout:
// the stop that follows does not depend on it.
func (f *fence) quarantine(ctx context.Context, sh *config.Shed) error {
	if f == nil {
		return nil
	}
	key := fenceKey(sh.Name, sh.CreatedAt)
	f.mu.Lock()
	e := f.entries[key]
	live := e != nil && e.state == fenceLive && e.conn != nil
	f.mu.Unlock()
	if !live {
		return fenceUnavailable("shed %s: its network helper is not running", sh.Name)
	}
	q := *sh
	q.NetworkProfile = config.NetworkProfileNone
	pctx, cancel := context.WithTimeout(ctx, f.policyTimeout)
	defer cancel()
	return f.pushState(pctx, e, &q)
}

// closeHelper stops the incarnation's helper alone, its VM left as it is
// (plan 045 P13: a fail-closed stop whose VM could not be stopped): the
// shed's network ends with it. A live entry is then closed (until the
// shed restarts); a kept one stays kept, its teardown retried. With no
// entry it stops nothing: nil when no helper is known to run for the
// incarnation, an error when its restricted-launch record cannot be read
// (a helper may run that nothing stopped). Under the shed's lock.
func (f *fence) closeHelper(ctx context.Context, name string, createdAt time.Time) error {
	if f == nil {
		return nil
	}
	key := fenceKey(name, createdAt)
	f.mu.Lock()
	e := f.entries[key]
	blocked := ""
	if e == nil {
		blocked = f.blockedLocked(key)
	}
	f.mu.Unlock()
	if blocked != "" {
		return fenceUnavailable("shed %s: its network helper could not be stopped: %s", name, blocked)
	}
	if e == nil {
		return nil
	}
	if err := f.stopHelper(ctx, e); err != nil {
		return err
	}
	f.mu.Lock()
	var conn fenceConn
	// The stop ends the connection, and the watch may have marked the
	// entry for adoption again already (it waits for the shed's lock,
	// held here): the helper is verified stopped, so the entry is closed
	// either way, and the watch then leaves it.
	if f.entries[key] == e && (e.state == fenceLive || e.state == fenceAdopting) {
		e.state, conn, e.conn = fenceClosed, e.conn, nil
	}
	f.mu.Unlock()
	if conn != nil {
		conn.Close()
	}
	f.logf("ERROR: vz-net: shed %s: its network helper is stopped; its network is closed until the shed restarts", name)
	return nil
}

// The outcomes of replaceChild.
type replaceOutcome int

const (
	// replaced: the holder reports a child of this build.
	replaced replaceOutcome = iota
	// replaceRetired: the holder retired the old child but the new one did
	// not start (child_failed): its child path is this build's, and the
	// child its restart brings up is this build's and applies the newest
	// stored state. No child of another build forwards. When no child of
	// this build applies the current state within launchTimeout
	// (awaitRetired), the shed is stopped.
	replaceRetired
	// replaceNotAsked: the connection ended before the replacement was
	// asked for: nothing changed at the holder, and the entry is adopted
	// again, as a dropped connection is.
	replaceNotAsked
	// replaceFailed: a child of another build may still forward (refused
	// before the old child was retired, a stopping holder, the old child
	// not verified gone, no answer in time, or a child of another build
	// still).
	replaceFailed
)

// replaceChild replaces an adopted holder's stack child of another build
// (adoptOne) and reports the outcome.
func (f *fence) replaceChild(ctx context.Context, e *fenceEntry, conn fenceConn, name, build string) replaceOutcome {
	if connDead(conn) {
		f.logf("ERROR: vz-net: shed %s: its stack child (build %q) was not replaced: the connection to its network helper ended first; it is adopted again", name, build)
		return replaceNotAsked
	}
	rctx, cancel := context.WithTimeout(ctx, f.launchTimeout)
	defer cancel()
	rs, err := conn.ReplaceChild(rctx, f.cfg.Executable)
	if err != nil {
		if helper.Code(err) == helper.CodeChildFailed {
			f.logf("ERROR: vz-net: shed %s: its stack child (build %q) was retired, but the new one did not start (%v); its network is closed while the helper restarts it, and the shed is stopped unless a child of this build applies the current state within %s", name, build, err, f.launchTimeout)
			return replaceRetired
		}
		f.logf("ERROR: vz-net: shed %s: its stack child (build %q) was not replaced: %v", name, build, err)
		return replaceFailed
	}
	if rs.ChildBuild != f.cfg.Build {
		f.logf("ERROR: vz-net: shed %s: its stack child is of build %q after the replacement, not %q", name, rs.ChildBuild, f.cfg.Build)
		return replaceFailed
	}
	if err := f.childHint(e, rs); err != nil {
		f.logf("Warning: vz-net: shed %s: %v", name, err)
	}
	f.mu.Lock()
	f.followStatusLocked(e, rs)
	f.mu.Unlock()
	return replaced
}

// The outcomes of awaitRetired.
type retiredOutcome int

const (
	// retiredLive: a child of this build applied the current state, or
	// the connection ended (adopted again, as a dropped connection is).
	retiredLive retiredOutcome = iota
	// retiredStuck: no child of this build applied it within
	// launchTimeout (none started, or the holder refused the state).
	retiredStuck
	// retiredOtherBuild: a child of another build applied it (the
	// executable at the child path changed): never live.
	retiredOtherBuild
	// retiredStopping: the server is stopping: the entry is left as it
	// is, for the next server to adopt.
	retiredStopping
)

// awaitRetired waits, after a replacement whose new child did not start
// (replaceRetired), for a child of the holder's restarts to apply the
// current state, sh's, launchTimeout at most (the holder's restarts back
// off from 100 ms, so several are tried), and records the answer as
// refreshApply does. A state the holder did not store (refused, or not
// delivered on a live connection) is pushed again meanwhile. Only a
// child of this build counts: one of another build that applied it is
// retiredOtherBuild, and its build is returned. Under the shed's lock,
// before the entry goes live.
func (f *fence) awaitRetired(ctx context.Context, e *fenceEntry, conn fenceConn, sh *config.Shed) (retiredOutcome, string) {
	wctx, cancel := context.WithTimeout(ctx, f.launchTimeout)
	defer cancel()
	t := time.NewTicker(50 * time.Millisecond)
	defer t.Stop()
	var pushed time.Time
	for {
		if connDead(conn) {
			return retiredLive, ""
		}
		f.mu.Lock()
		gen, unstored := e.gen, e.pushPending || e.stale
		f.mu.Unlock()
		switch {
		case unstored:
			if time.Since(pushed) >= 500*time.Millisecond {
				pushed = time.Now()
				_ = f.pushState(wctx, e, sh)
			}
		default:
			st, err := conn.Status(wctx)
			if err != nil || st.StoredGeneration != gen {
				break
			}
			if st.AppliedGeneration == gen && st.ChildBuild != f.cfg.Build {
				return retiredOtherBuild, st.ChildBuild
			}
			f.mu.Lock()
			if e.gen == gen {
				f.followStatusLocked(e, st)
			}
			f.mu.Unlock()
			if st.AppliedGeneration == gen {
				return retiredLive, ""
			}
		}
		select {
		case <-wctx.Done():
			if ctx.Err() != nil {
				return retiredStopping, ""
			}
			return retiredStuck, ""
		case <-conn.Dead():
			return retiredLive, ""
		case <-t.C:
		}
	}
}

// childErrorOf is why e's state is not applied, as last recorded.
func (f *fence) childErrorOf(e *fenceEntry) string {
	f.mu.Lock()
	defer f.mu.Unlock()
	if e.pushPending || e.stale {
		return "the helper did not take the current state"
	}
	if e.apply != nil && e.apply.Error != "" {
		return e.apply.Error
	}
	return "no answer from the helper"
}

// awaitApplied waits, by the holder's status, for its child to apply gen
// and forward (policy_active), until ctx ends; then it returns last.
func (f *fence) awaitApplied(ctx context.Context, conn fenceConn, gen uint64, last error) (*helper.ApplyResult, error) {
	t := time.NewTicker(50 * time.Millisecond)
	defer t.Stop()
	for {
		select {
		case <-ctx.Done():
			return nil, last
		case <-conn.Dead():
			return nil, last
		case <-t.C:
		}
		st, err := conn.Status(ctx)
		if err != nil {
			continue
		}
		if st.AppliedGeneration == gen && st.PolicyActive {
			return &helper.ApplyResult{Generation: gen, PolicyActive: true}, nil
		}
	}
}

// spawned records vfkit's identity and gives it to the holder (V14), at
// spawn and before the health wait. An error means the caller kills vfkit.
func (f *fence) spawned(ctx context.Context, name string, createdAt time.Time, pid int, nicArg string) error {
	key := fenceKey(name, createdAt)
	f.mu.Lock()
	e := f.entries[key]
	var conn fenceConn
	if e != nil {
		conn = e.conn
	}
	f.mu.Unlock()
	if e == nil || conn == nil {
		return fenceUnavailable("shed %s: no network helper for vfkit (pid %d)", name, pid)
	}
	start, err := f.procs.StartTime(pid)
	if err != nil {
		return fenceUnavailable("shed %s: vfkit's start time (pid %d): %v", name, pid, err)
	}
	v := helper.VfkitIdentity{PID: pid, StartTime: start, NICArg: nicArg}
	if err := f.updateRecord(e, func(r *fenceRecord) { r.Vfkit = &v }); err != nil {
		// Kept in memory all the same: the rollback's teardown stops this
		// vfkit by its identity and verifies it gone before anything of
		// the launch is released.
		f.mu.Lock()
		r := *e.rec
		r.Vfkit = &v
		e.rec = &r
		f.mu.Unlock()
		return fenceUnavailable("shed %s: %v", name, err)
	}
	sctx, cancel := context.WithTimeout(ctx, f.policyTimeout)
	defer cancel()
	if _, err := conn.SetVfkit(sctx, v); err != nil {
		return fenceUnavailable("shed %s: the network helper did not take vfkit's identity: %v", name, err)
	}
	return nil
}

// started marks a launch done: the shed runs on a verified helper, which
// the watch now follows.
func (f *fence) started(name string, createdAt time.Time) {
	key := fenceKey(name, createdAt)
	f.mu.Lock()
	e := f.entries[key]
	if e == nil || e.conn == nil {
		f.mu.Unlock()
		return
	}
	f.goLiveLocked(e)
	conn := e.conn
	f.mu.Unlock()
	go f.watchConn(key, e, conn)
	f.ensureLoop()
}

// goLiveLocked marks e live (a launch done, or an adoption): when the
// resolvers changed after the state it was sent (a read while it launched
// or was adopted), the watch pushes the current list. f.mu is held.
func (f *fence) goLiveLocked(e *fenceEntry) {
	e.state = fenceLive
	if e.upRev != f.upRev && len(f.server().GateResolvers()) == 0 {
		e.pushPending = true
	}
}

// ---------------------------------------------------------------------------
// Teardown (V14, P2): one path for stop, delete and a failed start's rollback
// ---------------------------------------------------------------------------

// teardown stops the incarnation's VM and helper and removes its files, each
// step verified: vfkit verified gone (pid and start time), then the holder
// told to stop and the holder and its child verified gone, then the socket
// directory removed whole and the record removed. When a step cannot be
// verified, everything is kept, the shed reports P2's error, the watch
// retries, and the error (503) is returned: the caller must not remove the
// shed's metadata. graceful lets vfkit take SIGTERM first. Callers hold the
// shed's lifecycle lock. An incarnation with no record has nothing to tear
// down.
func (f *fence) teardown(ctx context.Context, name string, createdAt time.Time, graceful bool) error {
	if f == nil {
		return nil
	}
	key := fenceKey(name, createdAt)
	f.mu.Lock()
	e := f.entries[key]
	if e == nil {
		// No launch is known, unless its record cannot be read: then
		// nothing of the shed is removed until it is (P2).
		why := f.blockedLocked(key)
		f.mu.Unlock()
		if why != "" {
			return fenceUnavailable("shed %s: %s: %s; nothing is removed until it is verified, and the server retries", name, config.StatusReasonNetworkUnverified, why)
		}
		return nil
	}
	e.tearing = true
	f.mu.Unlock()
	if err := f.teardownEntry(ctx, key, e, graceful); err != nil {
		f.keep(e, err)
		return fenceUnavailable("shed %s: %s: %v; its files are kept and the server retries", name, config.StatusReasonNetworkUnverified, err)
	}
	f.forget(key, e)
	return nil
}

// kept reports whether the incarnation's teardown failed and is kept (its
// files must not be removed).
func (f *fence) kept(name string, createdAt time.Time) bool {
	if f == nil {
		return false
	}
	f.mu.Lock()
	defer f.mu.Unlock()
	key := fenceKey(name, createdAt)
	e := f.entries[key]
	if e == nil {
		return f.blockedLocked(key) != ""
	}
	return e.state == fenceKept
}

// keptName reports whether any incarnation of name is kept.
func (f *fence) keptName(name string) bool {
	if f == nil {
		return false
	}
	f.mu.Lock()
	defer f.mu.Unlock()
	for _, e := range f.entries {
		if e.rec.Name == name && e.state == fenceKept {
			return true
		}
	}
	return false
}

func (f *fence) keep(e *fenceEntry, err error) {
	f.mu.Lock()
	e.state, e.tearing, e.why = fenceKept, false, err.Error()
	name := e.rec.Name
	f.mu.Unlock()
	f.logf("ERROR: vz-net: shed %s: %s: %v; its record and files are kept, and the teardown is retried", name, config.StatusReasonNetworkUnverified, err)
	f.ensureLoop()
}

func (f *fence) forget(key string, e *fenceEntry) {
	f.mu.Lock()
	if f.entries[key] == e {
		delete(f.entries, key)
	}
	conn := e.conn
	e.conn = nil
	name, created := e.rec.Name, e.rec.CreatedAt
	f.mu.Unlock()
	if conn != nil {
		conn.Close()
	}
	// The helper is gone, and the shed's gate credentials' values with it
	// (plan 045 G10).
	if f.gateGone != nil {
		f.gateGone(name, created)
	}
}

// teardownEntry runs the three steps; any error stops it.
func (f *fence) teardownEntry(ctx context.Context, key string, e *fenceEntry, graceful bool) error {
	f.mu.Lock()
	rec := e.rec
	f.mu.Unlock()
	if rec.Vfkit != nil {
		if err := f.stopVfkit(ctx, *rec.Vfkit, graceful); err != nil {
			return err
		}
		f.removeVsockSockets(rec.Name)
	}
	if err := f.stopHelper(ctx, e); err != nil {
		return err
	}
	if err := os.RemoveAll(rec.SocketDir); err != nil {
		return fmt.Errorf("removing the socket directory: %w", err)
	}
	if err := fenceRecordRemove(f.cfg.RecordsDir, key); err != nil {
		return err
	}
	return nil
}

// removeVsockSockets removes the vsock sockets vfkit listened on for the
// shed (named for it in socket_dir), once that vfkit is verified gone: a
// killed vfkit leaves them. Every teardown of a launch goes through here
// (stop, delete, an adoption's stop, the retry of a kept one), so none
// depends on which server launched vfkit or on which caller finished the
// teardown. No other vfkit of the name runs meanwhile: a create of the name
// and a start of the incarnation are refused while the record is held.
func (f *fence) removeVsockSockets(name string) {
	for _, p := range f.cfg.VsockPorts {
		path := vsockSocketPath(f.cfg.SocketDir, name, p)
		if err := os.Remove(path); err != nil && !errors.Is(err, os.ErrNotExist) {
			f.logf("Warning: vz-net: shed %s: removing its vsock socket %s: %v", name, path, err)
		}
	}
}

// stopVfkit stops vfkit by the record's identity and verifies it gone: a
// pid whose start time is not the record's is another process (vfkit is
// gone), and one whose argv lacks the NIC argument is never signalled. The
// identity is verified again before each signal.
func (f *fence) stopVfkit(ctx context.Context, v helper.VfkitIdentity, graceful bool) error {
	ours, err := f.vfkitOurs(v)
	if err != nil || !ours {
		return err
	}
	if graceful && f.cfg.StopTimeout > 0 {
		if err := f.signal(v.PID, syscall.SIGTERM); err != nil && !errors.Is(err, syscall.ESRCH) {
			return fmt.Errorf("vfkit (pid %d): SIGTERM: %w", v.PID, err)
		}
		gctx, cancel := context.WithTimeout(ctx, f.cfg.StopTimeout)
		err := helper.WaitGone(gctx, f.procs, v.PID, v.StartTime)
		cancel()
		if err == nil {
			return nil
		}
		// The pid checked before SIGTERM may be another process's by now:
		// verified again before the escalation.
		ours, err := f.vfkitOurs(v)
		if err != nil || !ours {
			return err
		}
	}
	if err := f.signal(v.PID, syscall.SIGKILL); err != nil && !errors.Is(err, syscall.ESRCH) {
		return fmt.Errorf("vfkit (pid %d): SIGKILL: %w", v.PID, err)
	}
	vctx, cancel := context.WithTimeout(ctx, f.verifyTimeout)
	defer cancel()
	if err := helper.WaitGone(vctx, f.procs, v.PID, v.StartTime); err != nil {
		return fmt.Errorf("vfkit (pid %d) is not verified gone: %w", v.PID, err)
	}
	return nil
}

// vfkitOurs verifies the record's vfkit: true when its pid runs with the
// recorded start time and the NIC argument in its argv; false when it is
// gone; an error when it cannot be verified (never signalled then).
func (f *fence) vfkitOurs(v helper.VfkitIdentity) (bool, error) {
	alive, err := helper.Alive(f.procs, v.PID, v.StartTime)
	if err != nil {
		return false, fmt.Errorf("vfkit (pid %d): %w", v.PID, err)
	}
	if !alive {
		return false, nil
	}
	args, err := f.procs.Args(v.PID)
	if errors.Is(err, helper.ErrNoProcess) {
		return false, nil
	}
	if err != nil {
		return false, fmt.Errorf("vfkit (pid %d): its argv: %w", v.PID, err)
	}
	if !slices.Contains(args, v.NICArg) {
		return false, fmt.Errorf("pid %d has vfkit's start time but not the shed's NIC argument; not signalled", v.PID)
	}
	return true, nil
}

// stopHelper stops the holder and verifies it and its child gone. A holder
// this server verified (its connection, or a fresh adoption) is told to
// stop; one it started is killed through its process if that fails; an
// unverified one is never signalled: it exits once vfkit has, which the
// caller made sure of first.
//
// An adopted holder whose stop fails (it exits with vfkit, which the
// caller stopped first, and its answer is lost) is verified by its record
// instead (lostStop); it is never signalled.
func (f *fence) stopHelper(ctx context.Context, e *fenceEntry) error {
	f.mu.Lock()
	conn, kill, rec := e.conn, e.kill, e.rec
	f.mu.Unlock()
	vctx, cancel := context.WithTimeout(ctx, f.verifyTimeout)
	defer cancel()
	if conn != nil && !connDead(conn) {
		err := conn.Stop(vctx)
		if err == nil {
			return nil
		}
		if kill == nil {
			return f.lostStop(ctx, rec, err)
		}
		f.logf("Warning: vz-net: shed %s: the network helper's stop: %v; killing it", rec.Name, err)
		// The stop may have spent the verification's time: what follows
		// gets its own.
		cancel()
		vctx, cancel = context.WithTimeout(ctx, f.verifyTimeout)
		defer cancel()
	}
	if rec.Holder == nil {
		// The launch never reported the holder (or this server died before
		// recording it): a holder with no vfkit identity exits once its
		// launch connection closes. Nothing may answer its control socket.
		if conn != nil {
			conn.Close()
		}
		return f.ctlSilent(rec)
	}
	alive, err := helper.Alive(f.procs, rec.Holder.PID, rec.Holder.StartTime)
	if err != nil {
		return fmt.Errorf("the network helper (pid %d): %w", rec.Holder.PID, err)
	}
	if alive {
		switch {
		case kill != nil:
			kill()
		default:
			id, ierr := rec.identity()
			if ierr == nil {
				if c, aerr := f.helpers.Adopt(vctx, id); aerr == nil {
					f.mu.Lock()
					e.conn = c
					f.mu.Unlock()
					if err := c.Stop(vctx); err != nil {
						return f.lostStop(ctx, rec, err)
					}
					return nil
				} else {
					f.logf("Warning: vz-net: shed %s: the network helper (pid %d) cannot be verified (%v); it is not signalled, and exits with vfkit", rec.Name, rec.Holder.PID, aerr)
				}
			}
		}
		if err := helper.WaitGone(vctx, f.procs, rec.Holder.PID, rec.Holder.StartTime); err != nil {
			return fmt.Errorf("the network helper (pid %d) is not verified gone: %w", rec.Holder.PID, err)
		}
	}
	// The holder is gone: its stack child exits with it.
	if c := rec.Child; c != nil {
		if err := helper.WaitGone(vctx, f.procs, c.PID, c.StartTime); err != nil {
			return fmt.Errorf("the network helper's stack child (pid %d) is not verified gone: %w", c.PID, err)
		}
	}
	return nil
}

// lostStop verifies, by the record alone, a stop whose answer a verified
// helper this server did not start never gave (stopErr): the holder exits
// with vfkit, which the caller stopped first, and may close the connection
// before answering. It waits, with a time of its own, for the holder and
// the stack child the record names to be gone by pid and start time; a
// record naming no holder or child, or one still running or not
// verifiable, keeps stopErr (P2). Nothing is signalled.
func (f *fence) lostStop(ctx context.Context, rec *fenceRecord, stopErr error) error {
	if rec.Holder == nil || rec.Child == nil {
		return fmt.Errorf("%w; the record names no holder and stack child to verify", stopErr)
	}
	vctx, cancel := context.WithTimeout(ctx, f.verifyTimeout)
	defer cancel()
	if err := helper.WaitGone(vctx, f.procs, rec.Holder.PID, rec.Holder.StartTime); err != nil {
		return fmt.Errorf("%w; the network helper (pid %d) is not verified gone: %v", stopErr, rec.Holder.PID, err)
	}
	if err := helper.WaitGone(vctx, f.procs, rec.Child.PID, rec.Child.StartTime); err != nil {
		return fmt.Errorf("%w; the network helper's stack child (pid %d) is not verified gone: %v", stopErr, rec.Child.PID, err)
	}
	return nil
}

// ctlSilent verifies nothing answers the record's control socket.
func (f *fence) ctlSilent(rec *fenceRecord) error {
	path := filepath.Join(rec.SocketDir, helper.CtlSocketName)
	c, err := net.DialTimeout("unix", path, f.verifyTimeout)
	if err == nil {
		_ = c.Close()
		return fmt.Errorf("a process still answers %s, and the record names no holder to verify", path)
	}
	if errors.Is(err, os.ErrNotExist) || errors.Is(err, syscall.ECONNREFUSED) || errors.Is(err, syscall.ENOENT) {
		return nil
	}
	return fmt.Errorf("the network helper's control socket: %w", err)
}

// ---------------------------------------------------------------------------
// The shed's state (P3, V11, V16)
// ---------------------------------------------------------------------------

// buildState is the state for sh at gen: its mode, the rule sets resolved
// from a snapshot of the rule-set catalog as Firecracker resolves them
// (gated), the audit
// switch, allow_cidrs (isolated only) and the resolvers. A gated policy that
// cannot be resolved, or an unknown stored mode, gives none's state and says
// why (policyErr): a shed is never given less than its mode refuses.
func (f *fence) buildState(sh *config.Shed, gen uint64, ups []string) (helper.ShedState, string) {
	st, policyErr, _ := f.buildStateGate(sh, gen, ups)
	return st, policyErr
}

// buildStateGate is buildState with what gateAttach gave the state (nil:
// nothing, or none's state).
func (f *fence) buildStateGate(sh *config.Shed, gen uint64, ups []string) (helper.ShedState, string, *control.ShedGate) {
	srv := f.server()
	id := gate.ShedIdentity{Name: sh.Name, CreatedAt: sh.CreatedAt, ID: sh.ID}
	none := helper.ShedState{Generation: gen, Mode: helper.ModeNone, Identity: id}
	switch sh.NetworkProfile {
	case config.NetworkProfileIsolated:
		return helper.ShedState{Generation: gen, Mode: helper.ModeIsolated, Identity: id, AllowCIDRs: srv.NetworkAllowCIDRs(), Upstreams: slices.Clone(ups)}, "", nil
	case config.NetworkProfileGated:
		if f.cfg.Rules == nil {
			return none, "the server has no rule-set catalog", nil
		}
		pol, missing, err := f.cfg.Rules.Snapshot().ResolveShed(sh)
		if err != nil {
			return none, fmt.Sprintf("its rule sets cannot be resolved into a policy: %v", err), nil
		}
		raw, err := json.Marshal(pol)
		if err != nil {
			return none, fmt.Sprintf("its rule sets cannot be resolved into a policy: shed %s: encoding its policy: %v", sh.Name, err), nil
		}
		if len(missing) > 0 {
			f.logf("Warning: vz-net: gated shed %s: rule sets %v are not in the config; they give it nothing", sh.Name, missing)
		}
		st := helper.ShedState{Generation: gen, Mode: helper.ModeGated, Identity: id, Policy: raw, Audit: srv.GateAudit(), Upstreams: slices.Clone(ups)}
		var g *control.ShedGate
		if f.gateAttach != nil {
			if g = f.gateAttach(sh); g != nil {
				// The shed's own gate credentials go into its policy (plan
				// 045 P3), their values and its CA beside it.
				if len(g.Credentials) > 0 {
					withCreds := pol
					withCreds.Credentials = g.Credentials
					raw, err := json.Marshal(withCreds)
					if err != nil {
						return none, "its policy with its gate credentials does not encode", nil
					}
					st.Policy = raw
				}
				st.Credentials, st.CA = g.Values, g.CA
			}
		}
		return st, "", g
	case config.NetworkProfileNone:
		return none, "", nil
	}
	return none, fmt.Sprintf("the stored network mode %q is not one this server knows; it is fenced as none", sh.NetworkProfile), nil
}

// pushState sends sh's state at the next generation and records the
// answer. A stale generation (a newer one stored by an earlier server) is
// answered once by reading the stored one.
func (f *fence) pushState(ctx context.Context, e *fenceEntry, sh *config.Shed) error {
	f.mu.Lock()
	conn, gen := e.conn, e.gen+1
	f.mu.Unlock()
	if conn == nil {
		return errors.New("no connection to the network helper")
	}
	ups, rev := f.upstreamsNow(ctx)
	for attempt := 0; ; attempt++ {
		st, policyErr, g := f.buildStateGate(sh, gen, ups)
		if policyErr != "" {
			f.logf("ERROR: vz-net: shed %s: %s; it is given none's state (it reaches nothing)", sh.Name, policyErr)
		}
		res, err := conn.SetShedState(ctx, st)
		if err != nil && helper.Code(err) == control.CodeStaleGeneration && attempt == 0 {
			s, serr := conn.Status(ctx)
			if serr != nil {
				if !connDead(conn) {
					// Not delivered either: pushed again by the watch.
					f.mu.Lock()
					e.pushPending = true
					f.mu.Unlock()
				}
				return serr
			}
			gen = s.StoredGeneration + 1
			continue
		}
		// A call that ended with no answer from the holder while its
		// connection stays up was never written (every failure after the
		// write ends the connection, and its re-adoption sends the state
		// again): the state is not delivered, so it stays pending and the
		// watch pushes it again. A state the holder refused (bad_request,
		// or still stale) was not stored: the holder keeps its previous
		// one, so the shed is P2's error and the watch pushes again.
		code := helper.Code(err)
		stored := err == nil || code == helper.CodeNoChild || code == helper.CodeNotApplied
		refused := code != "" && !stored
		f.mu.Lock()
		e.gen = gen
		e.keepShed, e.keepGate = nil, nil
		if stored && err != nil && g != nil && g.Values != nil {
			e.keepShed, e.keepGate, e.keepGen = sh, g, gen
		}
		switch {
		case refused:
			e.pushPending, e.stale = true, true
		case stored || connDead(conn):
			// The policy error describes the state the holder has; an
			// undelivered one leaves the previous answer.
			e.policyErr = policyErr
			e.pushPending, e.upRev = false, rev
			if stored {
				e.stale = false
			}
		default:
			e.pushPending = true
		}
		e.awaitApply = false
		switch {
		case res != nil:
			e.apply = res
		case stored && err != nil:
			// The holder's own answer: stored, not applied; it forwards
			// nothing until it is. The watch reads its status until it
			// shows gen applied (refreshApply).
			e.apply = &helper.ApplyResult{Generation: gen, Error: err.Error()}
			e.awaitApply = true
		}
		f.mu.Unlock()
		if err == nil && res != nil {
			f.reportApplied(sh, g, res.Credentials, res.PolicyActive)
		}
		return err
	}
}

// upstreamsNow are the resolvers a state carries, and their revision:
// network.gate.resolvers when set, else the last read of macOS's (read now
// when there has been none). An empty list answers every lookup SERVFAIL;
// it never opens anything.
func (f *fence) upstreamsNow(ctx context.Context) ([]string, uint64) {
	if r := f.server().GateResolvers(); len(r) > 0 {
		return r, 0
	}
	f.mu.Lock()
	if f.upstreamsRead {
		u, rev := slices.Clone(f.upstreams), f.upRev
		f.mu.Unlock()
		return u, rev
	}
	f.mu.Unlock()
	ups, err := f.readUpstreams(ctx)
	f.mu.Lock()
	defer f.mu.Unlock()
	if !f.upstreamsRead && err == nil {
		f.upstreams, f.upstreamsRead = ups, true
		f.upRev++
	}
	if f.upstreamsRead {
		return slices.Clone(f.upstreams), f.upRev
	}
	return ups, f.upRev
}

// readUpstreams reads macOS's default resolver's nameservers. A failure is
// logged resolver_unavailable.
func (f *fence) readUpstreams(ctx context.Context) ([]string, error) {
	rctx, cancel := context.WithTimeout(ctx, 2*time.Second)
	defer cancel()
	out, err := f.scutil(rctx)
	if err != nil {
		f.logf("Warning: vz-net: resolver_unavailable: scutil --dns: %v; restricted sheds' lookups fail until a resolver is read (or set network.gate.resolvers)", err)
		return nil, err
	}
	ups := parseScutilDNS(out)
	if len(ups) == 0 {
		f.logf("Warning: vz-net: resolver_unavailable: macOS reports no IPv4 nameserver that is not loopback; restricted sheds' lookups fail (set network.gate.resolvers)")
	}
	return ups, nil
}

// ---------------------------------------------------------------------------
// Adoption (V15) and the watch
// ---------------------------------------------------------------------------

// start is the VZ start hook (serve.go): it reads this server's records,
// not the instance listing, and adopts each helper in the background,
// concurrently, each bounded by adoptTimeout. It returns at once; with no
// record it does nothing more.
func (f *fence) start(ctx context.Context) {
	if f == nil {
		return
	}
	f.mu.Lock()
	f.bg = ctx
	f.mu.Unlock()
	f.scan(ctx, true)
}

// scan reads the records and adopts each one no entry holds. A record that
// cannot be read (or a records directory that cannot) is kept as such: the
// launch it names is P2's error until a later scan (the watch's retry)
// reads it, or finds it gone. The start's scan (initial) holds every
// record at once, before any lifecycle operation of this server; a later
// one reads each record again under its shed's lifecycle lock before it
// holds it, so a teardown that removed it meanwhile leaves nothing behind,
// and one whose lock is busy stays blocked until the next scan.
func (f *fence) scan(ctx context.Context, initial bool) {
	recs, bad, err := listFenceRecords(f.cfg.RecordsDir)
	f.mu.Lock()
	if err != nil {
		if f.listErr == "" {
			f.logf("ERROR: vz-net: %v; every restricted shed is reported %s until they can be read", err, config.StatusReasonNetworkUnverified)
		}
		f.listErr = err.Error()
		f.mu.Unlock()
		f.ensureLoop()
		return
	}
	f.listErr = ""
	prev := f.unreadable
	unreadable := map[string]string{}
	for key, b := range bad {
		if f.unreadable[key] == "" {
			f.logf("ERROR: vz-net: a restricted-launch record cannot be read; its shed is reported %s and nothing of it is removed until it can be: %v", config.StatusReasonNetworkUnverified, b)
		}
		unreadable[key] = b.Error()
	}
	f.unreadable = unreadable
	type job struct {
		key  string
		name string
		e    *fenceEntry
	}
	var jobs []job
	var later []*fenceRecord
	for _, r := range recs {
		key := r.key()
		if !f.ownRecord(r) {
			// Not acted on, and its shed stays blocked (P2) until the
			// directories this server is configured with name it again,
			// or the record is removed: nothing of the launch is verified.
			why := foreignRecord(r)
			if prev[key] != why {
				f.logf("ERROR: vz-net: the record of shed %s names another server's directories (%s, %s); it is not acted on, and the shed is reported %s until it is", r.Name, r.SocketDir, r.InstanceDir, config.StatusReasonNetworkUnverified)
			}
			f.unreadable[key] = why
			continue
		}
		if _, ok := f.entries[key]; ok {
			continue
		}
		if !initial {
			// Blocked until it is read again under its shed's lock and
			// held (or found gone): a start meanwhile must not pass the
			// record checks and launch over a holder that may still run.
			f.unreadable[key] = "it is being read again under its shed's lifecycle lock"
			later = append(later, r)
			continue
		}
		e := &fenceEntry{rec: r, state: fenceAdopting}
		f.entries[key] = e
		jobs = append(jobs, job{key, r.Name, e})
	}
	f.mu.Unlock()
	for _, r := range later {
		key := r.key()
		unlock, ok := f.tryLock(r.Name)
		if !ok {
			f.mu.Lock()
			if f.entries[key] == nil {
				f.unreadable[key] = "a lifecycle operation of its shed is under way; it is read again on the next retry"
			} else {
				// Held by an entry since: the entry decides from here.
				delete(f.unreadable, key)
			}
			f.mu.Unlock()
			continue
		}
		fresh, err := readFenceRecord(fenceRecordPath(f.cfg.RecordsDir, key))
		f.mu.Lock()
		// Decided under the lock: still unreadable, or no longer blocked
		// (held by an entry from here, known gone, or not this server's).
		switch {
		case errors.Is(err, os.ErrNotExist):
			// Torn down since it was listed: nothing to adopt.
			delete(f.unreadable, key)
		case err != nil:
			f.unreadable[key] = err.Error()
		case fresh.key() == key && !f.ownRecord(fresh):
			f.unreadable[key] = foreignRecord(fresh)
		case !f.ownRecord(fresh) || fresh.key() != key:
			delete(f.unreadable, key)
			f.logf("ERROR: vz-net: the record of shed %s names another server's directories (%s, %s); it is not acted on", fresh.Name, fresh.SocketDir, fresh.InstanceDir)
		case f.entries[key] == nil:
			e := &fenceEntry{rec: fresh, state: fenceAdopting}
			f.entries[key] = e
			delete(f.unreadable, key)
			jobs = append(jobs, job{key, fresh.Name, e})
		default:
			delete(f.unreadable, key)
		}
		f.mu.Unlock()
		unlock()
	}
	if len(jobs) > 0 {
		f.logf("vz-net: adopting %d restricted shed(s)' network helpers in the background", len(jobs))
	}
	for _, j := range jobs {
		go func() {
			unlock := f.lock(j.name)
			defer unlock()
			f.mu.Lock()
			still := f.entries[j.key] == j.e && j.e.state == fenceAdopting
			f.mu.Unlock()
			if still {
				f.adoptOne(ctx, j.key, j.e)
			}
		}()
	}
	f.ensureLoop()
}

// adoptOne verifies an entry's helper (V13) and keeps it, pushing the
// current state and replacing a child of another build, when it serves this
// record's running shed; otherwise it stops the shed's VM and helper from
// the record. A helper that cannot be verified is never signalled: its
// vfkit, verified by the record, is stopped, and the helper exits with it.
// The caller holds the shed's lifecycle lock.
func (f *fence) adoptOne(ctx context.Context, key string, e *fenceEntry) {
	f.mu.Lock()
	rec := e.rec
	f.mu.Unlock()
	name := rec.Name
	info, ierr := f.shedInfo(name)
	sameShed := ierr == nil && info.Shed.CreatedAt.Equal(rec.CreatedAt)
	if ierr != nil && !errors.Is(ierr, errFenceNoShed) {
		f.logf("ERROR: vz-net: shed %s's metadata cannot be read (%v): its VM and network helper are stopped from its restricted-launch record", name, ierr)
	}
	ourVM := sameShed && info.Running && rec.Vfkit != nil && info.PID == rec.Vfkit.PID

	actx, cancel := context.WithTimeout(ctx, f.adoptTimeout)
	defer cancel()
	var conn fenceConn
	var st *helper.Status
	var aerr error
	if id, err := rec.identity(); err != nil {
		aerr = err
	} else if conn, aerr = f.helpers.Adopt(actx, id); aerr == nil {
		if st, aerr = conn.Status(actx); aerr != nil {
			conn.Close()
			conn = nil
		}
	} else {
		// A failed adoption yields no connection, whatever came back with
		// the error (a typed nil inside the interface is not nil).
		conn = nil
	}
	if aerr == nil {
		if err := f.childHint(e, st); err != nil {
			f.logf("Warning: vz-net: shed %s: %v", name, err)
		}
	}
	vfkitAlive := false
	if rec.Vfkit != nil {
		alive, err := helper.Alive(f.procs, rec.Vfkit.PID, rec.Vfkit.StartTime)
		vfkitAlive = err == nil && alive
	}

	replaceFailed, stuck := false, false
	var childBuild string
	if aerr == nil && ourVM && vfkitAlive && st.Vfkit != nil && *st.Vfkit == *rec.Vfkit {
		childBuild = st.ChildBuild
		f.mu.Lock()
		// Stale until the current state is stored: the holder forwards on
		// the state an earlier server gave it meanwhile.
		e.conn, e.kill, e.gen, e.stale = conn, nil, st.StoredGeneration, true
		f.mu.Unlock()
		if !config.ValidNetworkProfile(info.Shed.NetworkProfile) {
			f.logf("ERROR: vz-net: shed %s has an unknown stored network mode %q; its helper is given none's state (everything it sends is refused) until its record is repaired", name, info.Shed.NetworkProfile)
		}
		// A stack child of another build (an older server's, or a gatetest
		// build's) is replaced before it is given anything (plan 045 G16):
		// the holder gives the new child its stored state, and the current
		// state follows. When the old child was retired but the new one
		// did not start, the current state is stored for the child the
		// holder's restart brings up (this build's), and the shed reports
		// closed until it applies it; when none does within launchTimeout
		// (the holder cannot start this build's child: its executable
		// refused, say) the shed is stopped. While a child of another build may
		// still forward, it is given nothing and never goes live: the shed
		// is stopped, as a helper that cannot be verified is. A connection
		// that ended before the replacement was asked for leaves it to be
		// adopted again.
		outcome := replaced
		if st.ChildBuild != f.cfg.Build {
			outcome = f.replaceChild(ctx, e, conn, name, st.ChildBuild)
		}
		if outcome == replaceNotAsked {
			f.mu.Lock()
			f.goLiveLocked(e)
			f.mu.Unlock()
			go f.watchConn(key, e, conn)
			return
		}
		if outcome == replaced || outcome == replaceRetired {
			pctx, cancel := context.WithTimeout(ctx, f.adoptTimeout)
			err := f.pushState(pctx, e, info.Shed)
			cancel()
			ro := retiredLive
			if outcome == replaceRetired {
				var build string
				ro, build = f.awaitRetired(ctx, e, conn, info.Shed)
				err = nil // its answer, not the first push's, decides
				if ro == retiredOtherBuild {
					childBuild = build
				}
			}
			switch ro {
			case retiredStopping:
				f.logf("vz-net: shed %s: the server is stopping during its network helper's adoption; the helper and the VM are left to the next server", name)
				return
			case retiredStuck:
				stuck = true
			case retiredOtherBuild:
				replaceFailed = true
			default:
				if err != nil {
					f.logf("ERROR: vz-net: shed %s: the current state did not apply on adoption: %v; until it does the shed is reported %s", name, err, config.StatusReasonNetworkUnverified)
				}
				f.mu.Lock()
				f.goLiveLocked(e)
				f.mu.Unlock()
				f.logf("vz-net: adopted shed %s's network helper (pid %d)", name, rec.Holder.PID)
				go f.watchConn(key, e, conn)
				return
			}
		} else {
			replaceFailed = true
		}
	}

	// The holder is verified gone while this record's VM runs: forwarding
	// is known stopped once its child is gone too, and the network stays
	// closed until the shed restarts.
	if errors.Is(aerr, helper.ErrNoProcess) && ourVM && vfkitAlive && rec.Child != nil {
		vctx, cancel := context.WithTimeout(ctx, f.verifyTimeout)
		err := helper.WaitGone(vctx, f.procs, rec.Child.PID, rec.Child.StartTime)
		cancel()
		if err == nil {
			f.mu.Lock()
			e.state, e.conn = fenceClosed, nil
			f.mu.Unlock()
			// The helper is gone, and the shed's gate credentials'
			// values with it (plan 045 G10), as at a teardown.
			if f.gateGone != nil {
				f.gateGone(name, rec.CreatedAt)
			}
			f.logf("ERROR: vz-net: shed %s's network helper is gone; its network is closed until the shed restarts", name)
			return
		}
	}

	if ctx.Err() != nil {
		// The server is stopping: what it cannot verify now is the next
		// server's to adopt (as watchConn leaves a dropped connection);
		// nothing of the shed is stopped by a server's stop.
		if conn != nil {
			f.mu.Lock()
			e.conn = conn
			f.mu.Unlock()
		}
		f.logf("vz-net: shed %s: the server is stopping during its network helper's adoption; the helper and the VM are left to the next server", name)
		return
	}
	switch {
	case replaceFailed:
		f.logf("ERROR: vz-net: shed %s's network helper runs a stack child of build %q that could not be replaced: the shed is stopped", name, childBuild)
	case stuck:
		f.logf("ERROR: vz-net: shed %s's network helper started no stack child of this build that applied the current state within %s (%s): the shed is stopped", name, f.launchTimeout, f.childErrorOf(e))
	case aerr != nil:
		f.logf("ERROR: vz-net: shed %s's network helper cannot be verified (%v): the shed is stopped", name, aerr)
	case !vfkitAlive:
		f.logf("vz-net: shed %s's VM is gone: its network helper is stopped", name)
	default:
		f.logf("ERROR: vz-net: shed %s's network helper does not serve the shed's running VM: both are stopped", name)
	}
	if conn != nil {
		f.mu.Lock()
		e.conn = conn
		f.mu.Unlock()
	}
	f.mu.Lock()
	e.tearing = true
	f.mu.Unlock()
	if err := f.teardownEntry(ctx, key, e, true); err != nil {
		f.keep(e, err)
		return
	}
	f.forget(key, e)
	if ourVM && f.markStopped != nil {
		f.markStopped(name, rec.CreatedAt, rec.Vfkit.PID)
	}
}

// watchConn follows one verified connection: when it drops (the holder
// exited or closed it) the helper is adopted again; a failed re-adoption
// stops the shed, or reports P2.
func (f *fence) watchConn(key string, e *fenceEntry, conn fenceConn) {
	ctx := f.background()
	select {
	case <-conn.Dead():
	case <-ctx.Done():
		return
	}
	if ctx.Err() != nil {
		// The server is shutting down: its connections end with it, and
		// the next server adopts the helpers.
		return
	}
	f.mu.Lock()
	if f.entries[key] != e || e.conn != conn || e.tearing || e.state != fenceLive {
		f.mu.Unlock()
		return
	}
	e.state, e.conn = fenceAdopting, nil
	name := e.rec.Name
	f.mu.Unlock()
	f.logf("vz-net: shed %s: the connection to its network helper ended (%v); adopting it again", name, conn.Err())
	unlock := f.lock(name)
	defer unlock()
	f.mu.Lock()
	still := f.entries[key] == e && e.state == fenceAdopting
	f.mu.Unlock()
	if still {
		f.adoptOne(ctx, key, e)
	}
}

// ensureLoop starts the watch's loop when an entry exists and none runs.
func (f *fence) ensureLoop() {
	f.mu.Lock()
	if f.loopRunning || f.idleLocked() {
		f.mu.Unlock()
		return
	}
	f.loopRunning = true
	f.mu.Unlock()
	go f.loop()
}

// ownRecord: r names this server's socket and instance directories.
func (f *fence) ownRecord(r *fenceRecord) bool {
	return r.SocketDir == fenceSocketDir(f.cfg.SocketDir, r.key()) && r.InstanceDir == f.cfg.InstanceDir
}

// foreignRecord is why a record naming other directories blocks its shed.
func foreignRecord(r *fenceRecord) string {
	return fmt.Sprintf("it names other directories (%s, %s) than this server's", r.SocketDir, r.InstanceDir)
}

// idleLocked: nothing for the watch (no launch, and no record it cannot
// read). f.mu is held.
func (f *fence) idleLocked() bool {
	return len(f.entries) == 0 && len(f.unreadable) == 0 && f.listErr == ""
}

// loop is the watch: it retries kept teardowns under the shed's lifecycle
// lock and reads the resolvers every resolverEvery, pushing them only when
// they changed. It ends when no restricted launch is left.
func (f *fence) loop() {
	ctx := f.background()
	retry := time.NewTicker(f.retryEvery)
	defer retry.Stop()
	resolvers := time.NewTicker(f.resolverEvery)
	defer resolvers.Stop()
	for {
		select {
		case <-ctx.Done():
			f.mu.Lock()
			f.loopRunning = false
			f.mu.Unlock()
			return
		case <-retry.C:
			f.retry(ctx)
		case <-resolvers.C:
			f.refreshResolvers(ctx)
		}
		f.mu.Lock()
		if f.idleLocked() {
			f.loopRunning = false
			f.mu.Unlock()
			return
		}
		f.mu.Unlock()
	}
}

// retry retries each kept teardown, and each push the resolvers' change
// could not make, under the shed's lifecycle lock (never waited for: one
// held by a lifecycle change is retried on the next tick).
func (f *fence) retry(ctx context.Context) {
	// Records that could not be read are read again: one that now reads is
	// adopted, one that is gone no longer blocks its shed.
	f.mu.Lock()
	rescan := len(f.unreadable) > 0 || f.listErr != ""
	f.mu.Unlock()
	if rescan {
		f.scan(ctx, false)
	}
	type item struct {
		key  string
		name string
		e    *fenceEntry
		push bool
	}
	var items []item
	var live []*fenceEntry
	f.mu.Lock()
	for k, e := range f.entries {
		switch {
		case e.state == fenceKept:
			items = append(items, item{k, e.rec.Name, e, false})
		case e.state == fenceLive && e.pushPending:
			items = append(items, item{k, e.rec.Name, e, true})
		case e.state == fenceLive && e.awaitApply:
			// Only a generation stored but not yet applied is read. A
			// status read of every live helper each pass would time out
			// on a helper that is stalled (frozen with its VM: a host
			// under load, a simulated sleep), drop its connection, and
			// the re-adoption that follows would stop its shed.
			live = append(live, e)
		}
	}
	f.mu.Unlock()
	for _, e := range live {
		f.refreshApply(ctx, e)
	}
	for _, it := range items {
		unlock, ok := f.tryLock(it.name)
		if !ok {
			continue
		}
		func() {
			defer unlock()
			f.mu.Lock()
			still := f.entries[it.key] == it.e
			rec := it.e.rec
			f.mu.Unlock()
			if !still {
				return
			}
			if it.push {
				f.pushTo(ctx, it.e)
				return
			}
			f.mu.Lock()
			it.e.tearing = true
			f.mu.Unlock()
			if err := f.teardownEntry(ctx, it.key, it.e, false); err != nil {
				f.mu.Lock()
				it.e.tearing, it.e.why = false, err.Error()
				f.mu.Unlock()
				return
			}
			f.forget(it.key, it.e)
			f.logf("vz-net: shed %s: the kept teardown is now verified", it.name)
			// A stop (or an adoption's stop) that left the shed recorded
			// running on this VM records it stopped now; a replacement, a
			// restart or a shed already stopped is left alone.
			if rec.Vfkit != nil && f.markStopped != nil {
				f.markStopped(it.name, rec.CreatedAt, rec.Vfkit.PID)
			}
		}()
	}
}

// refreshApply reads the holder's status, over the entry's own
// authenticated connection, for a generation it stored but had not
// applied: once the status shows that generation applied, the reporters
// answer from it (forwarding when it is active, closed with the holder's
// reason when it is not). A status of another connection or generation
// changes nothing. Only such an entry is read (see retry): a live, applied
// helper is never polled, so a stalled one keeps its connection.
func (f *fence) refreshApply(ctx context.Context, e *fenceEntry) {
	f.mu.Lock()
	conn, gen := e.conn, e.gen
	f.mu.Unlock()
	if conn == nil || connDead(conn) {
		return
	}
	sctx, cancel := context.WithTimeout(ctx, f.verifyTimeout)
	st, err := conn.Status(sctx)
	cancel()
	if err != nil {
		return
	}
	f.mu.Lock()
	defer f.mu.Unlock()
	if e.conn != conn || e.gen != gen || !e.awaitApply || e.state != fenceLive {
		return
	}
	if st.AppliedGeneration != gen {
		// Stored, not applied: the holder's reason (its child's error, or
		// none running) is what status shows.
		f.followStatusLocked(e, st)
		return
	}
	e.apply = appliedFromStatus(gen, st)
	e.awaitApply = false
	f.heldAppliedLocked(e, st)
}

// heldAppliedLocked reports a stored state that carried values (keepShed)
// once the holder's status shows it applied (reportApplied, the names
// from the status). f.mu is held; the report only records them (and may
// start a request in the background).
func (f *fence) heldAppliedLocked(e *fenceEntry, st *helper.Status) {
	if e.keepShed == nil || st.AppliedGeneration != e.keepGen {
		return
	}
	sh, g := e.keepShed, e.keepGate
	e.keepShed, e.keepGate = nil, nil
	f.reportApplied(sh, g, st.Credentials, st.PolicyActive)
}

// appliedFromStatus is the answer for gen, which st shows applied: active
// or not, and when not, the holder's reason (a child that applied it
// closed), so a refusal keeps its cause.
func appliedFromStatus(gen uint64, st *helper.Status) *helper.ApplyResult {
	r := &helper.ApplyResult{Generation: gen, PolicyActive: st.PolicyActive}
	if !st.PolicyActive {
		r.Error = st.ChildError
	}
	return r
}

// followStatusLocked has e's reports follow the holder's status st (read
// over e's connection) for the current generation: from it when a child
// applied it; when none has and none forwards (a replacement that did not
// start), closed with the holder's reason, read again by the watch until
// the holder's restarted child applies it. A status of another stored
// generation, or one still forwarding on an earlier generation, changes
// nothing. f.mu is held.
func (f *fence) followStatusLocked(e *fenceEntry, st *helper.Status) {
	if st.StoredGeneration != e.gen {
		return
	}
	switch {
	case st.AppliedGeneration == e.gen:
		e.apply, e.awaitApply = appliedFromStatus(e.gen, st), false
		f.heldAppliedLocked(e, st)
	case !st.PolicyActive:
		why := st.ChildError
		if why == "" {
			why = "no stack child has applied the current state"
		}
		e.apply, e.awaitApply = &helper.ApplyResult{Generation: e.gen, Error: why}, true
	}
}

// refreshResolvers reads macOS's resolvers (unless network.gate.resolvers
// is set) and pushes them to every live helper when they changed. A failed
// read keeps the last list.
func (f *fence) refreshResolvers(ctx context.Context) {
	if len(f.server().GateResolvers()) > 0 {
		return
	}
	ups, err := f.readUpstreams(ctx)
	if err != nil {
		return
	}
	type item struct {
		name string
		e    *fenceEntry
	}
	f.mu.Lock()
	changed := !f.upstreamsRead || !slices.Equal(ups, f.upstreams)
	f.upstreams, f.upstreamsRead = ups, true
	var live []item
	if changed {
		// A launch under way carries the old revision; started() has it
		// pushed the new list.
		f.upRev++
		for _, e := range f.entries {
			if e.state == fenceLive {
				live = append(live, item{e.rec.Name, e})
			}
		}
	}
	f.mu.Unlock()
	if !changed {
		return
	}
	f.logf("vz-net: macOS's resolvers are now %v", ups)
	for _, it := range live {
		unlock, ok := f.tryLock(it.name)
		if !ok {
			f.mu.Lock()
			it.e.pushPending = true
			f.mu.Unlock()
			continue
		}
		f.pushTo(ctx, it.e)
		unlock()
	}
}

// pushTo pushes a live entry's current state.
func (f *fence) pushTo(ctx context.Context, e *fenceEntry) {
	f.mu.Lock()
	rec, live := e.rec, e.state == fenceLive
	f.mu.Unlock()
	if !live {
		return
	}
	info, err := f.shedInfo(rec.Name)
	switch {
	case errors.Is(err, errFenceNoShed):
		return // deleted: its teardown follows
	case err != nil:
		// Not read now (a transient failure): the push stays pending, and
		// the watch makes it once the metadata reads.
		f.mu.Lock()
		was := e.pushPending
		e.pushPending = true
		f.mu.Unlock()
		if !was {
			f.logf("Warning: vz-net: shed %s: its metadata cannot be read (%v); its new state is pushed once it can be", rec.Name, err)
		}
		return
	case !info.Shed.CreatedAt.Equal(rec.CreatedAt):
		return // another incarnation of the name: never pushed this one's state
	}
	pctx, cancel := context.WithTimeout(ctx, f.adoptTimeout)
	defer cancel()
	if err := f.pushState(pctx, e, info.Shed); err != nil {
		f.logf("ERROR: vz-net: shed %s: the new state did not apply: %v", rec.Name, err)
	}
}

// ---------------------------------------------------------------------------
// Reports (P2, V17)
// ---------------------------------------------------------------------------

// unverified reports whether a restricted shed's forwarding cannot be shown
// stopped or verified (P2): its status is then error, with the fixed reason.
// A running restricted shed with no verified helper, a teardown kept, or an
// adoption under way are all P2; a start under way is not (the shed is
// stopped until it ends).
func (f *fence) unverified(name string, createdAt time.Time, running bool) bool {
	if f == nil {
		return running
	}
	f.mu.Lock()
	defer f.mu.Unlock()
	key := fenceKey(name, createdAt)
	e := f.entries[key]
	if e == nil {
		// A record that cannot be read leaves the shed unverified,
		// stopped or not.
		return running || f.blockedLocked(key) != ""
	}
	switch e.state {
	case fenceLaunching, fenceClosed:
		return false
	case fenceLive:
		// A teardown under way (under the lifecycle lock) is answered by
		// its result: verified and forgotten, or kept.
		return !e.tearing && (connDead(e.conn) || e.stale)
	}
	return true
}

// fenceShedState is FenceReporter's for a running restricted shed: open
// only while its helper is verified and its child applied the newest state
// (policy_active); closed (tap_down) only while forwarding is known stopped
// (the holder's authenticated answer, or the holder and its child verified
// gone). Anything else is not reported here: the shed's status is P2's
// error, never closed.
func (f *fence) fenceShedState(sh *config.Shed) (state, reason string, ok bool) {
	if f == nil || sh == nil || sh.Status != config.StatusRunning || !restrictedMode(sh.NetworkProfile) {
		return "", "", false
	}
	f.mu.Lock()
	defer f.mu.Unlock()
	e := f.entries[fenceKey(sh.Name, sh.CreatedAt)]
	if e == nil {
		return "", "", false
	}
	switch e.state {
	case fenceClosed:
		return config.FenceStateClosed, config.FenceReasonTAPDown, true
	case fenceLive:
		if connDead(e.conn) || e.apply == nil || e.apply.Generation != e.gen {
			return "", "", false
		}
		if e.apply.PolicyActive {
			return config.FenceStateOpen, "", true
		}
		return config.FenceStateClosed, config.FenceReasonTAPDown, true
	}
	return "", "", false
}

// gateShedState is GateReporter's for a running gated shed.
func (f *fence) gateShedState(sh *config.Shed) (state, reason string, ok bool) {
	if f == nil || sh == nil || sh.Status != config.StatusRunning || sh.NetworkProfile != config.NetworkProfileGated {
		return "", "", false
	}
	f.mu.Lock()
	defer f.mu.Unlock()
	e := f.entries[fenceKey(sh.Name, sh.CreatedAt)]
	if e == nil {
		return "", "", false
	}
	switch e.state {
	case fenceClosed:
		return config.GateStateDown, "the shed's network helper is gone; its network is closed until it restarts", true
	case fenceLive:
		if connDead(e.conn) {
			return "", "", false
		}
		switch {
		case e.policyErr != "":
			return config.GateStateRefused, e.policyErr, true
		case e.awaitApply:
			why := "the network helper stored the server's current state and has not applied it yet"
			if e.apply != nil && e.apply.Error != "" {
				why += ": " + e.apply.Error
			}
			return config.GateStateDown, why, true
		case e.apply != nil && e.apply.Error != "":
			return config.GateStateRefused, e.apply.Error, true
		case e.apply != nil && e.apply.PolicyActive && e.apply.Generation == e.gen:
			return config.GateStateLoaded, "", true
		}
		return config.GateStateDown, "the network helper has not applied the server's current state", true
	}
	return "", "", false
}
