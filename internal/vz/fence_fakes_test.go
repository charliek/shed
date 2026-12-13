package vz

// Fakes for the VZ fence's seams (fence.go): processes, the helper API,
// signals and scutil. Portable: the fence's tests run on Linux.

import (
	"context"
	"errors"
	"fmt"
	"net"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"testing"
	"time"

	"github.com/charliek/shed/internal/config"
	"github.com/charliek/shed/internal/gate/control"
	"github.com/charliek/shed/internal/lockmap"
	"github.com/charliek/shed/internal/netrules"
	"github.com/charliek/shed/internal/vznet/helper"
)

// fakeProc is one process of fakeProcs.
type fakeProc struct {
	start uint64
	args  []string
	dead  bool
	exit  chan struct{}
	// diesWith: this process exits when that pid does (a holder with its
	// vfkit, a child with its holder).
	diesWith []int
	// parent is its parent pid (1 once its parent exits, as launchd
	// adopts it); stopped: SIGSTOPped (frozen).
	parent  int
	stopped bool
	// restarts: a holder that starts a new stack child when one is
	// killed while it runs (not stopped); restarted records each.
	restarts  bool
	restarted []int
}

// fakeProcs is the process table.
type fakeProcs struct {
	mu    sync.Mutex
	procs map[int]*fakeProc
	next  int
	// fallback answers for a pid the fake does not hold (a real process
	// a darwin test spawned); nil: no such process.
	fallback helper.Procs
	// startErr: the pid's start time cannot be read (unverifiable).
	startErr map[int]error
	// onArgs runs after each Args answers, without the table's lock (a
	// process that exits right after its argv was read).
	onArgs func(pid int)
	// tableErr: the process table cannot be read (Children).
	tableErr error
}

func newFakeProcs() *fakeProcs { return &fakeProcs{procs: map[int]*fakeProc{}, next: 1000} }

// spawn adds a running process and returns its pid.
func (p *fakeProcs) spawn(args ...string) int {
	p.mu.Lock()
	defer p.mu.Unlock()
	p.next++
	p.procs[p.next] = &fakeProc{start: uint64(p.next) * 7, args: args, exit: make(chan struct{})}
	return p.next
}

// spawnChild adds a running process whose parent is parent.
func (p *fakeProcs) spawnChild(parent int, args ...string) int {
	pid := p.spawn(args...)
	p.mu.Lock()
	p.procs[pid].parent = parent
	p.mu.Unlock()
	return pid
}

// Children is the process table's (helper.ProcTable): the live processes
// whose parent is ppid.
func (p *fakeProcs) Children(ppid int) ([]int, error) {
	p.mu.Lock()
	defer p.mu.Unlock()
	if p.tableErr != nil {
		return nil, p.tableErr
	}
	var out []int
	for pid, pr := range p.procs {
		if pr.parent == ppid && !pr.dead {
			out = append(out, pid)
		}
	}
	slices.Sort(out)
	return out, nil
}

func (p *fakeProcs) Parent(pid int) (int, error) {
	p.mu.Lock()
	defer p.mu.Unlock()
	pr, ok := p.procs[pid]
	if !ok || pr.dead {
		return 0, helper.ErrNoProcess
	}
	return pr.parent, nil
}

// frozen: pid is SIGSTOPped.
func (p *fakeProcs) frozen(pid int) bool {
	p.mu.Lock()
	defer p.mu.Unlock()
	pr, ok := p.procs[pid]
	return ok && !pr.dead && pr.stopped
}

func (p *fakeProcs) start(pid int) uint64 {
	p.mu.Lock()
	defer p.mu.Unlock()
	return p.procs[pid].start
}

// link makes pid exit when other does.
func (p *fakeProcs) link(pid, other int) {
	p.mu.Lock()
	defer p.mu.Unlock()
	p.procs[pid].diesWith = append(p.procs[pid].diesWith, other)
}

func (p *fakeProcs) kill(pid int) {
	p.mu.Lock()
	defer p.mu.Unlock()
	p.killLocked(pid)
}

func (p *fakeProcs) killLocked(pid int) {
	pr, ok := p.procs[pid]
	if !ok || pr.dead {
		return
	}
	pr.dead = true
	close(pr.exit)
	for _, o := range p.procs {
		if o.parent == pid {
			o.parent = 1
		}
	}
	if h := p.procs[pr.parent]; h != nil && h.restarts && !h.dead && !h.stopped {
		p.next++
		p.procs[p.next] = &fakeProc{start: uint64(p.next) * 7, args: slices.Clone(pr.args), exit: make(chan struct{}), parent: pr.parent}
		h.restarted = append(h.restarted, p.next)
	}
	for other, o := range p.procs {
		for _, w := range o.diesWith {
			if w == pid {
				p.killLocked(other)
			}
		}
	}
}

func (p *fakeProcs) alive(pid int) bool {
	p.mu.Lock()
	defer p.mu.Unlock()
	pr, ok := p.procs[pid]
	return ok && !pr.dead
}

func (p *fakeProcs) StartTime(pid int) (uint64, error) {
	p.mu.Lock()
	defer p.mu.Unlock()
	if err := p.startErr[pid]; err != nil {
		return 0, err
	}
	pr, ok := p.procs[pid]
	if !ok && p.fallback != nil {
		return p.fallback.StartTime(pid)
	}
	if !ok || pr.dead {
		return 0, helper.ErrNoProcess
	}
	return pr.start, nil
}

func (p *fakeProcs) Args(pid int) ([]string, error) {
	p.mu.Lock()
	hook := p.onArgs
	p.mu.Unlock()
	if hook != nil {
		defer hook(pid)
	}
	return p.args(pid)
}

func (p *fakeProcs) args(pid int) ([]string, error) {
	p.mu.Lock()
	defer p.mu.Unlock()
	pr, ok := p.procs[pid]
	if !ok && p.fallback != nil {
		return p.fallback.Args(pid)
	}
	if !ok || pr.dead {
		return nil, helper.ErrNoProcess
	}
	return append([]string(nil), pr.args...), nil
}

func (p *fakeProcs) PeerOf(net.Conn) (helper.Peer, error) {
	return helper.Peer{}, errors.New("fake: no peers")
}

func (p *fakeProcs) WatchExit(pid int, start uint64) (<-chan struct{}, func(), error) {
	p.mu.Lock()
	defer p.mu.Unlock()
	pr, ok := p.procs[pid]
	if !ok && p.fallback != nil {
		return p.fallback.WatchExit(pid, start)
	}
	if !ok || pr.dead || pr.start != start {
		c := make(chan struct{})
		close(c)
		return c, func() {}, nil
	}
	return pr.exit, func() {}, nil
}

// fakeConn is one connection to a fake helper.
type fakeConn struct {
	procs *fakeProcs
	id    helper.Identity
	child int
	vfkit *helper.VfkitIdentity
	build string
	// stored and applied are the holder's generations: a state answered
	// no_child or not_applied is stored, not applied.
	stored  uint64
	applied uint64

	mu     sync.Mutex
	states []helper.ShedState
	// held are the gate credentials' names the child holds a value for.
	held        []string
	setStateErr error
	// refuse: when it answers an error for a state, SetShedState refuses
	// that state with it, unstored (as a holder whose parser refuses it).
	refuse func(helper.ShedState) error
	// inactive: the child applies without forwarding (never
	// policy_active).
	inactive bool
	// hangState: SetShedState blocks until its context ends.
	hangState bool
	// hangStatus: Status blocks until its context ends, then the
	// connection ends (as a timed-out call on the real client does).
	hangStatus bool
	// statusErr: Status fails with it at once (the connection stays up).
	statusErr error
	// deadAfterStatus: the connection ends right after a status answer.
	deadAfterStatus bool
	statusCalls     atomic.Int32
	// onSet runs at each SetShedState, before it answers.
	onSet       func()
	setVfkitErr error
	stopErr     error
	// stopNoKill: Stop answers without the holder exiting.
	stopNoKill bool
	// stopLost: the stop's answer is lost while the holder exits (as
	// helper.Client.Stop when the holder ends with its vfkit first): Stop
	// verifies the holder gone, closes the connection and returns it.
	stopLost error
	replaced []string
	// onReplace runs at each ReplaceChild, under the connection's lock,
	// before it answers.
	onReplace func()
	// replaceErr: ReplaceChild refuses with it, after retiring the old
	// child when replaceRetires (no child runs then, as after a
	// replacement that did not start; onReplace runs then too), else
	// before (the old one runs on).
	replaceErr     error
	replaceRetires bool
	// childErr is the status's child_error.
	childErr  string
	stops     int
	dead      chan struct{}
	closeOnce sync.Once
}

func (c *fakeConn) Identity() helper.Identity { return c.id }

// frozen: the holder is SIGSTOPped, so it answers nothing.
func (c *fakeConn) frozen() bool { return c.procs != nil && c.procs.frozen(c.id.PID) }

func (c *fakeConn) SetShedState(ctx context.Context, st helper.ShedState) (*helper.ApplyResult, error) {
	c.mu.Lock()
	hang, err, inactive, onSet := c.hangState || c.frozen(), c.setStateErr, c.inactive, c.onSet
	if c.refuse != nil && err == nil {
		err = c.refuse(st)
	}
	c.mu.Unlock()
	if onSet != nil {
		onSet()
	}
	if hang {
		<-ctx.Done()
		return nil, ctx.Err()
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	c.states = append(c.states, st)
	if err != nil {
		if code := helper.Code(err); (code == helper.CodeNoChild || code == helper.CodeNotApplied) && st.Generation > c.stored {
			c.stored = st.Generation
		}
		return nil, err
	}
	if st.Generation <= c.stored {
		return nil, &control.Error{Code: control.CodeStaleGeneration, Message: "stale"}
	}
	c.stored, c.applied = st.Generation, st.Generation
	// The gate credentials the child holds: a list's names; "keep" merges
	// what the holder stored (plan 045 P2); none: none.
	switch {
	case st.Credentials == nil:
		c.held = nil
	case !st.Credentials.Keep:
		c.held = nil
		for _, v := range st.Credentials.Values {
			c.held = append(c.held, v.Name)
		}
	}
	return &helper.ApplyResult{Generation: st.Generation, PolicyActive: !inactive, Credentials: slices.Clone(c.held)}, nil
}

func (c *fakeConn) SetVfkit(_ context.Context, v helper.VfkitIdentity) (*helper.Status, error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.setVfkitErr != nil {
		return nil, c.setVfkitErr
	}
	c.vfkit = &v
	if c.procs != nil {
		c.procs.link(c.id.PID, v.PID)
	}
	return c.statusLocked(), nil
}

func (c *fakeConn) statusLocked() *helper.Status {
	s := &helper.Status{HolderPID: c.id.PID, HolderStart: c.id.StartTime, ChildBuild: c.build, StoredGeneration: c.stored, AppliedGeneration: c.applied, PolicyActive: !c.inactive && c.stored > 0 && c.applied == c.stored,
		Credentials: slices.Clone(c.held)}
	if c.child > 0 {
		s.ChildPID, s.ChildStart = c.child, c.procs.start(c.child)
	}
	if c.vfkit != nil {
		v := *c.vfkit
		s.Vfkit = &v
	}
	s.ChildError = c.childErr
	return s
}

func (c *fakeConn) Status(ctx context.Context) (*helper.Status, error) {
	c.statusCalls.Add(1)
	c.mu.Lock()
	hang, serr := c.hangStatus || c.frozen(), c.statusErr
	c.mu.Unlock()
	if serr != nil {
		return nil, serr
	}
	if hang {
		<-ctx.Done()
		c.Close()
		return nil, ctx.Err()
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.deadAfterStatus {
		defer c.Close()
	}
	return c.statusLocked(), nil
}

func (c *fakeConn) ReplaceChild(_ context.Context, path string) (*helper.Status, error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.replaced = append(c.replaced, path)
	if c.replaceErr != nil {
		if c.replaceRetires {
			if c.procs != nil && c.child > 0 {
				c.procs.kill(c.child)
			}
			c.child, c.applied = 0, 0
			if c.onReplace != nil {
				c.onReplace()
			}
		}
		return nil, c.replaceErr
	}
	if c.procs != nil && c.child > 0 {
		c.procs.kill(c.child)
		c.child = c.procs.spawnChild(c.id.PID, "shed-server", "vz-net", "stack")
		c.procs.link(c.child, c.id.PID)
	}
	c.build = "this-build"
	c.applied = c.stored // the new child applies the stored state
	if c.onReplace != nil {
		c.onReplace()
	}
	return c.statusLocked(), nil
}

func (c *fakeConn) Stop(ctx context.Context) error {
	c.mu.Lock()
	c.stops++
	err, noKill, lost := c.stopErr, c.stopNoKill, c.stopLost
	c.mu.Unlock()
	if err != nil {
		return err
	}
	if c.frozen() {
		<-ctx.Done()
		return ctx.Err()
	}
	if !noKill && c.procs != nil {
		c.procs.kill(c.id.PID)
	}
	if err := helper.WaitGone(ctx, c.procs, c.id.PID, c.id.StartTime); err != nil {
		return err
	}
	c.Close()
	return lost
}

func (c *fakeConn) Dead() <-chan struct{} { return c.dead }
func (c *fakeConn) Err() error            { return errors.New("fake: closed") }
func (c *fakeConn) Close()                { c.closeOnce.Do(func() { close(c.dead) }) }

func (c *fakeConn) sent() []helper.ShedState {
	c.mu.Lock()
	defer c.mu.Unlock()
	return append([]helper.ShedState(nil), c.states...)
}

// fakeHelpers launches and adopts fake holders.
type fakeHelpers struct {
	procs   *fakeProcs
	launchN atomic.Int32
	adoptN  atomic.Int32

	mu sync.Mutex
	// launchErr fails Launch; hangLaunch blocks it until its context ends
	// (bound never comes).
	launchErr  error
	hangLaunch bool
	// prepare adjusts each new connection.
	prepare func(*fakeConn)
	// adopt answers Adopt (nil: the holder's live connection by pid).
	adopt func(ctx context.Context, id helper.Identity) (fenceConn, error)
	conns map[int]*fakeConn
	// options are the launches' options.
	options []helper.LaunchOptions
	// childBuild is a new child's build.
	childBuild string
}

func newFakeHelpers(p *fakeProcs) *fakeHelpers {
	return &fakeHelpers{procs: p, conns: map[int]*fakeConn{}, childBuild: "this-build"}
}

func (h *fakeHelpers) Launch(ctx context.Context, o helper.LaunchOptions) (fenceConn, func(), error) {
	h.launchN.Add(1)
	h.mu.Lock()
	h.options = append(h.options, o)
	err, hang, prep := h.launchErr, h.hangLaunch, h.prepare
	h.mu.Unlock()
	if hang {
		<-ctx.Done()
		return nil, nil, fmt.Errorf("vz-net helper: not bound: %w", ctx.Err())
	}
	if err != nil {
		return nil, nil, err
	}
	if err := os.MkdirAll(o.SocketDir, 0o700); err != nil {
		return nil, nil, err
	}
	if err := os.WriteFile(filepath.Join(o.SocketDir, helper.NICSocketName), nil, 0o600); err != nil {
		return nil, nil, err
	}
	argv := helper.HolderArgv(o.Executable, &o)
	pid := h.procs.spawn(argv...)
	child := h.procs.spawnChild(pid, "shed-server", "vz-net", "stack")
	h.procs.link(child, pid)
	c := h.newConn(pid, child, o, argv)
	if prep != nil {
		prep(c)
	}
	return c, func() { h.procs.kill(pid) }, nil
}

func (h *fakeHelpers) newConn(pid, child int, o helper.LaunchOptions, argv []string) *fakeConn {
	c := &fakeConn{
		procs: h.procs, child: child, build: h.childBuild, dead: make(chan struct{}),
		id: helper.Identity{SocketDir: o.SocketDir, Credential: o.Credential, PID: pid, StartTime: h.procs.start(pid), Argv: argv},
	}
	h.mu.Lock()
	h.conns[pid] = c
	h.mu.Unlock()
	return c
}

func (h *fakeHelpers) Adopt(ctx context.Context, id helper.Identity) (fenceConn, error) {
	h.adoptN.Add(1)
	h.mu.Lock()
	adopt := h.adopt
	h.mu.Unlock()
	if adopt != nil {
		return adopt(ctx, id)
	}
	return h.adoptLive(id)
}

// adoptLive is a holder's verification: alive by pid and start time, then
// a new connection to it.
func (h *fakeHelpers) adoptLive(id helper.Identity) (fenceConn, error) {
	alive, err := helper.Alive(h.procs, id.PID, id.StartTime)
	if err != nil {
		return nil, err
	}
	if !alive {
		return nil, fmt.Errorf("vz-net helper: %w", helper.ErrNoProcess)
	}
	h.mu.Lock()
	old := h.conns[id.PID]
	h.mu.Unlock()
	if old == nil {
		return nil, helper.ErrIdentity
	}
	old.mu.Lock()
	c := &fakeConn{procs: h.procs, id: old.id, child: old.child, vfkit: old.vfkit, build: old.build, stored: old.stored, applied: old.applied, inactive: old.inactive, dead: make(chan struct{})}
	old.mu.Unlock()
	h.mu.Lock()
	h.conns[id.PID] = c
	h.mu.Unlock()
	return c, nil
}

// setAdopt sets Adopt's answer.
func (h *fakeHelpers) setAdopt(fn func(ctx context.Context, id helper.Identity) (fenceConn, error)) {
	h.mu.Lock()
	defer h.mu.Unlock()
	h.adopt = fn
}

// die ends this server: its background work stops, then its connections
// to the holders end (as the process's exit closes them).
func (e *fenceEnv) die() {
	e.cancel()
	e.helpers.mu.Lock()
	conns := make([]*fakeConn, 0, len(e.helpers.conns))
	for _, c := range e.helpers.conns {
		conns = append(conns, c)
	}
	e.helpers.mu.Unlock()
	for _, c := range conns {
		c.Close()
	}
}

func (h *fakeHelpers) conn(pid int) *fakeConn {
	h.mu.Lock()
	defer h.mu.Unlock()
	return h.conns[pid]
}

// fenceEnv is a fence over fakes, with temporary directories.
type fenceEnv struct {
	t       *testing.T
	f       *fence
	procs   *fakeProcs
	helpers *fakeHelpers
	ctx     context.Context
	cancel  context.CancelFunc

	mu        sync.Mutex
	sheds     map[string]*fenceShed
	signals   []string
	logs      []string
	stopped   []string
	scutilN   atomic.Int32
	scutil    string
	scutilErr error
	locks     *lockmap.NamedMutexMap
}

// newFenceEnv builds a fence whose seams are fakes; cfg adjusts its
// server config.
func newFenceEnv(t *testing.T, srv *config.ServerConfig) *fenceEnv {
	t.Helper()
	root := t.TempDir()
	return newFenceEnvAt(t, root, srv, newFakeProcs(), nil)
}

func newFenceEnvAt(t *testing.T, root string, srv *config.ServerConfig, procs *fakeProcs, helpers *fakeHelpers) *fenceEnv {
	t.Helper()
	ctx, cancel := context.WithCancel(context.Background())
	t.Cleanup(cancel)
	if helpers == nil {
		helpers = newFakeHelpers(procs)
	}
	e := &fenceEnv{t: t, procs: procs, helpers: helpers, ctx: ctx, cancel: cancel, sheds: map[string]*fenceShed{}, locks: &lockmap.NamedMutexMap{},
		scutil: "DNS configuration\n\nresolver #1\n  nameserver[0] : 192.0.2.53\n"}
	f := newFence(fenceConfig{
		RecordsDir:  filepath.Join(root, "state", fenceRecordsDirName),
		SocketDir:   rootSocketDir(t, root),
		InstanceDir: filepath.Join(root, "instances"),
		VsockPorts:  []uint32{1024, 1025, 1026},
		Executable:  "/opt/shed/bin/shed-server",
		Build:       "this-build",
		Server:      srv,
		Rules:       netrules.Static(srv),
		StopTimeout: 50 * time.Millisecond,
	})
	f.inBuild = true
	f.helpers = helpers
	f.procs = procs
	f.table = procs
	f.signal = func(pid int, sig syscall.Signal) error {
		e.mu.Lock()
		e.signals = append(e.signals, fmt.Sprintf("%d:%s", pid, sig))
		e.mu.Unlock()
		if !procs.alive(pid) {
			return syscall.ESRCH
		}
		if sig == syscall.SIGSTOP || sig == syscall.SIGCONT {
			procs.mu.Lock()
			procs.procs[pid].stopped = sig == syscall.SIGSTOP
			procs.mu.Unlock()
			return nil
		}
		procs.kill(pid)
		// A holder's signal ends its connection, as its exit closes the
		// real one. (A holder that exits with its vfkit keeps the fake's:
		// the teardown tests read a stop answered by such a holder.)
		if c := helpers.conn(pid); c != nil {
			c.Close()
		}
		return nil
	}
	f.scutil = func(context.Context) (string, error) {
		e.scutilN.Add(1)
		e.mu.Lock()
		defer e.mu.Unlock()
		return e.scutil, e.scutilErr
	}
	f.shedInfo = func(name string) (*fenceShed, error) {
		e.mu.Lock()
		defer e.mu.Unlock()
		sh, ok := e.sheds[name]
		if !ok {
			return nil, errFenceNoShed
		}
		cp := *sh
		s := *sh.Shed
		cp.Shed = &s
		return &cp, nil
	}
	f.markStopped = func(name string, _ time.Time, _ int) {
		e.mu.Lock()
		e.stopped = append(e.stopped, name)
		e.mu.Unlock()
	}
	f.lock = e.locks.Acquire
	f.tryLock = e.locks.TryAcquire
	f.logf = func(format string, args ...any) {
		e.mu.Lock()
		e.logs = append(e.logs, fmt.Sprintf(format, args...))
		e.mu.Unlock()
	}
	f.policyTimeout = 300 * time.Millisecond
	f.launchTimeout = 300 * time.Millisecond
	f.adoptTimeout = 300 * time.Millisecond
	f.verifyTimeout = 100 * time.Millisecond
	f.retryEvery = time.Hour
	f.resolverEvery = time.Hour
	f.bg = ctx
	if err := os.MkdirAll(f.cfg.InstanceDir, 0o700); err != nil {
		t.Fatal(err)
	}
	e.f = f
	return e
}

// addShed records a shed's metadata as the fence reads it.
func (e *fenceEnv) addShed(name, mode string, created time.Time) *fenceShed {
	e.t.Helper()
	sh := &fenceShed{
		Shed:     &config.Shed{Name: name, ID: "id-" + name, CreatedAt: created, NetworkProfile: mode, Status: config.StatusStopped},
		GuestMAC: fenceGuestMAC(name, created),
	}
	if err := os.MkdirAll(filepath.Join(e.f.cfg.InstanceDir, name), 0o700); err != nil {
		e.t.Fatal(err)
	}
	e.mu.Lock()
	e.sheds[name] = sh
	e.mu.Unlock()
	return sh
}

// setRunning records the shed running under vfkit pid.
func (e *fenceEnv) setRunning(name string, pid int) {
	e.mu.Lock()
	defer e.mu.Unlock()
	sh := e.sheds[name]
	sh.Running, sh.PID = pid > 0, pid
	if pid > 0 {
		sh.Shed.Status = config.StatusRunning
	} else {
		sh.Shed.Status = config.StatusStopped
	}
}

// startShed runs a restricted start through the fence as the darwin
// wiring does: launch, vfkit's spawn (a fake process carrying the NIC
// argument), its identity to the holder, then started.
func (e *fenceEnv) startShed(name string) (vfkit int, err error) {
	e.t.Helper()
	sh := e.sheds[name]
	unlock := e.locks.Acquire(name)
	defer unlock()
	if err := e.f.launch(e.ctx, sh); err != nil {
		return 0, err
	}
	nic := e.f.nicArg(name, sh.Shed.CreatedAt, sh.GuestMAC)
	vfkit = e.procs.spawn("vfkit", "--device", nic)
	if err := e.f.spawned(e.ctx, name, sh.Shed.CreatedAt, vfkit, nic); err != nil {
		return vfkit, err
	}
	e.f.started(name, sh.Shed.CreatedAt)
	// The start's compare of the rules' snapshot (plan 047 §3.3.8), as
	// restrictedStarted makes it.
	e.f.startedRules(e.ctx, sh.Shed)
	e.setRunning(name, vfkit)
	return vfkit, nil
}

func (e *fenceEnv) signalsTo(pid int) []string {
	e.mu.Lock()
	defer e.mu.Unlock()
	var out []string
	for _, s := range e.signals {
		if strings.HasPrefix(s, fmt.Sprintf("%d:", pid)) {
			out = append(out, s)
		}
	}
	return out
}

func (e *fenceEnv) logged(sub string) bool {
	e.mu.Lock()
	defer e.mu.Unlock()
	for _, l := range e.logs {
		if strings.Contains(l, sub) {
			return true
		}
	}
	return false
}

func (e *fenceEnv) recordPath(name string, created time.Time) string {
	return fenceRecordPath(e.f.cfg.RecordsDir, fenceKey(name, created))
}

func (e *fenceEnv) socketDir(name string, created time.Time) string {
	return fenceSocketDir(e.f.cfg.SocketDir, fenceKey(name, created))
}

// entryState is the entry's state (-1: none).
func (e *fenceEnv) entryState(name string, created time.Time) fenceState {
	e.f.mu.Lock()
	defer e.f.mu.Unlock()
	if en := e.f.entries[fenceKey(name, created)]; en != nil {
		return en.state
	}
	return -1
}

// shortTempBase is where test socket directories go: macOS's TMPDIR is
// long enough by itself to push a socket path past sun_path.
const shortTempBase = "/tmp"

// shortSocketDir is a socket_dir short enough for macOS's sockets (a
// test's t.TempDir() under the Mac's TMPDIR is not): a directory directly
// under /tmp, removed after the test.
func shortSocketDir(t *testing.T) string {
	t.Helper()
	d, err := os.MkdirTemp(shortTempBase, "f")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.RemoveAll(d) })
	return d
}

// rootSocketDir is root's short socket_dir: one per root, so a second
// server on the same directories (a restart) has the first one's.
func rootSocketDir(t *testing.T, root string) string {
	t.Helper()
	marker := filepath.Join(root, ".socket-dir")
	if b, err := os.ReadFile(marker); err == nil {
		return string(b)
	}
	d := shortSocketDir(t)
	if err := os.WriteFile(marker, []byte(d), 0o600); err != nil {
		t.Fatal(err)
	}
	return d
}

// waitFor polls cond for up to two seconds.
func waitFor(t *testing.T, what string, cond func() bool) {
	t.Helper()
	deadline := time.Now().Add(2 * time.Second)
	for !cond() {
		if time.Now().After(deadline) {
			t.Fatalf("timed out waiting for %s", what)
		}
		time.Sleep(5 * time.Millisecond)
	}
}

func exists(path string) bool {
	_, err := os.Stat(path)
	return err == nil
}
