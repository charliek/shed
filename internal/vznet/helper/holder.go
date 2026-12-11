package helper

import (
	"context"
	"encoding/hex"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io/fs"
	"log"
	"net"
	"os"
	"os/exec"
	"os/signal"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"syscall"
	"time"

	"github.com/charliek/shed/internal/gate"
	"github.com/charliek/shed/internal/gate/control"
)

// The holder's socket names in the shed's socket directory (V12).
const (
	NICSocketName = "nic.sock"
	CtlSocketName = "ctl.sock"
)

// The NIC socket's buffers (the spike: 1 MiB send, 4 MiB receive).
const (
	nicSendBuffer = 1 << 20
	nicRecvBuffer = 4 << 20
)

// Holder defaults.
const (
	// DefaultApplyTimeout is how long a child has to apply a state (and to
	// answer hello) before the holder kills it (V5).
	DefaultApplyTimeout = 2 * time.Second
	// DefaultStopGrace is how long a child told to stop has to reset its
	// guest connections and exit before it is killed.
	DefaultStopGrace = 3 * time.Second
	// DefaultBackoffMin and DefaultBackoffMax bound the wait before a dead
	// child is restarted; a child that ran stableAfter starts it again
	// from the minimum.
	DefaultBackoffMin = 100 * time.Millisecond
	DefaultBackoffMax = 5 * time.Second
	stableAfter       = time.Minute
	// DefaultHandshakeTimeout bounds a control connection's challenge.
	DefaultHandshakeTimeout = 5 * time.Second
	// credentialTimeout bounds the wait for the launch credential.
	credentialTimeout = 10 * time.Second
	// nonceMemory is how many server nonces a holder remembers.
	nonceMemory = 4096
	// writeTimeout bounds one response.
	writeTimeout = 10 * time.Second
)

// HolderConfig configures RunHolder.
type HolderConfig struct {
	// Dir is the shed's socket directory: it must exist, be a directory
	// (not a link) owned by this user with no access for anyone else, and
	// hold neither socket yet.
	Dir string
	// GuestMAC is the guest's MAC (P5), for the child's stack.
	GuestMAC string
	// AuditPath is a gated shed's audit file ("": none; isolated and none
	// write none whatever it says).
	AuditPath string
	// StartDeadline: without vfkit's identity by then, the holder exits.
	StartDeadline time.Duration
	// ChildPath is the executable the first child is started from, and
	// ChildArgs its arguments after the path ({"vz-net", "stack"}).
	ChildPath string
	ChildArgs []string
	// ChildEnv is added to the child's environment (tests).
	ChildEnv []string
	// Launch is the launch connection (fd 3): the credential, then a
	// control connection. ServerPID is the launching server's pid (the
	// holder's parent), which the launch connection's challenge names.
	Launch    net.Conn
	ServerPID int
	Procs     Procs
	Logf      func(format string, args ...any)

	ApplyTimeout     time.Duration
	StopGrace        time.Duration
	BackoffMin       time.Duration
	BackoffMax       time.Duration
	HandshakeTimeout time.Duration

	// spawn starts a child (default: exec, spawnChild).
	spawn func(h *Holder, path string) (*childProc, error)
	// reapWait bounds reap's wait after SIGKILL (default 10 s; tests).
	reapWait time.Duration
}

// Holder is one shed's holder. RunHolder makes and runs one.
type Holder struct {
	cfg     HolderConfig
	logf    func(string, ...any)
	procs   Procs
	cred    []byte
	pid     int
	start   uint64
	nicPath string
	ctlPath string
	nic     *net.UnixConn
	nicFile *os.File
	ctl     *net.UnixListener
	nonces  *nonceCache

	// opMu serialises everything that changes the child or the state:
	// set_shed_state, replace_child, set_vfkit, stop, restarts. The fields
	// below it are written under it (and under mu for status).
	opMu      sync.Mutex
	state     *ShedState
	child     *childProc
	noRestart bool
	stopping  bool
	backoff   time.Duration
	unwatch   func()
	// vfkitUntold: vfkit's identity is stored but the running child was
	// neither told its pid nor replaced (set_vfkit answered child_failed);
	// cleared once a child starts with it in its hello.
	vfkitUntold bool

	// replyMu: a stop's answer is decided and written under it, and
	// shutdown closes the connections only outside it, so the stop's
	// connection is not closed (vfkit exiting meanwhile) before the answer
	// that names the child it verified gone is written.
	replyMu sync.Mutex

	mu   sync.Mutex
	snap Status
	// snapExited is closed once the child snap names is reaped: until the
	// holder forgets it, the status names it, never forwarding.
	snapExited <-chan struct{}
	// childPath is the last executable the server gave (under mu).
	childPath string
	conns     map[net.Conn]struct{}

	done     chan struct{}
	doneOnce sync.Once
	doneWhy  string
	wake     chan struct{}
	// deadline is the absolute start deadline: vfkit's identity is taken
	// only before it, and the holder ends at it without one. Both are
	// decided under mu, so a registration and the expiry never both win.
	deadline time.Time
	// starting is set until the holder is up: the start deadline then
	// bounds the credential read and the first child's waits too.
	starting bool
}

// childProc is a running child, as the holder started it.
type childProc struct {
	pid       int
	start     uint64
	path      string
	build     string
	pipe      *pipe
	msgs      chan *pipeMsg // closed when the pipe ends
	exited    chan struct{} // closed once the child is reaped
	kill      func()
	startedAt time.Time
}

// errChildExited: the child exited while the holder waited on it.
var errChildExited = errors.New("the stack child exited")

// RunHolder runs a holder until it is told to stop, vfkit exits, it has no
// vfkit identity by its deadline, its launch connection drops before vfkit's
// identity arrives, or ctx ends. It returns why it ended (an error when it could not start).
func RunHolder(ctx context.Context, cfg HolderConfig) (string, error) {
	h, err := newHolder(cfg)
	if err != nil {
		return "", err
	}
	r := control.NewReader(cfg.Launch)
	if err := h.readCredential(r); err != nil {
		_ = cfg.Launch.Close()
		return "", err
	}
	if err := h.bind(); err != nil {
		_ = cfg.Launch.Close()
		return "", err
	}
	h.opMu.Lock()
	err = h.startChildLocked()
	if err == nil && !time.Now().Before(h.deadline) {
		// Up only after the deadline: nothing stays behind.
		if serr := h.stopChildLocked(h.child, true); serr != nil {
			h.logf("stopping the child: %v", serr)
		}
		err = fmt.Errorf("started after the start deadline (%s)", cfg.StartDeadline)
	}
	h.starting = false
	h.opMu.Unlock()
	if err != nil {
		h.release()
		_ = cfg.Launch.Close()
		return "", fmt.Errorf("the first stack child: %w", err)
	}
	h.setSnap(func(s *Status) { s.Phase = PhaseBound })
	h.logf("bound %s and %s; child %d started", h.nicPath, h.ctlPath, h.snapshot().ChildPID)

	go h.restartLoop()
	if !h.track(cfg.Launch) {
		_ = cfg.Launch.Close()
	}
	go h.serveConn(cfg.Launch, r, cfg.ServerPID, true)
	go h.acceptLoop()
	go func() {
		t := time.NewTimer(time.Until(h.deadline))
		defer t.Stop()
		select {
		case <-t.C:
			h.finishWithoutVfkit(h.deadlineWhy())
		case <-h.done:
		}
	}()
	select {
	case <-ctx.Done():
		h.finish("signalled")
	case <-h.done:
	}
	h.shutdown()
	h.logf("exiting: %s", h.doneWhy)
	return h.doneWhy, nil
}

func newHolder(cfg HolderConfig) (*Holder, error) {
	switch {
	case !filepath.IsAbs(cfg.Dir):
		return nil, errors.New("the socket directory must be an absolute path")
	case cfg.Launch == nil:
		return nil, errors.New("no launch connection")
	case cfg.StartDeadline <= 0:
		return nil, errors.New("no start deadline")
	case cfg.ChildPath == "":
		return nil, errors.New("no child executable")
	}
	if _, err := net.ParseMAC(cfg.GuestMAC); err != nil {
		return nil, fmt.Errorf("guest MAC: %w", err)
	}
	if cfg.AuditPath != "" && !filepath.IsAbs(cfg.AuditPath) {
		return nil, errors.New("the audit path must be absolute")
	}
	def := func(d *time.Duration, v time.Duration) {
		if *d <= 0 {
			*d = v
		}
	}
	def(&cfg.ApplyTimeout, DefaultApplyTimeout)
	def(&cfg.StopGrace, DefaultStopGrace)
	def(&cfg.BackoffMin, DefaultBackoffMin)
	def(&cfg.BackoffMax, DefaultBackoffMax)
	def(&cfg.HandshakeTimeout, DefaultHandshakeTimeout)
	def(&cfg.reapWait, 10*time.Second)
	if cfg.spawn == nil {
		cfg.spawn = spawnChild
	}
	h := &Holder{
		cfg:       cfg,
		logf:      cfg.Logf,
		procs:     cfg.Procs,
		pid:       os.Getpid(),
		nicPath:   filepath.Join(cfg.Dir, NICSocketName),
		ctlPath:   filepath.Join(cfg.Dir, CtlSocketName),
		nonces:    newNonceCache(nonceMemory),
		backoff:   cfg.BackoffMin,
		childPath: cfg.ChildPath,
		conns:     map[net.Conn]struct{}{},
		done:      make(chan struct{}),
		wake:      make(chan struct{}, 1),
		deadline:  time.Now().Add(cfg.StartDeadline),
		starting:  true,
	}
	if h.logf == nil {
		h.logf = log.Printf
	}
	if h.procs == nil {
		h.procs = SystemProcs()
	}
	start, err := h.procs.StartTime(h.pid)
	if err != nil {
		return nil, fmt.Errorf("the holder's own start time: %w", err)
	}
	h.start = start
	h.snap = Status{Protocol: ProtocolVersion, HolderPID: h.pid, HolderStart: start, ChildPath: cfg.ChildPath}
	return h, nil
}

// readCredential reads the launch credential, the first message.
func (h *Holder) readCredential(r *control.Reader) error {
	_ = h.cfg.Launch.SetReadDeadline(h.startupBound(credentialTimeout))
	msg, err := r.Next()
	_ = h.cfg.Launch.SetReadDeadline(time.Time{})
	if err != nil {
		return fmt.Errorf("no credential on the launch connection: %w", err)
	}
	var lc launchCredential
	if err := decodeStrict(msg, &lc); err != nil {
		return fmt.Errorf("the launch credential: %w", err)
	}
	cred, err := hex.DecodeString(lc.Credential)
	if err != nil || len(cred) != CredentialSize {
		return fmt.Errorf("the launch credential is not %d bytes of hex", CredentialSize)
	}
	h.cred = cred
	return nil
}

// bind checks the socket directory and binds both sockets.
func (h *Holder) bind() error {
	fi, err := os.Lstat(h.cfg.Dir)
	if err != nil {
		return fmt.Errorf("the socket directory: %w", err)
	}
	if !fi.IsDir() {
		return fmt.Errorf("the socket directory %s is not a directory", h.cfg.Dir)
	}
	if fi.Mode().Perm()&0o077 != 0 {
		return fmt.Errorf("the socket directory %s is open to others (%v)", h.cfg.Dir, fi.Mode().Perm())
	}
	if st, ok := fi.Sys().(*syscall.Stat_t); ok && int(st.Uid) != os.Geteuid() {
		return fmt.Errorf("the socket directory %s is not this user's", h.cfg.Dir)
	}
	for _, p := range []string{h.nicPath, h.ctlPath} {
		if _, err := os.Lstat(p); err == nil {
			return fmt.Errorf("%s exists: another holder may serve this shed", p)
		}
	}
	nic, err := net.ListenUnixgram("unixgram", &net.UnixAddr{Name: h.nicPath, Net: "unixgram"})
	if err != nil {
		return fmt.Errorf("bind %s: %w", h.nicPath, err)
	}
	if err := os.Chmod(h.nicPath, 0o600); err != nil {
		_ = nic.Close()
		_ = os.Remove(h.nicPath)
		return err
	}
	_ = nic.SetWriteBuffer(nicSendBuffer)
	_ = nic.SetReadBuffer(nicRecvBuffer)
	nicFile, err := nic.File()
	if err != nil {
		_ = nic.Close()
		_ = os.Remove(h.nicPath)
		return err
	}
	ctl, err := net.ListenUnix("unix", &net.UnixAddr{Name: h.ctlPath, Net: "unix"})
	if err != nil {
		_ = nicFile.Close()
		_ = nic.Close()
		_ = os.Remove(h.nicPath)
		return fmt.Errorf("bind %s: %w", h.ctlPath, err)
	}
	ctl.SetUnlinkOnClose(false)
	if err := os.Chmod(h.ctlPath, 0o600); err != nil {
		_ = ctl.Close()
		_ = nicFile.Close()
		_ = nic.Close()
		_ = os.Remove(h.nicPath)
		_ = os.Remove(h.ctlPath)
		return err
	}
	h.nic, h.nicFile, h.ctl = nic, nicFile, ctl
	return nil
}

// release closes and removes the sockets.
func (h *Holder) release() {
	if h.ctl != nil {
		_ = h.ctl.Close()
		_ = os.Remove(h.ctlPath)
	}
	if h.nic != nil {
		_ = h.nicFile.Close()
		_ = h.nic.Close()
		_ = os.Remove(h.nicPath)
	}
}

// finishWithoutVfkit ends the holder if vfkit's identity has not been
// taken (decided under mu, as setVfkit's commit is).
func (h *Holder) finishWithoutVfkit(why string) {
	h.mu.Lock()
	defer h.mu.Unlock()
	if h.snap.Vfkit == nil {
		h.finish(why)
	}
}

// startupBound is the time a startup wait of d ends: no later than the
// start deadline while the holder is starting.
func (h *Holder) startupBound(d time.Duration) time.Time {
	t := time.Now().Add(d)
	if h.starting && h.deadline.Before(t) {
		return h.deadline
	}
	return t
}

// startupWait is d, cut to what is left of the start deadline while the
// holder is starting.
func (h *Holder) startupWait(d time.Duration) time.Duration {
	return max(time.Until(h.startupBound(d)), time.Millisecond)
}

func (h *Holder) deadlineWhy() string {
	return fmt.Sprintf("no vfkit identity within the start deadline (%s)", h.cfg.StartDeadline)
}

// finish ends the holder (the first reason is kept).
func (h *Holder) finish(why string) {
	h.doneOnce.Do(func() {
		h.doneWhy = why
		close(h.done)
	})
}

func (h *Holder) isDone() bool {
	select {
	case <-h.done:
		return true
	default:
		return false
	}
}

// shutdown stops the child (its guest connections reset) and releases
// everything.
func (h *Holder) shutdown() {
	h.opMu.Lock()
	h.stopping = true
	if c := h.child; c != nil {
		if err := h.stopChildLocked(c, true); err != nil {
			h.logf("stopping the child: %v", err)
		}
	}
	if h.unwatch != nil {
		h.unwatch()
	}
	h.opMu.Unlock()
	h.replyMu.Lock()
	h.mu.Lock()
	for c := range h.conns {
		_ = c.Close()
	}
	h.mu.Unlock()
	h.replyMu.Unlock()
	h.release()
}

// snapshot is the status as it stands.
func (h *Holder) snapshot() Status {
	h.mu.Lock()
	defer h.mu.Unlock()
	s := h.snap
	s.ChildPath = h.childPath
	if s.Vfkit != nil {
		v := *s.Vfkit
		s.Vfkit = &v
	}
	s.PolicyActive = s.ChildPID != 0 && s.StoredGeneration != 0 &&
		s.AppliedGeneration == s.StoredGeneration && s.PolicyActive && !closedChan(h.snapExited)
	// The names a running child's gate holds (never a value).
	if s.ChildPID == 0 || closedChan(h.snapExited) {
		s.Credentials = nil
	} else {
		s.Credentials = slices.Clone(s.Credentials)
	}
	return s
}

// closedChan reports whether c (nil: never) is closed.
func closedChan(c <-chan struct{}) bool {
	if c == nil {
		return false
	}
	select {
	case <-c:
		return true
	default:
		return false
	}
}

func (h *Holder) setSnap(f func(*Status)) {
	h.mu.Lock()
	f(&h.snap)
	h.mu.Unlock()
}

// track registers a connection for the shutdown sweep; false once the
// holder is ending (the caller closes it rather than serving it).
func (h *Holder) track(c net.Conn) bool {
	h.mu.Lock()
	defer h.mu.Unlock()
	if h.isDone() {
		return false
	}
	h.conns[c] = struct{}{}
	return true
}

func (h *Holder) untrack(c net.Conn) {
	h.mu.Lock()
	delete(h.conns, c)
	h.mu.Unlock()
}

// The child.

// spawnChild starts a child process from path with the NIC socket as fd 3
// and its end of a new pipe as fd 4.
func spawnChild(h *Holder, path string) (*childProc, error) {
	holderEnd, childEnd, err := socketpair()
	if err != nil {
		return nil, err
	}
	cmd := exec.Command(path, h.cfg.ChildArgs...)
	// The child terminates TLS: no HTTP debug setting reaches it (plan
	// 045 P18d; gate.ScrubEnv).
	cmd.Env = gate.ScrubEnv(append(os.Environ(), h.cfg.ChildEnv...))
	cmd.ExtraFiles = []*os.File{h.nicFile, childEnd}
	cmd.Stdout, cmd.Stderr = os.Stderr, os.Stderr
	if err := cmd.Start(); err != nil {
		_ = holderEnd.Close()
		_ = childEnd.Close()
		return nil, err
	}
	_ = childEnd.Close()
	conn, err := net.FileConn(holderEnd)
	_ = holderEnd.Close()
	if err != nil {
		_ = cmd.Process.Kill()
		_ = cmd.Wait()
		return nil, err
	}
	exited := make(chan struct{})
	c := &childProc{pid: cmd.Process.Pid, path: path, pipe: newPipe(conn), exited: exited,
		kill: func() { _ = cmd.Process.Kill() }, startedAt: time.Now()}
	go func() {
		_ = cmd.Wait()
		_ = conn.Close()
		close(exited)
		h.wakeRestart()
	}()
	// Not reaped yet, so the pid cannot have been taken by another
	// process.
	st, err := h.procs.StartTime(c.pid)
	if err != nil {
		c.kill()
		<-exited
		return nil, fmt.Errorf("the child's start time: %w", err)
	}
	c.start = st
	c.readPipe()
	return c, nil
}

// socketpair is a connected pair of stream sockets, close-on-exec.
func socketpair() (*os.File, *os.File, error) {
	syscall.ForkLock.RLock()
	fds, err := syscall.Socketpair(syscall.AF_UNIX, syscall.SOCK_STREAM, 0)
	if err == nil {
		syscall.CloseOnExec(fds[0])
		syscall.CloseOnExec(fds[1])
	}
	syscall.ForkLock.RUnlock()
	if err != nil {
		return nil, nil, fmt.Errorf("socketpair: %w", err)
	}
	return os.NewFile(uintptr(fds[0]), "pipe"), os.NewFile(uintptr(fds[1]), "pipe"), nil
}

// readPipe starts the child's reader: its messages to msgs, closed when the
// pipe ends. A pipe the holder can no longer read is closed: the child,
// which exits at once on the pipe's end (V5), is retired that way, reaped
// and restarted on the stored state, rather than left running unable to
// take a new one.
func (c *childProc) readPipe() {
	c.msgs = make(chan *pipeMsg, 16)
	go func() {
		defer close(c.msgs)
		for {
			m, err := c.pipe.recv()
			if err != nil {
				_ = c.pipe.c.Close()
				return
			}
			c.msgs <- m
		}
	}()
}

// waitMsg waits for the child's next message of type typ (for applied, of
// generation gen), skipping others. A hello the child sent before it
// exited is still its hello: on the exit, the wait for one reads on until
// the pipe's messages end (the reader closes msgs once the pipe ends, and
// the pipe is closed before exited is). An exit ends the wait for any
// other message at once: an acknowledgement is not waited for from a
// child that is gone.
func (c *childProc) waitMsg(typ string, gen uint64, timeout time.Duration) (*pipeMsg, error) {
	t := time.NewTimer(timeout)
	defer t.Stop()
	exited := c.exited
	for {
		select {
		case m, ok := <-c.msgs:
			if !ok {
				return nil, errChildExited
			}
			if m.Type == typ && (typ != msgApplied || m.Generation == gen) {
				return m, nil
			}
		case <-exited:
			if typ != msgHello {
				return nil, errChildExited
			}
			exited = nil
		case <-t.C:
			return nil, fmt.Errorf("no %s from the stack child within %s", typ, timeout)
		}
	}
}

func (h *Holder) wakeRestart() {
	select {
	case h.wake <- struct{}{}:
	default:
	}
}

func (h *Holder) setChildError(why string) {
	h.setSnap(func(s *Status) { s.ChildError = why })
	if why != "" {
		h.logf("%s", why)
	}
}

// startChildLocked starts a child from the last path the server gave and
// gives it the newest state; only then may it read the NIC socket (the
// child reads it once it has applied a state). opMu held; no child runs.
func (h *Holder) startChildLocked() error {
	h.mu.Lock()
	path := h.childPath
	h.mu.Unlock()
	c, err := h.cfg.spawn(h, path)
	if err != nil {
		h.setChildError(fmt.Sprintf("start a stack child from %s: %v", path, err))
		return err
	}
	fail := func(err error) error {
		if !h.reap(c) {
			h.child = c // not gone: no other child starts before it is
		}
		h.setChildError(fmt.Sprintf("stack child %d from %s: %v; the network is closed", c.pid, path, err))
		return err
	}
	var vfkitPID int
	if v := h.snapshot().Vfkit; v != nil {
		vfkitPID = v.PID
	}
	if err := c.pipe.send(&pipeMsg{Type: msgHello, Version: ChildProtocolVersion, HolderPID: h.pid,
		HolderStart: h.start, Dir: h.cfg.Dir, GuestMAC: h.cfg.GuestMAC, AuditPath: h.cfg.AuditPath,
		VfkitPID: vfkitPID}); err != nil {
		return fail(err)
	}
	m, err := c.waitMsg(msgHello, 0, h.startupWait(h.cfg.ApplyTimeout))
	if err != nil {
		return fail(fmt.Errorf("no hello (does it speak pipe protocol %d?): %w", ChildProtocolVersion, err))
	}
	if m.Version != ChildProtocolVersion {
		return fail(fmt.Errorf("it speaks pipe protocol %d, this holder %d", m.Version, ChildProtocolVersion))
	}
	c.build = m.Build
	var applied uint64
	var creds []string
	active := false
	applyErr := ""
	if st := h.state; st != nil {
		if err := c.pipe.send(&pipeMsg{Type: msgState, State: st}); err != nil {
			return fail(err)
		}
		r, err := c.waitMsg(msgApplied, st.Generation, h.startupWait(h.cfg.ApplyTimeout))
		if err != nil {
			return fail(fmt.Errorf("generation %d not applied: %w", st.Generation, err))
		}
		applied, active, creds = r.Generation, r.Active && r.Error == "", r.Credentials
		if r.Error != "" {
			// It runs, closed: the status says why (a replacement's
			// answer carries it with policy_active false).
			applyErr = fmt.Sprintf("stack child %d applied generation %d closed: %s", c.pid, r.Generation, r.Error)
			h.logf("%s", applyErr)
		}
	}
	h.child = c
	if vfkitPID != 0 {
		h.vfkitUntold = false // its hello carried vfkit's pid
	}
	h.setSnap(func(s *Status) {
		s.ChildPID, s.ChildStart, s.ChildBuild, s.ChildError = c.pid, c.start, c.build, applyErr
		s.AppliedGeneration, s.PolicyActive, s.Credentials = applied, active, creds
		h.snapExited = c.exited
	})
	h.logf("stack child %d started from %s (build %q), generation %d applied", c.pid, path, c.build, applied)
	return nil
}

// reap kills c and waits until it is reaped; false when it was not within
// the bound (then it is still the holder's child, and no other is started
// until its exit is seen: two children never hold the NIC socket at once).
func (h *Holder) reap(c *childProc) bool {
	c.kill()
	select {
	case <-c.exited:
		return true
	case <-time.After(h.cfg.reapWait):
		h.logf("stack child %d not reaped %s after SIGKILL", c.pid, h.cfg.reapWait)
		return false
	}
}

// unreaped records that c, sent SIGKILL, is not verified gone: it stays the
// holder's child (no other starts until its exit is seen) and the network
// is reported closed, not forwarding, with why.
func (h *Holder) unreaped(c *childProc, why string) string {
	msg := fmt.Sprintf("stack child %d %s; it was sent SIGKILL and is not verified gone: no other child starts until it is", c.pid, why)
	h.setSnap(func(s *Status) { s.PolicyActive, s.ChildError = false, msg })
	h.logf("%s", msg)
	return msg
}

// stopChildLocked stops c (gracefully: told to stop, so it resets its guest
// connections first, A5) and verifies it gone (reaped) before it returns.
// opMu held.
func (h *Holder) stopChildLocked(c *childProc, graceful bool) error {
	if graceful {
		if err := c.pipe.send(&pipeMsg{Type: msgStop}); err == nil {
			select {
			case <-c.exited:
			case <-time.After(h.cfg.StopGrace):
				h.logf("stack child %d did not stop within %s; killing it", c.pid, h.cfg.StopGrace)
			}
		}
	}
	if !h.reap(c) {
		return fmt.Errorf("stack child %d is not verified gone", c.pid)
	}
	h.clearChildLocked(c)
	return nil
}

// clearChildLocked forgets c, which is gone. opMu held.
func (h *Holder) clearChildLocked(c *childProc) {
	if h.child != c {
		return
	}
	h.child = nil
	if time.Since(c.startedAt) >= stableAfter {
		h.backoff = h.cfg.BackoffMin
	}
	h.setSnap(func(s *Status) {
		s.ChildPID, s.ChildStart, s.ChildBuild = 0, 0, ""
		s.AppliedGeneration, s.PolicyActive, s.Credentials = 0, false, nil
		h.snapExited = nil
	})
}

// liveChildLocked is the running child, nil when none runs (a dead one is
// forgotten and a restart woken). opMu held.
func (h *Holder) liveChildLocked() *childProc {
	c := h.child
	if c == nil {
		return nil
	}
	select {
	case <-c.exited:
		h.logf("stack child %d exited", c.pid)
		h.clearChildLocked(c)
		h.wakeRestart()
		return nil
	default:
		return c
	}
}

// restartLoop restarts a dead child, with backoff, from the last path the
// server gave, and gives it the newest state. If the file is gone the
// network stays closed until a server replaces the child.
func (h *Holder) restartLoop() {
	for {
		select {
		case <-h.done:
			return
		case <-h.wake:
		}
		for {
			h.opMu.Lock()
			if h.stopping || h.isDone() || h.noRestart || h.liveChildLocked() != nil {
				h.opMu.Unlock()
				break
			}
			wait := h.backoff
			h.backoff = min(max(2*h.backoff, h.cfg.BackoffMin), h.cfg.BackoffMax)
			h.opMu.Unlock()
			select {
			case <-h.done:
				return
			case <-time.After(wait):
			}
			h.opMu.Lock()
			if h.stopping || h.isDone() || h.noRestart || h.liveChildLocked() != nil {
				h.opMu.Unlock()
				break
			}
			h.mu.Lock()
			path := h.childPath
			h.mu.Unlock()
			if _, err := os.Stat(path); errors.Is(err, fs.ErrNotExist) {
				h.noRestart = true
				h.setChildError(fmt.Sprintf("the stack child's executable %s is gone (%v): the network stays closed until a server replaces the child", path, err))
				h.opMu.Unlock()
				break
			} else if err != nil {
				// Not known gone (a directory not searchable for now, say):
				// the network stays closed and the restart is retried
				// with the backoff.
				h.setChildError(fmt.Sprintf("the stack child's executable %s cannot be looked up (%v): the network is closed; retrying", path, err))
				h.opMu.Unlock()
				continue
			}
			err := h.startChildLocked()
			h.opMu.Unlock()
			if err == nil {
				break
			}
		}
	}
}

// The control connections.

func (h *Holder) acceptLoop() {
	uid := uint32(os.Geteuid())
	for {
		c, err := h.ctl.Accept()
		if err != nil {
			if h.isDone() || errors.Is(err, net.ErrClosed) {
				return
			}
			h.logf("control socket: accept: %v", err)
			time.Sleep(50 * time.Millisecond)
			continue
		}
		peer, err := h.procs.PeerOf(c)
		if err != nil || peer.UID != uid {
			h.logf("control socket: refused a connection (peer %+v, %v): only user %d may connect", peer, err, uid)
			_ = c.Close()
			continue
		}
		if !h.track(c) {
			_ = c.Close()
			return
		}
		go h.serveConn(c, control.NewReader(c), peer.PID, false)
	}
}

// testHookStopAnswered, when set (tests), runs between a stop's decision
// and the write of its answer.
var testHookStopAnswered func()

// serveConn serves one control connection: the challenge, then calls.
// serverPID is the peer's pid as this side sees it: the socket's peer, or
// for the launch connection the launching server (the holder's parent).
func (h *Holder) serveConn(c net.Conn, r *control.Reader, serverPID int, launch bool) {
	defer func() {
		_ = c.Close()
		h.untrack(c)
		if launch {
			h.finishWithoutVfkit("the launch connection dropped before vfkit's identity arrived")
		}
	}()
	_ = c.SetReadDeadline(time.Now().Add(h.cfg.HandshakeTimeout))
	if !h.challenge(c, r, serverPID) {
		return
	}
	_ = c.SetReadDeadline(time.Time{})
	for {
		msg, err := r.Next()
		if err != nil {
			if errors.Is(err, control.ErrTooLarge) {
				_ = h.write(c, control.NewError(0, control.CodeTooLarge, err.Error()))
			}
			return
		}
		req, err := control.DecodeRequest(msg)
		if err != nil {
			_ = h.write(c, control.NewError(0, control.CodeBadRequest, err.Error()))
			return
		}
		// A stop owns its answer: shutdown (vfkit exiting meanwhile, or
		// another stop) closes no connection until it is written.
		stopCall := req.Call == CallStop
		if stopCall {
			h.replyMu.Lock()
		}
		result, cerr, after := h.dispatch(req)
		var resp *control.Response
		if cerr != nil {
			resp = &control.Response{ID: req.ID, Error: cerr}
		} else if resp, err = control.NewResult(req.ID, result); err != nil {
			resp = control.NewError(req.ID, control.CodeInternal, err.Error())
		}
		if stopCall && testHookStopAnswered != nil {
			testHookStopAnswered()
		}
		werr := h.write(c, resp)
		if stopCall {
			h.replyMu.Unlock()
		}
		if after != "" {
			h.finish(after)
			return
		}
		if werr != nil {
			return
		}
	}
}

// challenge runs the mutual challenge (V13) and reports whether the peer
// proved it holds the credential. A failure is answered and closes the
// connection.
func (h *Holder) challenge(c net.Conn, r *control.Reader, serverPID int) bool {
	refuse := func(id uint64, code, msg string) bool {
		_ = h.write(c, control.NewError(id, code, msg))
		h.logf("control: refused a connection from pid %d: %s", serverPID, msg)
		return false
	}
	req, err := h.readRequest(r)
	if err != nil {
		return refuse(0, control.CodeBadRequest, err.Error())
	}
	if req.Call != CallHello {
		return refuse(req.ID, control.CodeBadRequest, "hello first")
	}
	// Leniently: a server of another version must still learn ours.
	var hp HelloParams
	if err := json.Unmarshal(req.Params, &hp); err != nil {
		return refuse(req.ID, control.CodeBadRequest, "hello: "+err.Error())
	}
	if hp.Protocol != ProtocolVersion {
		return refuse(req.ID, control.CodeUnsupportedVersion,
			fmt.Sprintf("this holder speaks protocol %d, not %d", ProtocolVersion, hp.Protocol))
	}
	sn, err := decodeNonce(hp.Nonce)
	if err != nil {
		return refuse(req.ID, control.CodeBadRequest, "hello: "+err.Error())
	}
	if !h.nonces.add(sn) {
		return refuse(req.ID, CodeUnauthenticated, "a replayed nonce")
	}
	hn, err := newNonce()
	if err != nil {
		return refuse(req.ID, control.CodeInternal, err.Error())
	}
	res, err := control.NewResult(req.ID, HelloResult{Protocol: ProtocolVersion, Nonce: hex.EncodeToString(hn), Phase: h.snapshot().Phase})
	if err != nil || h.write(c, res) != nil {
		return false
	}
	req, err = h.readRequest(r)
	if err != nil {
		return refuse(0, control.CodeBadRequest, err.Error())
	}
	if req.Call != CallAuth {
		return refuse(req.ID, CodeUnauthenticated, "auth expected")
	}
	var ap AuthParams
	if err := params(req, &ap); err != nil {
		return refuse(req.ID, CodeUnauthenticated, err.Error())
	}
	if !checkProof(ap.Proof, proof(h.cred, roleServer, ProtocolVersion, sn, hn, serverPID, h.pid)) {
		return refuse(req.ID, CodeUnauthenticated, "the proof does not check")
	}
	res, err = control.NewResult(req.ID, AuthResult{Proof: hex.EncodeToString(proof(h.cred, roleHolder, ProtocolVersion, sn, hn, serverPID, h.pid))})
	if err != nil {
		return false
	}
	return h.write(c, res) == nil
}

func (h *Holder) readRequest(r *control.Reader) (*control.Request, error) {
	msg, err := r.Next()
	if err != nil {
		return nil, err
	}
	return control.DecodeRequest(msg)
}

func (h *Holder) write(c net.Conn, resp *control.Response) error {
	data, err := control.Encode(resp)
	if err != nil {
		return err
	}
	_ = c.SetWriteDeadline(time.Now().Add(writeTimeout))
	_, err = c.Write(data)
	_ = c.SetWriteDeadline(time.Time{})
	return err
}

func cerr(code, format string, args ...any) *control.Error {
	return &control.Error{Code: code, Message: fmt.Sprintf(format, args...)}
}

// dispatch answers one authenticated call; after, when set, ends the
// holder once the answer is written.
func (h *Holder) dispatch(req *control.Request) (result any, e *control.Error, after string) {
	switch req.Call {
	case CallStatus:
		return h.snapshot(), nil, ""
	case CallSetShedState:
		var st ShedState
		if err := params(req, &st); err != nil {
			return nil, cerr(control.CodeBadRequest, "%v", err), ""
		}
		r, e := h.setShedState(&st)
		return r, e, ""
	case CallSetVfkit:
		var v VfkitIdentity
		if err := params(req, &v); err != nil {
			return nil, cerr(control.CodeBadRequest, "%v", err), ""
		}
		return h.setVfkit(v)
	case CallReplaceChild:
		var p ReplaceChildParams
		if err := params(req, &p); err != nil {
			return nil, cerr(control.CodeBadRequest, "%v", err), ""
		}
		r, e := h.replaceChild(p.Path)
		return r, e, ""
	case CallStop:
		return h.stop()
	case CallHello, CallAuth:
		return nil, cerr(control.CodeBadRequest, "%s: already authenticated", req.Call), ""
	default:
		return nil, cerr(control.CodeUnknownCall, "unknown call %q", req.Call), ""
	}
}

// setShedState stores st (before anything else: a restarted child gets it
// first), passes it to the child and answers once the child applied it. A
// child that does not apply it within the apply timeout is killed and
// restarted on it.
func (h *Holder) setShedState(st *ShedState) (*ApplyResult, *control.Error) {
	ps, err := st.Parse()
	if err != nil {
		return nil, cerr(control.CodeBadRequest, "%v", err)
	}
	h.opMu.Lock()
	defer h.opMu.Unlock()
	if h.stopping || h.isDone() {
		return nil, cerr(CodeStopping, "the holder is stopping")
	}
	if h.state != nil && st.Generation <= h.state.Generation {
		return nil, cerr(control.CodeStaleGeneration, "generation %d is not newer than %d", st.Generation, h.state.Generation)
	}
	// "keep" takes the stored state's values for the same incarnation
	// (P2): what is stored, and replayed to a restarted child, is the
	// merged list.
	stored := mergeKeep(st, h.state, ps)
	h.state = &stored
	h.setSnap(func(s *Status) { s.StoredGeneration = st.Generation })
	c := h.liveChildLocked()
	if c == nil {
		h.wakeRestart()
		return nil, cerr(CodeNoChild, "generation %d stored; no stack child runs, so the network is closed until one applies it", st.Generation)
	}
	if err := c.pipe.send(&pipeMsg{Type: msgState, State: h.state}); err != nil {
		if !h.reap(c) {
			return nil, cerr(CodeNotApplied, "generation %d stored; %s", st.Generation,
				h.unreaped(c, fmt.Sprintf("could not be sent generation %d (%v)", st.Generation, err)))
		}
		h.clearChildLocked(c)
		h.wakeRestart()
		return nil, cerr(CodeNotApplied, "generation %d stored; the stack child could not be sent it (%v) and was killed", st.Generation, err)
	}
	r, err := c.waitMsg(msgApplied, st.Generation, h.cfg.ApplyTimeout)
	if err != nil {
		if !h.reap(c) {
			return nil, cerr(CodeNotApplied, "generation %d stored; %s", st.Generation,
				h.unreaped(c, fmt.Sprintf("did not apply generation %d (%v)", st.Generation, err)))
		}
		h.clearChildLocked(c)
		h.wakeRestart()
		return nil, cerr(CodeNotApplied, "generation %d stored; the stack child %d did not apply it (%v) and was killed: the restarted child applies it before it forwards", st.Generation, c.pid, err)
	}
	active := r.Active && r.Error == ""
	h.setSnap(func(s *Status) {
		s.AppliedGeneration, s.PolicyActive, s.Credentials = r.Generation, active, r.Credentials
	})
	return &ApplyResult{Generation: r.Generation, PolicyActive: active, Error: r.Error, Credentials: r.Credentials}, nil
}

// setVfkit takes vfkit's identity (V14) and watches it: armed, then
// checked, so a vfkit already gone ends the holder.
func (h *Holder) setVfkit(v VfkitIdentity) (any, *control.Error, string) {
	h.opMu.Lock()
	defer h.opMu.Unlock()
	if h.stopping || h.isDone() {
		return nil, cerr(CodeStopping, "the holder is stopping"), ""
	}
	if cur := h.snapshot().Vfkit; cur != nil {
		if *cur == v && h.vfkitUntold {
			return nil, cerr(CodeChildFailed, "vfkit's identity is stored, but no running stack child has been told it yet: the network is closed"), ""
		}
		if *cur == v {
			return h.snapshot(), nil, ""
		}
		return nil, cerr(CodeVfkitRefused, "vfkit's identity is already set (pid %d)", cur.PID), ""
	}
	if v.PID <= 0 || v.StartTime == 0 {
		return nil, cerr(control.CodeBadRequest, "set_vfkit needs a pid and a start time"), ""
	}
	if !nicArgNames(v.NICArg, h.nicPath) {
		return nil, cerr(CodeVfkitRefused, "the NIC argument does not name this holder's socket %s", h.nicPath), ""
	}
	start, err := h.procs.StartTime(v.PID)
	if errors.Is(err, ErrNoProcess) || (err == nil && start != v.StartTime) {
		return nil, cerr(CodeVfkitGone, "vfkit (pid %d) is gone", v.PID), "vfkit is gone"
	}
	if err != nil {
		return nil, cerr(CodeVfkitRefused, "vfkit's start time: %v", err), ""
	}
	args, err := h.procs.Args(v.PID)
	if errors.Is(err, ErrNoProcess) {
		// It exited after its start time was read.
		return nil, cerr(CodeVfkitGone, "vfkit (pid %d) is gone", v.PID), "vfkit is gone"
	}
	if err != nil {
		return nil, cerr(CodeVfkitRefused, "vfkit's argv: %v", err), ""
	}
	if !slices.Contains(args, v.NICArg) {
		return nil, cerr(CodeVfkitRefused, "pid %d's argv does not carry the NIC argument", v.PID), ""
	}
	exited, stop, err := h.procs.WatchExit(v.PID, v.StartTime)
	if err != nil {
		return nil, cerr(CodeVfkitRefused, "watch vfkit: %v", err), ""
	}
	select {
	case <-exited:
		stop()
		return nil, cerr(CodeVfkitGone, "vfkit (pid %d) is gone", v.PID), "vfkit is gone"
	default:
	}
	// The commit, under mu with the deadline's expiry: before the
	// deadline and with the holder not ending, or not at all.
	id := v
	h.mu.Lock()
	switch {
	case h.isDone():
		h.mu.Unlock()
		stop()
		return nil, cerr(CodeStopping, "the holder is stopping"), ""
	case !time.Now().Before(h.deadline):
		h.mu.Unlock()
		stop()
		return nil, cerr(CodeStopping, "vfkit's identity came after the start deadline (%s): the holder is exiting", h.cfg.StartDeadline), h.deadlineWhy()
	}
	h.snap.Vfkit, h.snap.Phase = &id, PhaseRunning
	h.mu.Unlock()
	h.unwatch = stop
	go func() {
		select {
		case <-exited:
			h.finish(fmt.Sprintf("vfkit (pid %d) exited", v.PID))
		case <-h.done:
		}
	}()
	h.logf("vfkit is pid %d", v.PID)
	if c := h.liveChildLocked(); c != nil {
		if err := c.pipe.send(&pipeMsg{Type: msgVfkit, VfkitPID: v.PID}); err != nil {
			// The child may not know vfkit's pid: it is retired
			// (verified gone first) and a new one started, whose hello
			// carries the stored pid.
			h.logf("telling stack child %d vfkit's pid: %v; replacing it", c.pid, err)
			if !h.reap(c) {
				// Neither told nor replaced: the identity is kept (the
				// next child's hello carries it), and the registration is
				// reported incomplete, the network closed, until then.
				h.vfkitUntold = true
				return nil, cerr(CodeChildFailed, "vfkit's identity is stored, but %s",
					h.unreaped(c, fmt.Sprintf("could not be told vfkit's pid (%v)", err))), ""
			}
			h.clearChildLocked(c)
			if err := h.startChildLocked(); err != nil {
				h.wakeRestart()
			}
		}
	}
	return h.snapshot(), nil, ""
}

// replaceChild replaces the child with one from path, one at a time (V6):
// the old child is stopped and verified gone, then the new one is started
// and given the newest state, and only then reads the NIC socket. A new
// child that fails leaves the network closed and says so.
func (h *Holder) replaceChild(path string) (*Status, *control.Error) {
	if !filepath.IsAbs(path) {
		return nil, cerr(control.CodeBadRequest, "replace_child: %q is not an absolute path", path)
	}
	fi, err := os.Stat(path)
	if err != nil || !fi.Mode().IsRegular() || fi.Mode().Perm()&0o111 == 0 {
		return nil, cerr(control.CodeBadRequest, "replace_child: %s is not an executable file", path)
	}
	h.opMu.Lock()
	defer h.opMu.Unlock()
	if h.stopping || h.isDone() {
		return nil, cerr(CodeStopping, "the holder is stopping")
	}
	if c := h.liveChildLocked(); c != nil {
		if err := h.stopChildLocked(c, true); err != nil {
			return nil, cerr(control.CodeInternal, "%v: no new child is started", err)
		}
	}
	h.mu.Lock()
	h.childPath = path
	h.mu.Unlock()
	h.noRestart = false
	h.backoff = h.cfg.BackoffMin
	if err := h.startChildLocked(); err != nil {
		h.wakeRestart()
		return nil, cerr(CodeChildFailed, "a stack child from %s did not start: %v; the network is closed", path, err)
	}
	s := h.snapshot()
	return &s, nil
}

// stop stops the child (its guest connections reset) and verifies it gone;
// the holder exits once the answer is written.
func (h *Holder) stop() (any, *control.Error, string) {
	h.opMu.Lock()
	defer h.opMu.Unlock()
	h.stopping = true
	var r StopResult
	if c := h.child; c != nil {
		r = StopResult{ChildPID: c.pid, ChildStart: c.start}
		if err := h.stopChildLocked(c, true); err != nil {
			return nil, cerr(control.CodeInternal, "%v", err), "stopped by the server (the child not verified gone)"
		}
	}
	return r, nil, "stopped by the server"
}

// nicArgNames reports whether arg, vfkit's --device value for the NIC,
// is a virtio-net device on exactly the socket path: vfkit's grammar is the
// device type, then comma-separated key=value options. The path is
// compared whole, so a longer path (nic.sock.old) does not pass.
func nicArgNames(arg, path string) bool {
	if strings.Contains(path, ",") {
		return false // the grammar cannot carry it
	}
	fields := strings.Split(arg, ",")
	if fields[0] != "virtio-net" {
		return false
	}
	found := 0
	for _, f := range fields[1:] {
		k, v, ok := strings.Cut(f, "=")
		if !ok {
			if f == "nat" {
				return false // vfkit's own NAT, not this socket
			}
			continue
		}
		switch k {
		case "unixSocketPath":
			if v != path {
				return false
			}
			found++
		case "fd":
			return false // another socket
		}
	}
	return found == 1
}

// StackChildArgs are the stack child's arguments after its executable, as
// shed-server's holder starts it: what a server that ends a child by its
// launch record checks its argv against.
func StackChildArgs() []string { return []string{"vz-net", "stack"} }

// HolderMainOptions are the parts of a holder that are not on its command
// line.
type HolderMainOptions struct {
	// ChildArgs are the child's arguments after the executable.
	ChildArgs []string
	// ChildEnv is added to the child's environment (tests).
	ChildEnv []string
	Procs    Procs
}

// HolderMain is `shed-server vz-net holder <flags>`: the launch connection
// on fd 3. It returns the exit code.
func HolderMain(args []string, opts HolderMainOptions) int {
	log.SetPrefix(fmt.Sprintf("[vz-net holder %d] ", os.Getpid()))
	// The holder stores the shed's state, its gate credentials' values and
	// CA key included: no core file (plan 045 P16).
	if err := gate.RefuseCoreDumps(); err != nil {
		log.Printf("%v", err)
		return 1
	}
	fs := flag.NewFlagSet("vz-net holder", flag.ContinueOnError)
	dir := fs.String("dir", "", "the shed's socket directory")
	mac := fs.String("guest-mac", "", "the guest's MAC")
	audit := fs.String("audit", "", "a gated shed's audit file")
	deadline := fs.Duration("start-deadline", 0, "exit without vfkit's identity by then")
	if err := fs.Parse(args); err != nil {
		return 2
	}
	if fs.NArg() > 0 {
		log.Printf("unexpected arguments %q", fs.Args())
		return 2
	}
	exe, err := os.Executable()
	if err != nil {
		log.Printf("own executable: %v", err)
		return 1
	}
	lf := os.NewFile(3, "launch")
	if lf == nil {
		log.Printf("no launch connection on fd 3: started by shed-server only")
		return 1
	}
	launch, err := net.FileConn(lf)
	_ = lf.Close()
	if err != nil {
		log.Printf("fd 3: %v", err)
		return 1
	}
	// The holder lives as long as vfkit: a terminal's signals do not end
	// it; SIGTERM stops it as stop does.
	signal.Ignore(syscall.SIGHUP, syscall.SIGINT)
	ctx, cancel := signal.NotifyContext(context.Background(), syscall.SIGTERM)
	defer cancel()
	why, err := RunHolder(ctx, HolderConfig{
		Dir: *dir, GuestMAC: *mac, AuditPath: *audit, StartDeadline: *deadline,
		ChildPath: exe, ChildArgs: opts.ChildArgs, ChildEnv: opts.ChildEnv,
		Launch: launch, ServerPID: os.Getppid(), Procs: opts.Procs,
	})
	if err != nil {
		log.Printf("%v", err)
		return 1
	}
	_ = why
	return 0
}
