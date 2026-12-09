package helper

import (
	"bytes"
	"context"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strconv"
	"sync"
	"syscall"
	"time"

	"github.com/charliek/shed/internal/gate"
	"github.com/charliek/shed/internal/gate/control"
)

// The server's side: Launch starts a holder, Adopt connects to one a server
// started before, and a Client makes calls on one connection, one at a
// time. Every call is bounded by its context; a call that fails for any
// reason but the holder's own error answer ends the connection, since the
// caller cannot know what the holder did.

// Identity is what the server's restricted-launch record (P1) holds about a
// holder, and what Adopt checks: the socket directory, the credential, the
// holder's pid and start time, and its argv.
type Identity struct {
	SocketDir  string
	Credential []byte
	PID        int
	StartTime  uint64
	Argv       []string
}

// CtlPath is the holder's control socket.
func (id *Identity) CtlPath() string { return filepath.Join(id.SocketDir, CtlSocketName) }

// NICPath is the NIC socket vfkit's virtio-net device connects to.
func NICPath(socketDir string) string { return filepath.Join(socketDir, NICSocketName) }

// LaunchOptions configure Launch.
type LaunchOptions struct {
	// Executable is the shed-server binary (default os.Executable()).
	Executable string
	// SocketDir is the shed's socket directory (V12). Launch makes it
	// (0700) when it is missing; it must hold no socket yet.
	SocketDir string
	// GuestMAC is the guest's MAC (P5).
	GuestMAC net.HardwareAddr
	// AuditPath is a gated shed's audit file, in its instance directory
	// ("": none). isolated and none write none.
	AuditPath string
	// StartDeadline: a holder with no vfkit identity by then exits (V14).
	StartDeadline time.Duration
	// Credential is the helper's credential (NewCredential), kept in the
	// record; it reaches the holder over the launch connection only.
	Credential []byte
	// Log takes the holder's and its children's output (nil: discarded).
	Log   *os.File
	Procs Procs
	// Env is added to the holder's environment, which its child inherits
	// (tests, and the gatetest build's settings: plan 045 G16).
	Env []string
}

// Launched is a holder this server started.
type Launched struct {
	*Client
	// Exited is closed once this server reaped the holder (it is the
	// holder's parent until this server exits).
	Exited <-chan struct{}
	proc   *os.Process
}

// Kill sends the holder SIGKILL through the process this server started
// (never by pid number: once the holder is reaped it signals nothing).
func (l *Launched) Kill() {
	_ = l.proc.Kill()
}

// HolderArgv is the holder's command line for o, as the record keeps it and
// Adopt checks it.
func HolderArgv(exe string, o *LaunchOptions) []string {
	argv := []string{exe, "vz-net", "holder",
		"--dir", o.SocketDir,
		"--guest-mac", o.GuestMAC.String(),
		"--start-deadline", o.StartDeadline.String()}
	if o.AuditPath != "" {
		argv = append(argv, "--audit", o.AuditPath)
	}
	return argv
}

// Launch starts a holder in its own process group (it outlives this
// server), hands it the credential over an inherited connection (never argv
// or the environment), and returns once it reports bound (its sockets bound
// and its first child started) and has passed the challenge. On any failure
// the holder is killed and reaped (its child exits on its pipe's EOF).
func Launch(ctx context.Context, o LaunchOptions) (*Launched, error) {
	procs := o.Procs
	if procs == nil {
		procs = SystemProcs()
	}
	switch {
	case !filepath.IsAbs(o.SocketDir):
		return nil, errors.New("vz-net helper: the socket directory must be an absolute path")
	case len(o.Credential) != CredentialSize:
		return nil, fmt.Errorf("vz-net helper: a credential is %d bytes", CredentialSize)
	case len(o.GuestMAC) != 6:
		return nil, errors.New("vz-net helper: no guest MAC")
	case o.StartDeadline <= 0:
		return nil, errors.New("vz-net helper: no start deadline")
	case o.AuditPath != "" && !filepath.IsAbs(o.AuditPath):
		return nil, errors.New("vz-net helper: the audit path must be absolute")
	}
	exe := o.Executable
	if exe == "" {
		var err error
		if exe, err = os.Executable(); err != nil {
			return nil, err
		}
	}
	if err := os.MkdirAll(o.SocketDir, 0o700); err != nil {
		return nil, err
	}
	argv := HolderArgv(exe, &o)
	serverEnd, holderEnd, err := socketpair()
	if err != nil {
		return nil, err
	}
	cmd := exec.Command(exe, argv[1:]...)
	cmd.Args = argv
	// Nor to the holder, whose environment its child inherits (gate.ScrubEnv).
	cmd.Env = gate.ScrubEnv(append(os.Environ(), o.Env...))
	cmd.ExtraFiles = []*os.File{holderEnd}
	if o.Log != nil {
		cmd.Stdout, cmd.Stderr = o.Log, o.Log
	}
	// Its own process group, as vfkit's (newVfkitCmd): launchd ends a
	// job's whole group when the job exits.
	cmd.SysProcAttr = &syscall.SysProcAttr{Setpgid: true}
	if err := cmd.Start(); err != nil {
		_ = serverEnd.Close()
		_ = holderEnd.Close()
		return nil, fmt.Errorf("vz-net helper: start the holder: %w", err)
	}
	_ = holderEnd.Close()
	exited := make(chan struct{})
	go func() {
		_ = cmd.Wait()
		close(exited)
	}()
	kill := func() {
		_ = cmd.Process.Kill()
		<-exited
	}
	conn, err := net.FileConn(serverEnd)
	_ = serverEnd.Close()
	if err != nil {
		kill()
		return nil, err
	}
	pid := cmd.Process.Pid
	// Not reaped, so the pid is still the holder's.
	start, err := procs.StartTime(pid)
	if err != nil {
		_ = conn.Close()
		kill()
		return nil, fmt.Errorf("vz-net helper: the holder's start time: %w", err)
	}
	id := Identity{SocketDir: o.SocketDir, Credential: slices.Clone(o.Credential), PID: pid, StartTime: start, Argv: argv}
	data, err := control.Encode(launchCredential{Credential: hex.EncodeToString(o.Credential)})
	if err == nil {
		_ = conn.SetWriteDeadline(time.Now().Add(writeTimeout))
		_, err = conn.Write(data)
		_ = conn.SetWriteDeadline(time.Time{})
	}
	if err != nil {
		_ = conn.Close()
		kill()
		return nil, fmt.Errorf("vz-net helper: the credential: %w", err)
	}
	k := newClient(conn, id, procs)
	if err := k.handshake(ctx, os.Getpid(), pid); err != nil {
		k.Close()
		kill()
		return nil, fmt.Errorf("vz-net helper: the holder did not report bound: %w", err)
	}
	return &Launched{Client: k, Exited: exited, proc: cmd.Process}, nil
}

// Adopt connects to the holder the record id names, after a server
// restart, and verifies it (V13): its pid's start time and argv are the
// record's, the control socket's peer is that pid, and it proves the
// credential. Any mismatch is ErrIdentity; a protocol of another version
// ErrUnsupportedVersion; a failed proof ErrUnauthenticated; a holder gone
// ErrNoProcess. The caller stops the shed of a holder it cannot verify
// (V15).
func Adopt(ctx context.Context, id Identity, procs Procs) (*Client, error) {
	if procs == nil {
		procs = SystemProcs()
	}
	if id.PID <= 0 || id.StartTime == 0 || len(id.Credential) != CredentialSize || len(id.Argv) == 0 || !filepath.IsAbs(id.SocketDir) {
		return nil, fmt.Errorf("%w: an incomplete record", ErrIdentity)
	}
	check := func() error {
		start, err := procs.StartTime(id.PID)
		if errors.Is(err, ErrNoProcess) {
			return fmt.Errorf("vz-net helper: the holder (pid %d): %w", id.PID, ErrNoProcess)
		}
		if err != nil {
			return err
		}
		if start != id.StartTime {
			return fmt.Errorf("%w: pid %d started at %d, the record says %d", ErrIdentity, id.PID, start, id.StartTime)
		}
		return nil
	}
	if err := check(); err != nil {
		return nil, err
	}
	args, err := procs.Args(id.PID)
	if err != nil {
		return nil, fmt.Errorf("vz-net helper: the holder's argv: %w", err)
	}
	if !slices.Equal(args, id.Argv) {
		return nil, fmt.Errorf("%w: pid %d's argv is not the record's", ErrIdentity, id.PID)
	}
	var d net.Dialer
	conn, err := d.DialContext(ctx, "unix", id.CtlPath())
	if err != nil {
		return nil, fmt.Errorf("vz-net helper: %w", err)
	}
	peer, err := procs.PeerOf(conn)
	if err != nil {
		_ = conn.Close()
		return nil, fmt.Errorf("vz-net helper: the control socket's peer: %w", err)
	}
	if peer.PID != id.PID {
		_ = conn.Close()
		return nil, fmt.Errorf("%w: the control socket's peer is pid %d, the record's holder %d", ErrIdentity, peer.PID, id.PID)
	}
	k := newClient(conn, id, procs)
	if err := k.handshake(ctx, os.Getpid(), id.PID); err != nil {
		k.Close()
		return nil, err
	}
	// The same process after the challenge too.
	if err := check(); err != nil {
		k.Close()
		return nil, err
	}
	return k, nil
}

// Client is the server's end of one control connection.
type Client struct {
	c     net.Conn
	id    Identity
	procs Procs
	phase string

	// slot is the one call in flight: taken with a send, given back with
	// a receive, so a caller waiting for it can give up on its context.
	slot   chan struct{}
	nextID uint64

	resps    chan *control.Response
	dead     chan struct{}
	deadOnce sync.Once
	deadErr  error

	// stopped is the holder's answer to a stop, kept so that a Stop
	// called again (its verification ran out of time) verifies the child
	// that answer named, the connection having ended with the holder.
	stopped *StopResult
}

func newClient(c net.Conn, id Identity, procs Procs) *Client {
	k := &Client{c: c, id: id, procs: procs, slot: make(chan struct{}, 1), resps: make(chan *control.Response, 1), dead: make(chan struct{})}
	go k.readLoop()
	return k
}

// Identity is the holder's identity (for the record).
func (k *Client) Identity() Identity { return k.id }

// Phase is the phase the holder reported at the challenge.
func (k *Client) Phase() string { return k.phase }

// Dead is closed once the connection has ended (the holder exited or
// closed it, a call failed, or Close).
func (k *Client) Dead() <-chan struct{} { return k.dead }

// Err is why the connection ended (nil while it has not).
func (k *Client) Err() error {
	select {
	case <-k.dead:
		return k.deadErr
	default:
		return nil
	}
}

// Close ends the connection. Before vfkit's identity is set, a holder whose
// launch connection is closed exits (V14).
func (k *Client) Close() { k.end(fmt.Errorf("%w: closed by the server", ErrConnDead)) }

func (k *Client) end(err error) {
	k.deadOnce.Do(func() {
		k.deadErr = err
		close(k.dead)
		_ = k.c.Close()
	})
}

func (k *Client) readLoop() {
	r := control.NewReader(k.c)
	for {
		msg, err := r.Next()
		if err != nil {
			if errors.Is(err, io.EOF) {
				err = fmt.Errorf("%w: the holder closed it", ErrConnDead)
			} else {
				err = fmt.Errorf("%w: %v", ErrConnDead, err)
			}
			k.end(err)
			return
		}
		resp, err := control.DecodeResponse(msg)
		if err != nil {
			k.end(fmt.Errorf("%w: %v", ErrConnDead, err))
			return
		}
		select {
		case k.resps <- resp:
		default:
			k.end(fmt.Errorf("%w: an unexpected answer (id %d)", ErrConnDead, resp.ID))
			return
		}
	}
}

// testHookAfterWrite, when set (tests), runs between a request's write and
// the wait for its answer.
var testHookAfterWrite func(*Client)

// do makes one call and decodes its result into out (strictly; leniently
// when lenient). The holder's error answer is returned as an error that
// Code reads.
//
// check, when given, validates the decoded answer while the call still
// holds the slot: a failure ends the connection before any other call can
// be sent on it.
func (k *Client) do(ctx context.Context, call string, p any, out any, lenient bool, check ...func() error) error {
	// The call slot: a caller whose context ends while another call is in
	// flight gives up and leaves that call and the connection alone.
	select {
	case k.slot <- struct{}{}:
	case <-k.dead:
		return k.deadErr
	case <-ctx.Done():
		return fmt.Errorf("vz-net helper: %s: waiting for the call in flight: %w", call, ctx.Err())
	}
	defer func() { <-k.slot }()
	select {
	case <-k.dead:
		return k.deadErr
	default:
	}
	if err := ctx.Err(); err != nil {
		return fmt.Errorf("vz-net helper: %s not sent: %w", call, err)
	}
	k.nextID++
	id := k.nextID
	req, err := control.NewRequest(id, call, p)
	if err != nil {
		return err
	}
	data, err := control.Encode(req)
	if err != nil {
		return err
	}
	// The write ends at the context's deadline (or the write timeout,
	// whichever is sooner) and is cut short if the context is cancelled.
	// A write that fails may have sent part of the request, so the
	// connection is not used again.
	wd := time.Now().Add(writeTimeout)
	if d, ok := ctx.Deadline(); ok && d.Before(wd) {
		wd = d
	}
	_ = k.c.SetWriteDeadline(wd)
	cut := make(chan struct{})
	interrupt := context.AfterFunc(ctx, func() {
		defer close(cut)
		_ = k.c.SetWriteDeadline(time.Unix(1, 0))
	})
	_, err = k.c.Write(data)
	if !interrupt() {
		// The cut has started: wait for it, so it cannot land on the
		// next call's write after the deadline is cleared below.
		<-cut
	}
	_ = k.c.SetWriteDeadline(time.Time{})
	if err != nil {
		err = fmt.Errorf("%w: write %s: %v", ErrConnDead, call, err)
		k.end(err)
		return err
	}
	if testHookAfterWrite != nil {
		testHookAfterWrite(k)
	}
	var resp *control.Response
	select {
	case resp = <-k.resps:
	case <-k.dead:
		// The reader queues an answer before it reports the end, so an
		// answer written just before the holder closed (vfkit_gone, stop)
		// is still read.
		select {
		case resp = <-k.resps:
		default:
			return k.deadErr
		}
	case <-ctx.Done():
		err := fmt.Errorf("%w: no answer to %s: %v", ErrConnDead, call, ctx.Err())
		k.end(err)
		return err
	}
	if resp.ID != id {
		err := fmt.Errorf("%w: the answer to request %d carries id %d", ErrConnDead, id, resp.ID)
		k.end(err)
		return err
	}
	if resp.Error != nil {
		return &codeError{e: resp.Error}
	}
	if out == nil {
		return nil
	}
	if lenient {
		err = json.Unmarshal(resp.Result, out)
	} else {
		err = decodeStrict(resp.Result, out)
	}
	if err != nil {
		err = fmt.Errorf("%w: %s answer: %v", ErrConnDead, call, err)
		k.end(err)
		return err
	}
	for _, c := range check {
		if err := c(); err != nil {
			k.end(err)
			return err
		}
	}
	return nil
}

// handshake runs the mutual challenge (V13): our nonce, the holder's, our
// proof first, then the holder's checked. Any failure closes the
// connection.
func (k *Client) handshake(ctx context.Context, serverPID, holderPID int) error {
	fail := func(err error) error {
		k.Close()
		return err
	}
	sn, err := newNonce()
	if err != nil {
		return fail(err)
	}
	var hr HelloResult
	if err := k.do(ctx, CallHello, HelloParams{Protocol: ProtocolVersion, Nonce: hex.EncodeToString(sn)}, &hr, true); err != nil {
		return fail(err)
	}
	if hr.Protocol != ProtocolVersion {
		return fail(fmt.Errorf("%w: the holder speaks %d, this server %d", ErrUnsupportedVersion, hr.Protocol, ProtocolVersion))
	}
	hn, err := decodeNonce(hr.Nonce)
	if err != nil || bytes.Equal(hn, sn) {
		return fail(fmt.Errorf("%w: the holder's nonce", ErrUnauthenticated))
	}
	cred := k.id.Credential
	var ar AuthResult
	if err := k.do(ctx, CallAuth, AuthParams{Proof: hex.EncodeToString(proof(cred, roleServer, ProtocolVersion, sn, hn, serverPID, holderPID))}, &ar, false); err != nil {
		return fail(err)
	}
	if !checkProof(ar.Proof, proof(cred, roleHolder, ProtocolVersion, sn, hn, serverPID, holderPID)) {
		return fail(fmt.Errorf("%w: the holder's proof does not check", ErrUnauthenticated))
	}
	k.phase = hr.Phase
	return nil
}

// SetShedState stores st at the holder and returns once its child applied
// it (V5). An error answer says the state was stored but not applied
// (Code: no_child, not_applied) or refused (stale_generation,
// bad_request); either way the shed is not forwarding on it.
func (k *Client) SetShedState(ctx context.Context, st ShedState) (*ApplyResult, error) {
	var r ApplyResult
	if err := k.do(ctx, CallSetShedState, st, &r, false, func() error {
		if r.Generation != st.Generation {
			return fmt.Errorf("%w: generation %d answers generation %d", ErrConnDead, r.Generation, st.Generation)
		}
		return nil
	}); err != nil {
		return nil, err
	}
	return &r, nil
}

// SetVfkit gives the holder vfkit's identity at spawn (V14).
func (k *Client) SetVfkit(ctx context.Context, v VfkitIdentity) (*Status, error) {
	var s Status
	if err := k.do(ctx, CallSetVfkit, v, &s, false); err != nil {
		return nil, err
	}
	return &s, nil
}

// Status reports the holder and its child.
func (k *Client) Status(ctx context.Context) (*Status, error) {
	var s Status
	if err := k.do(ctx, CallStatus, nil, &s, false, func() error {
		if s.HolderPID != k.id.PID || s.HolderStart != k.id.StartTime {
			return fmt.Errorf("%w: status names holder %d (start %d), not %d", ErrIdentity, s.HolderPID, s.HolderStart, k.id.PID)
		}
		return nil
	}); err != nil {
		return nil, err
	}
	return &s, nil
}

// ReplaceChild replaces the holder's child with one started from path
// (V6). An error answer child_failed means the network is closed.
func (k *Client) ReplaceChild(ctx context.Context, path string) (*Status, error) {
	var s Status
	if err := k.do(ctx, CallReplaceChild, ReplaceChildParams{Path: path}, &s, false); err != nil {
		return nil, err
	}
	return &s, nil
}

// Stop stops the holder: its child resets every guest connection and is
// reaped, then the holder exits. Stop returns nil only once the holder and
// the child are verified gone by their pids and start times.
//
// The child verified is the one the stop answer names: the holder answers
// only once it reaped the child it stopped, so a child restarted after a
// status is still the one checked. Without that answer (the holder failed
// to verify its child, or the connection ended first) Stop returns an
// error: the child cannot be verified. An answer is kept: Stop called
// again verifies the child it named.
func (k *Client) Stop(ctx context.Context) error {
	var r StopResult
	var stopErr error
	if k.stopped != nil {
		r = *k.stopped
	} else if stopErr = k.do(ctx, CallStop, nil, &r, false); stopErr == nil {
		k.stopped = &r
	}
	if err := WaitGone(ctx, k.procs, k.id.PID, k.id.StartTime); err != nil {
		return fmt.Errorf("vz-net helper: the holder is not verified gone: %w (stop: %v)", err, stopErr)
	}
	k.Close()
	if stopErr != nil {
		return fmt.Errorf("vz-net helper: the holder is gone but its stack child is not verified gone: %w", stopErr)
	}
	if r.ChildPID != 0 {
		if r.ChildStart == 0 {
			return fmt.Errorf("vz-net helper: the stop answer names child %d with no start time to verify it by", r.ChildPID)
		}
		if err := WaitGone(ctx, k.procs, r.ChildPID, r.ChildStart); err != nil {
			return fmt.Errorf("vz-net helper: the stack child is not verified gone: %w", err)
		}
	}
	return nil
}

// String names the holder for logs.
func (k *Client) String() string {
	return "vz-net holder " + strconv.Itoa(k.id.PID) + " (" + k.id.SocketDir + ")"
}
