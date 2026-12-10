package helper

import (
	"context"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"testing"
	"time"

	"github.com/charliek/shed/internal/gate/control"
)

// The holder in this process, its children scripted: the protocol cases
// (the challenge, generations, acknowledgement after apply, the apply
// timeout, the order of a replacement) without real processes.

// scriptedChild is one child the fake spawner started.
type scriptedChild struct {
	pid     int
	version int
	// hold, when set, makes the child wait on release before it answers
	// each state.
	hold bool
	// deaf, when set, makes the child stop reading its pipe after its
	// hello; mute makes it never answer the hello.
	deaf bool
	mute bool
	// stuck: SIGKILL does not end it (it is never reaped). cutPipe: after
	// its hello it closes its end of the pipe and keeps running. garbage:
	// after its hello it sends a message the holder cannot read and keeps
	// reading its pipe. quit: after its hello it exits at once.
	stuck   bool
	cutPipe bool
	garbage bool
	quit    bool
	// applyErr, when set, makes it apply each state closed with this
	// error (as a gated child whose audit file cannot be opened).
	applyErr string
	// helloVfkit is the vfkit pid its hello carried.
	helloVfkit atomic.Int64
	release    chan struct{}
	states     chan uint64 // each state it received
	// got is each state it received, whole (plan 045: the credentials).
	gotMu   sync.Mutex
	got     []ShedState
	stopped chan struct{}
	exited  chan struct{}
	once    sync.Once
	conn    net.Conn
}

func (c *scriptedChild) exit() {
	c.once.Do(func() {
		_ = c.conn.Close()
		close(c.exited)
	})
}

func (c *scriptedChild) run() {
	p := newPipe(c.conn)
	defer c.exit()
	m, err := p.recv()
	if err != nil || m.Type != msgHello {
		return
	}
	c.helloVfkit.Store(int64(m.VfkitPID))
	if c.mute {
		<-c.exited
		return
	}
	if err := p.send(&pipeMsg{Type: msgHello, Version: c.version, PID: c.pid, Build: "scripted"}); err != nil {
		return
	}
	if c.quit {
		return
	}
	if c.deaf {
		<-c.exited
		return
	}
	if c.cutPipe {
		_ = c.conn.Close()
		<-c.exited
		return
	}
	if c.garbage {
		if err := p.send(&pipeMsg{}); err != nil { // a message with no type
			return
		}
	}
	for {
		m, err := p.recv()
		if err != nil {
			return
		}
		switch m.Type {
		case msgState:
			c.gotMu.Lock()
			c.got = append(c.got, *m.State)
			c.gotMu.Unlock()
			c.states <- m.State.Generation
			if c.hold {
				select {
				case <-c.release:
				case <-c.exited:
					return
				}
			}
			var names []string
			if m.State.Credentials != nil {
				for _, v := range m.State.Credentials.Values {
					names = append(names, v.Name)
				}
			}
			if err := p.send(&pipeMsg{Type: msgApplied, Generation: m.State.Generation, Active: c.applyErr == "", Error: c.applyErr, Credentials: names}); err != nil {
				return
			}
		case msgStop:
			close(c.stopped)
			_ = p.send(&pipeMsg{Type: msgStopped})
			return
		}
	}
}

// spawner starts scripted children and records the order of events.
type spawner struct {
	mu       sync.Mutex
	next     int
	children []*scriptedChild
	// configure, when set, shapes each new child before it runs.
	configure func(n int, c *scriptedChild)
	// overlap is set if a child was started while another had not exited.
	overlap bool
	fail    error
	// holder is the holder that spawned (plan 045 tests read its stored
	// state).
	holder *Holder
}

func (s *spawner) spawn(h *Holder, path string) (*childProc, error) {
	if _, err := os.Stat(path); err != nil {
		return nil, err
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.fail != nil {
		return nil, s.fail
	}
	s.holder = h
	for _, c := range s.children {
		select {
		case <-c.exited:
		default:
			s.overlap = true
		}
	}
	s.next++
	a, b := net.Pipe()
	sc := &scriptedChild{pid: 900000 + s.next, version: ChildProtocolVersion, release: make(chan struct{}),
		states: make(chan uint64, 16), stopped: make(chan struct{}), exited: make(chan struct{}), conn: b}
	if s.configure != nil {
		s.configure(s.next, sc)
	}
	s.children = append(s.children, sc)
	go sc.run()
	kill := sc.exit
	if sc.stuck {
		kill = func() {}
	}
	c := &childProc{pid: sc.pid, start: 1, path: path, pipe: newPipe(a), exited: sc.exited, kill: kill, startedAt: time.Now()}
	c.readPipe()
	go func() {
		<-sc.exited
		h.wakeRestart()
	}()
	return c, nil
}

func (s *spawner) child(n int) *scriptedChild {
	s.mu.Lock()
	defer s.mu.Unlock()
	if n > len(s.children) {
		return nil
	}
	return s.children[n-1]
}

func (s *spawner) count() int {
	s.mu.Lock()
	defer s.mu.Unlock()
	return len(s.children)
}

// inproc is a holder running in this process.
type inproc struct {
	t     *testing.T
	sp    *spawner
	dir   string
	exe   string
	cred  []byte
	id    Identity
	k     *Client // the launch connection's client
	procs Procs
	// ended is closed once RunHolder returned, why being its answer.
	ended chan struct{}
	why   string
}

// waitEnded waits for the holder to end and returns why.
func (ip *inproc) waitEnded(d time.Duration) (string, bool) {
	select {
	case <-ip.ended:
		return ip.why, true
	case <-time.After(d):
		return "", false
	}
}

func startInproc(t *testing.T, sp *spawner, mutate ...func(*HolderConfig)) *inproc {
	t.Helper()
	if sp == nil {
		sp = &spawner{}
	}
	exe, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	cred, _ := NewCredential()
	ip := &inproc{t: t, sp: sp, dir: shortDir(t), exe: exe, cred: cred, ended: make(chan struct{}), procs: SystemProcs()}
	serverEnd, holderEnd, err := socketpair()
	if err != nil {
		t.Fatal(err)
	}
	sc, err := net.FileConn(serverEnd)
	_ = serverEnd.Close()
	if err != nil {
		t.Fatal(err)
	}
	hc, err := net.FileConn(holderEnd)
	_ = holderEnd.Close()
	if err != nil {
		t.Fatal(err)
	}
	cfg := HolderConfig{Dir: ip.dir, GuestMAC: testMAC.String(), StartDeadline: time.Minute, ChildPath: exe,
		Launch: hc, ServerPID: os.Getpid(), Procs: ip.procs, Logf: t.Logf, spawn: sp.spawn}
	for _, m := range mutate {
		m(&cfg)
	}
	ctx, cancel := context.WithCancel(context.Background())
	go func() {
		why, err := RunHolder(ctx, cfg)
		if err != nil {
			why = "error: " + err.Error()
		}
		ip.why = why
		close(ip.ended)
	}()
	t.Cleanup(func() {
		cancel()
		if _, ok := ip.waitEnded(10 * time.Second); !ok {
			t.Error("the holder did not end")
		}
	})
	start, err := ip.procs.StartTime(os.Getpid())
	if err != nil {
		t.Fatal(err)
	}
	args, err := ip.procs.Args(os.Getpid())
	if err != nil {
		t.Fatal(err)
	}
	ip.id = Identity{SocketDir: ip.dir, Credential: cred, PID: os.Getpid(), StartTime: start, Argv: args}
	data, _ := control.Encode(launchCredential{Credential: hex.EncodeToString(cred)})
	if _, err := sc.Write(data); err != nil {
		t.Fatal(err)
	}
	ip.k = newClient(sc, ip.id, ip.procs)
	if err := ip.k.handshake(ip.ctx(), os.Getpid(), os.Getpid()); err != nil {
		t.Fatalf("launch handshake: %v", err)
	}
	t.Cleanup(ip.k.Close)
	return ip
}

func (ip *inproc) ctx() context.Context {
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	ip.t.Cleanup(cancel)
	return ctx
}

// raw is an unauthenticated connection to the control socket.
type raw struct {
	c  net.Conn
	r  *control.Reader
	id uint64
}

func (ip *inproc) dialRaw() *raw {
	ip.t.Helper()
	c, err := net.Dial("unix", filepath.Join(ip.dir, CtlSocketName))
	if err != nil {
		ip.t.Fatal(err)
	}
	ip.t.Cleanup(func() { _ = c.Close() })
	_ = c.SetDeadline(time.Now().Add(10 * time.Second))
	return &raw{c: c, r: control.NewReader(c)}
}

func (r *raw) call(t *testing.T, call string, p any) *control.Response {
	t.Helper()
	r.id++
	req, err := control.NewRequest(r.id, call, p)
	if err != nil {
		t.Fatal(err)
	}
	data, _ := control.Encode(req)
	if _, err := r.c.Write(data); err != nil {
		t.Fatal(err)
	}
	msg, err := r.r.Next()
	if err != nil {
		t.Fatalf("%s: %v", call, err)
	}
	resp, err := control.DecodeResponse(msg)
	if err != nil {
		t.Fatal(err)
	}
	return resp
}

// closed reports whether the holder closed r: end of file or a reset,
// never a read that only timed out (that fails the test).
func (r *raw) closed(t *testing.T) bool {
	t.Helper()
	_ = r.c.SetReadDeadline(time.Now().Add(5 * time.Second))
	_, err := r.r.Next()
	var ne net.Error
	switch {
	case err == nil:
		return false
	case errors.As(err, &ne) && ne.Timeout():
		t.Errorf("the holder left the connection open: %v", err)
		return false
	default:
		return errors.Is(err, io.EOF) || errors.Is(err, syscall.ECONNRESET) || errors.Is(err, net.ErrClosed)
	}
}

func nonce(t *testing.T) []byte {
	n, err := newNonce()
	if err != nil {
		t.Fatal(err)
	}
	return n
}

func TestHandshakeRefusals(t *testing.T) {
	ip := startInproc(t, nil)
	self := os.Getpid()

	t.Run("a wrong credential", func(t *testing.T) {
		wrong := ip.id
		wrong.Credential, _ = NewCredential()
		if _, err := Adopt(ip.ctx(), wrong, ip.procs); !errors.Is(err, ErrUnauthenticated) {
			t.Fatalf("adopt with a wrong credential: %v", err)
		}
	})
	t.Run("the right credential", func(t *testing.T) {
		k, err := Adopt(ip.ctx(), ip.id, ip.procs)
		if err != nil {
			t.Fatal(err)
		}
		k.Close()
	})
	t.Run("a replayed nonce and a replayed proof", func(t *testing.T) {
		r := ip.dialRaw()
		sn := nonce(t)
		resp := r.call(t, CallHello, HelloParams{Protocol: ProtocolVersion, Nonce: hex.EncodeToString(sn)})
		var hr HelloResult
		if resp.Error != nil || decodeStrict(resp.Result, &hr) != nil {
			t.Fatalf("hello: %+v", resp)
		}
		hn, _ := decodeNonce(hr.Nonce)
		good := hex.EncodeToString(proof(ip.cred, roleServer, ProtocolVersion, sn, hn, self, self))
		if resp := r.call(t, CallAuth, AuthParams{Proof: good}); resp.Error != nil {
			t.Fatalf("auth: %+v", resp.Error)
		}
		// The same hello again, on a new connection.
		r2 := ip.dialRaw()
		resp = r2.call(t, CallHello, HelloParams{Protocol: ProtocolVersion, Nonce: hex.EncodeToString(sn)})
		if resp.Error == nil || resp.Error.Code != CodeUnauthenticated || !r2.closed(t) {
			t.Fatalf("a replayed nonce: %+v", resp)
		}
		// A fresh hello, then the recorded proof: the holder's nonce is
		// new, so it does not check.
		r3 := ip.dialRaw()
		if resp := r3.call(t, CallHello, HelloParams{Protocol: ProtocolVersion, Nonce: hex.EncodeToString(nonce(t))}); resp.Error != nil {
			t.Fatal(resp.Error)
		}
		resp = r3.call(t, CallAuth, AuthParams{Proof: good})
		if resp.Error == nil || resp.Error.Code != CodeUnauthenticated || !r3.closed(t) {
			t.Fatalf("a replayed proof: %+v", resp)
		}
	})
	t.Run("a proof for another pid", func(t *testing.T) {
		// A proof made for a relay (another process's pid) fails.
		r := ip.dialRaw()
		sn := nonce(t)
		resp := r.call(t, CallHello, HelloParams{Protocol: ProtocolVersion, Nonce: hex.EncodeToString(sn)})
		var hr HelloResult
		_ = decodeStrict(resp.Result, &hr)
		hn, _ := decodeNonce(hr.Nonce)
		p := hex.EncodeToString(proof(ip.cred, roleServer, ProtocolVersion, sn, hn, self+1, self))
		if resp := r.call(t, CallAuth, AuthParams{Proof: p}); resp.Error == nil || resp.Error.Code != CodeUnauthenticated {
			t.Fatalf("a relayed proof: %+v", resp)
		}
	})
	t.Run("the holder's proof cannot be had for the server's", func(t *testing.T) {
		// The two roles' proofs differ, so a holder's answer is no
		// server proof.
		sn, hn := nonce(t), nonce(t)
		if string(proof(ip.cred, roleServer, 1, sn, hn, 1, 2)) == string(proof(ip.cred, roleHolder, 1, sn, hn, 1, 2)) {
			t.Fatal("the roles' proofs are equal")
		}
	})
	t.Run("another protocol version", func(t *testing.T) {
		r := ip.dialRaw()
		resp := r.call(t, CallHello, HelloParams{Protocol: ProtocolVersion + 1, Nonce: hex.EncodeToString(nonce(t))})
		if resp.Error == nil || resp.Error.Code != control.CodeUnsupportedVersion || !r.closed(t) {
			t.Fatalf("hello of another version: %+v", resp)
		}
		if !strings.Contains(resp.Error.Message, fmt.Sprint(ProtocolVersion)) {
			t.Fatalf("the refusal does not say this holder's version: %q", resp.Error.Message)
		}
	})
	t.Run("a call before the challenge", func(t *testing.T) {
		r := ip.dialRaw()
		resp := r.call(t, CallStatus, nil)
		if resp.Error == nil || !r.closed(t) {
			t.Fatalf("status before hello: %+v", resp)
		}
		r = ip.dialRaw()
		if resp := r.call(t, CallHello, HelloParams{Protocol: ProtocolVersion, Nonce: hex.EncodeToString(nonce(t))}); resp.Error != nil {
			t.Fatal(resp.Error)
		}
		resp = r.call(t, CallSetShedState, noneState(9))
		if resp.Error == nil || resp.Error.Code != CodeUnauthenticated || !r.closed(t) {
			t.Fatalf("set_shed_state before auth: %+v", resp)
		}
		if s := ip.status(); s.StoredGeneration == 9 {
			t.Fatal("an unauthenticated state was stored")
		}
	})
	t.Run("the credential never crosses the socket", func(t *testing.T) {
		r := ip.dialRaw()
		resp := r.call(t, CallHello, HelloParams{Protocol: ProtocolVersion, Nonce: hex.EncodeToString(nonce(t))})
		var hr HelloResult
		if resp.Error != nil || decodeStrict(resp.Result, &hr) != nil || hr.Protocol != ProtocolVersion {
			t.Fatalf("hello: %+v", resp)
		}
		if _, err := decodeNonce(hr.Nonce); err != nil {
			t.Fatalf("hello's nonce: %v", err)
		}
		if strings.Contains(string(resp.Result), hex.EncodeToString(ip.cred)) {
			t.Fatal("hello carries the credential")
		}
	})
}

// A server refuses a holder of another version (and one whose proof fails).
func TestServerRefusesAHolderOfAnotherVersion(t *testing.T) {
	dir := shortDir(t)
	ln, err := net.ListenUnix("unix", &net.UnixAddr{Name: filepath.Join(dir, CtlSocketName), Net: "unix"})
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	answer := func(hr HelloResult) {
		c, err := ln.Accept()
		if err != nil {
			return
		}
		defer c.Close()
		r := control.NewReader(c)
		msg, err := r.Next()
		if err != nil {
			return
		}
		req, err := control.DecodeRequest(msg)
		if err != nil {
			return
		}
		resp, _ := control.NewResult(req.ID, hr)
		data, _ := control.Encode(resp)
		_, _ = c.Write(data)
		_, _ = r.Next()
	}
	procs := SystemProcs()
	start, _ := procs.StartTime(os.Getpid())
	args, _ := procs.Args(os.Getpid())
	cred, _ := NewCredential()
	id := Identity{SocketDir: dir, Credential: cred, PID: os.Getpid(), StartTime: start, Argv: args}
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()

	go answer(HelloResult{Protocol: ProtocolVersion + 1, Nonce: hex.EncodeToString(nonce(t)), Phase: PhaseRunning})
	if _, err := Adopt(ctx, id, procs); !errors.Is(err, ErrUnsupportedVersion) {
		t.Fatalf("a holder of another version: %v", err)
	}
	// A holder that echoes the server's own nonce is refused too.
	go func() {
		c, err := ln.Accept()
		if err != nil {
			return
		}
		defer c.Close()
		r := control.NewReader(c)
		msg, _ := r.Next()
		req, err := control.DecodeRequest(msg)
		if err != nil {
			return
		}
		var hp HelloParams
		_ = decodeStrict(req.Params, &hp)
		resp, _ := control.NewResult(req.ID, HelloResult{Protocol: ProtocolVersion, Nonce: hp.Nonce, Phase: PhaseRunning})
		data, _ := control.Encode(resp)
		_, _ = c.Write(data)
		_, _ = r.Next()
	}()
	if _, err := Adopt(ctx, id, procs); !errors.Is(err, ErrUnauthenticated) {
		t.Fatalf("a holder echoing the nonce: %v", err)
	}
}

func (ip *inproc) status() *Status {
	ip.t.Helper()
	s, err := ip.k.Status(ip.ctx())
	if err != nil {
		ip.t.Fatalf("status: %v", err)
	}
	return s
}

// The acknowledgement comes only after the child applied the state.
func TestAckOnlyAfterApply(t *testing.T) {
	sp := &spawner{configure: func(_ int, c *scriptedChild) { c.hold = true }}
	ip := startInproc(t, sp)
	c := sp.child(1)
	done := make(chan *ApplyResult, 1)
	go func() {
		r, err := ip.k.SetShedState(ip.ctx(), noneState(1))
		if err != nil {
			t.Error(err)
		}
		done <- r
	}()
	select {
	case g := <-c.states:
		if g != 1 {
			t.Fatalf("the child got %d", g)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("the child got no state")
	}
	select {
	case <-done:
		t.Fatal("acknowledged before the child applied")
	case <-time.After(300 * time.Millisecond):
	}
	// Stored meanwhile, not active.
	k2, err := Adopt(ip.ctx(), ip.id, ip.procs)
	if err != nil {
		t.Fatal(err)
	}
	defer k2.Close()
	s, err := k2.Status(ip.ctx())
	if err != nil || s.StoredGeneration != 1 || s.PolicyActive {
		t.Fatalf("status while the child applies: %+v, %v", s, err)
	}
	close(c.release)
	select {
	case r := <-done:
		if r == nil || r.Generation != 1 || !r.PolicyActive {
			t.Fatalf("ack: %+v", r)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("no ack after the child applied")
	}
	if s := ip.status(); !s.PolicyActive || s.AppliedGeneration != 1 {
		t.Fatalf("status: %+v", s)
	}
}

// Generations strictly increase: an equal or older one is refused and
// changes nothing.
func TestStaleOrEqualGenerationRefused(t *testing.T) {
	sp := &spawner{}
	ip := startInproc(t, sp)
	if _, err := ip.k.SetShedState(ip.ctx(), noneState(5)); err != nil {
		t.Fatal(err)
	}
	<-sp.child(1).states
	for _, g := range []uint64{5, 4, 1} {
		t.Run(fmt.Sprintf("generation %d", g), func(t *testing.T) {
			_, err := ip.k.SetShedState(ip.ctx(), noneState(g))
			if Code(err) != control.CodeStaleGeneration {
				t.Fatalf("generation %d after 5: %v", g, err)
			}
		})
	}
	select {
	case g := <-sp.child(1).states:
		t.Fatalf("a refused generation reached the child: %d", g)
	default:
	}
	if s := ip.status(); s.StoredGeneration != 5 || s.AppliedGeneration != 5 {
		t.Fatalf("status: %+v", s)
	}
	if _, err := ip.k.SetShedState(ip.ctx(), ShedState{Generation: 6, Mode: "open"}); Code(err) != control.CodeBadRequest {
		t.Fatalf("a state the holder cannot read: %v", err)
	}
	if s := ip.status(); s.StoredGeneration != 5 {
		t.Fatalf("a refused state was stored: %+v", s)
	}
}

// A child that does not apply within the apply timeout is killed; its
// successor gets the newest state before anything else.
func TestApplyTimeoutKillsAndTheSuccessorGetsTheNewestState(t *testing.T) {
	sp := &spawner{configure: func(n int, c *scriptedChild) { c.hold = n == 1 }}
	ip := startInproc(t, sp)
	t0 := time.Now()
	_, err := ip.k.SetShedState(ip.ctx(), noneState(1))
	if Code(err) != CodeNotApplied {
		t.Fatalf("set_shed_state: %v", err)
	}
	if took := time.Since(t0); took < DefaultApplyTimeout {
		t.Fatalf("answered after %s, before the %s timeout", took, DefaultApplyTimeout)
	}
	select {
	case <-sp.child(1).exited:
	default:
		t.Fatal("the child that did not apply was not killed")
	}
	eventually(t, 5*time.Second, "the successor", func() bool {
		s := ip.status()
		return sp.count() == 2 && s.PolicyActive && s.AppliedGeneration == 1
	})
	if g := <-sp.child(2).states; g != 1 {
		t.Fatalf("the successor's first state: %d", g)
	}
	if sp.overlap {
		t.Fatal("two children ran at once")
	}
}

// A child that speaks another pipe protocol is killed and the network
// stays closed.
func TestChildOfAnotherPipeVersionIsRefused(t *testing.T) {
	sp := &spawner{}
	ip := startInproc(t, sp)
	if _, err := ip.k.SetShedState(ip.ctx(), noneState(1)); err != nil {
		t.Fatal(err)
	}
	sp.mu.Lock()
	sp.configure = func(_ int, c *scriptedChild) { c.version = ChildProtocolVersion + 1 }
	sp.mu.Unlock()
	_, err := ip.k.ReplaceChild(ip.ctx(), ip.exe)
	if Code(err) != CodeChildFailed {
		t.Fatalf("replace_child with a child of another pipe version: %v", err)
	}
	s := ip.status()
	if s.ChildPID != 0 || s.PolicyActive || !strings.Contains(s.ChildError, "pipe protocol") {
		t.Fatalf("status: %+v", s)
	}
	select {
	case <-sp.child(2).exited:
	case <-time.After(5 * time.Second):
		t.Fatal("the refused child was not killed")
	}
}

// replace_child: the old child is told to stop and is gone before the new
// one starts, and the new one gets the newest state first.
func TestReplaceChildIsOneAtATime(t *testing.T) {
	sp := &spawner{}
	ip := startInproc(t, sp)
	if _, err := ip.k.SetShedState(ip.ctx(), noneState(3)); err != nil {
		t.Fatal(err)
	}
	s, err := ip.k.ReplaceChild(ip.ctx(), ip.exe)
	if err != nil {
		t.Fatal(err)
	}
	old := sp.child(1)
	select {
	case <-old.stopped:
	default:
		t.Fatal("the old child was not told to stop (A5)")
	}
	if sp.overlap {
		t.Fatal("the new child started before the old one was gone")
	}
	if g := <-sp.child(2).states; g != 3 {
		t.Fatalf("the new child's first state: %d", g)
	}
	if s.ChildPID != sp.child(2).pid || !s.PolicyActive || s.AppliedGeneration != 3 {
		t.Fatalf("status: %+v", s)
	}
	if _, err := ip.k.ReplaceChild(ip.ctx(), "relative/path"); Code(err) != control.CodeBadRequest {
		t.Fatalf("a relative path: %v", err)
	}
	if _, err := ip.k.ReplaceChild(ip.ctx(), filepath.Join(ip.dir, "missing")); Code(err) != control.CodeBadRequest {
		t.Fatalf("a missing file: %v", err)
	}
	if s := ip.status(); s.ChildPID != sp.child(2).pid {
		t.Fatalf("a refused replace_child touched the child: %+v", s)
	}
}

// While no child runs a state is stored, not acknowledged, and the next
// child gets it.
func TestStateWithNoChildIsStored(t *testing.T) {
	sp := &spawner{}
	ip := startInproc(t, sp, func(c *HolderConfig) { c.BackoffMin, c.BackoffMax = 100*time.Millisecond, 100*time.Millisecond })
	// No successor can start until the test lets it.
	sp.mu.Lock()
	sp.fail = errors.New("held by the test")
	sp.mu.Unlock()
	sp.child(1).exit()
	eventually(t, 5*time.Second, "the child's exit seen", func() bool { return ip.status().ChildPID == 0 })
	_, err := ip.k.SetShedState(ip.ctx(), noneState(1))
	if Code(err) != CodeNoChild {
		t.Fatalf("set_shed_state with no child: %v (code %q), want %s", err, Code(err), CodeNoChild)
	}
	if s := ip.status(); s.StoredGeneration != 1 || s.ChildPID != 0 || s.PolicyActive {
		t.Fatalf("status with no child: %+v", s)
	}
	sp.mu.Lock()
	sp.fail = nil
	sp.mu.Unlock()
	eventually(t, 5*time.Second, "the restarted child on generation 1", func() bool {
		s := ip.status()
		return s.ChildPID != 0 && s.AppliedGeneration == 1 && s.PolicyActive
	})
	if sp.count() != 2 {
		t.Fatalf("%d children started, want 2", sp.count())
	}
	if g := <-sp.child(2).states; g != 1 {
		t.Fatalf("the successor's first state: %d", g)
	}
}

// The holder ends by itself: the deadline, and the launch connection.
func TestInprocHolderEnds(t *testing.T) {
	t.Run("start deadline", func(t *testing.T) {
		ip := startInproc(t, nil, func(c *HolderConfig) { c.StartDeadline = 300 * time.Millisecond })
		why, ok := ip.waitEnded(5 * time.Second)
		if !ok {
			t.Fatal("the holder outlived its deadline")
		}
		if !strings.Contains(why, "deadline") {
			t.Fatalf("ended: %s", why)
		}
		if _, err := os.Lstat(filepath.Join(ip.dir, NICSocketName)); !errors.Is(err, os.ErrNotExist) {
			t.Fatalf("the NIC socket is left: %v", err)
		}
	})
	t.Run("launch connection", func(t *testing.T) {
		sp := &spawner{}
		ip := startInproc(t, sp)
		ip.k.Close()
		why, ok := ip.waitEnded(5 * time.Second)
		if !ok {
			t.Fatal("the holder outlived its launch connection")
		}
		if !strings.Contains(why, "launch connection") {
			t.Fatalf("ended: %s", why)
		}
		select {
		case <-sp.child(1).stopped:
		default:
			t.Fatal("the child was not stopped")
		}
	})
	t.Run("the start deadline bounds startup", func(t *testing.T) {
		// A launch connection that sends no credential, and a first
		// child that never says hello: each ends at the start deadline,
		// not at the longer wait, and leaves nothing behind.
		for _, mute := range []bool{false, true} {
			dir := shortDir(t)
			serverEnd, holderEnd, _ := socketpair()
			sc, _ := net.FileConn(serverEnd)
			hc, _ := net.FileConn(holderEnd)
			_ = serverEnd.Close()
			_ = holderEnd.Close()
			sp := &spawner{configure: func(_ int, c *scriptedChild) { c.mute = true }}
			if mute {
				cred, _ := NewCredential()
				data, _ := control.Encode(launchCredential{Credential: hex.EncodeToString(cred)})
				_, _ = sc.Write(data)
			}
			exe, _ := os.Executable()
			t0 := time.Now()
			_, err := RunHolder(context.Background(), HolderConfig{Dir: dir, GuestMAC: testMAC.String(),
				StartDeadline: 300 * time.Millisecond, ChildPath: exe, Launch: hc, Procs: SystemProcs(), Logf: t.Logf,
				ApplyTimeout: 5 * time.Second, spawn: sp.spawn})
			_ = sc.Close()
			if err == nil {
				t.Fatalf("mute child %v: the holder started", mute)
			}
			if took := time.Since(t0); took > 2*time.Second {
				t.Fatalf("mute child %v: startup took %s past a 300ms deadline", mute, took)
			}
			for _, name := range []string{NICSocketName, CtlSocketName} {
				if _, err := os.Lstat(filepath.Join(dir, name)); !errors.Is(err, os.ErrNotExist) {
					t.Fatalf("mute child %v: %s left: %v", mute, name, err)
				}
			}
			for i := 1; i <= sp.count(); i++ {
				select {
				case <-sp.child(i).exited:
				default:
					t.Fatalf("mute child %v: child %d left running", mute, i)
				}
			}
		}
	})
	t.Run("a bad credential", func(t *testing.T) {
		serverEnd, holderEnd, _ := socketpair()
		sc, _ := net.FileConn(serverEnd)
		hc, _ := net.FileConn(holderEnd)
		_ = serverEnd.Close()
		_ = holderEnd.Close()
		defer sc.Close()
		data, _ := control.Encode(launchCredential{Credential: "abcd"})
		_, _ = sc.Write(data)
		_, err := RunHolder(context.Background(), HolderConfig{Dir: shortDir(t), GuestMAC: testMAC.String(),
			StartDeadline: time.Minute, ChildPath: "/bin/true", Launch: hc, Procs: SystemProcs(), Logf: t.Logf})
		if err == nil {
			t.Fatal("a holder ran with a short credential")
		}
	})
	t.Run("an open directory", func(t *testing.T) {
		dir := shortDir(t)
		if err := os.Chmod(dir, 0o755); err != nil {
			t.Fatal(err)
		}
		serverEnd, holderEnd, _ := socketpair()
		sc, _ := net.FileConn(serverEnd)
		hc, _ := net.FileConn(holderEnd)
		_ = serverEnd.Close()
		_ = holderEnd.Close()
		defer sc.Close()
		cred, _ := NewCredential()
		data, _ := control.Encode(launchCredential{Credential: hex.EncodeToString(cred)})
		_, _ = sc.Write(data)
		_, err := RunHolder(context.Background(), HolderConfig{Dir: dir, GuestMAC: testMAC.String(),
			StartDeadline: time.Minute, ChildPath: "/bin/true", Launch: hc, Procs: SystemProcs(), Logf: t.Logf})
		if err == nil || !strings.Contains(err.Error(), "open to others") {
			t.Fatalf("a directory open to others: %v", err)
		}
	})
}

// nicArgNames compares the socket path whole, in vfkit's grammar.
func TestNICArgNamesTheSocketExactly(t *testing.T) {
	const nic = "/tmp/shed/nic.sock"
	for _, tc := range []struct {
		arg  string
		want bool
	}{
		{"virtio-net,unixSocketPath=/tmp/shed/nic.sock", true},
		{"virtio-net,unixSocketPath=/tmp/shed/nic.sock,mac=52:54:00:aa:bb:cc", true},
		{"virtio-net,mac=52:54:00:aa:bb:cc,unixSocketPath=/tmp/shed/nic.sock", true},
		{"virtio-net,unixSocketPath=/tmp/shed/nic.sock.old", false},
		{"virtio-net,unixSocketPath=/tmp/shed/nic.sock.old,mac=52:54:00:aa:bb:cc", false},
		{"virtio-net,unixSocketPath=/tmp/shed/nic.soc", false},
		{"virtio-net,unixSocketPath=/x/tmp/shed/nic.sock", false},
		{"virtio-net,unixSocketPath=/tmp/shed/nic.sock,unixSocketPath=/tmp/shed/nic.sock", false},
		{"virtio-net,unixSocketPath=/tmp/shed/nic.sock,unixSocketPath=/elsewhere", false},
		{"virtio-net,nat,unixSocketPath=/tmp/shed/nic.sock", false},
		{"virtio-net,fd=4,unixSocketPath=/tmp/shed/nic.sock", false},
		{"virtio-blk,unixSocketPath=/tmp/shed/nic.sock", false},
		{"virtio-net", false},
		{"", false},
		{"xvirtio-net,unixSocketPath=/tmp/shed/nic.sock", false},
	} {
		t.Run(tc.arg, func(t *testing.T) {
			if got := nicArgNames(tc.arg, nic); got != tc.want {
				t.Errorf("nicArgNames(%q) = %v, want %v", tc.arg, got, tc.want)
			}
		})
	}
	if nicArgNames("virtio-net,unixSocketPath=/tmp/a,b/nic.sock", "/tmp/a,b/nic.sock") {
		t.Error("a path with a comma passed")
	}
}

// vfkitProcs is the system's processes plus one stand-in vfkit, so the
// holder can take an identity without a process.
type vfkitProcs struct {
	Procs
	pid   int
	start uint64
	argv  []string
	exit  chan struct{}
	// argsGone: vfkit exits between its start time and its argv.
	argsGone bool
}

func newVfkitProcs(nicArg string) *vfkitProcs {
	return &vfkitProcs{Procs: SystemProcs(), pid: 1 << 22, start: 42,
		argv: []string{"vfkit", "--device", nicArg}, exit: make(chan struct{})}
}

func (v *vfkitProcs) StartTime(pid int) (uint64, error) {
	if pid == v.pid {
		return v.start, nil
	}
	return v.Procs.StartTime(pid)
}

func (v *vfkitProcs) Args(pid int) ([]string, error) {
	if pid == v.pid && v.argsGone {
		return nil, ErrNoProcess
	}
	if pid == v.pid {
		return v.argv, nil
	}
	return v.Procs.Args(pid)
}

func (v *vfkitProcs) WatchExit(pid int, start uint64) (<-chan struct{}, func(), error) {
	if pid == v.pid {
		return v.exit, func() {}, nil
	}
	return v.Procs.WatchExit(pid, start)
}

func (v *vfkitProcs) identity() VfkitIdentity {
	return VfkitIdentity{PID: v.pid, StartTime: v.start, NICArg: v.argv[2]}
}

// The start deadline and vfkit's registration are decided together: after
// the deadline no identity is taken (whether or not the timer has run),
// and a timely one is never undone by the expiry.
func TestVfkitDeadlineDecidedWithTheCommit(t *testing.T) {
	newH := func(t *testing.T) (*Holder, *vfkitProcs) {
		dir := shortDir(t)
		vp := newVfkitProcs("virtio-net,unixSocketPath=" + NICPath(dir))
		a, b := net.Pipe()
		t.Cleanup(func() { _ = a.Close(); _ = b.Close() })
		h, err := newHolder(HolderConfig{Dir: dir, GuestMAC: testMAC.String(), StartDeadline: time.Minute,
			ChildPath: "/bin/true", Launch: a, Procs: vp, Logf: t.Logf})
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { h.finish("test over") })
		return h, vp
	}
	t.Run("late", func(t *testing.T) {
		h, vp := newH(t)
		h.deadline = time.Now().Add(-time.Millisecond) // the timer has not run
		_, e, after := h.setVfkit(vp.identity())
		if e == nil || e.Code != CodeStopping || !strings.Contains(after, "deadline") {
			t.Fatalf("a late identity: %+v, after %q", e, after)
		}
		if h.snapshot().Vfkit != nil {
			t.Fatal("a late identity was stored")
		}
	})
	t.Run("timely", func(t *testing.T) {
		h, vp := newH(t)
		if _, e, _ := h.setVfkit(vp.identity()); e != nil {
			t.Fatalf("a timely identity: %+v", e)
		}
		h.finishWithoutVfkit(h.deadlineWhy()) // the expiry, after the commit
		if h.isDone() {
			t.Fatal("the expiry ended a holder that has vfkit's identity")
		}
	})
	t.Run("vfkit exits during the argv lookup", func(t *testing.T) {
		h, vp := newH(t)
		vp.argsGone = true
		_, e, after := h.setVfkit(vp.identity())
		if e == nil || e.Code != CodeVfkitGone || after == "" {
			t.Fatalf("vfkit gone at its argv: %+v, after %q", e, after)
		}
	})
	t.Run("no connection is taken once the holder ends", func(t *testing.T) {
		h, _ := newH(t)
		a, b := net.Pipe()
		defer a.Close()
		defer b.Close()
		h.finish("test")
		if h.track(a) {
			t.Fatal("a connection was registered after the holder ended")
		}
	})
	t.Run("after the expiry", func(t *testing.T) {
		h, vp := newH(t)
		h.finishWithoutVfkit(h.deadlineWhy())
		if _, e, _ := h.setVfkit(vp.identity()); e == nil || e.Code != CodeStopping {
			t.Fatalf("an identity after the expiry: %+v", e)
		}
		if h.snapshot().Vfkit != nil {
			t.Fatal("an identity was stored after the expiry")
		}
	})
}

// A child that cannot be told vfkit's pid is replaced (gone first), and
// its successor's hello carries the stored pid.
func TestVfkitPIDUndeliveredReplacesTheChild(t *testing.T) {
	sp := &spawner{configure: func(n int, c *scriptedChild) { c.deaf = n == 1 }}
	var vp *vfkitProcs
	ip := startInproc(t, sp, func(c *HolderConfig) {
		vp = newVfkitProcs("virtio-net,unixSocketPath=" + NICPath(c.Dir))
		c.Procs = vp
	})
	s, err := ip.k.SetVfkit(ip.ctx(), vp.identity())
	if err != nil {
		t.Fatalf("set_vfkit: %v", err)
	}
	select {
	case <-sp.child(1).exited:
	default:
		t.Fatal("the child that missed vfkit's pid still runs")
	}
	if sp.count() != 2 || sp.overlap {
		t.Fatalf("%d children, overlap %v", sp.count(), sp.overlap)
	}
	if got := int(sp.child(2).helloVfkit.Load()); got != vp.pid {
		t.Fatalf("the successor's hello carries vfkit pid %d, want %d", got, vp.pid)
	}
	if s.ChildPID != sp.child(2).pid || s.Vfkit == nil || s.Vfkit.PID != vp.pid {
		t.Fatalf("status: %+v", s)
	}
}

// A lookup error that is not a missing file (a directory not searchable for
// now) does not stop restarts for good.
func TestRestartRetriesATemporaryLookupError(t *testing.T) {
	if os.Geteuid() == 0 {
		t.Skip("root searches any directory")
	}
	sub := filepath.Join(t.TempDir(), "bin")
	if err := os.Mkdir(sub, 0o700); err != nil {
		t.Fatal(err)
	}
	exe := filepath.Join(sub, "shed-server")
	if err := os.WriteFile(exe, nil, 0o700); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.Chmod(sub, 0o700) })
	sp := &spawner{}
	ip := startInproc(t, sp, func(c *HolderConfig) {
		c.ChildPath = exe
		c.BackoffMin, c.BackoffMax = 50*time.Millisecond, 50*time.Millisecond
	})
	if err := os.Chmod(sub, 0); err != nil {
		t.Fatal(err)
	}
	sp.child(1).exit()
	eventually(t, 5*time.Second, "the lookup error reported", func() bool {
		return strings.Contains(ip.status().ChildError, "cannot be looked up")
	})
	if err := os.Chmod(sub, 0o700); err != nil {
		t.Fatal(err)
	}
	eventually(t, 5*time.Second, "a restarted child", func() bool {
		s := ip.status()
		return s.ChildPID != 0 && sp.count() == 2
	})
}

// A call waiting for the call in flight gives up on its own context and
// leaves that call and the connection alone; a call whose context has
// ended is not sent.
func TestACallGivesUpOnItsContext(t *testing.T) {
	sp := &spawner{configure: func(_ int, c *scriptedChild) { c.hold = true }}
	ip := startInproc(t, sp, func(c *HolderConfig) { c.ApplyTimeout = 10 * time.Second })
	done := make(chan error, 1)
	go func() {
		_, err := ip.k.SetShedState(ip.ctx(), noneState(1))
		done <- err
	}()
	select {
	case <-sp.child(1).states:
	case err := <-done:
		t.Fatalf("set_shed_state returned before the child got the state: %v", err)
	case <-time.After(5 * time.Second):
		t.Fatal("the child got no state")
	}
	ctx, cancel := context.WithTimeout(context.Background(), 50*time.Millisecond)
	defer cancel()
	t0 := time.Now()
	_, err := ip.k.Status(ctx)
	if !errors.Is(err, context.DeadlineExceeded) {
		t.Fatalf("status behind a call in flight: %v", err)
	}
	if took := time.Since(t0); took > time.Second {
		t.Fatalf("status waited %s for the call in flight", took)
	}
	if ip.k.Err() != nil {
		t.Fatalf("giving up ended the connection: %v", ip.k.Err())
	}
	close(sp.child(1).release)
	if err := <-done; err != nil {
		t.Fatalf("the call in flight: %v", err)
	}
	cctx, ccancel := context.WithCancel(context.Background())
	ccancel()
	if _, err := ip.k.SetShedState(cctx, noneState(2)); !errors.Is(err, context.Canceled) {
		t.Fatalf("a call with its context ended: %v", err)
	}
	if s := ip.status(); s.StoredGeneration != 1 {
		t.Fatalf("a call with its context ended was sent: %+v", s)
	}
	select {
	case g := <-sp.child(1).states:
		t.Fatalf("the child got generation %d", g)
	default:
	}
}

// A stop owns its answer: vfkit exiting between the stop's decision and
// the write of its answer (the server stops vfkit first) does not close
// the connection before the answer naming the child it reaped is written.
func TestStopAnswerWrittenBeforeShutdownClosesIt(t *testing.T) {
	sp := &spawner{}
	var vp *vfkitProcs
	ip := startInproc(t, sp, func(c *HolderConfig) {
		vp = newVfkitProcs("virtio-net,unixSocketPath=" + NICPath(c.Dir))
		c.Procs = vp
	})
	if _, err := ip.k.SetVfkit(ip.ctx(), vp.identity()); err != nil {
		t.Fatalf("set_vfkit: %v", err)
	}
	testHookStopAnswered = func() {
		close(vp.exit)                     // vfkit exits now
		time.Sleep(300 * time.Millisecond) // the holder's shutdown runs meanwhile
	}
	t.Cleanup(func() { testHookStopAnswered = nil })
	var r StopResult
	if err := ip.k.do(ip.ctx(), CallStop, nil, &r, false); err != nil {
		t.Fatalf("the stop's answer was lost: %v", err)
	}
	if r.ChildPID != sp.child(1).pid {
		t.Fatalf("the stop's answer names child %d, want %d", r.ChildPID, sp.child(1).pid)
	}
	if _, ok := ip.waitEnded(5 * time.Second); !ok {
		t.Fatal("the holder did not end")
	}
}

// A child whose control pipe the holder can no longer read (it sent what
// does not parse) is retired, by the pipe's close, and a successor takes
// the stored state; never two at once.
func TestChildWithABrokenPipeIsRetired(t *testing.T) {
	sp := &spawner{configure: func(n int, c *scriptedChild) { c.garbage = n == 1 }}
	ip := startInproc(t, sp, func(c *HolderConfig) { c.BackoffMin, c.BackoffMax = 20*time.Millisecond, 20*time.Millisecond })
	select {
	case <-sp.child(1).exited:
	case <-time.After(5 * time.Second):
		t.Fatal("the child whose pipe broke still runs")
	}
	eventually(t, 5*time.Second, "a successor", func() bool { return sp.count() == 2 && ip.status().ChildPID == sp.child(2).pid })
	r, err := ip.k.SetShedState(ip.ctx(), noneState(1))
	if err != nil || !r.PolicyActive {
		t.Fatalf("the successor's state: %+v, %v", r, err)
	}
	if sp.overlap {
		t.Fatal("two children ran at once")
	}
}

// A first child that says its hello and exits at once: its hello is still
// read (it was sent), the holder comes up, and a successor runs.
// Probabilistic (it races the exit): TestWaitMsgAfterTheChildExited is the deterministic proof.
func TestChildThatExitsAfterItsHello(t *testing.T) {
	sp := &spawner{configure: func(n int, c *scriptedChild) { c.quit = n == 1 }}
	ip := startInproc(t, sp, func(c *HolderConfig) { c.BackoffMin, c.BackoffMax = 20*time.Millisecond, 20*time.Millisecond })
	eventually(t, 5*time.Second, "a successor", func() bool { return sp.count() == 2 && ip.status().ChildPID == sp.child(2).pid })
	r, err := ip.k.SetShedState(ip.ctx(), noneState(1))
	if err != nil || !r.PolicyActive {
		t.Fatalf("the successor's state: %+v, %v", r, err)
	}
	if sp.overlap {
		t.Fatal("two children ran at once")
	}
}

// waitMsg with the child gone (deterministic, unlike the end-to-end case
// above): a hello it queued before its exit is returned whichever the
// select sees first; with no hello, the wait ends once the pipe's messages
// do; an acknowledgement is not waited for (the exit ends that wait at
// once, the pipe still open).
func TestWaitMsgAfterTheChildExited(t *testing.T) {
	exited := make(chan struct{})
	close(exited)
	cases := []struct {
		name   string
		typ    string
		queued []*pipeMsg
		closed bool // msgs closed: the pipe ended
		tries  int
		hello  bool // want the hello; otherwise errChildExited within 1s
	}{
		{name: "queued hello then exit", typ: msgHello, queued: []*pipeMsg{{Type: msgHello, Version: ChildProtocolVersion}}, closed: true, tries: 1000, hello: true},
		{name: "exit with no hello", typ: msgHello, closed: true, tries: 1},
		{name: "applied with exit and open pipe", typ: msgApplied, tries: 1},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			for i := range tc.tries {
				c := &childProc{msgs: make(chan *pipeMsg, 16), exited: exited}
				for _, m := range tc.queued {
					c.msgs <- m
				}
				if tc.closed {
					close(c.msgs)
				}
				start := time.Now()
				m, err := c.waitMsg(tc.typ, 1, 5*time.Second)
				if tc.hello {
					if err != nil || m.Type != msgHello {
						t.Fatalf("try %d: the queued hello: %+v, %v", i, m, err)
					}
					continue
				}
				if !errors.Is(err, errChildExited) {
					t.Fatalf("try %d: %+v, %v, want %v", i, m, err, errChildExited)
				}
				if d := time.Since(start); d > time.Second {
					t.Fatalf("try %d: waited %s for a gone child", i, d)
				}
			}
		})
	}
}

// A child that could not be told vfkit's pid and is not reaped after
// SIGKILL: the registration is reported incomplete (an error, the network
// closed), the identity kept for the next child's hello.
func TestVfkitPIDUndeliveredAndChildNotReaped(t *testing.T) {
	sp := &spawner{configure: func(n int, c *scriptedChild) {
		if n == 1 {
			c.cutPipe, c.stuck = true, true
			t.Cleanup(c.exit)
		}
	}}
	var vp *vfkitProcs
	ip := startInproc(t, sp, func(c *HolderConfig) {
		vp = newVfkitProcs("virtio-net,unixSocketPath=" + NICPath(c.Dir))
		c.Procs = vp
		c.reapWait = 100 * time.Millisecond
	})
	_, err := ip.k.SetVfkit(ip.ctx(), vp.identity())
	if Code(err) != CodeChildFailed {
		t.Fatalf("set_vfkit with the child neither told nor reaped: %v (code %q)", err, Code(err))
	}
	s := ip.status()
	if s.PolicyActive || s.ChildError == "" || s.Vfkit == nil || s.Vfkit.PID != vp.pid {
		t.Fatalf("status: %+v", s)
	}
	if sp.count() != 1 {
		t.Fatalf("%d children started while the first is not reaped", sp.count())
	}
	// Asked again before any child has been told: still incomplete.
	if _, err := ip.k.SetVfkit(ip.ctx(), vp.identity()); Code(err) != CodeChildFailed {
		t.Fatalf("set_vfkit again with no child told: %v (code %q)", err, Code(err))
	}
	// The first child exits; its successor's hello carries vfkit's pid,
	// and only then is the same registration answered as done.
	sp.child(1).exit()
	eventually(t, 5*time.Second, "a successor", func() bool { return sp.count() == 2 && ip.status().ChildPID == sp.child(2).pid })
	if got := int(sp.child(2).helloVfkit.Load()); got != vp.pid {
		t.Fatalf("the successor's hello carries vfkit pid %d, want %d", got, vp.pid)
	}
	if _, err := ip.k.SetVfkit(ip.ctx(), vp.identity()); err != nil {
		t.Fatalf("set_vfkit again once a child was told: %v", err)
	}
}

// A replacement that starts but applies the stored state closed (a gated
// child whose audit file it cannot open) is reported so: the answer says
// it does not forward, and why.
func TestReplacementThatAppliesClosedIsReported(t *testing.T) {
	sp := &spawner{configure: func(n int, c *scriptedChild) {
		if n == 2 {
			c.applyErr = "the audit file cannot be opened"
		}
	}}
	ip := startInproc(t, sp)
	if r, err := ip.k.SetShedState(ip.ctx(), noneState(1)); err != nil || !r.PolicyActive {
		t.Fatalf("set_shed_state: %+v, %v", r, err)
	}
	s, err := ip.k.ReplaceChild(ip.ctx(), ip.exe)
	if err != nil {
		t.Fatalf("replace_child: %v", err)
	}
	if s.ChildPID != sp.child(2).pid || s.PolicyActive || s.AppliedGeneration != 1 || !strings.Contains(s.ChildError, "the audit file cannot be opened") {
		t.Fatalf("the replacement's answer: %+v", s)
	}
}

// A child the holder has reaped but not yet forgotten (its restart has not
// run) is never reported forwarding.
func TestReapedChildIsNotReportedForwarding(t *testing.T) {
	sp := &spawner{}
	a, b := net.Pipe()
	t.Cleanup(func() { _ = a.Close(); _ = b.Close() })
	h, err := newHolder(HolderConfig{Dir: shortDir(t), GuestMAC: testMAC.String(), StartDeadline: time.Minute,
		ChildPath: os.Args[0], Launch: a, Logf: t.Logf, spawn: sp.spawn})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { h.finish("test over") })
	h.opMu.Lock()
	defer h.opMu.Unlock()
	st := noneState(1)
	h.state = &st
	h.setSnap(func(s *Status) { s.StoredGeneration = 1 })
	if err := h.startChildLocked(); err != nil {
		t.Fatal(err)
	}
	if s := h.snapshot(); !s.PolicyActive {
		t.Fatalf("the running child: %+v", s)
	}
	sp.child(1).exit()
	<-sp.child(1).exited
	// opMu is held: the restart, which forgets the child, cannot run.
	if s := h.snapshot(); s.PolicyActive {
		t.Fatalf("a reaped child reported forwarding: %+v", s)
	}
}

// A child that does not apply a state and is not reaped after SIGKILL is
// not reported killed: the answer and the status say it is not verified
// gone, and no successor starts.
func TestApplyTimeoutWithTheChildNotReaped(t *testing.T) {
	sp := &spawner{configure: func(n int, c *scriptedChild) {
		if n == 1 {
			c.hold, c.stuck = true, true
			t.Cleanup(c.exit)
		}
	}}
	ip := startInproc(t, sp, func(c *HolderConfig) {
		c.ApplyTimeout = 200 * time.Millisecond
		c.reapWait = 100 * time.Millisecond
	})
	_, err := ip.k.SetShedState(ip.ctx(), noneState(1))
	if Code(err) != CodeNotApplied || !strings.Contains(err.Error(), "not verified gone") {
		t.Fatalf("set_shed_state: %v", err)
	}
	s := ip.status()
	if s.PolicyActive || !strings.Contains(s.ChildError, "not verified gone") || s.ChildPID != sp.child(1).pid {
		t.Fatalf("status: %+v", s)
	}
	time.Sleep(200 * time.Millisecond)
	if sp.count() != 1 {
		t.Fatalf("%d children started while the first is not reaped", sp.count())
	}
}
