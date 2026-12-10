// Package channel is the transport of the control channel between
// shed-server and its gate (plan 043 §3.5): one unix socket, each side
// checking the other's user with SO_PEERCRED, messages as internal/gate/control
// defines them (one JSON object per line, a request answered by a response
// with its id).
//
// The gate side is Serve: it accepts only connections whose peer is the
// server's user, requires hello first on each connection, and answers
// hello, set_state and status from a Backend (a *gate.Gate). The server side
// is Dial and Conn: it reports the peer's PID and user so the caller can
// check them against its record (plan 043 R16), and makes one call at a time.
package channel

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"net/netip"
	"sync"
	"time"

	"github.com/charliek/shed/internal/gate"
	"github.com/charliek/shed/internal/gate/control"
	"github.com/charliek/shed/internal/gate/gatetest"
	"github.com/charliek/shed/internal/version"
)

// Build is this binary's build as the gate reports it in hello and the
// server compares it (a gate of another build is replaced): the version and
// the commit it was built from, marked when the binary carries the gate's
// test seam (plan 045 G16), so a release server never adopts such a gate.
func Build() string {
	b := version.Version + " (" + version.GitCommit + ")"
	if gatetest.Built() {
		b += " +gatetest"
	}
	return b
}

// Peer is the process at the other end of a unix socket, as the kernel
// reports it (SO_PEERCRED): its PID and user when it connected or listened.
type Peer struct {
	PID int
	UID uint32
	GID uint32
}

// ErrPeerCredentials is wrapped when a socket's peer cannot be read.
var ErrPeerCredentials = errors.New("cannot read the socket peer's credentials")

// writeTimeout bounds one message write on either side.
const writeTimeout = 10 * time.Second

// Backend is what the gate side serves: a *gate.Gate.
type Backend interface {
	SetState(generation uint64, sheds map[netip.Addr]gate.ShedState) (gate.SetStateResult, error)
	Status() map[netip.Addr]gate.ShedStatus
	Generation() uint64
}

// ServeConfig configures the gate side.
type ServeConfig struct {
	Backend Backend
	// Build and Instance are hello's answer (Instance is the token the
	// server gave the gate when it started it).
	Build    string
	Instance string
	// AllowUID is the only peer user the gate accepts (the server's).
	AllowUID uint32
	// Logf logs refusals and trouble (default: nothing).
	Logf func(format string, args ...any)
	// peerCred reads a connection's peer (default SO_PEERCRED; tests).
	peerCred func(net.Conn) (Peer, error)
}

// Serve accepts connections on ln until ctx ends or ln fails, and serves
// each one. A connection whose peer is not AllowUID, or whose peer cannot be
// read, is closed unanswered. It closes ln before it returns and returns nil
// when ctx ended it.
func Serve(ctx context.Context, ln net.Listener, cfg ServeConfig) error {
	logf := cfg.Logf
	if logf == nil {
		logf = func(string, ...any) {}
	}
	cred := cfg.peerCred
	if cred == nil {
		cred = PeerOf
	}
	var wg sync.WaitGroup
	var mu sync.Mutex
	conns := map[net.Conn]struct{}{}
	stop := context.AfterFunc(ctx, func() {
		_ = ln.Close()
		mu.Lock()
		for c := range conns {
			_ = c.Close()
		}
		mu.Unlock()
	})
	defer func() {
		stop()
		_ = ln.Close()
		mu.Lock()
		for c := range conns {
			_ = c.Close()
		}
		mu.Unlock()
		wg.Wait()
	}()
	for {
		c, err := ln.Accept()
		if err != nil {
			if ctx.Err() != nil {
				return nil
			}
			var ne net.Error
			if errors.As(err, &ne) && ne.Timeout() {
				continue
			}
			return fmt.Errorf("control channel: accept: %w", err)
		}
		peer, err := cred(c)
		if err != nil {
			logf("control channel: refused a connection: %v", err)
			_ = c.Close()
			continue
		}
		if peer.UID != cfg.AllowUID {
			logf("control channel: refused a connection from pid %d, user %d (only user %d may connect)", peer.PID, peer.UID, cfg.AllowUID)
			_ = c.Close()
			continue
		}
		mu.Lock()
		conns[c] = struct{}{}
		mu.Unlock()
		wg.Add(1)
		go func() {
			defer wg.Done()
			defer func() {
				mu.Lock()
				delete(conns, c)
				mu.Unlock()
				_ = c.Close()
			}()
			serveConn(c, &cfg, logf)
		}()
	}
}

// serveConn answers one connection's requests in order until it ends or
// sends something the gate cannot read.
func serveConn(c net.Conn, cfg *ServeConfig, logf func(string, ...any)) {
	r := control.NewReader(c)
	greeted := false
	for {
		msg, err := r.Next()
		if err != nil {
			if !errors.Is(err, io.EOF) && !errors.Is(err, net.ErrClosed) {
				if errors.Is(err, control.ErrTooLarge) {
					_ = write(c, control.NewError(0, control.CodeTooLarge, err.Error()))
				}
				logf("control channel: read: %v", err)
			}
			return
		}
		req, err := control.DecodeRequest(msg)
		if err != nil {
			_ = write(c, control.NewError(0, control.CodeBadRequest, err.Error()))
			return
		}
		resp, keep := answer(req, cfg, &greeted)
		if err := write(c, resp); err != nil {
			logf("control channel: write: %v", err)
			return
		}
		if !keep {
			return
		}
	}
}

// answer answers one request; keep is false when the connection is to end
// after the answer (a version the gate does not speak, a call before hello).
func answer(req *control.Request, cfg *ServeConfig, greeted *bool) (resp *control.Response, keep bool) {
	result := func(v any) (*control.Response, bool) {
		r, err := control.NewResult(req.ID, v)
		if err != nil {
			return control.NewError(req.ID, control.CodeInternal, err.Error()), true
		}
		return r, true
	}
	switch req.Call {
	case control.CallHello:
		p, err := control.DecodeHelloParams(req.Params)
		if err != nil {
			return control.NewError(req.ID, control.CodeBadRequest, err.Error()), false
		}
		if p.Protocol != control.ProtocolVersion {
			return control.NewError(req.ID, control.CodeUnsupportedVersion,
				fmt.Sprintf("this gate speaks control protocol %d, not %d", control.ProtocolVersion, p.Protocol)), false
		}
		*greeted = true
		return result(control.HelloResult{Protocol: control.ProtocolVersion, Build: cfg.Build, Instance: cfg.Instance})
	case control.CallSetState, control.CallStatus:
		if !*greeted {
			return control.NewError(req.ID, control.CodeBadRequest, "hello first"), false
		}
	default:
		return control.NewError(req.ID, control.CodeUnknownCall, fmt.Sprintf("unknown call %q", req.Call)), true
	}
	if req.Call == control.CallStatus {
		if len(req.Params) > 0 && string(req.Params) != "null" && string(req.Params) != "{}" {
			return control.NewError(req.ID, control.CodeBadRequest, "status takes no parameters"), true
		}
		// Generation and the sheds are read separately: a set_state cannot
		// run between them, because this gate's set_state calls come over
		// these connections, which the server makes one at a time, and the
		// status is informational.
		return result(control.StatusResult{Generation: cfg.Backend.Generation(), Sheds: cfg.Backend.Status()})
	}
	p, err := control.DecodeSetStateParams(req.Params)
	if err != nil {
		return control.NewError(req.ID, control.CodeBadRequest, err.Error()), true
	}
	res, err := cfg.Backend.SetState(p.Generation, p.Sheds)
	switch {
	case errors.Is(err, gate.ErrStaleGeneration):
		return control.NewError(req.ID, control.CodeStaleGeneration, err.Error()), true
	case err != nil:
		return control.NewError(req.ID, control.CodeInternal, err.Error()), true
	}
	return result(res)
}

// write sends one message with a deadline.
func write(c net.Conn, msg any) error {
	data, err := control.Encode(msg)
	if err != nil {
		return err
	}
	return writeRaw(c, data)
}

func writeRaw(c net.Conn, data []byte) error {
	_ = c.SetWriteDeadline(time.Now().Add(writeTimeout))
	_, err := c.Write(data)
	_ = c.SetWriteDeadline(time.Time{})
	return err
}

// ErrConnDead is wrapped by a call on a connection that has ended.
var ErrConnDead = errors.New("the gate's control connection ended")

// Conn is the server's end of the control channel. It makes one call at a
// time. A call that fails for any reason other than the gate's own error
// answer (a time-out, a broken or ended connection, an answer that does not
// decode) ends the connection: the caller cannot know what the gate did.
type Conn struct {
	c    net.Conn
	peer Peer

	callMu sync.Mutex
	nextID uint64

	resps    chan *control.Response
	dead     chan struct{}
	deadOnce sync.Once
	deadErr  error
}

// Dial connects to the gate's socket at path and reads the peer's
// credentials. It does not check them: the caller compares the peer with
// the process it expects (plan 043 R16).
func Dial(ctx context.Context, path string) (*Conn, error) {
	var d net.Dialer
	c, err := d.DialContext(ctx, "unix", path)
	if err != nil {
		return nil, err
	}
	peer, err := PeerOf(c)
	if err != nil {
		_ = c.Close()
		return nil, err
	}
	return newConn(c, peer), nil
}

func newConn(c net.Conn, peer Peer) *Conn {
	k := &Conn{c: c, peer: peer, resps: make(chan *control.Response, 1), dead: make(chan struct{})}
	go k.readLoop()
	return k
}

// Peer is the gate process at the other end, as the kernel reported it at
// connect.
func (k *Conn) Peer() Peer { return k.peer }

// Dead is closed when the connection has ended (the gate exited or closed
// it, a call failed, or Close was called).
func (k *Conn) Dead() <-chan struct{} { return k.dead }

// Err is why the connection ended (nil while it has not).
func (k *Conn) Err() error {
	select {
	case <-k.dead:
		return k.deadErr
	default:
		return nil
	}
}

// Close ends the connection.
func (k *Conn) Close() { k.end(fmt.Errorf("%w: closed by the server", ErrConnDead)) }

func (k *Conn) end(err error) {
	k.deadOnce.Do(func() {
		k.deadErr = err
		close(k.dead)
		_ = k.c.Close()
	})
}

func (k *Conn) readLoop() {
	r := control.NewReader(k.c)
	for {
		msg, err := r.Next()
		if err != nil {
			if errors.Is(err, io.EOF) {
				err = fmt.Errorf("%w: the gate closed it", ErrConnDead)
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
			// An answer nobody asked for: the stream is out of step.
			k.end(fmt.Errorf("%w: an unexpected answer (id %d)", ErrConnDead, resp.ID))
			return
		}
	}
}

// call sends data (a request encoded with id) and waits for its answer. A
// failure other than the gate's error answer ends the connection.
func (k *Conn) call(ctx context.Context, id uint64, data []byte) (*control.Response, error) {
	select {
	case <-k.dead:
		return nil, k.deadErr
	default:
	}
	if err := writeRaw(k.c, data); err != nil {
		err = fmt.Errorf("%w: write: %v", ErrConnDead, err)
		k.end(err)
		return nil, err
	}
	return k.await(ctx, id)
}

// await waits for the answer to request id. An answer read before the
// connection ended is the answer, whichever the select sees first: a gate
// may answer and close at once (unsupported_version). A call whose context
// ends first is not answered, even if its answer came at the same moment:
// the connection ends, so nothing else is ever read from it.
func (k *Conn) await(ctx context.Context, id uint64) (*control.Response, error) {
	select {
	case resp := <-k.resps:
		return k.answered(id, resp)
	case <-k.dead:
		// readLoop queues an answer before it ends the connection.
		select {
		case resp := <-k.resps:
			return k.answered(id, resp)
		default:
			return nil, k.deadErr
		}
	case <-ctx.Done():
		err := fmt.Errorf("%w: no answer to request %d: %v", ErrConnDead, id, ctx.Err())
		k.end(err)
		return nil, err
	}
}

// answered checks that resp answers request id; one that does not ends the
// connection.
func (k *Conn) answered(id uint64, resp *control.Response) (*control.Response, error) {
	if resp.ID != id {
		err := fmt.Errorf("%w: the answer to request %d carries id %d", ErrConnDead, id, resp.ID)
		k.end(err)
		return nil, err
	}
	return resp, nil
}

// newID returns the next request id (under callMu).
func (k *Conn) newID() uint64 {
	k.nextID++
	return k.nextID
}

// Hello asks the gate for its protocol, build and instance token. A gate
// that speaks another protocol answers unsupported_version, which is
// returned as a *control.Error.
func (k *Conn) Hello(ctx context.Context) (control.HelloResult, error) {
	return k.HelloAs(ctx, control.ProtocolVersion)
}

// LegacyProtocolVersion is the control protocol before plan 045. The
// server speaks it only to authenticate a gate of that protocol (its hello
// answers the recorded instance token) so that it can stop and replace it;
// it never sends such a gate a state.
const LegacyProtocolVersion = 1

// HelloAs is Hello, offering protocol: ProtocolVersion, or
// LegacyProtocolVersion to authenticate an earlier gate. The answer must
// name the same protocol.
func (k *Conn) HelloAs(ctx context.Context, protocol int) (control.HelloResult, error) {
	k.callMu.Lock()
	defer k.callMu.Unlock()
	id := k.newID()
	req, err := control.NewRequest(id, control.CallHello, control.HelloParams{Protocol: protocol})
	if err != nil {
		return control.HelloResult{}, err
	}
	data, err := control.Encode(req)
	if err != nil {
		return control.HelloResult{}, err
	}
	resp, err := k.call(ctx, id, data)
	if err != nil {
		return control.HelloResult{}, err
	}
	if resp.Error != nil {
		return control.HelloResult{}, resp.Error
	}
	res, err := control.DecodeHelloResult(resp.Result)
	if err != nil {
		k.end(fmt.Errorf("%w: %v", ErrConnDead, err))
		return control.HelloResult{}, err
	}
	if res.Protocol != protocol {
		return res, &control.Error{Code: control.CodeUnsupportedVersion,
			Message: fmt.Sprintf("the gate speaks control protocol %d, this server %d", res.Protocol, protocol)}
	}
	return res, nil
}

// Status asks for each shed's state at the gate.
func (k *Conn) Status(ctx context.Context) (*control.StatusResult, error) {
	k.callMu.Lock()
	defer k.callMu.Unlock()
	id := k.newID()
	data, err := control.Encode(&control.Request{ID: id, Call: control.CallStatus})
	if err != nil {
		return nil, err
	}
	resp, err := k.call(ctx, id, data)
	if err != nil {
		return nil, err
	}
	if resp.Error != nil {
		return nil, resp.Error
	}
	res, err := control.DecodeStatusResult(resp.Result)
	if err != nil {
		k.end(fmt.Errorf("%w: %v", ErrConnDead, err))
		return nil, err
	}
	return res, nil
}

// SetState sends a set_state built for this connection: build is called
// with the request id to use and returns the encoded request
// (control.BuildSetState) and the generation it carries. The answer is
// checked against what was sent: the same generation, and a result for
// exactly the sheds sent.
func (k *Conn) SetState(ctx context.Context, build func(id uint64) (msg []byte, params *control.SetStateParams, err error)) (*control.SetStateResult, error) {
	k.callMu.Lock()
	defer k.callMu.Unlock()
	id := k.newID()
	data, params, err := build(id)
	if err != nil {
		return nil, err
	}
	resp, err := k.call(ctx, id, data)
	if err != nil {
		return nil, err
	}
	if resp.Error != nil {
		return nil, resp.Error
	}
	res, err := control.DecodeSetStateResult(resp.Result)
	if err == nil {
		err = checkSetStateResult(params, res)
	}
	if err != nil {
		err = fmt.Errorf("%w: set_state answer: %v", ErrConnDead, err)
		k.end(err)
		return nil, err
	}
	return res, nil
}

// checkSetStateResult checks that res answers p: its generation, and one
// result per shed sent, each loaded or refused.
func checkSetStateResult(p *control.SetStateParams, res *control.SetStateResult) error {
	if res.Generation != p.Generation {
		return fmt.Errorf("generation %d answers generation %d", res.Generation, p.Generation)
	}
	if len(res.Sheds) != len(p.Sheds) {
		return fmt.Errorf("%d shed results for %d sheds", len(res.Sheds), len(p.Sheds))
	}
	for addr := range p.Sheds {
		r, ok := res.Sheds[addr]
		if !ok {
			return fmt.Errorf("no result for the shed at %s", addr)
		}
		if r.State != gate.ShedLoaded && r.State != gate.ShedRefused {
			return fmt.Errorf("the shed at %s is %q", addr, r.State)
		}
	}
	return nil
}
