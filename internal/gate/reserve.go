package gate

import (
	"context"
	"errors"
	"fmt"
	"net/netip"
	"sync"
	"sync/atomic"
)

// The pre-connection admission (plan 044 V8). A front end that sees a
// guest's TCP connection before its handshake completes (the VZ stack, at
// the guest's SYN) calls Admit with the guest's address and the
// destination it asked for, before it makes the guest's endpoint:
//
//	r, err := g.Admit(src, dst)
//	if err != nil { /* reset the SYN */ }
//	if err := r.Connect(ctx); err != nil { /* reset the SYN */ }  // optional
//	ep, err := /* complete the guest's handshake, aborting if r.Done() closes */
//	if err != nil { r.Cancel(); return }
//	r.Serve(guestConn(ep))  // blocks until the connection ends
//
// A reservation is tracked against the shed's incarnation like an open
// connection: a gated shed's counts toward MaxConnsPerShed, and a state
// change that no longer admits it revokes it as it revokes an open
// connection (R14): its upstream (when Connect made one) is closed, Done
// is closed, and a later Serve resets the guest's connection at once. So
// a revocation that lands while either side is still connecting closes
// both. Every reservation must end in exactly one Serve or one Cancel.
//
// Its lifecycle is a state machine moved under the reservation's mutex:
//
//	idle ──Connect──▶ connecting ──dialled──▶ connected ──Serve──▶ serving
//	  │                   │                       │
//	  └──Serve──▶ serving └──Cancel, revocation,  └──Cancel──▶ done
//	                         or a refusal──▶ done
//
// A Serve that finds a Connect in progress waits for it to end, so one
// reservation never dials twice; a Cancel or a revocation that lands while
// Connect dials wins: Connect closes what it dialled, writes the close
// line of a gated connection it audited, and returns a refusal.

// ErrRefused is matched by Admit's and Connect's refusals.
var ErrRefused = errors.New("gate: refused")

// RefusedError is a connection the gate refused before its handshake
// completed; the front end resets it. Reason is the audit reason (a
// Reason constant).
type RefusedError struct {
	Reason string
}

func (e *RefusedError) Error() string { return "gate: refused: " + e.Reason }

// Unwrap makes errors.Is(err, ErrRefused) hold.
func (e *RefusedError) Unwrap() error { return ErrRefused }

func refused(reason string) error { return &RefusedError{Reason: reason} }

// A reservation's state (see the lifecycle above).
type resState int

const (
	resIdle       resState = iota // admitted; neither Connect nor Serve began
	resConnecting                 // Connect is dialling
	resConnected                  // Connect attached the upstream
	resServing                    // Serve consumed the reservation
	resDone                       // cancelled, refused, or abandoned
)

// resHooks are test hooks for deterministic interleavings; nil in
// production. They are set before the gate is used.
type resHooks struct {
	// dialled runs in Connect after its dial succeeded, before it
	// publishes the upstream.
	dialled func(*Reservation)
	// serveWaits runs in Serve when it finds a Connect in progress, before
	// it waits.
	serveWaits func(*Reservation)
	// answered runs when a terminated request's upstream answer arrived,
	// before the proxy looks at it or writes anything to the guest (set at
	// any time: an atomic).
	answered atomic.Pointer[func()]
	// heading runs as a terminated request's answer head is about to be
	// written to the guest, before anything of it is (an atomic).
	heading atomic.Pointer[func()]
	// proxied runs when a terminated request's proxy has returned, its
	// answer written, before the handler ends (an atomic).
	proxied atomic.Pointer[func()]
	// marking runs as an HTTP/1.1 request's answer was marked as being
	// handed over whole, before its last bytes go (an atomic).
	marking atomic.Pointer[func()]
	// revoking runs in a state change that revoked something, after it
	// released the gate's lock and before it cuts what it revoked (an
	// atomic).
	revoking atomic.Pointer[func()]
}

// What a reservation's Serve runs.
type resKind int

const (
	resHTTP   resKind = iota // a gated shed's port 80
	resTLS                   // a gated shed's port 443
	resTCP                   // a gated shed's other ports, decided at Admit
	resDNS                   // DNS over TCP: a gated shed's port 53 to any address, an isolated shed's at ListenIP
	resOpaque                // an isolated shed's other connections
)

// Reservation is a guest connection Admit admitted before its endpoint
// exists. Its methods are safe for concurrent use.
type Reservation struct {
	g    *Gate
	a    *accepted
	kind resKind
	dst  netip.AddrPort

	done     chan struct{}
	doneOnce sync.Once

	mu    sync.Mutex
	state resState
	// connEnd is closed when Connect leaves resConnecting.
	connEnd  chan struct{}
	tcp      tcpDecision // resTCP: the decision, and once connected the upstream
	opaqueUp *meteredConn
}

// Destination is the destination the reservation was admitted for.
func (r *Reservation) Destination() netip.AddrPort { return r.dst }

// Done is closed when the gate no longer admits the reservation (a state
// change revoked it, or the gate closed) or it was cancelled. A front end
// completing the guest's handshake watches it and aborts the endpoint.
func (r *Reservation) Done() <-chan struct{} { return r.done }

func (r *Reservation) closeDone() { r.doneOnce.Do(func() { close(r.done) }) }

// enter registers a call from a front end's goroutine with the gate, so
// that Close waits for it; false when the gate is closed.
func (g *Gate) enter() bool {
	g.feMu.Lock()
	defer g.feMu.Unlock()
	if g.closed.Load() {
		return false
	}
	g.wg.Add(1)
	return true
}

// Admit is the pre-connection admission for a guest TCP connection from
// src to dst. It refuses (a *RefusedError, or ErrClosed) or returns a
// reservation. For a gated shed it is the listeners' admission, with the
// destination's port choosing what serves it: 53 the gate's resolver
// (whatever the address, R3), 80 HTTP, 443 TLS, any other the TCP rule,
// decided here against the shed's current state. For an isolated shed the
// address guard decides here; TCP port 53 to ListenIP is the gate's
// resolver. Refusals of a gated shed are audited as on the listeners.
func (g *Gate) Admit(src netip.Addr, dst netip.AddrPort) (*Reservation, error) {
	if !g.enter() {
		return nil, ErrClosed
	}
	defer g.wg.Done()
	src = src.Unmap()
	dst = netip.AddrPortFrom(dst.Addr().Unmap(), dst.Port())
	s, why := g.lookupAny(src)
	if s != nil && s.iso != nil && why == "" {
		return g.admitIsolated(src, s, dst)
	}

	kind, proto, port := resTCP, ProtoTCP, int(dst.Port())
	switch dst.Port() {
	case 53:
		kind, proto, port = resDNS, ProtoDNS, 0
	case 80:
		kind, proto, port = resHTTP, ProtoHTTP, 0
	case 443:
		kind, proto, port = resTLS, ProtoTLS, 443
	}
	refuse := func(s *shed, why string) (*Reservation, error) {
		if proto == ProtoDNS {
			if why == ReasonUnknownSource || why == ReasonNoPolicy {
				g.auditUnknownDNS(src, s, why)
			} else {
				g.auditDNS(s, src, "", "", VerdictDeny, why, "", "")
			}
		} else {
			g.auditConn(s, src, proto, VerdictDeny, why, "", port, netip.AddrPort{})
		}
		return nil, refused(why)
	}
	if why != "" {
		return refuse(s, why)
	}
	r := &Reservation{g: g, kind: kind, dst: dst, done: make(chan struct{})}
	ctx, cancel := context.WithCancel(g.ctx)
	p := &pair{cancel: cancel}
	t, why := g.open(src, s, func() { p.kill(); r.closeDone() })
	if t == nil {
		cancel()
		return refuse(s, why)
	}
	r.a = &accepted{src: src, s: s, t: t, p: p, ctx: ctx}
	if kind == resTCP {
		d, why := g.decideTCP(r.a, dst)
		if why != "" {
			g.finishRefused(r)
			return nil, refused(why)
		}
		r.tcp = d
	}
	return r, nil
}

// admitIsolated is Admit for the isolated shed s.
func (g *Gate) admitIsolated(src netip.Addr, s *shed, dst netip.AddrPort) (*Reservation, error) {
	r := &Reservation{g: g, kind: resOpaque, dst: dst, done: make(chan struct{})}
	target := dst
	if dst.Addr() == g.cfg.ListenIP && dst.Port() == 53 {
		r.kind, target = resDNS, netip.AddrPort{}
	} else if err := g.guard.checkWith(dst, s.iso.AllowCIDRs); err != nil {
		return nil, &RefusedError{Reason: ReasonBlockedAddress}
	}
	ctx, cancel := context.WithCancel(g.ctx)
	p := &pair{cancel: cancel}
	t, why := g.openIsolated(src, s, target, false, func() { p.kill(); r.closeDone() })
	if t == nil {
		cancel()
		return nil, refused(why)
	}
	r.a = &accepted{src: src, s: s, t: t, p: p, ctx: ctx}
	return r, nil
}

// finishRefused ends a reservation refused before its Serve: its context,
// its registration and Done.
func (g *Gate) finishRefused(r *Reservation) {
	r.a.p.kill()
	g.release(r.a.t)
	r.closeDone()
}

// Connect dials the reservation's upstream now, before the guest's
// handshake completes, so that a destination that cannot be reached (or a
// state change meanwhile) refuses the guest's SYN rather than an accepted
// connection. It applies to a gated shed's other ports and an isolated
// shed's connections; for the rest (HTTP, TLS and DNS read the guest's
// bytes before they dial) it does nothing and returns nil, and Serve
// dials. ctx bounds the dial with the reservation's own revocation. On a
// refusal the reservation is finished (the front end resets the guest's
// SYN and must not call Serve or Cancel). It may be called once, before
// Serve.
func (r *Reservation) Connect(ctx context.Context) error {
	if r.kind != resTCP && r.kind != resOpaque {
		return nil
	}
	r.mu.Lock()
	if r.state != resIdle {
		r.mu.Unlock()
		return errors.New("gate: Connect after Serve, Cancel or Connect")
	}
	r.state, r.connEnd = resConnecting, make(chan struct{})
	r.mu.Unlock()
	g, a := r.g, r.a
	if !g.enter() {
		r.endConnecting(resDone)
		r.abandon()
		return ErrClosed
	}
	defer g.wg.Done()
	// The dial ends at ctx or at the reservation's revocation.
	dctx, cancel := context.WithCancel(a.ctx)
	defer cancel()
	stop := context.AfterFunc(ctx, cancel)
	defer stop()

	start := g.now()
	d := r.tcp
	var up *meteredConn
	if r.kind == resTCP {
		if why := g.connectTCP(a, &d, dctx); why != "" {
			r.endConnecting(resDone)
			g.finishRefused(r)
			return refused(why)
		}
	} else {
		var err error
		if up, err = g.connectOpaque(a, r.dst, dctx); err != nil {
			r.endConnecting(resDone)
			g.finishRefused(r)
			return err
		}
	}
	if h := g.hooks.dialled; h != nil {
		h(r)
	}
	// Publish the upstream unless a Cancel (state done), the caller's
	// context ending or a revocation (the pair killed) came first; then the
	// upstream is closed here.
	r.mu.Lock()
	cancelled := r.state != resConnecting || ctx.Err() != nil
	won := !cancelled && !a.p.dead()
	if won {
		r.tcp, r.opaqueUp = d, up
		r.state = resConnected
	} else {
		r.state = resDone
	}
	close(r.connEnd)
	r.mu.Unlock()
	if won {
		return nil
	}
	a.p.kill()
	revoked := g.release(a.t)
	r.closeDone()
	if r.kind == resTCP {
		// connectTCP wrote the allow line: this is its close line.
		g.auditClose(d.s, a.src, ProtoTCP, d.verdict, d.host, int(d.dst.Port()), d.dst, 0, 0, start, revoked)
	}
	if cancelled && !revoked {
		return fmt.Errorf("%w: the reservation was cancelled", ErrRefused)
	}
	return refused(ReasonRevoked)
}

// endConnecting leaves resConnecting for state (Connect failed).
func (r *Reservation) endConnecting(state resState) {
	r.mu.Lock()
	r.state = state
	close(r.connEnd)
	r.mu.Unlock()
}

// connectOpaque dials an isolated shed's destination through the guard
// (with its AllowCIDRs), checks the state still admits it, and attaches the
// upstream to the pair.
func (g *Gate) connectOpaque(a *accepted, dst netip.AddrPort, dctx context.Context) (*meteredConn, error) {
	cur := g.current(a.t)
	if cur == nil {
		return nil, refused(ReasonRevoked)
	}
	up, err := g.dialWith(dctx, "tcp4", dst, cur.iso.AllowCIDRs)
	if err != nil {
		switch {
		case IsGuardRefusal(err):
			return nil, refused(ReasonBlockedAddress)
		case a.ctx.Err() != nil:
			return nil, refused(ReasonRevoked)
		}
		return nil, fmt.Errorf("%w: %s: %w", ErrRefused, ReasonUpstreamUnreachable, err)
	}
	if !g.stillAdmitted(a.t) || !a.p.setUp(up) {
		_ = up.Close()
		return nil, refused(ReasonRevoked)
	}
	return newMetered(up, isolatedIdle, newActivity()), nil
}

// Cancel ends a reservation whose guest connection was never made (the
// handshake failed or was aborted). After Serve it does nothing. During a
// Connect it wins: the upstream Connect dials is closed and Connect
// returns a refusal (and writes the close line of what it audited).
func (r *Reservation) Cancel() {
	r.mu.Lock()
	prev := r.state
	if prev == resServing || prev == resDone {
		r.mu.Unlock()
		return
	}
	r.state = resDone
	r.mu.Unlock()
	g, a := r.g, r.a
	start := g.now()
	a.p.kill()
	revoked := g.release(a.t)
	r.closeDone()
	if prev == resConnected && r.kind == resTCP {
		d := r.tcp
		g.auditClose(d.s, a.src, ProtoTCP, d.verdict, d.host, int(d.dst.Port()), d.dst, 0, 0, start, revoked)
	}
}

// abandon ends a reservation on a closed gate.
func (r *Reservation) abandon() {
	r.mu.Lock()
	if r.state != resConnecting {
		r.state = resDone
	}
	r.mu.Unlock()
	r.a.p.kill()
	r.g.release(r.a.t)
	r.closeDone()
}

// Serve consumes the reservation with the guest's connection c, once the
// front end has made it, and carries it until it ends (it blocks). A
// reservation that was revoked or cancelled, or one served already,
// resets c at once.
func (r *Reservation) Serve(c GuestConn) {
	g, a := r.g, r.a
	var connected bool
	for claimed := false; !claimed; {
		r.mu.Lock()
		switch r.state {
		case resConnecting:
			// Connect is dialling: wait for it (its dial is bounded and
			// ends at a revocation), then look again.
			end := r.connEnd
			r.mu.Unlock()
			if h := g.hooks.serveWaits; h != nil {
				h(r)
			}
			<-end
			continue
		case resIdle, resConnected:
			connected = r.state == resConnected
			r.state = resServing
			claimed = true
			r.mu.Unlock()
		default:
			r.mu.Unlock()
			c.Reset()
			return
		}
	}
	if !g.enter() {
		c.Reset()
		r.a.p.kill()
		g.release(a.t)
		r.closeDone()
		return
	}
	defer g.wg.Done()
	if !a.p.setGuest(c) || g.current(a.t) == nil {
		c.Reset()
		a.p.kill()
		revoked := g.release(a.t)
		r.closeDone()
		if connected && r.kind == resTCP {
			d := r.tcp
			g.auditClose(d.s, a.src, ProtoTCP, d.verdict, d.host, int(d.dst.Port()), d.dst, 0, 0, g.now(), revoked)
		}
		return
	}
	a.raw = c
	defer r.closeDone()
	switch r.kind {
	case resHTTP:
		g.handleHTTP(a)
	case resTLS:
		g.handleTLS(a)
	case resDNS:
		g.handleDNSTCP(a)
	case resTCP:
		defer a.p.cancel()
		defer g.release(a.t)
		d := r.tcp
		if !connected && g.connectTCP(a, &d, a.ctx) != "" {
			return
		}
		g.spliceTCP(a, &d)
	case resOpaque:
		defer a.p.cancel()
		defer g.release(a.t)
		up := r.opaqueUp
		if !connected {
			var err error
			if up, err = g.connectOpaque(a, r.dst, a.ctx); err != nil {
				c.Reset()
				return
			}
		}
		act := up.act
		guest := newMetered(c, isolatedIdle, act)
		splice(guest, guest, up, up)
	}
}
