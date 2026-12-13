package gate

import (
	"bufio"
	"bytes"
	"context"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"log"
	"net"
	"net/http"
	"net/http/httputil"
	"net/netip"
	"slices"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/charliek/shed/internal/gate/policy"
)

// TLS termination (plan 045 G7, G8, P7, P8, P9, P18). A gated shed's
// port-443 connection to a host that one of its credential rules, or an
// entry with paths or methods, names, and that its rules allow on 443, is
// terminated: the gate completes the guest's handshake with a leaf its
// shed's CA signed (leaf.go), serves the connection with net/http (h2 or
// HTTP/1.1; HTTP/1.1 when the guest offers no ALPN), checks every request
// (its path and method against the rules for the host included), swaps the
// credentials the request carries placeholders for (swap.go), and sends it
// on to the server name over the shed's own upstream transport, through the
// guard, to the address the gate resolved for that name. Every other
// allowed connection on 443 passes through untouched, as before.
//
// The outbound URL's host, its Host header and the address dialled all
// come from the server name the guest sent (and the gate's resolution),
// never from the request. A refused request is a 403 that never reaches
// the upstream; an upstream that fails is a fixed 502 with no error text.

// Termination limits.
const (
	// termMaxStreams bounds a terminated h2 connection's concurrent
	// streams (each also counts toward MaxConnsPerShed).
	termMaxStreams = 100
	// termIdleConnTimeout is how long an idle upstream connection stays
	// in a shed's pool.
	termIdleConnTimeout = 90 * time.Second
	// termMaxIdlePerHost bounds the idle upstream connections a shed keeps
	// per host.
	termMaxIdlePerHost = 8
	// maxMethodLen bounds the method an audit line records.
	maxMethodLen = 32
)

// The answers a terminated request gets from the gate itself: fixed text.
const (
	msgRefused     = "shed gate: refused\n"
	msgUpstream    = "shed gate: the upstream could not be reached\n"
	msgUnavailable = "shed gate: unavailable\n"
)

var discardLog = log.New(io.Discard, "", 0)

// terminates reports whether s terminates TLS to host: one of its
// credential rules, or an entry with paths or methods, names the host, and
// its rules allow it on 443 (a host allowed only as audit's would_deny is
// not terminated).
func terminates(s *shed, host string) bool {
	return s != nil && s.pol != nil && s.pol.Terminates(host) && verdictFor(s.pol, host, 443, ProtoTLS) == VerdictAllow
}

// bindingsFor are s's credential rules for host with s's values.
func bindingsFor(s *shed, host string) []boundHeader {
	bs := s.pol.Bindings(host)
	out := make([]boundHeader, 0, len(bs))
	for _, b := range bs {
		out = append(out, boundHeader{b: b, value: string(s.sec.values[b.Credential])})
	}
	return out
}

// upstreamRoots are the roots a terminated connection's upstream is
// verified against: the host's system roots and Config.UpstreamExtraRoots,
// read once, at the first termination.
func (g *Gate) upstreamRoots() *x509.CertPool {
	g.rootsOnce.Do(func() {
		pool, err := x509.SystemCertPool()
		if err != nil || pool == nil {
			pool = x509.NewCertPool()
		}
		for _, c := range g.cfg.UpstreamExtraRoots {
			pool.AddCert(c)
		}
		g.roots = pool
	})
	return g.roots
}

// upstream is one shed incarnation's upstream pools (P8): their
// connections are never shared with another shed, nor across hosts. A pool
// is per host: a state that stops terminating a host closes that host's
// pool (its idle connections included), and the whole is closed when the
// incarnation leaves the gate's state.
type upstream struct {
	g *Gate

	mu     sync.Mutex
	closed bool
	hosts  map[string]*hostPool
}

var errUpstreamClosed = errors.New("gate: the shed's upstream is closed")

// dialError is a dial's failure with its audit reason (blocked_address,
// revoked, no_address, ...).
type dialError struct{ reason string }

func (e *dialError) Error() string { return "gate: upstream: " + e.reason }

func (g *Gate) newUpstream() *upstream {
	return &upstream{g: g, hosts: map[string]*hostPool{}}
}

// pool returns host's pool, made at its first use.
func (u *upstream) pool(host string) (*hostPool, error) {
	u.mu.Lock()
	defer u.mu.Unlock()
	if u.closed {
		return nil, errUpstreamClosed
	}
	if p := u.hosts[host]; p != nil {
		return p, nil
	}
	p := u.g.newHostPool(host)
	u.hosts[host] = p
	return p, nil
}

// closeHosts closes the pool of every host keep refuses.
func (u *upstream) closeHosts(keep func(host string) bool) {
	if u == nil {
		return
	}
	var gone []*hostPool
	u.mu.Lock()
	for h, p := range u.hosts {
		if !keep(h) {
			gone = append(gone, p)
			delete(u.hosts, h)
		}
	}
	u.mu.Unlock()
	for _, p := range gone {
		p.close()
	}
}

// close closes every pool and refuses new ones.
func (u *upstream) close() {
	if u == nil {
		return
	}
	u.mu.Lock()
	if u.closed {
		u.mu.Unlock()
		return
	}
	u.closed = true
	pools := u.hosts
	u.hosts = map[string]*hostPool{}
	u.mu.Unlock()
	for _, p := range pools {
		p.close()
	}
}

// open reports how many upstream connections the pools hold (tests).
func (u *upstream) open() int {
	u.mu.Lock()
	pools := make([]*hostPool, 0, len(u.hosts))
	for _, p := range u.hosts {
		pools = append(pools, p)
	}
	u.mu.Unlock()
	n := 0
	for _, p := range pools {
		n += p.open()
	}
	return n
}

// hostPool is one host's upstream transports for one shed incarnation.
type hostPool struct {
	g    *Gate
	host string
	h    *http.Transport // h2 or HTTP/1.1
	ws   *http.Transport // HTTP/1.1 only: WebSocket upgrades (P7b)

	mu     sync.Mutex
	closed bool
	conns  map[*upConn]struct{}
}

func (g *Gate) newHostPool(host string) *hostPool {
	p := &hostPool{g: g, host: host, conns: map[*upConn]struct{}{}}
	roots := g.upstreamRoots()
	p.h = &http.Transport{
		DialContext:         p.dial,
		TLSClientConfig:     &tls.Config{RootCAs: roots, MinVersion: tls.VersionTLS12},
		ForceAttemptHTTP2:   true,
		TLSHandshakeTimeout: g.lim.DialTimeout,
		// An upstream that never answers frees its request at the idle
		// limit (the request's own watchdog cuts it there too).
		ResponseHeaderTimeout: g.lim.StreamIdleTimeout,
		MaxIdleConnsPerHost:   termMaxIdlePerHost,
		IdleConnTimeout:       termIdleConnTimeout,
		DisableCompression:    true,
	}
	p.ws = &http.Transport{
		DialContext:           p.dial,
		TLSClientConfig:       &tls.Config{RootCAs: roots, MinVersion: tls.VersionTLS12, NextProtos: []string{"http/1.1"}},
		TLSNextProto:          map[string]func(string, *tls.Conn) http.RoundTripper{},
		TLSHandshakeTimeout:   g.lim.DialTimeout,
		ResponseHeaderTimeout: g.lim.StreamIdleTimeout,
		DisableKeepAlives:     true,
		DisableCompression:    true,
	}
	return p
}

// dial is the transports' dialler: the pool's host (the name the outbound
// URL carries) on 443, resolved by the gate and dialled through the guard.
func (p *hostPool) dial(ctx context.Context, _, addr string) (net.Conn, error) {
	host, port, err := net.SplitHostPort(addr)
	if err != nil || port != "443" {
		return nil, &dialError{reason: ReasonBadName}
	}
	if name, err := policy.CanonicalName(host); err != nil || name != p.host {
		return nil, &dialError{reason: ReasonBadName}
	}
	c, _, reason := p.g.dialName(ctx, p.host, 443)
	if c == nil {
		return nil, &dialError{reason: reason}
	}
	uc := &upConn{Conn: c, p: p}
	p.mu.Lock()
	if p.closed {
		p.mu.Unlock()
		_ = c.Close()
		return nil, errUpstreamClosed
	}
	p.conns[uc] = struct{}{}
	p.mu.Unlock()
	return uc, nil
}

// close closes every connection of the pool and refuses new dials.
func (p *hostPool) close() {
	p.mu.Lock()
	if p.closed {
		p.mu.Unlock()
		return
	}
	p.closed = true
	conns := make([]*upConn, 0, len(p.conns))
	for c := range p.conns {
		conns = append(conns, c)
	}
	p.mu.Unlock()
	for _, c := range conns {
		_ = c.Close()
	}
	p.h.CloseIdleConnections()
	p.ws.CloseIdleConnections()
}

func (p *hostPool) open() int {
	p.mu.Lock()
	defer p.mu.Unlock()
	return len(p.conns)
}

// upConn is an upstream connection of a pool.
type upConn struct {
	net.Conn
	p    *hostPool
	once sync.Once
}

func (c *upConn) Close() error {
	c.once.Do(func() {
		c.p.mu.Lock()
		delete(c.p.conns, c)
		c.p.mu.Unlock()
	})
	return c.Conn.Close()
}

// upstreamReason is the audit reason of a failed upstream exchange: the
// dial's own reason; timeout when the request's watchdog cut it or the
// upstream sent no answer within the idle limit; revoked when a state
// change cut it (the connection's context) or closed the pool; closed when
// the guest went away.
func upstreamReason(err error, connCtx, reqCtx context.Context, timedOut bool) string {
	var de *dialError
	var ne net.Error
	switch {
	case errors.As(err, &de):
		return de.reason
	case timedOut, errors.As(err, &ne) && ne.Timeout():
		return ReasonTimeout
	case errors.Is(err, errUpstreamClosed), connCtx.Err() != nil:
		return ReasonRevoked
	case reqCtx.Err() != nil:
		return ReasonClosed
	}
	return ReasonUpstreamUnreachable
}

// termConn is a terminated guest connection under its TLS: it replays the
// ClientHello the gate already read, counts bytes, and keeps the idle cut
// (StreamIdleTimeout, which an active stream in either direction never
// trips) together with the deadlines net/http sets on it.
type termConn struct {
	GuestConn
	idle time.Duration
	act  *activity
	pre  []byte // the ClientHello, read again first

	mu  sync.Mutex // orders the deadline set below with SetReadDeadline
	ext time.Time  // the read deadline net/http set (zero: none)

	rd atomic.Int64
	wr atomic.Int64
}

func newTermConn(c GuestConn, hello []byte, idle time.Duration, act *activity) *termConn {
	return &termConn{GuestConn: c, idle: idle, act: act, pre: hello}
}

// effectiveLocked is the read deadline in force: the earlier of the
// external one and the idle cut (mu held).
func (c *termConn) effectiveLocked() time.Time {
	var dl time.Time
	if c.idle > 0 {
		dl = c.act.since().Add(c.idle)
	}
	if !c.ext.IsZero() && (dl.IsZero() || c.ext.Before(dl)) {
		dl = c.ext
	}
	return dl
}

func (c *termConn) SetReadDeadline(t time.Time) error {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.ext = t
	return c.GuestConn.SetReadDeadline(c.effectiveLocked())
}

func (c *termConn) SetDeadline(t time.Time) error {
	if err := c.SetReadDeadline(t); err != nil {
		return err
	}
	return c.SetWriteDeadline(t)
}

func (c *termConn) Read(p []byte) (int, error) {
	if len(c.pre) > 0 {
		n := copy(p, c.pre)
		c.pre = c.pre[n:]
		return n, nil
	}
	for {
		c.mu.Lock()
		_ = c.GuestConn.SetReadDeadline(c.effectiveLocked())
		ext := c.ext
		c.mu.Unlock()
		n, err := c.GuestConn.Read(p)
		if n > 0 {
			c.rd.Add(int64(n))
			c.act.touch()
		}
		if n == 0 && err != nil && deadlineError(err) {
			if !ext.IsZero() && !time.Now().Before(ext) {
				return n, err // net/http's own deadline
			}
			if c.idle > 0 && time.Since(c.act.since()) < c.idle {
				continue // the other side moved: not idle
			}
		}
		return n, err
	}
}

func (c *termConn) Write(p []byte) (int, error) {
	if c.idle > 0 {
		_ = c.SetWriteDeadline(time.Now().Add(c.idle))
	}
	n, err := c.GuestConn.Write(p)
	if n > 0 {
		c.wr.Add(int64(n))
		c.act.touch()
	}
	return n, err
}

// oneConnListener hands one connection to an http.Server, then blocks
// until it is closed.
type oneConnListener struct {
	c      net.Conn
	once   sync.Once
	closed chan struct{}
	addr   net.Addr
}

func newOneConnListener(c net.Conn) *oneConnListener {
	return &oneConnListener{c: c, closed: make(chan struct{}), addr: c.LocalAddr()}
}

func (l *oneConnListener) Accept() (net.Conn, error) {
	if c := l.c; c != nil {
		l.c = nil
		return c, nil
	}
	<-l.closed
	return nil, net.ErrClosed
}

func (l *oneConnListener) Close() error {
	l.once.Do(func() { close(l.closed) })
	return nil
}

func (l *oneConnListener) Addr() net.Addr { return l.addr }

// termSession is one terminated guest connection.
type termSession struct {
	g    *Gate
	a    *accepted
	name string
	act  *activity // the guest connection's

	done     chan struct{}
	doneOnce sync.Once
	hijacked atomic.Bool

	// HTTP/1.1 only (h1Pump): mark is the header the pump marks each
	// request with ("ok" or "refuse"), a name the guest cannot know, and
	// markUA the header that carries the guest's User-Agent fields across
	// (Request.Write would write only the first); upgraded is closed when
	// the server hijacks the connection (a WebSocket); completed counts
	// the requests whose handler returned, and reqDone is signalled as each
	// does.
	h1        bool
	mark      string
	markUA    string
	upgraded  chan struct{}
	upOnce    sync.Once
	completed atomic.Uint64
	reqDone   chan struct{}

	hmu      sync.Mutex
	handlers int
	hclosed  bool
	hidle    *sync.Cond
}

func (ss *termSession) end() { ss.doneOnce.Do(func() { close(ss.done) }) }

// enterHandler registers a request handler; false once the connection is
// over.
func (ss *termSession) enterHandler() bool {
	ss.hmu.Lock()
	defer ss.hmu.Unlock()
	if ss.hclosed {
		return false
	}
	ss.handlers++
	return true
}

func (ss *termSession) exitHandler() {
	ss.hmu.Lock()
	ss.handlers--
	if ss.handlers == 0 {
		ss.hidle.Broadcast()
	}
	ss.hmu.Unlock()
}

// closeHandlers refuses new handlers and waits for the running ones.
func (ss *termSession) closeHandlers() {
	ss.hmu.Lock()
	ss.hclosed = true
	for ss.handlers > 0 {
		ss.hidle.Wait()
	}
	ss.hmu.Unlock()
}

// The answers the pump marks a request with.
const (
	markOK     = "ok"
	markRefuse = "refuse"
)

// h1Conn is what the http.Server serves a terminated HTTP/1.1 connection
// as: it reads the requests the pump passes it (the server's end of a
// pipe) and writes to the guest's TLS connection.
type h1Conn struct {
	net.Conn // the pipe's server end: reads and read deadlines
	tc       *tls.Conn
	once     sync.Once
}

func (c *h1Conn) Write(p []byte) (int, error)        { return c.tc.Write(p) }
func (c *h1Conn) SetWriteDeadline(t time.Time) error { return c.tc.SetWriteDeadline(t) }
func (c *h1Conn) SetDeadline(t time.Time) error {
	_ = c.SetReadDeadline(t) // the pipe's
	return c.tc.SetWriteDeadline(t)
}
func (c *h1Conn) LocalAddr() net.Addr  { return c.tc.LocalAddr() }
func (c *h1Conn) RemoteAddr() net.Addr { return c.tc.RemoteAddr() }
func (c *h1Conn) Close() error {
	c.once.Do(func() { _ = c.Conn.Close() })
	return c.tc.Close()
}

// byteWriter writes straight through: Request.Write buffers a writer
// that is not an io.ByteWriter, which would hold a streamed body back.
type byteWriter struct{ net.Conn }

func (w byteWriter) WriteByte(b byte) error {
	_, err := w.Write([]byte{b})
	return err
}

// pumpH1 reads the guest's HTTP/1.1 requests itself, as the port-80 path
// does, and passes each to the server (P7a, P7c): it sees the head as the
// guest sent it, before net/http unfolds folded lines (which could make a
// header the exact placeholder form) or drops the Host field of an
// absolute-form request (which could hide a second authority).
//
//   - A head with a folded line is never parsed (the scan stops at the
//     fold, within the head limit): the server is given a refusal of the
//     gate's own, and the connection ends after its answer.
//   - A request with other than exactly one Host field, a Host or an
//     absolute-form authority that is not the server name, userinfo or an
//     opaque target is marked refuse; the handler refuses it before
//     anything reaches the upstream.
//   - Every User-Agent field is carried across (markUA), so the handler
//     sees the fields the guest sent, as many as it sent.
//
// Requests are passed one at a time: the next head is read only once the
// handler of the last one returned, so a completion is always the last
// request's, and the guest connection is not read (nor cut as idle) while
// a request is in flight; the request's own watchdog bounds it. A request
// the server hijacked (a WebSocket) turns the pump into a byte copy. The
// connection ends when the guest's head cannot be read.
func (ss *termSession) pumpH1(br *bufio.Reader, out net.Conn) {
	defer func() { _ = out.Close() }()
	w := byteWriter{out}
	var n uint64
	for {
		if _, err := br.Peek(1); err != nil {
			return
		}
		hosts, err := peekHead(br)
		if errors.Is(err, errObsFold) {
			n++
			if ss.writeRefusal(w, br) == nil {
				ss.await(n)
			}
			return
		}
		if err != nil {
			return
		}
		req, err := http.ReadRequest(br)
		if err != nil {
			return
		}
		verdict := markOK
		u := req.URL
		switch {
		case len(hosts) != 1, !authorityIs(hosts[0], ss.name):
			verdict = markRefuse
		case u.User != nil || u.Opaque != "":
			verdict = markRefuse
		case (u.Scheme != "" || u.Host != "") && (!asciiEqualFold(u.Scheme, "https") || !authorityIs(u.Host, ss.name)):
			verdict = markRefuse
		}
		req.Header.Del(ss.mark)
		req.Header.Set(ss.mark, verdict)
		ua := req.Header["User-Agent"]
		req.Header.Del(ss.markUA)
		for _, v := range ua {
			req.Header.Add(ss.markUA, v)
		}
		// Request.Write writes no User-Agent for an empty one (and Go's
		// own for none).
		req.Header["User-Agent"] = []string{""}
		n++
		if err := req.Write(w); err != nil {
			return
		}
		switch ss.await(n) {
		case awaitDone:
			continue
		case awaitUpgraded:
			_, _ = io.Copy(out, br)
		}
		return
	}
}

// What await saw.
const (
	awaitDone = iota
	awaitUpgraded
	awaitEnded
)

// await waits until the handler of request n returned (awaitDone), the
// server hijacked the connection (awaitUpgraded) or the connection ended.
func (ss *termSession) await(n uint64) int {
	for {
		select {
		case <-ss.upgraded:
			return awaitUpgraded
		default:
		}
		if ss.completed.Load() >= n {
			return awaitDone
		}
		select {
		case <-ss.upgraded:
			return awaitUpgraded
		case <-ss.reqDone:
		case <-ss.done:
			return awaitEnded
		}
	}
}

// writeRefusal gives the server a request of the gate's own, marked
// refuse, for a head the pump would not parse: the guest's method (when
// it is a plain token, for the audit line), the server name, and the
// connection's close.
func (ss *termSession) writeRefusal(w io.Writer, br *bufio.Reader) error {
	method := http.MethodGet
	if buf, _ := br.Peek(br.Buffered()); len(buf) > 0 {
		if i := bytes.IndexByte(buf, ' '); i > 0 && i <= maxMethodLen {
			ok := true
			for _, c := range buf[:i] {
				ok = ok && isLetter(c)
			}
			if ok {
				method = string(buf[:i])
			}
		}
	}
	_, err := fmt.Fprintf(w, "%s / HTTP/1.1\r\nHost: %s\r\n%s: %s\r\nConnection: close\r\n\r\n", method, ss.name, ss.mark, markRefuse)
	return err
}

// serveTerminated serves a port-443 connection to name that the shed
// terminates (handleTLS decided so, and claimed it as terminated). hello
// is the ClientHello the gate read through guest; sets names the rule sets
// that allowed the connection (ruleSets).
func (g *Gate) serveTerminated(a *accepted, s *shed, name string, guest *meteredConn, hello []byte, act *activity, sets string) {
	const port = 443
	src := a.src
	leaf, err := s.leaves.get(name)
	if err != nil {
		g.auditConn(s, src, ProtoTLS, VerdictDeny, ReasonNoCA, name, port, netip.AddrPort{})
		reset(a.raw)
		return
	}
	tconn := newTermConn(a.raw, hello, g.lim.StreamIdleTimeout, act)
	tc := tls.Server(tconn, &tls.Config{
		MinVersion: tls.VersionTLS12,
		NextProtos: []string{"h2", "http/1.1"},
		GetCertificate: func(chi *tls.ClientHelloInfo) (*tls.Certificate, error) {
			if !strings.EqualFold(chi.ServerName, name) {
				return nil, errors.New("gate: another server name")
			}
			return leaf, nil
		},
	})
	hctx, cancel := context.WithTimeout(a.ctx, g.lim.HeadTimeout)
	err = tc.HandshakeContext(hctx)
	cancel()
	if err != nil {
		reason := ReasonTLSHandshake
		if a.ctx.Err() != nil {
			reason = ReasonRevoked
		}
		g.auditConn(s, src, ProtoTLS, VerdictDeny, reason, name, port, netip.AddrPort{})
		reset(a.raw)
		return
	}
	g.auditAdmitted(s, src, ProtoTLS, VerdictAllow, name, port, netip.AddrPort{}, sets)
	start := g.now()
	ss := &termSession{g: g, a: a, name: name, act: act, done: make(chan struct{})}
	ss.hidle = sync.NewCond(&ss.hmu)
	var served net.Conn = tc
	if tc.ConnectionState().NegotiatedProtocol != "h2" {
		// HTTP/1.1: the pump reads the guest's requests (h1Pump).
		ss.h1 = true
		ss.mark = "X-Shed-Gate-" + randomToken()
		ss.markUA = ss.mark + "-Ua"
		ss.upgraded = make(chan struct{})
		ss.reqDone = make(chan struct{}, 1)
		srvEnd, pumpEnd := net.Pipe()
		served = &h1Conn{Conn: srvEnd, tc: tc}
		go ss.pumpH1(bufio.NewReaderSize(tc, maxHead), pumpEnd)
	}
	srv := &http.Server{
		Handler:           ss,
		ReadHeaderTimeout: g.lim.HeadTimeout,
		IdleTimeout:       g.lim.KeepAliveIdle,
		MaxHeaderBytes:    maxHead,
		ErrorLog:          discardLog,
		HTTP2:             &http.HTTP2Config{MaxConcurrentStreams: termMaxStreams},
		// "OPTIONS *" goes to the handler too, which refuses it
		// (path_refused, audited), not net/http's own empty 200.
		DisableGeneralOptionsHandler: true,
		BaseContext:                  func(net.Listener) context.Context { return a.ctx },
		ConnState: func(_ net.Conn, st http.ConnState) {
			switch st {
			case http.StateClosed:
				ss.end()
			case http.StateHijacked:
				ss.hijacked.Store(true)
				if ss.h1 {
					ss.upOnce.Do(func() { close(ss.upgraded) })
				}
			}
		},
	}
	l := newOneConnListener(served)
	go func() {
		<-ss.done
		_ = l.Close()
	}()
	_ = srv.Serve(l)
	// The connection is over: what its requests still hold upstream ends
	// with its context.
	a.p.cancel()
	ss.closeHandlers()
	_ = served.Close()
	revoked := g.release(a.t)
	g.auditClose(s, src, ProtoTLS, VerdictAllow, name, port, netip.AddrPort{},
		guest.rd.Load()+tconn.rd.Load(), tconn.wr.Load(), start, revoked)
}

// randomToken is 16 random bytes in hex.
func randomToken() string {
	var b [16]byte
	_, _ = rand.Read(b[:])
	return hex.EncodeToString(b[:])
}

// checkTerminatedRequest checks a request on a terminated connection to
// name (P7 a, b, c): the Host and an absolute-form URL's authority are the
// server name, with no port or 443, and on h2 so is any Host field beside
// :authority (HTTP/1.1's raw Host field is the pump's to check); no
// userinfo, no opaque URL, no CONNECT (h2's extended CONNECT included); no
// upgrade but a WebSocket over HTTP/1.1. It returns whether the request is
// a WebSocket upgrade, and the audit reason of a refusal ("" when it
// passes).
func checkTerminatedRequest(r *http.Request, name string) (ws bool, reason string) {
	if r.Method == http.MethodConnect {
		return false, ReasonMethodRefused
	}
	if !authorityIs(r.Host, name) {
		return false, ReasonBadRequest
	}
	for _, h := range r.Header["Host"] {
		if !authorityIs(h, name) {
			return false, ReasonBadRequest
		}
	}
	u := r.URL
	if u == nil || u.User != nil || u.Opaque != "" {
		return false, ReasonBadRequest
	}
	if u.Scheme != "" || u.Host != "" {
		if !asciiEqualFold(u.Scheme, "https") || !authorityIs(u.Host, name) {
			return false, ReasonBadRequest
		}
	}
	ws, ok := terminatedUpgrade(r)
	if !ok || (ws && r.ProtoMajor != 1) {
		return false, ReasonBadRequest
	}
	return ws, ""
}

// terminatedUpgrade says whether r asks for a WebSocket upgrade, and ok
// false for anything else that asks to switch: another protocol, an
// HTTP2-Settings field, more than one Upgrade field, an empty one, or an
// Upgrade without the Connection field's upgrade token.
func terminatedUpgrade(r *http.Request) (ws, ok bool) {
	if _, has := r.Header["Http2-Settings"]; has {
		return false, false
	}
	vals, has := r.Header["Upgrade"]
	if !has {
		return false, true
	}
	if len(vals) != 1 || !asciiEqualFold(strings.TrimSpace(vals[0]), "websocket") {
		return false, false
	}
	if !hasToken(r.Header["Connection"], "upgrade") {
		return false, false
	}
	return true, true
}

// hasToken reports whether one of the comma-separated values is token
// (ASCII case-insensitive).
func hasToken(values []string, token string) bool {
	for _, v := range values {
		for _, t := range strings.Split(v, ",") {
			if asciiEqualFold(strings.TrimSpace(t), token) {
				return true
			}
		}
	}
	return false
}

// isWebSocketSwitch reports whether resp is a 101 to the WebSocket
// protocol: Upgrade: websocket, Connection: upgrade.
func isWebSocketSwitch(resp *http.Response) bool {
	vals := resp.Header["Upgrade"]
	return len(vals) == 1 && asciiEqualFold(strings.TrimSpace(vals[0]), "websocket") &&
		hasToken(resp.Header["Connection"], "upgrade")
}

// authorityIs reports whether a is name, or name:443.
func authorityIs(a, name string) bool {
	host := a
	if i := strings.LastIndexByte(a, ':'); i >= 0 {
		if a[i+1:] != "443" {
			return false
		}
		host = a[:i]
	}
	n, err := policy.CanonicalName(host)
	return err == nil && n == name
}

// requestPath is the escaped path r forwards: the path of the outbound
// request line (the query never takes part).
func requestPath(r *http.Request) string {
	if p := r.URL.EscapedPath(); p != "" {
		return p
	}
	return "/"
}

// checkRequestRules checks a terminated request's path and method (P7d,
// P9): its method must not be one the gate always refuses (TRACE and TRACK
// would echo a swapped value back to the guest; CONNECT is refused before),
// and the escaped path it forwards (path) must pass policy.CheckRequestPath
// and, with the request's method as it is, be allowed by the union of the
// shed's entries for name on 443. It returns the decision (the pattern
// that allowed it, and its entry) and the audit reason of a refusal (""
// when it passes). r must have passed checkTerminatedRequest.
func checkRequestRules(pol *policy.Policy, name string, r *http.Request) (path string, d policy.RequestDecision, reason string) {
	path = requestPath(r)
	if policy.RefusedMethod(r.Method) {
		return path, d, ReasonMethodRefused
	}
	if policy.CheckRequestPath(path) != nil {
		return path, d, ReasonPathRefused
	}
	d = pol.AllowRequest(name, 443, r.Method, path)
	switch {
	case d.Allowed:
		return path, d, ""
	case d.MethodRefused:
		return path, d, ReasonMethodRefused
	}
	return path, d, ReasonPathRefused
}

// methodOf is the request's method for an audit line, bounded.
func methodOf(r *http.Request) string {
	m := sanitize(r.Method)
	if len(m) > maxMethodLen {
		m = m[:maxMethodLen]
	}
	return m
}

// auditRequest writes a terminated request's decision line: the method,
// the names of the credentials swapped into it (none: ""), the path
// pattern of the rule that allowed it (none: "") and, on an allow line,
// the rule sets of every entry that allowed it (ruleSet).
func (g *Gate) auditRequest(s *shed, src netip.Addr, verdict, reason, host, method, rule, ruleSet string, creds []string) {
	r := Record{
		Event: EventDecision, Source: src.String(), Protocol: ProtoTLS,
		Verdict: verdict, Reason: reason, Host: host, Port: 443,
		Method: method, Credential: strings.Join(creds, ","), Rule: rule,
	}
	if verdict == VerdictAllow {
		r.RuleSet = ruleSet
	}
	stamp(&r, &s.ident)
	g.aud.write(r)
}

// respond writes the gate's own short answer. On HTTP/1.1 the connection
// then closes.
func respondFixed(w http.ResponseWriter, r *http.Request, code int, body string) {
	h := w.Header()
	h.Set("Content-Type", "text/plain; charset=utf-8")
	if r.ProtoMajor == 1 {
		h.Set("Connection", "close")
	}
	w.WriteHeader(code)
	_, _ = io.WriteString(w, body)
}

// errStaleShed: the shed's state changed between the request's checks and
// its registration; the checks run again.
const errStaleShed = "stale"

// openRequest registers a request on a terminated connection to host as a
// connection of its own (counted toward the shed's cap: an h2 stream is
// one), admitted for host on 443 and terminated, carrying its method and
// path (a state change whose rules no longer allow them cuts it), its
// swapped bindings binds (a state change that removes one, or holds no
// value for its credential any more, cuts it: the request is cancelled
// before the state is acknowledged, one whose upstream dial was still
// pending included, though a write to the upstream already under way may
// finish, to the host the value was bound to; for a WebSocket, ws, a
// changed value cuts it too, while an ordinary request outlives a
// rotation), and for a
// WebSocket auth (the entry that admitted its upgrade; a state change that
// removes it cuts it, even when another entry still covers the path; nil:
// none kept). cur must still be the shed at src: errStaleShed otherwise.
func (g *Gate) openRequest(src netip.Addr, cur *shed, host, method, path string, binds []boundHeader, ws bool, auth *policy.Entry, kill func()) (*tracked, string) {
	g.mu.Lock()
	defer g.mu.Unlock()
	now := g.sheds[src]
	switch {
	case g.closed.Load():
		return nil, ReasonRevoked
	case now != cur:
		if now == nil || now.key != cur.key {
			return nil, ReasonRevoked
		}
		return nil, errStaleShed
	case g.perSrc[src] >= g.lim.MaxConnsPerShed:
		return nil, ReasonTooManyConnections
	}
	t := &tracked{src: src, key: cur.key, counted: true, kill: kill,
		admitted: true, host: host, port: 443, proto: ProtoTLS, terminated: true, binds: binds, exactValues: ws,
		request: true, method: method, path: path, auth: auth}
	if !g.admittedLocked(t) {
		return nil, ReasonNotInRules
	}
	g.conns[t] = struct{}{}
	g.perSrc[src]++
	return t, ""
}

// activeWriter is a ResponseWriter that marks the request active on each
// write (the request's watchdog); Unwrap gives the http.ResponseController
// the server's own (flush, hijack).
type activeWriter struct {
	http.ResponseWriter
	act     *activity
	started atomic.Bool // the answer's head was written
	// killed: the request was cut (kill). A write from then on first sets
	// a write deadline in the past, so nothing reaches the guest after the
	// cut, even an answer whose head was not begun when it came.
	killed atomic.Bool
	// heading: a test hook (resHooks.heading); nil in production.
	heading func()
	// cut, on HTTP/1.1, ends the guest's connection: a write deadline
	// does not hold there (the connection sets its own on each write).
	cut func()
	// answer, on HTTP/1.1 (not a WebSocket), marks under the lock
	// SetState takes that the bytes completing the answer are being
	// handed over (the last of a known length, or a bodyless answer's
	// head); false when a state change revoked the request first. A
	// state change from then on cancels the request upstream but leaves
	// the guest's connection: the answer is decided, and the guest may
	// already hold it whole and have sent its next request.
	answer func() bool
	marked bool
	head   bool  // the request is a HEAD
	left   int64 // the answer's body bytes still to write; -1 unknown
	// marking: a test hook (resHooks.marking); nil in production.
	marking func()
}

// answerLeft is how many body bytes the answer to WriteHeader(code)
// carries: 0 for a bodyless one, its one valid Content-Length, else -1
// (no length, or trailers: the answer ends after the handler).
func answerLeft(h http.Header, code int, head bool) int64 {
	if head || code == http.StatusNoContent || code == http.StatusNotModified {
		return 0
	}
	cl := h.Values("Content-Length")
	if len(cl) != 1 || len(h.Values("Trailer")) > 0 {
		return -1
	}
	n, err := strconv.ParseInt(cl[0], 10, 64)
	if err != nil || n < 0 {
		return -1
	}
	return n
}

// markIfAnswered marks the answer as being handed over when the n body
// bytes about to go complete it; when a state change revoked the request
// first, the request is cut instead (killed). It runs on the handler's
// goroutine, before the bytes go.
func (w *activeWriter) markIfAnswered(n int) {
	if w.answer == nil || w.marked || w.left < 0 || int64(n) < w.left {
		return
	}
	w.marked = true
	if !w.answer() {
		w.killed.Store(true)
		return
	}
	if w.marking != nil {
		w.marking()
	}
}

// errCut is a write of a request that was cut.
var errCut = errors.New("gate: the request was cut")

// cutIfKilled reports whether the request was cut, and then stops its
// answer: on HTTP/1.1 the guest's connection ends (cut); on h2 the stream
// is reset by a write deadline in the past. It runs after started is set,
// and kill sets killed before it reads started: one of the two always
// sees the other.
func (w *activeWriter) cutIfKilled() bool {
	if !w.killed.Load() {
		return false
	}
	if w.cut != nil {
		w.cut()
	}
	_ = http.NewResponseController(w.ResponseWriter).SetWriteDeadline(time.Now().Add(-time.Second))
	return true
}

func (w *activeWriter) Write(p []byte) (int, error) {
	w.started.Store(true)
	w.markIfAnswered(len(p))
	if w.cutIfKilled() {
		return 0, errCut
	}
	n, err := w.ResponseWriter.Write(p)
	if n > 0 {
		w.act.touch()
		if w.left > 0 {
			w.left = max(w.left-int64(n), 0)
		}
	}
	return n, err
}

func (w *activeWriter) WriteHeader(code int) {
	if w.heading != nil {
		w.heading()
	}
	if code >= 200 || code == http.StatusSwitchingProtocols {
		w.started.Store(true)
	}
	if code >= 200 && w.answer != nil && !w.marked {
		w.left = answerLeft(w.Header(), code, w.head)
		w.markIfAnswered(0)
	}
	w.cutIfKilled()
	w.act.touch()
	w.ResponseWriter.WriteHeader(code)
}

func (w *activeWriter) Unwrap() http.ResponseWriter { return w.ResponseWriter }

// declaredBody is an upstream answer's body of a declared length (0 for
// a bodyless answer). Once all of it was read, the one error a state
// change's own cancel gives a read (context.Canceled), after the answer
// was decided (revokedAfterMark), ends the body as complete: the copy is
// not aborted, which would close the guest's connection. Any other error,
// and any error before the declared length, passes through.
type declaredBody struct {
	io.ReadCloser
	left             int64
	revokedAfterMark func() bool
}

func (b *declaredBody) Read(p []byte) (int, error) {
	n, err := b.ReadCloser.Read(p)
	b.left -= int64(n)
	if err != nil && b.left <= 0 && errors.Is(err, context.Canceled) && b.revokedAfterMark() {
		return n, io.EOF
	}
	return n, err
}

// activeBody marks the request active as its body is read.
type activeBody struct {
	io.ReadCloser
	act *activity
}

func (b activeBody) Read(p []byte) (int, error) {
	n, err := b.ReadCloser.Read(p)
	if n > 0 {
		b.act.touch()
	}
	return n, err
}

// watch cuts a request that has moved no byte for the idle limit (P8):
// an upstream that stops reading and writing would otherwise hold its
// slot, and a WebSocket's splice, blocked on the upstream, would never see
// the guest's idle cut. For a WebSocket, a byte either way on the guest's
// connection counts too. It returns when ctx ends.
func (ss *termSession) watch(ctx context.Context, act *activity, ws bool, kill func()) {
	idle := ss.g.lim.StreamIdleTimeout
	if idle <= 0 {
		return
	}
	last := func() time.Time {
		t := act.since()
		if ws {
			if c := ss.act.since(); c.After(t) {
				t = c
			}
		}
		return t
	}
	timer := time.NewTimer(idle)
	defer timer.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-timer.C:
			if left := idle - time.Since(last()); left > 0 {
				timer.Reset(left)
				continue
			}
			kill()
			return
		}
	}
}

// ServeHTTP checks, swaps and forwards one request of the terminated
// connection.
func (ss *termSession) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	g, a, name := ss.g, ss.a, ss.name
	if ss.h1 {
		defer func() {
			ss.completed.Add(1)
			select {
			case ss.reqDone <- struct{}{}:
			default:
			}
		}()
	}
	// The pump's marks, never forwarded; a request on HTTP/1.1 without
	// the verdict (or marked refuse) is refused. The guest's User-Agent
	// fields come back from markUA, as many as it sent.
	pumped := true
	if ss.h1 {
		pumped = r.Header.Get(ss.mark) == markOK
		r.Header.Del(ss.mark)
		ua := slices.Clone(r.Header.Values(ss.markUA))
		r.Header.Del(ss.markUA)
		r.Header.Del("User-Agent")
		if len(ua) > 0 {
			r.Header["User-Agent"] = ua
		}
	}
	if !ss.enterHandler() {
		respondFixed(w, r, http.StatusServiceUnavailable, msgUnavailable)
		return
	}
	defer ss.exitHandler()
	if !g.enter() {
		respondFixed(w, r, http.StatusServiceUnavailable, msgUnavailable)
		return
	}
	defer g.wg.Done()
	method := methodOf(r)

	var (
		cur  *shed
		t    *tracked
		used []boundHeader
		ws   bool
		rule string
		// ruleSet names the rule sets that allowed the request.
		ruleSet string
	)
	ctx, cancel := context.WithCancel(r.Context())
	defer cancel()
	var timedOut, revoked atomic.Bool
	reasonOf := func(err error) string {
		if revoked.Load() {
			// A state change cut this request (on h2 its stream alone).
			return ReasonRevoked
		}
		return upstreamReason(err, a.ctx, ctx, timedOut.Load())
	}
	// The answer's writer (set before the upstream exchange starts), and
	// whether this handler still runs: an h2 stream is reset through w
	// only while it does (net/http drops w's stream when it returns).
	var (
		wmu  sync.Mutex
		aw   *activeWriter
		live = true
	)
	defer func() {
		wmu.Lock()
		live = false
		wmu.Unlock()
	}()
	// kill cuts the request: the upstream exchange is cancelled (before
	// SetState returns, when a state change cut it), though bytes a write
	// had already handed to the upstream connection may still reach it,
	// the host the value was bound to.
	kill := func() {
		cancel()
		// Latched first: a write the proxy has not begun yet (its
		// answer just arrived) is cut as it starts (activeWriter).
		wmu.Lock()
		if aw != nil {
			aw.killed.Store(true)
		}
		wmu.Unlock()
		if ws || ss.h1 {
			// A WebSocket, or the only request of an HTTP/1.1
			// connection: the guest's connection goes too.
			a.p.kill()
			return
		}
		// An h2 stream whose answer has begun: cancelling the upstream
		// exchange does not stop a write blocked on the guest's flow
		// control window (whose queued bytes would drain later), so the
		// stream is reset now, by a write deadline in the past.
		wmu.Lock()
		defer wmu.Unlock()
		if live && aw != nil && aw.started.Load() {
			_ = http.NewResponseController(w).SetWriteDeadline(time.Now().Add(-time.Second))
		}
	}
	// answering: the answer's last bytes were being handed over before
	// any state change revoked the request (activeWriter.answer).
	var answering atomic.Bool
	revoke := func() {
		revoked.Store(true)
		if answering.Load() {
			// The answer is decided: the upstream exchange is cancelled,
			// the guest's connection kept for its next request.
			cancel()
			return
		}
		kill()
	}
	for attempt := 0; ; attempt++ {
		var why string
		cur, why = g.lookup(a.src)
		if cur == nil || why != "" || cur.key != a.s.key {
			s := cur
			if s == nil || s.key != a.s.key {
				s = a.s
			}
			g.auditRequest(s, a.src, VerdictDeny, ReasonRevoked, name, method, "", "", nil)
			respondFixed(w, r, http.StatusForbidden, msgRefused)
			return
		}
		var (
			reason, path string
			d            policy.RequestDecision
		)
		ws, reason = checkTerminatedRequest(r, name)
		if !pumped && reason != ReasonMethodRefused {
			// (CONNECT, which the pump refuses for its authority form,
			// is refused as a method all the same.)
			reason = ReasonBadRequest
		}
		if reason == "" && !terminates(cur, name) {
			// R14: the policy at this request, not the connection's.
			reason = ReasonNotInRules
		}
		if reason == "" {
			// The path and method, by the rules at this request (P7d, P9).
			path, d, reason = checkRequestRules(cur.pol, name, r)
			rule, ruleSet = d.Rule, strings.Join(cur.pol.SetNames(d.Sets), ",")
		}
		bound := bindingsFor(cur, name)
		if reason == "" && duplicateBound(r.Header, bound) {
			reason = ReasonBadRequest
		}
		if reason != "" {
			g.auditRequest(cur, a.src, VerdictDeny, reason, name, method, "", "", nil)
			respondFixed(w, r, http.StatusForbidden, msgRefused)
			return
		}
		hdr := r.Header.Clone()
		used = swapHeaders(hdr, bound)
		var auth *policy.Entry
		if ws {
			auth = &d.Entry
		}
		t, why = g.openRequest(a.src, cur, name, r.Method, path, used, ws, auth, revoke)
		if why == errStaleShed && attempt < 3 {
			continue
		}
		if t == nil {
			if why == errStaleShed {
				why = ReasonRevoked
			}
			g.auditRequest(cur, a.src, VerdictDeny, why, name, method, "", "", nil)
			if why == ReasonTooManyConnections {
				respondFixed(w, r, http.StatusServiceUnavailable, msgUnavailable)
			} else {
				respondFixed(w, r, http.StatusForbidden, msgRefused)
			}
			return
		}
		r.Header = hdr
		break
	}
	defer g.release(t)
	g.auditRequest(cur, a.src, VerdictAllow, ReasonInRules, name, method, rule, ruleSet, credentialNames(used))

	pool, err := cur.up.pool(name)
	if err != nil {
		g.auditRequest(cur, a.src, VerdictDeny, reasonOf(err), name, method, "", "", nil)
		respondFixed(w, r, http.StatusBadGateway, msgUpstream)
		return
	}
	tr := pool.h
	if ws {
		tr = pool.ws
	}
	act := newActivity()
	wmu.Lock()
	aw = &activeWriter{ResponseWriter: w, act: act}
	if h := g.hooks.heading.Load(); h != nil {
		aw.heading = *h
	}
	if ss.h1 {
		aw.cut = a.p.kill
		if !ws {
			aw.left, aw.head = -1, r.Method == http.MethodHead
			aw.answer = func() bool {
				return g.unlessRevoked(t, func() { answering.Store(true) })
			}
			if h := g.hooks.marking.Load(); h != nil {
				aw.marking = *h
			}
		}
	}
	if ctx.Err() != nil {
		// Cut before its writer existed (kill found none to latch).
		aw.killed.Store(true)
	}
	wmu.Unlock()
	go ss.watch(ctx, act, ws, func() {
		timedOut.Store(true)
		// Latched before started is read (as kill does): a head the proxy
		// is about to write (its answer passed ModifyResponse) is cut at
		// its first write, and an answer not begun still gets the 502.
		aw.killed.Store(true)
		if aw.started.Load() || ss.hijacked.Load() {
			// The answer has begun (or the connection was switched):
			// it cannot become the gate's 502, so the guest's
			// connection is cut too.
			kill()
			return
		}
		// No answer yet: the upstream exchange is cancelled and the
		// guest gets the fixed 502.
		cancel()
	})
	if r.Body != nil && r.Body != http.NoBody {
		r.Body = activeBody{ReadCloser: r.Body, act: act}
	}
	ended := false // ErrorHandler wrote this request's last line
	rp := &httputil.ReverseProxy{
		Rewrite: func(pr *httputil.ProxyRequest) {
			// The server name, never the request's own authority (P18a).
			pr.Out.URL.Scheme = "https"
			pr.Out.URL.Host = name
			pr.Out.URL.User = nil
			pr.Out.URL.Opaque = ""
			pr.Out.Host = name
		},
		Transport:     tr,
		FlushInterval: -1,
		ErrorLog:      discardLog,
		ModifyResponse: func(resp *http.Response) error {
			if h := g.hooks.answered.Load(); h != nil {
				(*h)()
			}
			// Cut (a state change, or the watchdog) after the upstream
			// answered and before anything was written: nothing of the
			// answer goes to the guest (the gate's fixed 502 does).
			if err := ctx.Err(); err != nil {
				return err
			}
			act.touch()
			// A switch only to the WebSocket the request asked for.
			if resp.StatusCode == http.StatusSwitchingProtocols && (!ws || !isWebSocketSwitch(resp)) {
				return errors.New("gate: a switch the request did not ask for")
			}
			// The same length the writer marks by (answerLeft).
			if left := answerLeft(resp.Header, resp.StatusCode, aw.head); aw.answer != nil && left >= 0 && len(resp.Trailer) == 0 {
				resp.Body = &declaredBody{ReadCloser: resp.Body, left: left, revokedAfterMark: func() bool {
					return answering.Load() && revoked.Load() && !timedOut.Load()
				}}
			}
			return nil
		},
		// The gate's own fixed 502 (nothing of the upstream's answer) goes
		// to the guest's writer itself, past the activeWriter: a request
		// cut before its answer began (killed) still gets it.
		ErrorHandler: func(_ http.ResponseWriter, r *http.Request, err error) {
			ended = true
			g.auditRequest(cur, a.src, VerdictDeny, reasonOf(err), name, method, "", "", nil)
			respondFixed(w, r, http.StatusBadGateway, msgUpstream)
		},
	}
	// A request revoked after its answer began ends outside ErrorHandler
	// (the proxy aborts the copy, by a panic on the server): it gets its
	// one revoked line here, as the handler ends either way. The release
	// comes first and says whether a state change revoked the request: one
	// that has not cut it yet (between its lock and its cut) has revoked
	// it all the same, and one after the release finds it ended.
	// An answer the state change revoked before it was decided ends here,
	// before the server can finish it (a chunked answer's last chunk, and
	// an h2 stream's end, go after the handler): on HTTP/1.1 the guest's
	// connection, on h2 the request's stream.
	defer func() {
		released := g.release(t)
		if released && !answering.Load() {
			if aw.cut != nil {
				aw.cut()
			} else if aw.started.Load() {
				// h2: the stream ends after the handler; reset it now.
				_ = http.NewResponseController(w).SetWriteDeadline(time.Now().Add(-time.Second))
			}
		}
		if (released || revoked.Load()) && !ended {
			g.auditRequest(cur, a.src, VerdictDeny, ReasonRevoked, name, method, "", "", nil)
		}
	}()
	// A WebSocket: the proxy closes the hijacked connection when the
	// splice ends; the session ends with it, even if the proxy panics.
	defer func() {
		if ss.hijacked.Load() {
			ss.end()
		}
	}()
	rp.ServeHTTP(aw, r.WithContext(ctx))
	if h := g.hooks.proxied.Load(); h != nil {
		(*h)()
	}
}
