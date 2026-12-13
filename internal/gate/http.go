package gate

import (
	"bufio"
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/netip"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/charliek/shed/internal/gate/policy"
)

// maxHead bounds an HTTP request head.
const maxHead = 64 << 10

var (
	errHeadTooLarge = errors.New("request head too large")
	errObsFold      = errors.New("obsolete header line folding")
	errNotHTTP      = errors.New("not an HTTP/1.x request")
)

// httpSession is one redirected port-80 connection. Every request on it is
// checked against the shed's current policy (looked up per request, not
// captured at open), and the name and port checked are exactly the ones
// dialled and sent as Host. A request for another authority than the open
// upstream connection's closes that one and dials anew: a request never
// goes down another authority's connection.
type httpSession struct {
	g     *Gate
	s     *shed
	src   netip.Addr
	raw   GuestConn
	guest *meteredConn
	br    *bufio.Reader
	gw    *bufio.Writer
	act   *activity
	ctx   context.Context // the session's; revocation cancels it
	leg   *httpLeg
	// opened is when the guest's connection was accepted.
	opened time.Time
}

// httpLeg is the session's upstream connection to one authority. It is
// registered (admitted for its host and port) before it is resolved and
// dialled, so a SetState that removes its rule cancels those too.
type httpLeg struct {
	host    string
	port    int
	ap      netip.AddrPort
	conn    *meteredConn
	br      *bufio.Reader
	bw      *bufio.Writer
	t       *tracked
	shed    *shed
	verdict string
	start   time.Time
	cancel  context.CancelFunc
	spliced atomic.Bool
	dead    atomic.Bool

	mu sync.Mutex
	up net.Conn // set once dialled, unless killed first
}

// setUp attaches the dialled connection; false (and up closed) when the
// leg was killed first.
func (l *httpLeg) setUp(up net.Conn) bool {
	l.mu.Lock()
	defer l.mu.Unlock()
	if l.dead.Load() {
		_ = up.Close()
		return false
	}
	l.up = up
	return true
}

func (g *Gate) handleHTTP(a *accepted) {
	raw, src, s, t, p, ctx := a.raw, a.src, a.s, a.t, a.p, a.ctx
	defer raw.Close()
	defer p.cancel()
	defer g.release(t)
	act := newActivity()
	guest := newMetered(raw, g.lim.StreamIdleTimeout, act)
	h := &httpSession{
		g: g, s: s, src: src, raw: raw, guest: guest, act: act, ctx: ctx,
		br:     bufio.NewReaderSize(guest, maxHead),
		gw:     bufio.NewWriterSize(guest, 32<<10),
		opened: g.now(),
	}
	defer h.closeLeg()
	h.serve()
}

func (h *httpSession) serve() {
	g := h.g
	for first := true; ; first = false {
		if !first {
			h.guest.setFixed(time.Now().Add(g.lim.KeepAliveIdle))
			if _, err := h.br.Peek(1); err != nil {
				return // the guest closed or went idle between requests
			}
		}
		h.guest.setFixed(time.Now().Add(g.lim.HeadTimeout))
		hosts, err := peekHead(h.br)
		var req *http.Request
		if err == nil && len(hosts) <= 1 {
			req, err = http.ReadRequest(h.br)
		}
		h.guest.setFixed(time.Time{})
		switch {
		case errors.Is(err, errObsFold):
			h.refuse(h.s, ReasonBadRequest, "", 0, "folded header lines")
			return
		case err != nil && abandoned(err, h.guest.rd.Load()):
			g.auditAbandoned(h.s, h.src, ProtoHTTP, 80, h.opened)
			reset(h.raw)
			return
		case err != nil:
			reason := ReasonNotHTTP
			if deadlineError(err) {
				reason = ReasonTimeout
			}
			g.auditConn(h.s, h.src, ProtoHTTP, VerdictDeny, reason, "", 0, netip.AddrPort{})
			reset(h.raw)
			return
		case len(hosts) > 1:
			h.refuse(h.s, ReasonBadRequest, sanitize(hosts[0]), 0, "two Host headers")
			return
		case req.ProtoMajor != 1:
			g.auditConn(h.s, h.src, ProtoHTTP, VerdictDeny, ReasonNotHTTP, "", 0, netip.AddrPort{})
			reset(h.raw)
			return
		}
		if !h.exchange(req, hosts) {
			return
		}
	}
}

// exchange checks and carries one request; false ends the session.
func (h *httpSession) exchange(req *http.Request, hosts []string) bool {
	g := h.g
	cur, why := g.lookup(h.src)
	if cur == nil || cur.key != h.s.key || why != "" {
		if why == "" {
			why = ReasonRevoked
		}
		g.auditConn(h.s, h.src, ProtoHTTP, VerdictDeny, why, "", 0, netip.AddrPort{})
		reset(h.raw)
		return false
	}
	host, port, explicit, shown, reason := requestAuthority(req, hosts)
	if reason != "" {
		h.refuse(cur, reason, shown, port, "")
		return false
	}
	ws, ok := upgradeOf(req)
	if !ok {
		h.refuse(cur, ReasonBadRequest, host, port, "an upgrade other than WebSocket")
		return false
	}
	verdict := verdictFor(cur.pol, host, port, ProtoHTTP)
	if verdict == VerdictDeny {
		h.refuse(cur, ReasonNotInRules, host, port, "")
		return false
	}
	var sets string
	if verdict == VerdictAllow {
		sets = ruleSets(cur.pol, host, port, ProtoHTTP)
	}

	if l := h.leg; l != nil && (l.host != host || l.port != port || l.dead.Load()) {
		h.closeLeg()
	}
	reused := h.leg != nil
	if h.leg == nil && !h.dialLeg(cur, host, port, verdict) {
		return false
	}
	g.auditAdmitted(cur, h.src, ProtoHTTP, verdict, host, port, h.leg.ap, sets)

	authority := host
	if explicit {
		authority = net.JoinHostPort(host, strconv.Itoa(port))
	}
	req.Host = authority
	req.URL.Scheme, req.URL.Host, req.URL.User = "", "", nil
	req.RequestURI = ""
	if _, ok := req.Header["User-Agent"]; !ok {
		req.Header["User-Agent"] = []string{""} // write none, not Go's
	}
	rdBefore := h.leg.conn.rd.Load()
	resp, upl, err := h.roundTrip(h.leg, req)
	if err != nil && reused && replayable(req) && h.leg.conn.rd.Load() == rdBefore {
		// The kept-alive connection failed and nothing came back. The
		// upstream may still have acted on the request, so only a request
		// that is safe to repeat (GET, HEAD or OPTIONS, no body) is sent
		// once more, on a new connection to the same checked authority.
		h.closeLeg()
		if !h.dialLeg(cur, host, port, verdict) {
			return false
		}
		resp, upl, err = h.roundTrip(h.leg, req)
	}
	if err != nil {
		reset(h.raw)
		return false
	}
	leg := h.leg
	if resp.StatusCode == http.StatusSwitchingProtocols {
		if !ws || !upl.finished() {
			reset(h.raw)
			return false
		}
		if writeHead(h.gw, resp) != nil || h.gw.Flush() != nil {
			reset(h.raw)
			return false
		}
		leg.spliced.Store(true)
		if leg.dead.Load() { // revoked while switching
			reset(h.raw)
			return false
		}
		splice(h.guest, h.br, leg.conn, leg.br)
		return false
	}
	closeAfter := req.Close || resp.Close || (resp.ContentLength < 0 && !isChunked(resp.TransferEncoding))
	resp.Body = flushBeforeRead{ReadCloser: resp.Body, w: h.gw}
	err = resp.Write(noReadFrom{h.gw})
	if err == nil {
		err = h.gw.Flush()
	}
	_ = resp.Body.Close()
	if err != nil {
		reset(h.raw)
		return false
	}
	// The answer is out. A body the guest has not finished sending (the
	// upstream answered early) ends the connection: what follows on it is
	// not a request.
	if !upl.wait(g.lim.HeadTimeout) {
		return false
	}
	if closeAfter {
		return false
	}
	return true
}

// replayable says whether req may be sent again after a kept-alive
// connection failed with no answer: only a method that is safe to repeat
// and no body.
func replayable(req *http.Request) bool {
	switch req.Method {
	case http.MethodGet, http.MethodHead, http.MethodOptions:
		return req.Body == nil || req.Body == http.NoBody
	}
	return false
}

// dialLeg registers a leg for host:port against the shed's current state,
// then resolves and dials it under the leg's own context, which a
// revocation cancels.
func (h *httpSession) dialLeg(cur *shed, host string, port int, verdict string) bool {
	g := h.g
	ctx, cancel := context.WithCancel(h.ctx)
	leg := &httpLeg{host: host, port: port, shed: cur, verdict: verdict, start: g.now(), cancel: cancel}
	raw := h.raw
	kill := func() {
		leg.dead.Store(true)
		cancel()
		leg.mu.Lock()
		up := leg.up
		leg.mu.Unlock()
		if up != nil {
			_ = up.Close()
		}
		if leg.spliced.Load() {
			reset(raw)
		}
	}
	leg.t = g.openLeg(h.src, cur, host, port, kill)
	if leg.t == nil {
		cancel()
		g.auditConn(cur, h.src, ProtoHTTP, VerdictDeny, ReasonRevoked, host, port, netip.AddrPort{})
		reset(h.raw)
		return false
	}
	up, ap, reason := g.dialName(ctx, host, port)
	if up == nil || !leg.setUp(up) {
		revoked := g.release(leg.t)
		cancel()
		switch {
		case revoked || reason == ReasonRevoked || up != nil:
			g.auditConn(cur, h.src, ProtoHTTP, VerdictDeny, ReasonRevoked, host, port, ap)
			reset(h.raw)
		case reason == ReasonBlockedAddress:
			h.refuse(cur, reason, host, port, "")
		default:
			g.auditConn(cur, h.src, ProtoHTTP, VerdictDeny, reason, host, port, ap)
			h.respond(http.StatusBadGateway, fmt.Sprintf("shed gate: %s: %s\n", net.JoinHostPort(host, strconv.Itoa(port)), strings.ReplaceAll(reason, "_", " ")))
		}
		return false
	}
	leg.ap = ap
	leg.conn = newMetered(up, g.lim.StreamIdleTimeout, h.act)
	leg.br = bufio.NewReaderSize(leg.conn, 32<<10)
	leg.bw = bufio.NewWriterSize(leg.conn, 32<<10)
	h.leg = leg
	return true
}

func (h *httpSession) closeLeg() {
	l := h.leg
	if l == nil {
		return
	}
	h.leg = nil
	_ = l.conn.Close()
	l.cancel()
	revoked := h.g.release(l.t)
	h.g.auditClose(l.shed, h.src, ProtoHTTP, l.verdict, l.host, l.port, l.ap, l.conn.wr.Load(), l.conn.rd.Load(), l.start, revoked)
}

// upload is a request body on its way upstream, sent by its own goroutine
// while the gate reads the answer. A nil upload (no body) is finished.
type upload struct {
	done chan error
	err  error
	got  bool
	eof  atomic.Bool // the guest's body was read to its end

	mu       sync.Mutex
	answered bool        // the answer's head was read
	stop     *time.Timer // closes the upstream if no answer follows a failure
}

// fail ends a request whose body could not all be sent (the guest's body
// ended short, or the upstream stopped reading): the upstream's side is
// closed for writing, so it sees the request end incomplete and can answer
// or close; an answer already on its way is still read. If no answer head
// comes within limit, the upstream connection is closed, which ends the
// wait for it.
func (u *upload) fail(up *meteredConn, limit time.Duration) {
	_ = closeWrite(up)
	u.mu.Lock()
	defer u.mu.Unlock()
	if !u.answered {
		u.stop = time.AfterFunc(limit, func() { _ = up.Close() })
	}
}

// headRead records that the answer's head was read (or the read failed).
func (u *upload) headRead() {
	u.mu.Lock()
	defer u.mu.Unlock()
	u.answered = true
	if u.stop != nil {
		u.stop.Stop()
	}
}

// finished says whether the body was all sent (without waiting).
func (u *upload) finished() bool {
	if u == nil {
		return true
	}
	if !u.got {
		select {
		case u.err = <-u.done:
			u.got = true
		default:
			return false
		}
	}
	return u.err == nil
}

// wait reports whether the body was all sent. When the guest's body has
// been read to its end, only the last flush upstream can remain: it waits
// for that, at most limit. Otherwise it does not wait (the guest is still
// sending a body the upstream did not wait for) and reports false.
func (u *upload) wait(limit time.Duration) bool {
	if u == nil || u.finished() {
		return u == nil || u.err == nil
	}
	if !u.eof.Load() {
		return false
	}
	timer := time.NewTimer(limit)
	defer timer.Stop()
	select {
	case u.err = <-u.done:
		u.got = true
		return u.err == nil
	case <-timer.C:
		return false
	}
}

// eofBody marks its upload when the body has been read to its end.
type eofBody struct {
	io.ReadCloser
	eof *atomic.Bool
}

func (b eofBody) Read(p []byte) (int, error) {
	n, err := b.ReadCloser.Read(p)
	if errors.Is(err, io.EOF) {
		b.eof.Store(true)
	}
	return n, err
}

// roundTrip sends req on leg and reads the answer. A request body goes up
// from its own goroutine while the answer is read, so an interim answer
// (100 Continue, which a guest may wait for before it sends the body) or an
// early final answer reaches the guest at once. The upload is nil for a
// request without a body. On an error the leg's connection is closed, which
// ends the upload's writes; the caller resets the guest, which ends its
// reads.
func (h *httpSession) roundTrip(leg *httpLeg, req *http.Request) (*http.Response, *upload, error) {
	if req.Body == nil || req.Body == http.NoBody {
		if err := req.Write(noReadFrom{leg.bw}); err != nil {
			return nil, nil, err
		}
		if err := leg.bw.Flush(); err != nil {
			return nil, nil, err
		}
		resp, err := h.readResponse(leg, req)
		return resp, nil, err
	}
	upl := &upload{done: make(chan error, 1)}
	req.Body = flushBeforeRead{ReadCloser: eofBody{ReadCloser: req.Body, eof: &upl.eof}, w: leg.bw}
	h.g.wg.Add(1)
	go func() {
		defer h.g.wg.Done()
		err := req.Write(noReadFrom{leg.bw})
		if err == nil {
			err = leg.bw.Flush()
		}
		if err != nil {
			upl.fail(leg.conn, h.g.lim.HeadTimeout)
		}
		upl.done <- err
	}()
	resp, err := h.readResponse(leg, req)
	upl.headRead()
	if err != nil {
		_ = leg.conn.Close()
		return nil, upl, err
	}
	return resp, upl, nil
}

// readResponse reads the upstream's answer, passing informational (1xx)
// answers other than 101 on to the guest.
func (h *httpSession) readResponse(leg *httpLeg, req *http.Request) (*http.Response, error) {
	for {
		resp, err := http.ReadResponse(leg.br, req)
		if err != nil {
			return nil, err
		}
		if resp.StatusCode >= 100 && resp.StatusCode < 200 && resp.StatusCode != http.StatusSwitchingProtocols {
			if err := writeHead(h.gw, resp); err != nil {
				return nil, err
			}
			if err := h.gw.Flush(); err != nil {
				return nil, err
			}
			continue
		}
		return resp, nil
	}
}

// refuse answers 403 naming the host and closes the connection.
func (h *httpSession) refuse(s *shed, reason, host string, port int, detail string) {
	h.g.auditConn(s, h.src, ProtoHTTP, VerdictDeny, reason, host, port, netip.AddrPort{})
	target := host
	if host != "" && port != 0 {
		target = net.JoinHostPort(host, strconv.Itoa(port))
	}
	var msg string
	switch reason {
	case ReasonNotInRules:
		msg = fmt.Sprintf("shed gate: refused: %s is not in this shed's rules\n", target)
	case ReasonBlockedAddress:
		msg = fmt.Sprintf("shed gate: refused: %s resolves only to blocked addresses\n", target)
	default:
		if detail == "" {
			detail = strings.ReplaceAll(reason, "_", " ")
		}
		msg = fmt.Sprintf("shed gate: refused: %s (host %q)\n", detail, target)
	}
	h.respond(http.StatusForbidden, msg)
}

// respond writes a short answer with Connection: close and closes.
func (h *httpSession) respond(code int, body string) {
	_, _ = fmt.Fprintf(h.gw, "HTTP/1.1 %d %s\r\nContent-Type: text/plain; charset=utf-8\r\nContent-Length: %d\r\nConnection: close\r\n\r\n%s",
		code, http.StatusText(code), len(body), body)
	_ = h.gw.Flush()
	gracefulClose(h.raw)
}

// requestAuthority returns the one name and port a request is for. The
// Host header and an absolute-form URL must agree; CONNECT, a missing
// authority, userinfo, a scheme other than http, or two authorities are
// bad_request; a malformed name or port is bad_name. explicit says the
// authority carried a port.
func requestAuthority(req *http.Request, hosts []string) (host string, port int, explicit bool, shown, reason string) {
	if len(hosts) == 1 {
		shown = sanitize(hosts[0])
	}
	if req.Method == http.MethodConnect {
		return "", 0, false, sanitize(req.Host), ReasonBadRequest
	}
	auth := ""
	if req.URL.Scheme != "" || req.URL.Host != "" {
		if !strings.EqualFold(req.URL.Scheme, "http") || req.URL.Host == "" || req.URL.User != nil {
			return "", 0, false, sanitize(req.URL.Host), ReasonBadRequest
		}
		auth = req.URL.Host
		shown = sanitize(auth)
		if len(hosts) == 1 {
			h1, p1, _, err1 := splitAuthority(auth)
			h2, p2, _, err2 := splitAuthority(hosts[0])
			if err1 != nil || err2 != nil {
				return "", 0, false, shown, ReasonBadName
			}
			if h1 != h2 || p1 != p2 {
				return "", 0, false, shown, ReasonBadRequest
			}
		}
	} else {
		if len(hosts) != 1 {
			return "", 0, false, "", ReasonBadRequest
		}
		auth = hosts[0]
	}
	h, p, ex, err := splitAuthority(auth)
	if err != nil {
		return "", 0, false, shown, ReasonBadName
	}
	return h, p, ex, h, ""
}

// splitAuthority parses host[:port] (no IPv6 literal, no userinfo).
func splitAuthority(a string) (host string, port int, explicit bool, err error) {
	if a == "" || strings.ContainsAny(a, "[]@ ") {
		return "", 0, false, errors.New("bad authority")
	}
	host, port = a, 80
	if i := strings.LastIndexByte(a, ':'); i >= 0 {
		ps := a[i+1:]
		host = a[:i]
		if ps == "" || len(ps) > 5 {
			return "", 0, false, errors.New("bad port")
		}
		for j := 0; j < len(ps); j++ {
			if ps[j] < '0' || ps[j] > '9' {
				return "", 0, false, errors.New("bad port")
			}
		}
		port, _ = strconv.Atoi(ps)
		if port < 1 || port > 65535 {
			return "", 0, false, errors.New("bad port")
		}
		explicit = true
	}
	name, err := policy.CanonicalName(host)
	if err != nil {
		return "", 0, false, err
	}
	return name, port, explicit, nil
}

// upgradeOf says whether req asks for a WebSocket upgrade, and ok false for
// any other upgrade (h2c among them) or an HTTP2-Settings header.
func upgradeOf(req *http.Request) (ws, ok bool) {
	if _, has := req.Header["Http2-Settings"]; has {
		return false, false
	}
	vals := req.Header.Values("Upgrade")
	if len(vals) == 0 {
		return false, true
	}
	var tokens []string
	for _, v := range vals {
		for _, t := range strings.Split(v, ",") {
			if t = strings.TrimSpace(t); t != "" {
				tokens = append(tokens, strings.ToLower(t))
			}
		}
	}
	if len(tokens) == 1 && tokens[0] == "websocket" {
		return true, true
	}
	return false, false
}

func isChunked(te []string) bool {
	return len(te) > 0 && strings.EqualFold(te[len(te)-1], "chunked")
}

// writeHead writes a response's status line and headers.
func writeHead(w io.Writer, resp *http.Response) error {
	var b bytes.Buffer
	fmt.Fprintf(&b, "HTTP/%d.%d %s\r\n", resp.ProtoMajor, resp.ProtoMinor, resp.Status)
	if err := resp.Header.Write(&b); err != nil {
		return err
	}
	b.WriteString("\r\n")
	_, err := w.Write(b.Bytes())
	return err
}

// noReadFrom is a bufio.Writer without its ReadFrom: that method reads
// straight into the writer's own buffer, which flushBeforeRead would flush
// from under it. It keeps WriteByte so Request.Write adds no buffer of its
// own.
type noReadFrom struct{ w *bufio.Writer }

func (n noReadFrom) Write(p []byte) (int, error)       { return n.w.Write(p) }
func (n noReadFrom) WriteByte(c byte) error            { return n.w.WriteByte(c) }
func (n noReadFrom) WriteString(s string) (int, error) { return n.w.WriteString(s) }

// flushBeforeRead flushes w before each read of the body, so whatever was
// written is on the wire before the copy waits for more: streamed bodies
// (event streams, chunked downloads, uploads) are never held back. The
// writer the body is copied to must be noReadFrom.
type flushBeforeRead struct {
	io.ReadCloser
	w *bufio.Writer
}

func (f flushBeforeRead) Read(p []byte) (int, error) {
	if f.w.Buffered() > 0 {
		if err := f.w.Flush(); err != nil {
			return 0, err
		}
	}
	return f.ReadCloser.Read(p)
}

// peekHead reads ahead (without consuming) to the end of the request head,
// at most maxHead bytes, and returns the Host header values in it. It
// refuses folded header lines, which could hide a second authority.
func peekHead(br *bufio.Reader) ([]string, error) {
	var sc headScan
	need := 1
	for {
		if _, err := br.Peek(need); err != nil {
			if errors.Is(err, bufio.ErrBufferFull) {
				return nil, errHeadTooLarge
			}
			return nil, err
		}
		buf, _ := br.Peek(br.Buffered())
		done, err := sc.feed(buf)
		if err != nil {
			return nil, err
		}
		if done {
			return sc.hosts, nil
		}
		if len(buf) >= maxHead {
			return nil, errHeadTooLarge
		}
		need = len(buf) + 1
	}
}

func isLetter(c byte) bool { return c >= 'A' && c <= 'Z' || c >= 'a' && c <= 'z' }

// headScan scans a request head line by line, incrementally.
type headScan struct {
	pos     int
	lines   int
	checked int
	hosts   []string
}

func (s *headScan) feed(buf []byte) (bool, error) {
	if s.lines == 0 {
		// The request line: refuse at the first byte that cannot be in
		// one (a TLS record, binary), rather than wait for a newline.
		for ; s.checked < len(buf); s.checked++ {
			c := buf[s.checked]
			if s.checked == 0 && !isLetter(c) {
				return false, errNotHTTP
			}
			if c == '\n' {
				break
			}
			if (c < 0x20 && c != '\r') || c >= 0x7f {
				return false, errNotHTTP
			}
		}
	}
	for {
		i := bytes.IndexByte(buf[s.pos:], '\n')
		if i < 0 {
			return false, nil
		}
		line := bytes.TrimSuffix(buf[s.pos:s.pos+i], []byte("\r"))
		s.pos += i + 1
		s.lines++
		if s.lines == 1 {
			continue // the request line
		}
		if len(line) == 0 {
			return true, nil
		}
		if line[0] == ' ' || line[0] == '\t' {
			return false, errObsFold
		}
		if c := bytes.IndexByte(line, ':'); c >= 0 {
			if strings.EqualFold(strings.TrimSpace(string(line[:c])), "host") {
				s.hosts = append(s.hosts, strings.TrimSpace(string(line[c+1:])))
			}
		}
	}
}
