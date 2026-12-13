package gate

import (
	"bufio"
	"context"
	"crypto/tls"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"os"
	"slices"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"testing"
	"time"

	"github.com/charliek/shed/internal/gate/policy"
	"github.com/miekg/dns"
)

var (
	loopback = netip.MustParseAddr("127.0.0.1")
	t0       = time.Date(2026, 12, 2, 10, 0, 0, 123456789, time.UTC)
)

// fakeClock is the gate's injected clock.
type fakeClock struct {
	mu  sync.Mutex
	now time.Time
}

func (c *fakeClock) Now() time.Time {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.now
}

func (c *fakeClock) Advance(d time.Duration) {
	c.mu.Lock()
	c.now = c.now.Add(d)
	c.mu.Unlock()
}

// memSink keeps audit records (decoded from their JSON, as a reader would
// see them) and the raw lines.
type memSink struct {
	mu    sync.Mutex
	recs  []Record
	lines []string
}

func (m *memSink) Record(v any) error {
	b, err := json.Marshal(v)
	if err != nil {
		return err
	}
	var r Record
	if err := json.Unmarshal(b, &r); err != nil {
		return err
	}
	m.mu.Lock()
	m.recs = append(m.recs, r)
	m.lines = append(m.lines, string(b))
	m.mu.Unlock()
	return nil
}

func (m *memSink) all() []Record {
	m.mu.Lock()
	defer m.mu.Unlock()
	return append([]Record(nil), m.recs...)
}

func (m *memSink) text() string {
	m.mu.Lock()
	defer m.mu.Unlock()
	return strings.Join(m.lines, "\n")
}

// wait returns the first record matching pred, waiting up to 3 s.
func (m *memSink) wait(t *testing.T, what string, pred func(Record) bool) Record {
	t.Helper()
	deadline := time.Now().Add(3 * time.Second)
	for {
		for _, r := range m.all() {
			if pred(r) {
				return r
			}
		}
		if time.Now().After(deadline) {
			t.Fatalf("no audit record %s; have:\n%s", what, m.text())
		}
		time.Sleep(10 * time.Millisecond)
	}
}

func isDecision(proto, verdict, reason string) func(Record) bool {
	return func(r Record) bool {
		return r.Event == EventDecision && r.Protocol == proto && r.Verdict == verdict && r.Reason == reason
	}
}

// fakeDNS is an upstream resolver on loopback.
type fakeDNS struct {
	mu      sync.Mutex
	answers map[string][]dns.RR // lower-case fqdn -> answer section
	rcode   map[string]int
	qclass  map[string]uint16 // lower-case fqdn -> the class the reply's question names
	queries []string
	holds   map[string]chan struct{}
	addr    string
	srvs    []*dns.Server
}

func newFakeDNS(t *testing.T) *fakeDNS {
	f := &fakeDNS{answers: map[string][]dns.RR{}, rcode: map[string]int{}, qclass: map[string]uint16{}}
	var pc net.PacketConn
	var l net.Listener
	for attempt := 0; ; attempt++ {
		var err error
		pc, err = net.ListenPacket("udp4", "127.0.0.1:0")
		if err != nil {
			t.Fatal(err)
		}
		port := pc.LocalAddr().(*net.UDPAddr).Port
		l, err = net.Listen("tcp4", net.JoinHostPort("127.0.0.1", strconv.Itoa(port)))
		if err == nil {
			break
		}
		_ = pc.Close()
		if attempt > 20 {
			t.Fatal(err)
		}
	}
	f.addr = pc.LocalAddr().String()
	h := dns.HandlerFunc(f.serve)
	f.srvs = []*dns.Server{{PacketConn: pc, Handler: h}, {Listener: l, Handler: h}}
	for _, s := range f.srvs {
		started := make(chan struct{})
		s.NotifyStartedFunc = func() { close(started) }
		go func(s *dns.Server) { _ = s.ActivateAndServe() }(s)
		<-started
	}
	t.Cleanup(func() {
		for _, s := range f.srvs {
			_ = s.Shutdown()
		}
	})
	return f
}

func (f *fakeDNS) serve(w dns.ResponseWriter, req *dns.Msg) {
	resp := new(dns.Msg)
	resp.SetReply(req)
	q := req.Question[0]
	name := strings.ToLower(q.Name)
	f.mu.Lock()
	f.queries = append(f.queries, name)
	if rc, ok := f.rcode[name]; ok {
		resp.Rcode = rc
	} else if q.Qtype == dns.TypeA {
		resp.Answer = append(resp.Answer, f.answers[name]...)
	}
	if c, ok := f.qclass[name]; ok {
		resp.Question[0].Qclass = c
	}
	hold := f.holds[name]
	f.mu.Unlock()
	if hold != nil {
		<-hold
	}
	resp.Compress = true // as real servers do
	if _, udp := w.RemoteAddr().(*net.UDPAddr); udp {
		size := dns.MinMsgSize
		if opt := req.IsEdns0(); opt != nil {
			size = int(opt.UDPSize())
		}
		resp.Truncate(size) // the gate asks again over TCP
	}
	_ = w.WriteMsg(resp)
}

// hold makes the upstream sit on queries for name until release is called.
func (f *fakeDNS) hold(t *testing.T, name string) (release func()) {
	ch := make(chan struct{})
	f.mu.Lock()
	if f.holds == nil {
		f.holds = map[string]chan struct{}{}
	}
	f.holds[dns.Fqdn(strings.ToLower(name))] = ch
	f.mu.Unlock()
	var once sync.Once
	release = func() { once.Do(func() { close(ch) }) }
	t.Cleanup(release)
	return release
}

// count is how many queries the upstream has had.
func (f *fakeDNS) count() int {
	f.mu.Lock()
	defer f.mu.Unlock()
	return len(f.queries)
}

// waitQueried waits until the upstream has had a query for name.
func (f *fakeDNS) waitQueried(t *testing.T, name string) {
	t.Helper()
	deadline := time.Now().Add(3 * time.Second)
	for !f.queried(name) {
		if time.Now().After(deadline) {
			t.Fatalf("upstream never asked for %s", name)
		}
		time.Sleep(5 * time.Millisecond)
	}
}

// setA answers name with A records (ttl seconds).
func (f *fakeDNS) setA(name string, ttl uint32, addrs ...string) {
	var rrs []dns.RR
	for _, a := range addrs {
		rrs = append(rrs, &dns.A{
			Hdr: dns.RR_Header{Name: dns.Fqdn(name), Rrtype: dns.TypeA, Class: dns.ClassINET, Ttl: ttl},
			A:   net.ParseIP(a),
		})
	}
	f.set(name, rrs...)
}

func (f *fakeDNS) set(name string, rrs ...dns.RR) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.answers[dns.Fqdn(strings.ToLower(name))] = rrs
}

func (f *fakeDNS) queried(name string) bool {
	f.mu.Lock()
	defer f.mu.Unlock()
	for _, q := range f.queries {
		if q == dns.Fqdn(name) {
			return true
		}
	}
	return false
}

// upReq is one request a fake upstream served.
type upReq struct {
	conn       string // the upstream connection it came on
	host       string
	requestURI string
	header     http.Header
}

// env is a running gate with fake upstreams.
type env struct {
	t     *testing.T
	g     *Gate
	cfg   Config
	clock *fakeClock
	sink  *memSink
	dns   *fakeDNS

	tlsUp  *httptest.Server
	httpUp *httptest.Server
	echo   net.Listener

	mu       sync.Mutex
	sni      []string
	reqs     []upReq
	dials    []string
	targets  map[int]string
	hostAddr []netip.Addr
	origDst  netip.AddrPort
	dialGate chan struct{}
	gen      uint64
}

type ctxKey struct{}

func newEnv(t *testing.T, tweak ...func(*Config)) *env {
	t.Helper()
	e := &env{t: t, clock: &fakeClock{now: t0}, sink: &memSink{}, targets: map[int]string{}}
	e.dns = newFakeDNS(t)
	for _, n := range []string{"api.example.test", "ws.example.test", "alt.example.test"} {
		e.dns.setA(n, 300, "127.0.0.1")
	}
	e.dns.setA("other.example.test", 300, "127.0.0.2")
	e.dns.setA("db.example.test", 60, "127.0.0.3")

	mux := http.NewServeMux()
	mux.HandleFunc("/", func(w http.ResponseWriter, r *http.Request) {
		e.mu.Lock()
		e.reqs = append(e.reqs, upReq{conn: fmt.Sprint(r.Context().Value(ctxKey{})), host: r.Host, requestURI: r.RequestURI, header: r.Header.Clone()})
		e.mu.Unlock()
		_, _ = io.Copy(io.Discard, r.Body)
		_, _ = fmt.Fprintf(w, "ok %s", r.Host)
	})
	mux.HandleFunc("/echo", func(w http.ResponseWriter, r *http.Request) {
		_, _ = io.Copy(w, r.Body)
	})
	// /enqueue acts on the request (records it), then loses the answer:
	// the connection closes before a byte of it is written.
	mux.HandleFunc("/enqueue", func(w http.ResponseWriter, r *http.Request) {
		e.mu.Lock()
		e.reqs = append(e.reqs, upReq{conn: fmt.Sprint(r.Context().Value(ctxKey{})), host: r.Host, requestURI: r.RequestURI, header: r.Header.Clone()})
		e.mu.Unlock()
		if c, _, err := http.NewResponseController(w).Hijack(); err == nil {
			_ = c.Close()
		}
	})
	// /early answers at once without reading the request body.
	mux.HandleFunc("/early", func(w http.ResponseWriter, r *http.Request) {
		http.Error(w, "too large", http.StatusRequestEntityTooLarge)
	})
	mux.HandleFunc("/stream", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/event-stream")
		for i := 0; ; i++ {
			if _, err := fmt.Fprintf(w, "data: %d\n\n", i); err != nil {
				return
			}
			w.(http.Flusher).Flush()
			select {
			case <-r.Context().Done():
				return
			case <-time.After(30 * time.Millisecond):
			}
		}
	})
	mux.HandleFunc("/ws", func(w http.ResponseWriter, r *http.Request) {
		e.mu.Lock()
		e.reqs = append(e.reqs, upReq{host: r.Host, requestURI: r.RequestURI, header: r.Header.Clone()})
		e.mu.Unlock()
		if !strings.EqualFold(r.Header.Get("Upgrade"), "websocket") {
			http.Error(w, "want websocket", http.StatusBadRequest)
			return
		}
		c, brw, err := http.NewResponseController(w).Hijack()
		if err != nil {
			return
		}
		defer c.Close()
		_, _ = brw.WriteString("HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\n\r\n")
		_ = brw.Flush()
		_, _ = io.Copy(c, brw) // echo
	})
	var connN int
	var connMu sync.Mutex
	tag := func(ctx context.Context, c net.Conn) context.Context {
		connMu.Lock()
		connN++
		n := connN
		connMu.Unlock()
		return context.WithValue(ctx, ctxKey{}, n)
	}
	e.httpUp = httptest.NewUnstartedServer(mux)
	e.httpUp.Config.ConnContext = tag
	e.httpUp.Config.ErrorLog = log.New(io.Discard, "", 0)
	e.httpUp.Start()
	t.Cleanup(e.httpUp.Close)

	e.tlsUp = httptest.NewUnstartedServer(mux)
	e.tlsUp.Config.ConnContext = tag
	e.tlsUp.Config.ErrorLog = log.New(io.Discard, "", 0)
	e.tlsUp.TLS = &tls.Config{GetConfigForClient: func(chi *tls.ClientHelloInfo) (*tls.Config, error) {
		e.mu.Lock()
		e.sni = append(e.sni, chi.ServerName)
		e.mu.Unlock()
		return nil, nil
	}}
	e.tlsUp.StartTLS()
	t.Cleanup(e.tlsUp.Close)

	echo, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	e.echo = echo
	t.Cleanup(func() { _ = echo.Close() })
	go func() {
		for {
			c, err := echo.Accept()
			if err != nil {
				return
			}
			go func() { _, _ = io.Copy(c, c); _ = c.Close() }()
		}
	}()

	e.targets[443] = e.tlsUp.Listener.Addr().String()
	e.targets[80] = e.httpUp.Listener.Addr().String()
	e.targets[8080] = e.httpUp.Listener.Addr().String()
	e.targets[5432] = echo.Addr().String()

	e.cfg = Config{
		ListenIP:   loopback,
		Ports:      Ports{HTTP: AnyPort, TLS: AnyPort, TCP: AnyPort, DNS: AnyPort},
		Upstreams:  []string{e.dns.addr},
		Audit:      e.sink,
		GuardAllow: []netip.Prefix{netip.MustParsePrefix("127.0.0.0/8")},
		HostAddrs: func() ([]netip.Addr, error) {
			e.mu.Lock()
			defer e.mu.Unlock()
			return append([]netip.Addr(nil), e.hostAddr...), nil
		},
		Now: e.clock.Now,
		OriginalDst: func(*net.TCPConn) (netip.AddrPort, error) {
			e.mu.Lock()
			defer e.mu.Unlock()
			if !e.origDst.IsValid() {
				return netip.AddrPort{}, errors.New("no original destination")
			}
			return e.origDst, nil
		},
		DialContext: e.dial,
		Limits:      Limits{HeadTimeout: 2 * time.Second},
	}
	for _, f := range tweak {
		f(&e.cfg)
	}
	g, err := New(e.cfg)
	if err != nil {
		t.Fatal(err)
	}
	if err := g.Listen(); err != nil {
		t.Fatal(err)
	}
	e.g = g
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	go func() { done <- g.Serve(ctx) }()
	t.Cleanup(func() {
		cancel()
		if err := <-done; err != nil {
			t.Errorf("Serve: %v", err)
		}
	})
	return e
}

func (e *env) dial(ctx context.Context, network, address string) (net.Conn, error) {
	ap, err := netip.ParseAddrPort(address)
	if err != nil {
		return nil, err
	}
	e.mu.Lock()
	e.dials = append(e.dials, address)
	target := e.targets[int(ap.Port())]
	gate := e.dialGate
	e.mu.Unlock()
	if target == "" {
		return nil, fmt.Errorf("no fake upstream for port %d", ap.Port())
	}
	if gate != nil { // a dial that hangs until released or cancelled
		select {
		case <-gate:
		case <-ctx.Done():
			return nil, ctx.Err()
		}
	}
	var d net.Dialer
	return d.DialContext(ctx, network, target)
}

func (e *env) dialLog() []string {
	e.mu.Lock()
	defer e.mu.Unlock()
	return append([]string(nil), e.dials...)
}

func (e *env) upReqs() []upReq {
	e.mu.Lock()
	defer e.mu.Unlock()
	return append([]upReq(nil), e.reqs...)
}

func (e *env) sniLog() []string {
	e.mu.Lock()
	defer e.mu.Unlock()
	return append([]string(nil), e.sni...)
}

func (e *env) setOrigDst(ap netip.AddrPort) {
	e.mu.Lock()
	e.origDst = ap
	e.mu.Unlock()
}

func (e *env) addHostAddr(a netip.Addr) {
	e.mu.Lock()
	e.hostAddr = append(e.hostAddr, a)
	e.mu.Unlock()
}

var alpha = ShedIdentity{Name: "alpha", CreatedAt: t0, ID: "id-alpha"}

func polJSON(t *testing.T, audit bool, entries ...policy.Entry) json.RawMessage {
	t.Helper()
	b, err := json.Marshal(policy.Policy{Version: policy.Version, Mode: policy.ModeGated, Audit: audit, Sets: []string{"test"}, Allow: inTestSet(entries)})
	if err != nil {
		t.Fatal(err)
	}
	return b
}

func entry(host string, ports ...int) policy.Entry { return policy.Entry{Host: host, Ports: ports} }

// inTestSet gives each entry with no sets the policy's first set ("test").
func inTestSet(entries []policy.Entry) []policy.Entry {
	out := slices.Clone(entries)
	for i := range out {
		if len(out[i].Sets) == 0 {
			out[i].Sets = []int{0}
		}
	}
	return out
}

// load applies a state with one shed (alpha) at 127.0.0.1.
func (e *env) load(entries ...policy.Entry) SetStateResult {
	e.t.Helper()
	return e.loadAs(alpha, false, entries...)
}

func (e *env) loadAs(id ShedIdentity, audit bool, entries ...policy.Entry) SetStateResult {
	e.t.Helper()
	return e.setState(map[netip.Addr]ShedState{loopback: {Identity: id, Policy: polJSON(e.t, audit, entries...)}})
}

func (e *env) setState(sheds map[netip.Addr]ShedState) SetStateResult {
	e.t.Helper()
	e.gen++
	res, err := e.g.SetState(e.gen, sheds)
	if err != nil {
		e.t.Fatalf("SetState: %v", err)
	}
	return res
}

func (e *env) connect(addr netip.AddrPort) *net.TCPConn {
	e.t.Helper()
	c, err := net.DialTimeout("tcp4", addr.String(), 2*time.Second)
	if err != nil {
		e.t.Fatalf("dial %s: %v", addr, err)
	}
	e.t.Cleanup(func() { _ = c.Close() })
	return c.(*net.TCPConn)
}

// expectReset asserts that c ends in an RST (not a FIN).
func expectReset(t *testing.T, c net.Conn) {
	t.Helper()
	_ = c.SetReadDeadline(time.Now().Add(5 * time.Second))
	buf := make([]byte, 4096)
	for {
		_, err := c.Read(buf)
		if err == nil {
			continue
		}
		if !errors.Is(err, syscall.ECONNRESET) {
			t.Fatalf("want a reset, got %v", err)
		}
		return
	}
}

// expectEnded asserts that c is closed or reset right now (no wait).
func expectEnded(t *testing.T, c net.Conn) {
	t.Helper()
	_ = c.SetReadDeadline(time.Now().Add(500 * time.Millisecond))
	buf := make([]byte, 64<<10)
	for {
		_, err := c.Read(buf)
		if err == nil {
			continue
		}
		var ne net.Error
		if errors.As(err, &ne) && ne.Timeout() {
			t.Fatalf("connection still open")
		}
		return
	}
}

// tlsConn opens a TLS connection through the gate's TLS listener.
func (e *env) tlsConn(serverName string) (*tls.Conn, error) {
	raw := e.connect(e.g.Addrs().TLS)
	c := tls.Client(raw, &tls.Config{ServerName: serverName, InsecureSkipVerify: true, NextProtos: []string{"http/1.1"}}) //nolint:gosec // test upstream
	_ = c.SetDeadline(time.Now().Add(5 * time.Second))
	if err := c.Handshake(); err != nil {
		return nil, err
	}
	_ = c.SetDeadline(time.Time{})
	return c, nil
}

// get sends one request on c (keep-alive) and reads the answer.
func get(t *testing.T, c net.Conn, br *bufio.Reader, raw string) *http.Response {
	t.Helper()
	if _, err := io.WriteString(c, raw); err != nil {
		t.Fatalf("write: %v", err)
	}
	_ = c.SetReadDeadline(time.Now().Add(5 * time.Second))
	resp, err := http.ReadResponse(br, nil)
	if err != nil {
		t.Fatalf("read response: %v", err)
	}
	return resp
}

func body(t *testing.T, resp *http.Response) string {
	t.Helper()
	b, err := io.ReadAll(resp.Body)
	if err != nil {
		t.Fatalf("body: %v", err)
	}
	_ = resp.Body.Close()
	return string(b)
}

// query asks the gate's resolver.
func (e *env) query(network string, name string, qtype uint16) (*dns.Msg, error) {
	m := new(dns.Msg)
	m.SetQuestion(dns.Fqdn(name), qtype)
	c := &dns.Client{Net: network, Timeout: 500 * time.Millisecond}
	addr := e.g.Addrs().DNSUDP.String()
	if network == "tcp" {
		addr = e.g.Addrs().DNSTCP.String()
	}
	in, _, err := c.Exchange(m, addr)
	return in, err
}

func aAddrs(m *dns.Msg) []string {
	var out []string
	for _, rr := range m.Answer {
		if a, ok := rr.(*dns.A); ok {
			out = append(out, a.A.String())
		}
	}
	return out
}

// gvConn is a guest connection as the VZ stack's front end gives it to the
// gate (plan 044 V8): gVisor's gonet connection behind the front end's
// adapter. It is not a *net.TCPConn and holds none the gate could find (the
// loopback socket that carries its bytes is unexported), and its errors
// have gVisor's semantics: a deadline is a net.Error whose Timeout is true
// but which is not os.ErrDeadlineExceeded, the guest's reset is an error
// that matches ErrGuestReset but not syscall.ECONNRESET, and any other
// error keeps only its text (gonet's errors.New(err.String())).
type gvConn struct {
	sock *net.TCPConn
	dst  netip.AddrPort
	// halfClosed is set by CloseWrite; drained counts what was read after
	// it (the refusal drain).
	halfClosed atomic.Bool
	drained    atomic.Int64
}

// gvTimeout is gonet's deadline error.
type gvTimeout struct{}

func (gvTimeout) Error() string   { return "i/o timeout" }
func (gvTimeout) Timeout() bool   { return true }
func (gvTimeout) Temporary() bool { return true }

// gvReset is the guest's reset as the adapter reports it.
type gvReset struct{}

func (gvReset) Error() string        { return "connection reset by peer" }
func (gvReset) Is(target error) bool { return target == ErrGuestReset }
func (gvReset) Unwrap() error        { return nil }
func gvError(op string, err error) error {
	switch {
	case err == nil:
		return nil
	case errors.Is(err, io.EOF):
		return io.EOF
	case errors.Is(err, os.ErrDeadlineExceeded):
		return &net.OpError{Op: op, Net: "tcp", Err: gvTimeout{}}
	case errors.Is(err, syscall.ECONNRESET):
		return &net.OpError{Op: op, Net: "tcp", Err: gvReset{}}
	}
	return &net.OpError{Op: op, Net: "tcp", Err: errors.New(err.Error())}
}

func (c *gvConn) Read(p []byte) (int, error) {
	n, err := c.sock.Read(p)
	if c.halfClosed.Load() {
		c.drained.Add(int64(n))
	}
	return n, gvError("read", err)
}

func (c *gvConn) Write(p []byte) (int, error) {
	n, err := c.sock.Write(p)
	return n, gvError("write", err)
}

func (c *gvConn) Close() error                         { return gvError("close", c.sock.Close()) }
func (c *gvConn) LocalAddr() net.Addr                  { return c.sock.LocalAddr() }
func (c *gvConn) RemoteAddr() net.Addr                 { return c.sock.RemoteAddr() }
func (c *gvConn) SetDeadline(t time.Time) error        { return c.sock.SetDeadline(t) }
func (c *gvConn) SetReadDeadline(t time.Time) error    { return c.sock.SetReadDeadline(t) }
func (c *gvConn) SetWriteDeadline(t time.Time) error   { return c.sock.SetWriteDeadline(t) }
func (c *gvConn) OriginalDst() (netip.AddrPort, error) { return c.dst, nil }
func (c *gvConn) CloseWrite() error {
	c.halfClosed.Store(true)
	return gvError("shutdown", c.sock.CloseWrite())
}

// Reset is gVisor's ep.Abort(): an RST.
func (c *gvConn) Reset() {
	_ = c.sock.SetLinger(0)
	_ = c.sock.Close()
}

var _ GuestConn = (*gvConn)(nil)

// stackGuest is a guest connection made through the stack front end:
// client is the guest's side, served is closed when Serve returns.
type stackGuest struct {
	client *net.TCPConn
	gv     *gvConn // the gate's side
	r      *Reservation
	served chan struct{}
}

// admitFrom admits a guest connection from src to dst (the stack front
// end at the guest's SYN); connect calls Connect before the handshake.
func (e *env) admitFrom(src netip.Addr, dst netip.AddrPort, connect bool) (*Reservation, error) {
	e.t.Helper()
	r, err := e.g.Admit(src, dst)
	if err != nil {
		return nil, err
	}
	if connect {
		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		if err := r.Connect(ctx); err != nil {
			return nil, err
		}
	}
	return r, nil
}

// handshake makes the guest's endpoint for r (a loopback socket pair) and
// serves it: the stack front end once the guest's handshake completes.
func (e *env) handshake(r *Reservation) *stackGuest {
	e.t.Helper()
	l, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		e.t.Fatal(err)
	}
	defer l.Close()
	client, err := net.DialTimeout("tcp4", l.Addr().String(), 2*time.Second)
	if err != nil {
		e.t.Fatal(err)
	}
	e.t.Cleanup(func() { _ = client.Close() })
	srv, err := l.Accept()
	if err != nil {
		e.t.Fatal(err)
	}
	sg := &stackGuest{client: client.(*net.TCPConn), gv: &gvConn{sock: srv.(*net.TCPConn), dst: r.Destination()}, r: r, served: make(chan struct{})}
	go func() {
		defer close(sg.served)
		r.Serve(sg.gv)
	}()
	return sg
}

// viaStack admits a guest connection from the shed at 127.0.0.1 to dst and
// serves it; the admission's refusal fails the test.
func (e *env) viaStack(dst netip.AddrPort, connect bool) *stackGuest {
	e.t.Helper()
	r, err := e.admitFrom(loopback, dst, connect)
	if err != nil {
		e.t.Fatalf("admit %s: %v", dst, err)
	}
	return e.handshake(r)
}

// waitServed waits for sg's Serve to return.
func (sg *stackGuest) waitServed(t *testing.T) {
	t.Helper()
	select {
	case <-sg.served:
	case <-time.After(5 * time.Second):
		t.Fatal("Serve did not return")
	}
}

// waitServing waits for the env's Serve to be running: a Close before
// that makes Serve return an error, which the env reports.
func (e *env) waitServing() {
	e.t.Helper()
	for deadline := time.Now().Add(3 * time.Second); ; time.Sleep(time.Millisecond) {
		e.g.lnMu.Lock()
		serving := e.g.serving
		e.g.lnMu.Unlock()
		if serving {
			return
		}
		if time.Now().After(deadline) {
			e.t.Fatal("the gate never served")
		}
	}
}

// closeGate closes the env's gate once its Serve is running.
func (e *env) closeGate() {
	e.t.Helper()
	e.waitServing()
	_ = e.g.Close()
}
