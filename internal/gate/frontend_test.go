package gate

import (
	"bufio"
	"context"
	"crypto/tls"
	"errors"
	"io"
	"net"
	"net/http"
	"net/netip"
	"os"
	"strings"
	"sync"
	"syscall"
	"testing"
	"time"

	"github.com/miekg/dns"
)

// The fake's errors are gVisor's, not the kernel's: the gate's checks must
// not lean on either.
func TestGVErrorsAreNotTheKernels(t *testing.T) {
	timeout := gvError("read", os.ErrDeadlineExceeded)
	if errors.Is(timeout, os.ErrDeadlineExceeded) {
		t.Fatal("the fake's timeout is os.ErrDeadlineExceeded")
	}
	var ne net.Error
	if !errors.As(timeout, &ne) || !ne.Timeout() {
		t.Fatal("the fake's timeout is not a net.Error timeout")
	}
	rst := gvError("read", syscall.ECONNRESET)
	if errors.Is(rst, syscall.ECONNRESET) || !errors.Is(rst, ErrGuestReset) {
		t.Fatalf("the fake's reset: %v", rst)
	}
}

func TestDeadlineError(t *testing.T) {
	for _, c := range []struct {
		name string
		err  error
		want bool
	}{
		{"os deadline", &net.OpError{Op: "read", Err: os.ErrDeadlineExceeded}, true},
		{"gVisor deadline", gvError("read", os.ErrDeadlineExceeded), true},
		// keepalive giving up on a peer: the connection failed, it is not
		// a deadline the gate set (the listener front end's behaviour is
		// unchanged by the generalisation).
		{"kernel ETIMEDOUT", &net.OpError{Op: "read", Err: os.NewSyscallError("read", syscall.ETIMEDOUT)}, false},
		{"reset", gvError("read", syscall.ECONNRESET), false},
		{"eof", io.EOF, false},
		{"nil", nil, false},
	} {
		t.Run(c.name, func(t *testing.T) {
			if got := deadlineError(c.err); got != c.want {
				t.Errorf("%v, want %v", got, c.want)
			}
		})
	}
}

// The listener front end marks the kernel's reset as the guest's and keeps
// it matching ECONNRESET.
func TestListenerFrontEndMarksResets(t *testing.T) {
	l, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer l.Close()
	c, err := net.Dial("tcp4", l.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	s, err := l.Accept()
	if err != nil {
		t.Fatal(err)
	}
	g := &tcpGuest{TCPConn: s.(*net.TCPConn)}
	defer g.Close()
	_ = c.(*net.TCPConn).SetLinger(0)
	_ = c.Close()
	_ = g.SetReadDeadline(time.Now().Add(2 * time.Second))
	_, err = g.Read(make([]byte, 1))
	if !errors.Is(err, ErrGuestReset) || !errors.Is(err, syscall.ECONNRESET) || !abandoned(err, 0) {
		t.Fatalf("read after the peer's reset: %v", err)
	}
}

// stackTLS opens a TLS connection to 127.0.0.1:443 through the stack front
// end.
func (e *env) stackTLS(name string) (*tls.Conn, *stackGuest, error) {
	sg := e.viaStack(netip.MustParseAddrPort("127.0.0.1:443"), false)
	c := tls.Client(sg.client, &tls.Config{ServerName: name, InsecureSkipVerify: true, NextProtos: []string{"http/1.1"}}) //nolint:gosec // test upstream
	_ = c.SetDeadline(time.Now().Add(5 * time.Second))
	if err := c.Handshake(); err != nil {
		return nil, sg, err
	}
	_ = c.SetDeadline(time.Time{})
	return c, sg, nil
}

// The idle cut and the one-way stream over a connection with gVisor's
// timeouts: an active stream is never cut, an idle one is.
func TestStackActiveStreamNotCutIdleOneIs(t *testing.T) {
	e := newEnv(t, func(cfg *Config) { cfg.Limits.StreamIdleTimeout = 300 * time.Millisecond })
	e.load(entry("api.example.test"))
	c, _, err := e.stackTLS("api.example.test")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := io.WriteString(c, "GET /stream HTTP/1.1\r\nHost: api.example.test\r\n\r\n"); err != nil {
		t.Fatal(err)
	}
	br := bufio.NewReader(c)
	_ = c.SetReadDeadline(time.Now().Add(5 * time.Second))
	end := time.Now().Add(time.Second)
	events := 0
	for time.Now().Before(end) {
		line, err := br.ReadString('\n')
		if err != nil {
			t.Fatalf("stream cut after %d events: %v", events, err)
		}
		if strings.HasPrefix(line, "data:") {
			events++
		}
	}
	if events < 10 {
		t.Fatalf("only %d events", events)
	}
	_ = c.Close()

	idle, sg, err := e.stackTLS("api.example.test")
	if err != nil {
		t.Fatal(err)
	}
	start := time.Now()
	_ = idle.SetReadDeadline(time.Now().Add(5 * time.Second))
	if _, err := idle.Read(make([]byte, 1)); err == nil {
		t.Fatal("idle connection read data")
	}
	if el := time.Since(start); el > 3*time.Second {
		t.Fatalf("idle connection lasted %v", el)
	}
	sg.waitServed(t)
}

// A head that does not come in time is a timeout (not not_tls or
// not_http), and the guest gets a reset.
func TestStackHeadTimeout(t *testing.T) {
	for _, c := range []struct {
		proto string
		port  uint16
		send  string
	}{{ProtoTLS, 443, ""}, {ProtoHTTP, 80, "GET / HTTP/1.1\r\n"}} {
		t.Run(c.proto, func(t *testing.T) {
			e := newEnv(t, func(cfg *Config) { cfg.Limits.HeadTimeout = 300 * time.Millisecond })
			e.load(entry("api.example.test"))
			sg := e.viaStack(netip.AddrPortFrom(netip.MustParseAddr("192.0.2.10"), c.port), false)
			if c.send != "" {
				if _, err := io.WriteString(sg.client, c.send); err != nil {
					t.Fatal(err)
				}
			}
			expectReset(t, sg.client)
			e.sink.wait(t, "timeout", isDecision(c.proto, VerdictDeny, ReasonTimeout))
			sg.waitServed(t)
		})
	}
}

// A guest that closes or resets before sending a byte asked for nothing:
// a close line, not a refusal.
func TestStackClosedBeforeAnyByteIsNotARefusal(t *testing.T) {
	for _, l := range []struct {
		proto string
		port  int
	}{{ProtoTLS, 443}, {ProtoHTTP, 80}} {
		for _, how := range []string{"close", "reset"} {
			t.Run(l.proto+" "+how, func(t *testing.T) {
				e := newEnv(t)
				e.load(entry("api.example.test"))
				sg := e.viaStack(netip.AddrPortFrom(netip.MustParseAddr("192.0.2.10"), uint16(l.port)), false)
				if how == "reset" {
					_ = sg.client.SetLinger(0)
				}
				_ = sg.client.Close()
				r := e.sink.wait(t, "the close line", func(r Record) bool { return r.Event == EventClose && r.Protocol == l.proto })
				if r.Reason != ReasonClosed || r.Port != l.port || r.Shed != alpha.Name {
					t.Errorf("close line %+v", r)
				}
				for _, r := range e.sink.all() {
					if r.Event == EventDecision {
						t.Errorf("a decision line for a connection that sent nothing: %+v", r)
					}
				}
				sg.waitServed(t)
			})
		}
	}
}

// A 403 reaches the guest whole although it is still sending: the gate
// half-closes and drains (gracefulClose) through the front end's
// CloseWrite, not a *net.TCPConn.
func TestStackRefusalIsDrainedNotReset(t *testing.T) {
	e := newEnv(t)
	e.load(entry("api.example.test"))
	sg := e.viaStack(netip.MustParseAddrPort("192.0.2.10:80"), false)
	go func() {
		_, _ = io.WriteString(sg.client, "POST / HTTP/1.1\r\nHost: other.example.test\r\nContent-Length: 200000\r\n\r\n")
		_, _ = sg.client.Write(make([]byte, 200000))
	}()
	_ = sg.client.SetReadDeadline(time.Now().Add(5 * time.Second))
	resp, err := http.ReadResponse(bufio.NewReader(sg.client), nil)
	if err != nil {
		t.Fatalf("read the refusal: %v", err)
	}
	if resp.StatusCode != http.StatusForbidden || !strings.Contains(body(t, resp), "other.example.test") {
		t.Fatalf("status %d", resp.StatusCode)
	}
	e.sink.wait(t, "refused", isDecision(ProtoHTTP, VerdictDeny, ReasonNotInRules))
	sg.waitServed(t)
	if !sg.gv.halfClosed.Load() || sg.gv.drained.Load() == 0 {
		t.Fatalf("half-closed %v, drained %d bytes: the refusal was not drained through the front end", sg.gv.halfClosed.Load(), sg.gv.drained.Load())
	}
}

// A refusal after the guest's handshake is a reset through the front
// end's Reset.
func TestStackRefusalIsReset(t *testing.T) {
	e := newEnv(t)
	e.load(entry("api.example.test"))
	sg := e.viaStack(netip.MustParseAddrPort("192.0.2.10:443"), false)
	if _, err := sg.client.Write(clientHello(t, "other.example.test")); err != nil {
		t.Fatal(err)
	}
	expectReset(t, sg.client)
	e.sink.wait(t, "refused", isDecision(ProtoTLS, VerdictDeny, ReasonNotInRules))
}

func refusalReason(err error) string {
	var re *RefusedError
	if errors.As(err, &re) {
		return re.Reason
	}
	return ""
}

// Admit refuses before the guest's handshake: an unknown source, a closed
// shed, and another port the rules do not admit. Each is audited as the
// listeners audit it; nothing is dialled.
func TestAdmitRefusesBeforeTheHandshake(t *testing.T) {
	e := newEnv(t)
	e.load(entry("db.example.test", 5432))

	_, err := e.g.Admit(netip.MustParseAddr("127.0.0.2"), netip.MustParseAddrPort("192.0.2.10:443"))
	if !errors.Is(err, ErrRefused) || refusalReason(err) != ReasonUnknownSource {
		t.Fatalf("unknown source: %v", err)
	}
	e.sink.wait(t, "unknown source", isDecision(ProtoTLS, VerdictDeny, ReasonUnknownSource))

	// Not resolved by the gate: refused, with the TCP rule's reason.
	_, err = e.g.Admit(loopback, netip.MustParseAddrPort("127.0.0.3:5432"))
	if refusalReason(err) != ReasonNotResolved {
		t.Fatalf("not resolved: %v", err)
	}
	e.sink.wait(t, "not resolved", isDecision(ProtoTCP, VerdictDeny, ReasonNotResolved))

	// Resolved: admitted.
	if m, err := e.query("udp", "db.example.test", dns.TypeA); err != nil || len(aAddrs(m)) != 1 {
		t.Fatalf("resolve: %v %v", m, err)
	}
	r, err := e.g.Admit(loopback, netip.MustParseAddrPort("127.0.0.3:5432"))
	if err != nil {
		t.Fatalf("resolved: %v", err)
	}
	r.Cancel()

	// A closed shed (its policy refused).
	e.setState(map[netip.Addr]ShedState{loopback: {Identity: alpha, Policy: []byte(`{"version":1,"mode":"isolated"}`)}})
	if _, err := e.g.Admit(loopback, netip.MustParseAddrPort("192.0.2.10:80")); refusalReason(err) != ReasonNoPolicy {
		t.Fatalf("closed shed: %v", err)
	}
	if d := e.dialLog(); len(d) != 0 {
		t.Fatalf("dialled %v", d)
	}
}

// A reservation counts toward the shed's cap like an open connection, and
// gives its place back when cancelled.
func TestReservationCountsTowardTheCap(t *testing.T) {
	e := newEnv(t, func(cfg *Config) { cfg.Limits.MaxConnsPerShed = 2 })
	e.load(entry("api.example.test"))
	dst := netip.MustParseAddrPort("192.0.2.10:443")
	r1, err := e.g.Admit(loopback, dst)
	if err != nil {
		t.Fatal(err)
	}
	r2, err := e.g.Admit(loopback, dst)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := e.g.Admit(loopback, dst); refusalReason(err) != ReasonTooManyConnections {
		t.Fatalf("third: %v", err)
	}
	if n := e.g.Status()[loopback].Connections; n != 2 {
		t.Fatalf("connections %d", n)
	}
	r1.Cancel()
	r3, err := e.g.Admit(loopback, dst)
	if err != nil {
		t.Fatalf("after a cancel: %v", err)
	}
	r2.Cancel()
	r3.Cancel()
	if n := e.g.Status()[loopback].Connections; n != 0 {
		t.Fatalf("connections %d after cancelling all", n)
	}
	// Serve after Cancel resets the guest at once.
	sg := e.handshake(r1)
	expectEnded(t, sg.client)
	sg.waitServed(t)
}

func waitDone(t *testing.T, r *Reservation) {
	t.Helper()
	select {
	case <-r.Done():
	case <-time.After(3 * time.Second):
		t.Fatal("the reservation's Done never closed")
	}
}

// A state change that no longer admits a reservation revokes it while the
// guest's side is still connecting: Done closes, and the endpoint made
// after that is reset.
func TestRevokedWhileTheGuestConnects(t *testing.T) {
	e := newEnv(t)
	e.load(entry("api.example.test"))
	r, err := e.g.Admit(loopback, netip.MustParseAddrPort("192.0.2.10:443"))
	if err != nil {
		t.Fatal(err)
	}
	if res := e.setState(map[netip.Addr]ShedState{}); res.Closed != 1 {
		t.Fatalf("closed %d, want the reservation", res.Closed)
	}
	waitDone(t, r)
	sg := e.handshake(r)
	expectReset(t, sg.client)
	sg.waitServed(t)
}

// Connect dials before the guest's handshake; a revocation then closes the
// upstream, and the guest's endpoint made later is reset; the close line
// says revoked.
func TestRevokedAfterConnectClosesBoth(t *testing.T) {
	e := newEnv(t)
	e.load(entry("db.example.test", 5432))
	if _, err := e.query("udp", "db.example.test", dns.TypeA); err != nil {
		t.Fatal(err)
	}
	r, err := e.admitFrom(loopback, netip.MustParseAddrPort("127.0.0.3:5432"), true)
	if err != nil {
		t.Fatal(err)
	}
	e.sink.wait(t, "admitted", isDecision(ProtoTCP, VerdictAllow, ReasonInRules))
	if res := e.loadAs(alpha, false, entry("api.example.test")); res.Closed != 1 {
		t.Fatalf("closed %d", res.Closed)
	}
	waitDone(t, r)
	sg := e.handshake(r)
	expectReset(t, sg.client)
	sg.waitServed(t)
	c := e.sink.wait(t, "close line", func(r Record) bool { return r.Event == EventClose && r.Protocol == ProtoTCP })
	if c.Reason != ReasonRevoked {
		t.Errorf("close line %+v", c)
	}
}

// A revocation while Connect dials cancels the dial, and the reservation
// is refused with the reason revoked.
func TestRevokedDuringConnect(t *testing.T) {
	e := newEnv(t)
	e.load(entry("db.example.test", 5432))
	if _, err := e.query("udp", "db.example.test", dns.TypeA); err != nil {
		t.Fatal(err)
	}
	e.mu.Lock()
	e.dialGate = make(chan struct{})
	e.mu.Unlock()
	r, err := e.g.Admit(loopback, netip.MustParseAddrPort("127.0.0.3:5432"))
	if err != nil {
		t.Fatal(err)
	}
	errc := make(chan error, 1)
	go func() { errc <- r.Connect(context.Background()) }()
	deadline := time.Now().Add(3 * time.Second)
	for len(e.dialLog()) == 0 {
		if time.Now().After(deadline) {
			t.Fatal("never dialled")
		}
		time.Sleep(5 * time.Millisecond)
	}
	e.loadAs(alpha, false, entry("api.example.test"))
	select {
	case err := <-errc:
		if refusalReason(err) != ReasonRevoked {
			t.Fatalf("Connect = %v", err)
		}
	case <-time.After(3 * time.Second):
		t.Fatal("Connect did not end")
	}
	waitDone(t, r)
	e.sink.wait(t, "revoked", isDecision(ProtoTCP, VerdictDeny, ReasonRevoked))
}

// Connect, then the guest's endpoint, then the bytes; the close line
// counts them.
func TestReservationConnectThenServe(t *testing.T) {
	e := newEnv(t)
	e.load(entry("db.example.test", 5432))
	if _, err := e.query("udp", "db.example.test", dns.TypeA); err != nil {
		t.Fatal(err)
	}
	sg := e.viaStack(netip.MustParseAddrPort("127.0.0.3:5432"), true)
	if _, err := io.WriteString(sg.client, "ping"); err != nil {
		t.Fatal(err)
	}
	buf := make([]byte, 4)
	_ = sg.client.SetReadDeadline(time.Now().Add(3 * time.Second))
	if _, err := io.ReadFull(sg.client, buf); err != nil || string(buf) != "ping" {
		t.Fatalf("echo %q %v", buf, err)
	}
	_ = sg.client.CloseWrite()
	sg.waitServed(t)
	c := e.sink.wait(t, "close line", func(r Record) bool { return r.Event == EventClose && r.Protocol == ProtoTCP })
	if c.Reason != ReasonClosed || c.Host != "db.example.test" || c.BytesUp == nil || *c.BytesUp != 4 {
		t.Errorf("close line %+v", c)
	}
}

// Cancel after Connect closes the upstream and writes a close line that
// carried nothing.
func TestReservationCancelAfterConnect(t *testing.T) {
	e := newEnv(t)
	e.load(entry("db.example.test", 5432))
	if _, err := e.query("udp", "db.example.test", dns.TypeA); err != nil {
		t.Fatal(err)
	}
	r, err := e.admitFrom(loopback, netip.MustParseAddrPort("127.0.0.3:5432"), true)
	if err != nil {
		t.Fatal(err)
	}
	r.Cancel()
	waitDone(t, r)
	c := e.sink.wait(t, "close line", func(r Record) bool { return r.Event == EventClose && r.Protocol == ProtoTCP })
	if c.BytesUp == nil || *c.BytesUp != 0 || c.Reason != ReasonClosed {
		t.Errorf("close line %+v", c)
	}
	if n := e.g.Status()[loopback].Connections; n != 0 {
		t.Fatalf("connections %d", n)
	}
}

// TCP port 53 of a gated shed, whatever the address, is the gate's
// resolver (R3).
func TestStackGatedDNSOverTCPAnyAddress(t *testing.T) {
	e := newEnv(t)
	e.load(entry("api.example.test"))
	sg := e.viaStack(netip.MustParseAddrPort("203.0.113.9:53"), false)
	co := &dns.Conn{Conn: sg.client}
	m := new(dns.Msg)
	m.SetQuestion("api.example.test.", dns.TypeA)
	_ = sg.client.SetDeadline(time.Now().Add(3 * time.Second))
	if err := co.WriteMsg(m); err != nil {
		t.Fatal(err)
	}
	in, err := co.ReadMsg()
	if err != nil || len(aAddrs(in)) != 1 || aAddrs(in)[0] != "127.0.0.1" {
		t.Fatalf("answer %v %v", in, err)
	}
	_ = sg.client.Close()
	sg.waitServed(t)
}

// Admit on a closed gate refuses; Serve resets.
func TestAdmitOnAClosedGate(t *testing.T) {
	e := newEnv(t)
	e.load(entry("api.example.test"))
	r, err := e.g.Admit(loopback, netip.MustParseAddrPort("192.0.2.10:443"))
	if err != nil {
		t.Fatal(err)
	}
	e.closeGate()
	waitDone(t, r)
	if _, err := e.g.Admit(loopback, netip.MustParseAddrPort("192.0.2.10:443")); !errors.Is(err, ErrClosed) {
		t.Fatalf("Admit on a closed gate: %v", err)
	}
	sg := e.handshake(r)
	expectEnded(t, sg.client)
	sg.waitServed(t)
}

// parkAfterDial makes Connect stop after its dial succeeded, before it
// publishes the upstream: parked is closed when it stops, and it goes on
// when release is called (also at the test's cleanup, so a test that
// fails early never leaves Connect parked).
func (e *env) parkAfterDial() (parked chan struct{}, release func()) {
	parked, gate := make(chan struct{}), make(chan struct{})
	var once, rel sync.Once
	e.g.hooks.dialled = func(*Reservation) {
		once.Do(func() { close(parked) })
		<-gate
	}
	release = func() { rel.Do(func() { close(gate) }) }
	e.t.Cleanup(release)
	return parked, release
}

func (e *env) resolvedDB() netip.AddrPort {
	e.t.Helper()
	if _, err := e.query("udp", "db.example.test", dns.TypeA); err != nil {
		e.t.Fatal(err)
	}
	return netip.MustParseAddrPort("127.0.0.3:5432")
}

func wait(t *testing.T, what string, ch <-chan struct{}) {
	t.Helper()
	select {
	case <-ch:
	case <-time.After(5 * time.Second):
		t.Fatalf("%s never happened", what)
	}
}

func upstreamClosed(t *testing.T, r *Reservation) {
	t.Helper()
	r.a.p.mu.Lock()
	up := r.a.p.up
	r.a.p.mu.Unlock()
	if up == nil {
		t.Fatal("no upstream was attached")
	}
	if _, err := up.Write([]byte("x")); !errors.Is(err, net.ErrClosed) {
		t.Fatalf("the upstream is still open: write = %v", err)
	}
}

func (e *env) linesFor(proto, event string) []Record {
	var out []Record
	for _, r := range e.sink.all() {
		if r.Protocol == proto && r.Event == event {
			out = append(out, r)
		}
	}
	return out
}

// A Serve that lands while Connect dials waits for it and uses its
// upstream: one reservation never dials twice.
func TestServeWaitsForAConnectInProgress(t *testing.T) {
	e := newEnv(t)
	e.load(entry("db.example.test", 5432))
	dst := e.resolvedDB()
	e.mu.Lock()
	e.dialGate = make(chan struct{})
	e.mu.Unlock()
	waits := make(chan struct{})
	e.g.hooks.serveWaits = func(*Reservation) { close(waits) }
	r, err := e.g.Admit(loopback, dst)
	if err != nil {
		t.Fatal(err)
	}
	errc := make(chan error, 1)
	go func() { errc <- r.Connect(context.Background()) }()
	for deadline := time.Now().Add(3 * time.Second); len(e.dialLog()) == 0; time.Sleep(5 * time.Millisecond) {
		if time.Now().After(deadline) {
			t.Fatal("never dialled")
		}
	}
	sg := e.handshake(r)
	wait(t, "Serve waiting for Connect", waits)
	if d := e.dialLog(); len(d) != 1 {
		t.Fatalf("dials %v while Connect dials", d)
	}
	e.mu.Lock()
	close(e.dialGate)
	e.mu.Unlock()
	if err := <-errc; err != nil {
		t.Fatalf("Connect: %v", err)
	}
	echoOnce(t, sg.client, "ping")
	_ = sg.client.CloseWrite()
	sg.waitServed(t)
	if d := e.dialLog(); len(d) != 1 {
		t.Fatalf("dials %v: one reservation dialled twice", d)
	}
	e.sink.wait(t, "close line", func(r Record) bool { return r.Event == EventClose && r.Protocol == ProtoTCP })
	if a, c := e.linesFor(ProtoTCP, EventDecision), e.linesFor(ProtoTCP, EventClose); len(a) != 1 || len(c) != 1 || *c[0].BytesUp != 4 {
		t.Fatalf("decision lines %+v, close lines %+v", a, c)
	}
}

// A Cancel between Connect's dial and its publishing the upstream wins:
// the upstream is closed, Connect refuses, and the allow line it wrote
// gets its one close line.
func TestCancelDuringConnectWins(t *testing.T) {
	e := newEnv(t)
	e.load(entry("db.example.test", 5432))
	dst := e.resolvedDB()
	parked, release := e.parkAfterDial()
	r, err := e.g.Admit(loopback, dst)
	if err != nil {
		t.Fatal(err)
	}
	errc := make(chan error, 1)
	go func() { errc <- r.Connect(context.Background()) }()
	wait(t, "Connect's dial", parked)
	r.Cancel()
	waitDone(t, r)
	release()
	if err := <-errc; !errors.Is(err, ErrRefused) || refusalReason(err) == ReasonRevoked {
		t.Fatalf("Connect after a Cancel: %v", err)
	}
	upstreamClosed(t, r)
	if n := e.g.Status()[loopback].Connections; n != 0 {
		t.Fatalf("connections %d", n)
	}
	sg := e.handshake(r)
	expectReset(t, sg.client)
	sg.waitServed(t)
	if a, c := e.linesFor(ProtoTCP, EventDecision), e.linesFor(ProtoTCP, EventClose); len(a) != 1 || len(c) != 1 || c[0].Reason != ReasonClosed {
		t.Fatalf("decision lines %+v, close lines %+v", a, c)
	}
}

// A revocation in the same window wins too: Connect refuses with revoked
// and the close line says revoked.
func TestRevocationBeforeConnectPublishesWins(t *testing.T) {
	e := newEnv(t)
	e.load(entry("db.example.test", 5432))
	dst := e.resolvedDB()
	parked, release := e.parkAfterDial()
	r, err := e.g.Admit(loopback, dst)
	if err != nil {
		t.Fatal(err)
	}
	errc := make(chan error, 1)
	go func() { errc <- r.Connect(context.Background()) }()
	wait(t, "Connect's dial", parked)
	if res := e.loadAs(alpha, false, entry("api.example.test")); res.Closed != 1 {
		t.Fatalf("closed %d", res.Closed)
	}
	waitDone(t, r)
	release()
	if err := <-errc; refusalReason(err) != ReasonRevoked {
		t.Fatalf("Connect after a revocation: %v", err)
	}
	upstreamClosed(t, r)
	sg := e.handshake(r)
	expectReset(t, sg.client)
	sg.waitServed(t)
	if c := e.linesFor(ProtoTCP, EventClose); len(c) != 1 || c[0].Reason != ReasonRevoked {
		t.Fatalf("close lines %+v", c)
	}
}

// The same for an isolated shed's opaque connection: nothing is audited,
// the upstream is closed.
func TestCancelDuringIsolatedConnect(t *testing.T) {
	e := newEnv(t)
	e.loadIsolated()
	parked, release := e.parkAfterDial()
	r, err := e.g.Admit(loopback, netip.MustParseAddrPort("127.0.0.9:5432"))
	if err != nil {
		t.Fatal(err)
	}
	errc := make(chan error, 1)
	go func() { errc <- r.Connect(context.Background()) }()
	wait(t, "Connect's dial", parked)
	r.Cancel()
	release()
	if err := <-errc; !errors.Is(err, ErrRefused) {
		t.Fatalf("Connect after a Cancel: %v", err)
	}
	upstreamClosed(t, r)
	if recs := e.sink.all(); len(recs) != 0 {
		t.Fatalf("audit lines: %s", e.sink.text())
	}
}

// Connect is called once; a second, or one after Serve or Cancel, is an
// error and dials nothing.
func TestConnectOnlyOnce(t *testing.T) {
	e := newEnv(t)
	e.load(entry("db.example.test", 5432))
	dst := e.resolvedDB()
	r, err := e.admitFrom(loopback, dst, true)
	if err != nil {
		t.Fatal(err)
	}
	if err := r.Connect(context.Background()); err == nil || errors.Is(err, ErrRefused) {
		t.Fatalf("second Connect: %v", err)
	}
	r.Cancel()
	if err := r.Connect(context.Background()); err == nil {
		t.Fatal("Connect after Cancel")
	}
	if d := e.dialLog(); len(d) != 1 {
		t.Fatalf("dials %v", d)
	}
}

// A pair takes one upstream: a second is closed and refused, the first
// stays until the pair is killed.
func TestPairUpstreamIsSingleAssignment(t *testing.T) {
	a1, a2 := net.Pipe()
	b1, b2 := net.Pipe()
	defer a2.Close()
	defer b2.Close()
	p := &pair{}
	if !p.setUp(a1) {
		t.Fatal("first upstream refused")
	}
	if p.setUp(b1) {
		t.Fatal("second upstream accepted")
	}
	if _, err := b1.Write([]byte("x")); !errors.Is(err, io.ErrClosedPipe) {
		t.Fatalf("the second upstream is open: %v", err)
	}
	go func() { _, _ = io.ReadAll(a2) }()
	if _, err := a1.Write([]byte("x")); err != nil {
		t.Fatalf("the first upstream was closed: %v", err)
	}
	p.kill()
	if _, err := a1.Write([]byte("x")); !errors.Is(err, io.ErrClosedPipe) {
		t.Fatalf("kill left the upstream open: %v", err)
	}
}
