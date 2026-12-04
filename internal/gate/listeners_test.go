package gate

import (
	"bufio"
	"crypto/tls"
	"fmt"
	"io"
	"net"
	"net/netip"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/miekg/dns"
)

// splitWriter sends its first write a few bytes at a time.
type splitWriter struct {
	net.Conn
	done bool
}

func (s *splitWriter) Write(p []byte) (int, error) {
	if s.done {
		return s.Conn.Write(p)
	}
	s.done = true
	n := 0
	for len(p) > 0 {
		k := min(7, len(p))
		m, err := s.Conn.Write(p[:k])
		n += m
		if err != nil {
			return n, err
		}
		p = p[k:]
		time.Sleep(2 * time.Millisecond)
	}
	return n, nil
}

func tlsGet(t *testing.T, c *tls.Conn, host string) string {
	t.Helper()
	resp := get(t, c, bufio.NewReader(c), "GET / HTTP/1.1\r\nHost: "+host+"\r\nConnection: close\r\n\r\n")
	return body(t, resp)
}

func TestTLSAllowed(t *testing.T) {
	e := newEnv(t)
	e.load(entry("api.example.test"))
	c, err := e.tlsConn("api.example.test")
	if err != nil {
		t.Fatalf("handshake: %v", err)
	}
	if got := tlsGet(t, c, "api.example.test"); got != "ok api.example.test" {
		t.Fatalf("body %q", got)
	}
	_ = c.Close()
	if sni := e.sniLog(); !slices.Equal(sni, []string{"api.example.test"}) {
		t.Fatalf("upstream saw server names %v", sni)
	}
	if d := e.dialLog(); !slices.Equal(d, []string{"127.0.0.1:443"}) {
		t.Fatalf("dialled %v", d)
	}
	if !e.dns.queried("api.example.test") {
		t.Fatalf("the gate did not resolve the name itself")
	}
	r := e.sink.wait(t, "allow", isDecision(ProtoTLS, VerdictAllow, ReasonInRules))
	if r.Host != "api.example.test" || r.Port != 443 || r.Address != "127.0.0.1:443" || !r.Of(alpha) {
		t.Fatalf("decision %+v", r)
	}
	cl := e.sink.wait(t, "close", func(r Record) bool { return r.Event == EventClose && r.Protocol == ProtoTLS })
	if cl.BytesUp == nil || *cl.BytesUp == 0 || cl.BytesDown == nil || *cl.BytesDown == 0 || cl.Reason != ReasonClosed {
		t.Fatalf("close line %+v", cl)
	}
}

func TestTLSClientHelloSplitAcrossReads(t *testing.T) {
	e := newEnv(t)
	e.load(entry("api.example.test"))
	raw := e.connect(e.g.Addrs().TLS)
	c := tls.Client(&splitWriter{Conn: raw}, &tls.Config{ServerName: "api.example.test", InsecureSkipVerify: true}) //nolint:gosec // test upstream
	if err := c.Handshake(); err != nil {
		t.Fatalf("handshake: %v", err)
	}
	if got := tlsGet(t, c, "api.example.test"); got != "ok api.example.test" {
		t.Fatalf("body %q", got)
	}
}

func TestTLSClientHelloInSeveralRecords(t *testing.T) {
	e := newEnv(t)
	e.load(entry("api.example.test"))
	raw := e.connect(e.g.Addrs().TLS)
	multi := refragment(clientHello(t, "api.example.test"), 40)
	half := len(multi) / 2
	if _, err := raw.Write(multi[:half]); err != nil {
		t.Fatal(err)
	}
	time.Sleep(20 * time.Millisecond)
	if _, err := raw.Write(multi[half:]); err != nil {
		t.Fatal(err)
	}
	e.sink.wait(t, "allow", isDecision(ProtoTLS, VerdictAllow, ReasonInRules))
	deadline := time.Now().Add(3 * time.Second)
	for !slices.Contains(e.sniLog(), "api.example.test") {
		if time.Now().After(deadline) {
			t.Fatalf("upstream never saw the server name")
		}
		time.Sleep(10 * time.Millisecond)
	}
}

func TestTLSRefusals(t *testing.T) {
	cases := []struct {
		name   string
		send   func(t *testing.T, e *env, c net.Conn)
		reason string
	}{
		{"no server name", func(t *testing.T, e *env, c net.Conn) { _, _ = c.Write(clientHello(t, "")) }, ReasonNoServerName},
		{"name not in rules", func(t *testing.T, e *env, c net.Conn) { _, _ = c.Write(clientHello(t, "other.example.test")) }, ReasonNotInRules},
		{"plain text", func(t *testing.T, e *env, c net.Conn) {
			_, _ = io.WriteString(c, "GET / HTTP/1.1\r\nHost: api.example.test\r\n\r\n")
		}, ReasonNotTLS},
		{"nothing within the limit", func(t *testing.T, e *env, c net.Conn) {}, ReasonTimeout},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			e := newEnv(t, func(cfg *Config) { cfg.Limits.HeadTimeout = 300 * time.Millisecond })
			e.load(entry("api.example.test"))
			conn := e.connect(e.g.Addrs().TLS)
			c.send(t, e, conn)
			expectReset(t, conn)
			e.sink.wait(t, c.reason, isDecision(ProtoTLS, VerdictDeny, c.reason))
			if d := e.dialLog(); len(d) != 0 {
				t.Fatalf("dialled %v", d)
			}
		})
	}
}

func TestUnknownSourceAndClosedShedAreReset(t *testing.T) {
	other := netip.MustParseAddr("127.0.0.9")
	cases := []struct {
		name   string
		state  func(e *env) map[netip.Addr]ShedState
		reason string
	}{
		{"no state yet", func(e *env) map[netip.Addr]ShedState { return nil }, ReasonUnknownSource},
		{"another source only", func(e *env) map[netip.Addr]ShedState {
			return map[netip.Addr]ShedState{other: {Identity: alpha, Policy: polJSON(t, false, entry("api.example.test"))}}
		}, ReasonUnknownSource},
		{"refused policy", func(e *env) map[netip.Addr]ShedState {
			return map[netip.Addr]ShedState{loopback: {Identity: alpha, Policy: []byte(`{"version":1,"mode":"gated","allow":[],"credentials":[]}`)}}
		}, ReasonNoPolicy},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			e := newEnv(t)
			if st := c.state(e); st != nil {
				e.setState(st)
			}
			for _, l := range []struct {
				proto string
				addr  netip.AddrPort
			}{{ProtoTLS, e.g.Addrs().TLS}, {ProtoHTTP, e.g.Addrs().HTTP}, {ProtoTCP, e.g.Addrs().TCP}, {ProtoDNS, e.g.Addrs().DNSTCP}} {
				e.expectResetAt(l.addr, nil)
				e.sink.wait(t, l.proto+" "+c.reason, isDecision(l.proto, VerdictDeny, c.reason))
			}
			// DNS: no answer at all over UDP; over TCP, a reset.
			if _, err := e.query("udp", "api.example.test", dns.TypeA); err == nil {
				t.Fatalf("udp query answered")
			}
			q := new(dns.Msg)
			q.SetQuestion("api.example.test.", dns.TypeA)
			b, err := q.Pack()
			if err != nil {
				t.Fatal(err)
			}
			e.expectResetAt(e.g.Addrs().DNSTCP, dnsFrame(b))
			if d := e.dialLog(); len(d) != 0 {
				t.Fatalf("dialled %v", d)
			}
		})
	}
}

func TestConnectionCap(t *testing.T) {
	e := newEnv(t, func(cfg *Config) { cfg.Limits.MaxConnsPerShed = 2 })
	e.load(entry("api.example.test"))
	a := e.connect(e.g.Addrs().TLS)
	b := e.connect(e.g.Addrs().HTTP)
	waitConns(t, e, 2)
	e.expectResetAt(e.g.Addrs().TLS, nil)
	e.sink.wait(t, "cap", isDecision(ProtoTLS, VerdictDeny, ReasonTooManyConnections))
	_ = a.Close()
	_ = b.Close()
	waitConns(t, e, 0)
	if _, err := e.tlsConn("api.example.test"); err != nil {
		t.Fatalf("after the others closed: %v", err)
	}
}

func waitConns(t *testing.T, e *env, n int) {
	t.Helper()
	deadline := time.Now().Add(3 * time.Second)
	for e.g.Status()[loopback].Connections != n {
		if time.Now().After(deadline) {
			t.Fatalf("connections %d, want %d", e.g.Status()[loopback].Connections, n)
		}
		time.Sleep(5 * time.Millisecond)
	}
}

func TestActiveStreamNotCutIdleOneIs(t *testing.T) {
	e := newEnv(t, func(cfg *Config) { cfg.Limits.StreamIdleTimeout = 300 * time.Millisecond })
	e.load(entry("api.example.test"))
	c, err := e.tlsConn("api.example.test")
	if err != nil {
		t.Fatal(err)
	}
	// The upstream sends an event every 30 ms and the guest sends
	// nothing: one-way traffic for well past the idle limit.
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

	// A connection where nothing moves is closed after the idle limit.
	idle, err := e.tlsConn("api.example.test")
	if err != nil {
		t.Fatal(err)
	}
	start := time.Now()
	_ = idle.SetReadDeadline(time.Now().Add(5 * time.Second))
	if _, err := idle.Read(make([]byte, 1)); err == nil {
		t.Fatalf("idle connection read data")
	}
	if el := time.Since(start); el > 3*time.Second {
		t.Fatalf("idle connection lasted %v", el)
	}
}

func TestTCPListener(t *testing.T) {
	db := netip.MustParseAddrPort("127.0.0.3:5432")
	cases := []struct {
		name    string
		resolve bool
		dst     netip.AddrPort
		advance time.Duration
		reason  string // "" = allowed
	}{
		{"resolved and in rules", true, db, 0, ""},
		{"not resolved by the gate", false, db, 0, ReasonNotResolved},
		{"port not in the rule", true, netip.MustParseAddrPort("127.0.0.3:5433"), 0, ReasonNotInRules},
		{"another address", true, netip.MustParseAddrPort("127.0.0.4:5432"), 0, ReasonNotResolved},
		{"authorization expired", true, db, 61 * time.Second, ReasonNotResolved},
		{"within the record's lifetime", true, db, 59 * time.Second, ""},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			e := newEnv(t)
			e.load(entry("db.example.test", 5432), entry("api.example.test"))
			if c.resolve {
				m, err := e.query("udp", "db.example.test", dns.TypeA)
				if err != nil || len(aAddrs(m)) != 1 {
					t.Fatalf("resolve: %v %v", m, err)
				}
			}
			e.clock.Advance(c.advance)
			e.setOrigDst(c.dst)
			if c.reason != "" {
				// The gate may reset before the dial returns: expectResetAt
				// takes a reset at connect too.
				e.expectResetAt(e.g.Addrs().TCP, nil)
				e.sink.wait(t, c.reason, isDecision(ProtoTCP, VerdictDeny, c.reason))
				if d := e.dialLog(); len(d) != 0 {
					t.Fatalf("dialled %v", d)
				}
				return
			}
			conn := e.connect(e.g.Addrs().TCP)
			if _, err := io.WriteString(conn, "ping"); err != nil {
				t.Fatal(err)
			}
			buf := make([]byte, 4)
			_ = conn.SetReadDeadline(time.Now().Add(3 * time.Second))
			if _, err := io.ReadFull(conn, buf); err != nil || string(buf) != "ping" {
				t.Fatalf("echo: %q %v", buf, err)
			}
			if d := e.dialLog(); !slices.Equal(d, []string{"127.0.0.3:5432"}) {
				t.Fatalf("dialled %v", d)
			}
			r := e.sink.wait(t, "allow", isDecision(ProtoTCP, VerdictAllow, ReasonInRules))
			if r.Host != "db.example.test" || r.Port != 5432 {
				t.Fatalf("decision %+v", r)
			}
		})
	}
}

// The generic TCP listener refuses a connection whose original port is 53,
// 80 or 443, even when an exact-host rule lists the port and the gate
// resolved the address: only another table's redirect puts one there, and
// the bytes would carry any name (plan 043, the fence's own redirects). The
// same rule's other port still passes.
func TestTCPRefusesTheDedicatedPorts(t *testing.T) {
	for _, port := range []uint16{53, 80, 443, 5432} {
		t.Run(fmt.Sprint(port), func(t *testing.T) {
			e := newEnv(t)
			e.load(entry("db.example.test", 53, 80, 443, 5432))
			m, err := e.query("udp", "db.example.test", dns.TypeA)
			if err != nil || len(aAddrs(m)) != 1 {
				t.Fatalf("resolve: %v %v", m, err)
			}
			e.setOrigDst(netip.AddrPortFrom(netip.MustParseAddr("127.0.0.3"), port))
			if port == 5432 {
				conn := e.connect(e.g.Addrs().TCP)
				if _, err := io.WriteString(conn, "ping"); err != nil {
					t.Fatal(err)
				}
				buf := make([]byte, 4)
				_ = conn.SetReadDeadline(time.Now().Add(3 * time.Second))
				if _, err := io.ReadFull(conn, buf); err != nil || string(buf) != "ping" {
					t.Fatalf("echo: %q %v", buf, err)
				}
				return
			}
			e.expectResetAt(e.g.Addrs().TCP, nil)
			r := e.sink.wait(t, "wrong listener", isDecision(ProtoTCP, VerdictDeny, ReasonWrongListener))
			if r.Port != int(port) {
				t.Fatalf("decision %+v", r)
			}
			if d := e.dialLog(); len(d) != 0 {
				t.Fatalf("dialled %v", d)
			}
		})
	}
}

func TestTCPNeedsAnExactHostRule(t *testing.T) {
	e := newEnv(t)
	// A web rule for the name: the resolver answers it, nothing admits
	// another port, and the refusal names the allowed name whose rule does
	// not list the port (not_in_rules, not not_resolved: live finding, an
	// allowed name on an unlisted port read as "not looked up").
	e.load(entry("db.example.test"))
	if _, err := e.query("udp", "db.example.test", dns.TypeA); err != nil {
		t.Fatal(err)
	}
	e.setOrigDst(netip.MustParseAddrPort("127.0.0.3:5432"))
	e.expectResetAt(e.g.Addrs().TCP, nil)
	r := e.sink.wait(t, "not in rules", isDecision(ProtoTCP, VerdictDeny, ReasonNotInRules))
	if r.Host != "db.example.test" || r.Port != 5432 {
		t.Fatalf("decision %+v", r)
	}
	if d := e.dialLog(); len(d) != 0 {
		t.Fatalf("dialled %v", d)
	}
}

// The reason memory follows the rules: an address resolved for a name the
// shed is no longer allowed is not_resolved again, and an address never
// resolved is not_resolved throughout.
func TestTCPReasonForAnUnlistedPortFollowsTheRules(t *testing.T) {
	e := newEnv(t)
	e.load(entry("db.example.test"), entry("api.example.test"))
	if _, err := e.query("udp", "db.example.test", dns.TypeA); err != nil {
		t.Fatal(err)
	}
	e.setOrigDst(netip.MustParseAddrPort("127.0.0.4:5432"))
	e.expectResetAt(e.g.Addrs().TCP, nil)
	r := e.sink.wait(t, "never resolved", isDecision(ProtoTCP, VerdictDeny, ReasonNotResolved))
	if r.Host != "" || r.Address != "127.0.0.4:5432" {
		t.Fatalf("decision %+v", r)
	}
	// The name's rule goes: its address is forgotten with it.
	e.load(entry("api.example.test"))
	e.setOrigDst(netip.MustParseAddrPort("127.0.0.3:5432"))
	e.expectResetAt(e.g.Addrs().TCP, nil)
	removed := isDecision(ProtoTCP, VerdictDeny, ReasonNotResolved)
	r = e.sink.wait(t, "rule removed", func(r Record) bool { return removed(r) && r.Address == "127.0.0.3:5432" })
	if r.Host != "" {
		t.Fatalf("decision %+v", r)
	}
	for _, r := range e.sink.all() {
		if r.Event == EventDecision && r.Reason == ReasonNotInRules {
			t.Fatalf("a not_in_rules decision after the rule went: %+v", r)
		}
	}
	if d := e.dialLog(); len(d) != 0 {
		t.Fatalf("dialled %v", d)
	}
}

func TestTCPMemoryLifetimeBounds(t *testing.T) {
	cases := []struct {
		name    string
		ttl     uint32
		advance time.Duration
		allowed bool
	}{
		{"short TTL raised to the floor", 5, 20 * time.Second, true},
		{"short TTL past the floor", 5, 31 * time.Second, false},
		{"long TTL cut to the ceiling", 7200, 59 * time.Minute, true},
		{"long TTL past the ceiling", 7200, 61 * time.Minute, false},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			e := newEnv(t)
			e.dns.setA("db.example.test", c.ttl, "127.0.0.3")
			e.load(entry("db.example.test", 5432))
			m, err := e.query("udp", "db.example.test", dns.TypeA)
			if err != nil || len(m.Answer) != 1 {
				t.Fatalf("resolve: %v %v", m, err)
			}
			if got := m.Answer[0].Header().Ttl; got > 3600 {
				t.Fatalf("guest told TTL %d, above the ceiling", got)
			}
			e.clock.Advance(c.advance)
			e.setOrigDst(netip.MustParseAddrPort("127.0.0.3:5432"))
			if !c.allowed {
				e.expectResetAt(e.g.Addrs().TCP, nil)
				return
			}
			conn := e.connect(e.g.Addrs().TCP)
			if _, err := io.WriteString(conn, "ok"); err != nil {
				t.Fatal(err)
			}
			buf := make([]byte, 2)
			_ = conn.SetReadDeadline(time.Now().Add(3 * time.Second))
			if _, err := io.ReadFull(conn, buf); err != nil {
				t.Fatalf("echo: %v", err)
			}
		})
	}
}

// A connection the guest closes (or resets) before sending a byte decided
// nothing: it is a close line with nothing carried, never a refusal
// decision (live finding 3: clients racing connections made false
// not_tls refusals). One that sent bytes that are not TLS or HTTP is still
// refused as such (TestTLSRefusals, TestHTTPNotHTTPIsReset).
func TestAConnectionClosedBeforeAnyByteIsNotARefusal(t *testing.T) {
	for _, l := range []struct {
		proto string
		port  int
	}{{ProtoTLS, 443}, {ProtoHTTP, 80}} {
		for _, how := range []string{"close", "reset"} {
			t.Run(l.proto+" "+how, func(t *testing.T) {
				e := newEnv(t)
				e.load(entry("api.example.test"))
				addr := e.g.Addrs().TLS
				if l.proto == ProtoHTTP {
					addr = e.g.Addrs().HTTP
				}
				conn := e.connect(addr)
				if how == "reset" {
					_ = conn.SetLinger(0)
				}
				_ = conn.Close()
				r := e.sink.wait(t, "the close line", func(r Record) bool { return r.Event == EventClose && r.Protocol == l.proto })
				if r.Reason != ReasonClosed || r.Verdict != VerdictDeny || r.Port != l.port || r.Host != "" ||
					r.BytesUp == nil || *r.BytesUp != 0 || r.BytesDown == nil || *r.BytesDown != 0 || r.Shed != alpha.Name {
					t.Errorf("close line %+v", r)
				}
				for _, r := range e.sink.all() {
					if r.Event == EventDecision {
						t.Errorf("a decision line for a connection that sent nothing: %+v", r)
					}
				}
				if d := e.dialLog(); len(d) != 0 {
					t.Fatalf("dialled %v", d)
				}
			})
		}
	}
}
