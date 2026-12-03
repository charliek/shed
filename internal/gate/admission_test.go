package gate

import (
	"bufio"
	"io"
	"net"
	"net/http"
	"net/netip"
	"slices"
	"sync"
	"testing"
	"time"

	"github.com/charliek/shed/internal/gate/policy"
	"github.com/miekg/dns"
)

// TestRevokedBeforeNamingNoLookupNoDial: a connection opened while its
// rule existed, which names its destination only after a SetState removed
// that rule, is decided against the current state: no upstream query, no
// dial.
func TestRevokedBeforeNamingNoLookupNoDial(t *testing.T) {
	for _, c := range []struct {
		proto string
		addr  func(*env) netip.AddrPort
		send  func(t *testing.T, c net.Conn)
		check func(t *testing.T, c net.Conn)
	}{
		{ProtoTLS, func(e *env) netip.AddrPort { return e.g.Addrs().TLS },
			func(t *testing.T, c net.Conn) {
				if _, err := c.Write(clientHello(t, "api.example.test")); err != nil {
					t.Fatal(err)
				}
			},
			func(t *testing.T, c net.Conn) { expectReset(t, c) }},
		{ProtoHTTP, func(e *env) netip.AddrPort { return e.g.Addrs().HTTP },
			func(t *testing.T, c net.Conn) {
				if _, err := io.WriteString(c, "GET / HTTP/1.1\r\nHost: api.example.test\r\n\r\n"); err != nil {
					t.Fatal(err)
				}
			},
			func(t *testing.T, c net.Conn) {
				_ = c.SetReadDeadline(time.Now().Add(3 * time.Second))
				resp, err := http.ReadResponse(bufio.NewReader(c), nil)
				if err != nil || resp.StatusCode != http.StatusForbidden {
					t.Fatalf("want 403, got %v %v", resp, err)
				}
			}},
	} {
		t.Run(c.proto, func(t *testing.T) {
			e := newEnv(t)
			e.load(entry("api.example.test"), entry("alt.example.test"))
			conn := e.connect(c.addr(e))
			waitConns(t, e, 1)
			if res := e.load(entry("alt.example.test")); res.Closed != 0 {
				t.Fatalf("closed %d: the connection has not named a destination yet", res.Closed)
			}
			c.send(t, conn)
			c.check(t, conn)
			r := e.sink.wait(t, "refusal", isDecision(c.proto, VerdictDeny, ReasonNotInRules))
			if r.Host != "api.example.test" {
				t.Fatalf("decision %+v", r)
			}
			if e.dns.queried("api.example.test") {
				t.Fatalf("the gate asked upstream for a name no rule covers any more")
			}
			if d := e.dialLog(); len(d) != 0 {
				t.Fatalf("dialled %v", d)
			}
		})
	}
}

// TestRevocationCancelsLookupAndDial: a SetState that removes the rule a
// connection was admitted under cancels its lookup or dial in flight, and
// the connection is reset before SetState returns.
func TestRevocationCancelsLookupAndDial(t *testing.T) {
	// The upstream holds the query and the upstream timeout is far off, so
	// only the cancellation can end the lookup: each case awaits the
	// outcome while the upstream still holds it.
	slowUpstream := func(cfg *Config) { cfg.Limits.UpstreamDNSTimeout = time.Minute }

	t.Run("tls lookup", func(t *testing.T) {
		e := newEnv(t, slowUpstream)
		e.load(entry("api.example.test"))
		release := e.dns.hold(t, "api.example.test")
		raw := e.connect(e.g.Addrs().TLS)
		if _, err := raw.Write(clientHello(t, "api.example.test")); err != nil {
			t.Fatal(err)
		}
		e.dns.waitQueried(t, "api.example.test")
		if res := e.load(entry("alt.example.test")); res.Closed != 1 {
			t.Fatalf("closed %d", res.Closed)
		}
		expectReset(t, raw)
		e.sink.wait(t, "revoked", isDecision(ProtoTLS, VerdictDeny, ReasonRevoked))
		release()
		if d := e.dialLog(); len(d) != 0 {
			t.Fatalf("dialled %v after the rule was removed", d)
		}
	})

	t.Run("http lookup", func(t *testing.T) {
		e := newEnv(t, slowUpstream)
		e.load(entry("api.example.test"))
		release := e.dns.hold(t, "api.example.test")
		raw := e.connect(e.g.Addrs().HTTP)
		if _, err := io.WriteString(raw, "GET / HTTP/1.1\r\nHost: api.example.test\r\n\r\n"); err != nil {
			t.Fatal(err)
		}
		e.dns.waitQueried(t, "api.example.test")
		if res := e.load(entry("alt.example.test")); res.Closed != 1 {
			t.Fatalf("closed %d, want the upstream leg", res.Closed)
		}
		// The guest's reset comes only once the cancelled lookup returns.
		expectReset(t, raw)
		e.sink.wait(t, "revoked", isDecision(ProtoHTTP, VerdictDeny, ReasonRevoked))
		release()
		if d := e.dialLog(); len(d) != 0 {
			t.Fatalf("dialled %v after the rule was removed", d)
		}
	})

	t.Run("tcp dial", func(t *testing.T) {
		e := newEnv(t)
		e.load(entry("db.example.test", 5432))
		if _, err := e.query("udp", "db.example.test", dns.TypeA); err != nil {
			t.Fatal(err)
		}
		e.mu.Lock()
		e.dialGate = make(chan struct{}) // dials hang until cancelled
		e.mu.Unlock()
		e.setOrigDst(netip.MustParseAddrPort("127.0.0.3:5432"))
		raw := e.connect(e.g.Addrs().TCP)
		deadline := time.Now().Add(3 * time.Second)
		for len(e.dialLog()) == 0 {
			if time.Now().After(deadline) {
				t.Fatalf("no dial")
			}
			time.Sleep(5 * time.Millisecond)
		}
		if res := e.load(entry("api.example.test")); res.Closed != 1 {
			t.Fatalf("closed %d", res.Closed)
		}
		expectReset(t, raw)
		e.sink.wait(t, "revoked", isDecision(ProtoTCP, VerdictDeny, ReasonRevoked))
	})
}

// queryWithin asks the gate's resolver over UDP with a longer timeout.
func (e *env) queryWithin(name string, d time.Duration) (*dns.Msg, error) {
	m := new(dns.Msg)
	m.SetQuestion(dns.Fqdn(name), dns.TypeA)
	c := &dns.Client{Net: "udp", Timeout: d}
	in, _, err := c.Exchange(m, e.g.Addrs().DNSUDP.String())
	return in, err
}

// TestDNSLookupSpanningSetState: an answer is remembered when the shed's
// incarnation and current rules still want it, whatever states were
// published while it was resolved; a lookup whose rule was removed
// meanwhile is not answered and leaves nothing behind.
func TestDNSLookupSpanningSetState(t *testing.T) {
	db := netip.MustParseAddrPort("127.0.0.3:5432")
	other := netip.MustParseAddr("127.0.0.9")
	beta := ShedIdentity{Name: "beta", CreatedAt: t0}

	t.Run("unrelated state", func(t *testing.T) {
		e := newEnv(t)
		e.load(entry("db.example.test", 5432))
		release := e.dns.hold(t, "db.example.test")
		type answer struct {
			m   *dns.Msg
			err error
		}
		got := make(chan answer, 1)
		go func() {
			m, err := e.queryWithin("db.example.test", 5*time.Second)
			got <- answer{m, err}
		}()
		e.dns.waitQueried(t, "db.example.test")
		// Another shed starts; alpha's state is published again, unchanged.
		e.setState(map[netip.Addr]ShedState{
			loopback: {Identity: alpha, Policy: polJSON(t, false, entry("db.example.test", 5432))},
			other:    {Identity: beta, Policy: polJSON(t, false, entry("api.example.test"))},
		})
		release()
		a := <-got
		if a.err != nil || !slices.Equal(aAddrs(a.m), []string{"127.0.0.3"}) {
			t.Fatalf("answer %v %v", a.m, a.err)
		}
		e.setOrigDst(db)
		c := e.connect(e.g.Addrs().TCP)
		if _, err := io.WriteString(c, "ping"); err != nil {
			t.Fatal(err)
		}
		buf := make([]byte, 4)
		_ = c.SetReadDeadline(time.Now().Add(3 * time.Second))
		if _, err := io.ReadFull(c, buf); err != nil || string(buf) != "ping" {
			t.Fatalf("the remembered address was not admitted: %q %v\n%s", buf, err, e.sink.text())
		}
	})

	t.Run("rule removed", func(t *testing.T) {
		e := newEnv(t)
		e.load(entry("db.example.test", 5432))
		release := e.dns.hold(t, "db.example.test")
		got := make(chan error, 1)
		go func() {
			_, err := e.queryWithin("db.example.test", time.Second)
			got <- err
		}()
		e.dns.waitQueried(t, "db.example.test")
		e.load(entry("api.example.test"))
		if err := <-got; err == nil {
			t.Fatalf("a lookup whose rule was removed was answered")
		}
		release()
		if n := e.g.mem.pairs(alpha.key()); n != 0 {
			t.Fatalf("%d pairs remembered", n)
		}
	})
}

// TestAcceptedBoundToIncarnationAtAccept: a connection accepted while
// incarnation A held its source address, whose handler runs only after A
// was replaced by B at that address, is never served as B: it is reset,
// asks nothing upstream, dials nothing, and no line names B for it.
func TestAcceptedBoundToIncarnationAtAccept(t *testing.T) {
	beta := ShedIdentity{Name: "alpha", CreatedAt: t0.Add(time.Hour)}
	query := func(t *testing.T, name string) []byte {
		m := new(dns.Msg)
		m.SetQuestion(dns.Fqdn(name), dns.TypeA)
		b, err := m.Pack()
		if err != nil {
			t.Fatal(err)
		}
		return dnsFrame(b)
	}
	for _, c := range []struct {
		proto   string
		addr    func(*env) netip.AddrPort
		payload func(t *testing.T) []byte
	}{
		{ProtoTLS, func(e *env) netip.AddrPort { return e.g.Addrs().TLS }, func(t *testing.T) []byte { return clientHello(t, "api.example.test") }},
		{ProtoHTTP, func(e *env) netip.AddrPort { return e.g.Addrs().HTTP }, func(*testing.T) []byte { return []byte("GET / HTTP/1.1\r\nHost: api.example.test\r\n\r\n") }},
		{ProtoTCP, func(e *env) netip.AddrPort { return e.g.Addrs().TCP }, func(*testing.T) []byte { return []byte("ping") }},
		{ProtoDNS, func(e *env) netip.AddrPort { return e.g.Addrs().DNSTCP }, func(t *testing.T) []byte { return query(t, "api.example.test") }},
	} {
		t.Run(c.proto, func(t *testing.T) {
			e := newEnv(t)
			rules := []policy.Entry{entry("api.example.test"), entry("db.example.test", 5432)}
			e.load(rules...)
			e.setOrigDst(netip.MustParseAddrPort("127.0.0.3:5432"))

			// Hold the first connection between its accept and its handler.
			paused := make(chan struct{})
			resume := make(chan struct{})
			var once sync.Once
			hook := func(string) {
				first := false
				once.Do(func() { first = true })
				if first {
					close(paused)
					<-resume
				}
			}
			e.g.dispatchHook.Store(&hook)
			raw := e.connect(c.addr(e))
			select {
			case <-paused:
			case <-time.After(3 * time.Second):
				t.Fatalf("the handler was never dispatched")
			}

			// A is replaced by B at the same address, with the same rules.
			if res := e.loadAs(beta, false, rules...); res.Closed != 1 {
				t.Fatalf("closed %d: the accepted connection was not registered", res.Closed)
			}
			if c.proto == ProtoTCP {
				// B has resolved db itself: served as B, the old socket
				// would be admitted.
				if _, err := e.query("udp", "db.example.test", dns.TypeA); err != nil {
					t.Fatal(err)
				}
			}
			dnsBefore := e.dns.count()
			close(resume)
			expectResetOn(t, raw, c.payload(t))

			// Let a wrongly served handler show itself before looking.
			time.Sleep(100 * time.Millisecond)
			if d := e.dialLog(); len(d) != 0 {
				t.Fatalf("dialled %v", d)
			}
			if n := e.dns.count(); n != dnsBefore {
				t.Fatalf("asked upstream %d more times", n-dnsBefore)
			}
			for _, r := range e.sink.all() {
				if r.Protocol == c.proto && r.Of(beta) {
					t.Fatalf("a line names B for A's connection: %+v", r)
				}
			}
		})
	}
}
