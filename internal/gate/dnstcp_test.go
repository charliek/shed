package gate

import (
	"errors"
	"fmt"
	"net"
	"net/netip"
	"slices"
	"strings"
	"syscall"
	"testing"
	"time"

	"github.com/miekg/dns"
)

// truncatedName is a query whose header is fine (one question) but whose
// question name stops mid-label: it does not parse.
var truncatedName = []byte{0x12, 0x34, 0x01, 0x00, 0, 1, 0, 0, 0, 0, 0, 0, 3, 'a', 'p'}

// rawUDP sends payload to the gate's DNS port from 127.0.0.1 and returns
// what comes back within wait (nil: nothing).
func (e *env) rawUDP(payload []byte, wait time.Duration) []byte {
	e.t.Helper()
	c, err := net.Dial("udp4", e.g.Addrs().DNSUDP.String())
	if err != nil {
		e.t.Fatal(err)
	}
	defer c.Close()
	if _, err := c.Write(payload); err != nil {
		e.t.Fatal(err)
	}
	_ = c.SetReadDeadline(time.Now().Add(wait))
	buf := make([]byte, 64<<10)
	n, err := c.Read(buf)
	if err != nil {
		return nil
	}
	return buf[:n]
}

// expectResetAt connects to addr, sends payload (if any) and asserts the
// gate resets the connection (not a FIN). A gate that resets at accept
// can beat the client: the reset then shows as the dial's or the write's
// error, which a later read no longer reports.
func (e *env) expectResetAt(addr netip.AddrPort, payload []byte) {
	e.t.Helper()
	c, err := net.DialTimeout("tcp4", addr.String(), 2*time.Second)
	if errors.Is(err, syscall.ECONNRESET) {
		return
	}
	if err != nil {
		e.t.Fatalf("dial %s: %v", addr, err)
	}
	defer c.Close()
	expectResetOn(e.t, c, payload)
}

// expectResetOn sends payload (if any) on c and asserts that c ends in a
// reset, whether the write or a later read reports it.
func expectResetOn(t *testing.T, c net.Conn, payload []byte) {
	t.Helper()
	if len(payload) > 0 {
		if _, err := c.Write(payload); errors.Is(err, syscall.ECONNRESET) || errors.Is(err, syscall.EPIPE) {
			return
		}
	}
	expectReset(t, c)
}

// TestDNSTCPLargeAnswerFramed: an answer that, flattened and packed without
// compression, would pass the 65,535 bytes a TCP length can say is sent
// bounded and framed right, and the connection still serves the next query.
func TestDNSTCPLargeAnswerFramed(t *testing.T) {
	e := newEnv(t)
	long := strings.Repeat("a", 60) + ".example.test"
	var addrs []string
	for i := 0; i < 1500; i++ {
		addrs = append(addrs, fmt.Sprintf("127.1.%d.%d", i/250, i%250+1))
	}
	e.dns.setA(long, 300, addrs...) // about 133 KB uncompressed, 24 KB compressed
	e.load(entry(long), entry("api.example.test"))
	raw := e.connect(e.g.Addrs().DNSTCP)
	m, err := askTCP(t, raw, long)
	if err != nil {
		t.Fatalf("large answer: %v", err)
	}
	if n := len(aAddrs(m)); n != len(addrs) {
		t.Fatalf("large answer: %d records, want %d (compressed, it fits)", n, len(addrs))
	}
	m, err = askTCP(t, raw, "api.example.test")
	if err != nil || !slices.Equal(aAddrs(m), []string{"127.0.0.1"}) {
		t.Fatalf("next query on the connection: %v %v", m, err)
	}
}

// dnsFrame is payload framed for DNS over TCP.
func dnsFrame(payload []byte) []byte {
	return append([]byte{byte(len(payload) >> 8), byte(len(payload))}, payload...)
}

func twoQuestions(t *testing.T) []byte {
	m := new(dns.Msg)
	m.SetQuestion("api.example.test.", dns.TypeA)
	m.Question = append(m.Question, dns.Question{Name: "other.example.test.", Qtype: dns.TypeA, Qclass: dns.ClassINET})
	b, err := m.Pack()
	if err != nil {
		t.Fatal(err)
	}
	return b
}

func countReason(e *env, reason string) int {
	n := 0
	for _, r := range e.sink.all() {
		if r.Reason == reason {
			n++
		}
	}
	return n
}

// TestDNSMalformedMessages: nothing a guest sends, however malformed, is
// answered before the source and rate checks; a message from a served shed
// that does not parse gets no answer either.
func TestDNSMalformedMessages(t *testing.T) {
	if err := new(dns.Msg).Unpack(truncatedName); err == nil {
		t.Fatalf("the fixture parses")
	}

	t.Run("unknown source", func(t *testing.T) {
		e := newEnv(t)
		for _, p := range [][]byte{truncatedName, twoQuestions(t)} {
			if got := e.rawUDP(p, 300*time.Millisecond); got != nil {
				t.Fatalf("answered %x", got)
			}
			e.expectResetAt(e.g.Addrs().DNSTCP, dnsFrame(p))
		}
		if n := countReason(e, ReasonBadRequest); n != 0 {
			t.Fatalf("%d bad_request lines: parsed before the source check", n)
		}
		e.sink.wait(t, "unknown source", isDecision(ProtoDNS, VerdictDeny, ReasonUnknownSource))
	})

	t.Run("rate limited", func(t *testing.T) {
		e := newEnv(t, func(cfg *Config) {
			cfg.Limits.DNSQueriesPerSecond = 0.01
			cfg.Limits.DNSBurst = 2
		})
		e.load(entry("api.example.test"))
		for i := 0; i < 2; i++ {
			if _, err := e.query("udp", "api.example.test", dns.TypeA); err != nil {
				t.Fatalf("query %d: %v", i, err)
			}
		}
		if got := e.rawUDP(truncatedName, 300*time.Millisecond); got != nil {
			t.Fatalf("answered over the limit: %x", got)
		}
		if got := e.rawUDP(twoQuestions(t), 300*time.Millisecond); got != nil {
			t.Fatalf("answered over the limit: %x", got)
		}
		e.sink.wait(t, "rate limited", isDecision(ProtoDNS, VerdictDeny, ReasonRateLimited))
		if n := countReason(e, ReasonBadRequest); n != 0 {
			t.Fatalf("%d bad_request lines: parsed before the rate check", n)
		}
	})

	t.Run("served shed", func(t *testing.T) {
		e := newEnv(t)
		e.load(entry("api.example.test"))
		if got := e.rawUDP(truncatedName, 300*time.Millisecond); got != nil {
			t.Fatalf("a message that does not parse was answered: %x", got)
		}
		e.sink.wait(t, "bad request", isDecision(ProtoDNS, VerdictDeny, ReasonBadRequest))
		got := e.rawUDP(twoQuestions(t), time.Second)
		m := new(dns.Msg)
		if got == nil || m.Unpack(got) != nil || m.Rcode != dns.RcodeRefused {
			t.Fatalf("two questions: want REFUSED, got %x", got)
		}
	})
}

// TestDNSTCPCountsTowardCap: DNS-over-TCP connections are admitted at
// accept and count toward the shed's cap with every other connection.
func TestDNSTCPCountsTowardCap(t *testing.T) {
	e := newEnv(t, func(cfg *Config) { cfg.Limits.MaxConnsPerShed = 2 })
	e.load(entry("api.example.test"))
	a := e.connect(e.g.Addrs().DNSTCP)
	b := e.connect(e.g.Addrs().DNSTCP)
	waitConns(t, e, 2)
	e.expectResetAt(e.g.Addrs().TLS, nil)
	e.sink.wait(t, "tls cap", isDecision(ProtoTLS, VerdictDeny, ReasonTooManyConnections))
	e.expectResetAt(e.g.Addrs().DNSTCP, nil)
	e.sink.wait(t, "dns cap", isDecision(ProtoDNS, VerdictDeny, ReasonTooManyConnections))
	_ = a.Close()
	_ = b.Close()
	waitConns(t, e, 0)
	if _, err := e.query("tcp", "api.example.test", dns.TypeA); err != nil {
		t.Fatalf("after the others closed: %v", err)
	}
}

// askTCP sends one query on an open DNS-over-TCP connection.
func askTCP(t *testing.T, c net.Conn, name string) (*dns.Msg, error) {
	t.Helper()
	dc := &dns.Conn{Conn: c}
	m := new(dns.Msg)
	m.SetQuestion(dns.Fqdn(name), dns.TypeA)
	_ = c.SetDeadline(time.Now().Add(3 * time.Second))
	defer func() { _ = c.SetDeadline(time.Time{}) }()
	if err := dc.WriteMsg(m); err != nil {
		return nil, err
	}
	return dc.ReadMsg()
}

// TestDNSTCPBoundToIncarnation: a DNS-over-TCP connection belongs to the
// incarnation that opened it. Replacing that incarnation at the same
// address (or removing it) resets the connection before SetState returns;
// it is never reused as the new incarnation.
func TestDNSTCPBoundToIncarnation(t *testing.T) {
	beta := ShedIdentity{Name: "alpha", CreatedAt: t0.Add(time.Hour)} // the name again, created anew
	for _, c := range []struct {
		name  string
		apply func(e *env) SetStateResult
	}{
		{"replaced", func(e *env) SetStateResult { return e.loadAs(beta, false, entry("api.example.test")) }},
		{"removed", func(e *env) SetStateResult { return e.setState(map[netip.Addr]ShedState{}) }},
	} {
		t.Run(c.name, func(t *testing.T) {
			e := newEnv(t)
			e.load(entry("api.example.test"))
			raw := e.connect(e.g.Addrs().DNSTCP)
			m, err := askTCP(t, raw, "api.example.test")
			if err != nil || len(aAddrs(m)) != 1 {
				t.Fatalf("first query: %v %v", m, err)
			}
			res := c.apply(e)
			if res.Closed != 1 {
				t.Fatalf("closed %d, want the DNS connection", res.Closed)
			}
			expectReset(t, raw)
			if c.name != "replaced" {
				return
			}
			// The new incarnation's own connection works, and is its own.
			fresh := e.connect(e.g.Addrs().DNSTCP)
			if m, err := askTCP(t, fresh, "api.example.test"); err != nil || len(aAddrs(m)) != 1 {
				t.Fatalf("new incarnation: %v %v", m, err)
			}
			want := beta.CreatedAt.UTC().Format(time.RFC3339Nano)
			e.sink.wait(t, "beta's answer", func(r Record) bool {
				return r.Protocol == ProtoDNS && r.Verdict == VerdictAllow && r.ShedCreatedAt == want
			})
		})
	}
}

// TestDNSTCPNonReadingClientDoesNotHoldClose: a guest that pipelines
// queries with large answers and never reads cannot hold Close (whose
// write deadline is far off here), and Close still ends every other
// connection.
func TestDNSTCPNonReadingClientDoesNotHoldClose(t *testing.T) {
	e := newEnv(t, func(cfg *Config) {
		cfg.Limits.HeadTimeout = time.Minute
		cfg.Limits.DNSQueriesPerSecond = 1e6
		cfg.Limits.DNSBurst = 1e6
	})
	var addrs []string
	for i := 0; i < 1500; i++ {
		addrs = append(addrs, fmt.Sprintf("127.1.%d.%d", i/250, i%250+1))
	}
	e.dns.setA("big.example.test", 300, addrs...) // about 48 KB an answer
	e.load(entry("big.example.test"), entry("api.example.test"))

	other, err := e.tlsConn("api.example.test")
	if err != nil {
		t.Fatal(err)
	}
	raw := e.connect(e.g.Addrs().DNSTCP)
	_ = raw.SetReadBuffer(4096)
	const queries = 400
	var frames []byte
	for i := 0; i < queries; i++ {
		m := new(dns.Msg)
		m.SetQuestion("big.example.test.", dns.TypeA)
		m.Id = uint16(i + 1)
		b, err := m.Pack()
		if err != nil {
			t.Fatal(err)
		}
		frames = append(frames, byte(len(b)>>8), byte(len(b)))
		frames = append(frames, b...)
	}
	_ = raw.SetWriteDeadline(time.Now().Add(5 * time.Second))
	if _, err := raw.Write(frames); err != nil {
		t.Fatal(err)
	}

	// Wait until the gate is stuck writing: the upstream stops being asked
	// well before every query was answered.
	last, still := -1, 0
	deadline := time.Now().Add(20 * time.Second)
	for still < 3 {
		if time.Now().After(deadline) {
			t.Fatalf("the gate never stalled (%d upstream queries)", e.dns.count())
		}
		time.Sleep(100 * time.Millisecond)
		n := e.dns.count()
		if n == last && n > 0 {
			still++
		} else {
			still = 0
		}
		last = n
	}
	if last >= 2*queries { // each query is asked over UDP, then TCP
		t.Fatalf("every query was answered; the client's window never filled")
	}

	done := make(chan struct{})
	go func() {
		_ = e.g.Close()
		close(done)
	}()
	select {
	case <-done:
	case <-time.After(5 * time.Second):
		t.Fatalf("Close blocked on a guest that does not read")
	}
	expectEnded(t, other)
	expectReset(t, raw)
}
