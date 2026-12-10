package vznet

import (
	"bufio"
	"context"
	"crypto/tls"
	"encoding/binary"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"testing"
	"time"

	"github.com/charliek/shed/internal/gate"
	"github.com/charliek/shed/internal/gate/policy"
	"github.com/miekg/dns"
)

// §3.3, cell by cell. Each test names its cell.

func ap(a netip.Addr, port uint16) netip.AddrPort { return netip.AddrPortFrom(a, port) }

func echoOnce(t *testing.T, c net.Conn, msg string) {
	t.Helper()
	_ = c.SetDeadline(time.Now().Add(5 * time.Second))
	if _, err := io.WriteString(c, msg); err != nil {
		t.Fatal(err)
	}
	buf := make([]byte, len(msg))
	if _, err := io.ReadFull(c, buf); err != nil || string(buf) != msg {
		t.Fatalf("echo %q: %q, %v", msg, buf, err)
	}
}

func refusedDial(t *testing.T, g *guest, dst netip.AddrPort) {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	start := time.Now()
	c, err := g.dial(ctx, dst)
	if err == nil {
		_ = c.Close()
		t.Fatalf("dial %s: connected", dst)
	}
	if !isReset(err) {
		t.Fatalf("dial %s: %v, want a reset", dst, err)
	}
	if el := time.Since(start); el > 2*time.Second {
		t.Fatalf("dial %s refused after %v: not at once", dst, el)
	}
}

// isolated | TCP: public addresses and allow_cidrs, an opaque dial to the
// address asked, every port; private, host and the link refused.
func TestIsolatedTCP(t *testing.T) {
	w := newWorld(t)
	w.tcpEcho(ap(pubA, 7))
	w.tcpEcho(ap(pubA, 31337))
	w.tcpEcho(ap(allowed, 7))
	w.tcpEcho(ap(private, 7))
	w.tcpEcho(ap(hostPub, 7))
	s := w.state(ModeIsolated)
	s.AllowCIDRs = []netip.Prefix{netip.MustParsePrefix("10.1.0.0/16")}
	g := w.startGuest(s)

	echoOnce(t, g.mustDial(t, ap(pubA, 7)), "hello")
	echoOnce(t, g.mustDial(t, ap(pubA, 31337)), "any port")
	echoOnce(t, g.mustDial(t, ap(allowed, 7)), "allow_cidrs")
	refusedDial(t, g, ap(private, 7))
	refusedDial(t, g, ap(hostPub, 7))
	refusedDial(t, g, ap(GatewayIP, 22))
	refusedDial(t, g, ap(netip.MustParseAddr("192.168.127.9"), 7))
	for _, r := range w.sink.all() {
		t.Errorf("isolated wrote an audit line: %+v", r)
	}
}

// V16: allow_cidrs never open the host's own addresses, loopback or the
// shed link 192.168.127.0/24 (the gateway included), even when they name
// them: a SYN to them is never answered by a SYN-ACK, and the
// guard the datagram relays ask refuses them too. A public address and a
// private one the ranges cover are the control.
func TestIsolatedAllowCIDRsNeverOpenHostLoopbackOrLink(t *testing.T) {
	hostLAN := netip.MustParseAddr("10.9.0.5") // a host address inside an allow range
	link9 := netip.MustParseAddr("192.168.127.9")
	loop := netip.MustParseAddr("127.0.0.1")
	refused := []netip.Addr{hostPub, hostLAN, loop, link9, GatewayIP}
	world := func(t *testing.T) (*world, State) {
		w := newWorld(t)
		w.hosts.set(hostPub, hostLAN)
		for _, a := range append([]netip.Addr{pubA, allowed}, refused...) {
			w.tcpEcho(ap(a, 7))
		}
		s := w.state(ModeIsolated)
		s.AllowCIDRs = []netip.Prefix{
			netip.PrefixFrom(hostPub, 32),
			netip.MustParsePrefix("10.0.0.0/8"),
			netip.MustParsePrefix("127.0.0.0/8"),
			netip.MustParsePrefix("192.168.127.0/24"),
		}
		return w, s
	}
	t.Run("raw SYN", func(t *testing.T) {
		// Raw frames, as a guest that ignores martian rules sends them
		// (a gVisor guest drops a loopback destination itself).
		w, s := world(t)
		w.up(s)
		for i, a := range refused {
			// The stack drops a loopback destination as a martian before
			// the gate (no answer); every other one is a reset.
			want := "rst"
			if a == loop {
				want = ""
			}
			if got := w.answerToSYN(ap(GuestIP, uint16(40100+i)), ap(a, 7)); got != want {
				t.Errorf("a SYN to %s: %q, want %q", a, got, want)
			}
			if err := w.st.gate.CheckDestination(GuestIP, a); !gate.IsGuardRefusal(err) {
				t.Errorf("the datagram guard for %s: %v", a, err)
			}
		}
		for i, a := range []netip.Addr{pubA, allowed} {
			if got := w.answerToSYN(ap(GuestIP, uint16(40200+i)), ap(a, 7)); got != "synack" {
				t.Errorf("a SYN to %s: %q, want a SYN-ACK", a, got)
			}
			if err := w.st.gate.CheckDestination(GuestIP, a); err != nil {
				t.Errorf("the datagram guard for %s: %v", a, err)
			}
		}
	})
	t.Run("guest dials", func(t *testing.T) {
		w, s := world(t)
		g := w.startGuest(s)
		echoOnce(t, g.mustDial(t, ap(pubA, 7)), "public")
		echoOnce(t, g.mustDial(t, ap(allowed, 7)), "allow_cidrs")
		for _, a := range refused {
			if a != loop {
				refusedDial(t, g, ap(a, 7))
			}
		}
	})
}

// isolated | TCP: DNS over TCP to the gateway is the gate's resolver; TCP
// 53 elsewhere is an opaque dial.
func TestIsolatedTCPDNS(t *testing.T) {
	w := newWorld(t)
	w.dns.setA("api.example.test", "203.0.113.10")
	w.tcpEcho(ap(pubDNS, 53))
	g := w.startGuest(w.state(ModeIsolated))

	c := g.mustDial(t, ap(GatewayIP, 53))
	m := tcpQuery(t, c, "api.example.test", dns.TypeA)
	if len(m.Answer) != 1 || m.Answer[0].(*dns.A).A.String() != "203.0.113.10" {
		t.Fatalf("answer %v", m.Answer)
	}
	echoOnce(t, g.mustDial(t, ap(pubDNS, 53)), "opaque 53")
}

func tcpQuery(t *testing.T, c net.Conn, name string, qtype uint16) *dns.Msg {
	t.Helper()
	q := new(dns.Msg)
	q.SetQuestion(dns.Fqdn(name), qtype)
	raw, _ := q.Pack()
	_ = c.SetDeadline(time.Now().Add(5 * time.Second))
	if _, err := c.Write(append(binary.BigEndian.AppendUint16(nil, uint16(len(raw))), raw...)); err != nil {
		t.Fatal(err)
	}
	var l [2]byte
	if _, err := io.ReadFull(c, l[:]); err != nil {
		t.Fatalf("read the answer: %v", err)
	}
	resp := make([]byte, binary.BigEndian.Uint16(l[:]))
	if _, err := io.ReadFull(c, resp); err != nil {
		t.Fatal(err)
	}
	m := new(dns.Msg)
	if err := m.Unpack(resp); err != nil {
		t.Fatal(err)
	}
	return m
}

// isolated | UDP 53: to the gateway the gate's resolver, every record
// type, A answers in blocked ranges withheld; to another public address
// relayed.
func TestIsolatedUDPDNS(t *testing.T) {
	w := newWorld(t)
	w.dns.setA("api.example.test", "203.0.113.10", "10.9.9.9")
	w.dns.mu.Lock()
	w.dns.txt["api.example.test."] = "v=txt"
	w.dns.mu.Unlock()
	w.udpEcho(ap(pubDNS, 53))
	g := w.startGuest(w.state(ModeIsolated))

	m, err := lookup(t, g, GatewayIP, "api.example.test", dns.TypeA)
	if err != nil {
		t.Fatal(err)
	}
	if len(m.Answer) != 1 || m.Answer[0].(*dns.A).A.String() != "203.0.113.10" {
		t.Fatalf("A answer %v (the private address must be withheld)", m.Answer)
	}
	m, err = lookup(t, g, GatewayIP, "api.example.test", dns.TypeTXT)
	if err != nil || len(m.Answer) != 1 {
		t.Fatalf("TXT answer %v, %v", m, err)
	}
	c := g.udp(t, ap(pubDNS, 53))
	got, err := exchange(c, []byte("my own resolver"), 3*time.Second)
	if err != nil || string(got) != "echo:my own resolver" {
		t.Fatalf("relayed 53: %q, %v", got, err)
	}
}

// isolated | other UDP: public addresses through the relay; private, host
// and the link's addresses get nothing.
func TestIsolatedUDPRelay(t *testing.T) {
	w := newWorld(t)
	w.udpEcho(ap(pubA, 9999))
	w.udpEcho(ap(private, 9999))
	w.udpEcho(ap(hostPub, 9999))
	g := w.startGuest(w.state(ModeIsolated))

	got, err := exchange(g.udp(t, ap(pubA, 9999)), []byte("ping"), 3*time.Second)
	if err != nil || string(got) != "echo:ping" {
		t.Fatalf("relay: %q, %v", got, err)
	}
	for _, dst := range []netip.Addr{private, hostPub, GatewayIP} {
		if got, err := exchange(g.udp(t, ap(dst, 9999)), []byte("ping"), 500*time.Millisecond); err == nil {
			t.Errorf("udp to %s answered %q", dst, got)
		}
	}
	if n := w.st.udp.count(); n != 1 {
		t.Fatalf("%d flows, want 1 (the refused ones leave none)", n)
	}
}

// isolated | ICMP: echo to the gateway answered by the stack; to a public
// address through the ICMP relay; to private and host addresses nothing.
func TestIsolatedICMP(t *testing.T) {
	w := newWorld(t)
	w.up(w.state(ModeIsolated))
	if !w.pingRaw(GatewayIP, 1, 1, []byte("gw"), 2*time.Second) {
		t.Fatal("no answer from the gateway")
	}
	if !w.pingRaw(pubA, 0x1234, 7, []byte("relayed"), 2*time.Second) {
		t.Fatal("no relayed answer")
	}
	sent := w.icmp.writes()
	if len(sent) != 1 || sent[0].dst != pubA {
		t.Fatalf("relay sent %+v", sent)
	}
	m, _ := parseEcho(sent[0].msg)
	if m.typ != icmpEcho || m.code != 0 || string(m.payload) != "relayed" {
		t.Fatalf("rebuilt request %+v", m)
	}
	for _, dst := range []netip.Addr{private, hostPub, netip.MustParseAddr("100.100.100.100")} {
		if w.pingRaw(dst, 2, 2, []byte("x"), 300*time.Millisecond) {
			t.Errorf("ping to %s answered", dst)
		}
	}
	if n := len(w.icmp.writes()); n != 1 {
		t.Fatalf("relay sent %d requests, want 1", n)
	}
}

// gated | TCP 80: HTTP by Host; 443: TLS by server name; other ports: the
// gate's TCP rule, decided before the handshake.
func TestGatedTCP(t *testing.T) {
	w := newWorld(t)
	w.dns.setA("api.example.test", "203.0.113.10")
	w.dns.setA("db.example.test", "203.0.113.20")
	httpUp := httptest.NewServer(http.HandlerFunc(func(rw http.ResponseWriter, r *http.Request) { _, _ = fmt.Fprintf(rw, "ok %s", r.Host) }))
	t.Cleanup(httpUp.Close)
	tlsUp := httptest.NewTLSServer(http.HandlerFunc(func(rw http.ResponseWriter, r *http.Request) { _, _ = fmt.Fprintf(rw, "tls %s", r.Host) }))
	t.Cleanup(tlsUp.Close)
	w.route(ap(pubA, 80), httpUp.Listener.Addr().String())
	w.route(ap(pubA, 443), tlsUp.Listener.Addr().String())
	w.tcpEcho(ap(pubB, 5432))
	w.tcpEcho(ap(pubB, 6000))
	g := w.startGuest(w.state(ModeGated, policy.Entry{Host: "api.example.test"}, policy.Entry{Host: "db.example.test", Ports: []int{5432}}))

	// 80, whatever address the guest used.
	c := g.mustDial(t, ap(pubB, 80))
	resp := httpGet(t, c, "api.example.test")
	if resp.StatusCode != 200 || body(t, resp) != "ok api.example.test" {
		t.Fatalf("allowed host: %d", resp.StatusCode)
	}
	c = g.mustDial(t, ap(pubA, 80))
	if resp := httpGet(t, c, "other.example.test"); resp.StatusCode != http.StatusForbidden {
		t.Fatalf("other host: %d", resp.StatusCode)
	}
	// 443.
	tc := tls.Client(g.mustDial(t, ap(pubA, 443)), &tls.Config{ServerName: "api.example.test", InsecureSkipVerify: true}) //nolint:gosec // test upstream
	_ = tc.SetDeadline(time.Now().Add(5 * time.Second))
	if err := tc.Handshake(); err != nil {
		t.Fatalf("allowed TLS: %v", err)
	}
	_ = tc.Close()
	tc = tls.Client(g.mustDial(t, ap(pubA, 443)), &tls.Config{ServerName: "other.example.test", InsecureSkipVerify: true}) //nolint:gosec // test upstream
	_ = tc.SetDeadline(time.Now().Add(5 * time.Second))
	if err := tc.Handshake(); err == nil {
		t.Fatal("TLS to another name completed")
	}
	// Other ports: the name must be resolved through the gate first.
	if _, err := lookup(t, g, GatewayIP, "db.example.test", dns.TypeA); err != nil {
		t.Fatal(err)
	}
	echoOnce(t, g.mustDial(t, ap(pubB, 5432)), "db")
	refusedDial(t, g, ap(pubB, 6000))
	refusedDial(t, g, ap(private, 5432))
	w.sink.wait(t, "the db allow line", func(r gate.Record) bool {
		return r.Protocol == gate.ProtoTCP && r.Verdict == gate.VerdictAllow && r.Shed == "alpha"
	})
}

func httpGet(t *testing.T, c net.Conn, host string) *http.Response {
	t.Helper()
	_ = c.SetDeadline(time.Now().Add(5 * time.Second))
	if _, err := fmt.Fprintf(c, "GET / HTTP/1.1\r\nHost: %s\r\nConnection: close\r\n\r\n", host); err != nil {
		t.Fatal(err)
	}
	resp, err := http.ReadResponse(bufio.NewReader(c), nil)
	if err != nil {
		t.Fatalf("read the response: %v", err)
	}
	return resp
}

func body(t *testing.T, r *http.Response) string {
	t.Helper()
	b, err := io.ReadAll(r.Body)
	if err != nil {
		t.Fatal(err)
	}
	return string(b)
}

// gated | TCP 53 to any address and UDP 53 to any address: the gate's
// resolver (043 R3).
func TestGatedDNSAnyAddress(t *testing.T) {
	w := newWorld(t)
	w.dns.setA("api.example.test", "203.0.113.10")
	w.dns.setA("other.example.test", "203.0.113.30")
	g := w.startGuest(w.state(ModeGated, policy.Entry{Host: "api.example.test"}))

	for _, dst := range []netip.Addr{GatewayIP, pubDNS, private} {
		t.Run(dst.String(), func(t *testing.T) {
			m, err := lookup(t, g, dst, "api.example.test", dns.TypeA)
			if err != nil || len(m.Answer) != 1 || m.Answer[0].(*dns.A).A.String() != "203.0.113.10" {
				t.Fatalf("UDP 53: %v, %v", m, err)
			}
			m, err = lookup(t, g, dst, "other.example.test", dns.TypeA)
			if err != nil || len(m.Answer) != 0 {
				t.Fatalf("UDP 53 for a name outside the rules: %v, %v", m, err)
			}
			m = tcpQuery(t, g.mustDial(t, ap(dst, 53)), "api.example.test", dns.TypeA)
			if len(m.Answer) != 1 {
				t.Fatalf("TCP 53: %v", m)
			}
		})
	}
	w.sink.wait(t, "a dns line", func(r gate.Record) bool { return r.Protocol == gate.ProtoDNS && r.Shed == "alpha" })
}

// gated and isolated | UDP and TCP 53 at the gateway: an upstream reply
// whose question names another class than the query's is no answer (plan
// 044 review #53): the guest gets SERVFAIL. A reply in the query's class is
// still answered.
func TestDNSReplyInAnotherClassRefused(t *testing.T) {
	for _, mode := range []Mode{ModeGated, ModeIsolated} {
		for _, class := range []uint16{dns.ClassCHAOS, dns.ClassANY} {
			t.Run(fmt.Sprintf("%s/%s", mode, dns.ClassToString[class]), func(t *testing.T) {
				w := newWorld(t)
				w.dns.setA("api.example.test", "203.0.113.10")
				w.dns.setA("odd.example.test", "203.0.113.20")
				w.dns.mu.Lock()
				w.dns.qclass["odd.example.test."] = class
				w.dns.mu.Unlock()
				g := w.startGuest(w.state(mode, policy.Entry{Host: "api.example.test"}, policy.Entry{Host: "odd.example.test"}))

				m, err := lookup(t, g, GatewayIP, "odd.example.test", dns.TypeA)
				if err != nil || m.Rcode != dns.RcodeServerFailure || len(m.Answer) != 0 {
					t.Fatalf("UDP 53, a reply in class %s: %v, %v; want SERVFAIL and no answer", dns.ClassToString[class], m, err)
				}
				m = tcpQuery(t, g.mustDial(t, ap(GatewayIP, 53)), "odd.example.test", dns.TypeA)
				if m.Rcode != dns.RcodeServerFailure || len(m.Answer) != 0 {
					t.Fatalf("TCP 53, a reply in class %s: %v; want SERVFAIL and no answer", dns.ClassToString[class], m)
				}
				m, err = lookup(t, g, GatewayIP, "api.example.test", dns.TypeA)
				if err != nil || m.Rcode != dns.RcodeSuccess || len(m.Answer) != 1 || m.Answer[0].(*dns.A).A.String() != "203.0.113.10" {
					t.Fatalf("a reply in the query's class: %v, %v", m, err)
				}
			})
		}
	}
}

// gated | other UDP: ICMP administratively prohibited, rate-limited (P4).
// gated | ICMP: echo to the gateway only.
func TestGatedUDPAndICMP(t *testing.T) {
	w := newWorld(t)
	// The error bucket's clock stands still until the test moves it.
	clock := &fakeClock{t: time.Now()}
	w.st.now = clock.now
	w.udpEcho(ap(pubA, 443))
	w.up(w.state(ModeGated, policy.Entry{Host: "api.example.test"}))
	src := ap(GuestIP, 40000)
	w.send(udpFrame(src, ap(pubA, 443), []byte("quic")))
	p, _, ok := w.recvIP(2*time.Second, func(p ipv4Packet) bool { return p.proto == protoICMP })
	if !ok {
		t.Fatal("no ICMP error")
	}
	if p.src != GatewayIP || p.payload[0] != icmpUnreachable || p.payload[1] != codeAdminProhibited {
		t.Fatalf("ICMP %d/%d from %s", p.payload[0], p.payload[1], p.src)
	}
	quote := p.payload[icmpHeaderLen:]
	if len(quote) != ipv4MinHeader+udpHeaderLen || netip.AddrFrom4([4]byte(quote[16:20])) != pubA ||
		binary.BigEndian.Uint16(quote[ipv4MinHeader+2:]) != 443 {
		t.Fatalf("the error quotes % x", quote)
	}
	if w.st.udp.count() != 0 || w.st.Counters.UDPFlows.Load() != 0 {
		t.Fatal("gated made a UDP flow")
	}
	// Rate limit: a burst far past it, with the clock still, gets the
	// bucket exactly. The gateway's answer to a ping sent after the burst
	// shows the burst was read (frames are read in order).
	for i := 0; i < 400; i++ {
		w.send(udpFrame(ap(GuestIP, uint16(41000+i)), ap(pubA, 443), []byte("q")))
	}
	if !w.pingRaw(GatewayIP, 3, 3, []byte("gw"), 2*time.Second) {
		t.Fatal("the gateway did not answer")
	}
	if n := w.st.Counters.ICMPErrors.Load(); n != icmpErrBurst {
		t.Fatalf("%d ICMP errors for 401 datagrams in one instant, want the bucket's %d", n, icmpErrBurst)
	}
	// A second later the bucket has refilled.
	clock.add(time.Second)
	w.send(udpFrame(ap(GuestIP, 42000), ap(pubA, 443), []byte("q")))
	if !w.pingRaw(GatewayIP, 5, 5, []byte("gw"), 2*time.Second) {
		t.Fatal("the gateway did not answer")
	}
	if n := w.st.Counters.ICMPErrors.Load(); n != icmpErrBurst+1 {
		t.Fatalf("%d ICMP errors after the refill, want %d", n, icmpErrBurst+1)
	}
	drain(w)
	if w.pingRaw(pubA, 4, 4, []byte("out"), 500*time.Millisecond) {
		t.Fatal("a public address answered in gated")
	}
	if len(w.icmp.writes()) != 0 {
		t.Fatal("gated relayed an echo")
	}
}

// drain reads whatever is queued on vfkit's end.
func drain(w *world) {
	buf := make([]byte, MaxDatagram)
	for {
		_ = w.peer.SetReadDeadline(time.Now().Add(100 * time.Millisecond))
		if _, err := w.peer.Read(buf); err != nil {
			return
		}
	}
}

// none | TCP: reset before the handshake. UDP 53: REFUSED. Other UDP: ICMP
// port unreachable. ICMP: echo to the gateway only.
func TestNone(t *testing.T) {
	w := newWorld(t)
	w.tcpEcho(ap(pubA, 7))
	w.udpEcho(ap(pubA, 9999))
	w.up(w.state(ModeNone))
	src := ap(GuestIP, 40001)
	for _, dst := range []netip.AddrPort{ap(pubA, 7), ap(pubA, 443), ap(GatewayIP, 53), ap(private, 22)} {
		if got := w.answerToSYN(src, dst); got != "rst" {
			t.Fatalf("SYN to %s: %s, want a reset", dst, got)
		}
	}
	for _, dst := range []netip.Addr{GatewayIP, pubDNS} {
		q := new(dns.Msg)
		q.SetQuestion("api.example.test.", dns.TypeA)
		raw, _ := q.Pack()
		w.send(udpFrame(src, ap(dst, 53), raw))
		p, _, ok := w.recvIP(2*time.Second, func(p ipv4Packet) bool { return p.proto == protoUDP && p.src == dst })
		if !ok {
			t.Fatalf("no answer from %s:53", dst)
		}
		m := new(dns.Msg)
		if err := m.Unpack(p.payload[udpHeaderLen:]); err != nil || m.Rcode != dns.RcodeRefused || m.Id != q.Id {
			t.Fatalf("answer %v, %v", m, err)
		}
	}
	w.send(udpFrame(src, ap(pubA, 9999), []byte("x")))
	p, _, ok := w.recvIP(2*time.Second, func(p ipv4Packet) bool { return p.proto == protoICMP })
	if !ok || p.payload[0] != icmpUnreachable || p.payload[1] != codePortUnreachable {
		t.Fatalf("ICMP %v", p.payload)
	}
	if !w.pingRaw(GatewayIP, 5, 5, []byte("gw"), 2*time.Second) {
		t.Fatal("the gateway did not answer")
	}
	if w.pingRaw(pubA, 6, 6, []byte("out"), 500*time.Millisecond) {
		t.Fatal("a public address answered in none")
	}
	if len(w.icmp.writes()) != 0 || w.st.udp.count() != 0 {
		t.Fatal("none relayed something")
	}
}

// A refusal is a reset in answer to the SYN: the guest never sees a
// SYN-ACK (isolated private, gated outside the rules, none).
func TestRefusalIsAResetBeforeTheHandshake(t *testing.T) {
	for _, c := range []struct {
		mode Mode
		dst  netip.AddrPort
	}{
		{ModeIsolated, ap(private, 7)},
		{ModeIsolated, ap(hostPub, 7)},
		{ModeGated, ap(pubA, 6000)},
		{ModeNone, ap(pubA, 7)},
	} {
		t.Run(string(c.mode)+" "+c.dst.String(), func(t *testing.T) {
			w := newWorld(t)
			w.tcpEcho(c.dst)
			w.up(w.state(c.mode))
			if got := w.answerToSYN(ap(GuestIP, 40002), c.dst); got != "rst" {
				t.Fatalf("%s", got)
			}
			// An admitted one does get its SYN-ACK (the control).
			if c.mode == ModeIsolated {
				w.tcpEcho(ap(pubA, 7))
				if got := w.answerToSYN(ap(GuestIP, 40003), ap(pubA, 7)); got != "synack" {
					t.Fatalf("admitted SYN: %s", got)
				}
			}
		})
	}
}

// The stack answers echo itself only for the gateway's address: gVisor,
// promiscuous and spoofing, would answer for any (gvproxy's bug).
func TestEchoOnlyForTheGateway(t *testing.T) {
	for _, mode := range []Mode{ModeIsolated, ModeGated, ModeNone} {
		t.Run(string(mode), func(t *testing.T) {
			w := newWorld(t)
			w.icmp.answer = false // nothing out there answers
			w.up(w.state(mode))
			if !w.pingRaw(GatewayIP, 9, 1, []byte("gw"), 2*time.Second) {
				t.Fatal("the gateway did not answer")
			}
			for _, dst := range []netip.Addr{pubA, private, netip.MustParseAddr("192.168.127.3"), netip.MustParseAddr("192.168.127.255"), bcast} {
				if w.pingRaw(dst, 9, 2, []byte("x"), 300*time.Millisecond) {
					t.Errorf("%s answered", dst)
				}
			}
		})
	}
}

// DHCP and SNTP at the gateway are served in every mode.
func TestLinkServicesInEveryMode(t *testing.T) {
	for _, mode := range []Mode{ModeIsolated, ModeGated, ModeNone} {
		t.Run(string(mode), func(t *testing.T) {
			w := newWorld(t)
			w.up(w.state(mode))
			w.send(dhcpFrame(dhcpMsg(dhcpDiscover, 0x11, nil)))
			if _, ok := w.recvDHCP(2 * time.Second); !ok {
				t.Fatal("no OFFER")
			}
			req := make([]byte, ntpPacketLen)
			req[0] = 4<<3 | ntpModeClient
			w.send(udpFrame(ap(GuestIP, 40123), ap(GatewayIP, ntpPort), req))
			p, _, ok := w.recvIP(2*time.Second, func(p ipv4Packet) bool { return p.proto == protoUDP && p.src == GatewayIP })
			if !ok || len(p.payload) != udpHeaderLen+ntpPacketLen || p.payload[udpHeaderLen]&7 != ntpModeServer {
				t.Fatal("no SNTP answer")
			}
		})
	}
}

// A guest packet whose source is not the leased address is dropped (V9).
func TestSourceSpoofingDropped(t *testing.T) {
	w := newWorld(t)
	w.tcpEcho(ap(pubA, 7))
	w.udpEcho(ap(pubA, 9999))
	w.up(w.state(ModeIsolated))
	spoof := netip.MustParseAddr("192.168.127.9")
	w.send(tcpSYN(ap(spoof, 40000), ap(pubA, 7)))
	w.send(udpFrame(ap(spoof, 40000), ap(pubA, 9999), []byte("x")))
	w.send(udpFrame(ap(netip.IPv4Unspecified(), 40000), ap(pubA, 9999), []byte("x")))
	w.send(echoFrame(spoof, GatewayIP, 1, 1, []byte("x")))
	w.send(echoFrame(pubB, pubA, 1, 1, []byte("x")))
	if _, _, ok := w.recvIP(500*time.Millisecond, nil); ok {
		t.Fatal("a spoofed packet was answered")
	}
	if n := w.st.Counters.SpoofDropped.Load(); n != 5 {
		t.Fatalf("%d spoofed packets counted, want 5", n)
	}
	if w.st.udp.count() != 0 || len(w.icmp.writes()) != 0 {
		t.Fatal("a spoofed packet was relayed")
	}
	// The real source still works.
	if got := w.answerToSYN(ap(GuestIP, 40004), ap(pubA, 7)); got != "synack" {
		t.Fatalf("the guest's own SYN: %s", got)
	}
}

// IPv6 never reaches the stack (V19).
func TestNoIPv6(t *testing.T) {
	w := newWorld(t)
	w.up(w.state(ModeIsolated))
	f := make([]byte, ethHeaderLen+40)
	copy(f[0:6], GatewayMAC)
	copy(f[6:12], guestMAC)
	binary.BigEndian.PutUint16(f[12:14], 0x86dd)
	f[ethHeaderLen] = 6 << 4
	before := w.st.Counters.Dropped.Load()
	w.send(f)
	if !eventually(time.Second, func() bool { return w.st.Counters.Dropped.Load() > before }) {
		t.Fatal("the IPv6 frame was not dropped")
	}
}
