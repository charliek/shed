package gate

import (
	"context"
	"errors"
	"net"
	"net/http"
	"net/netip"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/charliek/shed/internal/netpolicy"
)

type addrSource struct {
	mu    sync.Mutex
	addrs []netip.Addr
	err   error
	reads int
}

func (s *addrSource) read() ([]netip.Addr, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.reads++
	return append([]netip.Addr(nil), s.addrs...), s.err
}

func (s *addrSource) add(a netip.Addr) {
	s.mu.Lock()
	s.addrs = append(s.addrs, a)
	s.mu.Unlock()
}

func testGuard(allow []netip.Prefix, src *addrSource, clock *fakeClock) *guard {
	cfg := &Config{ListenIP: loopback, GuardAllow: allow, HostAddrs: src.read}
	return newGuard(cfg, clock.Now)
}

// lastAddr is the last address of p.
func lastAddr(p netip.Prefix) netip.Addr {
	a := p.Masked().Addr().As4()
	bits := p.Bits()
	for i := 0; i < 32-bits; i++ {
		a[3-i/8] |= 1 << (i % 8)
	}
	return netip.AddrFrom4(a)
}

func TestGuardRefusesEveryBlockedRange(t *testing.T) {
	g := testGuard(nil, &addrSource{}, &fakeClock{now: t0})
	if len(netpolicy.BlockedCIDRs) == 0 {
		t.Fatal("empty blocklist")
	}
	for _, s := range netpolicy.BlockedCIDRs {
		p := netip.MustParsePrefix(s)
		for _, a := range []netip.Addr{p.Masked().Addr(), p.Masked().Addr().Next(), lastAddr(p)} {
			if g.refusal(netip.AddrPortFrom(a, 443)) == "" {
				t.Errorf("%s (in %s) allowed", a, p)
			}
			mapped := netip.AddrFrom16(a.As16())
			if g.refusal(netip.AddrPortFrom(mapped, 443)) == "" {
				t.Errorf("%s as IPv4-mapped allowed", a)
			}
		}
	}
	// Outside every range (a documentation address): allowed.
	if why := g.refusal(netip.MustParseAddrPort("198.51.100.1:443")); why != "" {
		t.Fatalf("public address refused: %s", why)
	}
	// IPv6: the gate dials IPv4 only.
	if g.refusal(netip.MustParseAddrPort("[2001:db8::1]:443")) == "" {
		t.Fatalf("IPv6 allowed")
	}
}

func TestGuardHostAddresses(t *testing.T) {
	clock := &fakeClock{now: t0}
	src := &addrSource{addrs: []netip.Addr{netip.MustParseAddr("198.51.100.7")}}
	// Even an exception covering it does not open a host address.
	g := testGuard([]netip.Prefix{netip.MustParsePrefix("198.51.100.0/24")}, src, clock)
	if g.refusal(netip.MustParseAddrPort("198.51.100.7:443")) == "" {
		t.Fatalf("host address allowed")
	}
	added := netip.MustParseAddrPort("198.51.100.8:443")
	if why := g.refusal(added); why != "" {
		t.Fatalf("refused before it was the host's: %s", why)
	}
	// An address added to the host after the gate started.
	src.add(added.Addr())
	clock.Advance(DefaultHostAddrsRefresh - time.Millisecond)
	if g.refusal(added) != "" {
		t.Fatalf("re-read before the interval")
	}
	clock.Advance(time.Millisecond)
	if g.refusal(added) == "" {
		t.Fatalf("an address added after start is allowed after the refresh interval")
	}
}

func TestGuardHostAddressesUnreadable(t *testing.T) {
	clock := &fakeClock{now: t0}
	src := &addrSource{err: errors.New("no interfaces")}
	g := testGuard(nil, src, clock)
	if g.refusal(netip.MustParseAddrPort("198.51.100.1:443")) == "" {
		t.Fatalf("allowed with the host's addresses unknown")
	}
	// A failed re-read keeps the last good set.
	src.mu.Lock()
	src.err = nil
	src.mu.Unlock()
	if why := g.refusal(netip.MustParseAddrPort("198.51.100.1:443")); why != "" {
		t.Fatalf("refused after a good read: %s", why)
	}
	src.mu.Lock()
	src.err = errors.New("again")
	src.mu.Unlock()
	clock.Advance(time.Minute)
	if why := g.refusal(netip.MustParseAddrPort("198.51.100.1:443")); why != "" {
		t.Fatalf("refused after a failed re-read: %s", why)
	}
}

func TestGuardOwnPorts(t *testing.T) {
	g := testGuard([]netip.Prefix{netip.MustParsePrefix("127.0.0.0/8")}, &addrSource{}, &fakeClock{now: t0})
	g.setOwnPorts([]uint16{15443})
	for _, ap := range []string{"127.0.0.1:15443", "127.0.0.2:15443"} {
		if g.refusal(netip.MustParseAddrPort(ap)) == "" {
			t.Errorf("%s (the gate's own port) allowed", ap)
		}
	}
	if why := g.refusal(netip.MustParseAddrPort("127.0.0.1:15444")); why != "" {
		t.Fatalf("another port refused: %s", why)
	}
	if err := g.control("tcp4", "127.0.0.1:15443", nil); err == nil {
		t.Fatalf("control hook allowed the gate's own port")
	}
	if err := g.control("tcp4", "10.0.0.1:80", nil); err == nil {
		t.Fatalf("control hook allowed a blocked address")
	}
}

// The real dialer (no DialContext) refuses loopback, and its Control hook
// sees the address it connects to.
func TestRealDialerRefusesLoopback(t *testing.T) {
	l, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer l.Close()
	var accepted atomic.Int32
	go func() {
		for {
			c, err := l.Accept()
			if err != nil {
				return
			}
			accepted.Add(1)
			_ = c.Close()
		}
	}()
	target := l.Addr().(*net.TCPAddr).AddrPort()

	g, err := New(Config{ListenIP: loopback, Upstreams: []string{"127.0.0.1:53"}, HostAddrs: (&addrSource{}).read})
	if err != nil {
		t.Fatal(err)
	}
	defer g.Close()
	_, err = g.dial(context.Background(), target)
	var ge *guardError
	if !errors.As(err, &ge) {
		t.Fatalf("dial = %v, want a guard refusal", err)
	}
	// The Control hook alone (as for an address only the kernel picks).
	d := net.Dialer{Control: g.guard.control, Timeout: time.Second}
	if _, err := d.Dial("tcp4", target.String()); !errors.As(err, &ge) {
		t.Fatalf("Control hook: %v", err)
	}
	time.Sleep(50 * time.Millisecond)
	if n := accepted.Load(); n != 0 {
		t.Fatalf("the listener accepted %d connections", n)
	}

	// With the loopback exception the same real dialer connects.
	g2, err := New(Config{ListenIP: loopback, Upstreams: []string{"127.0.0.1:53"}, HostAddrs: (&addrSource{}).read,
		GuardAllow: []netip.Prefix{netip.MustParsePrefix("127.0.0.0/8")}})
	if err != nil {
		t.Fatal(err)
	}
	defer g2.Close()
	c, err := g2.dial(context.Background(), target)
	if err != nil {
		t.Fatalf("dial with the exception: %v", err)
	}
	_ = c.Close()
}

func TestAllowedNameResolvingToBlockedAddress(t *testing.T) {
	e := newEnv(t)
	e.dns.setA("internal.example.test", 300, "10.0.0.5")
	e.load(entry("internal.example.test"))

	raw := e.connect(e.g.Addrs().TLS)
	if _, err := raw.Write(clientHello(t, "internal.example.test")); err != nil {
		t.Fatal(err)
	}
	expectReset(t, raw)
	e.sink.wait(t, "tls blocked", isDecision(ProtoTLS, VerdictDeny, ReasonBlockedAddress))

	_, send, ended := e.httpConn()
	resp := send("GET / HTTP/1.1\r\nHost: internal.example.test\r\n\r\n")
	if resp.StatusCode != http.StatusForbidden {
		t.Fatalf("status %d", resp.StatusCode)
	}
	_ = body(t, resp)
	ended()
	e.sink.wait(t, "http blocked", isDecision(ProtoHTTP, VerdictDeny, ReasonBlockedAddress))
	if d := e.dialLog(); len(d) != 0 {
		t.Fatalf("dialled %v", d)
	}
}

func TestHostAddressAddedAfterStartEndToEnd(t *testing.T) {
	e := newEnv(t)
	e.load(entry("api.example.test"))
	if _, err := e.tlsConn("api.example.test"); err != nil {
		t.Fatalf("before: %v", err)
	}
	// 127.0.0.1 becomes one of the host's addresses.
	e.addHostAddr(loopback)
	e.clock.Advance(DefaultHostAddrsRefresh)
	raw := e.connect(e.g.Addrs().TLS)
	if _, err := raw.Write(clientHello(t, "api.example.test")); err != nil {
		t.Fatal(err)
	}
	expectReset(t, raw)
	e.sink.wait(t, "blocked", isDecision(ProtoTLS, VerdictDeny, ReasonBlockedAddress))
}
