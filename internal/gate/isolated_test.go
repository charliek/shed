package gate

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"net/netip"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"testing"
	"time"

	"github.com/charliek/shed/internal/gate/policy"
	"github.com/miekg/dns"
)

// loadIsolated makes alpha at 127.0.0.1 an isolated shed.
func (e *env) loadIsolated(allow ...string) SetStateResult {
	e.t.Helper()
	var p IsolatedPolicy
	for _, a := range allow {
		p.AllowCIDRs = append(p.AllowCIDRs, netip.MustParsePrefix(a))
	}
	e.gen++
	res, err := e.g.SetShedStates(e.gen, map[netip.Addr]ShedSpec{loopback: {Identity: alpha, Isolated: &p}})
	if err != nil {
		e.t.Fatalf("SetShedStates: %v", err)
	}
	if res.Sheds[loopback].State != ShedLoaded {
		e.t.Fatalf("isolated shed: %+v", res.Sheds[loopback])
	}
	return res
}

func echoOnce(t *testing.T, c net.Conn, msg string) {
	t.Helper()
	if _, err := io.WriteString(c, msg); err != nil {
		t.Fatal(err)
	}
	buf := make([]byte, len(msg))
	_ = c.SetReadDeadline(time.Now().Add(3 * time.Second))
	if _, err := io.ReadFull(c, buf); err != nil || string(buf) != msg {
		t.Fatalf("echo %q %v", buf, err)
	}
	_ = c.SetReadDeadline(time.Time{})
}

// An isolated shed's TCP is an opaque guarded dial to the address the
// guest asked, on every port: the bytes are not parsed (an HTTP request
// for any name passes), nothing counts toward the cap, and nothing is
// audited.
func TestIsolatedOpaqueTCP(t *testing.T) {
	e := newEnv(t, func(cfg *Config) { cfg.Limits.MaxConnsPerShed = 1 })
	e.loadIsolated()

	echo := e.viaStack(netip.MustParseAddrPort("127.0.0.9:5432"), true)
	echoOnce(t, echo.client, "ping")
	// A second connection: the gated cap (1) does not apply.
	web := e.viaStack(netip.MustParseAddrPort("127.0.0.9:80"), false)
	if _, err := io.WriteString(web.client, "GET / HTTP/1.1\r\nHost: anything.invalid\r\nConnection: close\r\n\r\n"); err != nil {
		t.Fatal(err)
	}
	_ = web.client.SetReadDeadline(time.Now().Add(3 * time.Second))
	out, _ := io.ReadAll(web.client)
	if !strings.Contains(string(out), "ok anything.invalid") {
		t.Fatalf("opaque HTTP: %q", out)
	}
	if d := e.dialLog(); !slices.Contains(d, "127.0.0.9:5432") || !slices.Contains(d, "127.0.0.9:80") {
		t.Fatalf("dials %v: the guest's own address and port", d)
	}
	if n := e.g.Status()[loopback].Connections; n != 0 {
		t.Errorf("isolated connections counted: %d", n)
	}
	_ = echo.client.Close()
	_ = web.client.Close()
	echo.waitServed(t)
	web.waitServed(t)
	if recs := e.sink.all(); len(recs) != 0 {
		t.Fatalf("an isolated shed wrote audit lines: %s", e.sink.text())
	}
}

// The guard decides an isolated shed's destinations before the handshake;
// allow_cidrs open a blocked range for it alone, and removing them revokes
// the connections they admitted.
func TestIsolatedGuardAndAllowCIDRs(t *testing.T) {
	e := newEnv(t)
	e.loadIsolated()
	private := netip.MustParseAddrPort("10.0.0.5:5432")
	if _, err := e.g.Admit(loopback, private); refusalReason(err) != ReasonBlockedAddress {
		t.Fatalf("private address: %v", err)
	}
	e.addHostAddr(netip.MustParseAddr("127.0.0.9"))
	e.clock.Advance(DefaultHostAddrsRefresh)
	if _, err := e.g.Admit(loopback, netip.MustParseAddrPort("127.0.0.9:5432")); refusalReason(err) != ReasonBlockedAddress {
		t.Fatalf("host address: %v", err)
	}
	if d := e.dialLog(); len(d) != 0 {
		t.Fatalf("dialled %v", d)
	}

	e.loadIsolated("10.0.0.0/8")
	sg := e.viaStack(private, true)
	echoOnce(t, sg.client, "ping")
	// The same ranges again: the connection stays.
	if res := e.loadIsolated("10.0.0.0/8"); res.Closed != 0 {
		t.Fatalf("closed %d with the range kept", res.Closed)
	}
	echoOnce(t, sg.client, "pong")
	// The range removed: revoked.
	if res := e.loadIsolated(); res.Closed != 1 {
		t.Fatalf("closed %d with the range removed", res.Closed)
	}
	expectEnded(t, sg.client)
	sg.waitServed(t)
}

// The listeners serve gated sheds only: to them an isolated shed is
// closed.
func TestIsolatedClosedToTheListeners(t *testing.T) {
	e := newEnv(t)
	e.loadIsolated()
	e.expectResetAt(e.g.Addrs().TLS, nil)
	if d := e.dialLog(); len(d) != 0 {
		t.Fatalf("dialled %v", d)
	}
}

// SetShedStates: exactly one mode; a gated policy is checked as the wire's
// is; ranges must be IPv4; generations are shared with SetState.
func TestSetShedStates(t *testing.T) {
	e := newEnv(t)
	other := ShedIdentity{Name: "bravo", CreatedAt: t0}
	a2, a3, a4, a5 := netip.MustParseAddr("127.0.0.2"), netip.MustParseAddr("127.0.0.3"), netip.MustParseAddr("127.0.0.4"), netip.MustParseAddr("127.0.0.5")
	gated := &policy.Policy{Version: policy.Version, Mode: policy.ModeGated, Sets: []string{"test"}, Allow: []policy.Entry{{Host: "api.example.test", Sets: []int{0}}}}
	e.gen++
	res, err := e.g.SetShedStates(e.gen, map[netip.Addr]ShedSpec{
		loopback: {Identity: alpha, Gated: gated},
		a2:       {Identity: other, Isolated: &IsolatedPolicy{}},
		a3:       {Identity: ShedIdentity{Name: "c", CreatedAt: t0}},
		a4:       {Identity: ShedIdentity{Name: "d", CreatedAt: t0}, Gated: &policy.Policy{Version: policy.Version, Mode: "isolated"}},
		a5:       {Identity: ShedIdentity{Name: "e", CreatedAt: t0}, Isolated: &IsolatedPolicy{AllowCIDRs: []netip.Prefix{netip.MustParsePrefix("2001:db8::/32")}}},
	})
	if err != nil {
		t.Fatal(err)
	}
	want := map[netip.Addr]string{loopback: ShedLoaded, a2: ShedLoaded, a3: ShedRefused, a4: ShedRefused, a5: ShedRefused}
	for a, st := range want {
		if res.Sheds[a].State != st {
			t.Errorf("%s: %+v, want %s", a, res.Sheds[a], st)
		}
	}
	if r := res.Sheds[a4].Reason; !strings.Contains(r, `mode "isolated"`) {
		t.Errorf("a gated policy in isolated mode: %q", r)
	}
	// The typed gated policy is served like a parsed one.
	if _, err := e.tlsConn("api.example.test"); err != nil {
		t.Fatalf("typed gated shed: %v", err)
	}
	if st := e.g.Status(); st[a2].State != ShedLoaded || st[a2].Audit || st[a3].State != ShedRefused {
		t.Errorf("status %+v", st)
	}
	if _, err := e.g.SetShedStates(e.gen, map[netip.Addr]ShedSpec{}); !errors.Is(err, ErrStaleGeneration) {
		t.Fatalf("stale generation: %v", err)
	}
}

// typedDNS is an upstream resolver that answers any record type.
type typedDNS struct {
	mu      sync.Mutex
	answers map[string]map[uint16][]dns.RR // lower-case fqdn -> type -> answer
	rcode   map[string]int
	asked   []string
	addr    string
}

func newTypedDNS(t *testing.T) *typedDNS {
	f := &typedDNS{answers: map[string]map[uint16][]dns.RR{}, rcode: map[string]int{}}
	pc, err := net.ListenPacket("udp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	f.addr = pc.LocalAddr().String()
	srv := &dns.Server{PacketConn: pc, Handler: dns.HandlerFunc(func(w dns.ResponseWriter, req *dns.Msg) {
		resp := new(dns.Msg)
		resp.SetReply(req)
		q := req.Question[0]
		name := strings.ToLower(q.Name)
		f.mu.Lock()
		f.asked = append(f.asked, dns.TypeToString[q.Qtype]+" "+name)
		if rc, ok := f.rcode[name]; ok {
			resp.Rcode = rc
		} else {
			resp.Answer = append(resp.Answer, f.answers[name][q.Qtype]...)
		}
		f.mu.Unlock()
		_ = w.WriteMsg(resp)
	})}
	started := make(chan struct{})
	srv.NotifyStartedFunc = func() { close(started) }
	go func() { _ = srv.ActivateAndServe() }()
	<-started
	t.Cleanup(func() { _ = srv.Shutdown() })
	return f
}

func (f *typedDNS) set(rrs ...string) {
	f.mu.Lock()
	defer f.mu.Unlock()
	for _, s := range rrs {
		rr, err := dns.NewRR(s)
		if err != nil {
			panic(err)
		}
		name := strings.ToLower(rr.Header().Name)
		if f.answers[name] == nil {
			f.answers[name] = map[uint16][]dns.RR{}
		}
		f.answers[name][rr.Header().Rrtype] = append(f.answers[name][rr.Header().Rrtype], rr)
	}
}

func (f *typedDNS) setRcode(name string, rcode int) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.rcode[name] = rcode
}

func (f *typedDNS) queries() []string {
	f.mu.Lock()
	defer f.mu.Unlock()
	return slices.Clone(f.asked)
}

func askGate(t *testing.T, g *Gate, name string, qtype uint16) *dns.Msg {
	t.Helper()
	m := new(dns.Msg)
	m.SetQuestion(dns.Fqdn(name), qtype)
	raw, err := m.Pack()
	if err != nil {
		t.Fatal(err)
	}
	out := g.AnswerDNS(loopback, raw)
	if out == nil {
		t.Fatalf("%s %s: no answer", dns.TypeToString[qtype], name)
	}
	in := new(dns.Msg)
	if err := in.Unpack(out); err != nil {
		t.Fatal(err)
	}
	return in
}

// An isolated shed's DNS at the gateway passes every record type (the
// query rebuilt by the gate); A records the guard refuses are withheld;
// names the rule grammar refuses (a service label) are asked too; zone
// transfers are refused; the shed's own name is answered locally; nothing
// is audited.
func TestIsolatedDNSEveryRecordType(t *testing.T) {
	up := newTypedDNS(t)
	up.set(
		"mix.example.test. 60 IN A 127.0.0.7",
		"mix.example.test. 60 IN A 10.0.0.5",
		"mix.example.test. 60 IN AAAA 2001:db8::7",
		"mix.example.test. 60 IN TXT \"v=spf1 -all\"",
		"mix.example.test. 60 IN MX 10 mail.example.test.",
		"_svc._tcp.example.test. 60 IN SRV 0 0 5432 db.example.test.",
		"mix.example.test. 60 IN HTTPS 1 . alpn=h2",
	)
	e := newEnv(t, func(cfg *Config) { cfg.Upstreams = []string{up.addr} })
	e.loadIsolated()

	if got := aAddrs(askGate(t, e.g, "mix.example.test", dns.TypeA)); !slices.Equal(got, []string{"127.0.0.7"}) {
		t.Errorf("A: %v (the blocked 10.0.0.5 must be withheld)", got)
	}
	for _, c := range []struct {
		name  string
		qtype uint16
	}{
		{"mix.example.test", dns.TypeAAAA},
		{"mix.example.test", dns.TypeTXT},
		{"mix.example.test", dns.TypeMX},
		{"mix.example.test", dns.TypeHTTPS},
		{"_svc._tcp.example.test", dns.TypeSRV},
	} {
		t.Run(dns.TypeToString[c.qtype], func(t *testing.T) {
			in := askGate(t, e.g, c.name, c.qtype)
			if in.Rcode != dns.RcodeSuccess || len(in.Answer) != 1 || in.Answer[0].Header().Rrtype != c.qtype {
				t.Errorf("%s %s: %v", dns.TypeToString[c.qtype], c.name, in)
			}
		})
	}
	if in := askGate(t, e.g, "example.test", dns.TypeAXFR); in.Rcode != dns.RcodeRefused {
		t.Errorf("AXFR: %v", in)
	}
	if got := aAddrs(askGate(t, e.g, "alpha", dns.TypeA)); !slices.Equal(got, []string{"127.0.0.1"}) {
		t.Errorf("own name: %v", got)
	}
	for _, q := range up.queries() {
		if strings.Contains(q, "alpha.") || strings.HasPrefix(q, "AXFR") {
			t.Errorf("asked upstream: %s", q)
		}
	}
	if recs := e.sink.all(); len(recs) != 0 {
		t.Fatalf("an isolated shed's DNS was audited: %s", e.sink.text())
	}

	// TCP port 53 at the gateway (ListenIP) is the same resolver.
	sg := e.viaStack(netip.AddrPortFrom(loopback, 53), false)
	co := &dns.Conn{Conn: sg.client}
	m := new(dns.Msg)
	m.SetQuestion("mix.example.test.", dns.TypeTXT)
	_ = sg.client.SetDeadline(time.Now().Add(3 * time.Second))
	if err := co.WriteMsg(m); err != nil {
		t.Fatal(err)
	}
	if in, err := co.ReadMsg(); err != nil || len(in.Answer) != 1 {
		t.Fatalf("over TCP: %v %v", in, err)
	}
	_ = sg.client.Close()
	sg.waitServed(t)
}

// A query in flight when the isolated shed goes away gets no answer.
func TestIsolatedLookupRevoked(t *testing.T) {
	e := newEnv(t)
	e.loadIsolated()
	release := e.dns.hold(t, "api.example.test")
	m := new(dns.Msg)
	m.SetQuestion("api.example.test.", dns.TypeA)
	raw, _ := m.Pack()
	got := make(chan []byte, 1)
	go func() { got <- e.g.AnswerDNS(loopback, raw) }()
	e.dns.waitQueried(t, "api.example.test")
	e.setState(map[netip.Addr]ShedState{})
	release()
	select {
	case out := <-got:
		if out != nil {
			t.Fatalf("answered after the shed went away")
		}
	case <-time.After(5 * time.Second):
		t.Fatal("the lookup was not cancelled")
	}
}

// The resolver's options (plan 044 V11): with NextUpstreamOnServfail a
// SERVFAIL tries the next upstream; without it (Firecracker) a SERVFAIL is
// the answer, as before.
func TestResolverNextUpstreamOnServfail(t *testing.T) {
	bad := newTypedDNS(t)
	bad.setRcode("api.example.test.", dns.RcodeServerFailure)
	for _, next := range []bool{false, true} {
		t.Run(strconv.FormatBool(next), func(t *testing.T) {
			var good *fakeDNS
			e := newEnv(t, func(cfg *Config) {
				good = newFakeDNS(t)
				good.setA("api.example.test", 300, "127.0.0.1")
				cfg.Upstreams = []string{bad.addr, good.addr}
				cfg.NextUpstreamOnServfail = next
			})
			e.load(entry("api.example.test"))
			m, err := e.query("udp", "api.example.test", dns.TypeA)
			if err != nil {
				t.Fatal(err)
			}
			if next {
				if m.Rcode != dns.RcodeSuccess || len(aAddrs(m)) != 1 {
					t.Fatalf("next upstream: %v", m)
				}
			} else if m.Rcode != dns.RcodeServerFailure || good.count() != 0 {
				t.Fatalf("default: %v (second upstream asked %d times)", m, good.count())
			}
		})
	}
}

// Every upstream failing so is still SERVFAIL; a timeout moves on.
func TestResolverServfailEverywhereAndTimeout(t *testing.T) {
	bad := newTypedDNS(t)
	bad.setRcode("api.example.test.", dns.RcodeServerFailure)
	// A resolver that never answers.
	silent, err := net.ListenPacket("udp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer silent.Close()
	e := newEnv(t, func(cfg *Config) {
		cfg.Upstreams = []string{bad.addr, bad.addr}
		cfg.NextUpstreamOnServfail = true
		cfg.Limits.UpstreamDNSTimeout = 300 * time.Millisecond
	})
	e.load(entry("api.example.test"))
	if m, err := e.query("udp", "api.example.test", dns.TypeA); err != nil || m.Rcode != dns.RcodeServerFailure {
		t.Fatalf("all SERVFAIL: %v %v", m, err)
	}
	if err := e.g.SetUpstreams([]string{silent.LocalAddr().String(), e.dns.addr}); err != nil {
		t.Fatal(err)
	}
	m, err := e.queryWithin("api.example.test", 3*time.Second)
	if err != nil || len(aAddrs(m)) != 1 {
		t.Fatalf("after a timeout: %v %v", m, err)
	}
}

// NoResolvConf: no upstream at all is SERVFAIL, never the host's file;
// SetUpstreams gives some at run time. Without it (Firecracker) an empty
// list reads ResolvConf, as before.
func TestNoResolvConf(t *testing.T) {
	conf := filepath.Join(t.TempDir(), "resolv.conf")
	if err := os.WriteFile(conf, []byte("nameserver 192.0.2.1\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	g, err := New(Config{ListenIP: loopback, ResolvConf: conf})
	if err != nil {
		t.Fatal(err)
	}
	if ups := g.Upstreams(); !slices.Equal(ups, []string{"192.0.2.1:53"}) {
		t.Fatalf("default: %v", ups)
	}
	_ = g.Close()

	e := newEnv(t, func(cfg *Config) {
		cfg.Upstreams = nil
		cfg.ResolvConf = conf
		cfg.NoResolvConf = true
	})
	if ups := e.g.Upstreams(); len(ups) != 0 {
		t.Fatalf("NoResolvConf read the file: %v", ups)
	}
	e.load(entry("api.example.test"))
	if m, err := e.query("udp", "api.example.test", dns.TypeA); err != nil || m.Rcode != dns.RcodeServerFailure {
		t.Fatalf("no upstream: %v %v", m, err)
	}
	e.sink.wait(t, "upstream unreachable", isDecision(ProtoDNS, VerdictDeny, ReasonUpstreamUnreachable))
	if err := e.g.SetUpstreams([]string{"not an address"}); err == nil {
		t.Fatal("a bad upstream accepted")
	}
	if err := e.g.SetUpstreams([]string{e.dns.addr}); err != nil {
		t.Fatal(err)
	}
	if m, err := e.query("udp", "api.example.test", dns.TypeA); err != nil || len(aAddrs(m)) != 1 {
		t.Fatalf("after SetUpstreams: %v %v", m, err)
	}
}

// HostAddrsUncached reads the host's addresses at every check and refuses
// while the read fails; the default keeps its cache and last good set.
func TestGuardUncached(t *testing.T) {
	pub := netip.MustParseAddr("203.0.113.7")
	for _, uncached := range []bool{false, true} {
		t.Run(strconv.FormatBool(uncached), func(t *testing.T) {
			src := &addrSource{}
			cfg := &Config{ListenIP: loopback, HostAddrs: src.read, HostAddrsUncached: uncached}
			g := newGuard(cfg, (&fakeClock{now: t0}).Now)
			for i := 0; i < 3; i++ {
				if why := g.addrRefusal(pub); why != "" {
					t.Fatalf("public address refused: %s", why)
				}
			}
			src.mu.Lock()
			reads := src.reads
			src.err = errors.New("no interfaces")
			src.mu.Unlock()
			if want := map[bool]int{false: 1, true: 3}[uncached]; reads != want {
				t.Fatalf("%d reads, want %d", reads, want)
			}
			why := g.addrRefusal(pub)
			if uncached != (why != "") {
				t.Fatalf("after a failed read: %q", why)
			}
			// A host address added is refused at the next check.
			src.mu.Lock()
			src.err = nil
			src.mu.Unlock()
			src.add(pub)
			if why := g.addrRefusal(pub); uncached != (why != "") {
				t.Fatalf("a new host address: %q", why)
			}
		})
	}
}

// Unreachable beats every exception; an isolated shed's ranges never open
// loopback, "this network", multicast or the gate's own address; and the
// default guard (no extra, no Unreachable) is unchanged.
func TestGuardExceptions(t *testing.T) {
	link := netip.MustParsePrefix("192.168.127.0/24")
	gw := netip.MustParseAddr("192.168.127.1")
	cfg := &Config{ListenIP: gw, HostAddrs: (&addrSource{}).read, Unreachable: []netip.Prefix{link},
		GuardAllow: []netip.Prefix{netip.MustParsePrefix("192.168.0.0/16")}}
	g := newGuard(cfg, (&fakeClock{now: t0}).Now)
	all := []netip.Prefix{netip.MustParsePrefix("0.0.0.0/0")}
	for _, c := range []struct {
		addr  string
		extra []netip.Prefix
		ok    bool
	}{
		{"192.168.127.2", nil, false}, // Unreachable, though GuardAllow covers it
		{"192.168.127.2", all, false}, // and an isolated range
		{"192.168.1.1", nil, true},    // GuardAllow
		{"10.1.2.3", nil, false},      // blocked
		{"10.1.2.3", []netip.Prefix{netip.MustParsePrefix("10.0.0.0/8")}, true},
		{"127.0.0.1", all, false},
		{"0.1.2.3", all, false},
		{"224.0.0.251", all, false},
		{"240.0.0.1", all, false},
		{"203.0.113.9", nil, true},
	} {
		t.Run(fmt.Sprintf("%s with %v", c.addr, c.extra), func(t *testing.T) {
			why := g.addrRefusalWith(netip.MustParseAddr(c.addr), c.extra)
			if (why == "") != c.ok {
				t.Errorf("%s with %v: %q", c.addr, c.extra, why)
			}
			if c.ok != g.policyAllows(netip.MustParseAddr(c.addr), c.extra) {
				t.Errorf("%s with %v: policyAllows disagrees", c.addr, c.extra)
			}
		})
	}
	// The gate's own address, through an isolated range, from a guard
	// with no GuardAllow.
	g2 := newGuard(&Config{ListenIP: netip.MustParseAddr("100.64.0.1"), HostAddrs: (&addrSource{}).read}, (&fakeClock{now: t0}).Now)
	if why := g2.addrRefusalWith(netip.MustParseAddr("100.64.0.1"), all); why == "" {
		t.Error("an isolated range opened the gate's own address")
	}
	if why := g2.addrRefusalWith(netip.MustParseAddr("100.64.0.2"), all); why != "" {
		t.Errorf("an isolated range did not open 100.64.0.2: %s", why)
	}
}

// An Unreachable range the guard could never match (an IPv6 or an
// IPv4-mapped prefix: the guard checks unmapped IPv4 addresses) is refused
// at New; an IPv4 one is taken.
func TestUnreachableMustBeIPv4(t *testing.T) {
	base := Config{ListenIP: loopback, Upstreams: []string{"127.0.0.1:53"}, HostAddrs: (&addrSource{}).read}
	for _, p := range []string{"::ffff:192.168.127.0/120", "fd00::/8"} {
		t.Run(p, func(t *testing.T) {
			cfg := base
			cfg.Unreachable = []netip.Prefix{netip.MustParsePrefix(p)}
			if _, err := New(cfg); err == nil {
				t.Errorf("Unreachable %s was taken", p)
			}
		})
	}
	cfg := base
	cfg.Unreachable = []netip.Prefix{netip.MustParsePrefix("192.168.127.0/24")}
	g, err := New(cfg)
	if err != nil {
		t.Fatal(err)
	}
	if why := g.guard.addrRefusal(netip.MustParseAddr("192.168.127.2")); why == "" {
		t.Error("the IPv4 Unreachable range refused nothing")
	}
}

// The guard's Control hook checks UDP dials as it checks TCP ones, and
// refuses other networks.
func TestGuardControlUDP(t *testing.T) {
	blocked := newGuard(&Config{ListenIP: loopback, HostAddrs: (&addrSource{}).read}, (&fakeClock{now: t0}).Now)
	d := net.Dialer{Control: blocked.control, Timeout: time.Second}
	if _, err := d.Dial("udp4", "10.0.0.1:53"); !IsGuardRefusal(err) {
		t.Fatalf("udp4 to a blocked address: %v", err)
	}
	if err := blocked.controlWith(nil)("ip4", "203.0.113.9:0", nil); !IsGuardRefusal(err) {
		t.Fatalf("ip4: %v", err)
	}
	open := newGuard(&Config{ListenIP: loopback, HostAddrs: (&addrSource{}).read, GuardAllow: []netip.Prefix{netip.MustParsePrefix("127.0.0.0/8")}}, (&fakeClock{now: t0}).Now)
	pc, err := net.ListenPacket("udp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer pc.Close()
	d = net.Dialer{Control: open.control, Timeout: time.Second}
	c, err := d.Dial("udp4", pc.LocalAddr().String())
	if err != nil {
		t.Fatalf("udp4 allowed: %v", err)
	}
	_ = c.Close()
}

// The exported checks: GuardCheck (no shed), CheckDestination and DialFor
// (the shed's exceptions too).
func TestExportedGuard(t *testing.T) {
	udp, err := net.ListenPacket("udp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer udp.Close()
	e := newEnv(t, func(cfg *Config) { cfg.DialContext = nil })
	e.loadIsolated("10.0.0.0/8")
	private := netip.MustParseAddr("10.0.0.5")
	if err := e.g.GuardCheck(private); !IsGuardRefusal(err) {
		t.Fatalf("GuardCheck: %v", err)
	}
	if err := e.g.CheckDestination(loopback, private); err != nil {
		t.Fatalf("CheckDestination with the shed's range: %v", err)
	}
	if err := e.g.CheckDestination(loopback, netip.MustParseAddr("192.168.1.1")); !IsGuardRefusal(err) {
		t.Fatalf("CheckDestination outside it: %v", err)
	}
	if err := e.g.CheckDestination(netip.MustParseAddr("127.0.0.2"), private); err == nil {
		t.Fatal("CheckDestination for an unknown source")
	}
	ap := udp.LocalAddr().(*net.UDPAddr).AddrPort()
	c, err := e.g.DialFor(context.Background(), loopback, "udp4", ap)
	if err != nil {
		t.Fatalf("DialFor udp4: %v", err)
	}
	if _, err := c.Write([]byte("x")); err != nil {
		t.Fatal(err)
	}
	_ = c.Close()
	if _, err := e.g.DialFor(context.Background(), loopback, "udp4", netip.MustParseAddrPort("192.168.1.1:123")); !IsGuardRefusal(err) {
		t.Fatalf("DialFor to a blocked address: %v", err)
	}
	if _, err := e.g.DialFor(context.Background(), loopback, "ip4", ap); err == nil {
		t.Fatal("DialFor ip4")
	}
}

// A closed gate authorises nothing for a shed: CheckDestination and
// DialFor refuse with ErrClosed.
func TestClosedGateRefusesShedAwareCalls(t *testing.T) {
	e := newEnv(t)
	e.loadIsolated()
	public := netip.MustParseAddr("203.0.113.9")
	if err := e.g.CheckDestination(loopback, public); err != nil {
		t.Fatalf("open gate: %v", err)
	}
	e.closeGate()
	if err := e.g.CheckDestination(loopback, public); !errors.Is(err, ErrClosed) {
		t.Fatalf("CheckDestination on a closed gate: %v", err)
	}
	if _, err := e.g.DialFor(context.Background(), loopback, "udp4", netip.AddrPortFrom(public, 53)); !errors.Is(err, ErrClosed) {
		t.Fatalf("DialFor on a closed gate: %v", err)
	}
	if d := e.dialLog(); len(d) != 0 {
		t.Fatalf("dialled %v", d)
	}
}

// The gate closing ends a DialFor in flight, whatever the caller's
// context.
func TestCloseEndsDialFor(t *testing.T) {
	e := newEnv(t)
	e.loadIsolated()
	e.mu.Lock()
	e.dialGate = make(chan struct{})
	e.mu.Unlock()
	errc := make(chan error, 1)
	go func() {
		c, err := e.g.DialFor(context.Background(), loopback, "tcp4", netip.MustParseAddrPort("127.0.0.9:5432"))
		if c != nil {
			_ = c.Close()
		}
		errc <- err
	}()
	for deadline := time.Now().Add(3 * time.Second); len(e.dialLog()) == 0; time.Sleep(5 * time.Millisecond) {
		if time.Now().After(deadline) {
			t.Fatal("never dialled")
		}
	}
	closed := make(chan struct{})
	e.waitServing()
	go func() { _ = e.g.Close(); close(closed) }()
	select {
	case err := <-errc:
		if !errors.Is(err, ErrClosed) {
			t.Fatalf("DialFor during Close: %v", err)
		}
	case <-time.After(3 * time.Second):
		t.Fatal("Close did not end the dial")
	}
	wait(t, "Close", closed)
}

// A state change during DialFor's dial that no longer admits the
// destination wins: the socket is closed, the guard's refusal returned.
func TestDialForChecksAgainAfterTheDial(t *testing.T) {
	e := newEnv(t)
	e.loadIsolated("10.0.0.0/8")
	e.mu.Lock()
	e.dialGate = make(chan struct{})
	e.mu.Unlock()
	type result struct {
		c   net.Conn
		err error
	}
	got := make(chan result, 1)
	go func() {
		c, err := e.g.DialFor(context.Background(), loopback, "tcp4", netip.MustParseAddrPort("10.0.0.5:5432"))
		got <- result{c, err}
	}()
	for deadline := time.Now().Add(3 * time.Second); len(e.dialLog()) == 0; time.Sleep(5 * time.Millisecond) {
		if time.Now().After(deadline) {
			t.Fatal("never dialled")
		}
	}
	e.loadIsolated()
	e.mu.Lock()
	close(e.dialGate)
	e.mu.Unlock()
	r := <-got
	if r.c != nil || !IsGuardRefusal(r.err) {
		t.Fatalf("DialFor after the range was removed: %v %v", r.c, r.err)
	}
}

// pausingHostAddrs makes the guard's next read of the host's addresses
// stop until it is released (the read an isolated answer's filtering
// does).
type pausingHostAddrs struct {
	mu       sync.Mutex
	armed    bool
	paused   chan struct{}
	release  chan struct{}
	released bool
}

func (p *pausingHostAddrs) read() ([]netip.Addr, error) {
	p.mu.Lock()
	armed := p.armed
	p.armed = false
	p.mu.Unlock()
	if armed {
		close(p.paused)
		<-p.release
	}
	return nil, nil
}

func (p *pausingHostAddrs) arm() {
	p.mu.Lock()
	p.armed, p.paused, p.release, p.released = true, make(chan struct{}), make(chan struct{}), false
	p.mu.Unlock()
}

// unpause lets the paused read go on; once per arm (the test's cleanup
// calls it too, so a test that fails early never leaves the read paused).
func (p *pausingHostAddrs) unpause() {
	p.mu.Lock()
	defer p.mu.Unlock()
	if p.release != nil && !p.released {
		p.released = true
		close(p.release)
	}
}

// A state applied while an isolated answer is filtered is the one the
// answer follows: a range removed is filtered for again, the shed removed
// gets no answer.
func TestIsolatedAnswerFollowsAStateAppliedWhileFiltering(t *testing.T) {
	for _, change := range []string{"range removed", "shed removed"} {
		t.Run(change, func(t *testing.T) {
			up := newTypedDNS(t)
			up.set("priv.example.test. 60 IN A 10.0.0.5")
			hosts := &pausingHostAddrs{}
			e := newEnv(t, func(cfg *Config) {
				cfg.Upstreams = []string{up.addr}
				cfg.HostAddrs = hosts.read
				cfg.HostAddrsUncached = true
			})
			e.loadIsolated("10.0.0.0/8")
			if got := aAddrs(askGate(t, e.g, "priv.example.test", dns.TypeA)); !slices.Equal(got, []string{"10.0.0.5"}) {
				t.Fatalf("with the range: %v", got)
			}
			hosts.arm()
			t.Cleanup(hosts.unpause)
			m := new(dns.Msg)
			m.SetQuestion("priv.example.test.", dns.TypeA)
			raw, _ := m.Pack()
			out := make(chan []byte, 1)
			go func() { out <- e.g.AnswerDNS(loopback, raw) }()
			wait(t, "the filter's host read", hosts.paused)
			if change == "range removed" {
				e.loadIsolated()
			} else {
				e.setState(map[netip.Addr]ShedState{})
			}
			hosts.unpause()
			var answer []byte
			select {
			case answer = <-out:
			case <-time.After(5 * time.Second):
				t.Fatal("no return")
			}
			if change == "shed removed" {
				if answer != nil {
					t.Fatal("answered for a shed that is gone")
				}
				return
			}
			in := new(dns.Msg)
			if err := in.Unpack(answer); err != nil {
				t.Fatal(err)
			}
			if got := aAddrs(in); len(got) != 0 || in.Rcode != dns.RcodeSuccess {
				t.Fatalf("answer under the old range: %v", in)
			}
			if n := len(in.Extra); n > 1 {
				t.Fatalf("%d records in the additional section", n)
			}
		})
	}
}

// With NextUpstreamOnServfail a lookup's budget covers every upstream:
// two that never answer, then one that does, is an answer, for an isolated
// shed and a gated one. Without it (Firecracker) the budget is as before.
func TestLookupBudgetReachesTheLastUpstream(t *testing.T) {
	var silent []string
	for range 2 {
		pc, err := net.ListenPacket("udp4", "127.0.0.1:0")
		if err != nil {
			t.Fatal(err)
		}
		defer pc.Close()
		silent = append(silent, pc.LocalAddr().String())
	}
	up := newTypedDNS(t)
	up.set("api.example.test. 60 IN A 127.0.0.1")
	const timeout = 300 * time.Millisecond
	e := newEnv(t, func(cfg *Config) {
		cfg.Upstreams = append(slices.Clone(silent), up.addr)
		cfg.NextUpstreamOnServfail = true
		cfg.Limits.UpstreamDNSTimeout = timeout
	})
	if b := e.g.lookupBudget(e.g.Upstreams()); b != 6*timeout {
		t.Fatalf("budget %v for three upstreams", b)
	}
	e.loadIsolated()
	if got := aAddrs(askGate(t, e.g, "api.example.test", dns.TypeA)); !slices.Equal(got, []string{"127.0.0.1"}) {
		t.Fatalf("isolated: %v", got)
	}
	e.load(entry("api.example.test"))
	m, err := e.queryWithin("api.example.test", 5*time.Second)
	if err != nil || len(aAddrs(m)) != 1 {
		t.Fatalf("gated: %v %v", m, err)
	}
	var many []string
	for i := range maxUpstreams + 1 {
		many = append(many, fmt.Sprintf("192.0.2.%d:53", i+1))
	}
	if err := e.g.SetUpstreams(many[:maxUpstreams]); err != nil {
		t.Fatalf("%d upstreams: %v", maxUpstreams, err)
	}
	if err := e.g.SetUpstreams(many); err == nil {
		t.Fatal("more upstreams than the budget covers")
	}

	def := newEnv(t, func(cfg *Config) {
		cfg.Upstreams = append(slices.Clone(silent), up.addr)
		cfg.Limits.UpstreamDNSTimeout = timeout
	})
	if b := def.g.lookupBudget(def.g.Upstreams()); b != 2*timeout {
		t.Fatalf("default budget %v", b)
	}
}

// A lookup asks the list its budget was computed from: a SetUpstreams
// between the two (a resolver change on VZ) neither stretches a
// one-upstream budget over a longer list nor sends the lookup to upstreams
// it was not budgeted for.
func TestLookupAsksTheListItWasBudgetedFor(t *testing.T) {
	var silent []string
	var silentConns []net.PacketConn
	for range 2 {
		pc, err := net.ListenPacket("udp4", "127.0.0.1:0")
		if err != nil {
			t.Fatal(err)
		}
		defer pc.Close()
		silent = append(silent, pc.LocalAddr().String())
		silentConns = append(silentConns, pc)
	}
	up := newTypedDNS(t)
	up.set("api.example.test. 60 IN A 127.0.0.1")
	const timeout = 300 * time.Millisecond
	e := newEnv(t, func(cfg *Config) {
		cfg.Upstreams = []string{up.addr}
		cfg.NextUpstreamOnServfail = true
		cfg.Limits.UpstreamDNSTimeout = timeout
	})
	ups := e.g.res.current()
	budget := e.g.lookupBudget(ups)
	if budget != 2*timeout {
		t.Fatalf("budget %v for one upstream", budget)
	}
	// The resolvers change after the budget: two silent ones first.
	if err := e.g.SetUpstreams(append(slices.Clone(silent), up.addr)); err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), budget)
	defer cancel()
	res, err := e.g.res.lookupA(ctx, ups, "api.example.test")
	if err != nil || len(res.addrs) != 1 {
		t.Fatalf("lookup over the budgeted list: %+v %v", res, err)
	}
	for _, pc := range silentConns {
		_ = pc.SetReadDeadline(time.Now().Add(50 * time.Millisecond))
		if _, _, err := pc.ReadFrom(make([]byte, 512)); err == nil {
			t.Fatalf("%s, not in the budgeted list, was asked", pc.LocalAddr())
		}
	}
}

// stallingUpstream answers each UDP query late and truncated, and over TCP
// on the same port accepts and never answers. Its address is returned.
func stallingUpstream(t *testing.T, delay time.Duration) string {
	t.Helper()
	var (
		pc  net.PacketConn
		ln  net.Listener
		err error
	)
	for range 20 { // the TCP port must be the UDP one's
		if pc, err = net.ListenPacket("udp4", "127.0.0.1:0"); err != nil {
			t.Fatal(err)
		}
		if ln, err = net.Listen("tcp4", pc.LocalAddr().String()); err == nil {
			break
		}
		_ = pc.Close()
	}
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = pc.Close(); _ = ln.Close() })
	go func() {
		buf := make([]byte, 2048)
		for {
			n, from, err := pc.ReadFrom(buf)
			if err != nil {
				return
			}
			req := new(dns.Msg)
			if req.Unpack(buf[:n]) != nil {
				continue
			}
			go func() {
				time.Sleep(delay)
				resp := new(dns.Msg)
				resp.SetReply(req)
				resp.Truncated = true
				if b, err := resp.Pack(); err == nil {
					_, _ = pc.WriteTo(b, from)
				}
			}()
		}
	}()
	var mu sync.Mutex
	var held []net.Conn
	t.Cleanup(func() {
		mu.Lock()
		defer mu.Unlock()
		for _, c := range held {
			_ = c.Close()
		}
	})
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			mu.Lock()
			held = append(held, c)
			mu.Unlock()
		}
	}()
	return pc.LocalAddr().String()
}

// With NextUpstreamOnServfail each transport attempt is one deadline: an
// upstream that answers UDP late and truncated, connects slowly over TCP
// and then stalls costs at most twice the timeout, so a fourth upstream
// that works is reached within the lookup's budget. Each stalling
// upstream must have been asked over TCP: a UDP answer that overran its
// deadline (a slow runner) would skip the TCP attempt and prove nothing.
func TestEachUpstreamAttemptIsOneDeadline(t *testing.T) {
	const timeout = 500 * time.Millisecond
	slow := 90 * timeout / 100
	bad := map[string]bool{}
	var ups []string
	for range 3 {
		a := stallingUpstream(t, slow)
		bad[a] = true
		ups = append(ups, a)
	}
	good := newTypedDNS(t)
	good.set("api.example.test. 60 IN A 127.0.0.1")
	e := newEnv(t, func(cfg *Config) {
		cfg.Upstreams = append(ups, good.addr)
		cfg.NextUpstreamOnServfail = true
		cfg.Limits.UpstreamDNSTimeout = timeout
	})
	// A slow TCP connect to the stalling upstreams.
	var tcpMu sync.Mutex
	tcpAsked := map[string]bool{}
	e.g.res.dialControl = func(network, address string, _ syscall.RawConn) error {
		if strings.HasPrefix(network, "tcp") && bad[address] {
			tcpMu.Lock()
			tcpAsked[address] = true
			tcpMu.Unlock()
			time.Sleep(slow)
		}
		return nil
	}
	e.loadIsolated()
	start := time.Now()
	got := aAddrs(askGate(t, e.g, "api.example.test", dns.TypeA))
	if !slices.Equal(got, []string{"127.0.0.1"}) {
		t.Fatalf("answer %v after %v: the fourth upstream was not reached", got, time.Since(start))
	}
	if el, b := time.Since(start), e.g.lookupBudget(e.g.Upstreams()); el > b {
		t.Fatalf("took %v, budget %v", el, b)
	}
	if q := good.queries(); len(q) != 1 {
		t.Fatalf("the fourth upstream was asked %v", q)
	}
	tcpMu.Lock()
	defer tcpMu.Unlock()
	for _, a := range ups {
		if !tcpAsked[a] {
			t.Errorf("stalling upstream %s was never asked over TCP (its UDP answer overran the deadline)", a)
		}
	}
}

// CheckDestination follows a state applied while it read the host's
// addresses: an exception removed meanwhile refuses the destination.
func TestCheckDestinationFollowsAStateAppliedDuringItsHostRead(t *testing.T) {
	hosts := &pausingHostAddrs{}
	e := newEnv(t, func(cfg *Config) {
		cfg.HostAddrs = hosts.read
		cfg.HostAddrsUncached = true
	})
	e.loadIsolated("10.0.0.0/8")
	dst := netip.MustParseAddr("10.0.0.5")
	if err := e.g.CheckDestination(loopback, dst); err != nil {
		t.Fatalf("with the range: %v", err)
	}
	hosts.arm()
	t.Cleanup(hosts.unpause)
	errc := make(chan error, 1)
	go func() { errc <- e.g.CheckDestination(loopback, dst) }()
	wait(t, "the check's host read", hosts.paused)
	e.loadIsolated()
	hosts.unpause()
	select {
	case err := <-errc:
		if !IsGuardRefusal(err) {
			t.Fatalf("CheckDestination after the range was removed: %v", err)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("no return")
	}
}

// A DialFor whose caller gave up during the dial returns no socket, even
// when the dial itself completed.
func TestDialForCallerCancelledDuringTheDial(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	var dialled net.Conn
	e := newEnv(t, func(cfg *Config) {
		cfg.DialContext = func(context.Context, string, string) (net.Conn, error) {
			// The caller gives up; this dial completes regardless.
			cancel()
			c, err := net.Dial("udp4", "127.0.0.1:9")
			dialled = c
			return c, err
		}
	})
	e.loadIsolated()
	c, err := e.g.DialFor(ctx, loopback, "udp4", netip.MustParseAddrPort("127.0.0.9:53"))
	if c != nil {
		_ = c.Close()
		t.Fatal("a socket was returned to a caller that gave up")
	}
	if !errors.Is(err, context.Canceled) {
		t.Fatalf("DialFor: %v", err)
	}
	if dialled == nil {
		t.Fatal("the dial never ran")
	}
	if _, werr := dialled.Write([]byte("x")); !errors.Is(werr, net.ErrClosed) {
		t.Fatalf("the dialled socket is still open: write = %v", werr)
	}
}

// A Connect whose caller gave up during the dial refuses and closes the
// upstream it dialled.
func TestConnectCallerCancelledDuringTheDial(t *testing.T) {
	e := newEnv(t)
	e.loadIsolated()
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	e.g.hooks.dialled = func(*Reservation) { cancel() }
	r, err := e.g.Admit(loopback, netip.MustParseAddrPort("127.0.0.9:5432"))
	if err != nil {
		t.Fatal(err)
	}
	if err := r.Connect(ctx); !errors.Is(err, ErrRefused) {
		t.Fatalf("Connect for a caller that gave up: %v", err)
	}
	upstreamClosed(t, r)
	waitDone(t, r)
}

// A resolver list with a port out of range is refused, and the list in
// use stays.
func TestSetUpstreamsRefusesAPortOutOfRange(t *testing.T) {
	e := newEnv(t, func(cfg *Config) { cfg.Upstreams = []string{"192.0.2.1:53"} })
	for _, bad := range []string{"192.0.2.2:65536", "192.0.2.2:0", "192.0.2.2:dns"} {
		t.Run(bad, func(t *testing.T) {
			if err := e.g.SetUpstreams([]string{"192.0.2.3:53", bad}); err == nil {
				t.Fatal("taken")
			}
			if got := e.g.Upstreams(); !slices.Equal(got, []string{"192.0.2.1:53"}) {
				t.Fatalf("upstreams now %v", got)
			}
		})
	}
}
