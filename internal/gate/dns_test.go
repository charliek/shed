package gate

import (
	"net"
	"net/netip"
	"slices"
	"testing"
	"time"

	"github.com/miekg/dns"
)

func TestDNSAnswers(t *testing.T) {
	cases := []struct {
		name  string
		qname string
		qtype uint16
		rcode int
		addrs []string
	}{
		{"allowed A", "api.example.test", dns.TypeA, dns.RcodeSuccess, []string{"127.0.0.1"}},
		{"allowed by wildcard", "a.b.cdn.example.test", dns.TypeA, dns.RcodeSuccess, []string{"127.0.0.1"}},
		{"case kept from the question", "API.Example.Test", dns.TypeA, dns.RcodeSuccess, []string{"127.0.0.1"}},
		{"name not in rules", "other.example.test", dns.TypeA, dns.RcodeRefused, nil},
		{"wildcard apex not in rules", "cdn.example.test", dns.TypeA, dns.RcodeRefused, nil},
		{"AAAA answered empty", "api.example.test", dns.TypeAAAA, dns.RcodeSuccess, nil},
		{"HTTPS withheld", "api.example.test", dns.TypeHTTPS, dns.RcodeSuccess, nil},
		{"SVCB withheld", "api.example.test", dns.TypeSVCB, dns.RcodeSuccess, nil},
		{"AAAA of a refused name", "other.example.test", dns.TypeAAAA, dns.RcodeRefused, nil},
		{"upstream NXDOMAIN", "gone.example.test", dns.TypeA, dns.RcodeNameError, nil},
		{"address literal", "127.0.0.1", dns.TypeA, dns.RcodeRefused, nil},
	}
	for _, network := range []string{"udp", "tcp"} {
		for _, c := range cases {
			t.Run(network+"/"+c.name, func(t *testing.T) {
				e := newEnv(t)
				e.dns.setA("a.b.cdn.example.test", 300, "127.0.0.1")
				e.dns.mu.Lock()
				e.dns.rcode["gone.example.test."] = dns.RcodeNameError
				e.dns.mu.Unlock()
				e.load(entry("api.example.test"), entry("*.cdn.example.test"), entry("gone.example.test"))
				m, err := e.query(network, c.qname, c.qtype)
				if err != nil {
					t.Fatalf("query: %v", err)
				}
				if m.Rcode != c.rcode {
					t.Fatalf("rcode %s, want %s", dns.RcodeToString[m.Rcode], dns.RcodeToString[c.rcode])
				}
				if got := aAddrs(m); !slices.Equal(got, c.addrs) {
					t.Fatalf("addresses %v, want %v", got, c.addrs)
				}
				if len(m.Answer) != len(c.addrs) {
					t.Fatalf("answer %v", m.Answer)
				}
				for _, rr := range m.Answer {
					if rr.Header().Name != dns.Fqdn(c.qname) {
						t.Fatalf("answer owner %q, want the asked name", rr.Header().Name)
					}
				}
			})
		}
	}
}

func TestDNSFiltersAnswers(t *testing.T) {
	cname := func(owner, target string) dns.RR {
		return &dns.CNAME{Hdr: dns.RR_Header{Name: owner, Rrtype: dns.TypeCNAME, Class: dns.ClassINET, Ttl: 300}, Target: target}
	}
	a := func(owner, addr string) dns.RR {
		return &dns.A{Hdr: dns.RR_Header{Name: owner, Rrtype: dns.TypeA, Class: dns.ClassINET, Ttl: 300}, A: net.ParseIP(addr)}
	}
	cases := []struct {
		name    string
		answer  []dns.RR
		want    []string
		verdict string
		reason  string
	}{
		{"public and private mixed", []dns.RR{
			a("q.example.test.", "127.0.0.1"), a("q.example.test.", "10.1.2.3"),
			a("q.example.test.", "192.168.1.1"), a("q.example.test.", "169.254.169.254"),
		}, []string{"127.0.0.1"}, VerdictAllow, ReasonInRules},
		{"only private", []dns.RR{a("q.example.test.", "10.1.2.3")}, nil, VerdictDeny, ReasonBlockedAddress},
		{"record outside the alias chain", []dns.RR{
			cname("q.example.test.", "edge.provider.example.test."),
			a("edge.provider.example.test.", "127.0.0.1"),
			a("unrelated.example.test.", "127.0.0.5"),
		}, []string{"127.0.0.1"}, VerdictAllow, ReasonInRules},
		{"record for another name only", []dns.RR{a("unrelated.example.test.", "127.0.0.5")}, nil, VerdictAllow, ReasonInRules},
		{"alias loop", []dns.RR{
			cname("q.example.test.", "loop.example.test."), cname("loop.example.test.", "q.example.test."),
		}, nil, VerdictAllow, ReasonInRules},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			e := newEnv(t)
			e.dns.set("q.example.test", c.answer...)
			e.load(entry("q.example.test"))
			m, err := e.query("udp", "q.example.test", dns.TypeA)
			if err != nil {
				t.Fatal(err)
			}
			if m.Rcode != dns.RcodeSuccess {
				t.Fatalf("rcode %s", dns.RcodeToString[m.Rcode])
			}
			if got := aAddrs(m); !slices.Equal(got, c.want) {
				t.Fatalf("addresses %v, want %v", got, c.want)
			}
			for _, rr := range m.Answer {
				if _, ok := rr.(*dns.A); !ok || rr.Header().Name != "q.example.test." {
					t.Fatalf("answer not flattened onto the asked name: %v", rr)
				}
			}
			e.sink.wait(t, c.reason, isDecision(ProtoDNS, c.verdict, c.reason))
		})
	}
}

func TestDNSHostAddressRemoved(t *testing.T) {
	e := newEnv(t)
	e.addHostAddr(netip.MustParseAddr("127.0.0.7"))
	e.dns.setA("q.example.test", 300, "127.0.0.7", "127.0.0.1")
	e.load(entry("q.example.test"))
	m, err := e.query("udp", "q.example.test", dns.TypeA)
	if err != nil {
		t.Fatal(err)
	}
	if got := aAddrs(m); !slices.Equal(got, []string{"127.0.0.1"}) {
		t.Fatalf("addresses %v", got)
	}
}

func TestDNSRebinding(t *testing.T) {
	e := newEnv(t)
	e.dns.setA("rebind.example.test", 1, "127.0.0.1")
	e.load(entry("rebind.example.test"))
	m, err := e.query("udp", "rebind.example.test", dns.TypeA)
	if err != nil || len(aAddrs(m)) != 1 {
		t.Fatalf("first answer %v %v", m, err)
	}
	if _, err := e.tlsConn("rebind.example.test"); err != nil {
		t.Fatalf("first connection: %v", err)
	}
	// The name now points at a private address.
	e.dns.setA("rebind.example.test", 1, "10.0.0.9")
	m, err = e.query("udp", "rebind.example.test", dns.TypeA)
	if err != nil {
		t.Fatal(err)
	}
	if got := aAddrs(m); len(got) != 0 || m.Rcode != dns.RcodeSuccess {
		t.Fatalf("rebound answer %v (%s)", got, dns.RcodeToString[m.Rcode])
	}
	raw := e.connect(e.g.Addrs().TLS)
	if _, err := raw.Write(clientHello(t, "rebind.example.test")); err != nil {
		t.Fatal(err)
	}
	expectReset(t, raw)
	r := e.sink.wait(t, "blocked", isDecision(ProtoTLS, VerdictDeny, ReasonBlockedAddress))
	if r.Address != "10.0.0.9:443" {
		t.Fatalf("decision %+v", r)
	}
	if d := e.dialLog(); len(d) != 1 {
		t.Fatalf("dialled %v", d)
	}
}

func TestDNSRateLimit(t *testing.T) {
	e := newEnv(t, func(cfg *Config) {
		cfg.Limits.DNSQueriesPerSecond = 1
		cfg.Limits.DNSBurst = 3
	})
	e.load(entry("api.example.test"))
	for i := 0; i < 3; i++ {
		if _, err := e.query("udp", "api.example.test", dns.TypeA); err != nil {
			t.Fatalf("query %d: %v", i, err)
		}
	}
	if _, err := e.query("udp", "api.example.test", dns.TypeA); err == nil {
		t.Fatalf("query over the limit answered")
	}
	e.sink.wait(t, "rate limited", isDecision(ProtoDNS, VerdictDeny, ReasonRateLimited))
	e.clock.Advance(2 * time.Second)
	if _, err := e.query("udp", "api.example.test", dns.TypeA); err != nil {
		t.Fatalf("after the bucket refilled: %v", err)
	}
}

func TestDNSOwnQueriesNotGuarded(t *testing.T) {
	// Without the loopback exception the guard refuses 127.0.0.1, yet the
	// gate still reaches its upstream resolver there (as it reaches
	// 127.0.0.53 on a systemd-resolved host); only the answer is filtered.
	e := newEnv(t, func(cfg *Config) { cfg.GuardAllow = nil })
	e.load(entry("api.example.test"))
	m, err := e.query("udp", "api.example.test", dns.TypeA)
	if err != nil {
		t.Fatalf("query: %v", err)
	}
	if !e.dns.queried("api.example.test") {
		t.Fatalf("upstream never asked")
	}
	if len(m.Answer) != 0 {
		t.Fatalf("a loopback answer was passed on: %v", m.Answer)
	}
}
