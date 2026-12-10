package gate

import (
	"context"
	"encoding/json"
	"fmt"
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

// A reply whose question names another class than the query's is no
// answer (plan 044 review #53): the shed gets SERVFAIL on every path to the
// gate's resolver: a gated shed at the gate's own DNS port (Firecracker,
// UDP and TCP) or through the VZ stack's front end (AnswerDNS), and an
// isolated shed (VZ). A reply in the query's class is still answered.
func TestDNSRefusesAReplyInAnotherClass(t *testing.T) {
	viaPort := func(network string) func(*env, string) *dns.Msg {
		return func(e *env, name string) *dns.Msg {
			e.t.Helper()
			m, err := e.query(network, name, dns.TypeA)
			if err != nil {
				e.t.Fatalf("query %s: %v", name, err)
			}
			return m
		}
	}
	viaFrontEnd := func(e *env, name string) *dns.Msg { return askGate(e.t, e.g, name, dns.TypeA) }
	paths := []struct {
		name     string
		isolated bool
		ask      func(*env, string) *dns.Msg
	}{
		{"gated, DNS port, udp", false, viaPort("udp")},
		{"gated, DNS port, tcp", false, viaPort("tcp")},
		{"gated, AnswerDNS", false, viaFrontEnd},
		{"isolated, AnswerDNS", true, viaFrontEnd},
	}
	for _, p := range paths {
		for _, class := range []uint16{dns.ClassCHAOS, dns.ClassHESIOD, dns.ClassANY} {
			t.Run(p.name+"/"+dns.ClassToString[class], func(t *testing.T) {
				e := newEnv(t)
				e.dns.setA("odd.example.test", 300, "127.0.0.1")
				e.dns.mu.Lock()
				e.dns.qclass["odd.example.test."] = class
				e.dns.mu.Unlock()
				if p.isolated {
					e.loadIsolated()
				} else {
					e.load(entry("api.example.test"), entry("odd.example.test"))
				}
				m := p.ask(e, "odd.example.test")
				if m.Rcode != dns.RcodeServerFailure || len(m.Answer) != 0 {
					t.Fatalf("a reply in class %s: rcode %s, answer %v; want SERVFAIL and none", dns.ClassToString[class], dns.RcodeToString[m.Rcode], m.Answer)
				}
				if !p.isolated {
					e.sink.wait(t, "upstream unreachable", isDecision(ProtoDNS, VerdictDeny, ReasonUpstreamUnreachable))
				}
				m = p.ask(e, "api.example.test")
				if m.Rcode != dns.RcodeSuccess || !slices.Equal(aAddrs(m), []string{"127.0.0.1"}) {
					t.Fatalf("a reply in the query's class: rcode %s, answer %v", dns.RcodeToString[m.Rcode], m.Answer)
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

// A shed's own name (its guest's hostname, live finding 6) is answered with
// its own address, with no audit line and nothing asked upstream; another
// shed's name is any other name, and never gets that shed's address.
func TestDNSAnswersTheShedsOwnName(t *testing.T) {
	other := netip.MustParseAddr("127.0.0.9")
	beta := ShedIdentity{Name: "beta", CreatedAt: t0}
	for _, audit := range []bool{false, true} {
		for _, network := range []string{"udp", "tcp"} {
			t.Run(fmt.Sprintf("%s audit=%v", network, audit), func(t *testing.T) {
				e := newEnv(t)
				e.setState(map[netip.Addr]ShedState{
					loopback: {Identity: alpha, Policy: polJSON(t, audit, entry("api.example.test"))},
					other:    {Identity: beta, Policy: polJSON(t, audit, entry("api.example.test"))},
				})
				for _, qname := range []string{"alpha", "Alpha"} {
					m, err := e.query(network, qname, dns.TypeA)
					if err != nil {
						t.Fatal(err)
					}
					if m.Rcode != dns.RcodeSuccess || !slices.Equal(aAddrs(m), []string{loopback.String()}) || m.Answer[0].Header().Name != dns.Fqdn(qname) {
						t.Fatalf("%s A: %v", qname, m)
					}
				}
				for _, qt := range []uint16{dns.TypeAAAA, dns.TypeHTTPS, dns.TypeMX} {
					m, err := e.query(network, "alpha", qt)
					if err != nil {
						t.Fatal(err)
					}
					if m.Rcode != dns.RcodeSuccess || len(m.Answer) != 0 {
						t.Fatalf("%s: %v", dns.TypeToString[qt], m)
					}
				}
				// Shed beta's name, asked by alpha: not beta's address.
				m, err := e.query(network, "beta", dns.TypeA)
				if err != nil {
					t.Fatal(err)
				}
				if slices.Contains(aAddrs(m), other.String()) {
					t.Fatalf("alpha learned beta's address: %v", m)
				}
				if !audit && m.Rcode != dns.RcodeRefused {
					t.Fatalf("beta's name from alpha: %s, want REFUSED", dns.RcodeToString[m.Rcode])
				}
				e.sink.wait(t, "beta's name decided", func(r Record) bool { return r.Protocol == ProtoDNS && r.Host == "beta" })
				for _, r := range e.sink.all() {
					if r.Host == "alpha" {
						t.Errorf("an audit line for the shed's own name: %+v", r)
					}
				}
				if e.dns.queried("alpha.") || e.dns.queried("alpha") {
					t.Error("the shed's own name was asked upstream")
				}
			})
		}
	}
}

// The own-name answer holds only while the shed's current policy is loaded:
// a query that passed the first lookup, then met a SetState that refused the
// same incarnation's policy, or a closed gate, gets no answer at all (B7
// review 15).
func TestDNSOwnNameNotAnsweredAfterThePolicyIsRefused(t *testing.T) {
	e := newEnv(t)
	e.setState(map[netip.Addr]ShedState{loopback: {Identity: alpha, Policy: polJSON(t, false, entry("api.example.test"))}})
	e.g.mu.Lock()
	before := e.g.sheds[loopback]
	e.g.mu.Unlock()
	if before == nil || before.pol == nil {
		t.Fatal("alpha not loaded")
	}
	req := new(dns.Msg)
	req.SetQuestion("alpha.", dns.TypeA)
	msg, err := req.Pack()
	if err != nil {
		t.Fatal(err)
	}
	if out := e.g.answer(context.Background(), before, loopback, msg, true); out == nil {
		t.Fatal("no answer while the policy is loaded")
	}
	// The same incarnation, its policy now refused.
	res := e.setState(map[netip.Addr]ShedState{loopback: {Identity: alpha, Policy: json.RawMessage(`{"version":99}`)}})
	if res.Sheds[loopback].State != ShedRefused {
		t.Fatalf("state %+v, want refused", res.Sheds[loopback])
	}
	if out := e.g.answer(context.Background(), before, loopback, msg, true); out != nil {
		m := new(dns.Msg)
		_ = m.Unpack(out)
		t.Fatalf("answered after the policy was refused: %v", m)
	}
	if e.g.ownName(before, loopback, "alpha") {
		t.Error("ownName holds for a refused policy")
	}
}
