package gate

import (
	"encoding/json"
	"io"
	"net/http"
	"net/netip"
	"strings"
	"testing"
	"time"

	"github.com/miekg/dns"

	"github.com/charliek/shed/internal/gate/policy"
)

// Which rule sets an audit line names (plan 048a F8): an allow line whose
// verdict an entry decided names the sets of every entry that allowed it,
// in the policy's order, each once; a refusal, a would_deny and a close
// line name none.

// ruleSetNames are the sets of the policies below.
var ruleSetNames = []string{"alpha", "beta", "gamma"}

// setsPolicy is a gated policy of sets whose entries carry their own sets.
func setsPolicy(t *testing.T, audit bool, sets []string, entries ...policy.Entry) json.RawMessage {
	t.Helper()
	p := policy.Policy{Version: policy.Version, Mode: policy.ModeGated, Audit: audit, Sets: sets, Allow: entries}
	if err := p.Validate(); err != nil {
		t.Fatal(err)
	}
	b, err := json.Marshal(p)
	if err != nil {
		t.Fatal(err)
	}
	return b
}

// loadSets applies alpha at loopback with a setsPolicy of ruleSetNames.
func (e *env) loadSets(audit bool, entries ...policy.Entry) {
	e.t.Helper()
	if r := e.setState(map[netip.Addr]ShedState{loopback: {Identity: alpha, Policy: setsPolicy(e.t, audit, ruleSetNames, entries...)}}).Sheds[loopback]; r.State != ShedLoaded {
		e.t.Fatalf("load: %+v", r)
	}
}

func inSets(e policy.Entry, sets ...int) policy.Entry {
	e.Sets = sets
	return e
}

// expectNoRuleSet fails when any line but an allow line names a set.
func expectNoRuleSet(t *testing.T, recs []Record) {
	t.Helper()
	for _, r := range recs {
		if r.RuleSet != "" && (r.Event != EventDecision || r.Verdict != VerdictAllow || r.Reason != ReasonInRules) {
			t.Errorf("a line that is not an allow decision names sets: %+v", r)
		}
	}
}

func TestRuleSetTLS(t *testing.T) {
	e := newEnv(t)
	// One entry in two sets: both named.
	e.loadSets(false, inSets(entry("api.example.test"), 0, 2), inSets(entry("alt.example.test"), 1))
	c, err := e.tlsConn("api.example.test")
	if err != nil {
		t.Fatal(err)
	}
	if got := tlsGet(t, c, "api.example.test"); got != "ok api.example.test" {
		t.Fatalf("body %q", got)
	}
	_ = c.Close()
	r := e.sink.wait(t, "allow", isDecision(ProtoTLS, VerdictAllow, ReasonInRules))
	if r.RuleSet != "alpha,gamma" {
		t.Fatalf("allow line %+v", r)
	}
	cl := e.sink.wait(t, "close", func(r Record) bool { return r.Event == EventClose && r.Protocol == ProtoTLS })
	if cl.RuleSet != "" {
		t.Fatalf("close line %+v", cl)
	}
	// A name outside the rules: refused, no set.
	if c, err := e.tlsConn("other.example.test"); err == nil {
		_ = c.Close()
		t.Fatal("other.example.test was carried")
	}
	e.sink.wait(t, "refused", isDecision(ProtoTLS, VerdictDeny, ReasonNotInRules))
	expectNoRuleSet(t, e.sink.all())
}

func TestRuleSetHTTP(t *testing.T) {
	e := newEnv(t)
	// Overlapping entries from two sets: both named for the host both
	// cover, the wildcard's alone for another.
	e.loadSets(false, inSets(entry("api.example.test"), 0), inSets(entry("*.example.test"), 1))
	for host, want := range map[string]string{"api.example.test": "alpha,beta", "alt.example.test": "beta"} {
		_, send, _ := e.httpConn()
		resp := send("GET / HTTP/1.1\r\nHost: " + host + "\r\n\r\n")
		if resp.StatusCode != 200 {
			t.Fatalf("%s: status %d", host, resp.StatusCode)
		}
		_ = body(t, resp)
		r := e.sink.wait(t, "allow "+host, func(r Record) bool {
			return isDecision(ProtoHTTP, VerdictAllow, ReasonInRules)(r) && r.Host == host
		})
		if r.RuleSet != want {
			t.Errorf("%s: %+v, want sets %q", host, r, want)
		}
	}
	// Outside the rules: refused, no set.
	_, send, _ := e.httpConn()
	resp := send("GET / HTTP/1.1\r\nHost: other.test\r\n\r\n")
	_ = body(t, resp)
	e.sink.wait(t, "refused", isDecision(ProtoHTTP, VerdictDeny, ReasonNotInRules))
	expectNoRuleSet(t, e.sink.all())
}

func TestRuleSetTCP(t *testing.T) {
	e := newEnv(t)
	// Two exact-host entries name the port; a third set's web rule for the
	// name does not (PortRule's rule).
	e.loadSets(false,
		inSets(entry("db.example.test", 5432), 0),
		inSets(entry("db.example.test", 5432, 6543), 2),
		inSets(entry("db.example.test"), 1))
	e.setOrigDst(e.resolvedDB())
	conn := e.connect(e.g.Addrs().TCP)
	if _, err := io.WriteString(conn, "ping"); err != nil {
		t.Fatal(err)
	}
	buf := make([]byte, 4)
	_ = conn.SetReadDeadline(time.Now().Add(3 * time.Second))
	if _, err := io.ReadFull(conn, buf); err != nil {
		t.Fatalf("echo: %v", err)
	}
	_ = conn.Close()
	r := e.sink.wait(t, "allow", isDecision(ProtoTCP, VerdictAllow, ReasonInRules))
	if r.RuleSet != "alpha,gamma" {
		t.Fatalf("allow line %+v", r)
	}
	e.sink.wait(t, "close", func(r Record) bool { return r.Event == EventClose && r.Protocol == ProtoTCP })
	// A port no entry names: refused, no set.
	e.setOrigDst(netip.MustParseAddrPort("127.0.0.3:5433"))
	e.expectResetAt(e.g.Addrs().TCP, nil)
	e.sink.wait(t, "refused", isDecision(ProtoTCP, VerdictDeny, ReasonNotInRules))
	expectNoRuleSet(t, e.sink.all())
}

// Two names the gate answered with one address, each allowed on the port
// by an entry of its own set: the connection is decided by the first name,
// as before, and its line names both sets, in the policy's order (decision
// 4: every entry that allows it).
func TestRuleSetTCPTwoNamesOneAddress(t *testing.T) {
	e := newEnv(t)
	e.dns.setA("a.example.test", 300, "127.0.0.3")
	e.dns.setA("b.example.test", 300, "127.0.0.3")
	e.loadSets(false,
		inSets(entry("b.example.test", 5432), 2),
		inSets(entry("a.example.test", 5432), 0))
	for _, n := range []string{"a.example.test", "b.example.test"} {
		if _, err := e.query("udp", n, dns.TypeA); err != nil {
			t.Fatal(err)
		}
	}
	e.setOrigDst(netip.MustParseAddrPort("127.0.0.3:5432"))
	conn := e.connect(e.g.Addrs().TCP)
	if _, err := io.WriteString(conn, "ping"); err != nil {
		t.Fatal(err)
	}
	buf := make([]byte, 4)
	_ = conn.SetReadDeadline(time.Now().Add(3 * time.Second))
	if _, err := io.ReadFull(conn, buf); err != nil {
		t.Fatalf("echo: %v", err)
	}
	_ = conn.Close()
	r := e.sink.wait(t, "allow", isDecision(ProtoTCP, VerdictAllow, ReasonInRules))
	if r.Host != "a.example.test" || r.RuleSet != "alpha,gamma" {
		t.Fatalf("allow line %+v, want host a.example.test, sets alpha,gamma", r)
	}
	expectNoRuleSet(t, e.sink.all())
}

func TestRuleSetDNS(t *testing.T) {
	e := newEnv(t)
	e.dns.setA("a.b.cdn.example.test", 300, "127.0.0.1")
	e.dns.setA("private.example.test", 300, "10.1.2.3")
	e.loadSets(false,
		inSets(entry("api.example.test"), 0),
		inSets(entry("api.example.test", 8443), 2),
		inSets(entry("*.cdn.example.test"), 1),
		inSets(entry("private.example.test"), 0))
	for _, c := range []struct {
		what, name string
		qtype      uint16
		verdict    string
		reason     string
		sets       string
	}{
		{"A answered: every entry for the name", "api.example.test", dns.TypeA, VerdictAllow, ReasonInRules, "alpha,gamma"},
		{"allowed non-A", "api.example.test", dns.TypeAAAA, VerdictAllow, ReasonInRules, "alpha,gamma"},
		{"a wildcard", "a.b.cdn.example.test", dns.TypeA, VerdictAllow, ReasonInRules, "beta"},
		{"refused", "other.example.test", dns.TypeA, VerdictDeny, ReasonNotInRules, ""},
		{"only blocked addresses", "private.example.test", dns.TypeA, VerdictDeny, ReasonBlockedAddress, ""},
	} {
		if _, err := e.query("udp", c.name, c.qtype); err != nil {
			t.Fatalf("%s: %v", c.what, err)
		}
		r := e.sink.wait(t, c.what, func(r Record) bool {
			return r.Protocol == ProtoDNS && r.Host == c.name && r.QType == dns.TypeToString[c.qtype]
		})
		if r.Verdict != c.verdict || r.Reason != c.reason || r.RuleSet != c.sets {
			t.Errorf("%s: %+v, want %s %s sets %q", c.what, r, c.verdict, c.reason, c.sets)
		}
	}
	expectNoRuleSet(t, e.sink.all())
}

// Audit mode: a would_deny line names no set; an allow line does.
func TestRuleSetAudit(t *testing.T) {
	e := newEnv(t)
	e.loadSets(true, inSets(entry("api.example.test"), 1))
	for _, host := range []string{"other.example.test", "api.example.test"} {
		c, err := e.tlsConn(host)
		if err != nil {
			t.Fatal(err)
		}
		_ = tlsGet(t, c, host)
		_ = c.Close()
	}
	wd := e.sink.wait(t, "would_deny", isDecision(ProtoTLS, VerdictWouldDeny, ReasonNotInRules))
	al := e.sink.wait(t, "allow", isDecision(ProtoTLS, VerdictAllow, ReasonInRules))
	if wd.RuleSet != "" || al.RuleSet != "beta" {
		t.Fatalf("would_deny %+v allow %+v", wd, al)
	}
	if _, err := e.query("udp", "db.example.test", dns.TypeA); err != nil {
		t.Fatal(err)
	}
	if r := e.sink.wait(t, "dns would_deny", isDecision(ProtoDNS, VerdictWouldDeny, ReasonNotInRules)); r.RuleSet != "" {
		t.Fatalf("dns would_deny %+v", r)
	}
	expectNoRuleSet(t, e.sink.all())
}

// A terminated connection's line names every set whose entry allows the
// host on 443; each request's line the sets of the entries that allowed
// that request (its rule stays the most specific pattern); a refused
// request none.
func TestRuleSetTerminated(t *testing.T) {
	for _, fe := range frontEnds {
		t.Run(fe, func(t *testing.T) {
			ce := newCredEnv(t, false)
			st := ce.loadPaths(pathEntries())
			st.Policy = setsPolicy(t, false, ruleSetNames,
				policy.Entry{Host: "api.example.test", Ports: []int{443}, Paths: []string{"/acme/*", "/user"}, Methods: []string{"GET", "POST"}, Sets: []int{0}},
				policy.Entry{Host: "api.example.test", Ports: []int{443}, Paths: []string{"/acme/*"}, Sets: []int{1}},
				policy.Entry{Host: "api.example.test", Ports: []int{443}, Paths: []string{"/hooks/*"}, Sets: []int{2}},
				inSets(entry("alt.example.test"), 1))
			if r := ce.setState(map[netip.Addr]ShedState{loopback: st}).Sheds[loopback]; r.State != ShedLoaded {
				t.Fatalf("load: %+v", r)
			}
			c := noRedirects(ce.client(fe, loopback, false))
			for _, rq := range []struct {
				method, target, verdict, reason, rule, sets string
			}{
				{"GET", "/acme/x", VerdictAllow, ReasonInRules, "/acme/*", "alpha,beta"},
				{"DELETE", "/acme/x", VerdictAllow, ReasonInRules, "/acme/*", "beta"},
				{"GET", "/user", VerdictAllow, ReasonInRules, "/user", "alpha"},
				{"POST", "/hooks/y", VerdictAllow, ReasonInRules, "/hooks/*", "gamma"},
				{"PUT", "/user", VerdictDeny, ReasonMethodRefused, "", ""},
				{"GET", "/other", VerdictDeny, ReasonPathRefused, "", ""},
			} {
				from := len(ce.sink.all())
				resp, b := do(t, c, rq.method, "https://api.example.test"+rq.target, nil)
				if want := map[bool]int{true: http.StatusOK, false: http.StatusForbidden}[rq.verdict == VerdictAllow]; resp.StatusCode != want {
					t.Fatalf("%s %s: %d %q", rq.method, rq.target, resp.StatusCode, b)
				}
				expectRequestLine(t, ce, from, rq.method, rq.verdict, rq.reason, rq.rule)
				if got := requestLines(ce, from)[0].RuleSet; got != rq.sets {
					t.Errorf("%s %s: sets %q, want %q", rq.method, rq.target, got, rq.sets)
				}
			}
			conn := ce.sink.wait(t, "connection", func(r Record) bool {
				return r.Event == EventDecision && r.Protocol == ProtoTLS && r.Method == "" && r.Host == "api.example.test"
			})
			if conn.Verdict != VerdictAllow || conn.RuleSet != "alpha,beta,gamma" {
				t.Errorf("connection line %+v", conn)
			}
			expectNoRuleSet(t, ce.sink.all())
		})
	}
}

// A refusal after an entry allowed the name (the address guard) names no
// set: the entry did not decide it.
func TestRuleSetNotOnAGuardRefusal(t *testing.T) {
	e := newEnv(t)
	e.dns.setA("private.example.test", 300, "10.1.2.3")
	e.loadSets(false, inSets(entry("private.example.test"), 0))
	if c, err := e.tlsConn("private.example.test"); err == nil {
		_ = c.Close()
		t.Fatal("carried to a blocked address")
	}
	r := e.sink.wait(t, "refused", func(r Record) bool {
		return r.Event == EventDecision && r.Protocol == ProtoTLS && r.Verdict == VerdictDeny
	})
	if r.RuleSet != "" {
		t.Fatalf("%+v", r)
	}
	expectNoRuleSet(t, e.sink.all())
}

// Plan 048a F8's clean break, the Firecracker gate's side: a server of an
// older build that starts this build's gate mid-upgrade hands it version 1
// policies. Each is refused for its shed alone (its reason says which
// version), and the shed is closed: its connections are refused
// (no_policy) and its DNS queries go unanswered.
func TestVersionOnePolicyIsRefused(t *testing.T) {
	e := newEnv(t)
	v1 := json.RawMessage(`{"version":1,"mode":"gated","allow":[{"host":"api.example.test","ports":[443]}]}`)
	r := e.setState(map[netip.Addr]ShedState{loopback: {Identity: alpha, Policy: v1}}).Sheds[loopback]
	if r.State != ShedRefused || !strings.Contains(r.Reason, "version 1") {
		t.Fatalf("version 1: %+v", r)
	}
	// Refused at accept, as every listener refuses a shed with no policy:
	// the reset may already meet the dial.
	e.expectResetAt(e.g.Addrs().TLS, nil)
	d := e.sink.wait(t, "refused", isDecision(ProtoTLS, VerdictDeny, ReasonNoPolicy))
	if d.RuleSet != "" {
		t.Fatalf("%+v", d)
	}
	if _, err := e.query("udp", "api.example.test", dns.TypeA); err == nil {
		t.Fatal("a shed whose policy was refused was answered")
	}
}

// ruleSets agrees with verdictFor where verdictFor refuses whatever the
// rules: plaintext HTTP to port 443 names no set, though a plain entry
// covers the host there.
func TestRuleSetsFollowVerdictForOnPlaintext443(t *testing.T) {
	raw := setsPolicy(t, false, ruleSetNames, inSets(policy.Entry{Host: "plain.example.test"}, 0))
	pol, err := policy.Parse(raw)
	if err != nil {
		t.Fatal(err)
	}
	if v := verdictFor(pol, "plain.example.test", policy.TerminatedPort, ProtoHTTP); v != VerdictDeny {
		t.Fatalf("verdictFor plaintext 443: %s", v)
	}
	if got := ruleSets(pol, "plain.example.test", policy.TerminatedPort, ProtoHTTP); got != "" {
		t.Errorf("ruleSets plaintext 443 = %q, want none", got)
	}
	if got := ruleSets(pol, "plain.example.test", 80, ProtoHTTP); got != "alpha" {
		t.Errorf("ruleSets plaintext 80 = %q, want alpha", got)
	}
}
