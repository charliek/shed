package gate

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/netip"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/miekg/dns"

	"github.com/charliek/shed/internal/gate/policy"
)

// Request rules on terminated connections (plan 045 C1b: G7, G12, P7d, P9).

// pathEntries terminate api.example.test by paths and methods alone (no
// credential): GET and POST below /acme/, to /user and to /stream; any
// method below /hooks/. alt.example.test is a plain entry.
func pathEntries() []policy.Entry {
	return []policy.Entry{
		{Host: "api.example.test", Ports: []int{443}, Paths: []string{"/acme/*", "/user", "/stream"}, Methods: []string{"GET", "POST"}},
		{Host: "api.example.test", Ports: []int{443}, Paths: []string{"/hooks/*", "/stall-head"}},
		entry("alt.example.test"),
	}
}

// loadPaths loads alpha with entries and no credential.
func (ce *credEnv) loadPaths(entries []policy.Entry) ShedState {
	ce.t.Helper()
	st := ce.shedState(loopback, alpha, false, entries, nil, nil)
	if r := ce.setState(map[netip.Addr]ShedState{loopback: st}).Sheds[loopback]; r.State != ShedLoaded {
		ce.t.Fatalf("load: %+v", r)
	}
	return st
}

// noRedirects makes c return a redirect as it is, never follow it.
func noRedirects(c *http.Client) *http.Client {
	c.CheckRedirect = func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }
	return c
}

// requestLines are the decision lines for terminated requests among the
// sink's records from index from on.
func requestLines(ce *credEnv, from int) []Record {
	var out []Record
	for _, r := range ce.sink.all()[from:] {
		if r.Event == EventDecision && r.Protocol == ProtoTLS && r.Method != "" {
			out = append(out, r)
		}
	}
	return out
}

// expectRequestLine checks that exactly one decision line for a terminated
// request was written from index from on, with the method, verdict,
// reason and rule given (all four together).
func expectRequestLine(t *testing.T, ce *credEnv, from int, method, verdict, reason, rule string) {
	t.Helper()
	deadline := time.Now().Add(3 * time.Second)
	for len(requestLines(ce, from)) == 0 && time.Now().Before(deadline) {
		time.Sleep(10 * time.Millisecond)
	}
	time.Sleep(20 * time.Millisecond) // a second line, if one were written
	got := requestLines(ce, from)
	if len(got) != 1 {
		t.Fatalf("%d request lines, want 1: %+v", len(got), got)
	}
	if r := got[0]; r.Method != method || r.Verdict != verdict || r.Reason != reason || r.Rule != rule {
		t.Fatalf("line %+v, want method %q verdict %q reason %q rule %q", r, method, verdict, reason, rule)
	}
}

// The refused requests: each a 403 from the gate, with the reason, and
// none reaches the upstream.
var refusedRequests = []struct {
	method, target, reason string
}{
	{"GET", "/other", ReasonPathRefused},
	{"GET", "/acme", ReasonPathRefused}, // "/acme/*" is below /acme/, not /acme
	{"GET", "/hooks", ReasonPathRefused},
	{"DELETE", "/acme/x", ReasonMethodRefused},
	{"PUT", "/user", ReasonMethodRefused},
	{"get", "/acme/x", ReasonMethodRefused}, // the method exactly as sent
	// /hooks/* names no method: TRACE and TRACK are refused all the same.
	{"TRACE", "/hooks/x", ReasonMethodRefused},
	{"TRACK", "/hooks/x", ReasonMethodRefused},
	{"GET", "/acme/%2e%2e/user", ReasonPathRefused},
	{"GET", "/acme/%2E%2E/user", ReasonPathRefused},
	{"GET", "/acme/.%2e/user", ReasonPathRefused},
	{"GET", "/acme/a%2Fb", ReasonPathRefused},
	{"GET", "/acme/a%2fb", ReasonPathRefused},
	{"GET", "/acme/a%5cb", ReasonPathRefused},
	{"GET", "/acme/a%5Cb", ReasonPathRefused},
	{"GET", "/acme/a;b", ReasonPathRefused},
	{"GET", "/acme/x;v=1", ReasonPathRefused},
	{"GET", "/acme/x%3bv=1", ReasonPathRefused},
	{"GET", "/acme/..%3B/user", ReasonPathRefused},
	{"GET", "/acme/%252e%252e/user", ReasonPathRefused},
	{"GET", "/acme/%25%32%65%25%32%65/user", ReasonPathRefused},
	{"GET", "/acme/a%252Fb", ReasonPathRefused},
	{"GET", "/acme/%25%2532e", ReasonPathRefused}, // "%%32e" once decoded
	{"GET", "/acme/50%25", ReasonPathRefused},     // a literal '%'
	{"connect", "/acme/x", ReasonMethodRefused},
	{"GET", "/acme//x", ReasonPathRefused},
	{"GET", "//acme/x", ReasonPathRefused},
	{"GET", "/acme/./x", ReasonPathRefused},
	{"GET", "/acme/../user", ReasonPathRefused},
	{"GET", "/acme/x/..", ReasonPathRefused},
	{"POST", "/hooks/../acme/x", ReasonPathRefused},
}

// The allowed requests: each reaches the upstream with its method and its
// target exactly as sent, and its line names the rule's own pattern.
var allowedRequests = []struct {
	method, target, rule string
}{
	{"GET", "/acme/x", "/acme/*"},
	{"POST", "/acme/", "/acme/*"},
	{"GET", "/user", "/user"},
	{"DELETE", "/hooks/y", "/hooks/*"},
	// The query is never matched or checked, and is forwarded as it is.
	{"GET", "/acme/q?x=/../%2e%2e", "/acme/*"},
	// Other percent-encoding passes (and must match as written).
	{"GET", "/acme/a%20b", "/acme/*"},
	{"GET", "/acme/a%2541", "/acme/*"},
}

// A path outside the rules, a method a rule does not name, TRACE, an
// encoded dot, slash, backslash or ';' (nested escapes included), a ';',
// an empty or dot segment: each is a 403 from the gate that never reaches
// the upstream, with one line: deny, path_refused or method_refused, no
// rule. Over both front ends and both HTTP versions. An allowed request
// reaches the upstream as sent, and its line names the rule's pattern.
func TestTerminatedPathRules(t *testing.T) {
	for _, fe := range frontEnds {
		for _, h2 := range []bool{false, true} {
			t.Run(fmt.Sprintf("%s h2=%v", fe, h2), func(t *testing.T) {
				ce := newCredEnv(t, false)
				ce.loadPaths(pathEntries())
				c := noRedirects(ce.client(fe, loopback, h2))
				for _, rq := range refusedRequests {
					before, from := len(ce.wireGot()), len(ce.sink.all())
					resp, b := do(t, c, rq.method, "https://api.example.test"+rq.target, nil)
					if resp.StatusCode != http.StatusForbidden || b != msgRefused || (resp.ProtoMajor == 2) != h2 {
						t.Errorf("%s %s: %d HTTP/%d %q", rq.method, rq.target, resp.StatusCode, resp.ProtoMajor, b)
					}
					if after := len(ce.wireGot()); after != before {
						t.Fatalf("%s %s reached the upstream: %+v", rq.method, rq.target, ce.wireGot()[before:])
					}
					expectRequestLine(t, ce, from, rq.method, VerdictDeny, rq.reason, "")
				}
				for _, ok := range allowedRequests {
					before, from := len(ce.wireGot()), len(ce.sink.all())
					resp, b := do(t, c, ok.method, "https://api.example.test"+ok.target, nil)
					if resp.StatusCode != http.StatusOK {
						t.Fatalf("%s %s: %d %q", ok.method, ok.target, resp.StatusCode, b)
					}
					got := ce.wireGot()[before:]
					if len(got) != 1 || got[0].method != ok.method || got[0].target != ok.target {
						t.Fatalf("%s %s: the upstream got %+v", ok.method, ok.target, got)
					}
					expectRequestLine(t, ce, from, ok.method, VerdictAllow, ReasonInRules, ok.rule)
				}
				// Audit lines carry the rule's text, never the request's
				// path or query.
				for _, s := range []string{"/acme/x", "/acme/q", "x=", "a%20b", "/hooks/y", "%2e"} {
					if strings.Contains(ce.sink.text(), s) {
						t.Fatalf("an audit line carries %q:\n%s", s, ce.sink.text())
					}
				}
			})
		}
	}
}

// TRACE (and TRACK) on a host only a credential terminates: refused, so an
// upstream that echoes the request never shows the guest a swapped value.
func TestTraceRefusedOnCredentialHost(t *testing.T) {
	for _, fe := range frontEnds {
		t.Run(fe, func(t *testing.T) {
			ce := newCredEnv(t, false)
			ce.loadStd()
			c := noRedirects(ce.client(fe, loopback, false))
			for _, m := range []string{"TRACE", "TRACK", "trace"} {
				before, from := len(ce.wireGot()), len(ce.sink.all())
				resp, b := do(t, c, m, "https://api.example.test/echo", map[string][]string{"Authorization": {"Bearer " + phForge}})
				if resp.StatusCode != http.StatusForbidden || b != msgRefused || len(ce.wireGot()) != before {
					t.Fatalf("%s: %d %q", m, resp.StatusCode, b)
				}
				expectRequestLine(t, ce, from, m, VerdictDeny, ReasonMethodRefused, "")
			}
		})
	}
}

// "OPTIONS *" reaches the gate's handler (not net/http's own empty 200):
// a 403, path_refused, over both HTTP versions.
func TestOptionsStarRefused(t *testing.T) {
	for _, fe := range frontEnds {
		t.Run(fe+" h1", func(t *testing.T) {
			ce := newCredEnv(t, false)
			ce.loadPaths([]policy.Entry{entry("api.example.test"), {Host: "api.example.test", Paths: []string{"/acme/*"}}})
			c, err := ce.guestTLS(fe, loopback, "api.example.test", []string{"http/1.1"}, false)
			if err != nil {
				t.Fatal(err)
			}
			_ = c.SetDeadline(time.Now().Add(5 * time.Second))
			from := len(ce.sink.all())
			resp, b := rawExchange(t, c, "OPTIONS * HTTP/1.1\r\nHost: api.example.test\r\n\r\n")
			if resp.StatusCode != http.StatusForbidden || b != msgRefused || len(ce.wireGot()) != 0 {
				t.Fatalf("OPTIONS *: %d %q", resp.StatusCode, b)
			}
			expectRequestLine(t, ce, from, "OPTIONS", VerdictDeny, ReasonPathRefused, "")
		})
		t.Run(fe+" h2", func(t *testing.T) {
			ce := newCredEnv(t, false)
			ce.loadPaths([]policy.Entry{entry("api.example.test"), {Host: "api.example.test", Paths: []string{"/acme/*"}}})
			c := ce.client(fe, loopback, true)
			c.Timeout = 5 * time.Second
			req, err := http.NewRequest(http.MethodOptions, "https://api.example.test", nil)
			if err != nil {
				t.Fatal(err)
			}
			req.URL.Opaque = "*"
			from := len(ce.sink.all())
			resp, err := c.Do(req)
			if err != nil {
				t.Fatal(err)
			}
			b, _ := io.ReadAll(resp.Body)
			_ = resp.Body.Close()
			if resp.StatusCode != http.StatusForbidden || string(b) != msgRefused || resp.ProtoMajor != 2 || len(ce.wireGot()) != 0 {
				t.Fatalf("OPTIONS *: %d HTTP/%d %q", resp.StatusCode, resp.ProtoMajor, b)
			}
			expectRequestLine(t, ce, from, "OPTIONS", VerdictDeny, ReasonPathRefused, "")
		})
	}
}

// guest80 opens a guest connection to port 80 through fe.
func (e *env) guest80(fe string) net.Conn {
	e.t.Helper()
	if fe == "listener" {
		return e.connect(e.g.Addrs().HTTP)
	}
	return e.viaStack(netip.MustParseAddrPort("192.0.2.10:80"), false).client
}

// Plaintext never reaches a host through an entry with paths or methods
// (P9): not on port 80, not with an explicit :443 authority (Host or
// absolute form), and not in audit mode; plaintext to port 443 is refused
// whatever the rules. A plain entry of its own carries plaintext beside a
// paths entry. Over both front ends.
func TestPlaintextNeverReachesARequestRuleHost(t *testing.T) {
	paths := policy.Entry{Host: "api.example.test", Paths: []string{"/acme/*"}}
	refused := []string{
		"GET /acme/x HTTP/1.1\r\nHost: api.example.test\r\n\r\n",
		"GET /acme/x HTTP/1.1\r\nHost: api.example.test:443\r\n\r\n",
		"GET http://api.example.test:443/acme/x HTTP/1.1\r\nHost: api.example.test:443\r\n\r\n",
		"GET http://api.example.test:443/acme/x HTTP/1.1\r\n\r\n",
	}
	for _, fe := range frontEnds {
		for _, c := range []struct {
			name    string
			audit   bool
			entries []policy.Entry
			allowed []string // of refused: carried
		}{
			{"paths only", false, []policy.Entry{paths}, nil},
			{"paths only, audit", true, []policy.Entry{paths}, nil},
			{"a plain entry for 80 beside", false, []policy.Entry{paths, entry("api.example.test", 80)}, refused[:1]},
			{"a plain entry for 80 and 443 beside, audit", true, []policy.Entry{paths, entry("api.example.test")}, refused[:1]},
		} {
			t.Run(fe+" "+c.name, func(t *testing.T) {
				e := newEnv(t)
				e.setState(map[netip.Addr]ShedState{loopback: {Identity: alpha, Policy: credPolicy(t, c.audit, c.entries, nil)}})
				for _, raw := range refused {
					want := http.StatusForbidden
					for _, a := range c.allowed {
						if a == raw {
							want = http.StatusOK
						}
					}
					dials, from := len(e.dialLog()), len(e.sink.all())
					conn := e.guest80(fe)
					resp := get(t, conn, bufio.NewReader(conn), raw)
					_ = body(t, resp)
					_ = conn.Close()
					if resp.StatusCode != want {
						t.Fatalf("%q: %d, want %d", raw, resp.StatusCode, want)
					}
					if want == http.StatusOK {
						continue
					}
					if got := e.dialLog()[dials:]; len(got) != 0 {
						t.Fatalf("%q dialled %v", raw, got)
					}
					var lines []Record
					for _, r := range e.sink.all()[from:] {
						if r.Event == EventDecision && r.Protocol == ProtoHTTP {
							lines = append(lines, r)
						}
					}
					if len(lines) != 1 || lines[0].Verdict != VerdictDeny || lines[0].Reason != ReasonNotInRules {
						t.Fatalf("%q: lines %+v", raw, lines)
					}
				}
			})
		}
		// A kept plaintext session's upstream leg is revoked when its
		// host's plain entry gives way to a paths entry (R14 by the same
		// check), and its next request is refused.
		t.Run(fe+" revoked", func(t *testing.T) {
			e := newEnv(t)
			st := ShedState{Identity: alpha, Policy: credPolicy(t, false, []policy.Entry{entry("api.example.test")}, nil)}
			e.setState(map[netip.Addr]ShedState{loopback: st})
			conn := e.guest80(fe)
			br := bufio.NewReader(conn)
			resp := get(t, conn, br, "GET /keep HTTP/1.1\r\nHost: api.example.test\r\n\r\n")
			if _ = body(t, resp); resp.StatusCode != http.StatusOK {
				t.Fatalf("first: %d", resp.StatusCode)
			}
			st.Policy = credPolicy(t, false, []policy.Entry{paths}, nil)
			if res := e.setState(map[netip.Addr]ShedState{loopback: st}); res.Closed == 0 {
				t.Fatalf("closed %d", res.Closed)
			}
			dials := len(e.dialLog())
			resp = get(t, conn, br, "GET /acme/x HTTP/1.1\r\nHost: api.example.test\r\n\r\n")
			if _ = body(t, resp); resp.StatusCode != http.StatusForbidden || len(e.dialLog()) != dials {
				t.Fatalf("after the change: %d", resp.StatusCode)
			}
		})
	}
}

// A host both a plain entry and a paths entry allow on 443 is terminated:
// the union allows every path and method, and the request checks still
// run.
func TestPlainAndPathsEntryUnion(t *testing.T) {
	for _, fe := range frontEnds {
		t.Run(fe, func(t *testing.T) {
			ce := newCredEnv(t, false)
			ce.loadPaths([]policy.Entry{entry("api.example.test"), {Host: "api.example.test", Paths: []string{"/acme/*"}, Methods: []string{"GET"}}})
			c := noRedirects(ce.client(fe, loopback, false))
			for _, rq := range []struct{ method, target, rule string }{{"DELETE", "/anything", ""}, {"GET", "/acme/x", "/acme/*"}} {
				from := len(ce.sink.all())
				if resp, b := do(t, c, rq.method, "https://api.example.test"+rq.target, nil); resp.StatusCode != http.StatusOK {
					t.Fatalf("%s %s: %d %q", rq.method, rq.target, resp.StatusCode, b)
				}
				// The most specific pattern that allowed it is the rule;
				// the plain entry gives none.
				expectRequestLine(t, ce, from, rq.method, VerdictAllow, ReasonInRules, rq.rule)
			}
			tc, err := ce.guestTLS(fe, loopback, "api.example.test", []string{"http/1.1"}, false)
			if err != nil {
				t.Fatalf("not terminated: %v", err)
			}
			from := len(ce.sink.all())
			resp, _ := rawExchange(t, tc, "GET /a/../b HTTP/1.1\r\nHost: api.example.test\r\n\r\n")
			if resp.StatusCode != http.StatusForbidden {
				t.Fatalf("a dot segment under the union: %d", resp.StatusCode)
			}
			expectRequestLine(t, ce, from, "GET", VerdictDeny, ReasonPathRefused, "")
		})
	}
}

// upstreams are the upstream protocols the gate's transport may speak.
var upstreams = []struct {
	name   string
	h1Only bool
}{{"h2 upstream", false}, {"h1 upstream", true}}

// hold returns a hook that, once, closes reached and waits for release
// to be called (or the test's end).
func hold(t *testing.T) (hook func(), reached chan struct{}, release func()) {
	reached, released := make(chan struct{}), make(chan struct{})
	var once, unblock sync.Once
	release = func() { unblock.Do(func() { close(released) }) }
	t.Cleanup(release)
	hook = func() {
		once.Do(func() {
			close(reached)
			<-released
		})
	}
	return hook, reached, release
}

// await waits for ch, failing the test after 5 s.
func await(t *testing.T, ch <-chan struct{}, what string) {
	t.Helper()
	select {
	case <-ch:
	case <-time.After(5 * time.Second):
		t.Fatalf("%s: never", what)
	}
}

// setStateAsync applies a state off the test goroutine (where it may
// block in a hook); the result comes back on the channel.
type stateResult struct {
	res SetStateResult
	err error
}

func (ce *credEnv) setStateAsync(sheds map[netip.Addr]ShedState) <-chan stateResult {
	ce.gen++
	gen, done := ce.gen, make(chan stateResult, 1)
	go func() {
		res, err := ce.g.SetState(gen, sheds)
		done <- stateResult{res, err}
	}()
	return done
}

// oneRevokedLine waits for method's revoked line from from on, and checks
// it is the request's only one.
func oneRevokedLine(t *testing.T, ce *credEnv, from int, method string) {
	t.Helper()
	isRevoked := func(r Record) bool {
		return r.Event == EventDecision && r.Method == method && r.Verdict == VerdictDeny && r.Reason == ReasonRevoked
	}
	ce.sink.wait(t, "revoked", isRevoked)
	time.Sleep(50 * time.Millisecond)
	n := 0
	for _, r := range ce.sink.all()[from:] {
		if isRevoked(r) {
			n++
		}
	}
	if n != 1 {
		t.Fatalf("%d revoked lines, want 1:\n%s", n, ce.sink.text())
	}
}

// A state change that no longer allows an HTTP/1.1 request's path, coming
// once the request's whole answer was handed to the guest and before its
// handler returned, revokes the request (counted, cancelled upstream, one
// revoked line) but keeps the guest's connection, whose next request is
// judged by the new rules. A bodyless answer (HEAD, 204, Content-Length 0)
// is decided with its head; an answer of unknown length (chunked) is not,
// and the connection is cut. A host the new state drops cuts the
// connection all the same.
func TestAnsweredRequestKeepsItsConnection(t *testing.T) {
	onlyUser := []policy.Entry{{Host: "api.example.test", Paths: []string{"/user"}}}
	for _, fe := range frontEnds {
		for _, up := range upstreams {
			for _, tc := range []struct {
				name, method, target, body string
				rules                      []policy.Entry
				status                     int
				kept                       bool
				closed                     int
				parts                      bool // the answer comes in parts the test lets through
			}{
				{name: "get", method: "GET", target: "/acme/one", rules: onlyUser, status: http.StatusOK, kept: true, closed: 1},
				{name: "head", method: "HEAD", target: "/hooks/one", rules: onlyUser, status: http.StatusOK, kept: true, closed: 1},
				{name: "post", method: "POST", target: "/acme/one", body: "a body", rules: onlyUser, status: http.StatusOK, kept: true, closed: 1},
				{name: "several writes", method: "GET", target: "/acme/parts", rules: onlyUser, status: http.StatusOK, kept: true, closed: 1, parts: true},
				{name: "204", method: "GET", target: "/acme/empty", rules: onlyUser, status: http.StatusNoContent, kept: true, closed: 1},
				{name: "content-length 0", method: "GET", target: "/acme/zero", rules: onlyUser, status: http.StatusOK, kept: true, closed: 1},
				{name: "chunked", method: "GET", target: "/acme/chunked", rules: onlyUser, closed: 1},
				{name: "host removed", method: "GET", target: "/acme/one", rules: []policy.Entry{entry("alt.example.test")}, closed: 2},
			} {
				t.Run(fe+" "+up.name+" "+tc.name, func(t *testing.T) {
					ce := newCredEnv(t, up.h1Only)
					st := ce.loadPaths(pathEntries())
					hook, arrived, proceed := hold(t)
					ce.g.hooks.proxied.Store(&hook)
					c, err := ce.guestTLS(fe, loopback, "api.example.test", []string{"http/1.1"}, false)
					if err != nil {
						t.Fatal(err)
					}
					br := bufio.NewReader(c)
					raw := tc.method + " " + tc.target + " HTTP/1.1\r\nHost: api.example.test\r\n"
					if tc.body != "" {
						raw += fmt.Sprintf("Content-Length: %d\r\n", len(tc.body))
					}
					if _, err := io.WriteString(c, raw+"\r\n"+tc.body); err != nil {
						t.Fatal(err)
					}
					_ = c.SetReadDeadline(time.Now().Add(5 * time.Second))
					var resp *http.Response
					if tc.parts {
						// Each part reaches the guest before the next leaves
						// the upstream: the proxy writes them one by one.
						if resp, err = http.ReadResponse(br, nil); err != nil {
							t.Fatal(err)
						}
						for _, want := range []string{"one.", "two."} {
							got := make([]byte, len(want))
							if _, err := io.ReadFull(resp.Body, got); err != nil || string(got) != want {
								t.Fatalf("part %q: %q %v", want, got, err)
							}
							ce.parts <- struct{}{}
						}
					}
					await(t, arrived, "the answer")
					from := len(ce.sink.all())
					st.Policy = credPolicy(t, false, tc.rules, nil)
					res := ce.setState(map[netip.Addr]ShedState{loopback: st})
					proceed()
					if res.Closed != tc.closed {
						t.Fatalf("closed %d, want %d", res.Closed, tc.closed)
					}
					oneRevokedLine(t, ce, from, tc.method)
					if !tc.kept {
						expectEnded(t, c)
						return
					}
					if resp == nil {
						if resp, err = http.ReadResponse(br, &http.Request{Method: tc.method}); err != nil {
							t.Fatalf("the answer: %v", err)
						}
					}
					b := body(t, resp)
					if resp.StatusCode != tc.status || (tc.parts && b != "six.") {
						t.Fatalf("the answer: %d %q", resp.StatusCode, b)
					}
					resp = get(t, c, br, "GET /user HTTP/1.1\r\nHost: api.example.test\r\n\r\n")
					if _ = body(t, resp); resp.StatusCode != http.StatusOK {
						t.Fatalf("/user on the kept connection: %d", resp.StatusCode)
					}
					resp = get(t, c, br, "GET /acme/two HTTP/1.1\r\nHost: api.example.test\r\n\r\n")
					if _ = body(t, resp); resp.StatusCode != http.StatusForbidden {
						t.Fatalf("/acme/two after its rule went: %d", resp.StatusCode)
					}
				})
			}
		}
	}
}

// A state change that revoked an HTTP/1.1 request before the bytes that
// complete its answer were handed over wins, even when it has not cut the
// request yet: the guest gets no whole answer (its connection is cut), and
// the request has its one revoked line.
func TestRevokedBeforeTheAnswerEnds(t *testing.T) {
	for _, fe := range frontEnds {
		for _, up := range upstreams {
			for _, tc := range []struct{ name, method, target string }{
				{"known length", "GET", "/acme/one"},
				{"bodyless", "HEAD", "/hooks/one"},
			} {
				t.Run(fe+" "+up.name+" "+tc.name, func(t *testing.T) {
					ce := newCredEnv(t, up.h1Only)
					st := ce.loadPaths(pathEntries())
					answeredHook, answered, goOn := hold(t)
					ce.g.hooks.answered.Store(&answeredHook)
					revokingHook, revoking, cutNow := hold(t)
					ce.g.hooks.revoking.Store(&revokingHook)
					c, err := ce.guestTLS(fe, loopback, "api.example.test", []string{"http/1.1"}, false)
					if err != nil {
						t.Fatal(err)
					}
					br := bufio.NewReader(c)
					if _, err := io.WriteString(c, tc.method+" "+tc.target+" HTTP/1.1\r\nHost: api.example.test\r\n\r\n"); err != nil {
						t.Fatal(err)
					}
					await(t, answered, "the upstream's answer")
					from := len(ce.sink.all())
					st.Policy = credPolicy(t, false, []policy.Entry{{Host: "api.example.test", Paths: []string{"/user"}}}, nil)
					done := ce.setStateAsync(map[netip.Addr]ShedState{loopback: st})
					await(t, revoking, "the revocation")
					// The state change holds between its revocation and its
					// cut; the answer goes on.
					goOn()
					_ = c.SetReadDeadline(time.Now().Add(5 * time.Second))
					if resp, err := http.ReadResponse(br, &http.Request{Method: tc.method}); err == nil {
						b, berr := io.ReadAll(resp.Body)
						if berr == nil {
							t.Fatalf("the guest got a revoked answer whole: %d %q", resp.StatusCode, b)
						}
					}
					// Its line comes before the state change's cut does.
					ce.sink.wait(t, "revoked", func(r Record) bool {
						return r.Event == EventDecision && r.Method == tc.method && r.Verdict == VerdictDeny && r.Reason == ReasonRevoked
					})
					cutNow()
					if r := <-done; r.err != nil || r.res.Closed != 1 {
						t.Fatalf("closed %d, %v; want 1", r.res.Closed, r.err)
					}
					oneRevokedLine(t, ce, from, tc.method)
				})
			}
		}
	}
}

// A state change that revokes an HTTP/1.1 request after its answer's last
// bytes began to be handed over (a path rule removed, or the binding of
// the credential swapped into it) cancels the request (upstream too, while
// its exchange is open) and writes its one revoked line, but keeps the
// guest's connection: the answer arrives whole, and the next request is
// judged by the new rules. A 204 or a 304 (one with a Content-Length too)
// whose h2 stream stays open is decided with its head the same way.
func TestRevokedAfterTheAnswerIsDecided(t *testing.T) {
	for _, fe := range frontEnds {
		for _, up := range upstreams {
			for _, tc := range []struct {
				name, target string
				cred         bool
				status       int
				body         string
			}{
				{name: "path rule", target: "/acme/held", status: http.StatusOK, body: "held"},
				{name: "credential binding", target: "/acme/held", cred: true, status: http.StatusOK, body: "held"},
				{name: "204", target: "/acme/held-204", status: http.StatusNoContent},
				{name: "304 with a length", target: "/acme/held-304", status: http.StatusNotModified},
			} {
				t.Run(fe+" "+up.name+" "+tc.name, func(t *testing.T) {
					ce := newCredEnv(t, up.h1Only)
					var st ShedState
					var next json.RawMessage
					auth := ""
					if tc.cred {
						st = ce.loadStd()
						auth = "Authorization: Bearer " + phForge + "\r\n"
						// forge goes; model keeps api.example.test terminated.
						next = credPolicy(t, false, stdEntries(), stdCreds()[1:])
					} else {
						st = ce.loadPaths(pathEntries())
						next = credPolicy(t, false, []policy.Entry{{Host: "api.example.test", Paths: []string{"/user"}}}, nil)
					}
					hook, marked, goOn := hold(t)
					ce.g.hooks.marking.Store(&hook)
					c, err := ce.guestTLS(fe, loopback, "api.example.test", []string{"http/1.1"}, false)
					if err != nil {
						t.Fatal(err)
					}
					br := bufio.NewReader(c)
					if _, err := io.WriteString(c, "GET "+tc.target+" HTTP/1.1\r\nHost: api.example.test\r\n"+auth+"\r\n"); err != nil {
						t.Fatal(err)
					}
					await(t, marked, "the answer handed over")
					from := len(ce.sink.all())
					st.Policy = next
					if res := ce.setState(map[netip.Addr]ShedState{loopback: st}); res.Closed != 1 {
						t.Fatalf("closed %d, want 1", res.Closed)
					}
					// On h2 the upstream's stream is still open (its end held
					// back): the cancel reaches it. An HTTP/1.1 transport has
					// already read the whole answer, so its exchange is over
					// and there is nothing left to cancel (as before).
					if !up.h1Only {
						await(t, ce.held, "the upstream exchange cancelled")
					}
					goOn()
					resp := get(t, c, br, "")
					if b := body(t, resp); resp.StatusCode != tc.status || b != tc.body {
						t.Fatalf("the answer: %d %q", resp.StatusCode, b)
					}
					oneRevokedLine(t, ce, from, "GET")
					resp = get(t, c, br, "GET /user HTTP/1.1\r\nHost: api.example.test\r\n\r\n")
					if _ = body(t, resp); resp.StatusCode != http.StatusOK {
						t.Fatalf("/user on the kept connection: %d", resp.StatusCode)
					}
					if !tc.cred {
						resp = get(t, c, br, "GET /acme/two HTTP/1.1\r\nHost: api.example.test\r\n\r\n")
						if _ = body(t, resp); resp.StatusCode != http.StatusForbidden {
							t.Fatalf("/acme/two after its rule went: %d", resp.StatusCode)
						}
					}
				})
			}
		}
	}
}

// A state change that revoked a request and has not cut it yet (between
// its lock and its cut) while the request's handler ends: the request
// still has its one revoked line, whether its answer was decided (an
// HTTP/1.1 answer of known length), not (chunked), or on h2.
func TestRevokedLineBetweenTheLockAndTheCut(t *testing.T) {
	for _, fe := range frontEnds {
		for _, up := range upstreams {
			for _, tc := range []struct {
				name, target string
				h2           bool
			}{
				{"known length", "/acme/one", false},
				{"chunked", "/acme/chunked", false},
				{"h2", "/acme/one", true},
			} {
				t.Run(fe+" "+up.name+" "+tc.name, func(t *testing.T) {
					ce := newCredEnv(t, up.h1Only)
					st := ce.loadPaths(pathEntries())
					proxiedHook, proxied, finish := hold(t)
					ce.g.hooks.proxied.Store(&proxiedHook)
					revokingHook, revoking, cutNow := hold(t)
					ce.g.hooks.revoking.Store(&revokingHook)
					got := make(chan error, 1)
					var guest bytes.Buffer
					if tc.h2 {
						c := ce.client(fe, loopback, true)
						go func() {
							resp, err := c.Get("https://api.example.test" + tc.target)
							if err == nil {
								_, err = io.Copy(io.Discard, resp.Body)
								_ = resp.Body.Close()
							}
							got <- err
						}()
					} else {
						c, err := ce.guestTLS(fe, loopback, "api.example.test", []string{"http/1.1"}, false)
						if err != nil {
							t.Fatal(err)
						}
						if _, err := io.WriteString(c, "GET "+tc.target+" HTTP/1.1\r\nHost: api.example.test\r\n\r\n"); err != nil {
							t.Fatal(err)
						}
						go func() {
							_ = c.SetReadDeadline(time.Now().Add(5 * time.Second))
							_, err := io.Copy(&guest, c)
							got <- err
						}()
					}
					await(t, proxied, "the answer")
					from := len(ce.sink.all())
					st.Policy = credPolicy(t, false, []policy.Entry{{Host: "api.example.test", Paths: []string{"/user"}}}, nil)
					done := ce.setStateAsync(map[netip.Addr]ShedState{loopback: st})
					await(t, revoking, "the revocation")
					// The handler ends while the state change holds.
					finish()
					ce.sink.wait(t, "revoked before the cut", func(r Record) bool {
						return r.Event == EventDecision && r.Method == "GET" && r.Verdict == VerdictDeny && r.Reason == ReasonRevoked
					})
					// An answer revoked before it was decided never reaches
					// the guest whole, and the handler's end stops it while
					// the state change still holds: a chunked answer's last
					// chunk is not sent, an h2 stream does not end cleanly.
					switch tc.name {
					case "chunked":
						<-got
						if bytes.HasSuffix(guest.Bytes(), []byte("0\r\n\r\n")) {
							t.Fatalf("the guest got the revoked chunked answer whole: %q", guest.String())
						}
					case "h2":
						if err := <-got; err == nil {
							t.Fatal("the guest got the revoked h2 answer whole")
						}
					}
					cutNow()
					if r := <-done; r.err != nil || r.res.Closed != 1 {
						t.Fatalf("closed %d, %v; want 1", r.res.Closed, r.err)
					}
					oneRevokedLine(t, ce, from, "GET")
				})
			}
		}
	}
}

// An HTTP/1.1 answer of known length whose h2 upstream holds its stream's
// end after the last declared byte, while the guest's request goes idle:
// the watchdog's cancel is no revocation, and the guest's connection is
// cut as before.
func TestWatchdogAfterTheAnswerIsDecided(t *testing.T) {
	for _, fe := range frontEnds {
		t.Run(fe, func(t *testing.T) {
			ce := newCredEnv(t, false, func(c *Config) { c.Limits.StreamIdleTimeout = 400 * time.Millisecond })
			ce.loadPaths(pathEntries())
			c, err := ce.guestTLS(fe, loopback, "api.example.test", []string{"http/1.1"}, false)
			if err != nil {
				t.Fatal(err)
			}
			if _, err := io.WriteString(c, "GET /acme/held HTTP/1.1\r\nHost: api.example.test\r\n\r\n"); err != nil {
				t.Fatal(err)
			}
			_ = c.SetReadDeadline(time.Now().Add(5 * time.Second))
			_, err = io.Copy(io.Discard, c)
			var ne net.Error
			if errors.As(err, &ne) && ne.Timeout() {
				t.Fatal("the connection outlived the watchdog")
			}
			await(t, ce.held, "the upstream exchange cancelled")
			for _, r := range ce.sink.all() {
				if r.Event == EventDecision && r.Reason == ReasonRevoked {
					t.Fatalf("a revoked line for a timeout: %+v", r)
				}
			}
		})
	}
}

// declaredBody turns into EOF only a state change's own cancel, after the
// whole declared length and once the answer was decided.
func TestDeclaredBodyMasksOnlyTheRevocation(t *testing.T) {
	streamErr := errors.New("stream error: INTERNAL_ERROR")
	for _, tc := range []struct {
		name     string
		declared int64
		data     string
		err      error
		revoked  bool // revokedAfterMark
		want     error
	}{
		{"the revocation's cancel", 4, "held", context.Canceled, true, io.EOF},
		{"wrapped", 4, "held", fmt.Errorf("read: %w", context.Canceled), true, io.EOF},
		{"bodyless", 0, "", context.Canceled, true, io.EOF},
		{"an upstream failure with a revocation", 4, "held", streamErr, true, streamErr},
		{"truncated", 8, "held", context.Canceled, true, context.Canceled},
		{"not revoked after the mark (watchdog)", 4, "held", context.Canceled, false, context.Canceled},
		{"the end", 4, "held", io.EOF, false, io.EOF},
	} {
		t.Run(tc.name, func(t *testing.T) {
			b := &declaredBody{
				ReadCloser:       io.NopCloser(io.MultiReader(strings.NewReader(tc.data), errReader{tc.err})),
				left:             tc.declared,
				revokedAfterMark: func() bool { return tc.revoked },
			}
			got, err := io.ReadAll(b)
			if tc.want == io.EOF {
				if err != nil || string(got) != tc.data {
					t.Fatalf("%q %v, want %q and the end", got, err, tc.data)
				}
				return
			}
			if !errors.Is(err, tc.want) {
				t.Fatalf("%q %v, want %v", got, err, tc.want)
			}
		})
	}
}

// errReader fails every read with err.
type errReader struct{ err error }

func (r errReader) Read([]byte) (int, error) { return 0, r.err }

// openWS upgrades a guest connection to name's /ws (an echo).
func openWS(t *testing.T, ce *credEnv, fe string) (net.Conn, *bufio.Reader) {
	t.Helper()
	ws, err := ce.guestTLS(fe, loopback, "api.example.test", []string{"http/1.1"}, false)
	if err != nil {
		t.Fatal(err)
	}
	br := bufio.NewReader(ws)
	resp := get(t, ws, br, "GET /ws HTTP/1.1\r\nHost: api.example.test\r\nConnection: Upgrade\r\nUpgrade: websocket\r\n\r\n")
	if resp.StatusCode != http.StatusSwitchingProtocols {
		t.Fatalf("upgrade: %d", resp.StatusCode)
	}
	return ws, br
}

// echoes reports whether the WebSocket still echoes.
func echoes(ws net.Conn, br *bufio.Reader) bool {
	_ = ws.SetDeadline(time.Now().Add(2 * time.Second))
	defer func() { _ = ws.SetDeadline(time.Time{}) }()
	if _, err := io.WriteString(ws, "ping"); err != nil {
		return false
	}
	buf := make([]byte, 4)
	_, err := io.ReadFull(br, buf)
	return err == nil && string(buf) == "ping"
}

// R14 (P9): a new paths rule turns a passed-through host terminated and
// cuts its connection; a kept terminated connection's later requests are
// judged by the new rules; a request in flight whose path the new rules no
// longer allow is cut (and audited revoked); a WebSocket is cut when the
// entry that admitted it goes, even with another entry still covering it.
func TestPathRulesRevocation(t *testing.T) {
	for _, fe := range frontEnds {
		t.Run(fe+" pass-through to terminated by a paths rule", func(t *testing.T) {
			ce := newCredEnv(t, false)
			st := ce.loadPaths([]policy.Entry{entry("api.example.test")})
			c, err := ce.guestTLS(fe, loopback, "api.example.test", []string{"http/1.1"}, true)
			if err != nil {
				t.Fatal(err)
			}
			br := bufio.NewReader(c)
			resp := get(t, c, br, "GET /first HTTP/1.1\r\nHost: api.example.test\r\n\r\n")
			_ = body(t, resp)
			if c.ConnectionState().PeerCertificates[0].Issuer.CommonName != "upstream test CA" {
				t.Fatal("not passed through")
			}
			st.Policy = credPolicy(t, false, []policy.Entry{{Host: "api.example.test", Paths: []string{"/first"}}}, nil)
			if res := ce.setState(map[netip.Addr]ShedState{loopback: st}); res.Closed == 0 {
				t.Fatalf("closed %d", res.Closed)
			}
			expectEnded(t, c)
		})
		t.Run(fe+" kept connection judged by the new rules", func(t *testing.T) {
			ce := newCredEnv(t, false)
			st := ce.loadPaths(pathEntries())
			c, err := ce.guestTLS(fe, loopback, "api.example.test", []string{"http/1.1"}, false)
			if err != nil {
				t.Fatal(err)
			}
			br := bufio.NewReader(c)
			resp := get(t, c, br, "GET /acme/one HTTP/1.1\r\nHost: api.example.test\r\n\r\n")
			if _ = body(t, resp); resp.StatusCode != http.StatusOK {
				t.Fatalf("first: %d", resp.StatusCode)
			}
			// /acme/* goes; the host stays terminated, so the connection
			// is kept.
			st.Policy = credPolicy(t, false, []policy.Entry{{Host: "api.example.test", Paths: []string{"/user"}}}, nil)
			ce.setState(map[netip.Addr]ShedState{loopback: st})
			resp = get(t, c, br, "GET /user HTTP/1.1\r\nHost: api.example.test\r\n\r\n")
			if _ = body(t, resp); resp.StatusCode != http.StatusOK {
				t.Fatalf("/user on the kept connection: %d", resp.StatusCode)
			}
			before, from := len(ce.wireGot()), len(ce.sink.all())
			resp = get(t, c, br, "GET /acme/two HTTP/1.1\r\nHost: api.example.test\r\n\r\n")
			if _ = body(t, resp); resp.StatusCode != http.StatusForbidden || len(ce.wireGot()) != before {
				t.Fatalf("/acme/two after its rule went: %d", resp.StatusCode)
			}
			expectRequestLine(t, ce, from, "GET", VerdictDeny, ReasonPathRefused, "")
		})
		t.Run(fe+" request in flight cut", func(t *testing.T) {
			ce := newCredEnv(t, false)
			st := ce.loadPaths(pathEntries())
			c := ce.client(fe, loopback, true)
			req, _ := http.NewRequest(http.MethodGet, "https://api.example.test/stream", nil)
			resp, err := c.Do(req)
			if err != nil {
				t.Fatal(err)
			}
			defer resp.Body.Close()
			sbr := bufio.NewReader(resp.Body)
			if line, err := sbr.ReadString('\n'); err != nil || line != "data: 0\n" {
				t.Fatalf("first event %q %v", line, err)
			}
			// The same entry without /stream: the stream's rule is gone.
			st.Policy = credPolicy(t, false, []policy.Entry{{Host: "api.example.test", Paths: []string{"/acme/*", "/user"}, Methods: []string{"GET", "POST"}}}, nil)
			if res := ce.setState(map[netip.Addr]ShedState{loopback: st}); res.Closed == 0 {
				t.Fatalf("closed %d", res.Closed)
			}
			done := make(chan error, 1)
			go func() {
				for {
					if _, err := sbr.ReadString('\n'); err != nil {
						done <- err
						return
					}
				}
			}()
			select {
			case <-done:
			case <-time.After(3 * time.Second):
				t.Fatal("the stream outlived its rule")
			}
			// Its answer had begun: one revoked line ends it all the same.
			ce.sink.wait(t, "revoked after the head", func(r Record) bool {
				return r.Method == "GET" && r.Verdict == VerdictDeny && r.Reason == ReasonRevoked
			})
			time.Sleep(50 * time.Millisecond)
			n := 0
			for _, r := range ce.sink.all() {
				if r.Event == EventDecision && r.Method == "GET" && r.Verdict == VerdictDeny {
					n++
					if r.Reason != ReasonRevoked {
						t.Fatalf("the stream's end: %+v", r)
					}
				}
			}
			if n != 1 {
				t.Fatalf("%d deny lines for the stream, want 1", n)
			}
		})
		t.Run(fe+" h2 answer blocked on the guest's window, revoked", func(t *testing.T) {
			ce := newCredEnv(t, false)
			st := ce.loadPaths([]policy.Entry{{Host: "api.example.test", Paths: []string{"/flood", "/user"}}})
			c := ce.client(fe, loopback, true)
			tr := c.Transport.(*http.Transport)
			tr.HTTP2 = &http.HTTP2Config{MaxReceiveBufferPerStream: 16 << 10}
			c.Timeout = 0
			req, _ := http.NewRequest(http.MethodGet, "https://api.example.test/flood", nil)
			resp, err := c.Do(req)
			if err != nil {
				t.Fatal(err)
			}
			defer resp.Body.Close()
			if resp.ProtoMajor != 2 {
				t.Fatalf("HTTP/%d", resp.ProtoMajor)
			}
			// The guest reads nothing: the gate's write to it blocks on
			// the stream's window. Give it time to fill.
			time.Sleep(300 * time.Millisecond)
			st.Policy = credPolicy(t, false, []policy.Entry{{Host: "api.example.test", Paths: []string{"/user"}}}, nil)
			if res := ce.setState(map[netip.Addr]ShedState{loopback: st}); res.Closed == 0 {
				t.Fatalf("closed %d", res.Closed)
			}
			// The handler ends while the guest still reads nothing (its
			// revoked line is written as it ends) ...
			ce.sink.wait(t, "revoked while blocked", func(r Record) bool {
				return r.Method == "GET" && r.Verdict == VerdictDeny && r.Reason == ReasonRevoked
			})
			// ... and the guest's stream was reset: reading on, it gets
			// what it was sent before and then an error, not an end.
			read := make(chan error, 1)
			go func() {
				_, err := io.Copy(io.Discard, resp.Body)
				read <- err
			}()
			select {
			case err := <-read:
				if err == nil {
					t.Fatal("the revoked answer ended cleanly")
				}
			case <-time.After(3 * time.Second):
				t.Fatal("the revoked answer still flows")
			}
			// The connection's other streams go on.
			if resp, b := do(t, c, "GET", "https://api.example.test/user", nil); resp.StatusCode != http.StatusOK || resp.ProtoMajor != 2 {
				t.Fatalf("/user after: %d %q", resp.StatusCode, b)
			}
		})
		t.Run(fe+" h2 request waiting for its answer, revoked", func(t *testing.T) {
			ce := newCredEnv(t, false)
			st := ce.loadPaths(pathEntries())
			c := ce.client(fe, loopback, true)
			from := len(ce.sink.all())
			got := make(chan int, 1)
			go func() {
				req, _ := http.NewRequest(http.MethodGet, "https://api.example.test/stall-head", nil)
				resp, err := c.Do(req)
				if err != nil {
					got <- 0
					return
				}
				_ = resp.Body.Close()
				got <- resp.StatusCode
			}()
			deadline := time.Now().Add(3 * time.Second)
			for len(ce.wireGot()) == 0 && time.Now().Before(deadline) {
				time.Sleep(10 * time.Millisecond)
			}
			st.Policy = credPolicy(t, false, pathEntries()[:1], nil) // /stall-head goes
			ce.setState(map[netip.Addr]ShedState{loopback: st})
			select {
			case code := <-got:
				if code != http.StatusBadGateway {
					t.Fatalf("status %d", code)
				}
			case <-time.After(3 * time.Second):
				t.Fatal("the request outlived its rule")
			}
			ce.sink.wait(t, "revoked", func(r Record) bool {
				return r.Method == "GET" && r.Verdict == VerdictDeny && r.Reason == ReasonRevoked
			})
			for _, r := range ce.sink.all()[from:] {
				if r.Method != "" && r.Reason == ReasonClosed {
					t.Fatalf("a revoked request audited closed: %+v", r)
				}
			}
		})
		t.Run(fe+" WebSocket cut when its admitting entry goes", func(t *testing.T) {
			ce := newCredEnv(t, false)
			wsEntry := policy.Entry{Host: "api.example.test", Paths: []string{"/ws"}}
			wide := policy.Entry{Host: "api.example.test", Paths: []string{"/*"}}
			st := ce.loadPaths([]policy.Entry{wsEntry, wide})
			ws, br := openWS(t, ce, fe)
			if !echoes(ws, br) {
				t.Fatal("no echo")
			}
			// Another entry changes: the WebSocket stays.
			st.Policy = credPolicy(t, false, []policy.Entry{wsEntry, wide, entry("alt.example.test")}, nil)
			ce.setState(map[netip.Addr]ShedState{loopback: st})
			if !echoes(ws, br) {
				t.Fatal("cut by an unrelated change")
			}
			// Only the sets that give its entry change (a second set gives
			// it too): what it allows is the same, so the WebSocket stays.
			twoSets := wsEntry
			twoSets.Sets = []int{0, 1}
			raw, err := json.Marshal(policy.Policy{Version: policy.Version, Mode: policy.ModeGated, Sets: []string{"test", "more"},
				Allow: append([]policy.Entry{twoSets}, inTestSet([]policy.Entry{wide})...)})
			if err != nil {
				t.Fatal(err)
			}
			st.Policy = raw
			if res := ce.setState(map[netip.Addr]ShedState{loopback: st}); res.Closed != 0 || res.Sheds[loopback].State != ShedLoaded {
				t.Fatalf("a change to its entry's sets: %+v", res)
			}
			if !echoes(ws, br) {
				t.Fatal("cut by a change to its entry's sets alone")
			}
			// Its entry goes; /* still covers /ws: cut all the same.
			st.Policy = credPolicy(t, false, []policy.Entry{wide}, nil)
			if res := ce.setState(map[netip.Addr]ShedState{loopback: st}); res.Closed == 0 {
				t.Fatalf("closed %d", res.Closed)
			}
			expectEnded(t, ws)
			// A new upgrade is judged by the union now: /* admits it.
			ws2, br2 := openWS(t, ce, fe)
			if !echoes(ws2, br2) {
				t.Fatal("a new WebSocket under /* refused")
			}
		})
	}
}

// A policy error for a bad pattern names its index, not its text.
func TestPathRuleRefusalsQuoteNothing(t *testing.T) {
	e := newEnv(t)
	res := e.setState(map[netip.Addr]ShedState{loopback: {Identity: alpha,
		Policy: []byte(`{"version":2,"mode":"gated","sets":["s"],"allow":[{"host":"api.example.test","paths":["/SENTINEL/../x"],"sets":[0]}]}`)}})
	r := res.Sheds[loopback]
	if r.State != ShedRefused || strings.Contains(r.Reason, "SENTINEL") || !strings.Contains(r.Reason, "paths[0]") {
		t.Fatalf("%+v", r)
	}
	if got := fmt.Sprint(e.g.Status()); strings.Contains(got, "SENTINEL") {
		t.Fatalf("status quotes the pattern: %s", got)
	}
}

// Audit mode does not loosen a path or method rule: the host the rule
// names is terminated and a request outside it is refused (the audit
// switch admits hosts outside the rules, not requests outside a rule).
func TestPathRulesEnforcedInAudit(t *testing.T) {
	ce := newCredEnv(t, false)
	st := ce.shedState(loopback, alpha, true, []policy.Entry{{Host: "api.example.test", Paths: []string{"/acme/*"}}}, nil, nil)
	ce.setState(map[netip.Addr]ShedState{loopback: st})
	c := noRedirects(ce.client("listener", loopback, false))
	if resp, _ := do(t, c, "GET", "https://api.example.test/acme/x", nil); resp.StatusCode != http.StatusOK {
		t.Fatalf("allowed path: %d", resp.StatusCode)
	}
	before, from := len(ce.wireGot()), len(ce.sink.all())
	if resp, _ := do(t, c, "GET", "https://api.example.test/other", nil); resp.StatusCode != http.StatusForbidden || len(ce.wireGot()) != before {
		t.Fatalf("outside the rule in audit: %d", resp.StatusCode)
	}
	expectRequestLine(t, ce, from, "GET", VerdictDeny, ReasonPathRefused, "")
}

// Port 80 to a host only a paths entry names is refused (P9), and so is
// plaintext with the explicit port 443.
func TestPathsHostRefusedOnPort80(t *testing.T) {
	e := newEnv(t)
	e.setState(map[netip.Addr]ShedState{loopback: {Identity: alpha, Policy: credPolicy(t, false, []policy.Entry{
		{Host: "api.example.test", Paths: []string{"/acme/*"}}, // no ports: 443 alone
	}, nil)}})
	c := e.connect(e.g.Addrs().HTTP)
	resp := get(t, c, bufio.NewReader(c), "GET /acme/x HTTP/1.1\r\nHost: api.example.test\r\n\r\n")
	_ = body(t, resp)
	if resp.StatusCode != http.StatusForbidden {
		t.Fatalf("port 80: %d", resp.StatusCode)
	}
	for _, r := range e.upReqs() {
		if r.requestURI == "/acme/x" {
			t.Fatal("port 80 reached the upstream")
		}
	}
	e.sink.wait(t, "port 80 not_in_rules", isDecision(ProtoHTTP, VerdictDeny, ReasonNotInRules))
}

// Audit mode never carries raw TCP to a host an entry with paths or
// methods names (P9): refused not_in_rules before anything is dialled.
func TestRawTCPToRequestRuleHostInAudit(t *testing.T) {
	e := newEnv(t)
	e.loadAs(alpha, true, policy.Entry{Host: "db.example.test", Paths: []string{"/x"}}, entry("api.example.test"))
	m, err := e.query("udp", "db.example.test", dns.TypeA)
	if err != nil || len(aAddrs(m)) != 1 {
		t.Fatalf("DNS: %v %v", m, err)
	}
	dst := netip.AddrPortFrom(netip.MustParseAddr(aAddrs(m)[0]), 5432)
	dials := len(e.dialLog())
	e.setOrigDst(dst)
	e.expectResetAt(e.g.Addrs().TCP, []byte("hi"))
	r := e.sink.wait(t, "tcp deny", isDecision(ProtoTCP, VerdictDeny, ReasonNotInRules))
	if r.Host != "db.example.test" {
		t.Fatalf("decision %+v", r)
	}
	if got := e.dialLog()[dials:]; len(got) != 0 {
		t.Fatalf("dialled %v", got)
	}
	for _, r := range e.sink.all() {
		if r.Protocol == ProtoTCP && r.Verdict == VerdictWouldDeny {
			t.Fatalf("would_deny: %+v", r)
		}
	}
}

// CONNECT on a terminated connection is refused as a method
// (method_refused), over HTTP/1.1 and h2.
func TestTerminatedConnectIsMethodRefused(t *testing.T) {
	ce := newCredEnv(t, false)
	ce.loadStd()
	c, err := ce.guestTLS("listener", loopback, "api.example.test", []string{"http/1.1"}, false)
	if err != nil {
		t.Fatal(err)
	}
	from := len(ce.sink.all())
	if resp, _ := rawExchange(t, c, "CONNECT api.example.test:443 HTTP/1.1\r\nHost: api.example.test:443\r\n\r\n"); resp.StatusCode != http.StatusForbidden {
		t.Fatalf("h1: %d", resp.StatusCode)
	}
	expectRequestLine(t, ce, from, "CONNECT", VerdictDeny, ReasonMethodRefused, "")
	h2 := ce.client("listener", loopback, true)
	req, _ := http.NewRequest(http.MethodConnect, "https://api.example.test", nil)
	req.Host = "api.example.test:443"
	from = len(ce.sink.all())
	resp, err := h2.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	_ = resp.Body.Close()
	if resp.StatusCode != http.StatusForbidden || resp.ProtoMajor != 2 {
		t.Fatalf("h2: %d HTTP/%d", resp.StatusCode, resp.ProtoMajor)
	}
	expectRequestLine(t, ce, from, "CONNECT", VerdictDeny, ReasonMethodRefused, "")
	if len(ce.wireGot()) != 0 {
		t.Fatalf("reached the upstream: %+v", ce.wireGot())
	}
}
