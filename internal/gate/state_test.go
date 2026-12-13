package gate

import (
	"bufio"
	"crypto/tls"
	"errors"
	"io"
	"net/http"
	"net/netip"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/miekg/dns"
)

func TestSetStateGenerations(t *testing.T) {
	e := newEnv(t)
	st := map[netip.Addr]ShedState{loopback: {Identity: alpha, Policy: polJSON(t, false, entry("api.example.test"))}}
	if _, err := e.g.SetState(0, st); !errors.Is(err, ErrStaleGeneration) {
		t.Fatalf("generation 0: %v", err)
	}
	if _, err := e.g.SetState(5, st); err != nil {
		t.Fatal(err)
	}
	for _, gen := range []uint64{5, 4, 1} {
		if _, err := e.g.SetState(gen, nil); !errors.Is(err, ErrStaleGeneration) {
			t.Fatalf("generation %d after 5: %v", gen, err)
		}
	}
	if got := e.g.Generation(); got != 5 {
		t.Fatalf("Generation %d", got)
	}
	// The refused states changed nothing.
	if st := e.g.Status(); st[loopback].State != ShedLoaded {
		t.Fatalf("status %+v", st)
	}
	if _, err := e.tlsConn("api.example.test"); err != nil {
		t.Fatalf("connection after the refused states: %v", err)
	}
}

func TestSetStateResults(t *testing.T) {
	e := newEnv(t)
	a := func(s string) netip.Addr { return netip.MustParseAddr(s) }
	bravo := ShedIdentity{Name: "bravo", CreatedAt: t0}
	res := e.setState(map[netip.Addr]ShedState{
		a("127.0.0.1"): {Identity: alpha, Policy: polJSON(t, true, entry("api.example.test"))},
		a("127.0.0.2"): {Identity: bravo, Policy: []byte(`{"version":2,"mode":"gated","allow":[],"credentials":[{"name":"x"}]}`)},
		a("127.0.0.3"): {Identity: bravo, Policy: []byte(`{"version":2,"mode":"gated","sets":["s"],"allow":[{"host":"a.example.test","paths":["/"],"sets":[0]}]}`)},
		a("127.0.0.4"): {Identity: bravo, Policy: []byte(`not json`)},
		a("127.0.0.5"): {Identity: ShedIdentity{Name: "nameless"}, Policy: polJSON(t, false)},
		a("::1"):       {Identity: bravo, Policy: polJSON(t, false)},
	})
	want := map[string]string{
		"127.0.0.1": ShedLoaded, "127.0.0.2": ShedRefused, "127.0.0.3": ShedRefused,
		"127.0.0.4": ShedRefused, "127.0.0.5": ShedRefused, "::1": ShedRefused,
	}
	for addr, state := range want {
		got := res.Sheds[a(addr)]
		if got.State != state {
			t.Errorf("%s: %+v, want %s", addr, got, state)
		}
		if state == ShedRefused && got.Reason == "" {
			t.Errorf("%s refused with no reason", addr)
		}
	}
	if !strings.Contains(res.Sheds[a("127.0.0.2")].Reason, "credentials[0] (x)") {
		t.Errorf("credentials reason %q", res.Sheds[a("127.0.0.2")].Reason)
	}
	st := e.g.Status()
	if s := st[loopback]; s.State != ShedLoaded || !s.Audit || !s.Identity.SameIncarnation(alpha) {
		t.Errorf("status %+v", s)
	}
	if s := st[a("127.0.0.3")]; s.State != ShedRefused || s.Reason == "" {
		t.Errorf("status %+v", s)
	}
	if _, ok := st[a("::1")]; ok {
		t.Errorf("an IPv6 key is in the state")
	}
}

// openStream starts an event stream through the TLS listener and reads its
// first event.
func openStream(t *testing.T, e *env, host string) (*tls.Conn, *bufio.Reader) {
	t.Helper()
	c, err := e.tlsConn(host)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := io.WriteString(c, "GET /stream HTTP/1.1\r\nHost: "+host+"\r\n\r\n"); err != nil {
		t.Fatal(err)
	}
	br := bufio.NewReader(c)
	_ = c.SetReadDeadline(time.Now().Add(3 * time.Second))
	if _, err := http.ReadResponse(br, nil); err != nil {
		t.Fatal(err)
	}
	readEvent(t, br)
	return c, br
}

func readEvent(t *testing.T, br *bufio.Reader) {
	t.Helper()
	for {
		line, err := br.ReadString('\n')
		if err != nil {
			t.Fatalf("stream: %v", err)
		}
		if strings.Contains(line, "data:") {
			return
		}
	}
}

func TestRevokeTLSStream(t *testing.T) {
	cases := []struct {
		name   string
		next   func(e *env) SetStateResult
		closed bool
	}{
		{"its rule removed", func(e *env) SetStateResult { return e.load(entry("alt.example.test")) }, true},
		{"its shed removed", func(e *env) SetStateResult { return e.setState(nil) }, true},
		{"its shed's policy refused", func(e *env) SetStateResult {
			return e.setState(map[netip.Addr]ShedState{loopback: {Identity: alpha, Policy: []byte(`{"version":2}`)}})
		}, true},
		{"its incarnation replaced", func(e *env) SetStateResult {
			return e.loadAs(ShedIdentity{Name: "alpha", CreatedAt: t0.Add(time.Second)}, false, entry("api.example.test"))
		}, true},
		{"rule kept, others changed", func(e *env) SetStateResult {
			return e.load(entry("api.example.test"), entry("alt.example.test"))
		}, false},
		{"same state again", func(e *env) SetStateResult { return e.load(entry("api.example.test")) }, false},
		{"id gained, same incarnation", func(e *env) SetStateResult {
			return e.loadAs(ShedIdentity{Name: "alpha", CreatedAt: t0, ID: "later"}, false, entry("api.example.test"))
		}, false},
		{"rule removed but audit on", func(e *env) SetStateResult { return e.loadAs(alpha, true, entry("alt.example.test")) }, false},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			e := newEnv(t)
			e.load(entry("api.example.test"))
			conn, br := openStream(t, e, "api.example.test")
			res := c.next(e)
			if !c.closed {
				if res.Closed != 0 {
					t.Fatalf("closed %d", res.Closed)
				}
				for i := 0; i < 3; i++ {
					readEvent(t, br)
				}
				return
			}
			if res.Closed != 1 {
				t.Fatalf("closed %d, want 1", res.Closed)
			}
			// SetState has returned: the connection is already gone.
			expectEnded(t, conn)
			r := e.sink.wait(t, "close", func(r Record) bool { return r.Event == EventClose && r.Protocol == ProtoTLS })
			if r.Reason != ReasonRevoked || !r.Of(alpha) {
				t.Fatalf("close line %+v", r)
			}
			waitConns(t, e, 0)
		})
	}
}

func TestRevokeKeptAliveHTTP(t *testing.T) {
	e := newEnv(t)
	e.load(entry("api.example.test"), entry("alt.example.test"))
	_, send, ended := e.httpConn()
	if resp := send("GET / HTTP/1.1\r\nHost: api.example.test\r\n\r\n"); resp.StatusCode != 200 {
		t.Fatalf("status %d", resp.StatusCode)
	} else {
		_ = body(t, resp)
	}
	res := e.load(entry("alt.example.test"))
	if res.Closed != 1 {
		t.Fatalf("closed %d, want the upstream leg", res.Closed)
	}
	resp := send("GET / HTTP/1.1\r\nHost: api.example.test\r\n\r\n")
	if resp.StatusCode != http.StatusForbidden {
		t.Fatalf("status %d after the rule was removed", resp.StatusCode)
	}
	_ = body(t, resp)
	ended()
	if n := len(e.upReqs()); n != 1 {
		t.Fatalf("upstream saw %d requests", n)
	}
}

func TestKeptAliveHTTPSurvivesUnrelatedChange(t *testing.T) {
	e := newEnv(t)
	e.load(entry("api.example.test"))
	_, send, _ := e.httpConn()
	for i := 0; i < 2; i++ {
		resp := send("GET / HTTP/1.1\r\nHost: api.example.test\r\n\r\n")
		if resp.StatusCode != 200 {
			t.Fatalf("request %d: status %d", i, resp.StatusCode)
		}
		_ = body(t, resp)
		if i == 0 {
			if res := e.load(entry("api.example.test"), entry("alt.example.test")); res.Closed != 0 {
				t.Fatalf("closed %d", res.Closed)
			}
		}
	}
	if d := e.dialLog(); len(d) != 1 {
		t.Fatalf("dialled %v: the upstream connection was not kept", d)
	}
}

func TestRevokeHTTPSessionWithShed(t *testing.T) {
	e := newEnv(t)
	e.load(entry("api.example.test"))
	c := e.connect(e.g.Addrs().HTTP)
	br := bufio.NewReader(c)
	resp := get(t, c, br, "GET / HTTP/1.1\r\nHost: api.example.test\r\n\r\n")
	_ = body(t, resp)
	res := e.setState(nil)
	if res.Closed != 2 {
		t.Fatalf("closed %d, want the session and its leg", res.Closed)
	}
	expectEnded(t, c)
}

func TestRevokeTCPAndMemory(t *testing.T) {
	e := newEnv(t)
	e.load(entry("db.example.test", 5432))
	if _, err := e.query("udp", "db.example.test", dns.TypeA); err != nil {
		t.Fatal(err)
	}
	e.setOrigDst(netip.MustParseAddrPort("127.0.0.3:5432"))
	conn := e.connect(e.g.Addrs().TCP)
	if _, err := io.WriteString(conn, "x"); err != nil {
		t.Fatal(err)
	}
	buf := make([]byte, 1)
	_ = conn.SetReadDeadline(time.Now().Add(3 * time.Second))
	if _, err := io.ReadFull(conn, buf); err != nil {
		t.Fatal(err)
	}
	if res := e.load(entry("api.example.test")); res.Closed != 1 {
		t.Fatalf("closed %d", res.Closed)
	}
	expectEnded(t, conn)
	// The rule comes back: the old resolution was forgotten with it, so a
	// connection needs a fresh lookup.
	e.load(entry("db.example.test", 5432))
	e.expectResetAt(e.g.Addrs().TCP, nil)
	e.sink.wait(t, "not resolved", isDecision(ProtoTCP, VerdictDeny, ReasonNotResolved))
}

func TestIncarnationChangeDropsMemory(t *testing.T) {
	e := newEnv(t)
	e.load(entry("db.example.test", 5432))
	if _, err := e.query("udp", "db.example.test", dns.TypeA); err != nil {
		t.Fatal(err)
	}
	// The same name at the same address, created again.
	next := ShedIdentity{Name: "alpha", CreatedAt: t0.Add(time.Minute)}
	e.loadAs(next, false, entry("db.example.test", 5432))
	e.setOrigDst(netip.MustParseAddrPort("127.0.0.3:5432"))
	e.expectResetAt(e.g.Addrs().TCP, nil)
	r := e.sink.wait(t, "not resolved", isDecision(ProtoTCP, VerdictDeny, ReasonNotResolved))
	if !r.Of(next) || r.Of(alpha) {
		t.Fatalf("decision names %+v", r)
	}
	if st := e.g.Status()[loopback]; !st.Identity.SameIncarnation(next) {
		t.Fatalf("status %+v", st)
	}
}

// Connections opening while states change: after a state that removes the
// rule, nothing admitted under the old one is left open.
func TestRevocationRacesAdmission(t *testing.T) {
	e := newEnv(t)
	for round := 0; round < 10; round++ {
		e.load(entry("api.example.test"))
		var wg sync.WaitGroup
		for i := 0; i < 6; i++ {
			wg.Add(1)
			go func() {
				defer wg.Done()
				c, err := e.tlsConn("api.example.test")
				if err != nil {
					return
				}
				defer c.Close()
				_, _ = io.WriteString(c, "GET /stream HTTP/1.1\r\nHost: api.example.test\r\n\r\n")
				_ = c.SetReadDeadline(time.Now().Add(20 * time.Second))
				_, _ = io.Copy(io.Discard, c)
			}()
		}
		time.Sleep(time.Duration(round) * 3 * time.Millisecond)
		e.load(entry("alt.example.test"))
		done := make(chan struct{})
		go func() { wg.Wait(); close(done) }()
		select {
		case <-done:
		case <-time.After(5 * time.Second):
			t.Fatalf("round %d: a connection outlived its rule", round)
		}
		waitConns(t, e, 0)
	}
}
