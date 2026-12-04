package gate

import (
	"bufio"
	"errors"
	"io"
	"net/http"
	"slices"
	"strings"
	"testing"
	"time"
)

func (e *env) httpConn() (*bufio.Reader, func(string) *http.Response, func()) {
	c := e.connect(e.g.Addrs().HTTP)
	br := bufio.NewReader(c)
	return br, func(raw string) *http.Response { return get(e.t, c, br, raw) }, func() { expectEOFOrReset(e.t, c) }
}

// expectEOFOrReset asserts the gate ended the connection.
func expectEOFOrReset(t *testing.T, c interface {
	Read([]byte) (int, error)
	SetReadDeadline(time.Time) error
}) {
	t.Helper()
	_ = c.SetReadDeadline(time.Now().Add(3 * time.Second))
	buf := make([]byte, 1024)
	for {
		n, err := c.Read(buf)
		if n > 0 {
			t.Fatalf("unexpected bytes after the answer: %q", buf[:n])
		}
		if err != nil {
			if strings.Contains(err.Error(), "timeout") {
				t.Fatalf("connection left open")
			}
			return
		}
	}
}

func TestHTTPAllowed(t *testing.T) {
	e := newEnv(t)
	e.load(entry("api.example.test"))
	_, send, _ := e.httpConn()
	resp := send("GET /path?q=1 HTTP/1.1\r\nHost: api.example.test\r\n\r\n")
	if resp.StatusCode != 200 || body(t, resp) != "ok api.example.test" {
		t.Fatalf("status %d", resp.StatusCode)
	}
	reqs := e.upReqs()
	if len(reqs) != 1 || reqs[0].host != "api.example.test" || reqs[0].requestURI != "/path?q=1" {
		t.Fatalf("upstream saw %+v", reqs)
	}
	if ua := reqs[0].header.Get("User-Agent"); ua != "" {
		t.Fatalf("the gate added a User-Agent %q", ua)
	}
	if d := e.dialLog(); !slices.Equal(d, []string{"127.0.0.1:80"}) {
		t.Fatalf("dialled %v", d)
	}
	r := e.sink.wait(t, "allow", isDecision(ProtoHTTP, VerdictAllow, ReasonInRules))
	if r.Host != "api.example.test" || r.Port != 80 || !r.Of(alpha) {
		t.Fatalf("decision %+v", r)
	}
}

func TestHTTPRequestBodyAndKeepAlive(t *testing.T) {
	e := newEnv(t)
	e.load(entry("api.example.test"))
	_, send, _ := e.httpConn()
	resp := send("POST /echo HTTP/1.1\r\nHost: api.example.test\r\nContent-Length: 5\r\n\r\nhello")
	if got := body(t, resp); got != "hello" {
		t.Fatalf("echo %q", got)
	}
	resp = send("POST /echo HTTP/1.1\r\nHost: api.example.test\r\nTransfer-Encoding: chunked\r\n\r\n3\r\nabc\r\n0\r\n\r\n")
	if got := body(t, resp); got != "abc" {
		t.Fatalf("chunked echo %q", got)
	}
	if d := e.dialLog(); len(d) != 1 {
		t.Fatalf("one authority dialled %d times", len(d))
	}
}

func TestHTTPSecondHostOnOneConnection(t *testing.T) {
	e := newEnv(t)
	e.load(entry("api.example.test"), entry("alt.example.test"))
	_, send, ended := e.httpConn()
	for _, h := range []string{"api.example.test", "alt.example.test", "api.example.test"} {
		resp := send("GET / HTTP/1.1\r\nHost: " + h + "\r\n\r\n")
		if got := body(t, resp); got != "ok "+h {
			t.Fatalf("%s: body %q", h, got)
		}
	}
	// Each authority got its own upstream connection: no upstream
	// connection carried two hosts.
	byConn := map[string]map[string]bool{}
	for _, r := range e.upReqs() {
		if byConn[r.conn] == nil {
			byConn[r.conn] = map[string]bool{}
		}
		byConn[r.conn][r.host] = true
	}
	for conn, hosts := range byConn {
		if len(hosts) != 1 {
			t.Fatalf("upstream connection %s carried %v", conn, hosts)
		}
	}
	if d := e.dialLog(); len(d) != 3 {
		t.Fatalf("dialled %v, want a new dial per change of authority", d)
	}
	// A host outside the rules on the same connection: 403, then closed.
	resp := send("GET / HTTP/1.1\r\nHost: other.example.test\r\n\r\n")
	if resp.StatusCode != http.StatusForbidden || !strings.Contains(body(t, resp), "other.example.test") {
		t.Fatalf("status %d", resp.StatusCode)
	}
	ended()
}

func TestHTTPRefused(t *testing.T) {
	cases := []struct {
		name, req, reason string
	}{
		{"name not in rules", "GET / HTTP/1.1\r\nHost: other.example.test\r\n\r\n", ReasonNotInRules},
		{"port in the authority not allowed", "GET / HTTP/1.1\r\nHost: api.example.test:8080\r\n\r\n", ReasonNotInRules},
		{"absolute URL disagrees with Host", "GET http://other.example.test/ HTTP/1.1\r\nHost: api.example.test\r\n\r\n", ReasonBadRequest},
		{"absolute URL port disagrees with Host", "GET http://api.example.test:8080/ HTTP/1.1\r\nHost: api.example.test\r\n\r\n", ReasonBadRequest},
		{"two Host headers", "GET / HTTP/1.1\r\nHost: api.example.test\r\nHost: other.example.test\r\n\r\n", ReasonBadRequest},
		{"two Host headers, same value", "GET / HTTP/1.1\r\nHost: api.example.test\r\nhost: api.example.test\r\n\r\n", ReasonBadRequest},
		{"CONNECT", "CONNECT api.example.test:443 HTTP/1.1\r\nHost: api.example.test:443\r\n\r\n", ReasonBadRequest},
		{"h2c upgrade", "GET / HTTP/1.1\r\nHost: api.example.test\r\nConnection: Upgrade, HTTP2-Settings\r\nUpgrade: h2c\r\nHTTP2-Settings: AAMAAABkAAQAAP__\r\n\r\n", ReasonBadRequest},
		{"h2c upgrade without settings", "GET / HTTP/1.1\r\nHost: api.example.test\r\nConnection: Upgrade\r\nUpgrade: h2c\r\n\r\n", ReasonBadRequest},
		{"https absolute URL", "GET https://api.example.test/ HTTP/1.1\r\nHost: api.example.test\r\n\r\n", ReasonBadRequest},
		{"userinfo", "GET http://user@api.example.test/ HTTP/1.1\r\nHost: api.example.test\r\n\r\n", ReasonBadRequest},
		{"no Host", "GET / HTTP/1.1\r\n\r\n", ReasonBadRequest},
		{"address literal", "GET / HTTP/1.1\r\nHost: 127.0.0.1\r\n\r\n", ReasonBadName},
		{"trailing dot", "GET / HTTP/1.1\r\nHost: api.example.test.\r\n\r\n", ReasonBadName},
		{"IPv6 literal", "GET / HTTP/1.1\r\nHost: [::1]\r\n\r\n", ReasonBadName},
		{"folded header", "GET / HTTP/1.1\r\nHost: api.example.test\r\nX-A: b\r\n c\r\n\r\n", ReasonBadRequest},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			e := newEnv(t)
			e.load(entry("api.example.test"))
			_, send, ended := e.httpConn()
			resp := send(c.req)
			if resp.StatusCode != http.StatusForbidden {
				t.Fatalf("status %d", resp.StatusCode)
			}
			_ = body(t, resp)
			ended()
			e.sink.wait(t, c.reason, isDecision(ProtoHTTP, VerdictDeny, c.reason))
			if d := e.dialLog(); len(d) != 0 {
				t.Fatalf("dialled %v", d)
			}
			if r := e.upReqs(); len(r) != 0 {
				t.Fatalf("upstream saw %v", r)
			}
		})
	}
}

func TestHTTPAuthorityIsWhatIsDialled(t *testing.T) {
	cases := []struct {
		name, req, wantHost, wantURI, wantDial string
	}{
		{"absolute URL agreeing with Host", "GET http://api.example.test/x?y=1 HTTP/1.1\r\nHost: api.example.test\r\n\r\n", "api.example.test", "/x?y=1", "127.0.0.1:80"},
		{"absolute URL, no Host (HTTP/1.0)", "GET http://api.example.test/z HTTP/1.0\r\n\r\n", "api.example.test", "/z", "127.0.0.1:80"},
		{"explicit port 80", "GET / HTTP/1.1\r\nHost: api.example.test:80\r\n\r\n", "api.example.test:80", "/", "127.0.0.1:80"},
		{"allowed port in the authority", "GET / HTTP/1.1\r\nHost: api.example.test:8080\r\n\r\n", "api.example.test:8080", "/", "127.0.0.1:8080"},
		{"upper-case name", "GET / HTTP/1.1\r\nHost: API.Example.Test\r\n\r\n", "api.example.test", "/", "127.0.0.1:80"},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			e := newEnv(t)
			e.load(entry("api.example.test", 80, 8080))
			_, send, _ := e.httpConn()
			resp := send(c.req)
			if resp.StatusCode != 200 {
				t.Fatalf("status %d", resp.StatusCode)
			}
			_ = body(t, resp)
			reqs := e.upReqs()
			if len(reqs) != 1 || reqs[0].host != c.wantHost || reqs[0].requestURI != c.wantURI {
				t.Fatalf("upstream saw %+v", reqs)
			}
			if d := e.dialLog(); !slices.Equal(d, []string{c.wantDial}) {
				t.Fatalf("dialled %v", d)
			}
		})
	}
}

func TestHTTPPipelined(t *testing.T) {
	e := newEnv(t)
	e.load(entry("api.example.test"), entry("alt.example.test"))
	c := e.connect(e.g.Addrs().HTTP)
	br := bufio.NewReader(c)
	if _, err := io.WriteString(c,
		"GET /1 HTTP/1.1\r\nHost: api.example.test\r\n\r\n"+
			"GET /2 HTTP/1.1\r\nHost: alt.example.test\r\n\r\n"+
			"GET /3 HTTP/1.1\r\nHost: other.example.test\r\n\r\n"+
			"GET /4 HTTP/1.1\r\nHost: api.example.test\r\n\r\n"); err != nil {
		t.Fatal(err)
	}
	_ = c.SetReadDeadline(time.Now().Add(5 * time.Second))
	for i, want := range []int{200, 200, 403} {
		resp, err := http.ReadResponse(br, nil)
		if err != nil {
			t.Fatalf("response %d: %v", i, err)
		}
		_ = body(t, resp)
		if resp.StatusCode != want {
			t.Fatalf("response %d: status %d, want %d", i, resp.StatusCode, want)
		}
	}
	if _, err := http.ReadResponse(br, nil); err == nil {
		t.Fatalf("the request after the refusal was answered")
	}
	var uris []string
	for _, r := range e.upReqs() {
		uris = append(uris, r.host+r.requestURI)
	}
	if !slices.Equal(uris, []string{"api.example.test/1", "alt.example.test/2"}) {
		t.Fatalf("upstream saw %v", uris)
	}
}

func TestHTTPNotHTTPIsReset(t *testing.T) {
	cases := []struct{ name, bytes string }{
		{"TLS on the HTTP port", "\x16\x03\x01\x00\x05\x01\x00\x00\x01\x00"},
		{"HTTP/2 preface", "PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n"},
		{"garbage", "hello there\r\n\r\n"},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			e := newEnv(t)
			e.load(entry("api.example.test"))
			conn := e.connect(e.g.Addrs().HTTP)
			if _, err := io.WriteString(conn, c.bytes); err != nil {
				t.Fatal(err)
			}
			expectReset(t, conn)
			e.sink.wait(t, "not_http", isDecision(ProtoHTTP, VerdictDeny, ReasonNotHTTP))
		})
	}
}

func TestHTTPHeadTimeoutIsReset(t *testing.T) {
	e := newEnv(t, func(cfg *Config) { cfg.Limits.HeadTimeout = 300 * time.Millisecond })
	e.load(entry("api.example.test"))
	conn := e.connect(e.g.Addrs().HTTP)
	_, _ = io.WriteString(conn, "GET / HTTP/1.1\r\nHost: api.exa")
	expectReset(t, conn)
	e.sink.wait(t, "timeout", isDecision(ProtoHTTP, VerdictDeny, ReasonTimeout))
}

func TestHTTPWebSocket(t *testing.T) {
	e := newEnv(t)
	e.load(entry("ws.example.test"))
	c := e.connect(e.g.Addrs().HTTP)
	br := bufio.NewReader(c)
	resp := get(t, c, br, "GET /ws HTTP/1.1\r\nHost: ws.example.test\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\nSec-WebSocket-Version: 13\r\n\r\n")
	if resp.StatusCode != http.StatusSwitchingProtocols {
		t.Fatalf("status %d", resp.StatusCode)
	}
	for _, msg := range []string{"hello", "again"} {
		if _, err := io.WriteString(c, msg); err != nil {
			t.Fatal(err)
		}
		buf := make([]byte, len(msg))
		if _, err := io.ReadFull(br, buf); err != nil || string(buf) != msg {
			t.Fatalf("echo %q %v", buf, err)
		}
	}
	reqs := e.upReqs()
	if len(reqs) != 1 || reqs[0].host != "ws.example.test" {
		t.Fatalf("upstream saw %+v", reqs)
	}
}

func TestHTTPWebSocketCheckedFirst(t *testing.T) {
	e := newEnv(t)
	e.load(entry("api.example.test"))
	_, send, ended := e.httpConn()
	resp := send("GET /ws HTTP/1.1\r\nHost: ws.example.test\r\nUpgrade: websocket\r\nConnection: Upgrade\r\n\r\n")
	if resp.StatusCode != http.StatusForbidden {
		t.Fatalf("status %d", resp.StatusCode)
	}
	_ = body(t, resp)
	ended()
	if r := e.upReqs(); len(r) != 0 {
		t.Fatalf("upstream saw %v", r)
	}
}

func TestHTTPUpstreamClosedKeptAlive(t *testing.T) {
	e := newEnv(t)
	e.load(entry("api.example.test"))
	_, send, _ := e.httpConn()
	resp := send("GET / HTTP/1.1\r\nHost: api.example.test\r\n\r\n")
	_ = body(t, resp)
	// The upstream drops its idle connection; the next request is sent
	// again on a new one.
	e.httpUp.CloseClientConnections()
	time.Sleep(50 * time.Millisecond)
	resp = send("GET /again HTTP/1.1\r\nHost: api.example.test\r\n\r\n")
	if resp.StatusCode != 200 || body(t, resp) != "ok api.example.test" {
		t.Fatalf("status %d", resp.StatusCode)
	}
	if d := e.dialLog(); len(d) != 2 {
		t.Fatalf("dialled %v", d)
	}
}

func TestHTTPUnreachable(t *testing.T) {
	e := newEnv(t)
	e.load(entry("nowhere.example.test"))
	_, send, ended := e.httpConn()
	resp := send("GET / HTTP/1.1\r\nHost: nowhere.example.test\r\n\r\n")
	if resp.StatusCode != http.StatusBadGateway {
		t.Fatalf("status %d", resp.StatusCode)
	}
	_ = body(t, resp)
	ended()
	e.sink.wait(t, "no address", isDecision(ProtoHTTP, VerdictDeny, ReasonNoAddress))
}

// TestHTTPReplayOnlySafeRequests: when a kept-alive upstream connection
// fails with no answer, the upstream may still have acted on the request.
// A bodyless POST is sent once and never again; a GET may be repeated.
func TestHTTPReplayOnlySafeRequests(t *testing.T) {
	for _, c := range []struct {
		method string
		want   int
	}{{http.MethodPost, 1}, {http.MethodGet, 2}} {
		t.Run(c.method, func(t *testing.T) {
			e := newEnv(t)
			e.load(entry("api.example.test"))
			conn := e.connect(e.g.Addrs().HTTP)
			br := bufio.NewReader(conn)
			resp := get(t, conn, br, "GET / HTTP/1.1\r\nHost: api.example.test\r\n\r\n")
			_ = body(t, resp) // the upstream connection is now kept alive
			if _, err := io.WriteString(conn, c.method+" /enqueue HTTP/1.1\r\nHost: api.example.test\r\nContent-Length: 0\r\n\r\n"); err != nil {
				t.Fatal(err)
			}
			_ = conn.SetReadDeadline(time.Now().Add(5 * time.Second))
			if resp, err := http.ReadResponse(br, nil); err == nil {
				t.Fatalf("an answer the upstream never gave: %d", resp.StatusCode)
			}
			n := 0
			for _, r := range e.upReqs() {
				if r.requestURI == "/enqueue" {
					n++
				}
			}
			if n != c.want {
				t.Fatalf("the upstream acted on %s %d times, want %d", c.method, n, c.want)
			}
		})
	}
}

// TestHTTPExpectContinue: a guest that waits for 100 Continue before it
// sends its body gets it from the upstream through the gate.
func TestHTTPExpectContinue(t *testing.T) {
	e := newEnv(t)
	e.load(entry("api.example.test"))
	conn := e.connect(e.g.Addrs().HTTP)
	br := bufio.NewReader(conn)
	if _, err := io.WriteString(conn, "POST /echo HTTP/1.1\r\nHost: api.example.test\r\nContent-Length: 5\r\nExpect: 100-continue\r\n\r\n"); err != nil {
		t.Fatal(err)
	}
	_ = conn.SetReadDeadline(time.Now().Add(3 * time.Second))
	resp, err := http.ReadResponse(br, nil)
	if err != nil || resp.StatusCode != http.StatusContinue {
		t.Fatalf("want 100 Continue before the body, got %v %v", resp, err)
	}
	if _, err := io.WriteString(conn, "hello"); err != nil {
		t.Fatal(err)
	}
	resp, err = http.ReadResponse(br, nil)
	if err != nil || resp.StatusCode != 200 {
		t.Fatalf("final answer %v %v", resp, err)
	}
	if b := body(t, resp); b != "hello" {
		t.Fatalf("body %q", b)
	}
	// The connection is still good for the next request.
	resp = get(t, conn, br, "GET / HTTP/1.1\r\nHost: api.example.test\r\n\r\n")
	if b := body(t, resp); b != "ok api.example.test" {
		t.Fatalf("next request: %q", b)
	}
}

// TestHTTPShortUploadEndsPromptly: a guest that declares a body, sends part
// of it and closes its side ends the exchange at once: the upstream is told
// the request ended (its write side closed), answers or closes, and the
// connection and its slot are freed, not held until the idle limit.
func TestHTTPShortUploadEndsPromptly(t *testing.T) {
	e := newEnv(t, func(cfg *Config) { cfg.Limits.StreamIdleTimeout = time.Minute })
	e.load(entry("api.example.test"))
	conn := e.connect(e.g.Addrs().HTTP)
	if _, err := io.WriteString(conn, "POST / HTTP/1.1\r\nHost: api.example.test\r\nContent-Length: 100\r\n\r\nabc"); err != nil {
		t.Fatal(err)
	}
	if err := conn.CloseWrite(); err != nil {
		t.Fatal(err)
	}
	start := time.Now()
	_ = conn.SetReadDeadline(time.Now().Add(5 * time.Second))
	_, err := io.ReadAll(conn)
	var ne interface{ Timeout() bool }
	if errors.As(err, &ne) && ne.Timeout() {
		t.Fatalf("the connection was held after the short upload")
	}
	if el := time.Since(start); el > 3*time.Second {
		t.Fatalf("ended after %v", el)
	}
	waitConns(t, e, 0)
}

// TestHTTPEarlyAnswerDuringUpload: an upstream that answers before reading
// the body reaches a guest that has not sent it.
func TestHTTPEarlyAnswerDuringUpload(t *testing.T) {
	e := newEnv(t)
	e.load(entry("api.example.test"))
	conn := e.connect(e.g.Addrs().HTTP)
	br := bufio.NewReader(conn)
	if _, err := io.WriteString(conn, "POST /early HTTP/1.1\r\nHost: api.example.test\r\nContent-Length: 1000000\r\n\r\nsome"); err != nil {
		t.Fatal(err)
	}
	_ = conn.SetReadDeadline(time.Now().Add(3 * time.Second))
	resp, err := http.ReadResponse(br, nil)
	if err != nil || resp.StatusCode != http.StatusRequestEntityTooLarge {
		t.Fatalf("want the early 413, got %v %v", resp, err)
	}
	_ = body(t, resp)
	// The rest of that body never comes: the connection ends.
	expectEOFOrReset(t, conn)
}
