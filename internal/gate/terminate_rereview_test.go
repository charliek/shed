package gate

import (
	"bufio"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/netip"
	"strings"
	"syscall"
	"testing"
	"time"

	"github.com/charliek/shed/internal/gate/policy"
)

// Plan 045 C1, re-review: the cases it found.

// A credential bound to User-Agent: the guest's two User-Agent fields
// reach the handler as two (Request.Write would write only the first), so
// the request is refused as a bound header given twice; one is swapped.
func TestTerminatedRepeatedUserAgentRefused(t *testing.T) {
	ce := newCredEnv(t, false)
	ua := []policy.Credential{{Name: "forge", Placeholder: phForge, Rules: []policy.CredentialRule{
		{Host: "api.example.test", Header: "User-Agent", Scheme: "raw"}}}}
	ce.setState(map[netip.Addr]ShedState{loopback: ce.shedState(loopback, alpha, false, stdEntries(), ua, stdValues()[:1])})
	ce.refusedRaw(t, "listener", "GET /ua2 HTTP/1.1\r\nHost: api.example.test\r\nUser-Agent: "+phForge+"\r\nUser-Agent: "+phForge+"\r\n\r\n")
	ce.refusedRaw(t, "listener", "GET /ua3 HTTP/1.1\r\nHost: api.example.test\r\nUser-Agent: other\r\nUser-Agent: "+phForge+"\r\n\r\n")
	ce.noUpstreamHit(t, "/ua2", "/ua3")
	c, err := ce.guestTLS("listener", loopback, "api.example.test", []string{"http/1.1"}, false)
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	if resp, _ := rawExchange(t, c, "GET /ua1 HTTP/1.1\r\nHost: api.example.test\r\nUser-Agent: "+phForge+"\r\n\r\n"); resp.StatusCode != http.StatusOK {
		t.Fatalf("status %d", resp.StatusCode)
	}
	if got := ce.lastTo(t, "/ua1").header.Values("User-Agent"); len(got) != 1 || got[0] != valForge {
		t.Fatalf("the upstream got User-Agent %q", got)
	}
}

// A folded head is refused at the fold, never parsed: the gate answers
// while the guest's head is still open (a parser would wait for its end,
// past the head limit).
func TestTerminatedFoldRefusedBeforeTheHeadEnds(t *testing.T) {
	ce := newCredEnv(t, false)
	ce.loadStd()
	c, err := ce.guestTLS("listener", loopback, "api.example.test", []string{"http/1.1"}, false)
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	_ = c.SetDeadline(time.Now().Add(5 * time.Second))
	if _, err := io.WriteString(c, "POST /fold HTTP/1.1\r\nHost: api.example.test\r\nX-A: a\r\n b\r\n"); err != nil {
		t.Fatal(err)
	}
	// The head goes on past the fold, unended. The gate may already have
	// answered and closed (it answers at the fold and the connection ends
	// after its answer), so this write may meet the close: a reset or a
	// broken pipe is the gate's answer arriving first, not a failure.
	if _, err := io.WriteString(c, "X-Pad: "+strings.Repeat("p", 4<<10)); err != nil &&
		!errors.Is(err, syscall.EPIPE) && !errors.Is(err, syscall.ECONNRESET) {
		t.Fatal(err)
	}
	resp, err := http.ReadResponse(bufio.NewReader(c), nil)
	if err != nil {
		t.Fatalf("no answer while the head is open: %v", err)
	}
	if b := body(t, resp); resp.StatusCode != http.StatusForbidden || b != msgRefused {
		t.Fatalf("%d %q", resp.StatusCode, b)
	}
	ce.noUpstreamHit(t, "/fold", "/")
	ce.sink.wait(t, "the refusal", func(r Record) bool {
		return r.Verdict == VerdictDeny && r.Reason == ReasonBadRequest && r.Method == http.MethodPost
	})
}

// A WebSocket upgrade pipelined behind another request, with its first
// frame bytes in the same write: the earlier request's completion is never
// taken as the upgrade's, and the bytes after the upgrade are carried.
func TestTerminatedPipelinedUpgrade(t *testing.T) {
	ce := newCredEnv(t, false)
	ce.loadStd()
	for i := 0; i < 20; i++ {
		c, err := ce.guestTLS("listener", loopback, "api.example.test", []string{"http/1.1"}, false)
		if err != nil {
			t.Fatal(err)
		}
		_ = c.SetDeadline(time.Now().Add(5 * time.Second))
		br := bufio.NewReader(c)
		if _, err := io.WriteString(c, "GET /first HTTP/1.1\r\nHost: api.example.test\r\n\r\n"+
			"GET /ws HTTP/1.1\r\nHost: api.example.test\r\nConnection: Upgrade\r\nUpgrade: websocket\r\n\r\nhello"); err != nil {
			t.Fatal(err)
		}
		r1, err := http.ReadResponse(br, nil)
		if err != nil || r1.StatusCode != http.StatusOK {
			t.Fatalf("first: %v %v", r1, err)
		}
		_ = body(t, r1)
		r2, err := http.ReadResponse(br, nil)
		if err != nil || r2.StatusCode != http.StatusSwitchingProtocols {
			t.Fatalf("upgrade: %v %v", r2, err)
		}
		buf := make([]byte, 5)
		if _, err := io.ReadFull(br, buf); err != nil || string(buf) != "hello" {
			t.Fatalf("echo %q %v", buf, err)
		}
		_ = c.Close()
	}
}

// An HTTP/1.1 request whose upstream never answers gets the fixed 502 (the
// guest's connection is not reset before it), audited as the timeout.
func TestTerminatedH1StallGetsTheFixed502(t *testing.T) {
	ce := newCredEnv(t, false, func(c *Config) { c.Limits.StreamIdleTimeout = 400 * time.Millisecond })
	ce.loadStd()
	c, err := ce.guestTLS("listener", loopback, "api.example.test", []string{"http/1.1"}, false)
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	_ = c.SetDeadline(time.Now().Add(5 * time.Second))
	resp, b := rawExchange(t, c, "GET /stall-head HTTP/1.1\r\nHost: api.example.test\r\n\r\n")
	if resp.StatusCode != http.StatusBadGateway || b != msgUpstream {
		t.Fatalf("%d %q", resp.StatusCode, b)
	}
	ce.sink.wait(t, "the timeout", isDecision(ProtoTLS, VerdictDeny, ReasonTimeout))
}

// A malformed created_at is never quoted.
func TestIdentityDecodesWithFixedErrors(t *testing.T) {
	const s = "SENTINELnotatime"
	for _, doc := range []string{
		`{"name":"a","created_at":"` + s + `"}`,
		`{"name":"a","Created_At":"2026-01-01T00:00:00Z","` + s + `":1}`,
		`{"name":"a","name":"` + s + `"}`,
		`{"name":["` + s + `"]}`,
	} {
		var id ShedIdentity
		err := json.Unmarshal([]byte(doc), &id)
		if err == nil || strings.Contains(err.Error(), "SENTINEL") {
			t.Fatalf("%s: %v", doc, err)
		}
	}
	var id ShedIdentity
	if err := json.Unmarshal([]byte(`{"name":"a","created_at":"2026-01-01T00:00:00.5Z","id":"x"}`), &id); err != nil ||
		id.Name != "a" || id.ID != "x" || !id.CreatedAt.Equal(time.Date(2026, 1, 1, 0, 0, 0, 5e8, time.UTC)) {
		t.Fatalf("%+v %v", id, err)
	}
}

// One incarnation loaded at one address and refused (an invalid policy) at
// another: the loaded one is refused too, and its pool, idle connections
// included, is closed.
func TestSharedIdentityWithARefusedCopyClosesThePool(t *testing.T) {
	ce := newCredEnv(t, false)
	st := ce.loadStd()
	cl := ce.client("listener", loopback, true)
	do(t, cl, http.MethodGet, "https://api.example.test/idle", nil)
	cl.CloseIdleConnections()
	ce.g.mu.Lock()
	up := ce.g.sheds[loopback].up
	ce.g.mu.Unlock()
	if up.open() == 0 {
		t.Fatal("no idle upstream connection")
	}
	bad := st
	bad.Policy = []byte(`not json`)
	res := ce.setState(map[netip.Addr]ShedState{loopback: st, netip.MustParseAddr("127.0.0.2"): bad})
	if r := res.Sheds[loopback]; r.State != ShedRefused || r.Reason != reasonSharedIdentity {
		t.Fatalf("%+v", r)
	}
	if up.open() != 0 {
		t.Fatalf("%d upstream connections left", up.open())
	}
}
