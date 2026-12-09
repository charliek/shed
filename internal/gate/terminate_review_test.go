package gate

import (
	"bufio"
	"bytes"
	"crypto/tls"
	"io"
	"net/http"
	"net/netip"
	"strings"
	"testing"
	"time"

	"golang.org/x/net/http2"
	"golang.org/x/net/http2/hpack"

	"github.com/charliek/shed/internal/gate/policy"
)

// Plan 045 C1, review round 1: the cases the reviews found.

// mark is the number of records the sink holds now.
func (m *memSink) mark() int {
	m.mu.Lock()
	defer m.mu.Unlock()
	return len(m.recs)
}

// waitFrom is wait over the records appended since from.
func (m *memSink) waitFrom(t *testing.T, what string, from int, pred func(Record) bool) Record {
	t.Helper()
	deadline := time.Now().Add(3 * time.Second)
	for {
		all := m.all()
		if from <= len(all) {
			for _, r := range all[from:] {
				if pred(r) {
					return r
				}
			}
		}
		if time.Now().After(deadline) {
			t.Fatalf("no audit record %s after record %d; have:\n%s", what, from, m.text())
		}
		time.Sleep(10 * time.Millisecond)
	}
}

// noUpstreamHit fails if the upstream got a request for any of paths.
func (ce *credEnv) noUpstreamHit(t *testing.T, paths ...string) {
	t.Helper()
	for _, r := range ce.upGot() {
		for _, p := range paths {
			if r.path == p {
				t.Fatalf("a refused request reached the upstream: %s", p)
			}
		}
	}
}

// refusedRaw sends raw on a fresh HTTP/1.1 terminated connection to
// api.example.test and wants the gate's 403.
func (ce *credEnv) refusedRaw(t *testing.T, fe, raw string) {
	t.Helper()
	c, err := ce.guestTLS(fe, loopback, "api.example.test", []string{"http/1.1"}, false)
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	resp, b := rawExchange(t, c, raw)
	if resp.StatusCode != http.StatusForbidden || b != msgRefused {
		t.Fatalf("%q: %d %q", raw, resp.StatusCode, b)
	}
}

// sol 3, neon 5: the request target and the Host field must both name the
// server; net/http keeps only one of them, so the gate reads the head
// itself on HTTP/1.1 and checks the Host field beside :authority on h2.
func TestTerminatedHostFieldsMustAgree(t *testing.T) {
	for _, fe := range frontEnds {
		t.Run(fe, func(t *testing.T) {
			ce := newCredEnv(t, false)
			ce.loadStd()
			for _, raw := range []string{
				"GET https://api.example.test/h1 HTTP/1.1\r\nHost: alt.example.test\r\nAuthorization: Bearer " + phForge + "\r\n\r\n",
				"GET https://api.example.test:443/h2 HTTP/1.1\r\nHost: alt.example.test:443\r\n\r\n",
				"GET https://api.example.test/h3 HTTP/1.1\r\n\r\n",
				"GET /h4 HTTP/1.0\r\n\r\n",
			} {
				ce.refusedRaw(t, fe, raw)
			}
			ce.noUpstreamHit(t, "/h1", "/h2", "/h3", "/h4")

			// h2: a Host field beside :authority.
			for _, c := range []struct {
				host string
				want int
			}{{"alt.example.test", http.StatusForbidden}, {"api.example.test", http.StatusOK}} {
				tc, err := ce.guestTLS(fe, loopback, "api.example.test", []string{"h2"}, false)
				if err != nil {
					t.Fatal(err)
				}
				st := h2Get(t, tc, [][2]string{
					{":method", "GET"}, {":scheme", "https"}, {":authority", "api.example.test"},
					{":path", "/h2host-" + c.host}, {"host", c.host}, {"authorization", "Bearer " + phForge},
				})
				_ = tc.Close()
				if st != c.want {
					t.Fatalf("h2 with host %s: %d, want %d", c.host, st, c.want)
				}
			}
			ce.noUpstreamHit(t, "/h2host-alt.example.test")
			if got := ce.lastTo(t, "/h2host-api.example.test"); got.header.Get("Authorization") != "Bearer "+valForge {
				t.Fatal("the agreeing h2 request was not swapped")
			}
		})
	}
}

// h2Get sends one request on a fresh h2 connection, field by field as
// given, and returns the answer's status.
func h2Get(t *testing.T, c *tls.Conn, fields [][2]string) int {
	t.Helper()
	_ = c.SetDeadline(time.Now().Add(5 * time.Second))
	if _, err := io.WriteString(c, http2.ClientPreface); err != nil {
		t.Fatal(err)
	}
	fr := http2.NewFramer(c, c)
	fr.ReadMetaHeaders = hpack.NewDecoder(4096, nil)
	if err := fr.WriteSettings(); err != nil {
		t.Fatal(err)
	}
	var block bytes.Buffer
	enc := hpack.NewEncoder(&block)
	for _, f := range fields {
		_ = enc.WriteField(hpack.HeaderField{Name: f[0], Value: f[1]})
	}
	if err := fr.WriteHeaders(http2.HeadersFrameParam{StreamID: 1, BlockFragment: block.Bytes(), EndStream: true, EndHeaders: true}); err != nil {
		t.Fatal(err)
	}
	for {
		f, err := fr.ReadFrame()
		if err != nil {
			t.Fatalf("h2: %v", err)
		}
		switch f := f.(type) {
		case *http2.SettingsFrame:
			if !f.IsAck() {
				_ = fr.WriteSettingsAck()
			}
		case *http2.MetaHeadersFrame:
			if f.StreamID == 1 {
				for _, hf := range f.Fields {
					if hf.Name == ":status" {
						var n int
						for _, ch := range hf.Value {
							n = n*10 + int(ch-'0')
						}
						return n
					}
				}
			}
		case *http2.RSTStreamFrame:
			if f.StreamID == 1 {
				return -1
			}
		case *http2.GoAwayFrame:
			return -2
		}
	}
}

// sol 6: a folded line is refused before net/http unfolds it into the
// exact placeholder form; a scheme word with a non-ASCII letter that folds
// to an ASCII one is not the word.
func TestTerminatedFoldsRefusedAndSchemeWordsASCII(t *testing.T) {
	for _, fe := range frontEnds {
		t.Run(fe, func(t *testing.T) {
			ce := newCredEnv(t, false)
			ce.loadStd()
			for _, raw := range []string{
				"GET /f1 HTTP/1.1\r\nHost: api.example.test\r\nAuthorization: Bearer\r\n " + phForge + "\r\n\r\n",
				"GET /f2 HTTP/1.1\r\nHost: api.example.test\r\nX-Api-Key:\r\n\t" + phModel + "\r\n\r\n",
				"GET /f3 HTTP/1.1\r\nHost: api.example.test\r\nX-Other: a\r\n b\r\n\r\n",
			} {
				ce.refusedRaw(t, fe, raw)
			}
			ce.noUpstreamHit(t, "/f1", "/f2", "/f3")
			c, err := ce.guestTLS(fe, loopback, "api.example.test", []string{"http/1.1"}, false)
			if err != nil {
				t.Fatal(err)
			}
			kelvin := "toKen " + phForge
			resp, _ := rawExchange(t, c, "GET /kelvin HTTP/1.1\r\nHost: api.example.test\r\nAuthorization: "+kelvin+"\r\n\r\n")
			if resp.StatusCode != http.StatusOK {
				t.Fatalf("status %d", resp.StatusCode)
			}
			if got := ce.lastTo(t, "/kelvin").header.Get("Authorization"); got != kelvin {
				t.Fatalf("the upstream got %q", got)
			}
		})
	}
}

// sol 5: a WebSocket is cut when the binding its upgrade was swapped by
// goes, though its credential stays bound to the host on another header.
func TestTerminatedWebSocketCutWhenItsBindingGoes(t *testing.T) {
	for _, fe := range frontEnds {
		t.Run(fe, func(t *testing.T) {
			ce := newCredEnv(t, false)
			two := []policy.Credential{{Name: "forge", Placeholder: phForge, Rules: []policy.CredentialRule{
				{Host: "api.example.test", Header: "Authorization", Scheme: "bearer"},
				{Host: "api.example.test", Header: "X-Other", Scheme: "raw"},
			}}}
			st := ce.shedState(loopback, alpha, false, stdEntries(), two, stdValues()[:1])
			ce.setState(map[netip.Addr]ShedState{loopback: st})
			ws, err := ce.guestTLS(fe, loopback, "api.example.test", []string{"http/1.1"}, false)
			if err != nil {
				t.Fatal(err)
			}
			resp := get(t, ws, bufio.NewReader(ws), "GET /ws HTTP/1.1\r\nHost: api.example.test\r\nConnection: Upgrade\r\nUpgrade: websocket\r\nAuthorization: Bearer "+phForge+"\r\n\r\n")
			if resp.StatusCode != http.StatusSwitchingProtocols {
				t.Fatalf("status %d", resp.StatusCode)
			}
			// The same state again keeps it.
			st.Credentials = &CredentialSet{Keep: true}
			if res := ce.setState(map[netip.Addr]ShedState{loopback: st}); res.Closed != 0 {
				t.Fatalf("an unchanged state closed %d", res.Closed)
			}
			// The Authorization rule goes; X-Other stays.
			st.Policy = credPolicy(t, false, stdEntries(), []policy.Credential{{Name: "forge", Placeholder: phForge,
				Rules: []policy.CredentialRule{{Host: "api.example.test", Header: "X-Other", Scheme: "raw"}}}})
			ce.setState(map[netip.Addr]ShedState{loopback: st})
			expectEnded(t, ws)
		})
	}
	// A new value for the credential (the rule unchanged) cuts it too.
	ce := newCredEnv(t, false)
	st := ce.loadStd()
	ws, err := ce.guestTLS("listener", loopback, "api.example.test", []string{"http/1.1"}, false)
	if err != nil {
		t.Fatal(err)
	}
	resp := get(t, ws, bufio.NewReader(ws), "GET /ws HTTP/1.1\r\nHost: api.example.test\r\nConnection: Upgrade\r\nUpgrade: websocket\r\nAuthorization: Bearer "+phForge+"\r\n\r\n")
	if resp.StatusCode != http.StatusSwitchingProtocols {
		t.Fatalf("status %d", resp.StatusCode)
	}
	st.Credentials = &CredentialSet{Values: []CredentialValue{{Name: "forge", Value: "SENTINELrotated0000000000"}}}
	ce.setState(map[netip.Addr]ShedState{loopback: st})
	expectEnded(t, ws)
}

// neon 1, neon 8: an upgrade is a WebSocket only with one Upgrade field
// and the Connection field's token; the upstream's 101 must switch to it.
func TestTerminatedUpgradeRules(t *testing.T) {
	for _, fe := range frontEnds {
		t.Run(fe, func(t *testing.T) {
			ce := newCredEnv(t, false)
			ce.loadStd()
			for _, raw := range []string{
				"GET /u1 HTTP/1.1\r\nHost: api.example.test\r\nUpgrade: websocket\r\n\r\n",
				"GET /u2 HTTP/1.1\r\nHost: api.example.test\r\nConnection: Upgrade\r\nUpgrade:\r\nUpgrade: websocket\r\n\r\n",
				"GET /u3 HTTP/1.1\r\nHost: api.example.test\r\nConnection: Upgrade\r\nUpgrade: websocket\r\nUpgrade: websocket\r\n\r\n",
				"GET /u4 HTTP/1.1\r\nHost: api.example.test\r\nConnection: Upgrade\r\nUpgrade: websocket, h2c\r\n\r\n",
			} {
				ce.refusedRaw(t, fe, raw)
			}
			ce.noUpstreamHit(t, "/u1", "/u2", "/u3", "/u4")
			for _, path := range []string{"/ws-bare", "/ws-other"} {
				c, err := ce.guestTLS(fe, loopback, "api.example.test", []string{"http/1.1"}, false)
				if err != nil {
					t.Fatal(err)
				}
				resp, b := rawExchange(t, c, "GET "+path+" HTTP/1.1\r\nHost: api.example.test\r\nConnection: Upgrade\r\nUpgrade: websocket\r\n\r\n")
				if resp.StatusCode != http.StatusBadGateway || b != msgUpstream {
					t.Fatalf("%s: %d %q", path, resp.StatusCode, b)
				}
				_ = c.Close()
			}
		})
	}
}

// sol 7, neon 7: an upstream that cannot be dialled is audited with the
// dial's own reason; the guest still gets the fixed 502.
func TestTerminatedDialReasonAudited(t *testing.T) {
	ce := newCredEnv(t, false)
	ce.loadStd()
	ce.dns.setA("api.example.test", 300, "10.1.2.3")
	from := ce.sink.mark()
	c := ce.client("listener", loopback, true)
	resp, b := do(t, c, http.MethodGet, "https://api.example.test/blocked", nil)
	if resp.StatusCode != http.StatusBadGateway || b != msgUpstream {
		t.Fatalf("%d %q", resp.StatusCode, b)
	}
	ce.sink.waitFrom(t, "blocked_address", from, func(r Record) bool {
		return r.Protocol == ProtoTLS && r.Verdict == VerdictDeny && r.Reason == ReasonBlockedAddress && r.Method == http.MethodGet
	})
}

// sol 8: an upstream that stalls is cut at the idle limit, and its slot
// freed: a WebSocket whose upstream neither reads nor writes (the splice
// blocked on the upstream, the guest's idle cut never reached), and a
// request whose upstream never answers.
func TestTerminatedStalledUpstreamIsCut(t *testing.T) {
	const idle = 400 * time.Millisecond
	t.Run("websocket", func(t *testing.T) {
		ce := newCredEnv(t, false, func(c *Config) { c.Limits.StreamIdleTimeout = idle })
		ce.loadStd()
		ws, err := ce.guestTLS("listener", loopback, "api.example.test", []string{"http/1.1"}, false)
		if err != nil {
			t.Fatal(err)
		}
		br := bufio.NewReader(ws)
		resp := get(t, ws, br, "GET /ws-stall HTTP/1.1\r\nHost: api.example.test\r\nConnection: Upgrade\r\nUpgrade: websocket\r\n\r\n")
		if resp.StatusCode != http.StatusSwitchingProtocols {
			t.Fatalf("status %d", resp.StatusCode)
		}
		// The guest writes until everything between it and the upstream is
		// full.
		go func() {
			buf := bytes.Repeat([]byte("x"), 64<<10)
			for {
				_ = ws.SetWriteDeadline(time.Now().Add(10 * time.Second))
				if _, err := ws.Write(buf); err != nil {
					return
				}
			}
		}()
		start := time.Now()
		_ = ws.SetReadDeadline(time.Now().Add(10 * time.Second))
		if _, err := io.Copy(io.Discard, br); err != nil && !isClosedOrReset(err) {
			t.Fatalf("read: %v", err)
		}
		if took := time.Since(start); took > 8*time.Second {
			t.Fatalf("cut after %s", took)
		}
		waitConns(t, ce.env, 0)
	})
	t.Run("no answer", func(t *testing.T) {
		ce := newCredEnv(t, false, func(c *Config) { c.Limits.StreamIdleTimeout = idle })
		ce.loadStd()
		c := ce.client("listener", loopback, true)
		// Other streams keep the guest's h2 connection active, so the
		// connection's own idle cut never comes: only the stalled
		// request's watchdog (or its answer timeout) can end it.
		stop := make(chan struct{})
		defer close(stop)
		go func() {
			for {
				select {
				case <-stop:
					return
				case <-time.After(100 * time.Millisecond):
				}
				if resp, err := c.Get("https://api.example.test/busy"); err == nil {
					_, _ = io.Copy(io.Discard, resp.Body)
					_ = resp.Body.Close()
				}
			}
		}()
		start := time.Now()
		resp, b := do(t, c, http.MethodGet, "https://api.example.test/stall-head", nil)
		if resp.StatusCode != http.StatusBadGateway || b != msgUpstream {
			t.Fatalf("%d %q", resp.StatusCode, b)
		}
		if took := time.Since(start); took > 5*time.Second {
			t.Fatalf("answered after %s", took)
		}
		ce.sink.wait(t, "the timeout", isDecision(ProtoTLS, VerdictDeny, ReasonTimeout))
	})
}

// isClosedOrReset reports a read that ended because the gate closed or
// reset the connection.
func isClosedOrReset(err error) bool {
	s := err.Error()
	return strings.Contains(s, "reset") || strings.Contains(s, "closed") || strings.Contains(s, "EOF") || strings.Contains(s, "broken pipe")
}

// neon 3: one incarnation at two addresses is refused at both (it never
// panics the gate), on both state calls.
func TestSharedIdentityRefused(t *testing.T) {
	ce := newCredEnv(t, false)
	other := netip.MustParseAddr("127.0.0.2")
	a := ce.shedState(loopback, alpha, false, stdEntries(), stdCreds(), stdValues())
	b := ce.shedState(other, alpha, false, stdEntries(), stdCreds(), stdValues())
	res := ce.setState(map[netip.Addr]ShedState{loopback: a, other: b})
	for _, addr := range []netip.Addr{loopback, other} {
		if r := res.Sheds[addr]; r.State != ShedRefused || r.Reason != reasonSharedIdentity {
			t.Fatalf("%s: %+v", addr, r)
		}
	}
	if _, err := ce.guestTLS("stack", loopback, "api.example.test", []string{"http/1.1"}, true); err == nil {
		t.Fatal("a refused shed's connection was served")
	}
	pol := mustPolicy(t, a.Policy)
	res, err := ce.g.SetShedStates(ce.g.Generation()+1, map[netip.Addr]ShedSpec{
		loopback: {Identity: alpha, Gated: pol, Credentials: a.Credentials, CA: a.CA},
		other:    {Identity: alpha, Gated: pol, Credentials: b.Credentials, CA: b.CA},
	})
	if err != nil {
		t.Fatal(err)
	}
	for _, addr := range []netip.Addr{loopback, other} {
		if r := res.Sheds[addr]; r.State != ShedRefused || r.Reason != reasonSharedIdentity {
			t.Fatalf("SetShedStates %s: %+v", addr, r)
		}
	}
	ce.gen = ce.g.Generation()
	// Alone again, it loads.
	if r := ce.setState(map[netip.Addr]ShedState{loopback: a}).Sheds[loopback]; r.State != ShedLoaded {
		t.Fatalf("%+v", r)
	}
}

func mustPolicy(t *testing.T, raw []byte) *policy.Policy {
	t.Helper()
	p, err := policy.Parse(raw)
	if err != nil {
		t.Fatal(err)
	}
	return p
}
