package gate

import (
	"bytes"
	"encoding/json"
	"io"
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/miekg/dns"
)

func TestAuditCarriesIdentityAndNoContent(t *testing.T) {
	e := newEnv(t)
	e.load(entry("api.example.test"))
	_, send, _ := e.httpConn()
	resp := send("POST /echo/secret-path?token=abc123 HTTP/1.1\r\nHost: api.example.test\r\nAuthorization: Bearer s3cr3t\r\nCookie: c00kie\r\nContent-Length: 9\r\n\r\nbodybytes")
	_ = body(t, resp)
	c, err := e.tlsConn("api.example.test")
	if err != nil {
		t.Fatal(err)
	}
	_ = tlsGet(t, c, "api.example.test")
	_ = c.Close()
	if _, err := e.query("udp", "api.example.test", dns.TypeA); err != nil {
		t.Fatal(err)
	}
	e.sink.wait(t, "tls close", func(r Record) bool { return r.Event == EventClose && r.Protocol == ProtoTLS })

	text := e.sink.text()
	for _, secret := range []string{"secret-path", "abc123", "s3cr3t", "c00kie", "bodybytes", "Authorization", "POST", "/echo"} {
		if strings.Contains(text, secret) {
			t.Fatalf("audit holds request content %q:\n%s", secret, text)
		}
	}
	for _, r := range e.sink.all() {
		if !r.Of(alpha) || r.ShedID != "id-alpha" || r.ShedCreatedAt != "2026-12-02T10:00:00.123456789Z" {
			t.Fatalf("record without the incarnation: %+v", r)
		}
		if r.Verdict == "" || r.Reason == "" || r.Protocol == "" || r.Event == "" {
			t.Fatalf("record missing a field: %+v", r)
		}
	}
	// The same name, another incarnation, is not this shed.
	other := ShedIdentity{Name: "alpha", CreatedAt: t0.Add(time.Nanosecond)}
	for _, r := range e.sink.all() {
		if r.Of(other) {
			t.Fatalf("record matched another incarnation: %+v", r)
		}
	}
}

func TestAuditMode(t *testing.T) {
	e := newEnv(t)
	e.dns.setA("internal.example.test", 300, "10.0.0.5")
	e.loadAs(alpha, true, entry("api.example.test"))

	// TLS to a name outside the rules: carried, recorded would_deny.
	c, err := e.tlsConn("other.example.test")
	if err != nil {
		t.Fatalf("audit mode refused TLS: %v", err)
	}
	if got := tlsGet(t, c, "other.example.test"); got != "ok other.example.test" {
		t.Fatalf("body %q", got)
	}
	r := e.sink.wait(t, "tls would_deny", isDecision(ProtoTLS, VerdictWouldDeny, ReasonNotInRules))
	if r.Host != "other.example.test" {
		t.Fatalf("decision %+v", r)
	}
	// HTTP likewise.
	_, send, _ := e.httpConn()
	resp := send("GET / HTTP/1.1\r\nHost: other.example.test\r\n\r\n")
	if resp.StatusCode != 200 {
		t.Fatalf("status %d", resp.StatusCode)
	}
	_ = body(t, resp)
	e.sink.wait(t, "http would_deny", isDecision(ProtoHTTP, VerdictWouldDeny, ReasonNotInRules))
	// DNS answers it, and TCP to what it answered is carried.
	m, err := e.query("udp", "db.example.test", dns.TypeA)
	if err != nil || len(aAddrs(m)) != 1 {
		t.Fatalf("audit mode DNS: %v %v", m, err)
	}
	e.sink.wait(t, "dns would_deny", isDecision(ProtoDNS, VerdictWouldDeny, ReasonNotInRules))
	e.setOrigDst(netip.MustParseAddrPort("127.0.0.3:5432"))
	tc := e.connect(e.g.Addrs().TCP)
	if _, err := io.WriteString(tc, "hi"); err != nil {
		t.Fatal(err)
	}
	buf := make([]byte, 2)
	_ = tc.SetReadDeadline(time.Now().Add(3 * time.Second))
	if _, err := io.ReadFull(tc, buf); err != nil {
		t.Fatalf("audit mode TCP: %v", err)
	}
	e.sink.wait(t, "tcp would_deny", isDecision(ProtoTCP, VerdictWouldDeny, ReasonNotInRules))
	// The guard still applies.
	raw := e.connect(e.g.Addrs().TLS)
	if _, err := raw.Write(clientHello(t, "internal.example.test")); err != nil {
		t.Fatal(err)
	}
	expectReset(t, raw)
	e.sink.wait(t, "blocked", isDecision(ProtoTLS, VerdictDeny, ReasonBlockedAddress))
	// A raw address on another port has no name: still refused.
	e.setOrigDst(netip.MustParseAddrPort("127.0.0.9:5432"))
	e.expectResetAt(e.g.Addrs().TCP, nil)
	e.sink.wait(t, "no name", isDecision(ProtoTCP, VerdictDeny, ReasonNotResolved))
}

func TestAuditLogRotation(t *testing.T) {
	path := filepath.Join(t.TempDir(), "gate-audit.jsonl")
	log, err := OpenAuditLog(path, 1024, 2)
	if err != nil {
		t.Fatal(err)
	}
	defer log.Close()
	e := newEnv(t, func(cfg *Config) { cfg.Audit = log })
	e.load(entry("api.example.test"))
	for i := 0; i < 30; i++ {
		if _, err := e.query("udp", "api.example.test", dns.TypeA); err != nil {
			t.Fatal(err)
		}
	}
	for _, p := range []string{path, path + ".1", path + ".2"} {
		if _, err := os.Stat(p); err != nil {
			t.Fatalf("%s: %v", p, err)
		}
	}
	if _, err := os.Stat(path + ".3"); !os.IsNotExist(err) {
		t.Fatalf("kept more than 2 old files: %v", err)
	}
	var n int
	for _, p := range []string{path + ".2", path + ".1", path} {
		b, err := os.ReadFile(p)
		if err != nil {
			t.Fatal(err)
		}
		if err := DecodeLines(bytes.NewReader(b), func(l Line) bool {
			n++
			if l.TS.IsZero() || !l.Of(alpha) || l.Protocol != ProtoDNS {
				t.Fatalf("line %+v", l)
			}
			return true
		}); err != nil {
			t.Fatal(err)
		}
	}
	if n == 0 {
		t.Fatalf("no lines read back")
	}
}

func TestWriterSink(t *testing.T) {
	var buf bytes.Buffer
	s := NewWriterSink(&buf, func() time.Time { return t0 })
	r := Record{Event: EventDecision, Protocol: ProtoTLS, Verdict: VerdictDeny, Reason: ReasonNotInRules, Host: "x.example.test", Port: 443}
	stamp(&r, &alpha)
	if err := s.Record(r); err != nil {
		t.Fatal(err)
	}
	line := buf.String()
	if !strings.HasPrefix(line, `{"ts":"2026-12-02T10:00:00.123456789Z","event":"decision"`) || !strings.HasSuffix(line, "}\n") {
		t.Fatalf("line %q", line)
	}
	var got Line
	if err := json.Unmarshal([]byte(line), &got); err != nil {
		t.Fatal(err)
	}
	if !got.Of(alpha) || !got.TS.Equal(t0) || got.BytesUp != nil {
		t.Fatalf("read back %+v", got)
	}
}
