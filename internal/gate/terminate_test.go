package gate

import (
	"bufio"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"log"
	"math/big"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/charliek/shed/internal/gate/policy"
)

// Plan 045 C1: the terminated path, over both front ends.

const (
	phForge = "shedgate_abcdefghijklmnopqrstuvwxyz234567"
	phModel = "shedgate_zyxwvutsrqponmlkjihgfedcba765432"
	phPages = "shedgate_aaaaaaaaaaaaaaaabbbbbbbbbbbbbbbb"
	// The values are sentinels: no error, reason, status, audit line or
	// log may hold one.
	valForge = "SENTINELgh0000000000000000valueA"
	valModel = "SENTINELmodel11111111111valueB"
	valPages = "SENTINELpage222222222222valueC"
	sentinel = "SENTINEL"
)

// makeCA makes a CA: ECDSA P-256, MaxPathLen 0.
func makeCA(t testing.TB, cn string, notBefore, notAfter time.Time) (*x509.Certificate, *ecdsa.PrivateKey, CAMaterial) {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: cn},
		NotBefore: notBefore, NotAfter: notAfter,
		KeyUsage: x509.KeyUsageCertSign | x509.KeyUsageCRLSign, BasicConstraintsValid: true, IsCA: true, MaxPathLenZero: true,
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	cert, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatal(err)
	}
	kder, err := x509.MarshalECPrivateKey(key)
	if err != nil {
		t.Fatal(err)
	}
	return cert, key, CAMaterial{
		Cert: string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})),
		Key:  Secret(pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: kder})),
	}
}

func newShedCA(t testing.TB) (*x509.Certificate, CAMaterial) {
	cert, _, m := makeCA(t, "shed gate test CA", time.Now().Add(-time.Hour), time.Now().Add(3*365*24*time.Hour))
	return cert, m
}

// keyBody is a line from the middle of a PEM key: the CA-key sentinel.
func keyBody(m CAMaterial) string {
	lines := strings.Split(strings.TrimSpace(string(m.Key)), "\n")
	return lines[len(lines)/2]
}

var (
	upCAOnce sync.Once
	upCA     *x509.Certificate
	upLeaf   tls.Certificate
)

// upstreamTLS is the fake upstream's certificate for *.example.test,
// signed by a test CA of its own (upCA), which the gate trusts through
// Config.UpstreamExtraRoots.
func upstreamTLS(t testing.TB) tls.Certificate {
	upCAOnce.Do(func() {
		ca, key, _ := makeCA(t, "upstream test CA", time.Now().Add(-time.Hour), time.Now().Add(24*time.Hour))
		lk, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
		if err != nil {
			t.Fatal(err)
		}
		tmpl := &x509.Certificate{
			SerialNumber: big.NewInt(2), Subject: pkix.Name{CommonName: "upstream"},
			DNSNames:  []string{"*.example.test"},
			NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(24 * time.Hour),
			KeyUsage: x509.KeyUsageDigitalSignature, ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		}
		der, err := x509.CreateCertificate(rand.Reader, tmpl, ca, &lk.PublicKey, key)
		if err != nil {
			t.Fatal(err)
		}
		upCA = ca
		upLeaf = tls.Certificate{Certificate: [][]byte{der}, PrivateKey: lk}
	})
	return upLeaf
}

// credReq is one request the credential upstream served.
type credReq struct {
	conn   string
	host   string
	path   string
	proto  int
	header http.Header
	curve  tls.CurveID // the key exchange group of the upstream connection
}

// credEnv is an env whose port-443 upstream is a TLS server for
// *.example.test (h2 unless h1Only), trusted by the gate.
type credEnv struct {
	*env
	up  *httptest.Server
	cas map[netip.Addr]*x509.CertPool // the shed CA each source's guest trusts

	cmu  sync.Mutex
	got  []credReq
	wire []wireReq // every request the upstream got, before routing
	logs []string
	// stall is closed when the test ends (the stalling handlers wait on
	// it).
	stall chan struct{}
	// held is closed when a held answer's request is cancelled; /acme/parts
	// takes one from parts before each of its later parts.
	held  chan struct{}
	parts chan struct{}
}

// wireReq is a request as the upstream got it: its method and its target
// as sent on the wire (path and query, escaped as sent).
type wireReq struct {
	method, target string
}

func newCredEnv(t *testing.T, h1Only bool, tweak ...func(*Config)) *credEnv {
	t.Helper()
	return newCredEnvUpTLS(t, h1Only, nil, tweak...)
}

// newCredEnvUpTLS is newCredEnv with upTLS, when set, changing the
// upstream's TLS config before it starts (its curves, say).
func newCredEnvUpTLS(t *testing.T, h1Only bool, upTLS func(*tls.Config), tweak ...func(*Config)) *credEnv {
	t.Helper()
	ce := &credEnv{cas: map[netip.Addr]*x509.CertPool{}, stall: make(chan struct{}), held: make(chan struct{}), parts: make(chan struct{})}
	record := func(r *http.Request) {
		ce.cmu.Lock()
		var curve tls.CurveID
		if r.TLS != nil {
			curve = r.TLS.CurveID
		}
		ce.got = append(ce.got, credReq{conn: fmt.Sprint(r.Context().Value(ctxKey{})), host: r.Host, path: r.URL.Path, proto: r.ProtoMajor, header: r.Header.Clone(), curve: curve})
		ce.cmu.Unlock()
	}
	mux := http.NewServeMux()
	mux.HandleFunc("/", func(w http.ResponseWriter, r *http.Request) {
		record(r)
		_, _ = io.Copy(io.Discard, r.Body)
		_, _ = fmt.Fprintf(w, "ok %s h%d", r.Host, r.ProtoMajor)
	})
	mux.HandleFunc("/hang", func(w http.ResponseWriter, r *http.Request) {
		record(r)
		w.WriteHeader(http.StatusOK)
		w.(http.Flusher).Flush()
		<-r.Context().Done()
	})
	mux.HandleFunc("/stream", func(w http.ResponseWriter, r *http.Request) {
		record(r)
		w.Header().Set("Content-Type", "text/event-stream")
		for i := 0; ; i++ {
			if _, err := fmt.Fprintf(w, "data: %d\n\n", i); err != nil {
				return
			}
			w.(http.Flusher).Flush()
			select {
			case <-r.Context().Done():
				return
			case <-time.After(100 * time.Millisecond):
			}
		}
	})
	mux.HandleFunc("/ws", func(w http.ResponseWriter, r *http.Request) {
		record(r)
		if !strings.EqualFold(r.Header.Get("Upgrade"), "websocket") {
			http.Error(w, "want websocket", http.StatusBadRequest)
			return
		}
		c, brw, err := http.NewResponseController(w).Hijack()
		if err != nil {
			return
		}
		defer c.Close()
		_, _ = brw.WriteString("HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\n\r\n")
		_ = brw.Flush()
		_, _ = io.Copy(c, brw) // echo
	})
	// /unsolicited answers, then sends bytes on the idle connection that
	// carry the Authorization it got (net/http logs such bytes globally).
	mux.HandleFunc("/unsolicited", func(w http.ResponseWriter, r *http.Request) {
		record(r)
		c, brw, err := http.NewResponseController(w).Hijack()
		if err != nil {
			return
		}
		defer c.Close()
		_, _ = brw.WriteString("HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok")
		_ = brw.Flush()
		time.Sleep(100 * time.Millisecond)
		_, _ = brw.WriteString("X-Echo: " + r.Header.Get("Authorization") + "\r\n")
		_ = brw.Flush()
		time.Sleep(500 * time.Millisecond)
	})
	// /ws-bare answers a WebSocket upgrade with a 101 that has no
	// Connection field; /ws-other switches to another protocol.
	for path, head := range map[string]string{
		"/ws-bare":  "HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\n\r\n",
		"/ws-other": "HTTP/1.1 101 Switching Protocols\r\nUpgrade: other\r\nConnection: Upgrade\r\n\r\n",
	} {
		head := head
		mux.HandleFunc(path, func(w http.ResponseWriter, r *http.Request) {
			record(r)
			c, brw, err := http.NewResponseController(w).Hijack()
			if err != nil {
				return
			}
			defer c.Close()
			_, _ = brw.WriteString(head)
			_ = brw.Flush()
			_, _ = io.Copy(c, brw)
		})
	}
	// /ws-stall upgrades, then neither reads nor writes until the test
	// ends; /stall-head never answers.
	mux.HandleFunc("/ws-stall", func(w http.ResponseWriter, r *http.Request) {
		record(r)
		c, brw, err := http.NewResponseController(w).Hijack()
		if err != nil {
			return
		}
		defer c.Close()
		_, _ = brw.WriteString("HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\n\r\n")
		_ = brw.Flush()
		<-ce.stall
	})
	// /flood answers with bytes until the write fails or the request ends.
	mux.HandleFunc("/flood", func(w http.ResponseWriter, r *http.Request) {
		record(r)
		chunk := make([]byte, 16<<10)
		for r.Context().Err() == nil {
			if _, err := w.Write(chunk); err != nil {
				return
			}
			w.(http.Flusher).Flush()
		}
	})
	// Answers of each shape, for the end of a request (requests_test.go):
	// /acme/parts has a Content-Length and comes in three parts, each
	// flushed, the later ones only when the test says (ce.parts),
	// /acme/empty is a 204, /acme/zero has Content-Length 0, and
	// /acme/chunked has no length.
	mux.HandleFunc("/acme/parts", func(w http.ResponseWriter, r *http.Request) {
		record(r)
		w.Header().Set("Content-Length", "12")
		for i, part := range []string{"one.", "two.", "six."} {
			if i > 0 {
				select {
				case <-ce.parts:
				case <-ce.stall:
					return
				}
			}
			_, _ = io.WriteString(w, part)
			w.(http.Flusher).Flush()
		}
	})
	mux.HandleFunc("/acme/empty", func(w http.ResponseWriter, r *http.Request) {
		record(r)
		w.WriteHeader(http.StatusNoContent)
	})
	mux.HandleFunc("/acme/zero", func(w http.ResponseWriter, r *http.Request) {
		record(r)
		w.Header().Set("Content-Length", "0")
		w.WriteHeader(http.StatusOK)
	})
	mux.HandleFunc("/acme/chunked", func(w http.ResponseWriter, r *http.Request) {
		record(r)
		_, _ = io.WriteString(w, "first ")
		w.(http.Flusher).Flush()
		_, _ = io.WriteString(w, "second")
	})
	// The held answers: /acme/held (Content-Length 4), /acme/held-204
	// and /acme/held-304 (with a Content-Length of the representation)
	// flush their whole answer, then hold the h2 stream's end.
	for path, code := range map[string]int{"/acme/held": http.StatusOK, "/acme/held-204": http.StatusNoContent, "/acme/held-304": http.StatusNotModified} {
		code := code
		mux.HandleFunc(path, func(w http.ResponseWriter, r *http.Request) {
			record(r)
			switch code {
			case http.StatusOK:
				w.Header().Set("Content-Length", "4")
				_, _ = io.WriteString(w, "held")
			case http.StatusNotModified:
				w.Header().Set("Content-Length", "4")
				w.WriteHeader(code)
			default:
				w.WriteHeader(code)
			}
			w.(http.Flusher).Flush()
			if r.ProtoMajor == 1 {
				return // its connection would carry no next request
			}
			select {
			case <-r.Context().Done():
				close(ce.held)
			case <-ce.stall:
			}
		})
	}
	mux.HandleFunc("/stall-head", func(w http.ResponseWriter, r *http.Request) {
		record(r)
		select {
		case <-ce.stall:
		case <-r.Context().Done():
		}
	})
	// /switch switches protocols although the request asked for none.
	mux.HandleFunc("/switch", func(w http.ResponseWriter, r *http.Request) {
		record(r)
		c, brw, err := http.NewResponseController(w).Hijack()
		if err != nil {
			return
		}
		defer c.Close()
		_, _ = brw.WriteString("HTTP/1.1 101 Switching Protocols\r\nUpgrade: other\r\nConnection: Upgrade\r\n\r\n")
		_ = brw.Flush()
	})
	var connN int
	var connMu sync.Mutex
	ce.up = httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		ce.cmu.Lock()
		ce.wire = append(ce.wire, wireReq{method: r.Method, target: r.RequestURI})
		ce.cmu.Unlock()
		mux.ServeHTTP(w, r)
	}))
	ce.up.Config.ConnContext = func(ctx context.Context, c net.Conn) context.Context {
		connMu.Lock()
		connN++
		n := connN
		connMu.Unlock()
		return context.WithValue(ctx, ctxKey{}, n)
	}
	ce.up.Config.ErrorLog = log.New(io.Discard, "", 0)
	protos := []string{"h2", "http/1.1"}
	if h1Only {
		protos = []string{"http/1.1"}
	}
	ce.up.EnableHTTP2 = !h1Only
	ce.up.TLS = &tls.Config{Certificates: []tls.Certificate{upstreamTLS(t)}, NextProtos: protos}
	if upTLS != nil {
		upTLS(ce.up.TLS)
	}
	ce.up.StartTLS()
	t.Cleanup(ce.up.Close)
	t.Cleanup(func() { close(ce.stall) })

	all := append([]func(*Config){func(c *Config) {
		c.UpstreamExtraRoots = []*x509.Certificate{upCA}
		c.Logf = func(f string, a ...any) {
			ce.cmu.Lock()
			ce.logs = append(ce.logs, fmt.Sprintf(f, a...))
			ce.cmu.Unlock()
		}
	}}, tweak...)
	ce.env = newEnv(t, all...)
	ce.mu.Lock()
	ce.targets[443] = ce.up.Listener.Addr().String()
	ce.mu.Unlock()
	for _, n := range []string{"git.example.test", "pages.example.test", "plain.example.test"} {
		ce.dns.setA(n, 300, "127.0.0.1")
	}
	return ce
}

// wireGot is every request the upstream got, as it got it.
func (ce *credEnv) wireGot() []wireReq {
	ce.cmu.Lock()
	defer ce.cmu.Unlock()
	return append([]wireReq(nil), ce.wire...)
}

func (ce *credEnv) upGot() []credReq {
	ce.cmu.Lock()
	defer ce.cmu.Unlock()
	return append([]credReq(nil), ce.got...)
}

func (ce *credEnv) logText() string {
	ce.cmu.Lock()
	defer ce.cmu.Unlock()
	return strings.Join(ce.logs, "\n")
}

// lastTo is the last request the upstream got with path.
func (ce *credEnv) lastTo(t *testing.T, path string) credReq {
	t.Helper()
	got := ce.upGot()
	for i := len(got) - 1; i >= 0; i-- {
		if got[i].path == path {
			return got[i]
		}
	}
	t.Fatalf("the upstream got no request for %s", path)
	return credReq{}
}

// stdCreds are the test's credentials: forge (bearer on api, basic on
// git), model (raw x-api-key on api), pages (basic with a fixed user).
func stdCreds() []policy.Credential {
	return []policy.Credential{
		{Name: "forge", Placeholder: phForge, Rules: []policy.CredentialRule{
			{Host: "api.example.test", Header: "Authorization", Scheme: "bearer"},
			{Host: "git.example.test", Header: "authorization", Scheme: "basic"},
		}},
		{Name: "model", Placeholder: phModel, Rules: []policy.CredentialRule{
			{Host: "api.example.test", Header: "x-api-key", Scheme: "raw"},
		}},
		{Name: "pages", Placeholder: phPages, Rules: []policy.CredentialRule{
			{Host: "pages.example.test", Header: "Authorization", Scheme: "basic", Username: "x-access-token"},
		}},
	}
}

func stdValues() []CredentialValue {
	return []CredentialValue{{Name: "forge", Value: valForge}, {Name: "model", Value: valModel}, {Name: "pages", Value: valPages}}
}

func stdEntries() []policy.Entry {
	return []policy.Entry{entry("api.example.test"), entry("git.example.test"), entry("pages.example.test"), entry("alt.example.test")}
}

func credPolicy(t *testing.T, audit bool, entries []policy.Entry, creds []policy.Credential) json.RawMessage {
	t.Helper()
	b, err := json.Marshal(policy.Policy{Version: policy.Version, Mode: policy.ModeGated, Audit: audit, Sets: []string{"test"}, Allow: inTestSet(entries), Credentials: creds})
	if err != nil {
		t.Fatal(err)
	}
	return b
}

// shedState is a state for id at src with its own CA (the guest at src
// trusts it).
func (ce *credEnv) shedState(src netip.Addr, id ShedIdentity, audit bool, entries []policy.Entry, creds []policy.Credential, values []CredentialValue) ShedState {
	ce.t.Helper()
	cert, ca := newShedCA(ce.t)
	pool := x509.NewCertPool()
	pool.AddCert(cert)
	ce.cmu.Lock()
	ce.cas[src] = pool
	ce.cmu.Unlock()
	return ShedState{Identity: id, Policy: credPolicy(ce.t, audit, entries, creds), Credentials: &CredentialSet{Values: values}, CA: &ca}
}

// loadStd loads alpha at 127.0.0.1 with the standard credentials.
func (ce *credEnv) loadStd() ShedState {
	ce.t.Helper()
	st := ce.shedState(loopback, alpha, false, stdEntries(), stdCreds(), stdValues())
	res := ce.setState(map[netip.Addr]ShedState{loopback: st})
	if r := res.Sheds[loopback]; r.State != ShedLoaded {
		ce.t.Fatalf("load: %+v", r)
	}
	return st
}

// The front ends: the listeners (Firecracker) and the reservation (the VZ
// stack).
var frontEnds = []string{"listener", "stack"}

// guestRaw opens a guest TCP connection to port 443 from src through fe.
func (ce *credEnv) guestRaw(fe string, src netip.Addr) (net.Conn, error) {
	if fe == "listener" {
		d := net.Dialer{Timeout: 2 * time.Second, LocalAddr: &net.TCPAddr{IP: src.AsSlice()}}
		c, err := d.Dial("tcp4", ce.g.Addrs().TLS.String())
		if err == nil {
			ce.t.Cleanup(func() { _ = c.Close() })
		}
		return c, err
	}
	r, err := ce.g.Admit(src, netip.MustParseAddrPort("127.0.0.1:443"))
	if err != nil {
		return nil, err
	}
	return ce.handshake(r).client, nil
}

// guestTLS is a guest's TLS connection to name: verified against the
// shed's CA unless insecure.
func (ce *credEnv) guestTLS(fe string, src netip.Addr, name string, protos []string, insecure bool) (*tls.Conn, error) {
	raw, err := ce.guestRaw(fe, src)
	if err != nil {
		return nil, err
	}
	ce.cmu.Lock()
	pool := ce.cas[src]
	ce.cmu.Unlock()
	c := tls.Client(raw, &tls.Config{ServerName: name, RootCAs: pool, NextProtos: protos, InsecureSkipVerify: insecure}) //nolint:gosec // the pass-through cases
	_ = c.SetDeadline(time.Now().Add(5 * time.Second))
	if err := c.Handshake(); err != nil {
		_ = raw.Close()
		return nil, err
	}
	_ = c.SetDeadline(time.Time{})
	return c, nil
}

// client is a guest's HTTP client through fe from src: h2 when h2.
func (ce *credEnv) client(fe string, src netip.Addr, h2 bool) *http.Client {
	protos := []string{"http/1.1"}
	if h2 {
		protos = []string{"h2", "http/1.1"}
	}
	tr := &http.Transport{
		DialTLSContext: func(ctx context.Context, _, addr string) (net.Conn, error) {
			host, _, _ := net.SplitHostPort(addr)
			return ce.guestTLS(fe, src, host, protos, false)
		},
		ForceAttemptHTTP2:  h2,
		DisableCompression: true,
	}
	if !h2 {
		tr.TLSNextProto = map[string]func(string, *tls.Conn) http.RoundTripper{}
	}
	ce.t.Cleanup(tr.CloseIdleConnections)
	return &http.Client{Transport: tr, Timeout: 10 * time.Second}
}

func do(t *testing.T, c *http.Client, method, url string, hdr map[string][]string) (*http.Response, string) {
	t.Helper()
	req, err := http.NewRequest(method, url, nil)
	if err != nil {
		t.Fatal(err)
	}
	for k, vs := range hdr {
		for _, v := range vs {
			req.Header.Add(k, v)
		}
	}
	resp, err := c.Do(req)
	if err != nil {
		t.Fatalf("%s %s: %v", method, url, err)
	}
	b, _ := io.ReadAll(resp.Body)
	_ = resp.Body.Close()
	return resp, string(b)
}

func basic(user, pass string) string {
	return "Basic " + base64.StdEncoding.EncodeToString([]byte(user+":"+pass))
}

// The swap, over both front ends and both HTTP versions: each scheme swaps
// only its own placeholder; anything else passes as it is, an absent
// header stays absent.
func TestTerminatedSwaps(t *testing.T) {
	for _, fe := range frontEnds {
		for _, h2 := range []bool{false, true} {
			t.Run(fmt.Sprintf("%s h2=%v", fe, h2), func(t *testing.T) {
				ce := newCredEnv(t, false)
				ce.loadStd()
				c := ce.client(fe, loopback, h2)
				cases := []struct {
					name, url string
					hdr       map[string][]string
					key, want string
					cred      string
				}{
					{"bearer", "https://api.example.test/bearer", map[string][]string{"Authorization": {"Bearer " + phForge}}, "Authorization", "Bearer " + valForge, "forge"},
					{"token, lower case", "https://api.example.test/token", map[string][]string{"Authorization": {"token " + phForge}}, "Authorization", "token " + valForge, "forge"},
					{"bearer word in any case", "https://api.example.test/upper", map[string][]string{"Authorization": {"BEARER " + phForge}}, "Authorization", "BEARER " + valForge, "forge"},
					{"raw", "https://api.example.test/raw", map[string][]string{"X-Api-Key": {phModel}}, "X-Api-Key", valModel, "model"},
					{"basic keeps the guest's user", "https://git.example.test/basic", map[string][]string{"Authorization": {basic("alice", phForge)}}, "Authorization", basic("alice", valForge), "forge"},
					{"basic with the rule's user", "https://pages.example.test/pages", map[string][]string{"Authorization": {basic("someone", phPages)}}, "Authorization", basic("x-access-token", valPages), "pages"},
					{"another token passes", "https://api.example.test/other", map[string][]string{"Authorization": {"Bearer guest-own-token"}}, "Authorization", "Bearer guest-own-token", ""},
					{"the placeholder with extra text passes", "https://api.example.test/extra", map[string][]string{"Authorization": {"Bearer " + phForge + "x"}}, "Authorization", "Bearer " + phForge + "x", ""},
					{"two spaces pass", "https://api.example.test/spaces", map[string][]string{"Authorization": {"Bearer  " + phForge}}, "Authorization", "Bearer  " + phForge, ""},
					{"another credential's placeholder passes", "https://api.example.test/wrongph", map[string][]string{"X-Api-Key": {phForge}}, "X-Api-Key", phForge, ""},
					{"a placeholder to a host its credential does not bind", "https://git.example.test/model", map[string][]string{"X-Api-Key": {phModel}}, "X-Api-Key", phModel, ""},
					{"basic to a bearer rule passes", "https://api.example.test/basicbearer", map[string][]string{"Authorization": {basic("u", phForge)}}, "Authorization", basic("u", phForge), ""},
					{"absent stays absent", "https://api.example.test/absent", nil, "Authorization", "", ""},
				}
				for _, cs := range cases {
					from := ce.sink.mark() // this request's lines only
					resp, body := do(t, c, http.MethodGet, cs.url, cs.hdr)
					if resp.StatusCode != http.StatusOK || !strings.HasPrefix(body, "ok ") {
						t.Fatalf("%s: %d %q", cs.name, resp.StatusCode, body)
					}
					if h2 && resp.ProtoMajor != 2 {
						t.Fatalf("%s: the guest got HTTP/%d", cs.name, resp.ProtoMajor)
					}
					got := ce.lastTo(t, strings.TrimPrefix(cs.url[strings.Index(cs.url, ".test")+5:], ""))
					if v := got.header.Get(cs.key); v != cs.want {
						t.Errorf("%s: the upstream got %s %q, want %q", cs.name, cs.key, v, cs.want)
					}
					if cs.want == "" {
						if _, ok := got.header[http.CanonicalHeaderKey(cs.key)]; ok {
							t.Errorf("%s: a header the guest did not send was added", cs.name)
						}
					}
					if got.proto != 2 {
						t.Errorf("%s: the upstream got HTTP/%d, want h2", cs.name, got.proto)
					}
					host := strings.TrimPrefix(cs.url, "https://")
					host = host[:strings.IndexByte(host, '/')]
					if got.host != host {
						t.Errorf("%s: upstream Host %q", cs.name, got.host)
					}
					for _, k := range []string{"X-Forwarded-For", "X-Forwarded-Host", "X-Forwarded-Proto", "Forwarded"} {
						if _, ok := got.header[k]; ok {
							t.Errorf("%s: the upstream got %s", cs.name, k)
						}
					}
					rec := ce.sink.waitFrom(t, cs.name, from, func(r Record) bool {
						return r.Event == EventDecision && r.Protocol == ProtoTLS && r.Method == http.MethodGet && r.Verdict == VerdictAllow && r.Credential == cs.cred && r.Host == host
					})
					if rec.Port != 443 {
						t.Errorf("%s: audit %+v", cs.name, rec)
					}
				}
				noSecrets(t, ce)
			})
		}
	}
}

// noSecrets asserts that no audit line, status or log of ce holds a value
// or the CA key.
func noSecrets(t *testing.T, ce *credEnv) {
	t.Helper()
	st, err := json.Marshal(ce.g.Status())
	if err != nil {
		t.Fatal(err)
	}
	for what, text := range map[string]string{"audit": ce.sink.text(), "status": string(st), "log": ce.logText()} {
		if strings.Contains(text, sentinel) {
			t.Errorf("a value in the %s: %s", what, text)
		}
		if strings.Contains(text, "PRIVATE KEY") {
			t.Errorf("a key in the %s", what)
		}
	}
}

// A request carrying a bound header twice is refused and never reaches the
// upstream.
func TestTerminatedDuplicateBoundHeaderRefused(t *testing.T) {
	for _, fe := range frontEnds {
		t.Run(fe, func(t *testing.T) {
			ce := newCredEnv(t, false)
			ce.loadStd()
			c := ce.client(fe, loopback, true)
			for _, hdr := range []map[string][]string{
				{"Authorization": {"Bearer " + phForge, "Bearer " + phForge}},
				{"Authorization": {"Bearer other", "Bearer " + phForge}},
				{"X-Api-Key": {phModel, "x"}},
			} {
				from := ce.sink.mark()
				resp, body := do(t, c, http.MethodGet, "https://api.example.test/dup", hdr)
				if resp.StatusCode != http.StatusForbidden || body != msgRefused {
					t.Fatalf("%v: %d %q", hdr, resp.StatusCode, body)
				}
				ce.sink.waitFrom(t, "the refusal", from, isDecision(ProtoTLS, VerdictDeny, ReasonBadRequest))
			}
			for _, r := range ce.upGot() {
				if r.path == "/dup" {
					t.Fatal("a refused request reached the upstream")
				}
			}
		})
	}
}

// rawExchange sends raw HTTP/1.1 on a terminated connection and reads one
// answer.
func rawExchange(t *testing.T, c *tls.Conn, raw string) (*http.Response, string) {
	t.Helper()
	resp := get(t, c, bufio.NewReader(c), raw)
	return resp, body(t, resp)
}

// Host and the absolute-form URL must be the server name (no port or
// 443); userinfo, CONNECT and other upgrades are refused, and none reaches
// the upstream.
func TestTerminatedRequestChecks(t *testing.T) {
	for _, fe := range frontEnds {
		t.Run(fe, func(t *testing.T) {
			ce := newCredEnv(t, false)
			ce.loadStd()
			refused := []string{
				"GET /r1 HTTP/1.1\r\nHost: alt.example.test\r\nAuthorization: Bearer " + phForge + "\r\n\r\n",
				"GET /r2 HTTP/1.1\r\nHost: api.example.test:8443\r\n\r\n",
				"GET https://alt.example.test/r3 HTTP/1.1\r\nHost: api.example.test\r\n\r\n",
				"GET http://api.example.test/r4 HTTP/1.1\r\nHost: api.example.test\r\n\r\n",
				"GET https://user@api.example.test/r5 HTTP/1.1\r\nHost: api.example.test\r\n\r\n",
				"CONNECT api.example.test:443 HTTP/1.1\r\nHost: api.example.test:443\r\n\r\n",
				"GET /r7 HTTP/1.1\r\nHost: api.example.test\r\nConnection: Upgrade\r\nUpgrade: h2c\r\nHTTP2-Settings: AAMAAABkAAQAoAAAAAIAAAAA\r\n\r\n",
				"GET /r8 HTTP/1.1\r\nHost: api.example.test\r\nConnection: Upgrade\r\nUpgrade: other\r\n\r\n",
				"GET /r9 HTTP/1.1\r\nHost: api.example.test.\r\n\r\n",
			}
			for _, raw := range refused {
				c, err := ce.guestTLS(fe, loopback, "api.example.test", []string{"http/1.1"}, false)
				if err != nil {
					t.Fatal(err)
				}
				resp, b := rawExchange(t, c, raw)
				if resp.StatusCode != http.StatusForbidden || b != msgRefused {
					t.Errorf("%q: %d %q", raw, resp.StatusCode, b)
				}
				_ = c.Close()
			}
			// The port 443 and an absolute form that agrees are fine.
			for _, raw := range []string{
				"GET /ok1 HTTP/1.1\r\nHost: api.example.test:443\r\nConnection: close\r\n\r\n",
				"GET https://API.example.test:443/ok2 HTTP/1.1\r\nHost: api.example.test\r\nConnection: close\r\n\r\n",
			} {
				c, err := ce.guestTLS(fe, loopback, "api.example.test", []string{"http/1.1"}, false)
				if err != nil {
					t.Fatal(err)
				}
				if resp, b := rawExchange(t, c, raw); resp.StatusCode != http.StatusOK {
					t.Errorf("%q: %d %q", raw, resp.StatusCode, b)
				}
			}
			for _, r := range ce.upGot() {
				if strings.HasPrefix(r.path, "/r") {
					t.Fatalf("a refused request reached the upstream: %s", r.path)
				}
				if r.host != "api.example.test" {
					t.Fatalf("the upstream got Host %q", r.host)
				}
			}
			// h2: CONNECT is refused too.
			c := ce.client(fe, loopback, true)
			req, err := http.NewRequest(http.MethodConnect, "https://api.example.test", nil)
			if err != nil {
				t.Fatal(err)
			}
			req.Host = "api.example.test:443"
			resp, err := c.Do(req)
			if err != nil {
				t.Fatal(err)
			}
			_ = resp.Body.Close()
			if resp.StatusCode != http.StatusForbidden || resp.ProtoMajor != 2 {
				t.Fatalf("h2 CONNECT: %d HTTP/%d", resp.StatusCode, resp.ProtoMajor)
			}
		})
	}
}

// A switch the request did not ask for is refused (a fixed 502).
func TestTerminatedUnaskedSwitchRefused(t *testing.T) {
	ce := newCredEnv(t, true)
	ce.loadStd()
	c, err := ce.guestTLS("listener", loopback, "api.example.test", []string{"http/1.1"}, false)
	if err != nil {
		t.Fatal(err)
	}
	resp, b := rawExchange(t, c, "GET /switch HTTP/1.1\r\nHost: api.example.test\r\n\r\n")
	if resp.StatusCode != http.StatusBadGateway || b != msgUpstream {
		t.Fatalf("%d %q", resp.StatusCode, b)
	}
}

// A WebSocket upgrade is swapped, goes over HTTP/1.1 and is spliced.
func TestTerminatedWebSocket(t *testing.T) {
	for _, fe := range frontEnds {
		t.Run(fe, func(t *testing.T) {
			ce := newCredEnv(t, false)
			ce.loadStd()
			c, err := ce.guestTLS(fe, loopback, "api.example.test", []string{"http/1.1"}, false)
			if err != nil {
				t.Fatal(err)
			}
			br := bufio.NewReader(c)
			resp := get(t, c, br, "GET /ws HTTP/1.1\r\nHost: api.example.test\r\nConnection: Upgrade\r\nUpgrade: websocket\r\nSec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\nSec-WebSocket-Version: 13\r\nAuthorization: Bearer "+phForge+"\r\n\r\n")
			if resp.StatusCode != http.StatusSwitchingProtocols {
				t.Fatalf("status %d", resp.StatusCode)
			}
			got := ce.lastTo(t, "/ws")
			if got.header.Get("Authorization") != "Bearer "+valForge || got.proto != 1 {
				t.Fatalf("the upstream got %q over HTTP/%d", got.header.Get("Authorization"), got.proto)
			}
			for _, msg := range []string{"hello", "again"} {
				if _, err := io.WriteString(c, msg); err != nil {
					t.Fatal(err)
				}
				buf := make([]byte, len(msg))
				_ = c.SetReadDeadline(time.Now().Add(3 * time.Second))
				if _, err := io.ReadFull(br, buf); err != nil || string(buf) != msg {
					t.Fatalf("echo %q: %q %v", msg, buf, err)
				}
			}
			ce.sink.wait(t, "the upgrade's line", func(r Record) bool { return r.Method == http.MethodGet && r.Credential == "forge" })
		})
	}
}

// An event stream reaches the guest event by event, unbuffered.
func TestTerminatedEventStreamUnbuffered(t *testing.T) {
	for _, fe := range frontEnds {
		for _, h2 := range []bool{false, true} {
			t.Run(fmt.Sprintf("%s h2=%v", fe, h2), func(t *testing.T) {
				ce := newCredEnv(t, false)
				ce.loadStd()
				c := ce.client(fe, loopback, h2)
				req, _ := http.NewRequest(http.MethodGet, "https://api.example.test/stream", nil)
				resp, err := c.Do(req)
				if err != nil {
					t.Fatal(err)
				}
				defer resp.Body.Close()
				br := bufio.NewReader(resp.Body)
				start := time.Now()
				for i := 0; i < 3; i++ {
					line, err := br.ReadString('\n')
					if err != nil || line != fmt.Sprintf("data: %d\n", i) {
						t.Fatalf("event %d: %q %v", i, line, err)
					}
					_, _ = br.ReadString('\n')
				}
				// Three events 100 ms apart: held back, they would come at
				// the end of the stream, which never ends.
				if took := time.Since(start); took > 2*time.Second {
					t.Fatalf("three events took %s", took)
				}
			})
		}
	}
}

// An upstream that cannot be reached (here: not trusted) is a fixed 502
// with none of the error's text.
func TestTerminatedUpstreamFailureIsAFixed502(t *testing.T) {
	ce := newCredEnv(t, false, func(c *Config) { c.UpstreamExtraRoots = nil })
	ce.loadStd()
	c := ce.client("listener", loopback, true)
	resp, b := do(t, c, http.MethodGet, "https://api.example.test/x", map[string][]string{"Authorization": {"Bearer " + phForge}})
	if resp.StatusCode != http.StatusBadGateway || b != msgUpstream {
		t.Fatalf("%d %q", resp.StatusCode, b)
	}
	for k, v := range resp.Header {
		if strings.Contains(strings.ToLower(strings.Join(v, " ")), "x509") || strings.Contains(strings.ToLower(strings.Join(v, " ")), "certificate") {
			t.Fatalf("header %s carries the error: %v", k, v)
		}
	}
	ce.sink.wait(t, "the failure", isDecision(ProtoTLS, VerdictDeny, ReasonUpstreamUnreachable))
}

// A client that offers no ALPN gets HTTP/1.1 (S0 amendment A9).
func TestTerminatedNoALPNIsHTTP1(t *testing.T) {
	for _, fe := range frontEnds {
		t.Run(fe, func(t *testing.T) {
			ce := newCredEnv(t, false)
			ce.loadStd()
			c, err := ce.guestTLS(fe, loopback, "api.example.test", nil, false)
			if err != nil {
				t.Fatal(err)
			}
			if p := c.ConnectionState().NegotiatedProtocol; p != "" {
				t.Fatalf("negotiated %q", p)
			}
			resp, b := rawExchange(t, c, "GET /noalpn HTTP/1.1\r\nHost: api.example.test\r\nX-Api-Key: "+phModel+"\r\n\r\n")
			if resp.StatusCode != http.StatusOK || resp.ProtoMajor != 1 {
				t.Fatalf("%d %q", resp.StatusCode, b)
			}
			if got := ce.lastTo(t, "/noalpn"); got.header.Get("X-Api-Key") != valModel {
				t.Fatalf("not swapped: %q", got.header.Get("X-Api-Key"))
			}
		})
	}
}

// No swap on port 80, ever.
func TestNoSwapOnPort80(t *testing.T) {
	e := newEnv(t)
	e.setState(map[netip.Addr]ShedState{loopback: {Identity: alpha, Policy: credPolicy(t, false, []policy.Entry{entry("api.example.test")}, stdCreds()),
		Credentials: &CredentialSet{Values: stdValues()}}})
	c := e.connect(e.g.Addrs().HTTP)
	resp := get(t, c, bufio.NewReader(c), "GET /p80 HTTP/1.1\r\nHost: api.example.test\r\nAuthorization: Bearer "+phForge+"\r\nX-Api-Key: "+phModel+"\r\n\r\n")
	_ = body(t, resp)
	var got *upReq
	for _, r := range e.upReqs() {
		if r.requestURI == "/p80" {
			got = &r
		}
	}
	if got == nil || got.header.Get("Authorization") != "Bearer "+phForge || got.header.Get("X-Api-Key") != phModel {
		t.Fatalf("port 80 got %+v", got)
	}
}

// Audit mode's would_deny is never terminated nor swapped: a host only a
// credential names (not the rules) passes through.
func TestNoSwapInAuditWouldDeny(t *testing.T) {
	ce := newCredEnv(t, false)
	st := ce.shedState(loopback, alpha, true, []policy.Entry{entry("alt.example.test")}, stdCreds(), stdValues())
	ce.setState(map[netip.Addr]ShedState{loopback: st})
	c, err := ce.guestTLS("listener", loopback, "api.example.test", []string{"http/1.1"}, true)
	if err != nil {
		t.Fatal(err)
	}
	if issuer := c.ConnectionState().PeerCertificates[0].Issuer.CommonName; issuer != "upstream test CA" {
		t.Fatalf("terminated by %q", issuer)
	}
	resp, _ := rawExchange(t, c, "GET /audit HTTP/1.1\r\nHost: api.example.test\r\nAuthorization: Bearer "+phForge+"\r\n\r\n")
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("status %d", resp.StatusCode)
	}
	if got := ce.lastTo(t, "/audit"); got.header.Get("Authorization") != "Bearer "+phForge {
		t.Fatalf("swapped in would_deny: %q", got.header.Get("Authorization"))
	}
	ce.sink.wait(t, "would_deny", isDecision(ProtoTLS, VerdictWouldDeny, ReasonNotInRules))
}

// A host no credential binds passes through byte for byte (the guest sees
// the upstream's own certificate), in a shed that terminates others.
func TestPassThroughUnchangedBesideTermination(t *testing.T) {
	for _, fe := range frontEnds {
		t.Run(fe, func(t *testing.T) {
			ce := newCredEnv(t, false)
			ce.loadStd()
			c, err := ce.guestTLS(fe, loopback, "alt.example.test", []string{"http/1.1"}, true)
			if err != nil {
				t.Fatal(err)
			}
			if got := c.ConnectionState().PeerCertificates[0].Raw; string(got) != string(upstreamTLS(t).Certificate[0]) {
				t.Fatal("alt.example.test was not passed through")
			}
			resp, _ := rawExchange(t, c, "GET /alt HTTP/1.1\r\nHost: alt.example.test\r\nAuthorization: Bearer "+phForge+"\r\n\r\n")
			if resp.StatusCode != http.StatusOK || ce.lastTo(t, "/alt").header.Get("Authorization") != "Bearer "+phForge {
				t.Fatal("pass-through changed the request")
			}
			// Terminated: the leaf is the shed CA's, for the one name.
			tc, err := ce.guestTLS(fe, loopback, "api.example.test", []string{"http/1.1"}, false)
			if err != nil {
				t.Fatal(err)
			}
			leaf := tc.ConnectionState().PeerCertificates[0]
			if leaf.Issuer.CommonName != "shed gate test CA" || len(leaf.DNSNames) != 1 || leaf.DNSNames[0] != "api.example.test" {
				t.Fatalf("leaf %v %v", leaf.Issuer, leaf.DNSNames)
			}
		})
	}
}

// A terminated host with no usable CA is reset, audited no_ca; the shed
// stays loaded.
func TestTerminatedWithoutCAIsReset(t *testing.T) {
	ce := newCredEnv(t, false)
	st := ce.shedState(loopback, alpha, false, stdEntries(), stdCreds(), stdValues())
	st.CA = nil
	if r := ce.setState(map[netip.Addr]ShedState{loopback: st}).Sheds[loopback]; r.State != ShedLoaded {
		t.Fatalf("%+v", r)
	}
	if _, err := ce.guestTLS("listener", loopback, "api.example.test", []string{"http/1.1"}, true); err == nil {
		t.Fatal("a handshake without a CA")
	}
	ce.sink.wait(t, "no_ca", isDecision(ProtoTLS, VerdictDeny, ReasonNoCA))
	// Pass-through still works.
	if _, err := ce.guestTLS("listener", loopback, "alt.example.test", []string{"http/1.1"}, true); err != nil {
		t.Fatal(err)
	}
	// An expired CA is no CA either.
	_, _, old := makeCA(t, "old", time.Now().Add(-48*time.Hour), time.Now().Add(-time.Hour))
	st.CA = &old
	if r := ce.setState(map[netip.Addr]ShedState{loopback: st}).Sheds[loopback]; r.State != ShedLoaded {
		t.Fatalf("%+v", r)
	}
	if _, err := ce.guestTLS("stack", loopback, "api.example.test", []string{"http/1.1"}, true); err == nil {
		t.Fatal("a handshake with an expired CA")
	}
}

// Two sheds with the same rules and different values each swap only their
// own, over upstream connections of their own (criterion 14).
func TestTwoShedsSwapOnlyTheirOwn(t *testing.T) {
	for _, fe := range frontEnds {
		t.Run(fe, func(t *testing.T) {
			if fe == "listener" {
				// The listener front end is the Firecracker gate's (Linux,
				// where all of 127/8 is local); macOS has 127.0.0.1 only.
				l, err := net.Listen("tcp4", "127.0.0.2:0")
				if err != nil {
					t.Skipf("no second loopback source here: %v", err)
				}
				_ = l.Close()
			}
			ce := newCredEnv(t, false)
			bravoAddr := netip.MustParseAddr("127.0.0.2")
			bravo := ShedIdentity{Name: "bravo", CreatedAt: t0.Add(time.Minute)}
			valB := "SENTINELbravo99999999999valueGH"
			a := ce.shedState(loopback, alpha, false, stdEntries(), stdCreds(), stdValues())
			b := ce.shedState(bravoAddr, bravo, false, stdEntries(), stdCreds(), []CredentialValue{{Name: "forge", Value: Secret(valB)}})
			ce.setState(map[netip.Addr]ShedState{loopback: a, bravoAddr: b})
			ca, cb := ce.client(fe, loopback, true), ce.client(fe, bravoAddr, true)
			conns := map[string]string{}
			for i := 0; i < 3; i++ {
				for _, x := range []struct {
					c         *http.Client
					who, want string
				}{{ca, "alpha", valForge}, {cb, "bravo", valB}} {
					path := fmt.Sprintf("/%s%d", x.who, i)
					do(t, x.c, http.MethodGet, "https://api.example.test"+path, map[string][]string{"Authorization": {"Bearer " + phForge}})
					got := ce.lastTo(t, path)
					if got.header.Get("Authorization") != "Bearer "+x.want {
						t.Fatalf("%s got %q", x.who, got.header.Get("Authorization"))
					}
					if who, seen := conns[got.conn]; seen && who != x.who {
						t.Fatalf("an upstream connection carried both sheds")
					}
					conns[got.conn] = x.who
				}
			}
			// bravo holds no model value: its placeholder passes.
			do(t, cb, http.MethodGet, "https://api.example.test/bmodel", map[string][]string{"X-Api-Key": {phModel}})
			if got := ce.lastTo(t, "/bmodel"); got.header.Get("X-Api-Key") != phModel {
				t.Fatalf("bravo got %q", got.header.Get("X-Api-Key"))
			}
			if s := ce.g.Status()[bravoAddr]; strings.Join(s.Credentials, ",") != "forge" {
				t.Fatalf("bravo's status %+v", s)
			}
			if s := ce.g.Status()[loopback]; strings.Join(s.Credentials, ",") != "forge,model,pages" {
				t.Fatalf("alpha's status %+v", s)
			}
		})
	}
}

// "keep" at the Firecracker gate (P18b): the same incarnation keeps its
// values, filtered to the new policy's names; another created_at (the
// address reused) or a shed missing from a push loses them.
func TestKeepAtTheGate(t *testing.T) {
	ce := newCredEnv(t, false)
	st := ce.loadStd()
	names := func() string { return strings.Join(ce.g.Status()[loopback].Credentials, ",") }
	if names() != "forge,model,pages" {
		t.Fatalf("held %q", names())
	}
	keep := func(id ShedIdentity, creds []policy.Credential) {
		s := st
		s.Identity = id
		s.Policy = credPolicy(t, false, stdEntries(), creds)
		s.Credentials = &CredentialSet{Keep: true}
		if r := ce.setState(map[netip.Addr]ShedState{loopback: s}).Sheds[loopback]; r.State != ShedLoaded {
			t.Fatalf("%+v", r)
		}
	}
	keep(alpha, stdCreds())
	if names() != "forge,model,pages" {
		t.Fatalf("after keep: %q", names())
	}
	c := ce.client("listener", loopback, false)
	do(t, c, http.MethodGet, "https://api.example.test/kept", map[string][]string{"Authorization": {"Bearer " + phForge}})
	if got := ce.lastTo(t, "/kept"); got.header.Get("Authorization") != "Bearer "+valForge {
		t.Fatalf("kept value not swapped: %q", got.header.Get("Authorization"))
	}
	// Filtered to the new policy's names.
	keep(alpha, stdCreds()[:2])
	if names() != "forge,model" {
		t.Fatalf("after a keep with two credentials: %q", names())
	}
	// A new incarnation at the same address: keep is a miss.
	alpha2 := ShedIdentity{Name: "alpha", CreatedAt: t0.Add(time.Hour)}
	keep(alpha2, stdCreds())
	if names() != "" {
		t.Fatalf("a new incarnation kept %q", names())
	}
	c2 := ce.client("listener", loopback, false)
	do(t, c2, http.MethodGet, "https://api.example.test/miss", map[string][]string{"Authorization": {"Bearer " + phForge}})
	if got := ce.lastTo(t, "/miss"); got.header.Get("Authorization") != "Bearer "+phForge {
		t.Fatalf("a missing value swapped: %q", got.header.Get("Authorization"))
	}
	// Values again, then a push without the shed, then keep: none.
	s := st
	s.Identity = alpha2
	ce.setState(map[netip.Addr]ShedState{loopback: s})
	if names() != "forge,model,pages" {
		t.Fatalf("held %q", names())
	}
	ce.setState(map[netip.Addr]ShedState{})
	keep(alpha2, stdCreds())
	if names() != "" {
		t.Fatalf("a shed missing from a push kept %q", names())
	}
	// A loaded empty set clears values the gate held.
	ce.setState(map[netip.Addr]ShedState{loopback: s})
	if names() != "forge,model,pages" {
		t.Fatalf("held %q", names())
	}
	s.Credentials = &CredentialSet{Values: []CredentialValue{}}
	ce.setState(map[netip.Addr]ShedState{loopback: s})
	keep(alpha2, stdCreds())
	if names() != "" {
		t.Fatalf("an empty set then keep: %q", names())
	}
}

// Branch review #1: "keep" carries a value only to a credential bound
// exactly as before (the same placeholder and rules): the same name with
// another host, header, scheme or placeholder loses its value, so neither
// an old value reaches the credential's new host nor a value follows a
// rule the credential no longer has. The others keep theirs.
func TestKeepDropsAValueWhoseBindingChanged(t *testing.T) {
	moved := func(c []policy.Credential) []policy.Credential {
		out := slices.Clone(c)
		out[0] = policy.Credential{Name: "forge", Placeholder: phForge, Rules: []policy.CredentialRule{
			{Host: "alt.example.test", Header: "Authorization", Scheme: "bearer"},
		}}
		return out
	}
	for _, tc := range []struct {
		name  string
		creds func([]policy.Credential) []policy.Credential
		kept  string
	}{
		{"the same rules in another order", func(c []policy.Credential) []policy.Credential {
			out := slices.Clone(c)
			out[0].Rules = []policy.CredentialRule{out[0].Rules[1], out[0].Rules[0]}
			return out
		}, "forge,model,pages"},
		{"the same name, another host", moved, "model,pages"},
		{"a rule added", func(c []policy.Credential) []policy.Credential {
			out := slices.Clone(c)
			out[0].Rules = append(slices.Clone(out[0].Rules), policy.CredentialRule{Host: "alt.example.test", Header: "Authorization", Scheme: "bearer"})
			return out
		}, "model,pages"},
		{"another header", func(c []policy.Credential) []policy.Credential {
			out := slices.Clone(c)
			out[1].Rules = []policy.CredentialRule{{Host: "api.example.test", Header: "x-other-key", Scheme: "raw"}}
			return out
		}, "forge,pages"},
		{"another placeholder", func(c []policy.Credential) []policy.Credential {
			out := slices.Clone(c)
			out[2].Placeholder = "shedgate_" + strings.Repeat("q", 32)
			return out
		}, "forge,model"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			ce := newCredEnv(t, false)
			ce.dns.setA("alt.example.test", 300, "127.0.0.1")
			st := ce.loadStd()
			s := st
			s.Policy = credPolicy(t, false, stdEntries(), tc.creds(stdCreds()))
			s.Credentials = &CredentialSet{Keep: true}
			if r := ce.setState(map[netip.Addr]ShedState{loopback: s}).Sheds[loopback]; r.State != ShedLoaded {
				t.Fatalf("%+v", r)
			}
			if got := strings.Join(ce.g.Status()[loopback].Credentials, ","); got != tc.kept {
				t.Fatalf("kept %q, want %q", got, tc.kept)
			}
			if tc.kept != "model,pages" {
				return
			}
			// The moved credential's placeholder to its new host passes as
			// it is: the old value never reaches alt.example.test.
			c := ce.client("listener", loopback, false)
			do(t, c, http.MethodGet, "https://alt.example.test/moved", map[string][]string{"Authorization": {"Bearer " + phForge}})
			if got := ce.lastTo(t, "/moved"); got.header.Get("Authorization") != "Bearer "+phForge {
				t.Fatalf("the old value followed the credential to its new host: %q", got.header.Get("Authorization"))
			}
		})
	}
}

// R14 on terminated connections.
func TestTerminatedRevocation(t *testing.T) {
	openKept := func(t *testing.T, ce *credEnv, fe, name string, insecure bool) (*tls.Conn, *bufio.Reader) {
		c, err := ce.guestTLS(fe, loopback, name, []string{"http/1.1"}, insecure)
		if err != nil {
			t.Fatal(err)
		}
		br := bufio.NewReader(c)
		resp := get(t, c, br, "GET /first HTTP/1.1\r\nHost: "+name+"\r\n\r\n")
		_ = body(t, resp)
		if resp.StatusCode != http.StatusOK {
			t.Fatalf("first request: %d", resp.StatusCode)
		}
		return c, br
	}
	for _, fe := range frontEnds {
		t.Run(fe+" host removed", func(t *testing.T) {
			ce := newCredEnv(t, false)
			st := ce.loadStd()
			c, _ := openKept(t, ce, fe, "api.example.test", false)
			st.Policy = credPolicy(t, false, []policy.Entry{entry("git.example.test")}, stdCreds())
			if res := ce.setState(map[netip.Addr]ShedState{loopback: st}); res.Closed == 0 {
				t.Fatalf("closed %d", res.Closed)
			}
			expectEnded(t, c)
		})
		t.Run(fe+" terminated to pass-through", func(t *testing.T) {
			ce := newCredEnv(t, false)
			st := ce.loadStd()
			c, _ := openKept(t, ce, fe, "api.example.test", false)
			st.Policy = credPolicy(t, false, stdEntries(), stdCreds()[2:]) // api no longer bound
			ce.setState(map[netip.Addr]ShedState{loopback: st})
			expectEnded(t, c)
		})
		t.Run(fe+" pass-through to terminated", func(t *testing.T) {
			ce := newCredEnv(t, false)
			st := ce.shedState(loopback, alpha, false, stdEntries(), nil, nil)
			ce.setState(map[netip.Addr]ShedState{loopback: st})
			c, _ := openKept(t, ce, fe, "api.example.test", true)
			if c.ConnectionState().PeerCertificates[0].Issuer.CommonName != "upstream test CA" {
				t.Fatal("not passed through")
			}
			st.Policy = credPolicy(t, false, stdEntries(), stdCreds())
			ce.setState(map[netip.Addr]ShedState{loopback: st})
			expectEnded(t, c)
		})
		t.Run(fe+" credential removed under a WebSocket", func(t *testing.T) {
			ce := newCredEnv(t, false)
			st := ce.loadStd()
			ws, err := ce.guestTLS(fe, loopback, "api.example.test", []string{"http/1.1"}, false)
			if err != nil {
				t.Fatal(err)
			}
			wbr := bufio.NewReader(ws)
			resp := get(t, ws, wbr, "GET /ws HTTP/1.1\r\nHost: api.example.test\r\nConnection: Upgrade\r\nUpgrade: websocket\r\nAuthorization: Bearer "+phForge+"\r\n\r\n")
			if resp.StatusCode != http.StatusSwitchingProtocols {
				t.Fatalf("status %d", resp.StatusCode)
			}
			// A kept connection to the same host, which stays terminated.
			kept, kbr := openKept(t, ce, fe, "api.example.test", false)
			// forge's value goes; the credential and the host stay bound.
			st.Credentials = &CredentialSet{Values: stdValues()[1:]}
			ce.setState(map[netip.Addr]ShedState{loopback: st})
			expectEnded(t, ws)
			// The kept connection's next request is judged by the new
			// state: no value, so the placeholder passes.
			resp = get(t, kept, kbr, "GET /after HTTP/1.1\r\nHost: api.example.test\r\nAuthorization: Bearer "+phForge+"\r\n\r\n")
			_ = body(t, resp)
			if got := ce.lastTo(t, "/after"); got.header.Get("Authorization") != "Bearer "+phForge {
				t.Fatalf("swapped a removed value: %q", got.header.Get("Authorization"))
			}
		})
	}
}

// The connection cap counts a terminated connection's h2 streams.
func TestTerminatedStreamsCountTowardTheCap(t *testing.T) {
	ce := newCredEnv(t, false, func(c *Config) { c.Limits.MaxConnsPerShed = 3 })
	ce.loadStd()
	c := ce.client("listener", loopback, true)
	var bodies []io.Closer
	for i := 0; i < 2; i++ {
		req, _ := http.NewRequest(http.MethodGet, "https://api.example.test/hang", nil)
		resp, err := c.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		bodies = append(bodies, resp.Body)
	}
	waitConns(t, ce.env, 3)
	resp, b := do(t, c, http.MethodGet, "https://api.example.test/third", nil)
	if resp.StatusCode != http.StatusServiceUnavailable || b != msgUnavailable {
		t.Fatalf("a third stream: %d %q", resp.StatusCode, b)
	}
	for _, b := range bodies {
		_ = b.Close()
	}
	waitConns(t, ce.env, 1)
	if resp, _ := do(t, c, http.MethodGet, "https://api.example.test/fourth", nil); resp.StatusCode != http.StatusOK {
		t.Fatalf("after the others ended: %d", resp.StatusCode)
	}
}

// A refused state never says a value or the CA key.
func TestStateRefusalsCarryNoSecret(t *testing.T) {
	ce := newCredEnv(t, false)
	_, _, other := makeCA(t, "other", time.Now().Add(-time.Hour), time.Now().Add(time.Hour))
	good := ce.shedState(loopback, alpha, false, stdEntries(), stdCreds(), stdValues())
	badValue := good
	badValue.Credentials = &CredentialSet{Values: []CredentialValue{{Name: "forge", Value: "SENTINEL value with spaces"}}}
	short := good
	short.Credentials = &CredentialSet{Values: []CredentialValue{{Name: "forge", Value: "SENTINELshort"}}}
	dup := good
	dup.Credentials = &CredentialSet{Values: []CredentialValue{{Name: "forge", Value: valForge}, {Name: "forge", Value: valForge}}}
	mismatch := good
	mismatch.CA = &CAMaterial{Cert: good.CA.Cert, Key: other.Key}
	garbageKey := good
	garbageKey.CA = &CAMaterial{Cert: good.CA.Cert, Key: "-----BEGIN EC PRIVATE KEY-----\nSENTINELSENTINEL\n-----END EC PRIVATE KEY-----\n"}
	notCA := good
	leaf := upstreamTLS(t)
	notCA.CA = &CAMaterial{Cert: string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: leaf.Certificate[0]})), Key: good.CA.Key}
	badPH := good
	badPH.Policy = credPolicy(t, false, stdEntries(), []policy.Credential{{Name: "x", Placeholder: "shedgate_SENTINEL", Rules: nil}})
	cases := map[string]ShedState{"bad value": badValue, "short": short, "dup": dup, "mismatch": mismatch, "garbage key": garbageKey, "not a CA": notCA, "bad placeholder": badPH}
	for name, st := range cases {
		res := ce.setState(map[netip.Addr]ShedState{loopback: st})
		r := res.Sheds[loopback]
		if r.State != ShedRefused || r.Reason == "" {
			t.Errorf("%s: %+v", name, r)
		}
		for _, bad := range []string{sentinel, keyBody(*good.CA), keyBody(other), "PRIVATE"} {
			if strings.Contains(r.Reason, bad) {
				t.Errorf("%s: the reason %q holds a secret", name, r.Reason)
			}
		}
		if s := ce.g.Status()[loopback]; strings.Contains(s.Reason, sentinel) {
			t.Errorf("%s: status %+v", name, s)
		}
	}
	// A value whose name the policy does not bind is dropped, whatever it
	// holds.
	extra := good
	extra.Credentials = &CredentialSet{Values: append(stdValues(), CredentialValue{Name: "unbound", Value: "not even valid"})}
	if r := ce.setState(map[netip.Addr]ShedState{loopback: extra}).Sheds[loopback]; r.State != ShedLoaded {
		t.Fatalf("an unbound value: %+v", r)
	}
	if s := ce.g.Status()[loopback]; strings.Join(s.Credentials, ",") != "forge,model,pages" {
		t.Fatalf("status %+v", s)
	}
	// A state printed by mistake shows no value and no key.
	for _, f := range []string{"%v", "%+v", "%#v", "%s", "%q", "%d", "%x"} {
		if out := fmt.Sprintf(f, good); strings.Contains(out, sentinel) || strings.Contains(out, keyBody(*good.CA)) {
			t.Errorf("%s prints a secret: %s", f, out)
		}
	}
	noSecrets(t, ce)
}

// The credentials member's JSON: "keep" or a strict list.
func TestCredentialSetJSON(t *testing.T) {
	for _, c := range []struct {
		in   string
		want CredentialSet
		ok   bool
	}{
		{`"keep"`, CredentialSet{Keep: true}, true},
		{`[]`, CredentialSet{Values: []CredentialValue{}}, true},
		{`[{"name":"a","value":"v"}]`, CredentialSet{Values: []CredentialValue{{Name: "a", Value: "v"}}}, true},
		{`"kept"`, CredentialSet{}, false},
		{`"SENTINELvalue"`, CredentialSet{}, false},
		{`{}`, CredentialSet{}, false},
		{`[{"name":"a"}]`, CredentialSet{}, false},
		{`[{"name":"a","value":"SENTINEL","extra":1}]`, CredentialSet{}, false},
		{`[{"name":"a","value":"SENTINEL","value":"x"}]`, CredentialSet{}, false},
		{`[{"name":"a","value":1}]`, CredentialSet{}, false},
		{`[{"Name":"a","value":"SENTINEL"}]`, CredentialSet{}, false},
		{`["SENTINEL"]`, CredentialSet{}, false},
	} {
		var got CredentialSet
		err := json.Unmarshal([]byte(c.in), &got)
		if (err == nil) != c.ok {
			t.Errorf("%s: %v", c.in, err)
			continue
		}
		if err != nil {
			if strings.Contains(err.Error(), sentinel) {
				t.Errorf("%s: the error holds the value: %v", c.in, err)
			}
			continue
		}
		if got.Keep != c.want.Keep || len(got.Values) != len(c.want.Values) {
			t.Errorf("%s: %+v", c.in, got)
		}
		b, _ := json.Marshal(got)
		if string(b) != c.in {
			t.Errorf("%s: round trip %s", c.in, b)
		}
	}
}

// When the gate closes, a shed's upstream pool is closed.
func TestUpstreamPoolClosedOnRemoval(t *testing.T) {
	ce := newCredEnv(t, false)
	ce.loadStd()
	c := ce.client("listener", loopback, true)
	do(t, c, http.MethodGet, "https://api.example.test/pool", nil)
	ce.g.mu.Lock()
	up := ce.g.sheds[loopback].up
	ce.g.mu.Unlock()
	if up.open() == 0 {
		t.Fatal("no upstream connection")
	}
	ce.setState(map[netip.Addr]ShedState{})
	if up.open() != 0 {
		t.Fatalf("%d upstream connections after the shed left", up.open())
	}
	if _, err := up.pool("api.example.test"); !errors.Is(err, errUpstreamClosed) {
		t.Fatalf("a pool of a closed upstream: %v", err)
	}
}

// A state that stops terminating a host closes that host's pool, idle
// connections included, with no guest connection open (sol 9); the other
// hosts' pools stay.
func TestRevokedHostPoolClosedWithNoGuestConnection(t *testing.T) {
	ce := newCredEnv(t, false)
	st := ce.loadStd()
	for _, host := range []string{"api.example.test", "git.example.test"} {
		c := ce.client("listener", loopback, true)
		do(t, c, http.MethodGet, "https://"+host+"/idle", nil)
		c.CloseIdleConnections()
	}
	waitConns(t, ce.env, 0)
	ce.g.mu.Lock()
	up := ce.g.sheds[loopback].up
	ce.g.mu.Unlock()
	pool := func(h string) *hostPool {
		up.mu.Lock()
		defer up.mu.Unlock()
		return up.hosts[h]
	}
	api, git := pool("api.example.test"), pool("git.example.test")
	if api == nil || git == nil || api.open() == 0 || git.open() == 0 {
		t.Fatal("no idle upstream connections")
	}
	// api leaves the rules.
	st.Policy = credPolicy(t, false, []policy.Entry{entry("git.example.test"), entry("pages.example.test")}, stdCreds())
	st.Credentials = &CredentialSet{Keep: true}
	ce.setState(map[netip.Addr]ShedState{loopback: st})
	if api.open() != 0 || pool("api.example.test") != nil {
		t.Fatalf("api's pool survived: %d connections", api.open())
	}
	if git.open() == 0 || pool("git.example.test") != git {
		t.Fatal("git's pool was closed too")
	}
}

// Branch review #5: an ordinary request (not a WebSocket) carries the
// bindings it was swapped by, so a state that removes its credential's
// binding, or holds no value for it any more, cuts it even while its
// upstream dial is still pending: once the state is acknowledged the value
// is never sent. A rotation (another value for the same binding) does not
// cut an ordinary request.
func TestOrdinaryRequestCutWhenItsCredentialGoes(t *testing.T) {
	for _, tc := range []struct {
		name   string
		change func(st *ShedState)
		cut    bool
	}{
		// model keeps api.example.test terminated in every case.
		{"binding removed", func(st *ShedState) { st.Policy = credPolicy(t, false, stdEntries(), stdCreds()[1:]) }, true},
		{"value removed", func(st *ShedState) { st.Credentials = &CredentialSet{Values: stdValues()[1:]} }, true},
		{"value rotated", func(st *ShedState) {
			st.Credentials = &CredentialSet{Values: []CredentialValue{{Name: "forge", Value: valForge + "rotated"}, stdValues()[1], stdValues()[2]}}
		}, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			ce := newCredEnv(t, true)
			st := ce.loadStd()
			c, err := ce.guestTLS("listener", loopback, "api.example.test", []string{"http/1.1"}, false)
			if err != nil {
				t.Fatal(err)
			}
			defer c.Close()
			// The request's upstream dial hangs until released.
			release := make(chan struct{})
			ce.mu.Lock()
			ce.dialGate = release
			ce.mu.Unlock()
			released := false
			defer func() {
				if !released {
					close(release)
				}
			}()
			before := len(ce.dialLog())
			if _, err := io.WriteString(c, "GET /pending HTTP/1.1\r\nHost: api.example.test\r\nAuthorization: Bearer "+phForge+"\r\n\r\n"); err != nil {
				t.Fatal(err)
			}
			for deadline := time.Now().Add(3 * time.Second); len(ce.dialLog()) == before; time.Sleep(5 * time.Millisecond) {
				if time.Now().After(deadline) {
					t.Fatal("the request never dialled its upstream")
				}
			}
			tc.change(&st)
			res := ce.setState(map[netip.Addr]ShedState{loopback: st})
			if tc.cut && res.Closed == 0 {
				t.Fatalf("the state closed nothing: %+v", res)
			}
			// The dial completes after the acknowledgement.
			ce.mu.Lock()
			ce.dialGate = nil
			ce.mu.Unlock()
			close(release)
			released = true
			if !tc.cut {
				_ = c.SetReadDeadline(time.Now().Add(5 * time.Second))
				resp, err := http.ReadResponse(bufio.NewReader(c), nil)
				if err != nil {
					t.Fatalf("the rotated request: %v", err)
				}
				_ = body(t, resp)
				if got := ce.lastTo(t, "/pending").header.Get("Authorization"); got != "Bearer "+valForge {
					t.Fatalf("the request admitted before the rotation carried %q", got)
				}
				return
			}
			_ = c.SetReadDeadline(time.Now().Add(2 * time.Second))
			if resp, err := http.ReadResponse(bufio.NewReader(c), nil); err == nil {
				_ = body(t, resp)
				if resp.StatusCode == http.StatusOK {
					t.Fatalf("the cut request was answered %d", resp.StatusCode)
				}
			}
			// Time for a dial that was not cut to reach the upstream.
			time.Sleep(300 * time.Millisecond)
			for _, r := range ce.upGot() {
				if r.path == "/pending" {
					t.Fatalf("the upstream got the request after the state removed its credential: %q", r.header.Get("Authorization"))
				}
			}
			noSecrets(t, ce)
		})
	}
}

// Branch review (neon #6): a request cut after its upstream answered and
// before the proxy wrote anything (here: the credential it was swapped by
// removed in that window) sends the guest nothing of the answer after the
// state is acknowledged: the answer is refused (ModifyResponse sees the
// cut; the guest gets the gate's fixed 502 or a reset), HTTP/2 as
// HTTP/1.1.
//
// At "head" the cut comes as the proxy is about to write the answer's head
// (after ModifyResponse passed it): kill finds no answer begun, so only the
// writer's latch (killed) stops the head and what follows.
func TestCutBetweenTheAnswerAndItsHead(t *testing.T) {
	for _, tc := range []struct {
		at string
		h2 bool
	}{{"answer", true}, {"answer", false}, {"head", true}, {"head", false}} {
		at, h2 := tc.at, tc.h2
		t.Run(fmt.Sprintf("%s h2=%v", at, h2), func(t *testing.T) {
			ce := newCredEnv(t, false)
			st := ce.loadStd()
			arrived, proceed := make(chan struct{}), make(chan struct{})
			var once sync.Once
			hook := func() {
				once.Do(func() {
					close(arrived)
					<-proceed
				})
			}
			if at == "head" {
				ce.g.hooks.heading.Store(&hook)
			} else {
				ce.g.hooks.answered.Store(&hook)
			}
			c := ce.client("listener", loopback, h2)
			type result struct {
				status int
				err    error
			}
			got := make(chan result, 1)
			go func() {
				req, _ := http.NewRequest(http.MethodGet, "https://api.example.test/answered", nil)
				req.Header.Set("Authorization", "Bearer "+phForge)
				resp, err := c.Do(req)
				if err != nil {
					got <- result{err: err}
					return
				}
				_, _ = io.Copy(io.Discard, resp.Body)
				_ = resp.Body.Close()
				got <- result{status: resp.StatusCode}
			}()
			select {
			case <-arrived:
			case <-time.After(5 * time.Second):
				t.Fatal("the upstream never answered")
			}
			// forge goes; model keeps api.example.test terminated.
			st.Policy = credPolicy(t, false, stdEntries(), stdCreds()[1:])
			if res := ce.setState(map[netip.Addr]ShedState{loopback: st}); res.Closed == 0 {
				t.Fatalf("the state closed nothing: %+v", res)
			}
			close(proceed)
			select {
			case r := <-got:
				if r.err == nil && r.status != http.StatusBadGateway {
					t.Fatalf("the guest got the answer (%d) after the state removed its credential", r.status)
				}
				if at == "head" && r.err == nil {
					t.Fatalf("the guest got a head (%d) written after the cut", r.status)
				}
				// On h2 the stream alone is cut: an answer refused before
				// anything was written is the gate's fixed 502.
				if at == "answer" && h2 && (r.err != nil || r.status != http.StatusBadGateway) {
					t.Fatalf("an answer cut before its head: %d %v, want the fixed 502", r.status, r.err)
				}
			case <-time.After(5 * time.Second):
				t.Fatal("the request neither ended nor was answered")
			}
		})
	}
}

// Branch review (neon #2): an HTTP/2 or HTTP/1.1 event stream swapped by a
// credential is cut when the credential goes while a paths rule keeps its
// host terminated.
func TestEventStreamCutWhenItsCredentialGoesBesideAPathRule(t *testing.T) {
	forgeOnly := []policy.Credential{stdCreds()[0]}
	entries := []policy.Entry{{Host: "api.example.test", Paths: []string{"/*"}}, entry("git.example.test")}
	for _, h2 := range []bool{true, false} {
		for _, what := range []string{"credential removed", "value removed"} {
			t.Run(fmt.Sprintf("h2=%v %s", h2, what), func(t *testing.T) {
				ce := newCredEnv(t, false)
				st := ce.shedState(loopback, alpha, false, entries, forgeOnly, []CredentialValue{{Name: "forge", Value: valForge}})
				if r := ce.setState(map[netip.Addr]ShedState{loopback: st}).Sheds[loopback]; r.State != ShedLoaded {
					t.Fatalf("load: %+v", r)
				}
				c := ce.client("listener", loopback, h2)
				c.Timeout = 0
				req, _ := http.NewRequest(http.MethodGet, "https://api.example.test/stream", nil)
				req.Header.Set("Authorization", "Bearer "+phForge)
				resp, err := c.Do(req)
				if err != nil {
					t.Fatal(err)
				}
				defer resp.Body.Close()
				br := bufio.NewReader(resp.Body)
				if line, err := br.ReadString('\n'); err != nil || line != "data: 0\n" {
					t.Fatalf("first event %q %v", line, err)
				}
				if got := ce.lastTo(t, "/stream").header.Get("Authorization"); got != "Bearer "+valForge {
					t.Fatalf("the stream was not swapped: %q", got)
				}
				if what == "credential removed" {
					st.Policy = credPolicy(t, false, entries, nil)
				} else {
					st.Credentials = &CredentialSet{Values: []CredentialValue{}}
				}
				if res := ce.setState(map[netip.Addr]ShedState{loopback: st}); res.Closed == 0 {
					t.Fatalf("the state closed nothing: %+v", res)
				}
				ended := make(chan error, 1)
				go func() {
					for {
						if _, err := br.ReadString('\n'); err != nil {
							ended <- err
							return
						}
					}
				}()
				select {
				case <-ended:
				case <-time.After(3 * time.Second):
					t.Fatal("the stream outlived the removal of its credential")
				}
			})
		}
	}
}

// Branch re-review (G3): the watchdog that fires as the proxy is about to
// write an answer's head (the answer passed ModifyResponse, nothing is
// written yet) latches the cut before it reads whether the answer began:
// the head never reaches the guest, and the stream is reset. Another
// stream keeps the connection busy, so the request's own watchdog, not the
// connection's idle limit, is what fires.
func TestWatchdogAtTheAnswersHead(t *testing.T) {
	const idle = 300 * time.Millisecond
	ce := newCredEnv(t, false, func(c *Config) { c.Limits.StreamIdleTimeout = idle })
	ce.loadStd()
	c := ce.client("listener", loopback, true)
	c.Timeout = 0
	busy, _ := http.NewRequest(http.MethodGet, "https://api.example.test/stream", nil)
	bresp, err := c.Do(busy)
	if err != nil {
		t.Fatal(err)
	}
	defer bresp.Body.Close()
	br := bufio.NewReader(bresp.Body)
	if _, err := br.ReadString('\n'); err != nil {
		t.Fatal(err)
	}
	go func() { _, _ = io.Copy(io.Discard, br) }()
	var once sync.Once
	hook := func() {
		// Idle at the head for longer than the limit: the request's
		// watchdog fires here.
		once.Do(func() { time.Sleep(3 * idle) })
	}
	ce.g.hooks.heading.Store(&hook)
	// An answer whose body is already whole upstream (the proxy could
	// copy it all after a cancel that came too late).
	req, _ := http.NewRequest(http.MethodGet, "https://api.example.test/answered", nil)
	resp, err := c.Do(req)
	if err == nil {
		_ = resp.Body.Close()
		t.Fatalf("the guest got the head (%d) of an answer the watchdog cut", resp.StatusCode)
	}
	if bresp.ProtoMajor != 2 {
		t.Fatalf("the busy stream is HTTP/%d", bresp.ProtoMajor)
	}
}
