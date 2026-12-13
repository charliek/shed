//go:build linux && netns

// Credentials at the gate (plan 045) in the network-namespace test: the
// real rule set, the real nft and a real gate (see
// netns_gated_linux_test.go), with two gated guests (g1, g2) whose states
// carry gate credentials (the placeholders in the policy, the values beside
// it) and each its own CA; a fake HTTPS upstream in the outside namespace
// (wan), on a second address at 443, with a test CA the gate is given,
// speaking h2 and HTTP/1.1 (a smart-HTTP-like git route and a model route
// that each check the credential they get, an event stream, a WebSocket);
// and in each guest a client that trusts its shed's CA and holds only the
// placeholders. The gate's standard error and audit go to files, which must
// hold no value in any form, while the upstream's own record of what it
// got holds each value (the positive control: the same search finds it
// there).

package netpolicy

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
	"net/http/httptrace"
	"net/url"
	"os"
	"os/exec"
	"path"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/charliek/shed/internal/gate"
	"github.com/charliek/shed/internal/gate/policy"
)

const (
	// upIP is the fake HTTPS upstream's address: a third outside address,
	// which every test name resolves to.
	upIP = "203.0.113.40"

	upstreamEnv = "SHED_NETNS_UPSTREAM" // the upstream helper's configuration file
	guestReqEnv = "SHED_NETNS_REQ"      // a guest client's request (guestReq, JSON)

	// The placeholders the guests hold (the same in both sheds: the gate
	// looks them up per shed, never in a global map).
	phForge = "shedgate_netnsforge234567abcdefghijklmnop"
	phModel = "shedgate_netnsmodel234567abcdefghijklmnop"

	// The values: sentinels that no audit line, log or reply of the gate
	// may hold, in any form. g2 holds a forge value of its own and no
	// model value.
	valForgeG1 = "SENTINELg1forge0000000000valueAA"
	valForgeG2 = "SENTINELg2forge1111111111valueBB"
	valModelG1 = "SENTINEL.g1-model~key+v4/AbC=dEf_0123"

	// gateRefused is the body of the gate's own refusal of a terminated
	// request.
	gateRefused = "shed gate: refused\n"

	fakeRef = "0123456789abcdef0123456789abcdef01234567"
	zeroRef = "0000000000000000000000000000000000000000"
)

// testCA is a CA made for the test: ECDSA P-256 with MaxPathLen 0, as the
// server makes a shed's. Its certificate is written to file: the trust of
// whoever is given it.
type testCA struct {
	cert            *x509.Certificate
	key             *ecdsa.PrivateKey
	certPEM, keyPEM string
	file            string
}

func newTestCA(t *testing.T, dir, base, cn string) *testCA {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	tmpl := &x509.Certificate{
		SerialNumber: randomSerial(t), Subject: pkix.Name{CommonName: cn},
		NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(3 * 365 * 24 * time.Hour),
		KeyUsage:              x509.KeyUsageCertSign | x509.KeyUsageCRLSign,
		BasicConstraintsValid: true, IsCA: true, MaxPathLenZero: true,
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
	ca := &testCA{
		cert: cert, key: key,
		certPEM: string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})),
		keyPEM:  string(pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: kder})),
		file:    filepath.Join(dir, base+".pem"),
	}
	if err := os.WriteFile(ca.file, []byte(ca.certPEM), 0o600); err != nil {
		t.Fatal(err)
	}
	return ca
}

func randomSerial(t *testing.T) *big.Int {
	t.Helper()
	n, err := rand.Int(rand.Reader, new(big.Int).Lsh(big.NewInt(1), 62))
	if err != nil {
		t.Fatal(err)
	}
	return n.Add(n, big.NewInt(1))
}

// leaf signs a server certificate for names, and writes it and its key as
// base-cert.pem and base-key.pem.
func (ca *testCA) leaf(t *testing.T, dir, base string, names ...string) (certFile, keyFile string) {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	tmpl := &x509.Certificate{
		SerialNumber: randomSerial(t), Subject: pkix.Name{CommonName: base},
		DNSNames:  names,
		NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(24 * time.Hour),
		KeyUsage: x509.KeyUsageDigitalSignature, ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, ca.cert, &key.PublicKey, ca.key)
	if err != nil {
		t.Fatal(err)
	}
	kder, err := x509.MarshalECPrivateKey(key)
	if err != nil {
		t.Fatal(err)
	}
	certFile, keyFile = filepath.Join(dir, base+"-cert.pem"), filepath.Join(dir, base+"-key.pem")
	if err := os.WriteFile(certFile, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(keyFile, pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: kder}), 0o600); err != nil {
		t.Fatal(err)
	}
	return certFile, keyFile
}

// keyLine is a line from the middle of the CA's key: what a leak of the key
// would show.
func (ca *testCA) keyLine() string {
	lines := strings.Split(strings.TrimSpace(ca.keyPEM), "\n")
	return lines[len(lines)/2]
}

// parseCerts reads every PEM certificate of b (at least one).
func parseCerts(b []byte) ([]*x509.Certificate, error) {
	var out []*x509.Certificate
	for {
		var blk *pem.Block
		blk, b = pem.Decode(b)
		if blk == nil {
			break
		}
		if blk.Type != "CERTIFICATE" {
			continue
		}
		c, err := x509.ParseCertificate(blk.Bytes)
		if err != nil {
			return nil, err
		}
		out = append(out, c)
	}
	if len(out) == 0 {
		return nil, errors.New("no PEM certificate")
	}
	return out, nil
}

// upstreamConfig is the fake upstream's configuration (a file, since it
// holds the values it accepts).
type upstreamConfig struct {
	Listen string `json:"listen"`
	Cert   string `json:"cert"`
	Key    string `json:"key"`
	// Log is the JSON-lines file of what it got (upSeen).
	Log string `json:"log"`
	// Forge and Model map each value the upstream accepts to the guest it
	// was given for: forge for the git and API routes (Basic's password,
	// or a bearer or token value), model for the model route (x-api-key).
	Forge map[string]string `json:"forge"`
	Model map[string]string `json:"model"`
}

// upSeen is one request the fake upstream got, as it got it: every header
// it carried, values included (the positive control reads them).
type upSeen struct {
	Conn   int                 `json:"conn"` // the upstream connection, numbered
	Proto  int                 `json:"proto"`
	Method string              `json:"method"`
	Host   string              `json:"host"`
	Target string              `json:"target"`
	Header map[string][]string `json:"header"`
	// Who is the guest whose value the request carried ("" none).
	Who string `json:"who,omitempty"`
	// Git is what a git route made of the request.
	Git    string `json:"git,omitempty"`
	Status int    `json:"status"`
}

type upConnKey struct{}

// fakeUpstream serves the routes of helperUpstream.
type fakeUpstream struct {
	cfg upstreamConfig
	mu  sync.Mutex
	log *os.File
}

// helperUpstream is the fake HTTPS upstream, on the address of the
// configuration in SHED_NETNS_UPSTREAM, with h2 and HTTP/1.1. Its routes:
//
//   - <repo>/info/refs?service=git-upload-pack|git-receive-pack: a smart
//     HTTP ref advertisement, given only to Basic with an accepted forge
//     value as its password (401 with a challenge otherwise);
//   - <repo>/git-upload-pack and <repo>/git-receive-pack: a POST of the
//     service's request type whose body starts with a pkt-line, under the
//     same Basic check; it answers the service's result;
//   - /v1/messages: an accepted x-api-key (401 otherwise), then an event
//     stream: five events and an end, or with ?hold=1 an event every 100
//     ms until the request ends;
//   - /ws: a WebSocket upgrade with an accepted forge bearer value (401
//     otherwise), then an echo;
//   - anything else: "ok <host> h<proto>".
//
// It records every request it gets (upSeen) to the log file before it
// answers, and prints "ready" once it listens.
func helperUpstream() int {
	b, err := os.ReadFile(os.Getenv(upstreamEnv))
	if err != nil {
		fmt.Printf("upstream: %v\n", err)
		return 2
	}
	var uc upstreamConfig
	if err := json.Unmarshal(b, &uc); err != nil {
		fmt.Printf("upstream config: %v\n", err)
		return 2
	}
	cert, err := tls.LoadX509KeyPair(uc.Cert, uc.Key)
	if err != nil {
		fmt.Printf("upstream: %v\n", err)
		return 2
	}
	lf, err := os.OpenFile(uc.Log, os.O_WRONLY|os.O_CREATE|os.O_APPEND, 0o600)
	if err != nil {
		fmt.Printf("upstream: %v\n", err)
		return 2
	}
	u := &fakeUpstream{cfg: uc, log: lf}
	var conns atomic.Int64
	protos := new(http.Protocols)
	protos.SetHTTP1(true)
	protos.SetHTTP2(true)
	srv := &http.Server{
		Handler:   u,
		Protocols: protos,
		TLSConfig: &tls.Config{Certificates: []tls.Certificate{cert}, NextProtos: []string{"h2", "http/1.1"}, MinVersion: tls.VersionTLS12},
		ConnContext: func(ctx context.Context, _ net.Conn) context.Context {
			return context.WithValue(ctx, upConnKey{}, int(conns.Add(1)))
		},
		ErrorLog:          log.New(io.Discard, "", 0),
		ReadHeaderTimeout: 10 * time.Second,
	}
	ln, err := net.Listen("tcp4", uc.Listen)
	if err != nil {
		fmt.Printf("upstream: listen %s: %v\n", uc.Listen, err)
		return 2
	}
	go func() {
		if err := srv.ServeTLS(ln, "", ""); err != nil {
			fmt.Fprintf(os.Stderr, "upstream: serve: %v\n", err)
			os.Exit(3)
		}
	}()
	fmt.Println("ready")
	select {}
}

// record writes what the request carried, and the answer the upstream
// gives it, to the log.
func (u *fakeUpstream) record(r *http.Request, who, git string, status int) {
	conn, _ := r.Context().Value(upConnKey{}).(int)
	line, err := json.Marshal(upSeen{Conn: conn, Proto: r.ProtoMajor, Method: r.Method, Host: r.Host, Target: r.RequestURI,
		Header: r.Header, Who: who, Git: git, Status: status})
	if err != nil {
		return
	}
	u.mu.Lock()
	defer u.mu.Unlock()
	_, _ = u.log.Write(append(line, '\n'))
}

// forgeWho is the guest whose forge value r's Authorization carries: as
// Basic's password, or after "Bearer " or "token " ("" none).
func (u *fakeUpstream) forgeWho(r *http.Request) string {
	if _, pass, ok := r.BasicAuth(); ok {
		return u.cfg.Forge[pass]
	}
	word, v, ok := strings.Cut(r.Header.Get("Authorization"), " ")
	if !ok || (!strings.EqualFold(word, "bearer") && !strings.EqualFold(word, "token")) {
		return ""
	}
	return u.cfg.Forge[v]
}

// basicWho is forgeWho for Basic only.
func (u *fakeUpstream) basicWho(r *http.Request) string {
	if _, pass, ok := r.BasicAuth(); ok {
		return u.cfg.Forge[pass]
	}
	return ""
}

func (u *fakeUpstream) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	p := r.URL.Path
	switch {
	case strings.HasSuffix(p, "/info/refs"):
		u.gitRefs(w, r)
	case strings.HasSuffix(p, "/git-upload-pack"), strings.HasSuffix(p, "/git-receive-pack"):
		u.gitRPC(w, r)
	case p == "/v1/messages":
		u.model(w, r)
	case p == "/ws":
		u.ws(w, r)
	default:
		_, _ = io.Copy(io.Discard, io.LimitReader(r.Body, 1<<20))
		who := u.forgeWho(r)
		if m := u.cfg.Model[r.Header.Get("X-Api-Key")]; m != "" && who == "" {
			who = m
		}
		u.record(r, who, "", http.StatusOK)
		w.Header().Set("X-Up-Who", who)
		_, _ = fmt.Fprintf(w, "ok %s h%d\n", r.Host, r.ProtoMajor)
	}
}

// pktLine is s as a git pkt-line.
func pktLine(s string) string { return fmt.Sprintf("%04x%s", len(s)+4, s) }

// firstPktLine is the first pkt-line of b ("flush" for 0000); ok false
// when b does not start with one.
func firstPktLine(b []byte) (string, bool) {
	if len(b) < 4 {
		return "", false
	}
	n, err := strconv.ParseUint(string(b[:4]), 16, 16)
	switch {
	case err != nil:
		return "", false
	case n == 0:
		return "flush", true
	case n < 4 || int(n) > len(b):
		return "", false
	}
	return string(b[4:n]), true
}

// challenge answers 401 with a Basic challenge, as a git host does.
func (u *fakeUpstream) challenge(w http.ResponseWriter, r *http.Request, git string) {
	u.record(r, "", git+": unauthorised", http.StatusUnauthorized)
	w.Header().Set("WWW-Authenticate", `Basic realm="git"`)
	http.Error(w, "authentication required", http.StatusUnauthorized)
}

func (u *fakeUpstream) gitRefs(w http.ResponseWriter, r *http.Request) {
	svc := r.URL.Query().Get("service")
	if svc != "git-upload-pack" && svc != "git-receive-pack" {
		u.record(r, "", "info/refs: not smart HTTP", http.StatusForbidden)
		http.Error(w, "smart HTTP only", http.StatusForbidden)
		return
	}
	who := u.basicWho(r)
	if who == "" {
		u.challenge(w, r, "info/refs "+svc)
		return
	}
	u.record(r, who, "info/refs "+svc, http.StatusOK)
	w.Header().Set("Content-Type", "application/x-"+svc+"-advertisement")
	w.Header().Set("Cache-Control", "no-cache")
	w.Header().Set("X-Up-Who", who)
	_, _ = io.WriteString(w, pktLine("# service="+svc+"\n")+"0000"+
		pktLine(fakeRef+" refs/heads/main\x00report-status side-band-64k\n")+"0000")
}

func (u *fakeUpstream) gitRPC(w http.ResponseWriter, r *http.Request) {
	svc := path.Base(r.URL.Path)
	if r.Method != http.MethodPost {
		u.record(r, "", svc+": not a POST", http.StatusMethodNotAllowed)
		http.Error(w, "POST only", http.StatusMethodNotAllowed)
		return
	}
	who := u.basicWho(r)
	if who == "" {
		u.challenge(w, r, svc)
		return
	}
	if ct := r.Header.Get("Content-Type"); ct != "application/x-"+svc+"-request" {
		u.record(r, who, svc+": content type "+ct, http.StatusUnsupportedMediaType)
		http.Error(w, "not a "+svc+" request", http.StatusUnsupportedMediaType)
		return
	}
	body, err := io.ReadAll(io.LimitReader(r.Body, 1<<20))
	first, ok := firstPktLine(body)
	if err != nil || !ok {
		u.record(r, who, svc+": not a pkt-line request", http.StatusBadRequest)
		http.Error(w, "not a pkt-line request", http.StatusBadRequest)
		return
	}
	u.record(r, who, fmt.Sprintf("%s %d bytes, first pkt-line %q", svc, len(body), first), http.StatusOK)
	w.Header().Set("Content-Type", "application/x-"+svc+"-result")
	w.Header().Set("Cache-Control", "no-cache")
	w.Header().Set("X-Up-Who", who)
	if svc == "git-receive-pack" {
		_, _ = io.WriteString(w, pktLine("unpack ok\n")+pktLine("ok refs/heads/main\n")+"0000")
		return
	}
	_, _ = io.WriteString(w, pktLine("NAK\n"))
}

func (u *fakeUpstream) model(w http.ResponseWriter, r *http.Request) {
	who := u.cfg.Model[r.Header.Get("X-Api-Key")]
	if who == "" {
		u.record(r, "", "", http.StatusUnauthorized)
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusUnauthorized)
		_, _ = io.WriteString(w, `{"type":"error","error":{"type":"authentication_error","message":"invalid x-api-key"}}`)
		return
	}
	_, _ = io.Copy(io.Discard, io.LimitReader(r.Body, 1<<20))
	u.record(r, who, "", http.StatusOK)
	hold := r.URL.Query().Get("hold") == "1"
	w.Header().Set("Content-Type", "text/event-stream")
	w.Header().Set("Cache-Control", "no-cache")
	w.Header().Set("X-Up-Who", who)
	w.WriteHeader(http.StatusOK)
	rc := http.NewResponseController(w)
	send := func(event, data string) bool {
		if _, err := fmt.Fprintf(w, "event: %s\ndata: %s\n\n", event, data); err != nil {
			return false
		}
		return rc.Flush() == nil
	}
	if !send("message_start", `{"type":"message_start"}`) {
		return
	}
	for i := 0; hold || i < 5; i++ {
		select {
		case <-r.Context().Done():
			return
		case <-time.After(100 * time.Millisecond):
		}
		if !send("content_block_delta", fmt.Sprintf(`{"type":"content_block_delta","index":%d}`, i)) {
			return
		}
	}
	send("message_stop", `{"type":"message_stop"}`)
}

func (u *fakeUpstream) ws(w http.ResponseWriter, r *http.Request) {
	who := u.forgeWho(r)
	switch {
	case !strings.EqualFold(r.Header.Get("Upgrade"), "websocket"):
		u.record(r, who, "", http.StatusBadRequest)
		http.Error(w, "want websocket", http.StatusBadRequest)
		return
	case who == "":
		u.record(r, "", "", http.StatusUnauthorized)
		http.Error(w, "authentication required", http.StatusUnauthorized)
		return
	}
	u.record(r, who, "", http.StatusSwitchingProtocols)
	c, brw, err := http.NewResponseController(w).Hijack()
	if err != nil {
		return
	}
	defer c.Close()
	_, _ = brw.WriteString("HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nX-Up-Who: " + who + "\r\n\r\n")
	_ = brw.Flush()
	_, _ = io.Copy(c, brw) // echo
}

// guestReq is one request a guest client makes (helperGuest,
// helperGuestHold). The guest holds placeholders only, never a value.
type guestReq struct {
	URL    string `json:"url"`
	Method string `json:"method,omitempty"`
	// Host is the request's Host when it is not the URL's.
	Host   string              `json:"host,omitempty"`
	Header map[string][]string `json:"header,omitempty"`
	Body   string              `json:"body,omitempty"`
	// H2 offers h2 and HTTP/1.1; otherwise HTTP/1.1 only.
	H2 bool `json:"h2,omitempty"`
	// Roots is the PEM file of the CA the guest trusts (its shed's).
	Roots string `json:"roots"`
	// Addr is the address dialled; empty, the URL's host is resolved
	// through the gateway's DNS (the gate's), as a guest's tools do.
	Addr string `json:"addr,omitempty"`
	// Raw, when set, is sent as it is on a TLS connection offering
	// HTTP/1.1 only, and one answer is read; after a 101, each of Echo is
	// sent and read back.
	Raw  string   `json:"raw,omitempty"`
	Echo []string `json:"echo,omitempty"`
	// Events reads that many event-stream events, then ends the request.
	Events int `json:"events,omitempty"`
	// Hold (helperGuestHold) is "events" (an event stream) or "ws" (Raw's
	// WebSocket).
	Hold string `json:"hold,omitempty"`
}

// guestRes is what a guest's request got.
type guestRes struct {
	Err       string   `json:"err,omitempty"`
	Status    int      `json:"status,omitempty"`
	Proto     int      `json:"proto,omitempty"`
	ALPN      string   `json:"alpn,omitempty"`
	Issuer    string   `json:"issuer,omitempty"` // the issuer of the certificate the guest was shown
	Who       string   `json:"who,omitempty"`    // the upstream's X-Up-Who
	Type      string   `json:"type,omitempty"`
	Challenge string   `json:"challenge,omitempty"` // WWW-Authenticate
	Body      string   `json:"body,omitempty"`
	Echoed    []string `json:"echoed,omitempty"`
	Events    int      `json:"events,omitempty"`
	EventsMS  int64    `json:"events_ms,omitempty"`
}

// guestDial makes a guest's TLS connection for host: to req.Addr, or to
// the address the gateway's DNS gives host, on 443; verified against
// req.Roots only.
func guestDial(ctx context.Context, req guestReq, host string, protos []string) (*tls.Conn, error) {
	pemBytes, err := os.ReadFile(req.Roots)
	if err != nil {
		return nil, err
	}
	pool := x509.NewCertPool()
	if !pool.AppendCertsFromPEM(pemBytes) {
		return nil, errors.New("no roots")
	}
	addr := req.Addr
	if addr == "" {
		r := &net.Resolver{PreferGo: true, Dial: func(ctx context.Context, _, _ string) (net.Conn, error) {
			var d net.Dialer
			return d.DialContext(ctx, "udp4", gw+":53")
		}}
		lctx, cancel := context.WithTimeout(ctx, 3*time.Second)
		ips, err := r.LookupIP(lctx, "ip4", host)
		cancel()
		if err != nil {
			return nil, fmt.Errorf("resolve %s: %w", host, err)
		}
		addr = net.JoinHostPort(ips[0].String(), "443")
	}
	d := net.Dialer{Timeout: 3 * time.Second}
	raw, err := d.DialContext(ctx, "tcp4", addr)
	if err != nil {
		return nil, err
	}
	c := tls.Client(raw, &tls.Config{ServerName: host, RootCAs: pool, NextProtos: protos, MinVersion: tls.VersionTLS12})
	hctx, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()
	if err := c.HandshakeContext(hctx); err != nil {
		_ = raw.Close()
		return nil, err
	}
	return c, nil
}

// connInfo fills res with what the TLS connection negotiated and was
// shown.
func connInfo(res *guestRes, cs *tls.ConnectionState) {
	if cs == nil {
		return
	}
	res.ALPN = cs.NegotiatedProtocol
	if len(cs.PeerCertificates) > 0 {
		res.Issuer = cs.PeerCertificates[0].Issuer.CommonName
	}
}

// guestTransport is a guest's HTTP transport for req (h2 when req.H2), and
// what its last connection negotiated.
func guestTransport(req guestReq) (*http.Transport, func() *tls.ConnectionState) {
	protos := []string{"http/1.1"}
	if req.H2 {
		protos = []string{"h2", "http/1.1"}
	}
	var mu sync.Mutex
	var st *tls.ConnectionState
	tr := &http.Transport{
		DialTLSContext: func(ctx context.Context, _, addr string) (net.Conn, error) {
			host, _, err := net.SplitHostPort(addr)
			if err != nil {
				return nil, err
			}
			c, err := guestDial(ctx, req, host, protos)
			if err != nil {
				return nil, err
			}
			cs := c.ConnectionState()
			mu.Lock()
			st = &cs
			mu.Unlock()
			return c, nil
		},
		ForceAttemptHTTP2:  req.H2,
		DisableCompression: true,
	}
	if !req.H2 {
		tr.TLSNextProto = map[string]func(string, *tls.Conn) http.RoundTripper{}
	}
	return tr, func() *tls.ConnectionState {
		mu.Lock()
		defer mu.Unlock()
		return st
	}
}

// newGuestRequest is req as an *http.Request.
func newGuestRequest(ctx context.Context, req guestReq) (*http.Request, error) {
	method := req.Method
	if method == "" {
		method = http.MethodGet
	}
	var body io.Reader
	if req.Body != "" {
		body = strings.NewReader(req.Body)
	}
	hr, err := http.NewRequestWithContext(ctx, method, req.URL, body)
	if err != nil {
		return nil, err
	}
	if req.Host != "" {
		hr.Host = req.Host
	}
	for k, vs := range req.Header {
		for _, v := range vs {
			hr.Header.Add(k, v)
		}
	}
	return hr, nil
}

// helperGuest makes the request in SHED_NETNS_REQ and prints what it got
// (guestRes, one JSON line).
func helperGuest() int {
	var req guestReq
	if err := json.Unmarshal([]byte(os.Getenv(guestReqEnv)), &req); err != nil {
		fmt.Fprintf(os.Stderr, "guest: %v\n", err)
		return 1
	}
	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()
	var res guestRes
	if req.Raw != "" {
		res = guestRaw(ctx, req)
	} else {
		res = guestHTTP(ctx, req)
	}
	b, _ := json.Marshal(res)
	fmt.Println(string(b))
	return 0
}

func guestHTTP(ctx context.Context, req guestReq) guestRes {
	tr, state := guestTransport(req)
	defer tr.CloseIdleConnections()
	client := &http.Client{Transport: tr, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	var res guestRes
	hr, err := newGuestRequest(ctx, req)
	if err != nil {
		res.Err = err.Error()
		return res
	}
	resp, err := client.Do(hr)
	connInfo(&res, state())
	if err != nil {
		res.Err = err.Error()
		return res
	}
	defer resp.Body.Close()
	res.Status, res.Proto = resp.StatusCode, resp.ProtoMajor
	res.Who, res.Type, res.Challenge = resp.Header.Get("X-Up-Who"), resp.Header.Get("Content-Type"), resp.Header.Get("WWW-Authenticate")
	if req.Events > 0 {
		start := time.Now()
		br := bufio.NewReader(resp.Body)
		for res.Events < req.Events {
			line, err := br.ReadString('\n')
			if err != nil {
				res.Err = "events: " + err.Error()
				break
			}
			if strings.HasPrefix(line, "data:") {
				res.Events++
			}
		}
		res.EventsMS = time.Since(start).Milliseconds()
		return res
	}
	b, err := io.ReadAll(io.LimitReader(resp.Body, 64<<10))
	res.Body = string(b)
	if err != nil {
		res.Err = "body: " + err.Error()
	}
	return res
}

func guestRaw(ctx context.Context, req guestReq) guestRes {
	var res guestRes
	u, err := url.Parse(req.URL)
	if err != nil {
		res.Err = err.Error()
		return res
	}
	c, err := guestDial(ctx, req, u.Hostname(), []string{"http/1.1"})
	if err != nil {
		res.Err = err.Error()
		return res
	}
	defer c.Close()
	cs := c.ConnectionState()
	connInfo(&res, &cs)
	_ = c.SetDeadline(time.Now().Add(5 * time.Second))
	if _, err := io.WriteString(c, req.Raw); err != nil {
		res.Err = "write: " + err.Error()
		return res
	}
	br := bufio.NewReader(c)
	resp, err := http.ReadResponse(br, nil)
	if err != nil {
		res.Err = "read: " + err.Error()
		return res
	}
	defer resp.Body.Close()
	res.Status, res.Proto = resp.StatusCode, resp.ProtoMajor
	res.Who, res.Type, res.Challenge = resp.Header.Get("X-Up-Who"), resp.Header.Get("Content-Type"), resp.Header.Get("WWW-Authenticate")
	if resp.StatusCode == http.StatusSwitchingProtocols {
		for _, m := range req.Echo {
			if _, err := io.WriteString(c, m); err != nil {
				res.Err = "echo: " + err.Error()
				return res
			}
			buf := make([]byte, len(m))
			if _, err := io.ReadFull(br, buf); err != nil {
				res.Err = "echo: " + err.Error()
				return res
			}
			res.Echoed = append(res.Echoed, string(buf))
		}
		return res
	}
	b, err := io.ReadAll(io.LimitReader(resp.Body, 64<<10))
	res.Body = string(b)
	if err != nil {
		res.Err = "body: " + err.Error()
	}
	return res
}

// helperGuestHold keeps the request in SHED_NETNS_REQ open: an event
// stream (Hold "events") or a WebSocket (Hold "ws"). It prints "connected"
// once it is open (the stream's first event came; the switch came), or
// "refused <why>"; then on each line of stdin it prints "alive" (a new
// event came within 1.5 s; the echo of a byte came back) or "dead <why>".
func helperGuestHold() int {
	var req guestReq
	if err := json.Unmarshal([]byte(os.Getenv(guestReqEnv)), &req); err != nil {
		fmt.Fprintf(os.Stderr, "guest: %v\n", err)
		return 1
	}
	in := bufio.NewScanner(os.Stdin)
	switch req.Hold {
	case "events":
		return holdEvents(req, in)
	case "ws":
		return holdWS(req, in)
	}
	fmt.Fprintf(os.Stderr, "guest: hold %q\n", req.Hold)
	return 1
}

func holdEvents(req guestReq, in *bufio.Scanner) int {
	tr, _ := guestTransport(req)
	hr, err := newGuestRequest(context.Background(), req)
	if err != nil {
		fmt.Println("refused " + err.Error())
		return 0
	}
	resp, err := (&http.Client{Transport: tr}).Do(hr)
	if err != nil {
		fmt.Println("refused " + err.Error())
		return 0
	}
	if resp.StatusCode != http.StatusOK {
		fmt.Printf("refused status %d\n", resp.StatusCode)
		return 0
	}
	events := make(chan struct{}, 256)
	var rerr error // set before events is closed
	go func() {
		br := bufio.NewReader(resp.Body)
		for {
			line, err := br.ReadString('\n')
			if err != nil {
				rerr = err
				close(events)
				return
			}
			if strings.HasPrefix(line, "data:") {
				select {
				case events <- struct{}{}:
				default:
				}
			}
		}
	}()
	select {
	case _, ok := <-events:
		if !ok {
			fmt.Println("refused " + whyClosed(rerr))
			return 0
		}
	case <-time.After(5 * time.Second):
		fmt.Println("refused no event")
		return 0
	}
	fmt.Println("connected")
	// drain takes the events that came; false once the stream ended.
	drain := func() bool {
		for {
			select {
			case _, ok := <-events:
				if !ok {
					return false
				}
			default:
				return true
			}
		}
	}
	for in.Scan() {
		if p, ok := strings.CutPrefix(in.Text(), "request "); ok {
			fmt.Println(holdRequest(tr, req, p))
			continue
		}
		// What came before the probe (and what was on its way) proves
		// nothing: only an event sent after it does.
		if !drain() {
			fmt.Println("dead " + whyClosed(rerr))
			continue
		}
		time.Sleep(300 * time.Millisecond)
		if !drain() {
			fmt.Println("dead " + whyClosed(rerr))
			continue
		}
		select {
		case _, ok := <-events:
			if ok {
				fmt.Println("alive")
			} else {
				fmt.Println("dead " + whyClosed(rerr))
			}
		case <-time.After(1500 * time.Millisecond):
			fmt.Println("dead timeout")
		}
	}
	return 0
}

// holdRequest makes one more request on the held request's transport, so
// on its connection when that still stands: the held request's method,
// headers and body, to path on its host. It prints the status, whether
// the connection was reused and who the upstream saw.
func holdRequest(tr *http.Transport, req guestReq, path string) string {
	u, err := url.Parse(req.URL)
	if err != nil {
		return "request error " + err.Error()
	}
	var reused atomic.Bool
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	ctx = httptrace.WithClientTrace(ctx, &httptrace.ClientTrace{GotConn: func(i httptrace.GotConnInfo) { reused.Store(i.Reused) }})
	next := req
	next.URL = "https://" + u.Host + path
	hr, err := newGuestRequest(ctx, next)
	if err != nil {
		return "request error " + err.Error()
	}
	resp, err := (&http.Client{Transport: tr}).Do(hr)
	if err != nil {
		return "request error " + whyClosed(err)
	}
	_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 1<<20))
	_ = resp.Body.Close()
	return fmt.Sprintf("request %d reused=%v who=%s", resp.StatusCode, reused.Load(), resp.Header.Get("X-Up-Who"))
}

func holdWS(req guestReq, in *bufio.Scanner) int {
	u, err := url.Parse(req.URL)
	if err != nil {
		fmt.Println("refused " + err.Error())
		return 0
	}
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	c, err := guestDial(ctx, req, u.Hostname(), []string{"http/1.1"})
	cancel()
	if err != nil {
		fmt.Println("refused " + err.Error())
		return 0
	}
	defer c.Close()
	_ = c.SetDeadline(time.Now().Add(5 * time.Second))
	if _, err := io.WriteString(c, req.Raw); err != nil {
		fmt.Println("refused " + whyClosed(err))
		return 0
	}
	br := bufio.NewReader(c)
	resp, err := http.ReadResponse(br, nil)
	if err != nil {
		fmt.Println("refused " + whyClosed(err))
		return 0
	}
	if resp.StatusCode != http.StatusSwitchingProtocols {
		fmt.Printf("refused status %d\n", resp.StatusCode)
		return 0
	}
	fmt.Println("connected")
	buf := make([]byte, 1)
	for in.Scan() {
		_ = c.SetDeadline(time.Now().Add(1500 * time.Millisecond))
		if _, err := c.Write([]byte("x")); err != nil {
			fmt.Println("dead " + whyClosed(err))
			continue
		}
		if _, err := io.ReadFull(br, buf); err != nil {
			fmt.Println("dead " + whyClosed(err))
			continue
		}
		fmt.Println("alive")
	}
	return 0
}

// startUpstream starts the fake upstream in wan with uc (written to dir)
// and waits for it.
func (tp *topo) startUpstream(dir string, uc upstreamConfig) {
	tp.t.Helper()
	b, err := json.Marshal(uc)
	if err != nil {
		tp.t.Fatal(err)
	}
	conf := filepath.Join(dir, "upstream.json")
	if err := os.WriteFile(conf, b, 0o600); err != nil {
		tp.t.Fatal(err)
	}
	cmd := exec.Command("ip", "netns", "exec", tp.ns("wan"), tp.exe, "-test.run=^$")
	cmd.Env = append(os.Environ(), helperEnv+"=upstream", upstreamEnv+"="+conf)
	stdout, err := cmd.StdoutPipe()
	if err != nil {
		tp.t.Fatal(err)
	}
	cmd.Stderr = os.Stderr
	if err := cmd.Start(); err != nil {
		tp.t.Fatal(err)
	}
	tp.t.Cleanup(func() {
		_ = cmd.Process.Kill()
		_ = cmd.Wait()
	})
	if line, err := bufio.NewReader(stdout).ReadString('\n'); err != nil || strings.TrimSpace(line) != "ready" {
		tp.t.Fatalf("upstream in wan: %q %v", line, err)
	}
}

// guest makes one request from ns (helperGuest).
func (tp *topo) guest(ns string, req guestReq) guestRes {
	tp.t.Helper()
	b, err := json.Marshal(req)
	if err != nil {
		tp.t.Fatal(err)
	}
	out := tp.helperOut(ns, helperEnv+"=guest", guestReqEnv+"="+string(b))
	var res guestRes
	if err := json.Unmarshal([]byte(out), &res); err != nil {
		tp.t.Fatalf("guest in %s printed %q: %v", ns, out, err)
	}
	return res
}

// guestHold opens a held request from ns (helperGuestHold); nil, with the
// test failed, when it does not open.
func (tp *topo) guestHold(ns string, req guestReq) *held {
	tp.t.Helper()
	b, err := json.Marshal(req)
	if err != nil {
		tp.t.Fatal(err)
	}
	cmd := exec.Command("ip", "netns", "exec", tp.ns(ns), tp.exe, "-test.run=^$")
	cmd.Env = append(os.Environ(), helperEnv+"=guesthold", guestReqEnv+"="+string(b))
	stdin, err := cmd.StdinPipe()
	if err != nil {
		tp.t.Fatal(err)
	}
	stdout, err := cmd.StdoutPipe()
	if err != nil {
		tp.t.Fatal(err)
	}
	cmd.Stderr = os.Stderr
	if err := cmd.Start(); err != nil {
		tp.t.Fatal(err)
	}
	h := &held{cmd: cmd, stdin: stdin, out: bufio.NewReader(stdout)}
	tp.t.Cleanup(h.close)
	if line, _ := h.out.ReadString('\n'); strings.TrimSpace(line) != "connected" {
		tp.t.Errorf("%s: the held request to %s did not open: %q", ns, req.URL, strings.TrimSpace(line))
		h.close()
		return nil
	}
	return h
}

// jsonLines reads the complete JSON lines of a file into T (none when it
// does not exist yet); a line still being written is left out.
func jsonLines[T any](t *testing.T, file string) []T {
	t.Helper()
	b, err := os.ReadFile(file)
	if errors.Is(err, os.ErrNotExist) {
		return nil
	}
	if err != nil {
		t.Fatal(err)
	}
	if i := strings.LastIndexByte(string(b), '\n'); i >= 0 {
		b = b[:i+1]
	} else {
		b = nil
	}
	var out []T
	for _, line := range strings.Split(strings.TrimSpace(string(b)), "\n") {
		if line == "" {
			continue
		}
		var v T
		if err := json.Unmarshal([]byte(line), &v); err != nil {
			t.Fatalf("%s: a line that does not decode: %v", filepath.Base(file), err)
		}
		out = append(out, v)
	}
	return out
}

// requestLines are the gate's decision lines for terminated requests
// (those with a method) among lines from index from on.
func requestLines(lines []gate.Line, from int) []gate.Record {
	var out []gate.Record
	for _, l := range lines[min(from, len(lines)):] {
		if l.Event == gate.EventDecision && l.Protocol == gate.ProtoTLS && l.Method != "" {
			out = append(out, l.Record)
		}
	}
	return out
}

// valueForms are the forms a value is searched for: as it is, and in
// standard and URL-safe base64 at each of the three alignments (the
// characters that only the value's own bytes decide, which any encoding
// of a text holding the value contains).
func valueForms(v string) map[string]string {
	forms := map[string]string{"raw": v}
	for name, enc := range map[string]*base64.Encoding{"base64": base64.StdEncoding, "base64url": base64.URLEncoding} {
		for k := 0; k < 3; k++ {
			s := enc.EncodeToString(append(make([]byte, k), v...))
			start := 0
			if k > 0 {
				start = 4 // the first group holds bytes before the value
			}
			end := (k + len(v)) / 3 * 4 // whole groups: a partial one depends on what follows
			forms[fmt.Sprintf("%s+%d", name, k)] = s[start:end]
		}
	}
	return forms
}

// foundForms names the forms of v that text holds, sorted.
func foundForms(text, v string) []string {
	var out []string
	for name, f := range valueForms(v) {
		if strings.Contains(text, f) {
			out = append(out, name)
		}
	}
	slices.Sort(out)
	return out
}

// hasBase64 reports whether forms names a base64 form.
func hasBase64(forms []string) bool {
	return slices.ContainsFunc(forms, func(f string) bool { return strings.HasPrefix(f, "base64") })
}

func basicAuth(user, pass string) string {
	return "Basic " + base64.StdEncoding.EncodeToString([]byte(user+":"+pass))
}

// wsUpgrade is a WebSocket upgrade request to host's /ws, with auth as its
// Authorization.
func wsUpgrade(host, auth string) string {
	return "GET /ws HTTP/1.1\r\nHost: " + host + "\r\nConnection: Upgrade\r\nUpgrade: websocket\r\n" +
		"Sec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\nSec-WebSocket-Version: 13\r\nAuthorization: " + auth + "\r\n\r\n"
}

// credShed is a gated guest with gate credentials: its incarnation, its
// CA and its values.
type credShed struct {
	id     gate.ShedIdentity
	ip     string
	ca     *testCA
	values []gate.CredentialValue
}

// state is the shed's state: a policy allowing entries and binding creds,
// its values beside it, and its CA.
func (s credShed) state(t *testing.T, entries []policy.Entry, creds []policy.Credential) gate.ShedState {
	t.Helper()
	pol, err := json.Marshal(policy.Policy{Version: policy.Version, Mode: policy.ModeGated, Sets: []string{"test"}, Allow: inTestSet(entries), Credentials: creds})
	if err != nil {
		t.Fatal(err)
	}
	return gate.ShedState{Identity: s.id, Policy: pol,
		Credentials: &gate.CredentialSet{Values: s.values},
		CA:          &gate.CAMaterial{Cert: s.ca.certPEM, Key: gate.Secret(s.ca.keyPEM)}}
}

// credEntries are the test's rules: api.example.test plain (terminated by
// its credential alone); git.example.test with GET and POST below one
// repository; model.example.test with POST below /v1/; plain.example.test
// plain and bound to nothing (passed through).
func credEntries() []policy.Entry {
	return []policy.Entry{
		{Host: "api.example.test"},
		{Host: "git.example.test", Paths: []string{"/org/repo.git/*"}, Methods: []string{"GET", "POST"}},
		{Host: "model.example.test", Paths: []string{"/v1/*"}, Methods: []string{"POST"}},
		{Host: "plain.example.test"},
	}
}

// credBindings are the test's credentials: forge as a bearer (or token)
// on api.example.test and as Basic on git.example.test; model raw in
// model.example.test's x-api-key.
func credBindings() []policy.Credential {
	return []policy.Credential{
		{Name: "forge", Placeholder: phForge, Rules: []policy.CredentialRule{
			{Host: "api.example.test", Header: "Authorization", Scheme: policy.SchemeBearer},
			{Host: "git.example.test", Header: "Authorization", Scheme: policy.SchemeBasic},
		}},
		{Name: "model", Placeholder: phModel, Rules: []policy.CredentialRule{
			{Host: "model.example.test", Header: "x-api-key", Scheme: policy.SchemeRaw},
		}},
	}
}

func TestNetnsGateCredentials(t *testing.T) {
	for _, ph := range []string{phForge, phModel} {
		if !policy.ValidPlaceholder(ph) {
			t.Fatalf("%s is not a placeholder", ph)
		}
	}
	tp := buildTopo(t)
	runner := nsTableRunner(t, tp)
	ctx := context.Background()
	dir := t.TempDir()
	ports := GatePorts{HTTP: 15080, TLS: 15443, TCP: 15000, DNS: 15353}
	cfg := Config{ServerName: "shedtest", Bridge: "shed-br0", Gateway: gw, Gate: ports}
	sheds := []Shed{
		{Name: "g1", TAP: "shed-tap-0", MAC: g1MAC, IP: g1IP, Profile: Gated},
		{Name: "g2", TAP: "shed-tap-1", MAC: g2MAC, IP: g2IP, Profile: Gated},
		{Name: "g3", TAP: "shed-tap-2", MAC: g3MAC, IP: g3IP, Profile: Isolated},
	}

	// The outside: the resolver the gate asks, and the fake upstream at a
	// third address on 443, with a test CA of its own.
	tp.ipn("wan", "addr", "add", upIP+"/24", "dev", "eth0")
	tp.resolver("wan", "0.0.0.0:5300", map[string]string{
		"api.example.test": upIP, "git.example.test": upIP, "model.example.test": upIP, "plain.example.test": upIP,
	})
	upCA := newTestCA(t, dir, "upstream-ca", "upstream test CA")
	upCert, upKey := upCA.leaf(t, dir, "upstream", "*.example.test")
	upLog := filepath.Join(dir, "upstream.jsonl")
	tp.startUpstream(dir, upstreamConfig{Listen: upIP + ":443", Cert: upCert, Key: upKey, Log: upLog,
		Forge: map[string]string{valForgeG1: "g1", valForgeG2: "g2"}, Model: map[string]string{valModelG1: "g1"}})
	upMark := func() int { return len(jsonLines[upSeen](t, upLog)) }
	upSince := func(from int) []upSeen { return jsonLines[upSeen](t, upLog)[from:] }

	// The sheds, each with its own CA, which its guest trusts.
	created := time.Date(2026, 12, 6, 10, 0, 0, 0, time.UTC)
	g1 := credShed{id: gate.ShedIdentity{Name: "g1", CreatedAt: created}, ip: g1IP, ca: newTestCA(t, dir, "g1-ca", "g1 shed CA"),
		values: []gate.CredentialValue{{Name: "forge", Value: valForgeG1}, {Name: "model", Value: valModelG1}}}
	g2 := credShed{id: gate.ShedIdentity{Name: "g2", CreatedAt: created.Add(time.Minute)}, ip: g2IP, ca: newTestCA(t, dir, "g2-ca", "g2 shed CA"),
		values: []gate.CredentialValue{{Name: "forge", Value: valForgeG2}}}
	states := func(entries []policy.Entry, creds []policy.Credential) map[string]gate.ShedState {
		return map[string]gate.ShedState{g1.ip: g1.state(t, entries, creds), g2.ip: g2.state(t, entries, creds)}
	}

	// The gate: its standard error and its audit lines to files. It runs
	// with net/http's HTTP/2 debug logging on, which writes header values
	// to the global logger: the gate's own discard of that logger (as
	// shed-gate's) is what keeps them out of its standard error.
	errPath := filepath.Join(dir, "gate.stderr")
	errFile, err := os.Create(errPath)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = errFile.Close() })
	auditPath := filepath.Join(dir, "gate-audit.jsonl")
	const mark = "netns gate credentials: the gate's standard error"
	gt := tp.startGateOpts(gw, ports, wanIP+":5300", gateOpts{roots: upCA.certPEM, mark: mark, stderr: errFile, audit: auditPath,
		env: []string{"GODEBUG=http2debug=2"}})
	full := states(credEntries(), credBindings())
	gt.set(t, full)

	m := NewManager(cfg, runner, Open)
	if err := m.Rebuild(ctx, sheds); err != nil {
		t.Fatalf("apply: %v", err)
	}
	if !m.Verified() {
		t.Fatal("the tables do not verify")
	}

	auditMark := func() int { return len(jsonLines[gate.Line](t, auditPath)) }
	// expectLine waits for the gate's one decision line for a terminated
	// request written since from, and checks it.
	expectLine := func(t *testing.T, what string, from int, want func(gate.Record) bool) {
		t.Helper()
		var got []gate.Record
		for deadline := time.Now().Add(3 * time.Second); ; time.Sleep(20 * time.Millisecond) {
			got = requestLines(jsonLines[gate.Line](t, auditPath), from)
			if len(got) > 0 || time.Now().After(deadline) {
				break
			}
		}
		time.Sleep(50 * time.Millisecond) // a second line, if one were written
		got = requestLines(jsonLines[gate.Line](t, auditPath), from)
		if len(got) != 1 || !want(got[0]) {
			t.Errorf("%s: the gate's request lines %+v", what, got)
		}
	}
	// expectRefusal checks a request the gate refused itself: its 403, the
	// one line with reason, and nothing at the upstream.
	expectRefusal := func(t *testing.T, what string, ns string, req guestReq, reason string) {
		t.Helper()
		um, am := upMark(), auditMark()
		r := tp.guest(ns, req)
		if r.Err != "" || r.Status != http.StatusForbidden || r.Body != gateRefused || r.Who != "" {
			t.Errorf("%s: %+v, want the gate's 403", what, r)
		}
		host := strings.TrimPrefix(req.URL, "https://")
		host, _, _ = strings.Cut(host, "/")
		expectLine(t, what, am, func(l gate.Record) bool {
			return l.Verdict == gate.VerdictDeny && l.Reason == reason && l.Host == host && l.Credential == ""
		})
		if got := upSince(um); len(got) != 0 {
			t.Errorf("%s: the upstream got %d request(s), want none", what, len(got))
		}
	}

	t.Run("each guest trusts its shed's CA; an unbound host passes through", func(t *testing.T) {
		tp.t = t
		for _, h2 := range []bool{false, true} {
			um := upMark()
			r := tp.guest("g1", guestReq{URL: "https://api.example.test/trust", H2: h2, Roots: g1.ca.file})
			wantALPN, wantProto := "http/1.1", 1
			if h2 {
				wantALPN, wantProto = "h2", 2
			}
			if r.Err != "" || r.Status != http.StatusOK || r.Issuer != "g1 shed CA" || r.ALPN != wantALPN || r.Proto != wantProto {
				t.Errorf("g1 (h2 %v) to a terminated host: %+v, want 200 over %s from a leaf of g1's CA", h2, r, wantALPN)
			}
			// The gate speaks h2 upstream, whatever the guest spoke.
			if got := upSince(um); len(got) != 1 || got[0].Proto != 2 || got[0].Host != "api.example.test" {
				t.Errorf("g1 (h2 %v): the upstream got %d request(s) (%+v), want one over h2 for api.example.test", h2, len(got), got)
			}
		}
		if r := tp.guest("g2", guestReq{URL: "https://api.example.test/trust", H2: true, Roots: g2.ca.file}); r.Err != "" || r.Status != http.StatusOK || r.Issuer != "g2 shed CA" {
			t.Errorf("g2 to a terminated host: %+v, want 200 from a leaf of g2's CA", r)
		}
		// g1's leaves are its own CA's: trusting another shed's fails.
		if r := tp.guest("g1", guestReq{URL: "https://api.example.test/trust", H2: true, Roots: g2.ca.file}); !strings.Contains(r.Err, "certificate") {
			t.Errorf("g1 trusting g2's CA: %+v, want a certificate refusal", r)
		}
		// A host no credential or rule names is passed through: the guest
		// is shown the upstream's own certificate.
		um := upMark()
		if r := tp.guest("g1", guestReq{URL: "https://plain.example.test/trust", H2: true, Roots: upCA.file}); r.Err != "" || r.Status != http.StatusOK || r.Issuer != "upstream test CA" {
			t.Errorf("g1 to a passed-through host, trusting the upstream's CA: %+v, want 200", r)
		}
		if r := tp.guest("g1", guestReq{URL: "https://plain.example.test/trust", H2: true, Roots: g1.ca.file}); !strings.Contains(r.Err, "certificate") {
			t.Errorf("g1 to a passed-through host, trusting its shed's CA: %+v, want a certificate refusal (not terminated)", r)
		}
		if got := upSince(um); len(got) != 1 {
			t.Errorf("the upstream got %d request(s) for the passed-through host, want 1", len(got))
		}
	})

	t.Run("the swap: only for bound hosts, only in the bound header", func(t *testing.T) {
		tp.t = t
		type swapCase struct {
			name, url, method string
			hdr               map[string][]string
			// want is what the upstream must get, per header ("" absent).
			want map[string]string
			// cred and rule are the request line's ("-": not terminated, no
			// request line).
			cred, rule string
			pass       bool // passed through: the guest trusts the upstream's CA
		}
		auth := func(v string) map[string][]string { return map[string][]string{"Authorization": {v}} }
		cases := []swapCase{
			{name: "bearer", url: "https://api.example.test/swap/bearer", hdr: auth("Bearer " + phForge),
				want: map[string]string{"Authorization": "Bearer " + valForgeG1}, cred: "forge"},
			{name: "token", url: "https://api.example.test/swap/token", hdr: auth("token " + phForge),
				want: map[string]string{"Authorization": "token " + valForgeG1}, cred: "forge"},
			{name: "basic, the guest's user kept", url: "https://git.example.test/org/repo.git/swap/basic", hdr: auth(basicAuth("x-access-token", phForge)),
				want: map[string]string{"Authorization": basicAuth("x-access-token", valForgeG1)}, cred: "forge", rule: "/org/repo.git/*"},
			{name: "raw", url: "https://model.example.test/v1/swap/raw", method: http.MethodPost, hdr: map[string][]string{"X-Api-Key": {phModel}},
				want: map[string]string{"X-Api-Key": valModelG1}, cred: "model", rule: "/v1/*"},
			{name: "the placeholder in a header no rule binds", url: "https://api.example.test/swap/other-header", hdr: map[string][]string{"X-Forge": {"Bearer " + phForge}},
				want: map[string]string{"X-Forge": "Bearer " + phForge, "Authorization": ""}},
			{name: "one request, the same placeholder in the bound header and another", url: "https://api.example.test/swap/both-headers",
				hdr:  map[string][]string{"Authorization": {"Bearer " + phForge}, "X-Forge": {"Bearer " + phForge}},
				want: map[string]string{"Authorization": "Bearer " + valForgeG1, "X-Forge": "Bearer " + phForge}, cred: "forge"},
			{name: "another credential's placeholder in the bound header", url: "https://api.example.test/swap/other-placeholder", hdr: auth("Bearer " + phModel),
				want: map[string]string{"Authorization": "Bearer " + phModel}},
			{name: "a placeholder to a host its credential does not bind", url: "https://api.example.test/swap/unbound", hdr: map[string][]string{"X-Api-Key": {phModel}},
				want: map[string]string{"X-Api-Key": phModel}},
			{name: "a placeholder to a host its credential does not bind (a request-rule host)", url: "https://model.example.test/v1/swap/unbound", method: http.MethodPost,
				hdr: auth("Bearer " + phForge), want: map[string]string{"Authorization": "Bearer " + phForge}, rule: "/v1/*"},
			{name: "Basic to a bearer rule", url: "https://api.example.test/swap/basic-to-bearer", hdr: auth(basicAuth("x-access-token", phForge)),
				want: map[string]string{"Authorization": basicAuth("x-access-token", phForge)}},
			{name: "the guest's own token", url: "https://api.example.test/swap/own", hdr: auth("Bearer guest-own-token"),
				want: map[string]string{"Authorization": "Bearer guest-own-token"}},
			{name: "an absent header stays absent", url: "https://api.example.test/swap/absent",
				want: map[string]string{"Authorization": "", "X-Api-Key": ""}},
			{name: "a host bound to nothing (passed through)", url: "https://plain.example.test/swap/plain",
				hdr:  map[string][]string{"Authorization": {"Bearer " + phForge}, "X-Api-Key": {phModel}},
				want: map[string]string{"Authorization": "Bearer " + phForge, "X-Api-Key": phModel}, cred: "-", pass: true},
		}
		for _, h2 := range []bool{false, true} {
			for _, c := range cases {
				what := fmt.Sprintf("%s (h2 %v)", c.name, h2)
				roots := g1.ca.file
				if c.pass {
					roots = upCA.file
				}
				um, am := upMark(), auditMark()
				req := guestReq{URL: c.url, Method: c.method, Header: c.hdr, H2: h2, Roots: roots}
				if c.method == http.MethodPost {
					req.Body = `{"model":"test"}`
				}
				r := tp.guest("g1", req)
				if r.Err != "" || r.Status != http.StatusOK {
					t.Errorf("%s: %+v, want 200", what, r)
					continue
				}
				got := upSince(um)
				if len(got) != 1 {
					t.Errorf("%s: the upstream got %d request(s), want 1", what, len(got))
					continue
				}
				for k, v := range c.want {
					have := got[0].Header[http.CanonicalHeaderKey(k)]
					switch {
					case v == "" && len(have) != 0:
						t.Errorf("%s: the upstream got %s although the guest sent none", what, k)
					case v != "" && (len(have) != 1 || have[0] != v):
						t.Errorf("%s: the upstream got %s %q, want %q", what, k, have, v)
					}
				}
				for _, k := range []string{"X-Forwarded-For", "X-Forwarded-Host", "X-Forwarded-Proto", "Forwarded"} {
					if _, ok := got[0].Header[k]; ok {
						t.Errorf("%s: the upstream got %s", what, k)
					}
				}
				if c.cred == "-" {
					continue
				}
				host, _, _ := strings.Cut(strings.TrimPrefix(c.url, "https://"), "/")
				method := c.method
				if method == "" {
					method = http.MethodGet
				}
				expectLine(t, what, am, func(l gate.Record) bool {
					return l.Verdict == gate.VerdictAllow && l.Reason == gate.ReasonInRules && l.Host == host && l.Method == method &&
						l.Credential == c.cred && l.Rule == c.rule && l.Shed == "g1"
				})
			}
		}
	})

	t.Run("git smart HTTP: discovery, push and fetch through the swap", func(t *testing.T) {
		tp.t = t
		const repo = "https://git.example.test/org/repo.git"
		creds := basicAuth("x-access-token", phForge)
		push := pktLine(zeroRef+" "+fakeRef+" refs/heads/main\x00report-status side-band-64k agent=git/2\n") + "0000" +
			"PACK\x00\x00\x00\x02\x00\x00\x00\x00" + strings.Repeat("\x00", 20)
		fetch := pktLine("want "+fakeRef+" side-band-64k\n") + "0000" + pktLine("done\n")
		for _, h2 := range []bool{false, true} {
			// With no credential header the gate adds none: the upstream
			// asks for one.
			um := upMark()
			r := tp.guest("g1", guestReq{URL: repo + "/info/refs?service=git-receive-pack", H2: h2, Roots: g1.ca.file})
			if r.Err != "" || r.Status != http.StatusUnauthorized || !strings.HasPrefix(r.Challenge, "Basic") {
				t.Errorf("h2 %v: discovery with no credential: %+v, want the upstream's 401 challenge", h2, r)
			}
			if got := upSince(um); len(got) != 1 || len(got[0].Header["Authorization"]) != 0 {
				t.Errorf("h2 %v: discovery with no credential: the upstream got %d request(s), with Authorization %v", h2, len(got), len(got) == 1 && len(got[0].Header["Authorization"]) != 0)
			}
			// The placeholder: the upstream gets the value and advertises.
			for _, svc := range []string{"git-receive-pack", "git-upload-pack"} {
				r = tp.guest("g1", guestReq{URL: repo + "/info/refs?service=" + svc, H2: h2, Roots: g1.ca.file,
					Header: map[string][]string{"Authorization": {creds}, "Git-Protocol": {"version=2"}}})
				head := pktLine("# service="+svc+"\n") + "0000"
				if r.Err != "" || r.Status != http.StatusOK || r.Who != "g1" || r.Type != "application/x-"+svc+"-advertisement" || !strings.HasPrefix(r.Body, head) {
					t.Errorf("h2 %v: discovery for %s: %+v, want g1's advertisement", h2, svc, r)
				}
			}
			// The push and the fetch.
			for _, x := range []struct{ svc, body, want string }{
				{"git-receive-pack", push, pktLine("unpack ok\n")},
				{"git-upload-pack", fetch, pktLine("NAK\n")},
			} {
				um := upMark()
				r = tp.guest("g1", guestReq{URL: repo + "/" + x.svc, Method: http.MethodPost, H2: h2, Roots: g1.ca.file, Body: x.body,
					Header: map[string][]string{"Authorization": {creds}, "Content-Type": {"application/x-" + x.svc + "-request"},
						"Accept": {"application/x-" + x.svc + "-result"}}})
				if r.Err != "" || r.Status != http.StatusOK || r.Who != "g1" || r.Type != "application/x-"+x.svc+"-result" || !strings.HasPrefix(r.Body, x.want) {
					t.Errorf("h2 %v: %s: %+v, want g1's result", h2, x.svc, r)
				}
				got := upSince(um)
				if len(got) != 1 || got[0].Who != "g1" || !strings.HasPrefix(got[0].Git, fmt.Sprintf("%s %d bytes", x.svc, len(x.body))) ||
					!slices.Equal(got[0].Header["Authorization"], []string{basicAuth("x-access-token", valForgeG1)}) {
					t.Errorf("h2 %v: %s: the upstream got %d request(s), want one carrying g1's value and the whole request", h2, x.svc, len(got))
				} else {
					t.Logf("h2 %v: the upstream saw %s", h2, got[0].Git)
				}
			}
			// The repository's path rule narrows what the swapped
			// credential reaches; the rule's methods too.
			expectRefusal(t, fmt.Sprintf("h2 %v: another repository", h2), "g1",
				guestReq{URL: "https://git.example.test/org/other.git/info/refs?service=git-upload-pack", H2: h2, Roots: g1.ca.file,
					Header: map[string][]string{"Authorization": {creds}}}, gate.ReasonPathRefused)
			expectRefusal(t, fmt.Sprintf("h2 %v: a method the rule does not list", h2), "g1",
				guestReq{URL: repo + "/info/refs?service=git-upload-pack", Method: http.MethodPut, H2: h2, Roots: g1.ca.file,
					Header: map[string][]string{"Authorization": {creds}}}, gate.ReasonMethodRefused)
		}
	})

	t.Run("paths, methods, CONNECT and TRACE are refused at the gate, never upstream", func(t *testing.T) {
		tp.t = t
		key := map[string][]string{"X-Api-Key": {phModel}}
		const model = "https://model.example.test"
		for _, c := range []struct {
			what   string
			req    guestReq
			reason string
		}{
			{"a method the model rule does not list (h2)", guestReq{URL: model + "/v1/messages", Header: key, H2: true}, gate.ReasonMethodRefused},
			{"a method the model rule does not list", guestReq{URL: model + "/v1/messages", Header: key}, gate.ReasonMethodRefused},
			{"a path outside the model rule (h2)", guestReq{URL: model + "/v2/messages", Method: http.MethodPost, Body: "{}", Header: key, H2: true}, gate.ReasonPathRefused},
			{"a path outside the model rule", guestReq{URL: model + "/v2/messages", Method: http.MethodPost, Body: "{}", Header: key}, gate.ReasonPathRefused},
			{"a dot segment", guestReq{URL: model + "/", Raw: "POST /v1/../v2/messages HTTP/1.1\r\nHost: model.example.test\r\nX-Api-Key: " + phModel + "\r\nContent-Length: 0\r\n\r\n"}, gate.ReasonPathRefused},
			{"an encoded slash", guestReq{URL: model + "/", Raw: "POST /v1/a%2fb HTTP/1.1\r\nHost: model.example.test\r\nX-Api-Key: " + phModel + "\r\nContent-Length: 0\r\n\r\n"}, gate.ReasonPathRefused},
			{"an empty segment", guestReq{URL: model + "/", Raw: "POST /v1//messages HTTP/1.1\r\nHost: model.example.test\r\nX-Api-Key: " + phModel + "\r\nContent-Length: 0\r\n\r\n"}, gate.ReasonPathRefused},
			{"a Host that is not the server name", guestReq{URL: model + "/", Raw: "POST /v1/messages HTTP/1.1\r\nHost: api.example.test\r\nX-Api-Key: " + phModel + "\r\nContent-Length: 0\r\n\r\n"}, gate.ReasonBadRequest},
			{"TRACE to a request-rule host", guestReq{URL: model + "/", Raw: "TRACE /v1/messages HTTP/1.1\r\nHost: model.example.test\r\nX-Api-Key: " + phModel + "\r\n\r\n"}, gate.ReasonMethodRefused},
			{"TRACE to a credential host (h2)", guestReq{URL: "https://api.example.test/trace", Method: http.MethodTrace, Header: map[string][]string{"Authorization": {"Bearer " + phForge}}, H2: true}, gate.ReasonMethodRefused},
			{"TRACE to a credential host", guestReq{URL: "https://api.example.test/", Raw: "TRACE /trace HTTP/1.1\r\nHost: api.example.test\r\nAuthorization: Bearer " + phForge + "\r\n\r\n"}, gate.ReasonMethodRefused},
			{"CONNECT (h2)", guestReq{URL: "https://api.example.test", Method: http.MethodConnect, Host: "api.example.test:443", H2: true}, gate.ReasonMethodRefused},
			{"CONNECT", guestReq{URL: "https://api.example.test/", Raw: "CONNECT api.example.test:443 HTTP/1.1\r\nHost: api.example.test:443\r\n\r\n"}, gate.ReasonMethodRefused},
		} {
			c.req.Roots = g1.ca.file
			expectRefusal(t, c.what, "g1", c.req, c.reason)
		}
	})

	t.Run("a WebSocket and an event stream work through termination", func(t *testing.T) {
		tp.t = t
		um := upMark()
		r := tp.guest("g1", guestReq{URL: "https://api.example.test/ws", Raw: wsUpgrade("api.example.test", "Bearer "+phForge),
			Echo: []string{"hello", "again"}, Roots: g1.ca.file})
		if r.Err != "" || r.Status != http.StatusSwitchingProtocols || r.Who != "g1" || !slices.Equal(r.Echoed, []string{"hello", "again"}) {
			t.Errorf("a WebSocket: %+v, want the switch and both echoes", r)
		}
		if got := upSince(um); len(got) != 1 || got[0].Proto != 1 || !slices.Equal(got[0].Header["Authorization"], []string{"Bearer " + valForgeG1}) {
			t.Errorf("a WebSocket: the upstream got %d request(s), want one upgrade over HTTP/1.1 carrying g1's value", len(got))
		}
		stream := func(h2 bool, hold bool) guestReq {
			u := "https://model.example.test/v1/messages"
			if hold {
				u += "?hold=1"
			}
			return guestReq{URL: u, Method: http.MethodPost, Body: `{"stream":true}`, H2: h2, Roots: g1.ca.file,
				Header: map[string][]string{"X-Api-Key": {phModel}, "Content-Type": {"application/json"}, "Accept": {"text/event-stream"}}}
		}
		for _, h2 := range []bool{false, true} {
			// A stream that never ends: events held back would never come.
			req := stream(h2, true)
			req.Events = 4
			r := tp.guest("g1", req)
			if r.Err != "" || r.Status != http.StatusOK || r.Who != "g1" || r.Type != "text/event-stream" || r.Events != 4 || r.EventsMS > 2000 {
				t.Errorf("h2 %v: an event stream: %+v, want four events from g1's stream within 2 s", h2, r)
			} else {
				t.Logf("h2 %v: four events (100 ms apart) through the gate in %d ms", h2, r.EventsMS)
			}
			// A stream that ends.
			r = tp.guest("g1", stream(h2, false))
			if r.Err != "" || r.Status != http.StatusOK || strings.Count(r.Body, "data:") != 7 || !strings.Contains(r.Body, "message_stop") {
				t.Errorf("h2 %v: a whole event stream: %+v, want seven events and the end", h2, r)
			}
		}
	})

	t.Run("R14: a rule change cuts what loses admission, live streams included", func(t *testing.T) {
		tp.t = t
		defer gt.set(t, full)
		holdReq := func(h2 bool) guestReq {
			return guestReq{URL: "https://model.example.test/v1/messages?hold=1", Method: http.MethodPost, Body: `{"stream":true}`, H2: h2,
				Roots: g1.ca.file, Header: map[string][]string{"X-Api-Key": {phModel}}, Hold: "events"}
		}
		ws := tp.guestHold("g1", guestReq{URL: "https://api.example.test/ws", Raw: wsUpgrade("api.example.test", "Bearer "+phForge),
			Roots: g1.ca.file, Hold: "ws"})
		s1, s2 := tp.guestHold("g1", holdReq(false)), tp.guestHold("g1", holdReq(true))
		if ws == nil || s1 == nil || s2 == nil {
			t.FailNow()
		}
		expectState := func(what string, h *held, want string) {
			t.Helper()
			if got := h.state(t); !strings.HasPrefix(got, want) {
				t.Errorf("%s: %q, want %s", what, got, want)
			}
		}
		// A cut is seen: the stream or connection closed or reset under
		// the guest, never a silence that ran into the probe's timeout.
		expectCut := func(what string, h *held) {
			t.Helper()
			if got := h.state(t); !strings.HasPrefix(got, "dead ") || got == "dead timeout" {
				t.Errorf("%s: %q, want it closed or reset (not a silent timeout)", what, got)
			}
		}
		for what, h := range map[string]*held{"the WebSocket": ws, "the HTTP/1.1 stream": s1, "the h2 stream": s2} {
			expectState(what+" before any change", h, "alive")
		}
		// The control: a state that admits them all again cuts none.
		gt.set(t, states(credEntries(), credBindings()))
		for what, h := range map[string]*held{"the WebSocket": ws, "the HTTP/1.1 stream": s1, "the h2 stream": s2} {
			expectState(what+" after a state that changes nothing for it", h, "alive")
		}
		// The model rule narrowed to /v2/: both streams lose admission and
		// end; the WebSocket, on another host, stays.
		narrowed := credEntries()
		narrowed[2].Paths = []string{"/v2/*"}
		gt.set(t, states(narrowed, credBindings()))
		expectCut("the HTTP/1.1 stream after its path left the rule", s1)
		expectCut("the h2 stream after its path left the rule", s2)
		expectState("the WebSocket after another host's rule changed", ws, "alive")
		// The h2 stream's connection outlives its stream: another request
		// on it, to a path the narrowed rule admits, is carried with the
		// value swapped in.
		if got := s2.request(t, "/v2/r14"); got != "request 200 reused=true who=g1" {
			t.Errorf("a request on the h2 connection whose stream was cut: %q, want 200 on the same connection, g1's value", got)
		}
		expectRefusal(t, "a new stream after its path left the rule", "g1",
			guestReq{URL: "https://model.example.test/v1/messages", Method: http.MethodPost, Body: "{}", H2: true, Roots: g1.ca.file,
				Header: map[string][]string{"X-Api-Key": {phModel}}}, gate.ReasonPathRefused)
		// forge no longer bound to api.example.test: api is passed through
		// now, and the WebSocket its value was swapped into ends.
		forgeGitOnly := credBindings()
		forgeGitOnly[0].Rules = forgeGitOnly[0].Rules[1:]
		gt.set(t, states(credEntries(), forgeGitOnly))
		expectCut("the WebSocket after its binding was removed", ws)
		if r := tp.guest("g1", guestReq{URL: "https://api.example.test/r14/unbound", H2: true, Roots: g1.ca.file}); !strings.Contains(r.Err, "certificate") {
			t.Errorf("api.example.test unbound, trusting the shed's CA: %+v, want a certificate refusal (passed through)", r)
		}
		um := upMark()
		r := tp.guest("g1", guestReq{URL: "https://api.example.test/r14/unbound", H2: true, Roots: upCA.file,
			Header: map[string][]string{"Authorization": {"Bearer " + phForge}}})
		got := upSince(um)
		if r.Err != "" || r.Status != http.StatusOK || len(got) != 1 || !slices.Equal(got[0].Header["Authorization"], []string{"Bearer " + phForge}) {
			t.Errorf("api.example.test unbound: %+v; the upstream got %d request(s), want one carrying the placeholder as it was sent", r, len(got))
		}
		// model.example.test leaves the rules: a live stream ends, and a new
		// connection is refused (and its name).
		gt.set(t, full)
		s3 := tp.guestHold("g1", holdReq(true))
		if s3 == nil {
			t.FailNow()
		}
		expectState("a new h2 stream", s3, "alive")
		withoutModel := slices.DeleteFunc(credEntries(), func(e policy.Entry) bool { return e.Host == "model.example.test" })
		gt.set(t, states(withoutModel, credBindings()))
		expectCut("the h2 stream after its host left the rules", s3)
		if r := tp.guest("g1", guestReq{URL: "https://model.example.test/v1/messages", Method: http.MethodPost, Body: "{}", Addr: upIP + ":443",
			Roots: g1.ca.file, Header: map[string][]string{"X-Api-Key": {phModel}}}); r.Err == "" || r.Status != 0 {
			t.Errorf("a new connection to a host the rules left: %+v, want refused", r)
		}
		expectOut(t, "the name of a host the rules left", tp.dnsq("g1", gw+":53", "model.example.test", "udp"), "REFUSED []")
		gt.set(t, full)
		s4 := tp.guestHold("g1", holdReq(false))
		if s4 != nil {
			expectState("a stream once the rules are back", s4, "alive")
		}
	})

	t.Run("two sheds each swap only their own value, over their own upstream connections", func(t *testing.T) {
		tp.t = t
		um := upMark()
		for i := 0; i < 3; i++ {
			for _, g := range []credShed{g1, g2} {
				who := g.id.Name
				r := tp.guest(who, guestReq{URL: fmt.Sprintf("https://api.example.test/two/%s/%d", who, i), H2: true, Roots: g.ca.file,
					Header: map[string][]string{"Authorization": {"Bearer " + phForge}}})
				if r.Err != "" || r.Status != http.StatusOK || r.Who != who {
					t.Errorf("%s's request %d to the API: %+v, want the upstream to see %s's value", who, i, r, who)
				}
				r = tp.guest(who, guestReq{URL: "https://git.example.test/org/repo.git/info/refs?service=git-upload-pack", Roots: g.ca.file,
					Header: map[string][]string{"Authorization": {basicAuth("x-access-token", phForge)}}})
				if r.Err != "" || r.Status != http.StatusOK || r.Who != who {
					t.Errorf("%s's discovery %d: %+v, want the upstream to see %s's value", who, i, r, who)
				}
			}
		}
		conns := map[int]string{}
		for _, s := range upSince(um) {
			if s.Who != "g1" && s.Who != "g2" {
				t.Errorf("the upstream got a request with neither shed's value (%s %s)", s.Method, s.Target)
				continue
			}
			if prev, ok := conns[s.Conn]; ok && prev != s.Who {
				t.Errorf("upstream connection %d carried both %s's and %s's requests", s.Conn, prev, s.Who)
			}
			conns[s.Conn] = s.Who
		}
		t.Logf("the sheds' requests went over %d upstream connection(s): %v", len(conns), conns)
		// g2 holds no model value: its placeholder goes upstream as it is,
		// and is refused there.
		um = upMark()
		r := tp.guest("g2", guestReq{URL: "https://model.example.test/v1/messages", Method: http.MethodPost, Body: "{}", H2: true, Roots: g2.ca.file,
			Header: map[string][]string{"X-Api-Key": {phModel}}})
		got := upSince(um)
		if r.Err != "" || r.Status != http.StatusUnauthorized || len(got) != 1 || !slices.Equal(got[0].Header["X-Api-Key"], []string{phModel}) {
			t.Errorf("g2's model request (no value held): %+v; the upstream got %d request(s), want its 401 for the placeholder", r, len(got))
		}
	})

	t.Run("no value in the gate's standard error or audit; the upstream's record holds each", func(t *testing.T) {
		tp.t = t
		gt.stop(t) // every connection's close line written, standard error complete
		read := func(file string) string {
			b, err := os.ReadFile(file)
			if err != nil {
				t.Fatal(err)
			}
			return string(b)
		}
		stderr, audit, upstream := read(errPath), read(auditPath), read(upLog)
		replies := strings.Join(gt.replies, "")
		if !strings.Contains(stderr, mark) {
			t.Fatalf("the gate's standard error lacks its start mark: the file swept is not the gate's (%d bytes)", len(stderr))
		}
		// The audit file is the gate's: it holds the requests' lines.
		var swapped, refused, closes int
		creds := map[string]bool{}
		for _, l := range jsonLines[gate.Line](t, auditPath) {
			switch {
			case l.Credential != "":
				swapped++
				creds[l.Credential] = true
			case l.Reason == gate.ReasonPathRefused || l.Reason == gate.ReasonMethodRefused:
				refused++
			case l.Event == gate.EventClose:
				closes++
			}
		}
		if swapped == 0 || refused == 0 || closes == 0 || !creds["forge"] || !creds["model"] {
			t.Fatalf("the audit file holds %d swapped, %d refused and %d close lines (credentials %v): not the gate's", swapped, refused, closes, creds)
		}
		t.Logf("swept: the gate's standard error (%d bytes), its audit (%d bytes: %d swapped requests, %d refusals, %d close lines) and its %d state replies",
			len(stderr), len(audit), swapped, refused, closes, len(gt.replies))
		for name, v := range map[string]string{"g1's forge value": valForgeG1, "g2's forge value": valForgeG2, "g1's model value": valModelG1} {
			for what, text := range map[string]string{"standard error": stderr, "audit": audit, "state replies": replies} {
				if f := foundForms(text, v); len(f) > 0 {
					t.Errorf("%s is in the gate's %s, as %v", name, what, f)
				}
			}
		}
		for _, ca := range []*testCA{g1.ca, g2.ca} {
			for what, text := range map[string]string{"standard error": stderr, "audit": audit, "state replies": replies} {
				if strings.Contains(text, "PRIVATE KEY") || strings.Contains(text, ca.keyLine()) {
					t.Errorf("a shed CA's key is in the gate's %s", what)
				}
			}
		}
		// The positive control: the same search finds each value in what
		// the upstream got, as it is (a bearer, x-api-key) and in base64
		// (Basic).
		for name, c := range map[string]struct {
			v      string
			base64 bool
		}{"g1's forge value": {valForgeG1, true}, "g2's forge value": {valForgeG2, true}, "g1's model value": {valModelG1, false}} {
			f := foundForms(upstream, c.v)
			if !slices.Contains(f, "raw") || (c.base64 && !hasBase64(f)) {
				t.Errorf("the positive control: %s is in the upstream's record as %v, want it as it is%s", name, f, map[bool]string{true: " and in base64", false: ""}[c.base64])
			} else {
				t.Logf("the positive control: %s is in the upstream's record as %v", name, f)
			}
		}
	})
	tp.t = t
	if err := m.Teardown(ctx); err != nil {
		t.Fatal(err)
	}
}
