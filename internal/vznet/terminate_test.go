package vznet

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"fmt"
	"io"
	"math/big"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/charliek/shed/internal/gate"
	"github.com/charliek/shed/internal/gate/policy"
)

// Plan 045 C1 over the VZ stack's front end: a guest's TLS over gVisor to
// a bound host is terminated, swapped and forwarded.

const (
	vzPH  = "shedgate_abcdefghijklmnopqrstuvwxyz234567"
	vzVal = "SENTINELvzstack000000000valueA"
)

func testCA(t *testing.T, cn string) (*x509.Certificate, *ecdsa.PrivateKey, gate.CAMaterial) {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	tmpl := &x509.Certificate{SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: cn},
		NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(48 * time.Hour),
		KeyUsage: x509.KeyUsageCertSign, BasicConstraintsValid: true, IsCA: true, MaxPathLenZero: true}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	cert, _ := x509.ParseCertificate(der)
	kder, _ := x509.MarshalECPrivateKey(key)
	return cert, key, gate.CAMaterial{Cert: string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})),
		Key: gate.Secret(pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: kder}))}
}

func TestGonetTerminatedSwap(t *testing.T) {
	upCA, upKey, _ := testCA(t, "upstream test CA")
	lk, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	der, err := x509.CreateCertificate(rand.Reader, &x509.Certificate{SerialNumber: big.NewInt(2), DNSNames: []string{"api.example.test"},
		NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour), ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}},
		upCA, &lk.PublicKey, upKey)
	if err != nil {
		t.Fatal(err)
	}
	var mu sync.Mutex
	var gotAuth []string
	up := httptest.NewUnstartedServer(http.HandlerFunc(func(rw http.ResponseWriter, r *http.Request) {
		mu.Lock()
		gotAuth = append(gotAuth, r.Header.Get("Authorization"))
		mu.Unlock()
		_, _ = fmt.Fprintf(rw, "ok h%d", r.ProtoMajor)
	}))
	up.EnableHTTP2 = true
	up.TLS = &tls.Config{Certificates: []tls.Certificate{{Certificate: [][]byte{der}, PrivateKey: lk}}, NextProtos: []string{"h2", "http/1.1"}}
	up.StartTLS()
	t.Cleanup(up.Close)

	var logMu sync.Mutex
	var logs []string
	w := newWorld(t, func(c *gate.Config) {
		c.UpstreamExtraRoots = []*x509.Certificate{upCA}
		c.Logf = func(f string, a ...any) {
			logMu.Lock()
			logs = append(logs, fmt.Sprintf(f, a...))
			logMu.Unlock()
		}
	})
	w.dns.setA("api.example.test", pubA.String())
	w.route(ap(pubA, 443), up.Listener.Addr().String())
	shedCA, _, ca := testCA(t, "shed CA")
	s := w.state(ModeGated, policy.Entry{Host: "api.example.test"})
	s.Gated.Credentials = []policy.Credential{{Name: "forge", Placeholder: vzPH,
		Rules: []policy.CredentialRule{{Host: "api.example.test", Header: "Authorization", Scheme: "bearer"}}}}
	s.Credentials = &gate.CredentialSet{Values: []gate.CredentialValue{{Name: "forge", Value: vzVal}}}
	s.CA = &ca
	g := w.startGuest(s)
	if names := w.st.CredentialNames(); strings.Join(names, ",") != "forge" {
		t.Fatalf("CredentialNames %v", names)
	}
	roots := x509.NewCertPool()
	roots.AddCert(shedCA)
	for _, proto := range []string{"http/1.1", "h2"} {
		conn, _ := g.dialEP(t, ap(pubA, 443))
		tc := tls.Client(conn, &tls.Config{ServerName: "api.example.test", RootCAs: roots, NextProtos: []string{proto}})
		_ = tc.SetDeadline(time.Now().Add(10 * time.Second))
		if err := tc.Handshake(); err != nil {
			t.Fatalf("%s: handshake: %v", proto, err)
		}
		if tc.ConnectionState().NegotiatedProtocol != proto {
			t.Fatalf("negotiated %q", tc.ConnectionState().NegotiatedProtocol)
		}
		tr := &http.Transport{ForceAttemptHTTP2: proto == "h2", DisableKeepAlives: true,
			DialTLSContext: func(context.Context, string, string) (net.Conn, error) { return tc, nil }}
		if proto != "h2" {
			tr.TLSNextProto = map[string]func(string, *tls.Conn) http.RoundTripper{}
		}
		req, _ := http.NewRequest(http.MethodGet, "https://api.example.test/", nil)
		req.Header.Set("Authorization", "Bearer "+vzPH)
		resp, err := tr.RoundTrip(req)
		if err != nil {
			t.Fatalf("%s: %v", proto, err)
		}
		b, _ := io.ReadAll(resp.Body)
		_ = resp.Body.Close()
		body := string(b)
		tr.CloseIdleConnections()
		want := "ok h2"
		if proto != "h2" && resp.ProtoMajor != 1 {
			t.Fatalf("the guest got HTTP/%d", resp.ProtoMajor)
		}
		if !strings.HasPrefix(body, want) {
			t.Fatalf("%s: body %q", proto, body)
		}
		_ = tc.Close()
	}
	mu.Lock()
	defer mu.Unlock()
	if len(gotAuth) != 2 || gotAuth[0] != "Bearer "+vzVal || gotAuth[1] != "Bearer "+vzVal {
		t.Fatalf("the upstream got %q", gotAuth)
	}
	logMu.Lock()
	defer logMu.Unlock()
	if strings.Contains(strings.Join(logs, "\n"), "SENTINEL") || strings.Contains(fmt.Sprint(w.sink.all()), "SENTINEL") {
		t.Fatal("a value in the logs or the audit")
	}
}

// Credentials and a CA apply to gated only, and the refusal carries
// neither a value nor the CA key (whose PEM body could be quoted).
func TestStateCredentialsGatedOnly(t *testing.T) {
	w := newWorld(t)
	_, _, ca := testCA(t, "shed CA")
	keyBody := strings.Split(string(ca.Key), "\n")[1]
	const value = "SENTINELgatedonly000000000"
	for _, mode := range []Mode{ModeIsolated, ModeNone} {
		s := w.state(mode)
		s.CA = &ca
		if err := w.st.Apply(s); err == nil || strings.Contains(err.Error(), keyBody) {
			t.Fatalf("%s with a CA: %v", mode, err)
		}
		s = w.state(mode)
		s.Credentials = &gate.CredentialSet{Values: []gate.CredentialValue{{Name: "forge", Value: value}}}
		if err := w.st.Apply(s); err == nil || strings.Contains(err.Error(), value) {
			t.Fatalf("%s with credentials: %v", mode, err)
		}
	}
}
