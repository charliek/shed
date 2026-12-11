package sdk

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"math/big"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

// pinOf renders the fingerprint form WithTLSPin expects for a test server.
func pinOf(srv *httptest.Server) string {
	sum := sha256.Sum256(srv.Certificate().Raw)
	return "sha256:" + hex.EncodeToString(sum[:])
}

// selfSignedClientCert builds a client certificate named cn that expires at
// notAfter; the test servers record what was presented, they do not verify a
// chain.
func selfSignedClientCert(t *testing.T, cn string, notAfter time.Time) *tls.Certificate {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(1),
		Subject:      pkix.Name{CommonName: cn},
		NotBefore:    time.Now().Add(-2 * time.Hour),
		NotAfter:     notAfter,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth},
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, key.Public(), key)
	if err != nil {
		t.Fatal(err)
	}
	return &tls.Certificate{Certificate: [][]byte{der}, PrivateKey: key}
}

// liveCert is a client certificate good for an hour.
func liveCert(t *testing.T, cn string) *tls.Certificate {
	return selfSignedClientCert(t, cn, time.Now().Add(time.Hour))
}

// mtlsTestServer is an https test server that asks every connection for a
// client certificate (clientAuth) and records what reached it: each
// request's peer CN and Authorization header, the CN each full handshake was
// shown, the handshakes that resumed a session, and the connections it saw
// open and close.
type mtlsTestServer struct {
	srv     *httptest.Server
	conns   atomic.Int32 // connections accepted (TCP)
	closed  atomic.Int32 // connections closed
	resumed atomic.Int32 // handshakes that resumed a session

	mu         sync.Mutex
	peers      []string // CN presented, per request ("" for none)
	auths      []string // Authorization header, per request
	handshakes []string // CN presented, per full handshake ("" for none)
}

func newMTLSTestServer(t *testing.T, clientAuth tls.ClientAuthType, verify func(cn string) error,
	handler func(w http.ResponseWriter, r *http.Request, n int)) *mtlsTestServer {
	t.Helper()
	return newMTLSTestServerTLS(t, clientAuth, 0, verify, handler)
}

// newMTLSTestServerTLS is newMTLSTestServer with a maximum TLS version (0 for
// the default), and opts applied to the server before it starts.
func newMTLSTestServerTLS(t *testing.T, clientAuth tls.ClientAuthType, maxVersion uint16, verify func(cn string) error,
	handler func(w http.ResponseWriter, r *http.Request, n int), opts ...func(*httptest.Server)) *mtlsTestServer {
	t.Helper()
	m := &mtlsTestServer{}
	m.srv = httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		cn := ""
		if r.TLS != nil && len(r.TLS.PeerCertificates) > 0 {
			cn = r.TLS.PeerCertificates[0].Subject.CommonName
		}
		m.mu.Lock()
		m.peers = append(m.peers, cn)
		m.auths = append(m.auths, r.Header.Get("Authorization"))
		n := len(m.peers)
		m.mu.Unlock()
		handler(w, r, n)
	}))
	m.srv.TLS = &tls.Config{MinVersion: tls.VersionTLS12, MaxVersion: maxVersion, ClientAuth: clientAuth}
	// Called on every full handshake (not on a resumed one), with what the
	// client presented, before verify decides.
	m.srv.TLS.VerifyPeerCertificate = func(raw [][]byte, _ [][]*x509.Certificate) error {
		cn := ""
		if len(raw) > 0 {
			leaf, err := x509.ParseCertificate(raw[0])
			if err != nil {
				return err
			}
			cn = leaf.Subject.CommonName
		}
		m.mu.Lock()
		m.handshakes = append(m.handshakes, cn)
		m.mu.Unlock()
		if verify == nil || cn == "" {
			return nil
		}
		return verify(cn)
	}
	m.srv.TLS.VerifyConnection = func(cs tls.ConnectionState) error {
		if cs.DidResume {
			m.resumed.Add(1)
		}
		return nil
	}
	m.srv.Config.ConnState = func(_ net.Conn, s http.ConnState) {
		switch s {
		case http.StateNew:
			m.conns.Add(1)
		case http.StateClosed, http.StateHijacked:
			m.closed.Add(1)
		}
	}
	m.srv.Config.ErrorLog = nil
	for _, o := range opts {
		o(m.srv)
	}
	m.srv.StartTLS()
	t.Cleanup(m.srv.Close)
	return m
}

func (m *mtlsTestServer) requests() (peers, auths []string) {
	m.mu.Lock()
	defer m.mu.Unlock()
	return append([]string(nil), m.peers...), append([]string(nil), m.auths...)
}

// shown is the CN each full handshake was shown, joined with commas.
func (m *mtlsTestServer) shown() string {
	m.mu.Lock()
	defer m.mu.Unlock()
	return strings.Join(m.handshakes, ",")
}

// answer is a handler that answers every request with status.
func answer(status int) func(http.ResponseWriter, *http.Request, int) {
	return func(w http.ResponseWriter, _ *http.Request, _ int) { w.WriteHeader(status) }
}

// renewingCerts is a ClientCertProvider and ClientCertInvalidator: it holds
// certs[i], and Invalidate moves to the next (a renewal).
type renewingCerts struct {
	mu          sync.Mutex
	certs       []*tls.Certificate
	i           int
	invalidated int
}

func (r *renewingCerts) ClientCertificate() *tls.Certificate {
	r.mu.Lock()
	defer r.mu.Unlock()
	return r.certs[r.i]
}

func (r *renewingCerts) Invalidate() {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.invalidated++
	if r.i < len(r.certs)-1 {
		r.i++
	}
}

func (r *renewingCerts) invalidations() int {
	r.mu.Lock()
	defer r.mu.Unlock()
	return r.invalidated
}

func certClient(m *mtlsTestServer, p ClientCertProvider, opts ...HostClientOption) *HostClient {
	return NewHostClient(append([]HostClientOption{
		WithServerURL(m.srv.URL), WithTLSPin(pinOf(m.srv)), WithLogger(quietLogger()), WithClientCertificates(p),
	}, opts...)...)
}

func respond(c *HostClient) error {
	return c.Respond(context.Background(), "ns", NewEnvelope("ns", MessageTypeResponse, nil))
}

// TestClientCertificateIsPresented: a certificate-backed client presents its
// certificate, and sends no Authorization header (there is no bearer
// credential left to send). Asserted from the server's side.
func TestClientCertificateIsPresented(t *testing.T) {
	m := newMTLSTestServer(t, tls.RequestClientCert, nil, answer(http.StatusNoContent))
	c := certClient(m, ClientCertFunc(func() *tls.Certificate { return liveCert(t, "broker") }))
	if err := respond(c); err != nil {
		t.Fatalf("Respond: %v", err)
	}
	peers, auths := m.requests()
	if len(peers) != 1 || peers[0] != "broker" || auths[0] != "" {
		t.Errorf("server saw peers %q, Authorization %q; want [broker] and none", peers, auths)
	}
}

// TestOpenClientPresentsNothing: a client with no certificate provider (an
// open server) sends no Authorization header and no certificate, pinned or
// not.
func TestOpenClientPresentsNothing(t *testing.T) {
	m := newMTLSTestServer(t, tls.RequestClientCert, nil, answer(http.StatusNoContent))
	c := NewHostClient(WithServerURL(m.srv.URL), WithTLSPin(pinOf(m.srv)), WithLogger(quietLogger()))
	if err := respond(c); err != nil {
		t.Fatalf("Respond: %v", err)
	}
	plain := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Authorization") != "" {
			t.Errorf("Authorization = %q, want none", r.Header.Get("Authorization"))
		}
		w.WriteHeader(http.StatusNoContent)
	}))
	defer plain.Close()
	if err := respond(NewHostClient(WithServerURL(plain.URL))); err != nil {
		t.Fatalf("Respond over http: %v", err)
	}
	peers, auths := m.requests()
	if len(peers) != 1 || peers[0] != "" || auths[0] != "" {
		t.Errorf("server saw peers %q, Authorization %q; want nothing presented", peers, auths)
	}
}

// TestNoUsableCertificateSendsNothing (U1): a provider that holds nothing,
// an expired leaf, or a leaf that cannot be read fails the request locally
// with ErrNoClientCertificate: no connection reaches the server, on a respond
// or a subscribe. Negative control: a live certificate is sent.
func TestNoUsableCertificateSendsNothing(t *testing.T) {
	cases := []struct {
		name string
		cert func(t *testing.T) *tls.Certificate
		ok   bool
	}{
		{"none held", func(*testing.T) *tls.Certificate { return nil }, false},
		{"an empty certificate", func(*testing.T) *tls.Certificate { return &tls.Certificate{} }, false},
		{"an expired leaf", func(t *testing.T) *tls.Certificate {
			return selfSignedClientCert(t, "old", time.Now().Add(-time.Minute))
		}, false},
		{"an expired parsed leaf", func(t *testing.T) *tls.Certificate {
			c := selfSignedClientCert(t, "old", time.Now().Add(-time.Minute))
			c.Leaf, _ = x509.ParseCertificate(c.Certificate[0])
			return c
		}, false},
		{"a leaf that does not parse", func(t *testing.T) *tls.Certificate {
			return &tls.Certificate{Certificate: [][]byte{{0x30, 0x03, 0x02, 0x01}}}
		}, false},
		{"a live certificate (control)", func(t *testing.T) *tls.Certificate { return liveCert(t, "broker") }, true},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			m := newMTLSTestServer(t, tls.RequestClientCert, nil, answer(http.StatusNoContent))
			cert := tc.cert(t)
			c := certClient(m, ClientCertFunc(func() *tls.Certificate { return cert }))
			err := respond(c)
			if tc.ok {
				if err != nil {
					t.Fatalf("Respond: %v", err)
				}
				return
			}
			if !errors.Is(err, ErrNoClientCertificate) {
				t.Fatalf("Respond = %v, want ErrNoClientCertificate", err)
			}
			ctx, cancel := context.WithCancel(context.Background())
			ch := c.Subscribe(ctx, "ns")
			waitFor(t, "the subscribe to fail", func() bool {
				st, ok := nsState(c, "ns")
				return ok && errors.Is(st.Err, ErrNoClientCertificate)
			})
			cancel()
			for range ch {
			}
			if n := m.conns.Load(); n != 0 {
				t.Errorf("the server accepted %d connection(s), want 0", n)
			}
		})
	}
}

// TestServerThatDoesNotAskGetsNothing (U1): a pinned server that does not ask
// for the client certificate gets no request: the connection is closed after
// the handshake, before anything is written (ErrClientCertificateNotPresented).
// Holding a certificate is not presenting it. Negative control: the same
// client against a server that asks is answered.
func TestServerThatDoesNotAskGetsNothing(t *testing.T) {
	for _, tc := range []struct {
		name string
		auth tls.ClientAuthType
		ok   bool
	}{
		{"the server does not ask", tls.NoClientCert, false},
		{"the server asks (control)", tls.RequestClientCert, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			m := newMTLSTestServer(t, tc.auth, nil, answer(http.StatusNoContent))
			c := certClient(m, ClientCertFunc(func() *tls.Certificate { return liveCert(t, "broker") }))
			err := respond(c)
			peers, _ := m.requests()
			if tc.ok {
				if err != nil || len(peers) != 1 {
					t.Fatalf("Respond = %v, server saw %d request(s); want answered", err, len(peers))
				}
				return
			}
			if !errors.Is(err, ErrClientCertificateNotPresented) {
				t.Errorf("Respond = %v, want ErrClientCertificateNotPresented", err)
			}
			if len(peers) != 0 {
				t.Errorf("the server received %d request(s), want 0", len(peers))
			}
		})
	}
}

// TestCertificatesNeedPinnedHTTPS (U1): a certificate is presented only over
// pinned https. Without a pin, over plain http, or through a custom
// RoundTripper that owns its own TLS, every request fails and nothing is sent
// (never a request without the certificate). Negative control: pinned https
// with an *http.Transport is answered.
func TestCertificatesNeedPinnedHTTPS(t *testing.T) {
	var plainHits atomic.Int32
	plain := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		plainHits.Add(1)
		w.WriteHeader(http.StatusNoContent)
	}))
	defer plain.Close()
	m := newMTLSTestServer(t, tls.RequestClientCert, nil, answer(http.StatusNoContent))
	certs := WithClientCertificates(ClientCertFunc(func() *tls.Certificate { return liveCert(t, "broker") }))
	var custom atomic.Int32
	rt := roundTripFunc(func(*http.Request) (*http.Response, error) {
		custom.Add(1)
		return nil, errors.New("not reached")
	})

	for _, tc := range []struct {
		name string
		opts []HostClientOption
		ok   bool
	}{
		{"https with no pin", []HostClientOption{WithServerURL(m.srv.URL), certs, WithHTTPClient(m.srv.Client())}, false},
		{"plain http with no pin", []HostClientOption{WithServerURL(plain.URL), certs}, false},
		{"plain http with a pin", []HostClientOption{WithServerURL(plain.URL), WithTLSPin(pinOf(m.srv)), certs}, false},
		{"a custom RoundTripper", []HostClientOption{WithServerURL(m.srv.URL), WithTLSPin(pinOf(m.srv)), certs,
			WithHTTPClient(&http.Client{Transport: rt})}, false},
		{"pinned https (control)", []HostClientOption{WithServerURL(m.srv.URL), WithTLSPin(pinOf(m.srv)), certs,
			WithHTTPClient(&http.Client{Transport: &http.Transport{}})}, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			c := NewHostClient(append([]HostClientOption{WithLogger(quietLogger())}, tc.opts...)...)
			err := respond(c)
			if tc.ok != (err == nil) {
				t.Fatalf("Respond = %v, want ok %v", err, tc.ok)
			}
		})
	}
	if n := plainHits.Load(); n != 0 {
		t.Errorf("the plain-http server received %d request(s)", n)
	}
	if n := custom.Load(); n != 0 {
		t.Errorf("the custom RoundTripper was used %d time(s)", n)
	}
	if peers, _ := m.requests(); len(peers) != 1 || peers[0] != "broker" {
		t.Errorf("the https server saw %q, want only the control's certificate", peers)
	}
}

// TestCertificateFromTheProviderOnly: certificates the caller's transport
// already carries (Certificates, or its own GetClientCertificate) are never
// presented in the provider's place. With the provider holding a certificate,
// the handshake shows the server that one only; with the provider holding
// nothing, nothing is sent, to a server that would take the caller's.
// Negative control: the caller's transport on its own (an open client) does
// present its certificate to the same server.
func TestCertificateFromTheProviderOnly(t *testing.T) {
	other := liveCert(t, "other")
	callerTransport := func() *http.Transport {
		return &http.Transport{TLSClientConfig: &tls.Config{
			Certificates: []tls.Certificate{*other},
			GetClientCertificate: func(*tls.CertificateRequestInfo) (*tls.Certificate, error) {
				return other, nil
			},
		}}
	}
	t.Run("the provider holds one", func(t *testing.T) {
		m := newMTLSTestServer(t, tls.RequestClientCert, nil, answer(http.StatusNoContent))
		mine := liveCert(t, "provider")
		c := certClient(m, ClientCertFunc(func() *tls.Certificate { return mine }),
			WithHTTPClient(&http.Client{Transport: callerTransport()}))
		if err := respond(c); err != nil {
			t.Fatalf("Respond: %v", err)
		}
		if got := m.shown(); got != "provider" {
			t.Errorf("the handshakes showed %q, want only provider", got)
		}
		if peers, _ := m.requests(); strings.Join(peers, ",") != "provider" {
			t.Errorf("the server saw %q, want provider", peers)
		}
	})
	t.Run("the provider holds none", func(t *testing.T) {
		m := newMTLSTestServer(t, tls.RequestClientCert, nil, answer(http.StatusNoContent))
		c := certClient(m, ClientCertFunc(func() *tls.Certificate { return nil }),
			WithHTTPClient(&http.Client{Transport: callerTransport()}))
		if err := respond(c); !errors.Is(err, ErrNoClientCertificate) {
			t.Fatalf("Respond = %v, want ErrNoClientCertificate", err)
		}
		if n := m.conns.Load(); n != 0 {
			t.Errorf("the server accepted %d connection(s), want 0", n)
		}
	})
	t.Run("the caller's transport alone (control)", func(t *testing.T) {
		m := newMTLSTestServer(t, tls.RequestClientCert, nil, answer(http.StatusNoContent))
		c := NewHostClient(WithServerURL(m.srv.URL), WithTLSPin(pinOf(m.srv)), WithLogger(quietLogger()),
			WithHTTPClient(&http.Client{Transport: callerTransport()}))
		if err := respond(c); err != nil {
			t.Fatalf("Respond: %v", err)
		}
		if got := m.shown(); got != "other" {
			t.Errorf("the handshakes showed %q, want other (the server takes it)", got)
		}
	})
}

// TestRespondRenewsOnA401: a 401 for the presented certificate asks the
// provider to renew it (Invalidate) and sends once more, with the renewed
// certificate, on a new connection: the one the refused certificate opened is
// dropped. Negative control: a provider that cannot be told (no Invalidate)
// gets no retry.
func TestRespondRenewsOnA401(t *testing.T) {
	t.Run("renewed", func(t *testing.T) {
		m := newMTLSTestServer(t, tls.RequestClientCert, nil, func(w http.ResponseWriter, r *http.Request, _ int) {
			if r.TLS.PeerCertificates[0].Subject.CommonName == "fresh" {
				w.WriteHeader(http.StatusNoContent)
				return
			}
			w.WriteHeader(http.StatusUnauthorized)
		})
		p := &renewingCerts{certs: []*tls.Certificate{liveCert(t, "stale"), liveCert(t, "fresh")}}
		if err := respond(certClient(m, p)); err != nil {
			t.Fatalf("Respond: %v", err)
		}
		if got := p.invalidations(); got != 1 {
			t.Errorf("Invalidate called %d times, want 1", got)
		}
		if peers, _ := m.requests(); strings.Join(peers, ",") != "stale,fresh" {
			t.Errorf("the server saw %q, want stale then fresh", peers)
		}
		if n := m.conns.Load(); n != 2 {
			t.Errorf("connections = %d, want 2 (the refused certificate's is not reused)", n)
		}
	})
	t.Run("no Invalidate (control)", func(t *testing.T) {
		m := newMTLSTestServer(t, tls.RequestClientCert, nil, answer(http.StatusUnauthorized))
		cert := liveCert(t, "stale")
		err := respond(certClient(m, ClientCertFunc(func() *tls.Certificate { return cert })))
		if err == nil || !strings.Contains(err.Error(), "401") {
			t.Fatalf("Respond = %v, want the 401", err)
		}
		if peers, _ := m.requests(); len(peers) != 1 {
			t.Errorf("the server saw %d request(s), want 1 (no retry)", len(peers))
		}
	})
}

// TestRefusedCertificateIsNeverPresentedAgain (U1): a certificate the
// server refused (a 401, or a TLS alert) is never presented again: not on the
// retry, not on a later Respond or Subscribe, whether or not the provider can
// be told (Invalidate) and while it keeps returning that certificate. Each
// such request fails locally with ErrClientCertificateRefused, and no
// handshake shows the server the certificate a second time. When the provider
// holds another certificate, it is presented. Negative control: a certificate
// that is not refused keeps being used, on the one connection.
func TestRefusedCertificateIsNeverPresentedAgain(t *testing.T) {
	refuseSame := func(cn string) error {
		if cn == "same" {
			return errors.New("refused")
		}
		return nil
	}
	only401ForSame := func(w http.ResponseWriter, r *http.Request, _ int) {
		if r.TLS.PeerCertificates[0].Subject.CommonName == "same" {
			w.WriteHeader(http.StatusUnauthorized)
			return
		}
		w.WriteHeader(http.StatusNoContent)
	}
	for _, tc := range []struct {
		name       string
		tlsRefusal bool // refused in the handshake, else with a 401
		invalidate bool // the provider implements ClientCertInvalidator
	}{
		{"a 401, a provider that can be told", false, true},
		{"a 401, a provider that cannot be told", false, false},
		{"a TLS alert, a provider that can be told", true, true},
		{"a TLS alert, a provider that cannot be told", true, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var m *mtlsTestServer
			if tc.tlsRefusal {
				m = newMTLSTestServer(t, tls.RequireAnyClientCert, refuseSame, answer(http.StatusNoContent))
			} else {
				m = newMTLSTestServer(t, tls.RequestClientCert, nil, only401ForSame)
			}
			var held atomic.Pointer[tls.Certificate]
			held.Store(liveCert(t, "same"))
			var p ClientCertProvider = ClientCertFunc(func() *tls.Certificate { return held.Load() })
			told := &renewingCerts{}
			if tc.invalidate {
				// Invalidate is called, and the renewal fails: the provider
				// keeps the refused certificate.
				p = struct {
					ClientCertProvider
					ClientCertInvalidator
				}{p, told}
			}
			c := certClient(m, p)

			err := respond(c)
			if err == nil {
				t.Fatal("Respond = nil, want the refusal")
			}
			if tc.invalidate && !errors.Is(err, ErrClientCertificateRefused) {
				t.Errorf("Respond = %v, want the retry refused locally (ErrClientCertificateRefused)", err)
			}
			if err := respond(c); !errors.Is(err, ErrClientCertificateRefused) {
				t.Errorf("a later Respond = %v, want ErrClientCertificateRefused", err)
			}
			ctx, cancel := context.WithCancel(context.Background())
			ch := c.Subscribe(ctx, "ns")
			waitFor(t, "the subscribe to be refused locally", func() bool {
				st, ok := nsState(c, "ns")
				return ok && errors.Is(st.Err, ErrClientCertificateRefused)
			})
			cancel()
			for range ch {
			}
			if got := m.shown(); got != "same" {
				t.Errorf("the handshakes showed %q, want the refused certificate once", got)
			}
			if tc.invalidate && told.invalidations() == 0 {
				t.Error("the provider was not told")
			}

			held.Store(liveCert(t, "fresh"))
			if err := respond(c); err != nil {
				t.Fatalf("Respond with another certificate: %v", err)
			}
			if got := m.shown(); got != "same,fresh" {
				t.Errorf("the handshakes showed %q, want same then fresh", got)
			}
		})
	}
	t.Run("not refused (control)", func(t *testing.T) {
		m := newMTLSTestServer(t, tls.RequestClientCert, nil, answer(http.StatusNoContent))
		same := liveCert(t, "same")
		c := certClient(m, ClientCertFunc(func() *tls.Certificate { return same }))
		for i := 0; i < 2; i++ {
			if err := respond(c); err != nil {
				t.Fatalf("Respond %d: %v", i+1, err)
			}
		}
		if got := m.shown(); got != "same" {
			t.Errorf("the handshakes showed %q, want one", got)
		}
		if n := m.conns.Load(); n != 1 {
			t.Errorf("connections = %d, want 1 (reused)", n)
		}
	})
}

// TestA401ConnectionIsClosed (neon 2, neon r2 6): the connection that carried
// a 401 is closed once its body is, the retry's 401 included, never left idle
// for a later request, over HTTP/1.1 and over HTTP/2 (where a connection busy
// with the 401's stream is not closed by dropping the pool). Negative control:
// a connection that carried a 204 stays open, idle in the pool.
func TestA401ConnectionIsClosed(t *testing.T) {
	for _, h2 := range []bool{false, true} {
		var proto atomic.Int32
		opts := []func(*httptest.Server){func(s *httptest.Server) { s.EnableHTTP2 = h2 }}
		wantProto := int32(1)
		if h2 {
			wantProto = 2
		}
		t.Run(fmt.Sprintf("HTTP/%d: both sends answered 401", wantProto), func(t *testing.T) {
			// A 401 with a body: an empty one hands the connection back to
			// the pool before the response is returned at all.
			m := newMTLSTestServerTLS(t, tls.RequestClientCert, 0, nil, func(w http.ResponseWriter, r *http.Request, _ int) {
				proto.Store(int32(r.ProtoMajor))
				http.Error(w, "certificate refused", http.StatusUnauthorized)
			}, opts...)
			p := &renewingCerts{certs: []*tls.Certificate{liveCert(t, "a"), liveCert(t, "b")}}
			if err := respond(certClient(m, p)); err == nil {
				t.Fatal("Respond = nil, want the 401")
			}
			if got := m.shown(); got != "a,b" || proto.Load() != wantProto {
				t.Fatalf("the handshakes showed %q over HTTP/%d, want a then b over HTTP/%d", got, proto.Load(), wantProto)
			}
			waitFor(t, "both connections to close", func() bool { return m.closed.Load() == 2 })
		})
		t.Run(fmt.Sprintf("HTTP/%d: a 204 (control)", wantProto), func(t *testing.T) {
			m := newMTLSTestServerTLS(t, tls.RequestClientCert, 0, nil, answer(http.StatusNoContent), opts...)
			cert := liveCert(t, "a")
			if err := respond(certClient(m, ClientCertFunc(func() *tls.Certificate { return cert }))); err != nil {
				t.Fatalf("Respond: %v", err)
			}
			time.Sleep(200 * time.Millisecond)
			if n := m.closed.Load(); n != 0 {
				t.Errorf("%d connection(s) closed, want the one kept idle", n)
			}
		})
	}
}

// TestRefusedTwiceRecoversOnTheNextCall (neon r2 1): A is refused, the
// renewal B is refused on the retry, and the server recovers. The next
// Respond, or the subscription's next reconnect, finds the provider still
// holding B, refused: nothing is sent with it, the provider is told once more
// (Invalidate), and C is presented and answered. Per call, one Invalidate and
// two sends at most. Negative control: a provider that cannot be told stays
// refused locally, with nothing sent.
func TestRefusedTwiceRecoversOnTheNextCall(t *testing.T) {
	env := NewEnvelope("ns", MessageTypeRequest, nil)
	newServer := func(t *testing.T, down *atomic.Bool) *mtlsTestServer {
		return newMTLSTestServer(t, tls.RequestClientCert, nil, func(w http.ResponseWriter, r *http.Request, _ int) {
			if down.Load() {
				http.Error(w, "certificate refused", http.StatusUnauthorized)
				return
			}
			if r.Method == http.MethodPost {
				w.WriteHeader(http.StatusNoContent)
				return
			}
			w.Header().Set("Content-Type", "text/event-stream")
			w.WriteHeader(http.StatusOK)
			fmt.Fprintf(w, "data: {\"id\":%q,\"namespace\":\"ns\",\"type\":\"request\"}\n\n", env.ID)
			w.(http.Flusher).Flush()
			<-r.Context().Done()
		})
	}
	refusedTwice := func(t *testing.T) (*mtlsTestServer, *renewingCerts, *HostClient) {
		var down atomic.Bool
		down.Store(true)
		m := newServer(t, &down)
		p := &renewingCerts{certs: []*tls.Certificate{liveCert(t, "A"), liveCert(t, "B"), liveCert(t, "C")}}
		c := certClient(m, p)
		if err := respond(c); err == nil {
			t.Fatal("Respond = nil, want the retry's 401")
		}
		if got, n := m.shown(), p.invalidations(); got != "A,B" || n != 1 {
			t.Fatalf("the handshakes showed %q with %d invalidation(s), want A,B and 1", got, n)
		}
		down.Store(false)
		return m, p, c
	}
	t.Run("Respond", func(t *testing.T) {
		m, p, c := refusedTwice(t)
		if err := respond(c); err != nil {
			t.Fatalf("Respond after the recovery: %v", err)
		}
		if got, n := m.shown(), p.invalidations(); got != "A,B,C" || n != 2 {
			t.Errorf("the handshakes showed %q with %d invalidation(s), want A,B,C and 2", got, n)
		}
	})
	t.Run("Subscribe", func(t *testing.T) {
		m, p, c := refusedTwice(t)
		ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
		defer cancel()
		ch := c.Subscribe(ctx, "ns")
		got, ok := <-ch
		if !ok || got.ID != env.ID {
			t.Fatalf("got %+v (ok %v), want the envelope", got, ok)
		}
		cancel()
		for range ch {
		}
		if got, n := m.shown(), p.invalidations(); got != "A,B,C" || n != 2 {
			t.Errorf("the handshakes showed %q with %d invalidation(s), want A,B,C and 2", got, n)
		}
	})
	t.Run("a provider that cannot be told (control)", func(t *testing.T) {
		var down atomic.Bool
		down.Store(true)
		m := newServer(t, &down)
		a := liveCert(t, "A")
		c := certClient(m, ClientCertFunc(func() *tls.Certificate { return a }))
		if err := respond(c); err == nil {
			t.Fatal("Respond = nil, want the 401")
		}
		down.Store(false)
		if err := respond(c); !errors.Is(err, ErrClientCertificateRefused) {
			t.Errorf("Respond = %v, want ErrClientCertificateRefused", err)
		}
		if got := m.shown(); got != "A" {
			t.Errorf("the handshakes showed %q, want A once", got)
		}
	})
}

// alertFront is a TCP front for the pinned server: the first connection it
// accepts is answered, right after the ClientHello, with a fatal TLS alert
// naming a certificate problem (access denied), before any server certificate
// is shown or a client certificate asked for; every later one is passed
// through.
func alertFront(t *testing.T, to string) string {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = ln.Close() })
	go func() {
		for n := 0; ; n++ {
			conn, err := ln.Accept()
			if err != nil {
				return
			}
			if n == 0 {
				buf := make([]byte, 4096)
				_, _ = conn.Read(buf)
				_, _ = conn.Write([]byte{0x15, 0x03, 0x03, 0x00, 0x02, 0x02, 49})
				_ = conn.Close()
				continue
			}
			go func() {
				up, err := net.Dial("tcp", to)
				if err != nil {
					_ = conn.Close()
					return
				}
				go func() { _, _ = io.Copy(up, conn); _ = up.Close() }()
				_, _ = io.Copy(conn, up)
				_ = conn.Close()
			}()
		}
	}()
	return ln.Addr().String()
}

// TestAnAlertBeforePresentationRefusesNothing (neon r2 2): a certificate
// alert from whatever answers before the pin is checked and the certificate
// is presented (right after the ClientHello) disqualifies nothing and renews
// nothing: the next request presents the same certificate and is answered.
// Negative control: the alert itself still fails that request.
func TestAnAlertBeforePresentationRefusesNothing(t *testing.T) {
	m := newMTLSTestServer(t, tls.RequestClientCert, nil, answer(http.StatusNoContent))
	front := alertFront(t, m.srv.Listener.Addr().String())
	p := &renewingCerts{certs: []*tls.Certificate{liveCert(t, "a"), liveCert(t, "b")}}
	c := NewHostClient(WithServerURL("https://"+front), WithTLSPin(pinOf(m.srv)), WithLogger(quietLogger()),
		WithClientCertificates(p))
	if err := respond(c); err == nil || !strings.Contains(err.Error(), "access denied") {
		t.Fatalf("Respond = %v, want the front's alert", err)
	}
	if err := respond(c); err != nil {
		t.Fatalf("Respond after the alert: %v", err)
	}
	if got, n := m.shown(), p.invalidations(); got != "a" || n != 0 {
		t.Errorf("the handshakes showed %q with %d invalidation(s), want a and none", got, n)
	}
}

// TestARefusedCertificateGetsNoPool (neon r2 3): once a certificate is
// refused, asking for its pool (as a request that checked before the refusal
// landed would) is refused under the same lock as the pools: no pool is made
// for it, and the live pool's idle connection is left alone and reused.
// Negative control: the live certificate's requests share one connection.
func TestARefusedCertificateGetsNoPool(t *testing.T) {
	m := newMTLSTestServer(t, tls.RequestClientCert, nil, answer(http.StatusNoContent))
	live, refused := liveCert(t, "live"), liveCert(t, "refused")
	c := certClient(m, ClientCertFunc(func() *tls.Certificate { return live }))
	if err := respond(c); err != nil {
		t.Fatalf("Respond: %v", err)
	}
	c.certs.refuse(keyOf(refused), time.Now().Add(time.Hour))
	if _, err := c.certs.poolFor(keyOf(refused), refused); !errors.Is(err, ErrClientCertificateRefused) {
		t.Fatalf("poolFor(refused) = %v, want ErrClientCertificateRefused", err)
	}
	if n := len(c.certs.pools); n != 1 {
		t.Errorf("%d pool(s), want only the live certificate's", n)
	}
	if err := respond(c); err != nil {
		t.Fatalf("Respond: %v", err)
	}
	if n := m.conns.Load(); n != 1 {
		t.Errorf("connections = %d, want 1 (the live pool's idle connection kept)", n)
	}
}

// TestCertificateThatExpiresBeforeTheHandshakeIsNotPresented (U1): a
// certificate usable when the request starts but expired by the time the
// connection's handshake asks for it is not presented: the handshake shows
// nothing, the connection is closed (ErrClientCertificateNotPresented) and no
// request reaches the server, under TLS 1.3 and 1.2. Negative control: with
// the clock still before its expiry, it is presented.
func TestCertificateThatExpiresBeforeTheHandshakeIsNotPresented(t *testing.T) {
	for _, v := range []struct {
		name string
		max  uint16
	}{{"TLS 1.3", tls.VersionTLS13}, {"TLS 1.2", tls.VersionTLS12}} {
		for _, expires := range []bool{true, false} {
			t.Run(fmt.Sprintf("%s, expired at the handshake %v", v.name, expires), func(t *testing.T) {
				m := newMTLSTestServerTLS(t, tls.RequestClientCert, v.max, nil, answer(http.StatusNoContent))
				cert := liveCert(t, "broker")
				c := certClient(m, ClientCertFunc(func() *tls.Certificate { return cert }))
				var calls atomic.Int32
				c.certs.now = func() time.Time {
					// The first reading is RoundTrip's; every later one is
					// the handshake's.
					if calls.Add(1) > 1 && expires {
						return time.Now().Add(2 * time.Hour)
					}
					return time.Now()
				}
				err := respond(c)
				peers, _ := m.requests()
				if !expires {
					if err != nil || m.shown() != "broker" || len(peers) != 1 {
						t.Fatalf("Respond = %v, shown %q, %d request(s); want the certificate presented", err, m.shown(), len(peers))
					}
					return
				}
				if !errors.Is(err, ErrClientCertificateNotPresented) {
					t.Errorf("Respond = %v, want ErrClientCertificateNotPresented", err)
				}
				if got := m.shown(); got != "" {
					t.Errorf("the handshake showed %q, want nothing", got)
				}
				if len(peers) != 0 {
					t.Errorf("the server received %d request(s), want 0", len(peers))
				}
			})
		}
	}
}

// TestStalledTLSHandshakeTimesOut (sol 3): a peer that accepts the TCP
// connection and never answers TLS does not hold a request for ever: the
// handshake has its own deadline (10 s by default, shortened here), with the
// caller's context carrying none. Negative control: the caller transport's
// own TLSHandshakeTimeout, when set, is the deadline instead.
func TestStalledTLSHandshakeTimesOut(t *testing.T) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	var held sync.WaitGroup
	stop := make(chan struct{})
	go func() {
		for {
			conn, err := ln.Accept()
			if err != nil {
				return
			}
			held.Add(1)
			go func() { defer held.Done(); <-stop; _ = conn.Close() }()
		}
	}()
	t.Cleanup(func() { _ = ln.Close(); close(stop); held.Wait() })
	sum := sha256.Sum256([]byte("a server that never answers"))
	pin := "sha256:" + hex.EncodeToString(sum[:])
	cert := liveCert(t, "broker")

	old := defaultTLSHandshakeTimeout
	defaultTLSHandshakeTimeout = 300 * time.Millisecond
	t.Cleanup(func() { defaultTLSHandshakeTimeout = old })

	for _, tc := range []struct {
		name      string
		transport *http.Transport
		within    time.Duration
	}{
		{"the default deadline", &http.Transport{}, 5 * time.Second},
		{"the caller's TLSHandshakeTimeout (control)", &http.Transport{TLSHandshakeTimeout: 50 * time.Millisecond}, 250 * time.Millisecond},
	} {
		t.Run(tc.name, func(t *testing.T) {
			c := NewHostClient(WithServerURL("https://"+ln.Addr().String()), WithTLSPin(pin), WithLogger(quietLogger()),
				WithClientCertificates(ClientCertFunc(func() *tls.Certificate { return cert })),
				WithHTTPClient(&http.Client{Transport: tc.transport}))
			done := make(chan error, 1)
			start := time.Now()
			go func() { done <- respond(c) }()
			select {
			case err := <-done:
				if !errors.Is(err, context.DeadlineExceeded) {
					t.Errorf("Respond = %v, want the handshake deadline", err)
				}
				if d := time.Since(start); d > tc.within {
					t.Errorf("Respond took %v, want under %v", d, tc.within)
				}
			case <-time.After(10 * time.Second):
				t.Fatal("Respond still blocked after 10s on a peer that stalls TLS")
			}
		})
	}
}

// TestRotationKeepsConnectionsApart (neon 5): when the provider moves to
// another certificate without any refusal, the next request opens a new
// connection that presents the new one; it never rides the connection the
// earlier certificate authenticated, and moving back opens another. A provider
// that returns a fresh *tls.Certificate for the same leaf each time keeps the
// one connection. Negative control: the same certificate throughout reuses one
// connection.
func TestRotationKeepsConnectionsApart(t *testing.T) {
	a, b := liveCert(t, "a"), liveCert(t, "b")
	t.Run("a, b, then a", func(t *testing.T) {
		m := newMTLSTestServer(t, tls.RequestClientCert, nil, answer(http.StatusNoContent))
		var held atomic.Pointer[tls.Certificate]
		c := certClient(m, ClientCertFunc(func() *tls.Certificate { return held.Load() }))
		for _, cert := range []*tls.Certificate{a, b, a} {
			held.Store(cert)
			if err := respond(c); err != nil {
				t.Fatalf("Respond: %v", err)
			}
		}
		if peers, _ := m.requests(); strings.Join(peers, ",") != "a,b,a" {
			t.Errorf("the server saw %q, want a, b, a", peers)
		}
		if n := m.conns.Load(); n != 3 {
			t.Errorf("connections = %d, want 3 (none carries another certificate's request)", n)
		}
	})
	t.Run("the same leaf in new values", func(t *testing.T) {
		m := newMTLSTestServer(t, tls.RequestClientCert, nil, answer(http.StatusNoContent))
		c := certClient(m, ClientCertFunc(func() *tls.Certificate { copied := *a; return &copied }))
		for i := 0; i < 3; i++ {
			if err := respond(c); err != nil {
				t.Fatalf("Respond: %v", err)
			}
		}
		if n := m.conns.Load(); n != 1 {
			t.Errorf("connections = %d, want 1", n)
		}
	})
	t.Run("one certificate (control)", func(t *testing.T) {
		m := newMTLSTestServer(t, tls.RequestClientCert, nil, answer(http.StatusNoContent))
		c := certClient(m, ClientCertFunc(func() *tls.Certificate { return a }))
		for i := 0; i < 3; i++ {
			if err := respond(c); err != nil {
				t.Fatalf("Respond: %v", err)
			}
		}
		if peers, _ := m.requests(); strings.Join(peers, ",") != "a,a,a" || m.conns.Load() != 1 {
			t.Errorf("the server saw %q on %d connection(s), want a three times on 1", peers, m.conns.Load())
		}
	})
}

// TestNoSessionResumption (neon 5): every connection runs a full handshake
// that asks for and is shown the certificate, under TLS 1.3 and 1.2, even when
// the caller's transport carries a session cache. Negative control: the open
// client with the same cache does resume, so the server offers resumption.
func TestNoSessionResumption(t *testing.T) {
	for _, v := range []struct {
		name string
		max  uint16
	}{{"TLS 1.3", tls.VersionTLS13}, {"TLS 1.2", tls.VersionTLS12}} {
		cached := func() *http.Transport {
			return &http.Transport{TLSClientConfig: &tls.Config{ClientSessionCache: tls.NewLRUClientSessionCache(8)}}
		}
		t.Run(v.name, func(t *testing.T) {
			m := newMTLSTestServerTLS(t, tls.RequestClientCert, v.max, nil, answer(http.StatusNoContent))
			cert := liveCert(t, "broker")
			c := certClient(m, ClientCertFunc(func() *tls.Certificate { return cert }),
				WithHTTPClient(&http.Client{Transport: cached()}))
			for i := 0; i < 3; i++ {
				if err := respond(c); err != nil {
					t.Fatalf("Respond %d: %v", i+1, err)
				}
				c.certs.CloseIdleConnections()
			}
			if n := m.resumed.Load(); n != 0 {
				t.Errorf("%d handshake(s) resumed a session, want 0", n)
			}
			if got := m.shown(); got != "broker,broker,broker" {
				t.Errorf("the handshakes showed %q, want the certificate on each of 3", got)
			}
		})
		t.Run(v.name+", the open client resumes (control)", func(t *testing.T) {
			m := newMTLSTestServerTLS(t, tls.RequestClientCert, v.max, nil, answer(http.StatusNoContent))
			tr := cached()
			c := NewHostClient(WithServerURL(m.srv.URL), WithTLSPin(pinOf(m.srv)), WithLogger(quietLogger()),
				WithHTTPClient(&http.Client{Transport: tr}))
			for i := 0; i < 3; i++ {
				if err := respond(c); err != nil {
					t.Fatalf("Respond %d: %v", i+1, err)
				}
				c.httpClient.CloseIdleConnections()
			}
			if n := m.resumed.Load(); n == 0 {
				t.Error("no handshake resumed; the control shows nothing")
			}
		})
	}
}

// TestCertificateRequestsGoDirect (neon 5): a certificate-backed client never
// sends through the caller transport's proxy: the connection, and its
// handshake, are its own. Negative control: the open client with the same
// transport does go to the proxy.
func TestCertificateRequestsGoDirect(t *testing.T) {
	var proxied atomic.Int32
	proxy := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		proxied.Add(1)
		w.WriteHeader(http.StatusBadGateway)
	}))
	defer proxy.Close()
	proxyURL, err := url.Parse(proxy.URL)
	if err != nil {
		t.Fatal(err)
	}
	var asked atomic.Int32
	viaProxy := func() *http.Transport {
		return &http.Transport{Proxy: func(*http.Request) (*url.URL, error) { asked.Add(1); return proxyURL, nil }}
	}
	m := newMTLSTestServer(t, tls.RequestClientCert, nil, answer(http.StatusNoContent))
	cert := liveCert(t, "broker")
	c := certClient(m, ClientCertFunc(func() *tls.Certificate { return cert }), WithHTTPClient(&http.Client{Transport: viaProxy()}))
	if err := respond(c); err != nil {
		t.Fatalf("Respond: %v", err)
	}
	if peers, _ := m.requests(); strings.Join(peers, ",") != "broker" {
		t.Errorf("the server saw %q, want broker directly", peers)
	}
	if asked.Load() != 0 || proxied.Load() != 0 {
		t.Errorf("the proxy was asked %d time(s) and reached %d time(s), want 0", asked.Load(), proxied.Load())
	}

	open := NewHostClient(WithServerURL(m.srv.URL), WithTLSPin(pinOf(m.srv)), WithLogger(quietLogger()),
		WithHTTPClient(&http.Client{Transport: viaProxy()}))
	_ = respond(open)
	if proxied.Load() == 0 {
		t.Error("the open client did not reach the proxy; the control shows nothing")
	}
}

// TestRespondRenewsOnATLSRefusal: a certificate refused in the handshake (a
// TLS alert, no response at all) is renewed once and the retry succeeds; a
// TLS refusal whose retry then 401s surfaces the 401 with one renewal and two
// sends, never a third.
func TestRespondRenewsOnATLSRefusal(t *testing.T) {
	refuseStale := func(cn string) error {
		if cn == "stale" {
			return errors.New("refused")
		}
		return nil
	}
	t.Run("recovers", func(t *testing.T) {
		m := newMTLSTestServer(t, tls.RequireAnyClientCert, refuseStale, answer(http.StatusNoContent))
		p := &renewingCerts{certs: []*tls.Certificate{liveCert(t, "stale"), liveCert(t, "fresh")}}
		if err := respond(certClient(m, p)); err != nil {
			t.Fatalf("Respond after the renewal: %v", err)
		}
		if got := p.invalidations(); got != 1 {
			t.Errorf("Invalidate called %d times, want 1", got)
		}
		if peers, _ := m.requests(); strings.Join(peers, ",") != "fresh" {
			t.Errorf("the server answered %q, want only fresh", peers)
		}
	})
	t.Run("then a 401", func(t *testing.T) {
		m := newMTLSTestServer(t, tls.RequireAnyClientCert, refuseStale, answer(http.StatusUnauthorized))
		p := &renewingCerts{certs: []*tls.Certificate{liveCert(t, "stale"), liveCert(t, "fresh"), liveCert(t, "third")}}
		if err := respond(certClient(m, p)); err == nil {
			t.Fatal("Respond = nil, want the retry's 401")
		}
		if got := p.invalidations(); got != 1 {
			t.Errorf("Invalidate called %d times, want exactly 1", got)
		}
		if peers, _ := m.requests(); strings.Join(peers, ",") != "fresh" {
			t.Errorf("the server answered %q, want only fresh (two sends, never a third)", peers)
		}
	})
}

// TestRespondRetriesAtMostOnceOn401: a 401 that persists is renewed once and
// sent twice.
func TestRespondRetriesAtMostOnceOn401(t *testing.T) {
	m := newMTLSTestServer(t, tls.RequestClientCert, nil, answer(http.StatusUnauthorized))
	p := &renewingCerts{certs: []*tls.Certificate{liveCert(t, "a"), liveCert(t, "b"), liveCert(t, "c")}}
	if err := respond(certClient(m, p)); err == nil {
		t.Error("expected an error when the 401 persists")
	}
	if got := p.invalidations(); got != 1 {
		t.Errorf("Invalidate called %d times, want exactly 1", got)
	}
	if peers, _ := m.requests(); strings.Join(peers, ",") != "a,b" {
		t.Errorf("the server saw %q, want a then b", peers)
	}
}

// TestExpiredRenewalIsNeverPresented (U1): a renewal that leaves the
// provider holding an expired leaf is refused locally on the retry; the
// server sees only the first request.
func TestExpiredRenewalIsNeverPresented(t *testing.T) {
	m := newMTLSTestServer(t, tls.RequestClientCert, nil, answer(http.StatusUnauthorized))
	p := &renewingCerts{certs: []*tls.Certificate{liveCert(t, "a"), selfSignedClientCert(t, "old", time.Now().Add(-time.Minute))}}
	if err := respond(certClient(m, p)); !errors.Is(err, ErrNoClientCertificate) {
		t.Fatalf("Respond = %v, want the retry refused with ErrNoClientCertificate", err)
	}
	if peers, _ := m.requests(); strings.Join(peers, ",") != "a" {
		t.Errorf("the server saw %q, want only a", peers)
	}
}

// TestSubscribeRenewsOnA401: a subscription refused with a 401 asks the
// provider to renew the certificate, and the reconnect presents the renewed
// one.
func TestSubscribeRenewsOnA401(t *testing.T) {
	env := NewEnvelope("ns", MessageTypeRequest, nil)
	m := newMTLSTestServer(t, tls.RequestClientCert, nil, func(w http.ResponseWriter, r *http.Request, _ int) {
		if r.TLS.PeerCertificates[0].Subject.CommonName != "fresh" {
			w.WriteHeader(http.StatusUnauthorized)
			return
		}
		w.Header().Set("Content-Type", "text/event-stream")
		w.WriteHeader(http.StatusOK)
		var buf bytes.Buffer
		fmt.Fprintf(&buf, "data: {\"id\":%q,\"namespace\":\"ns\",\"type\":\"request\"}\n\n", env.ID)
		_, _ = io.Copy(w, &buf)
		w.(http.Flusher).Flush()
		<-r.Context().Done()
	})
	p := &renewingCerts{certs: []*tls.Certificate{liveCert(t, "stale"), liveCert(t, "fresh")}}
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	ch := certClient(m, p).Subscribe(ctx, "ns")
	got, ok := <-ch
	if !ok || got.ID != env.ID {
		t.Fatalf("got %+v (ok %v), want the envelope after the renewal", got, ok)
	}
	cancel()
	for range ch {
	}
	if n := p.invalidations(); n != 1 {
		t.Errorf("Invalidate called %d times, want 1", n)
	}
}

// TestSubscribeRenewsOnATLSRefusal (neon 5): a subscription whose
// certificate is refused in the handshake (a TLS alert, no response) asks the
// provider to renew it, and the reconnect presents the renewed one; the
// refused one is shown once. Negative control: the server that refuses
// nothing is subscribed to with the first certificate and no renewal.
func TestSubscribeRenewsOnATLSRefusal(t *testing.T) {
	env := NewEnvelope("ns", MessageTypeRequest, nil)
	stream := func(w http.ResponseWriter, r *http.Request, _ int) {
		w.Header().Set("Content-Type", "text/event-stream")
		w.WriteHeader(http.StatusOK)
		fmt.Fprintf(w, "data: {\"id\":%q,\"namespace\":\"ns\",\"type\":\"request\"}\n\n", env.ID)
		w.(http.Flusher).Flush()
		<-r.Context().Done()
	}
	for _, refuse := range []bool{true, false} {
		t.Run(fmt.Sprintf("stale refused %v", refuse), func(t *testing.T) {
			verify := func(cn string) error {
				if refuse && cn == "stale" {
					return errors.New("refused")
				}
				return nil
			}
			m := newMTLSTestServer(t, tls.RequireAnyClientCert, verify, stream)
			p := &renewingCerts{certs: []*tls.Certificate{liveCert(t, "stale"), liveCert(t, "fresh")}}
			ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
			defer cancel()
			ch := certClient(m, p).Subscribe(ctx, "ns")
			got, ok := <-ch
			if !ok || got.ID != env.ID {
				t.Fatalf("got %+v (ok %v), want the envelope", got, ok)
			}
			cancel()
			for range ch {
			}
			wantShown, wantInvalidations := "stale", 0
			if refuse {
				wantShown, wantInvalidations = "stale,fresh", 1
			}
			if n := p.invalidations(); n != wantInvalidations {
				t.Errorf("Invalidate called %d times, want %d", n, wantInvalidations)
			}
			if got := m.shown(); got != wantShown {
				t.Errorf("the handshakes showed %q, want %q", got, wantShown)
			}
		})
	}
}

// TestSameOriginRedirectPresentsTheCertificate: a redirect within the
// configured origin is followed, and the request it leads to presents the
// certificate too.
func TestSameOriginRedirectPresentsTheCertificate(t *testing.T) {
	m := newMTLSTestServer(t, tls.RequestClientCert, nil, func(w http.ResponseWriter, r *http.Request, _ int) {
		if r.URL.Path != "/moved" {
			http.Redirect(w, r, "/moved", http.StatusTemporaryRedirect)
			return
		}
		w.WriteHeader(http.StatusNoContent)
	})
	cert := liveCert(t, "broker")
	if err := respond(certClient(m, ClientCertFunc(func() *tls.Certificate { return cert }))); err != nil {
		t.Fatalf("Respond: %v", err)
	}
	if peers, _ := m.requests(); strings.Join(peers, ",") != "broker,broker" {
		t.Errorf("the server saw %q, want the certificate on both requests", peers)
	}
}

// TestCertTransportRefusesPlainHTTP: the certificate-backed transport itself
// refuses a plain-http request before it asks for the certificate, whatever
// reached it (the client's own checks refuse an http server URL and a redirect
// to http first). Negative control: an https request is dialled.
func TestCertTransportRefusesPlainHTTP(t *testing.T) {
	m := newMTLSTestServer(t, tls.RequestClientCert, nil, answer(http.StatusNoContent))
	var asked atomic.Int32
	c := certClient(m, ClientCertFunc(func() *tls.Certificate { asked.Add(1); return liveCert(t, "broker") }))
	plainURL := strings.Replace(m.srv.URL, "https://", "http://", 1)
	req, _ := http.NewRequest(http.MethodGet, plainURL, nil)
	if _, err := c.certs.RoundTrip(req); !errors.Is(err, errPlainHTTPForMTLS) {
		t.Fatalf("RoundTrip(http) = %v, want errPlainHTTPForMTLS", err)
	}
	if n := asked.Load(); n != 0 {
		t.Errorf("the provider was asked %d time(s) for a plain-http request", n)
	}
	req, _ = http.NewRequest(http.MethodGet, m.srv.URL, nil)
	resp, err := c.certs.RoundTrip(req)
	if err != nil {
		t.Fatalf("RoundTrip(https) = %v (control)", err)
	}
	_ = resp.Body.Close()
}

// TestARefusedCertificateIsRememberedUntilItExpires (sol PR 3 finding 3): a
// refused leaf is never presented again while it is valid, however many other
// certificates are refused after it; it is pruned only once its own NotAfter
// has passed (when usableLeaf refuses it anyway). Negative control: an entry
// whose leaf has expired is pruned at the next refusal.
func TestARefusedCertificateIsRememberedUntilItExpires(t *testing.T) {
	m := newMTLSTestServer(t, tls.RequestClientCert, nil, answer(http.StatusNoContent))
	a := liveCert(t, "a")
	c := certClient(m, ClientCertFunc(func() *tls.Certificate { return a }))
	now := time.Now()
	c.certs.now = func() time.Time { return now }
	c.certs.refuse(keyOf(a), now.Add(time.Hour))
	for i := 0; i < 200; i++ {
		other := liveCert(t, fmt.Sprintf("other-%d", i))
		c.certs.refuse(keyOf(other), now.Add(time.Hour))
	}
	if _, err := c.certs.poolFor(keyOf(a), a); !errors.Is(err, ErrClientCertificateRefused) {
		t.Fatalf("poolFor(A) after 200 other refusals = %v, want ErrClientCertificateRefused", err)
	}
	if err := respond(c); !errors.Is(err, ErrClientCertificateRefused) {
		t.Errorf("Respond with A = %v, want ErrClientCertificateRefused", err)
	}
	if got := m.shown(); got != "" {
		t.Errorf("the server was shown %q, want nothing", got)
	}
	if n := len(c.certs.refused); n != 201 {
		t.Errorf("%d refused leaves remembered, want 201 (none of them expired)", n)
	}

	// Past every leaf's NotAfter, the next refusal prunes them all.
	now = now.Add(2 * time.Hour)
	late := liveCert(t, "late")
	c.certs.refuse(keyOf(late), now.Add(time.Hour))
	if n := len(c.certs.refused); n != 1 {
		t.Errorf("%d refused leaves remembered after they expired, want 1 (the new one)", n)
	}
}
