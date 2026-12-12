package servertls

import (
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"io"
	"log"
	"net"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"sync/atomic"
	"testing"
	"time"
)

// countedTLSServer is a pinned TLS server with the given client-certificate
// policy and maximum version. It counts the connections it accepted and the
// requests its handler saw, and records whether a request carried a client
// certificate.
type countedTLSServer struct {
	srv       *httptest.Server
	pin       string
	conns     atomic.Int32
	requests  atomic.Int32
	withCerts atomic.Int32
}

func newCountedTLSServer(t *testing.T, auth tls.ClientAuthType, maxVersion uint16) *countedTLSServer {
	t.Helper()
	c := &countedTLSServer{}
	c.srv = httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		c.requests.Add(1)
		if r.TLS != nil && len(r.TLS.PeerCertificates) > 0 {
			c.withCerts.Add(1)
		}
		w.WriteHeader(http.StatusOK)
	}))
	c.srv.TLS = &tls.Config{ClientAuth: auth, MaxVersion: maxVersion}
	c.srv.Config.ConnState = func(_ net.Conn, s http.ConnState) {
		if s == http.StateNew {
			c.conns.Add(1)
		}
	}
	c.srv.Config.ErrorLog = log.New(io.Discard, "", 0)
	c.srv.StartTLS()
	t.Cleanup(c.srv.Close)
	c.pin = Fingerprint(c.srv.Certificate().Raw)
	return c
}

// testClientCert is a certificate to present (its kind does not matter to a
// server that only requests one).
func testClientCert(t *testing.T) *tls.Certificate {
	t.Helper()
	dir := t.TempDir()
	cert, _, err := LoadOrGenerate(filepath.Join(dir, "c.pem"), filepath.Join(dir, "c.key"), []string{"127.0.0.1"})
	if err != nil {
		t.Fatal(err)
	}
	return &cert
}

// TestPinnedMTLSTransportSendsOnlyWithACertificatePresented: a request goes
// out only on a connection in which the client certificate took part (sol 2).
// A pinned server that does not ask for one gets the handshake and no request,
// under TLS 1.3 and 1.2, and twice in a row (no resumed session skips the
// check); a source with nothing to present sends nothing either; a plain-http
// URL is refused before any connection. Negative controls: the same transport
// against a server that asks reaches it with the certificate, and the open
// path (PinnedTransport) reaches the server that does not ask.
func TestPinnedMTLSTransportSendsOnlyWithACertificatePresented(t *testing.T) {
	cert := testClientCert(t)
	holding := func(context.Context) *tls.Certificate { return cert }
	nothing := func(context.Context) *tls.Certificate { return nil }

	for _, v := range []struct {
		name string
		max  uint16
	}{{"TLS 1.3", tls.VersionTLS13}, {"TLS 1.2", tls.VersionTLS12}} {
		t.Run(v.name+": a server that does not ask gets no request", func(t *testing.T) {
			s := newCountedTLSServer(t, tls.NoClientCert, v.max)
			client := &http.Client{Transport: PinnedMTLSTransport(s.pin, holding)}
			for i := 0; i < 2; i++ {
				_, err := client.Get(s.srv.URL + "/api/info")
				if !errors.Is(err, ErrClientCertificateNotPresented) {
					t.Fatalf("request %d: err = %v, want ErrClientCertificateNotPresented", i+1, err)
				}
			}
			if got := s.requests.Load(); got != 0 {
				t.Errorf("the server saw %d request(s), want 0", got)
			}
		})
		t.Run(v.name+": a server that asks gets the certificate (control)", func(t *testing.T) {
			s := newCountedTLSServer(t, tls.RequestClientCert, v.max)
			client := &http.Client{Transport: PinnedMTLSTransport(s.pin, holding)}
			resp, err := client.Get(s.srv.URL + "/api/info")
			if err != nil {
				t.Fatalf("GET: %v", err)
			}
			resp.Body.Close()
			if s.requests.Load() != 1 || s.withCerts.Load() != 1 {
				t.Errorf("requests = %d, with a certificate = %d; want 1 and 1", s.requests.Load(), s.withCerts.Load())
			}
		})
	}

	t.Run("nothing to present: a server that asks gets no request", func(t *testing.T) {
		s := newCountedTLSServer(t, tls.RequestClientCert, 0)
		client := &http.Client{Transport: PinnedMTLSTransport(s.pin, nothing)}
		if _, err := client.Get(s.srv.URL + "/api/info"); !errors.Is(err, ErrClientCertificateNotPresented) {
			t.Fatalf("err = %v, want ErrClientCertificateNotPresented", err)
		}
		if got := s.requests.Load(); got != 0 {
			t.Errorf("the server saw %d request(s), want 0", got)
		}
	})

	t.Run("plain http is refused before any connection", func(t *testing.T) {
		var accepted atomic.Int32
		plain := httptest.NewUnstartedServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) {}))
		plain.Config.ConnState = func(_ net.Conn, s http.ConnState) {
			if s == http.StateNew {
				accepted.Add(1)
			}
		}
		plain.Start()
		t.Cleanup(plain.Close)
		client := &http.Client{Transport: PinnedMTLSTransport("sha256:00", holding)}
		if _, err := client.Get(plain.URL + "/api/info"); !errors.Is(err, errPlainHTTPForMTLS) {
			t.Fatalf("err = %v, want the plain-http refusal", err)
		}
		if got := accepted.Load(); got != 0 {
			t.Errorf("the plain listener accepted %d connection(s), want 0", got)
		}
	})

	t.Run("the open path is unaffected (control)", func(t *testing.T) {
		s := newCountedTLSServer(t, tls.NoClientCert, 0)
		client := &http.Client{Transport: PinnedTransport(s.pin, nil)}
		resp, err := client.Get(s.srv.URL + "/api/info")
		if err != nil {
			t.Fatalf("GET: %v", err)
		}
		resp.Body.Close()
		if got := s.requests.Load(); got != 1 {
			t.Errorf("the server saw %d request(s), want 1", got)
		}
	})

	t.Run("an empty pin is no transport", func(t *testing.T) {
		if rt := PinnedMTLSTransport("", holding); rt != nil {
			t.Errorf("PinnedMTLSTransport(\"\") = %T, want nil", rt)
		}
	})
}

// pinnedCertKey carries, in a request's context, the certificate a test pins
// to it (as clienttoken.WithPinned does in production).
type pinnedCertKey struct{}

// TestPinnedMTLSTransportKeysItsPoolOnTheCertificate: a connection carries
// only requests made with the certificate it presented (sol r2 finding 2).
// After the held certificate changes, a request goes out on a new connection
// that presents the new one, although the old connection is still idle in
// the pool; a request still pinned to the old certificate presents the old
// one; and a second request with the new certificate reuses its connection
// (the pool still pools). Negative control: the open path (PinnedTransport)
// reuses the first connection across the change.
func TestPinnedMTLSTransportKeysItsPoolOnTheCertificate(t *testing.T) {
	c0, c1 := testClientCert(t), testClientCert(t)
	var current atomic.Pointer[tls.Certificate]
	current.Store(c0)
	certs := func(ctx context.Context) *tls.Certificate {
		if pinned, ok := ctx.Value(pinnedCertKey{}).(*tls.Certificate); ok {
			return pinned
		}
		return current.Load()
	}

	var seen atomic.Value // the DER of the client certificate on the last request
	var conns atomic.Int32
	srv := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var der []byte
		if r.TLS != nil && len(r.TLS.PeerCertificates) > 0 {
			der = r.TLS.PeerCertificates[0].Raw
		}
		seen.Store(der)
	}))
	srv.TLS = &tls.Config{ClientAuth: tls.RequestClientCert}
	srv.Config.ConnState = func(_ net.Conn, s http.ConnState) {
		if s == http.StateNew {
			conns.Add(1)
		}
	}
	srv.Config.ErrorLog = log.New(io.Discard, "", 0)
	srv.StartTLS()
	t.Cleanup(srv.Close)
	pin := Fingerprint(srv.Certificate().Raw)

	get := func(t *testing.T, client *http.Client, ctx context.Context) []byte {
		t.Helper()
		req, err := http.NewRequestWithContext(ctx, http.MethodGet, srv.URL+"/api/info", nil)
		if err != nil {
			t.Fatal(err)
		}
		resp, err := client.Do(req)
		if err != nil {
			t.Fatalf("GET: %v", err)
		}
		_, _ = io.Copy(io.Discard, resp.Body)
		resp.Body.Close()
		return seen.Load().([]byte)
	}
	is := func(der []byte, c *tls.Certificate) bool { return string(der) == string(c.Certificate[0]) }

	t.Run("the mtls transport", func(t *testing.T) {
		current.Store(c0)
		client := &http.Client{Transport: PinnedMTLSTransport(pin, certs)}
		if !is(get(t, client, context.Background()), c0) {
			t.Fatal("the first request did not present the first certificate")
		}
		before := conns.Load()
		current.Store(c1) // the source renewed; the first connection is idle in the pool
		if !is(get(t, client, context.Background()), c1) {
			t.Error("after the change a request was carried by the connection the first certificate proved")
		}
		if got := conns.Load() - before; got != 1 {
			t.Errorf("connections opened after the change = %d, want 1", got)
		}
		if !is(get(t, client, context.WithValue(context.Background(), pinnedCertKey{}, c0)), c0) {
			t.Error("a request pinned to the first certificate presented another")
		}
		before = conns.Load()
		if !is(get(t, client, context.Background()), c1) {
			t.Error("the second request with the new certificate presented another")
		}
		if got := conns.Load() - before; got != 0 {
			t.Errorf("the second request with the new certificate opened %d connection(s), want 0 (reused)", got)
		}
	})

	t.Run("the open transport reuses across the change (control)", func(t *testing.T) {
		current.Store(c0)
		client := &http.Client{Transport: PinnedTransport(pin, certs)}
		_ = get(t, client, context.Background())
		before := conns.Load()
		current.Store(c1)
		if !is(get(t, client, context.Background()), c0) {
			t.Error("the plain pinned transport did not reuse the first connection: the test proves nothing")
		}
		if got := conns.Load() - before; got != 0 {
			t.Errorf("connections opened = %d, want 0", got)
		}
	})
}

// TestPinnedMTLSTransportDoesNotPresentAnExpiredCertificate (sol 2): a
// certificate whose leaf has expired by the time the handshake asks for it is
// not presented, though the source still returns it: the handshake shows the
// server nothing and the connection is closed before a request
// (ErrClientCertificateNotPresented), under TLS 1.3 and 1.2. Negative control:
// with the clock before its expiry, it is presented.
func TestPinnedMTLSTransportDoesNotPresentAnExpiredCertificate(t *testing.T) {
	cert := testClientCert(t)
	holding := func(context.Context) *tls.Certificate { return cert }
	for _, v := range []struct {
		name string
		max  uint16
	}{{"TLS 1.3", tls.VersionTLS13}, {"TLS 1.2", tls.VersionTLS12}} {
		for _, expired := range []bool{true, false} {
			t.Run(fmt.Sprintf("%s, expired at the handshake %v", v.name, expired), func(t *testing.T) {
				if expired {
					old := mtlsNow
					mtlsNow = func() time.Time { return time.Now().AddDate(200, 0, 0) }
					t.Cleanup(func() { mtlsNow = old })
				}
				s := newCountedTLSServer(t, tls.RequestClientCert, v.max)
				client := &http.Client{Transport: PinnedMTLSTransport(s.pin, holding)}
				resp, err := client.Get(s.srv.URL + "/api/info")
				if !expired {
					if err != nil {
						t.Fatalf("GET: %v", err)
					}
					resp.Body.Close()
					if s.withCerts.Load() != 1 {
						t.Errorf("requests with a certificate = %d, want 1", s.withCerts.Load())
					}
					return
				}
				if !errors.Is(err, ErrClientCertificateNotPresented) {
					t.Fatalf("err = %v, want ErrClientCertificateNotPresented", err)
				}
				if got := s.requests.Load(); got != 0 {
					t.Errorf("the server saw %d request(s), want 0", got)
				}
			})
		}
	}
}

// TestMTLSHandshakeHasADeadline (sol 3): a peer that accepts TCP and never
// answers TLS does not hold the handshake for ever, with a caller context
// that carries no deadline, on the transport and on MTLSHandshake used
// directly (the Connect tunnel's dial). Negative control: a caller deadline
// shorter than the handshake's is honoured first.
func TestMTLSHandshakeHasADeadline(t *testing.T) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	stop := make(chan struct{})
	go func() {
		for {
			conn, err := ln.Accept()
			if err != nil {
				return
			}
			go func() { <-stop; _ = conn.Close() }()
		}
	}()
	t.Cleanup(func() { _ = ln.Close(); close(stop) })
	old := mtlsHandshakeTimeout
	mtlsHandshakeTimeout = 300 * time.Millisecond
	t.Cleanup(func() { mtlsHandshakeTimeout = old })
	cert := testClientCert(t)
	holding := func(context.Context) *tls.Certificate { return cert }

	within := func(t *testing.T, limit time.Duration, f func() error) {
		t.Helper()
		done := make(chan error, 1)
		start := time.Now()
		go func() { done <- f() }()
		select {
		case err := <-done:
			if !errors.Is(err, context.DeadlineExceeded) {
				t.Errorf("err = %v, want a deadline", err)
			}
			if d := time.Since(start); d > limit {
				t.Errorf("took %v, want under %v", d, limit)
			}
		case <-time.After(10 * time.Second):
			t.Fatal("still blocked after 10s on a peer that stalls TLS")
		}
	}
	t.Run("the transport", func(t *testing.T) {
		client := &http.Client{Transport: PinnedMTLSTransport("sha256:00", holding)}
		within(t, 5*time.Second, func() error {
			_, err := client.Get("https://" + ln.Addr().String() + "/api/info")
			return err
		})
	})
	t.Run("MTLSHandshake", func(t *testing.T) {
		within(t, 5*time.Second, func() error {
			raw, err := net.Dial("tcp", ln.Addr().String())
			if err != nil {
				return err
			}
			_, err = MTLSHandshake(context.Background(), raw, PinnedClientConfig("sha256:00", holding), "127.0.0.1")
			return err
		})
	})
	t.Run("a shorter caller deadline (control)", func(t *testing.T) {
		mtlsHandshakeTimeout = 10 * time.Second
		t.Cleanup(func() { mtlsHandshakeTimeout = 300 * time.Millisecond })
		within(t, 250*time.Millisecond, func() error {
			raw, err := net.Dial("tcp", ln.Addr().String())
			if err != nil {
				return err
			}
			ctx, cancel := context.WithTimeout(context.Background(), 50*time.Millisecond)
			defer cancel()
			_, err = MTLSHandshake(ctx, raw, PinnedClientConfig("sha256:00", holding), "127.0.0.1")
			return err
		})
	})
}

// TestPinnedMTLSTransportSpeaksHTTP1 (neon r2 6): the CLI's transport speaks
// HTTP/1.1 even to a server that offers HTTP/2, so dropping idle connections
// after a refusal (APIClient.closeIdleConnections) also closes the one that
// carried the 401 once its body is done: HTTP/2 does not close a connection
// busy with a stream, nor remember to later. Negative control: the open path's
// transport with HTTP/2 forced does speak it to the same server.
func TestPinnedMTLSTransportSpeaksHTTP1(t *testing.T) {
	var proto atomic.Int32
	srv := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		proto.Store(int32(r.ProtoMajor))
	}))
	srv.EnableHTTP2 = true
	srv.TLS = &tls.Config{ClientAuth: tls.RequestClientCert}
	srv.Config.ErrorLog = log.New(io.Discard, "", 0)
	srv.StartTLS()
	t.Cleanup(srv.Close)
	pin := Fingerprint(srv.Certificate().Raw)
	cert := testClientCert(t)

	for _, tc := range []struct {
		name string
		rt   http.RoundTripper
		want int32
	}{
		{"the certificate transport", PinnedMTLSTransport(pin, func(context.Context) *tls.Certificate { return cert }), 1},
		{"HTTP/2 forced on the open path (control)", func() http.RoundTripper {
			tr := PinnedTransport(pin, nil).(*http.Transport)
			tr.ForceAttemptHTTP2 = true
			return tr
		}(), 2},
	} {
		t.Run(tc.name, func(t *testing.T) {
			resp, err := (&http.Client{Transport: tc.rt}).Get(srv.URL)
			if err != nil {
				t.Fatalf("GET: %v", err)
			}
			resp.Body.Close()
			if got := proto.Load(); got != tc.want {
				t.Errorf("the server saw HTTP/%d, want HTTP/%d", got, tc.want)
			}
		})
	}
}
