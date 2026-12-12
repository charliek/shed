package tunnels

import (
	"context"
	"crypto/tls"
	"encoding/json"
	"errors"
	"io"
	"log"
	"net"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/charliek/shed/internal/clienttoken"
	"github.com/charliek/shed/internal/config"
	"github.com/charliek/shed/internal/servertls"
)

// upgradeEchoHandler answers the Connect upgrade with 101, then echoes bytes
// over the hijacked connection. A request that carries an Authorization
// header fails the test: a client presents a certificate or nothing (plan 047).
func upgradeEchoHandler(t *testing.T) http.HandlerFunc {
	t.Helper()
	return func(w http.ResponseWriter, r *http.Request) {
		if auth := r.Header.Get("Authorization"); auth != "" {
			t.Errorf("the tunnel sent Authorization %q; a client sends no Authorization header", auth)
		}
		if r.Header.Get("Upgrade") != "shed-tcp" {
			http.Error(w, "not an upgrade", http.StatusBadRequest)
			return
		}
		hj, ok := w.(http.Hijacker)
		if !ok {
			http.Error(w, "no hijack", http.StatusInternalServerError)
			return
		}
		conn, _, err := hj.Hijack()
		if err != nil {
			return
		}
		defer conn.Close()
		_, _ = conn.Write([]byte("HTTP/1.1 101 Switching Protocols\r\nUpgrade: shed-tcp\r\nConnection: Upgrade\r\n\r\n"))
		buf := make([]byte, 256)
		n, _ := conn.Read(buf)
		_, _ = conn.Write(buf[:n]) // echo
	}
}

func addrOf(srv *httptest.Server) string {
	return strings.TrimPrefix(strings.TrimPrefix(srv.URL, "https://"), "http://")
}

func roundTrip(t *testing.T, conn io.ReadWriter) {
	t.Helper()
	if _, err := conn.Write([]byte("ping")); err != nil {
		t.Fatalf("write: %v", err)
	}
	got := make([]byte, 4)
	if _, err := io.ReadFull(conn, got); err != nil {
		t.Fatalf("read: %v", err)
	}
	if string(got) != "ping" {
		t.Errorf("echo = %q, want ping", got)
	}
}

// TestConnectClientDialTLSPinnedOpen: an open entry behind pinned TLS dials
// with no source and presents no certificate (plan 047 U3: the mode, not the
// transport, decides), even to a server that asks for one.
func TestConnectClientDialTLSPinnedOpen(t *testing.T) {
	var sawCert atomic.Bool
	srv := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.TLS != nil && len(r.TLS.PeerCertificates) > 0 {
			sawCert.Store(true)
		}
		upgradeEchoHandler(t)(w, r)
	}))
	srv.TLS = &tls.Config{ClientAuth: tls.RequestClientCert}
	srv.StartTLS()
	defer srv.Close()

	pin := servertls.Fingerprint(srv.Certificate().Raw)
	for name, src := range map[string]*clienttoken.Source{"no source": nil, "an open source": clienttoken.None()} {
		t.Run(name, func(t *testing.T) {
			client := NewConnectClient(ConnectTarget{Addr: addrOf(srv), TLSPin: pin}, src)
			conn, err := client.Dial(context.Background(), "myshed", 8080)
			if err != nil {
				t.Fatalf("Dial over pinned TLS: %v", err)
			}
			defer conn.Close()
			roundTrip(t, conn)
			if sawCert.Load() {
				t.Error("an open tunnel presented a client certificate")
			}
		})
	}
}

func TestConnectClientDialWrongPin(t *testing.T) {
	srv := httptest.NewTLSServer(upgradeEchoHandler(t))
	defer srv.Close()

	client := NewConnectClient(ConnectTarget{Addr: addrOf(srv), TLSPin: "sha256:" + strings.Repeat("00", 32)}, nil)
	if _, err := client.Dial(context.Background(), "myshed", 8080); err == nil {
		t.Error("a wrong pin must fail the TLS handshake")
	}
}

// TestConnectClientDialMissingCertificate: an mtls server refuses a tunnel
// that presents no certificate (the handshake fails, there is no 101).
func TestConnectClientDialMissingCertificate(t *testing.T) {
	srv, _, pin, _ := mtlsConnectServer(t, upgradeEchoHandler(t))

	client := NewConnectClient(ConnectTarget{Addr: addrOf(srv), TLSPin: pin}, nil)
	if _, err := client.Dial(context.Background(), "myshed", 8080); err == nil {
		t.Error("a missing certificate must be rejected by the connect route")
	}
}

func TestConnectClientDialPlain(t *testing.T) {
	// No pin, no source: an open server over plain TCP.
	srv := httptest.NewServer(upgradeEchoHandler(t))
	defer srv.Close()

	client := NewConnectClient(ConnectTarget{Addr: addrOf(srv)}, nil)
	conn, err := client.Dial(context.Background(), "myshed", 8080)
	if err != nil {
		t.Fatalf("Dial plain: %v", err)
	}
	defer conn.Close()
	roundTrip(t, conn)
}

// upgradeOnlyFor answers 401 to a request whose certificate is not the one
// with serial *want, and upgrades (echoing) one that is: the shed server's
// per-request check of the peer certificate.
func upgradeOnlyFor(t *testing.T, want *atomic.Value) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		if len(r.TLS.PeerCertificates) == 0 || r.TLS.PeerCertificates[0].SerialNumber.Text(16) != want.Load().(string) {
			w.WriteHeader(http.StatusUnauthorized)
			return
		}
		upgradeEchoHandler(t)(w, r)
	}
}

// TestConnectClientDialRefreshesOn401 proves a tunnel with a refreshing source
// survives a certificate the server stops accepting on a completed handshake:
// the first upgrade (stale certificate) 401s, the client re-mints once and
// re-dials, and the second upgrade (fresh certificate) reaches 101.
func TestConnectClientDialRefreshesOn401(t *testing.T) {
	var want atomic.Value
	want.Store("")
	srv, ca, pin, _ := mtlsConnectServer(t, upgradeOnlyFor(t, &want))
	stale, _ := issueTunnelCert(t, ca, "tunnel-key", 24*time.Hour)
	fresh, freshSerial := issueTunnelCert(t, ca, "tunnel-key", 24*time.Hour)
	want.Store(freshSerial)

	var mints int32
	src := clienttoken.New(clienttoken.MTLSCredential(stale, time.Now().Add(24*time.Hour)), func() (clienttoken.Credential, error) {
		atomic.AddInt32(&mints, 1)
		return clienttoken.MTLSCredential(fresh, time.Now().Add(24*time.Hour)), nil
	})
	client := NewConnectClient(ConnectTarget{Addr: addrOf(srv), TLSPin: pin}, src)

	conn, err := client.Dial(context.Background(), "myshed", 8080)
	if err != nil {
		t.Fatalf("Dial should succeed after 401 → refresh → re-dial: %v", err)
	}
	defer conn.Close()
	roundTrip(t, conn)
	if got := atomic.LoadInt32(&mints); got != 1 {
		t.Errorf("mints = %d, want 1 (one re-mint on the 401)", got)
	}
}

// TestConnectClientConcurrentDialsCoalesceRefresh drives the real tunnel-layer
// concurrency: N port tunnels share one ConnectClient/source, all 401 with the
// stale certificate at once, and must coalesce to a single re-mint. Run with
// -race.
func TestConnectClientConcurrentDialsCoalesceRefresh(t *testing.T) {
	var want atomic.Value
	want.Store("")
	srv, ca, pin, _ := mtlsConnectServer(t, upgradeOnlyFor(t, &want))
	stale, _ := issueTunnelCert(t, ca, "tunnel-key", 24*time.Hour)
	fresh, freshSerial := issueTunnelCert(t, ca, "tunnel-key", 24*time.Hour)
	want.Store(freshSerial)

	var mints int32
	src := clienttoken.New(clienttoken.MTLSCredential(stale, time.Now().Add(24*time.Hour)), func() (clienttoken.Credential, error) {
		atomic.AddInt32(&mints, 1)
		return clienttoken.MTLSCredential(fresh, time.Now().Add(24*time.Hour)), nil
	})
	client := NewConnectClient(ConnectTarget{Addr: addrOf(srv), TLSPin: pin}, src)

	const n = 12
	var wg sync.WaitGroup
	for i := 0; i < n; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			conn, err := client.Dial(context.Background(), "myshed", 8080)
			if err != nil {
				t.Errorf("concurrent Dial: %v", err)
				return
			}
			roundTrip(t, conn)
			_ = conn.Close()
		}()
	}
	wg.Wait()
	if got := atomic.LoadInt32(&mints); got != 1 {
		t.Errorf("mints = %d across %d concurrent dials, want 1 (coalesced)", got, n)
	}
}

// TestConnectClientSendsNoAuthorization: no path of the tunnel (Dial and
// Probe; plain, pinned open and pinned mtls) puts an Authorization header on
// the wire (plan 047: a client presents a certificate or nothing).
func TestConnectClientSendsNoAuthorization(t *testing.T) {
	record := func(seen *atomic.Value, next http.Handler) http.HandlerFunc {
		return func(w http.ResponseWriter, r *http.Request) {
			if a := r.Header.Get("Authorization"); a != "" {
				seen.Store(a)
			}
			next.ServeHTTP(w, r)
		}
	}
	probeOrUpgrade := func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Upgrade") == "" {
			probeStatusHandler(t, http.StatusBadRequest)(w, r)
			return
		}
		upgradeEchoHandler(t)(w, r)
	}

	var seen atomic.Value
	seen.Store("")
	plain := httptest.NewServer(record(&seen, http.HandlerFunc(probeOrUpgrade)))
	defer plain.Close()
	pinnedOpen := httptest.NewTLSServer(record(&seen, http.HandlerFunc(probeOrUpgrade)))
	defer pinnedOpen.Close()
	mtls, ca, mtlsPin, _ := mtlsConnectServer(t, record(&seen, http.HandlerFunc(probeOrUpgrade)))
	cert, _ := issueTunnelCert(t, ca, "tunnel-key", 24*time.Hour)

	clients := map[string]*ConnectClient{
		"plain, open":  NewConnectClient(ConnectTarget{Addr: addrOf(plain)}, clienttoken.None()),
		"pinned, open": NewConnectClient(ConnectTarget{Addr: addrOf(pinnedOpen), TLSPin: servertls.Fingerprint(pinnedOpen.Certificate().Raw)}, nil),
		"pinned, mtls": NewConnectClient(ConnectTarget{Addr: addrOf(mtls), TLSPin: mtlsPin},
			clienttoken.New(clienttoken.MTLSCredential(cert, time.Now().Add(24*time.Hour)), nil)),
	}
	for name, client := range clients {
		t.Run(name, func(t *testing.T) {
			ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
			defer cancel()
			if err := client.Probe(ctx, "myshed"); err != nil {
				t.Fatalf("Probe: %v", err)
			}
			conn, err := client.Dial(ctx, "myshed", 8080)
			if err != nil {
				t.Fatalf("Dial: %v", err)
			}
			roundTrip(t, conn)
			_ = conn.Close()
			if a := seen.Load().(string); a != "" {
				t.Errorf("the server saw Authorization %q", a)
			}
		})
	}
}

// TestCertificateSourceOnAnUnpinnedTargetNeverDials (plan 047 U1): a tunnel
// whose source must present a certificate is never dialled over a target with
// no TLS pin, by Dial or by Probe: the certificate is presented only over
// pinned TLS, and an mtls tunnel never sends a request without one. The
// server accepts no connection and nothing is minted. The negative control is
// an open source on the same target, which reaches the server.
func TestCertificateSourceOnAnUnpinnedTargetNeverDials(t *testing.T) {
	dir := t.TempDir()
	ca, err := servertls.LoadOrGenerateCA(filepath.Join(dir, "ca.pem"), filepath.Join(dir, "ca.key"))
	if err != nil {
		t.Fatal(err)
	}
	cert, _ := issueTunnelCert(t, ca, "tunnel-key", 24*time.Hour)

	var accepted atomic.Int32
	srv := httptest.NewUnstartedServer(probeStatusHandler(t, http.StatusBadRequest))
	srv.Listener = acceptCounting{Listener: srv.Listener, n: &accepted}
	srv.Config.ErrorLog = log.New(io.Discard, "", 0)
	srv.Start()
	defer srv.Close()

	// The held certificate is near its expiry, so a Ready run before the pin
	// check would mint: "nothing is minted" below is not vacuous.
	var mints atomic.Int32
	src := clienttoken.New(clienttoken.MTLSCredential(cert, time.Now().Add(time.Minute)), func() (clienttoken.Credential, error) {
		mints.Add(1)
		return clienttoken.MTLSCredential(cert, time.Now().Add(24*time.Hour)), nil
	})
	client := NewConnectClient(ConnectTarget{Addr: addrOf(srv)}, src)
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	if err := client.Probe(ctx, "myshed"); !errors.Is(err, errCertificateUnpinned) {
		t.Errorf("Probe = %v, want errCertificateUnpinned", err)
	}
	if _, err := client.Dial(ctx, "myshed", 8080); !errors.Is(err, errCertificateUnpinned) {
		t.Errorf("Dial = %v, want errCertificateUnpinned", err)
	}
	if n := accepted.Load(); n != 0 || mints.Load() != 0 {
		t.Fatalf("the server accepted %d connection(s), %d mint(s); want none", n, mints.Load())
	}

	if err := NewConnectClient(ConnectTarget{Addr: addrOf(srv)}, clienttoken.None()).Probe(ctx, "myshed"); err != nil || accepted.Load() != 1 {
		t.Fatalf("the negative control (an open source) = %v, %d connection(s): the test proves nothing", err, accepted.Load())
	}
}

// TestCertificateSourceWithFailedMintNeverDials (U1): a certificate source
// holding nothing, whose mint fails, on a pinned target: Probe and Dial
// return the mint's error and the server accepts no connection (a request
// without a certificate). The negative control is a source that holds a
// certificate, which reaches the server.
func TestCertificateSourceWithFailedMintNeverDials(t *testing.T) {
	dir := t.TempDir()
	ca, err := servertls.LoadOrGenerateCA(filepath.Join(dir, "ca.pem"), filepath.Join(dir, "ca.key"))
	if err != nil {
		t.Fatal(err)
	}
	var accepted atomic.Int32
	srv := httptest.NewUnstartedServer(probeStatusHandler(t, http.StatusBadRequest))
	srv.Listener = acceptCounting{Listener: srv.Listener, n: &accepted}
	srv.Config.ErrorLog = log.New(io.Discard, "", 0)
	srv.StartTLS()
	defer srv.Close()
	target := ConnectTarget{Addr: addrOf(srv), TLSPin: servertls.Fingerprint(srv.Certificate().Raw)}

	mintErr := errors.New("ssh exited 255: Connection refused")
	var mints atomic.Int32
	src := clienttoken.New(clienttoken.Credential{Mode: clienttoken.ModeMTLS}, func() (clienttoken.Credential, error) {
		mints.Add(1)
		return clienttoken.Credential{}, mintErr
	})
	client := NewConnectClient(target, src)
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	if err := client.Probe(ctx, "myshed"); !errors.Is(err, mintErr) {
		t.Errorf("Probe = %v, want the mint's error", err)
	}
	if _, err := client.Dial(ctx, "myshed", 8080); !errors.Is(err, mintErr) {
		t.Errorf("Dial = %v, want the mint's error", err)
	}
	if mints.Load() == 0 {
		t.Fatal("no mint ran: the test proves nothing")
	}
	if n := accepted.Load(); n != 0 {
		t.Fatalf("the server accepted %d connection(s), want 0", n)
	}

	cert, _ := issueTunnelCert(t, ca, "tunnel-key", 24*time.Hour)
	held := clienttoken.New(clienttoken.MTLSCredential(cert, time.Now().Add(24*time.Hour)), nil)
	_ = NewConnectClient(target, held).Probe(ctx, "myshed")
	if accepted.Load() == 0 {
		t.Fatal("the negative control (a held certificate) reached nothing: the test proves nothing")
	}
}

// probeStatusHandler asserts the probe targets the exact connect/0 route and
// returns status, with no Authorization header. A 400 is written as the shed
// INVALID_PORT error envelope, mirroring handleConnect, so the probe's
// error-code check treats it as "authenticated".
func probeStatusHandler(t *testing.T, status int) http.HandlerFunc {
	t.Helper()
	return func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodGet || r.URL.Path != "/api/sheds/myshed/connect/0" {
			t.Errorf("probe hit %s %s, want GET /api/sheds/myshed/connect/0", r.Method, r.URL.Path)
		}
		if auth := r.Header.Get("Authorization"); auth != "" {
			t.Errorf("the probe sent Authorization %q; a client sends no Authorization header", auth)
		}
		if status == http.StatusBadRequest {
			w.Header().Set("Content-Type", "application/json")
			w.WriteHeader(status)
			_ = json.NewEncoder(w).Encode(config.APIError{Error: config.APIErrorDetail{Code: "INVALID_PORT", Message: "port must be 1-65535"}})
			return
		}
		http.Error(w, "probe", status)
	}
}

func TestConnectProbeStatusHandling(t *testing.T) {
	tests := []struct {
		name    string
		status  int
		wantErr string
	}{
		{"400 INVALID_PORT means authenticated", http.StatusBadRequest, ""},
		{"401 credential missing/invalid", http.StatusUnauthorized, "rejected the tunnel credential (401)"},
		{"403 not accepted / old server", http.StatusForbidden, "not accepted on the Connect route (403)"},
		{"unexpected 500", http.StatusInternalServerError, "500"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			srv := httptest.NewTLSServer(probeStatusHandler(t, tt.status))
			defer srv.Close()
			pin := servertls.Fingerprint(srv.Certificate().Raw)
			client := NewConnectClient(ConnectTarget{Addr: addrOf(srv), TLSPin: pin}, nil)
			ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
			defer cancel()
			err := client.Probe(ctx, "myshed")
			if tt.wantErr == "" {
				if err != nil {
					t.Errorf("status %d: want nil, got %v", tt.status, err)
				}
				return
			}
			if err == nil || !strings.Contains(err.Error(), tt.wantErr) {
				t.Errorf("status %d: err = %v, want one containing %q", tt.status, err, tt.wantErr)
			}
			if err != nil && strings.Contains(strings.ToLower(err.Error()), "token") {
				t.Errorf("status %d: the message still speaks of a token: %v", tt.status, err)
			}
		})
	}
}

// TestConnectProbeGeneric400 proves a 400 that is NOT the shed INVALID_PORT
// envelope (e.g. from a proxy or wrong service) fails the probe rather than
// false-passing as "authenticated".
func TestConnectProbeGeneric400(t *testing.T) {
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Error(w, "bad request from some middlebox", http.StatusBadRequest) // plain text, no shed envelope
	}))
	defer srv.Close()
	pin := servertls.Fingerprint(srv.Certificate().Raw)
	client := NewConnectClient(ConnectTarget{Addr: addrOf(srv), TLSPin: pin}, nil)
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	if err := client.Probe(ctx, "myshed"); err == nil {
		t.Error("a generic 400 (not INVALID_PORT) must fail the probe, not pass")
	}
}

// TestConnectProbeCertificate proves the probe presents the source's
// certificate on the connect/0 route: with it the server 400s (pass); without
// one the mtls handshake fails.
func TestConnectProbeCertificate(t *testing.T) {
	srv, ca, pin, _ := mtlsConnectServer(t, probeStatusHandler(t, http.StatusBadRequest))
	cert, _ := issueTunnelCert(t, ca, "tunnel-key", 24*time.Hour)
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()

	src := clienttoken.New(clienttoken.MTLSCredential(cert, time.Now().Add(24*time.Hour)), nil)
	if err := NewConnectClient(ConnectTarget{Addr: addrOf(srv), TLSPin: pin}, src).Probe(ctx, "myshed"); err != nil {
		t.Errorf("probe with a certificate: %v", err)
	}
	if err := NewConnectClient(ConnectTarget{Addr: addrOf(srv), TLSPin: pin}, nil).Probe(ctx, "myshed"); err == nil {
		t.Error("probe without a certificate must fail")
	}
}

// TestConnectProbePlain: open mode (no pin, no source) — connect/0 400s → pass.
func TestConnectProbePlain(t *testing.T) {
	srv := httptest.NewServer(probeStatusHandler(t, http.StatusBadRequest))
	defer srv.Close()
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	if err := NewConnectClient(ConnectTarget{Addr: addrOf(srv)}, nil).Probe(ctx, "myshed"); err != nil {
		t.Errorf("plain probe: %v", err)
	}
}

// TestConnectProbeFollowsNoRedirect: a pinned endpoint that answers the probe
// with a 302 to a plain-http listener. The probe fails on the 302, and the
// plain listener sees no request. Negative control: a probe client that
// follows redirects reaches the plain listener, which answers as the Connect
// route does (the probe passes).
func TestConnectProbeFollowsNoRedirect(t *testing.T) {
	var plainSeen atomic.Int32
	plain := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		plainSeen.Add(1)
		probeStatusHandler(t, http.StatusBadRequest)(w, r)
	}))
	defer plain.Close()
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, plain.URL+r.URL.Path, http.StatusFound)
	}))
	defer srv.Close()
	pin := servertls.Fingerprint(srv.Certificate().Raw)
	client := NewConnectClient(ConnectTarget{Addr: addrOf(srv), TLSPin: pin}, nil)
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	err := client.Probe(ctx, "myshed")
	if err == nil || !strings.Contains(err.Error(), "302") {
		t.Errorf("err = %v, want the probe to fail on the 302", err)
	}
	if n := plainSeen.Load(); n != 0 {
		t.Errorf("the plain-http listener saw %d request(s), want none", n)
	}
}

func TestConnectProbeWrongPin(t *testing.T) {
	srv := httptest.NewTLSServer(probeStatusHandler(t, http.StatusBadRequest))
	defer srv.Close()
	client := NewConnectClient(ConnectTarget{Addr: addrOf(srv), TLSPin: "sha256:" + strings.Repeat("00", 32)}, nil)
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	if err := client.Probe(ctx, "myshed"); err == nil {
		t.Error("probe must fail the TLS handshake on a wrong pin")
	}
}

func TestConnectProbeUnreachable(t *testing.T) {
	srv := httptest.NewServer(probeStatusHandler(t, http.StatusBadRequest))
	addr := addrOf(srv)
	srv.Close() // nothing listening now
	client := NewConnectClient(ConnectTarget{Addr: addr}, nil)
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	if err := client.Probe(ctx, "myshed"); err == nil {
		t.Error("probe must fail when the server is unreachable")
	}
}

func TestConnectProbeContextDeadline(t *testing.T) {
	block := make(chan struct{})
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		<-block // stall until the test unblocks us
	}))
	defer srv.Close()
	defer close(block) // LIFO: runs before srv.Close() so the handler returns and Close() doesn't hang

	pin := servertls.Fingerprint(srv.Certificate().Raw)
	client := NewConnectClient(ConnectTarget{Addr: addrOf(srv), TLSPin: pin}, nil)
	ctx, cancel := context.WithTimeout(context.Background(), 100*time.Millisecond)
	defer cancel()
	if err := client.Probe(ctx, "myshed"); err == nil {
		t.Error("probe must fail when the server stalls past the context deadline")
	}
}

// TestCertificateSourceSendsNothingToATargetThatDoesNotAsk: holding a
// certificate is not presenting it (sol 2). A pinned target that does not ask
// for a client certificate completes the handshake and gets no request: the
// probe and the tunnel's upgrade request both fail locally with
// servertls.ErrClientCertificateNotPresented. Negative control: an open
// entry's source is not held to it, and its probe reaches the target.
func TestCertificateSourceSendsNothingToATargetThatDoesNotAsk(t *testing.T) {
	dir := t.TempDir()
	ca, err := servertls.LoadOrGenerateCA(filepath.Join(dir, "ca.pem"), filepath.Join(dir, "ca.key"))
	if err != nil {
		t.Fatal(err)
	}
	cert, _ := issueTunnelCert(t, ca, "tunnel-key", 24*time.Hour)

	var requests atomic.Int32
	probe := probeStatusHandler(t, http.StatusBadRequest)
	srv := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		requests.Add(1)
		probe(w, r)
	}))
	srv.Config.ErrorLog = log.New(io.Discard, "", 0)
	srv.StartTLS() // its TLS config asks for no client certificate
	defer srv.Close()
	target := ConnectTarget{Addr: addrOf(srv), TLSPin: servertls.Fingerprint(srv.Certificate().Raw)}

	src := clienttoken.New(clienttoken.MTLSCredential(cert, time.Now().Add(24*time.Hour)), nil)
	client := NewConnectClient(target, src)
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	if err := client.Probe(ctx, "myshed"); !errors.Is(err, servertls.ErrClientCertificateNotPresented) {
		t.Errorf("Probe = %v, want ErrClientCertificateNotPresented", err)
	}
	if _, err := client.Dial(ctx, "myshed", 8080); !errors.Is(err, servertls.ErrClientCertificateNotPresented) {
		t.Errorf("Dial = %v, want ErrClientCertificateNotPresented", err)
	}
	if n := requests.Load(); n != 0 {
		t.Fatalf("the target saw %d request(s), want 0", n)
	}

	if err := NewConnectClient(target, clienttoken.None()).Probe(ctx, "myshed"); err != nil {
		t.Fatalf("the open probe (control): %v", err)
	}
	if requests.Load() == 0 {
		t.Fatal("the negative control (an open source) reached nothing: the test proves nothing")
	}
}

// TestRejectedCertificateWithFailedMintIsNotPresentedAgain: the Connect
// client's rejection path records a Reject (sol 3, neon 3). The server turns
// the certificate away (a 401 to the probe), the reactive renewal fails, and
// the next probe and dial fail in Ready with no request sent. Negative
// control: the same failing renewal against a server that accepts the
// certificate (the probe's 400, "authenticated") sends both probes.
func TestRejectedCertificateWithFailedMintIsNotPresentedAgain(t *testing.T) {
	dir := t.TempDir()
	ca, err := servertls.LoadOrGenerateCA(filepath.Join(dir, "ca.pem"), filepath.Join(dir, "ca.key"))
	if err != nil {
		t.Fatal(err)
	}
	cert, _ := issueTunnelCert(t, ca, "tunnel-key", 24*time.Hour)
	for _, tc := range []struct {
		name     string
		status   int
		rejected bool
	}{
		{"a rejected certificate", http.StatusUnauthorized, true},
		{"an accepted certificate (control)", http.StatusBadRequest, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var requests atomic.Int32
			answer := probeStatusHandler(t, tc.status)
			srv := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				requests.Add(1)
				answer(w, r)
			}))
			srv.TLS = &tls.Config{ClientAuth: tls.RequestClientCert}
			srv.Config.ErrorLog = log.New(io.Discard, "", 0)
			srv.StartTLS()
			defer srv.Close()
			target := ConnectTarget{Addr: addrOf(srv), TLSPin: servertls.Fingerprint(srv.Certificate().Raw)}

			mintErr := errors.New("ssh exited 255: operation timed out")
			src := clienttoken.New(clienttoken.MTLSCredential(cert, time.Now().Add(24*time.Hour)),
				func() (clienttoken.Credential, error) { return clienttoken.Credential{}, mintErr })
			client := NewConnectClient(target, src)
			ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
			defer cancel()

			first := client.Probe(ctx, "myshed")
			afterFirst := requests.Load()
			second := client.Probe(ctx, "myshed")
			if !tc.rejected {
				if first != nil || second != nil {
					t.Fatalf("Probe = %v, %v; want both authenticated", first, second)
				}
				if requests.Load() == afterFirst {
					t.Fatal("the second probe reached nothing: the test proves nothing")
				}
				return
			}
			if first == nil {
				t.Fatal("the first probe succeeded with a rejected certificate")
			}
			_, dialErr := client.Dial(ctx, "myshed", 8080)
			if !errors.Is(second, mintErr) || !errors.Is(dialErr, mintErr) {
				t.Errorf("after the rejection: Probe = %v, Dial = %v; want the renewal's error", second, dialErr)
			}
			if n := requests.Load() - afterFirst; n != 0 {
				t.Errorf("%d request(s) after the rejection, want 0 (the rejected certificate presented again)", n)
			}
		})
	}

	// The same through the tunnel's own dial: the upgrade request is turned
	// away (a 401), the renewal fails, and the next dial sends nothing.
	t.Run("a rejected certificate, through the dial", func(t *testing.T) {
		var requests atomic.Int32
		srv := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
			requests.Add(1)
			w.WriteHeader(http.StatusUnauthorized)
		}))
		srv.TLS = &tls.Config{ClientAuth: tls.RequestClientCert}
		srv.Config.ErrorLog = log.New(io.Discard, "", 0)
		srv.StartTLS()
		defer srv.Close()
		target := ConnectTarget{Addr: addrOf(srv), TLSPin: servertls.Fingerprint(srv.Certificate().Raw)}
		mintErr := errors.New("ssh exited 255: operation timed out")
		client := NewConnectClient(target, clienttoken.New(clienttoken.MTLSCredential(cert, time.Now().Add(24*time.Hour)),
			func() (clienttoken.Credential, error) { return clienttoken.Credential{}, mintErr }))
		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		if _, err := client.Dial(ctx, "myshed", 8080); err == nil {
			t.Fatal("the first dial succeeded with a rejected certificate")
		}
		afterFirst := requests.Load()
		if _, err := client.Dial(ctx, "myshed", 8080); !errors.Is(err, mintErr) {
			t.Errorf("the second Dial = %v, want the renewal's error", err)
		}
		if n := requests.Load() - afterFirst; n != 0 {
			t.Errorf("%d request(s) after the rejection, want 0 (the rejected certificate presented again)", n)
		}
	})
}

// TestConnectRetryNeverPresentsAnExpiredRenewal: the probe's and the dial's
// retries after a rejection pass the same check as the first attempt (sol r2
// finding 1). The server answers the certificate held with a 401; the renewal
// returns a certificate already expired by this client's clock; no retry is
// sent. Negative control: a renewal that returns a valid certificate is
// retried and answered.
func TestConnectRetryNeverPresentsAnExpiredRenewal(t *testing.T) {
	dir := t.TempDir()
	ca, err := servertls.LoadOrGenerateCA(filepath.Join(dir, "ca.pem"), filepath.Join(dir, "ca.key"))
	if err != nil {
		t.Fatal(err)
	}
	for _, expired := range []bool{true, false} {
		name := "the renewal returns an expired leaf"
		if !expired {
			name = "the renewal returns a valid leaf (control)"
		}
		t.Run(name, func(t *testing.T) {
			held, heldSerial := issueTunnelCert(t, ca, "tunnel-key", 24*time.Hour)
			ttl := 24 * time.Hour
			if expired {
				ttl = time.Nanosecond
			}
			renewed, _ := issueTunnelCert(t, ca, "tunnel-key", ttl)

			var requests atomic.Int32
			answer := probeStatusHandler(t, http.StatusBadRequest)
			srv := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				requests.Add(1)
				if len(r.TLS.PeerCertificates) > 0 && r.TLS.PeerCertificates[0].SerialNumber.Text(16) == heldSerial {
					w.WriteHeader(http.StatusUnauthorized)
					return
				}
				answer(w, r)
			}))
			srv.TLS = &tls.Config{ClientAuth: tls.RequestClientCert} // it reads no dates: the client must
			srv.Config.ErrorLog = log.New(io.Discard, "", 0)
			srv.StartTLS()
			defer srv.Close()
			target := ConnectTarget{Addr: addrOf(srv), TLSPin: servertls.Fingerprint(srv.Certificate().Raw)}
			newClient := func() *ConnectClient {
				return NewConnectClient(target, clienttoken.New(clienttoken.MTLSCredential(held, time.Now().Add(24*time.Hour)),
					func() (clienttoken.Credential, error) {
						return clienttoken.MTLSCredential(renewed, time.Now().Add(24*time.Hour)), nil
					}))
			}
			ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
			defer cancel()

			probeErr := newClient().Probe(ctx, "myshed")
			afterProbe := requests.Load()
			if !expired {
				if probeErr != nil {
					t.Fatalf("Probe = %v, want the retry answered", probeErr)
				}
				if afterProbe != 2 {
					t.Errorf("the server saw %d probe(s), want 2", afterProbe)
				}
				return
			}
			if !errors.Is(probeErr, clienttoken.ErrCertificateExpired) {
				t.Errorf("Probe = %v, want ErrCertificateExpired", probeErr)
			}
			if afterProbe != 1 {
				t.Errorf("the server saw %d probe(s), want 1 (the retry must not be sent)", afterProbe)
			}
			if _, err := newClient().Dial(ctx, "myshed", 8080); !errors.Is(err, clienttoken.ErrCertificateExpired) {
				t.Errorf("Dial = %v, want ErrCertificateExpired", err)
			}
			if got := requests.Load() - afterProbe; got != 1 {
				t.Errorf("the dial sent %d request(s), want 1 (the retry must not be sent)", got)
			}
		})
	}
}

// TestRefusedRetryCertificateIsNotPresentedAgain: the retry's certificate,
// turned away too, is rejected in its turn (neon PR 3 finding 3). The server
// refuses A (held) and B (the re-mint's) with a 401; Probe and Dial make no
// third attempt, and the next one does not present B: it sends nothing when
// the next renewal fails, and presents only C when it returns C. Negative
// control (before the fix): the next attempt presented B again.
func TestRefusedRetryCertificateIsNotPresentedAgain(t *testing.T) {
	dir := t.TempDir()
	ca, err := servertls.LoadOrGenerateCA(filepath.Join(dir, "ca.pem"), filepath.Join(dir, "ca.key"))
	if err != nil {
		t.Fatal(err)
	}
	for _, path := range []string{"probe", "dial"} {
		for _, nextFails := range []bool{true, false} {
			name := path + ": the next renewal fails"
			if !nextFails {
				name = path + ": the next renewal returns C"
			}
			t.Run(name, func(t *testing.T) {
				a, serialA := issueTunnelCert(t, ca, "tunnel-key", 24*time.Hour)
				b, serialB := issueTunnelCert(t, ca, "tunnel-key", 24*time.Hour)
				c, serialC := issueTunnelCert(t, ca, "tunnel-key", 24*time.Hour)
				var mu sync.Mutex
				var seen []string
				accepted := probeStatusHandler(t, http.StatusBadRequest)
				srv := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
					serial := ""
					if len(r.TLS.PeerCertificates) > 0 {
						serial = r.TLS.PeerCertificates[0].SerialNumber.Text(16)
					}
					mu.Lock()
					seen = append(seen, serial)
					mu.Unlock()
					if serial == serialA || serial == serialB {
						w.WriteHeader(http.StatusUnauthorized)
						return
					}
					if path == "probe" {
						accepted(w, r)
						return
					}
					w.WriteHeader(http.StatusBadRequest) // C reached the server: enough for this test
				}))
				srv.TLS = &tls.Config{ClientAuth: tls.RequestClientCert}
				srv.Config.ErrorLog = log.New(io.Discard, "", 0)
				srv.StartTLS()
				defer srv.Close()
				target := ConnectTarget{Addr: addrOf(srv), TLSPin: servertls.Fingerprint(srv.Certificate().Raw)}

				mintErr := errors.New("ssh exited 255: operation timed out")
				var mints atomic.Int32
				src := clienttoken.New(clienttoken.MTLSCredential(a, time.Now().Add(24*time.Hour)),
					func() (clienttoken.Credential, error) {
						if mints.Add(1) == 1 {
							return clienttoken.MTLSCredential(b, time.Now().Add(24*time.Hour)), nil
						}
						if nextFails {
							return clienttoken.Credential{}, mintErr
						}
						return clienttoken.MTLSCredential(c, time.Now().Add(24*time.Hour)), nil
					})
				client := NewConnectClient(target, src)
				ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
				defer cancel()
				attempt := func() error {
					if path == "probe" {
						return client.Probe(ctx, "myshed")
					}
					conn, err := client.Dial(ctx, "myshed", 8080)
					if conn != nil {
						conn.Close()
					}
					return err
				}

				if err := attempt(); err == nil {
					t.Fatal("the first attempt succeeded with A and B both refused")
				}
				mu.Lock()
				first := slices.Clone(seen)
				mu.Unlock()
				if want := []string{serialA, serialB}; !slices.Equal(first, want) {
					t.Fatalf("the first attempt presented %v, want A then B %v", first, want)
				}
				second := attempt()
				mu.Lock()
				next := slices.Clone(seen[len(first):])
				mu.Unlock()
				if nextFails {
					if !errors.Is(second, mintErr) {
						t.Errorf("the next attempt = %v, want the renewal's error", second)
					}
					if len(next) != 0 {
						t.Errorf("the next attempt presented %v, want nothing (B presented again)", next)
					}
					return
				}
				if want := []string{serialC}; !slices.Equal(next, want) {
					t.Errorf("the next attempt presented %v, want only C %v (B presented again)", next, want)
				}
			})
		}
	}
}

// TestAlertBeforePresentationRefusesNothing: a certificate-shaped TLS alert
// that arrives before the client certificate was presented (here, as the
// answer to the ClientHello) refuses no certificate (neon PR 3 finding 3, the
// sdk's unpresentedError rule): Probe and Dial fail with the alert, nothing is
// re-minted, and the certificate held stays in use. Negative control: the same
// alert's inner error is an auth failure, and before the fix it was
// classified as one, which rejected the held certificate and re-minted.
func TestAlertBeforePresentationRefusesNothing(t *testing.T) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	go func() {
		for {
			conn, err := ln.Accept()
			if err != nil {
				return
			}
			go func() {
				defer conn.Close()
				buf := make([]byte, 4096)
				_, _ = conn.Read(buf) // the ClientHello
				// A fatal alert, bad_certificate (42), before any certificate
				// was asked for.
				_, _ = conn.Write([]byte{0x15, 0x03, 0x03, 0x00, 0x02, 0x02, 42})
			}()
		}
	}()
	dir := t.TempDir()
	ca, err := servertls.LoadOrGenerateCA(filepath.Join(dir, "ca.pem"), filepath.Join(dir, "ca.key"))
	if err != nil {
		t.Fatal(err)
	}
	cert, _ := issueTunnelCert(t, ca, "tunnel-key", 24*time.Hour)
	target := ConnectTarget{Addr: ln.Addr().String(), TLSPin: strings.Repeat("ab", 32)}
	for _, path := range []string{"probe", "dial"} {
		t.Run(path, func(t *testing.T) {
			var mints atomic.Int32
			src := clienttoken.New(clienttoken.MTLSCredential(cert, time.Now().Add(24*time.Hour)),
				func() (clienttoken.Credential, error) {
					mints.Add(1)
					return clienttoken.Credential{}, errors.New("no mint expected")
				})
			client := NewConnectClient(target, src)
			ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
			defer cancel()
			var got error
			if path == "probe" {
				got = client.Probe(ctx, "myshed")
			} else {
				conn, err := client.Dial(ctx, "myshed", 8080)
				if conn != nil {
					conn.Close()
				}
				got = err
			}
			if got == nil || !strings.Contains(got.Error(), "bad certificate") {
				t.Fatalf("%s = %v, want the alert", path, got)
			}
			if n := mints.Load(); n != 0 {
				t.Errorf("%d re-mint(s), want 0: an alert before presentation was taken as a refusal", n)
			}
			if _, _, err := src.Ready(); err != nil {
				t.Errorf("the held certificate is no longer usable: %v", err)
			}
		})
	}
}

// TestRejectedCertificateIsNotPresentedDuringItsRenewal: a rejection is
// recorded before its renewal runs (sol PR 3 finding 1). Probe A presents
// certificate A and gets a 401; its renewal blocks; probe B starts while it
// runs. B never presents A: it waits for the renewal and presents its
// certificate. The server counts its handshakes by leaf. The renewal is held
// on a channel and released only once B is waiting on it (the shared-mint
// hook fires for B), or B has finished without waiting. Negative control:
// before the fix Reject marked A only after a failed renewal, so B's Ready
// vouched for A and B presented it a second time (B reaches the renewal only
// through its own Reject, after the server refused A).
func TestRejectedCertificateIsNotPresentedDuringItsRenewal(t *testing.T) {
	dir := t.TempDir()
	ca, err := servertls.LoadOrGenerateCA(filepath.Join(dir, "ca.pem"), filepath.Join(dir, "ca.key"))
	if err != nil {
		t.Fatal(err)
	}
	a, serialA := issueTunnelCert(t, ca, "tunnel-key", 24*time.Hour)
	renewed, serialRenewed := issueTunnelCert(t, ca, "tunnel-key", 24*time.Hour)

	var mu sync.Mutex
	handshakes := map[string]int{}
	accepted := probeStatusHandler(t, http.StatusBadRequest)
	srv := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if len(r.TLS.PeerCertificates) > 0 && r.TLS.PeerCertificates[0].SerialNumber.Text(16) == serialA {
			w.WriteHeader(http.StatusUnauthorized)
			return
		}
		accepted(w, r)
	}))
	srv.TLS = &tls.Config{
		ClientAuth: tls.RequestClientCert,
		VerifyConnection: func(cs tls.ConnectionState) error {
			if len(cs.PeerCertificates) > 0 {
				mu.Lock()
				handshakes[cs.PeerCertificates[0].SerialNumber.Text(16)]++
				mu.Unlock()
			}
			return nil
		},
	}
	srv.Config.ErrorLog = log.New(io.Discard, "", 0)
	srv.StartTLS()
	defer srv.Close()
	target := ConnectTarget{Addr: addrOf(srv), TLSPin: servertls.Fingerprint(srv.Certificate().Raw)}

	minting := make(chan struct{})
	release := make(chan struct{})
	var releaseOnce sync.Once
	releaseRenewal := func() { releaseOnce.Do(func() { close(release) }) }
	defer releaseRenewal()
	// Each caller about to start or join the renewal signals here: A's
	// Reject first (before its renewal runs), then B.
	joining := make(chan struct{}, 8)
	t.Cleanup(clienttoken.SetBeforeSharedMintForTest(func() {
		select {
		case joining <- struct{}{}:
		default:
		}
	}))
	var mints atomic.Int32
	src := clienttoken.New(clienttoken.MTLSCredential(a, time.Now().Add(24*time.Hour)),
		func() (clienttoken.Credential, error) {
			if mints.Add(1) == 1 {
				close(minting)
			}
			<-release
			return clienttoken.MTLSCredential(renewed, time.Now().Add(24*time.Hour)), nil
		})
	client := NewConnectClient(target, src)
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()

	errA := make(chan error, 1)
	go func() { errA <- client.Probe(ctx, "myshed") }()
	select {
	case <-minting:
	case err := <-errA:
		t.Fatalf("probe A ended before its renewal ran: %v", err)
	}
	<-joining // A's, recorded before its renewal ran
	errB := make(chan error, 1)
	go func() { errB <- client.Probe(ctx, "myshed") }()
	// The renewal is released only once B is waiting on it, or B has ended
	// without waiting; never on a timer.
	var gotB error
	doneB := false
	select {
	case <-joining:
	case gotB = <-errB:
		doneB = true
	case <-ctx.Done():
		t.Fatal("probe B neither joined the renewal nor ended")
	}
	releaseRenewal()
	if !doneB {
		gotB = <-errB
	}
	if err := <-errA; err != nil {
		t.Errorf("probe A = %v, want its retry with the renewed certificate answered", err)
	}
	if gotB != nil {
		t.Errorf("probe B = %v, want answered with the renewed certificate", gotB)
	}
	mu.Lock()
	defer mu.Unlock()
	if n := handshakes[serialA]; n != 1 {
		t.Errorf("A was presented in %d handshake(s), want 1: B presented the refused certificate during its renewal", n)
	}
	if n := handshakes[serialRenewed]; n != 2 {
		t.Errorf("the renewed certificate was presented in %d handshake(s), want 2 (A's retry and B)", n)
	}
	if n := mints.Load(); n != 1 {
		t.Errorf("renewals = %d, want 1 (B joins A's)", n)
	}
}
