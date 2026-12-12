package roostprovider

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/json"
	"encoding/pem"
	"errors"
	"io"
	"math/big"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"syscall"
	"testing"
	"time"

	"github.com/charliek/shed/internal/clienttoken"
	"github.com/charliek/shed/internal/config"
	"github.com/charliek/shed/internal/servertls"
)

// captureStderr redirects os.Stderr for the duration of fn and returns
// everything written to it. This is the local twin of
// internal/config's captureStderr (auth_mode_test.go) — that helper is
// unexported and lives in a different package, so it can't be imported
// across the package boundary; this copy keeps the two decoupled rather
// than reaching into config's internals.
func captureStderr(t *testing.T, fn func()) string {
	t.Helper()
	orig := os.Stderr
	r, w, err := os.Pipe()
	if err != nil {
		t.Fatalf("os.Pipe: %v", err)
	}
	os.Stderr = w
	defer func() { os.Stderr = orig }()

	fn()

	if err := w.Close(); err != nil {
		t.Fatalf("close pipe writer: %v", err)
	}
	out, err := io.ReadAll(r)
	if err != nil {
		t.Fatalf("read pipe: %v", err)
	}
	return string(out)
}

// generateClientCert returns a fresh self-signed certificate for cn and its
// matching private key, PEM encoded, for use as a client certificate in an
// mtls test, with the subject's userId attribute (the user a shed client
// certificate is issued to) set to *user; nil leaves it out, the shape of a
// certificate a pre-0.10 server issued. It is self-signed rather than
// CA-issued because the mtls tests' server uses tls.RequireAnyClientCert
// (accepts any certificate, verifies no chain): the point is that a
// certificate got PRESENTED at all, not that shed's own CA issuance path was
// exercised (that path is covered elsewhere).
func generateClientCert(t *testing.T, cn string, user *string) (certPEM, keyPEM []byte) {
	t.Helper()
	return generateClientCertUntil(t, cn, user, time.Now().Add(24*time.Hour))
}

// generateClientCertUntil is generateClientCert with the leaf's NotAfter.
func generateClientCertUntil(t *testing.T, cn string, user *string, notAfter time.Time) (certPEM, keyPEM []byte) {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("generate key: %v", err)
	}
	subject := pkix.Name{CommonName: cn}
	if user != nil {
		subject.ExtraNames = []pkix.AttributeTypeAndValue{{Type: servertls.ClientUserOID, Value: *user}}
	}
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(time.Now().UnixNano()),
		Subject:      subject,
		NotBefore:    notAfter.Add(-48 * time.Hour),
		NotAfter:     notAfter,
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, key.Public(), key)
	if err != nil {
		t.Fatalf("create certificate: %v", err)
	}
	keyDER, err := x509.MarshalECPrivateKey(key)
	if err != nil {
		t.Fatalf("marshal key: %v", err)
	}
	return pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}),
		pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: keyDER})
}

// shedsHandler serves a fixed config.ShedsResponse as GET /api/sheds and
// counts how many times it was hit, so a test can assert a credential-less
// entry never dialed at all.
func shedsHandler(t *testing.T, sheds ...config.Shed) (http.HandlerFunc, *int32) {
	t.Helper()
	var hits int32
	return func(w http.ResponseWriter, r *http.Request) {
		atomic.AddInt32(&hits, 1)
		if r.URL.Path != "/api/sheds" {
			http.NotFound(w, r)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(config.ShedsResponse{Sheds: sheds})
	}, &hits
}

// openEntry builds a plain-HTTP (unauthenticated) server entry pointed at
// ts, matching what `shed server add` writes for an open server.
func openEntry(ts *httptest.Server) config.ServerEntry {
	return config.ServerEntry{
		Host:     "127.0.0.1",
		APIURL:   ts.URL,
		SSHPort:  2222,
		AuthMode: config.AuthModeOpen,
	}
}

func TestInventory_RunningShedsOnly(t *testing.T) {
	handler, _ := shedsHandler(t,
		config.Shed{Name: "a", Status: config.StatusRunning, LandingDir: "/home/shed/proj"},
		config.Shed{Name: "b", Status: "stopped"},
	)
	ts := httptest.NewServer(handler)
	defer ts.Close()

	got := Inventory(context.Background(), map[string]config.ServerEntry{"srv": openEntry(ts)}, 0).Sheds
	if len(got) != 1 {
		t.Fatalf("want 1 running shed, got %#v", got)
	}
	want := RunningShed{Name: "a", Server: "srv", ServerHost: "127.0.0.1", ServerSSHPort: 2222, LandingDir: "/home/shed/proj"}
	if got[0] != want {
		t.Fatalf("got %#v, want %#v", got[0], want)
	}
}

// TestInventory_OpenEntryPresentsNothing: an open entry is listed with no
// credential at all, whatever its transport: no Authorization header over
// plain HTTP, and no client certificate over pinned TLS even when the server
// asks for one (plan 047: the mode, not the transport, decides).
func TestInventory_OpenEntryPresentsNothing(t *testing.T) {
	t.Run("plain http", func(t *testing.T) {
		var gotAuth atomic.Value
		handler, _ := shedsHandler(t, config.Shed{Name: "a", Status: config.StatusRunning})
		ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			gotAuth.Store(r.Header.Get("Authorization"))
			handler(w, r)
		}))
		defer ts.Close()

		got := Inventory(context.Background(), map[string]config.ServerEntry{"srv": openEntry(ts)}, 0).Sheds
		if len(got) != 1 {
			t.Fatalf("want 1 running shed, got %#v", got)
		}
		if a := gotAuth.Load(); a != "" {
			t.Fatalf("Authorization header = %q, want none", a)
		}
	})
	t.Run("pinned tls", func(t *testing.T) {
		var sawClientCert atomic.Bool
		handler, hits := shedsHandler(t, config.Shed{Name: "a", Status: config.StatusRunning})
		ts := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if r.TLS != nil && len(r.TLS.PeerCertificates) > 0 {
				sawClientCert.Store(true)
			}
			handler(w, r)
		}))
		ts.TLS = &tls.Config{ClientAuth: tls.RequestClientCert}
		ts.StartTLS()
		defer ts.Close()

		user := "pat"
		certPath, keyPath := writeClientCert(t, &user)
		entry := openEntry(ts)
		entry.TLSCertFingerprint = servertls.Fingerprint(ts.Certificate().Raw)
		// Stale certificate paths on an open entry are never read or presented.
		entry.ClientCertFile, entry.ClientKeyFile = certPath, keyPath

		got := Inventory(context.Background(), map[string]config.ServerEntry{"srv": entry}, 0).Sheds
		if len(got) != 1 || atomic.LoadInt32(hits) != 1 {
			t.Fatalf("want 1 running shed over pinned TLS, got %#v (hits %d)", got, atomic.LoadInt32(hits))
		}
		if sawClientCert.Load() {
			t.Fatal("an open entry presented a client certificate")
		}
	})
}

// TestInventory_RefusedModeIsNeverDialled: an entry whose auth_mode is absent
// or not one this client uses is refused by name (plan 047), and its server
// sees no connection at all. The negative control is the same entry with
// auth_mode open, which is listed.
func TestInventory_RefusedModeIsNeverDialled(t *testing.T) {
	for _, mode := range []string{"", "token", "secure"} {
		t.Run("auth_mode "+mode, func(t *testing.T) {
			handler, hits := shedsHandler(t, config.Shed{Name: "a", Status: config.StatusRunning})
			ts := httptest.NewUnstartedServer(http.HandlerFunc(handler))
			counter := &countingListener{Listener: ts.Listener}
			ts.Listener = counter
			ts.Start()
			defer ts.Close()

			entry := openEntry(ts)
			entry.AuthMode = mode
			out := Inventory(context.Background(), map[string]config.ServerEntry{"srv": entry}, 0)
			r, refused := config.AsEntryRefused(out.Refused["srv"])
			if !refused || r.Kind != config.RefusedAuthModeUnknown || r.Entry != "srv" || r.AuthMode != mode {
				t.Fatalf("refused = %#v, want srv refused for its auth_mode %q", out.Refused, mode)
			}
			if !strings.Contains(r.Error(), `server entry "srv" records no auth mode this client can use`) {
				t.Errorf("message %q does not name the entry", r.Error())
			}
			if n := counter.accepted.Load(); n != 0 || atomic.LoadInt32(hits) != 0 || len(out.Answered) != 0 {
				t.Fatalf("the refused entry made %d connection(s), %d request(s)", n, atomic.LoadInt32(hits))
			}

			entry.AuthMode = config.AuthModeOpen
			out = Inventory(context.Background(), map[string]config.ServerEntry{"srv": entry}, 0)
			if len(out.Sheds) != 1 || len(out.Refused) != 0 {
				t.Fatalf("the negative control (auth_mode open) = %#v: the test proves nothing", out)
			}
		})
	}
}

// TestInventory_ServerErrorIsSkippedSilently pins BOTH halves of "skipped
// silently": the row is dropped, AND nothing is written to stderr. A version
// of this test that only checked the former would keep passing if the code
// started logging one line per unreachable server — exactly the noise the
// doc comment on List says roost's palette (no stderr a human is watching)
// can't afford.
func TestInventory_ServerErrorIsSkippedSilently(t *testing.T) {
	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusInternalServerError)
	}))
	defer ts.Close()

	var got []RunningShed
	stderr := captureStderr(t, func() {
		got = Inventory(context.Background(), map[string]config.ServerEntry{"srv": openEntry(ts)}, 0).Sheds
	})
	if len(got) != 0 {
		t.Fatalf("a 500 must be skipped, got %#v", got)
	}
	if stderr != "" {
		t.Fatalf("a per-server failure must be silent, got stderr %q", stderr)
	}
}

// TestInventory_HangingServerIsBoundedByTimeout is the injectable-timeout seam
// the plan calls for: rather than sleeping the production 2s default, it
// passes a tiny timeout so the hanging-server cases stay fast while still
// proving the bound is enforced end-to-end.
func TestInventory_HangingServerIsBoundedByTimeout(t *testing.T) {
	t.Run("before headers", func(t *testing.T) {
		ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			<-r.Context().Done()
		}))
		defer ts.Close()

		start := time.Now()
		got := Inventory(context.Background(), map[string]config.ServerEntry{"srv": openEntry(ts)}, 30*time.Millisecond).Sheds
		elapsed := time.Since(start)

		if len(got) != 0 {
			t.Fatalf("a hung server must be skipped, got %#v", got)
		}
		if elapsed > 2*time.Second {
			t.Fatalf("List took %s; the per-server timeout should have bounded it well under that", elapsed)
		}
	})

	// "before headers" alone would still pass a fetchSheds that only bounded
	// the dial/handshake/header wait and then handed res.Body to an
	// unbounded read — this is what proves the SAME per-server timeout also
	// covers a response that starts fine (200, headers flushed) and then
	// stalls partway through the body, per fix 1/2's "the bound covers the
	// decode, not just the connect" requirement.
	t.Run("mid body", func(t *testing.T) {
		ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			w.Header().Set("Content-Type", "application/json")
			w.WriteHeader(http.StatusOK)
			_, _ = w.Write([]byte(`{"sheds":[`))
			if f, ok := w.(http.Flusher); ok {
				f.Flush()
			}
			<-r.Context().Done()
		}))
		defer ts.Close()

		start := time.Now()
		got := Inventory(context.Background(), map[string]config.ServerEntry{"srv": openEntry(ts)}, 30*time.Millisecond).Sheds
		elapsed := time.Since(start)

		if len(got) != 0 {
			t.Fatalf("a server stalled mid-body must be skipped, got %#v", got)
		}
		if elapsed > 2*time.Second {
			t.Fatalf("List took %s; the per-server timeout should have bounded the body read too", elapsed)
		}
	})
}

// TestInventory_ReturnsPromptlyWhenParentContextIsCancelled covers fix 1: List
// must return the moment its parent ctx is done, not wait on every worker.
// stashedCredential's file reads (config.LoadClientCredentials) are not
// context-aware at all, so a ClientCertFile/ClientKeyFile pointing at
// something that blocks on open/read forever — here, a FIFO nothing ever
// writes to, standing in for the "a stalled network mount" case named in the
// finding — blocks that worker before any per-server timeout has a chance
// to apply. Paired with an HTTP-handler-blocks entry too (belt and braces:
// the ordinary hung-server case must also not stall the return), and a
// parent ctx cancelled shortly after the call starts.
func TestInventory_ReturnsPromptlyWhenParentContextIsCancelled(t *testing.T) {
	dir := t.TempDir()
	fifoPath := filepath.Join(dir, "cert.fifo")
	if err := syscall.Mkfifo(fifoPath, 0o600); err != nil {
		t.Fatalf("mkfifo: %v", err)
	}
	// The worker blocked reading the FIFO is abandoned when List returns
	// early (that's the whole point of the fix) — unblock it here so the
	// goroutine can actually exit instead of blocking for the rest of the
	// test binary's life.
	t.Cleanup(func() {
		// Non-blocking: if no reader ever opened the FIFO, the open fails
		// instead of hanging the test binary.
		if w, err := os.OpenFile(fifoPath, os.O_WRONLY|syscall.O_NONBLOCK, 0); err == nil {
			_ = w.Close()
		}
	})

	blocked := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		<-r.Context().Done()
	}))
	defer blocked.Close()

	fifoEntry := config.ServerEntry{
		Host: "127.0.0.1",
		// Pinned https, so the entry is not refused before its certificate
		// is read; nothing listens there, and the read never ends anyway.
		APIURL:             "https://127.0.0.1:1",
		TLSCertFingerprint: "sha256:00",
		SSHPort:            2222,
		AuthMode:           config.AuthModeMTLS,
		ClientCertFile:     fifoPath, // os.ReadFile on this blocks forever: no writer, no context
		ClientKeyFile:      fifoPath,
	}

	ctx, cancel := context.WithCancel(context.Background())
	go func() {
		time.Sleep(30 * time.Millisecond)
		cancel()
	}()

	start := time.Now()
	got := Inventory(ctx, map[string]config.ServerEntry{
		"stuck-credential": fifoEntry,
		"stuck-http":       openEntry(blocked),
	}, 5*time.Second).Sheds
	elapsed := time.Since(start)

	if len(got) != 0 {
		t.Fatalf("no server ever answered, got %#v", got)
	}
	if elapsed > 1*time.Second {
		t.Fatalf("List took %s; a cancelled parent ctx should have returned it well under that", elapsed)
	}
}

// TestFetchSheds_BodyExceedingLimitIsRejected covers fix 2: the per-server
// timeout bounds time, not bytes, so a fast server streaming a body past
// maxShedsResponseBody must fail rather than being silently truncated into a
// half-decoded list.
func TestFetchSheds_BodyExceedingLimitIsRejected(t *testing.T) {
	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		// A syntactically well-formed (if it were ever fully written)
		// ShedsResponse, padded past the limit with a giant name field —
		// proves the rejection is a genuine size check, not just "large
		// bodies happen to produce invalid JSON when cut off".
		_, _ = w.Write([]byte(`{"sheds":[{"name":"`))
		_, _ = io.CopyN(w, zeroReader{}, maxShedsResponseBody+1)
		_, _ = w.Write([]byte(`","status":"running"}]}`))
	}))
	defer ts.Close()

	if _, err := fetchSheds(context.Background(), openEntry(ts), 5*time.Second); err == nil {
		t.Fatal("expected an error for a response exceeding the byte limit, got nil")
	}
}

// zeroReader streams an endless run of 'x' bytes, for padding a test body
// past maxShedsResponseBody without holding the whole padding in memory.
type zeroReader struct{}

func (zeroReader) Read(p []byte) (int, error) {
	for i := range p {
		p[i] = 'x'
	}
	return len(p), nil
}

// TestFetchSheds_FollowsNoRedirect: a pinned endpoint answering GET
// /api/sheds with a 302 to a plain-http listener. The fetch fails on the 302,
// and the plain listener sees no request. Negative control: a client that
// follows redirects reaches the plain listener, which answers with a shed
// list.
func TestFetchSheds_FollowsNoRedirect(t *testing.T) {
	handler, hits := shedsHandler(t, config.Shed{Name: "a", Status: config.StatusRunning})
	plain := httptest.NewServer(handler)
	defer plain.Close()
	ts := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, plain.URL+r.URL.Path, http.StatusFound)
	}))
	// It asks for a client certificate, as a shed-server does.
	ts.TLS = &tls.Config{ClientAuth: tls.RequestClientCert}
	ts.StartTLS()
	defer ts.Close()

	user := "pat"
	certPath, keyPath := writeClientCert(t, &user)
	entry := config.ServerEntry{
		Host:               "127.0.0.1",
		APIURL:             ts.URL,
		SSHPort:            2222,
		AuthMode:           config.AuthModeMTLS,
		ClientCertFile:     certPath,
		ClientKeyFile:      keyPath,
		User:               user,
		TLSCertFingerprint: servertls.Fingerprint(ts.Certificate().Raw),
	}
	_, err := fetchSheds(context.Background(), entry, 5*time.Second)
	if err == nil || !strings.Contains(err.Error(), "302") {
		t.Errorf("err = %v, want the fetch to fail on the 302", err)
	}
	if n := atomic.LoadInt32(hits); n != 0 {
		t.Errorf("the plain-http listener saw %d request(s), want none", n)
	}
}

// TestInventory_FingerprintOverPlaintextIsSkipped covers fix 3: an mtls entry
// with a stored TLS fingerprint but a plaintext (http://) base URL must never
// be dialed — its certificate is presented only over pinned TLS, and the
// pinned transport's certificate check never even runs against an http://
// URL. It is the entry's refusal (config.RefusedMTLSUnpinned).
func TestInventory_FingerprintOverPlaintextIsSkipped(t *testing.T) {
	handler, hits := shedsHandler(t, config.Shed{Name: "a", Status: config.StatusRunning})
	ts := httptest.NewServer(http.HandlerFunc(handler))
	defer ts.Close()

	entry := config.ServerEntry{
		Host:               "127.0.0.1",
		APIURL:             ts.URL, // deliberately http://, not https://
		SSHPort:            2222,
		AuthMode:           config.AuthModeMTLS,
		TLSCertFingerprint: "sha256:deadbeef",
	}

	out := Inventory(context.Background(), map[string]config.ServerEntry{"srv": entry}, 0)
	got := out.Sheds
	if r, ok := config.AsEntryRefused(out.Refused["srv"]); !ok || r.Kind != config.RefusedMTLSUnpinned {
		t.Fatalf("refused = %#v, want srv refused as an unpinned mtls entry", out.Refused)
	}
	if len(got) != 0 {
		t.Fatalf("a fingerprinted entry over plaintext must be skipped, got %#v", got)
	}
	if n := atomic.LoadInt32(hits); n != 0 {
		t.Fatalf("expected zero requests when refusing to send a credential over plaintext, got %d", n)
	}
}

// TestInventory_MTLSEntrySendsClientCertificateAndSucceeds is the real mtls
// success test the package was missing entirely: every other mtls-shaped
// test here stops before ever dialing (no cert files recorded), so a
// regression that made src.CertificateFor a no-op (returning nil, e.g. a
// typo'd condition in stashedSource or fetchSheds) would leave every
// prior test green. This one runs a TLS server that REQUIRES a client
// certificate and asserts the server actually saw one, on the security-
// critical path.
func TestInventory_MTLSEntrySendsClientCertificateAndSucceeds(t *testing.T) {
	var sawClientCert atomic.Bool
	handler, hits := shedsHandler(t, config.Shed{Name: "a", Status: config.StatusRunning})
	ts := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.TLS != nil && len(r.TLS.PeerCertificates) > 0 {
			sawClientCert.Store(true)
		}
		handler(w, r)
	}))
	ts.TLS = &tls.Config{ClientAuth: tls.RequireAnyClientCert}
	ts.StartTLS()
	defer ts.Close()

	user := "pat"
	certPath, keyPath := writeClientCert(t, &user)

	entry := config.ServerEntry{
		Host:               "127.0.0.1",
		APIURL:             ts.URL,
		SSHPort:            2222,
		AuthMode:           config.AuthModeMTLS,
		TLSCertFingerprint: servertls.Fingerprint(ts.Certificate().Raw),
		ClientCertFile:     certPath,
		ClientKeyFile:      keyPath,
		User:               "pat",
	}

	got := Inventory(context.Background(), map[string]config.ServerEntry{"srv": entry}, 0).Sheds
	if len(got) != 1 {
		t.Fatalf("want 1 running shed over mtls, got %#v", got)
	}
	if !sawClientCert.Load() {
		t.Fatal("server never saw a client certificate")
	}
	if n := atomic.LoadInt32(hits); n != 1 {
		t.Fatalf("expected exactly one request, got %d", n)
	}
}

// writeClientCert writes a client certificate (with user as its userId, nil
// for none) and its key into a temp dir and returns their paths.
func writeClientCert(t *testing.T, user *string) (certPath, keyPath string) {
	t.Helper()
	return writeClientCertUntil(t, user, time.Now().Add(24*time.Hour))
}

// writeClientCertUntil is writeClientCert with the leaf's NotAfter.
func writeClientCertUntil(t *testing.T, user *string, notAfter time.Time) (certPath, keyPath string) {
	t.Helper()
	certPEM, keyPEM := generateClientCertUntil(t, "roostprovider-test-client", user, notAfter)
	dir := t.TempDir()
	certPath = filepath.Join(dir, "client.crt")
	keyPath = filepath.Join(dir, "client.key")
	if err := os.WriteFile(certPath, certPEM, 0o600); err != nil {
		t.Fatalf("write client cert: %v", err)
	}
	if err := os.WriteFile(keyPath, keyPEM, 0o600); err != nil {
		t.Fatalf("write client key: %v", err)
	}
	return certPath, keyPath
}

// countingListener counts the TCP connections it accepts, so a test can prove
// a client made none at all (not merely that no request reached a handler).
type countingListener struct {
	net.Listener
	accepted atomic.Int32
}

func (l *countingListener) Accept() (net.Conn, error) {
	c, err := l.Listener.Accept()
	if err == nil {
		l.accepted.Add(1)
	}
	return c, err
}

// TestInventory_RefusedStoredCertificateIsNeverPresented: the roost provider
// reads stored certificates through the same check as the CLI
// (config.LoadEntryCertificate). A certificate that names no user, or a user
// the entry does not record, is presented to nobody: the entry is treated as
// unreachable and no TCP connection is made to its server. A certificate for
// the entry's own user, or the implicit user, is presented as before.
func TestInventory_RefusedStoredCertificateIsNeverPresented(t *testing.T) {
	pat, admin, implicit := "pat", "admin", servertls.ImplicitUserValue
	cases := []struct {
		name      string
		certUser  *string
		entryUser string
		wantShown bool
	}{
		{"names no user", nil, "", false},
		{"names no user, entry records one", nil, "pat", false},
		{"names a user the entry does not record", &pat, "", false},
		{"names another user than the entry", &admin, "pat", false},
		{"names the entry's user", &pat, "pat", true},
		{"the implicit user", &implicit, "pat", true},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			handler, hits := shedsHandler(t, config.Shed{Name: "a", Status: config.StatusRunning})
			ts := httptest.NewUnstartedServer(http.HandlerFunc(handler))
			ts.TLS = &tls.Config{ClientAuth: tls.RequireAnyClientCert}
			counter := &countingListener{Listener: ts.Listener}
			ts.Listener = counter
			ts.StartTLS()
			defer ts.Close()

			certPath, keyPath := writeClientCert(t, tc.certUser)
			entry := config.ServerEntry{
				Host:               "127.0.0.1",
				APIURL:             ts.URL,
				SSHPort:            2222,
				AuthMode:           config.AuthModeMTLS,
				TLSCertFingerprint: servertls.Fingerprint(ts.Certificate().Raw),
				ClientCertFile:     certPath,
				ClientKeyFile:      keyPath,
				User:               tc.entryUser,
			}

			out := Inventory(context.Background(), map[string]config.ServerEntry{"srv": entry}, 0)
			if tc.wantShown {
				if len(out.Sheds) != 1 || atomic.LoadInt32(hits) != 1 {
					t.Fatalf("a certificate the entry may use was not presented: sheds=%#v hits=%d", out.Sheds, atomic.LoadInt32(hits))
				}
				return
			}
			if len(out.Sheds) != 0 || len(out.Answered) != 0 {
				t.Fatalf("a refused entry must be treated as unreachable, got %#v", out)
			}
			if n := counter.accepted.Load(); n != 0 {
				t.Fatalf("a refused entry made %d TCP connection(s) to its server, want 0", n)
			}
			// The refusal itself is kept, named for its entry, so an
			// activation can say what fixes it.
			r, ok := config.AsEntryRefused(out.Refused["srv"])
			if !ok || out.Refused["srv"].Error() != r.Error() {
				t.Fatalf("Refused = %#v, want the entry's refusal, unwrapped", out.Refused)
			}
			if r.Entry != "srv" {
				t.Errorf("refusal = %q, want it to name the entry", r)
			}
		})
	}
}

// TestInventory_MixedPairIsNeverPresented: a certificate beside a key that is
// not its own — what an interrupted or interleaved write by the CLI can leave,
// or an unlocked read can see mid-write — is presented to nobody: no TCP
// connection is made. It is no refusal (the CLI re-enrols such an entry), so
// nothing is recorded in Refused.
func TestInventory_MixedPairIsNeverPresented(t *testing.T) {
	handler, _ := shedsHandler(t, config.Shed{Name: "a", Status: config.StatusRunning})
	ts := httptest.NewUnstartedServer(http.HandlerFunc(handler))
	ts.TLS = &tls.Config{ClientAuth: tls.RequireAnyClientCert}
	counter := &countingListener{Listener: ts.Listener}
	ts.Listener = counter
	ts.StartTLS()
	defer ts.Close()

	pat := "pat"
	certPath, _ := writeClientCert(t, &pat)
	_, otherKey := writeClientCert(t, &pat)
	entry := config.ServerEntry{
		Host:               "127.0.0.1",
		APIURL:             ts.URL,
		SSHPort:            2222,
		AuthMode:           config.AuthModeMTLS,
		TLSCertFingerprint: servertls.Fingerprint(ts.Certificate().Raw),
		ClientCertFile:     certPath,
		ClientKeyFile:      otherKey,
		User:               pat,
	}
	out := Inventory(context.Background(), map[string]config.ServerEntry{"srv": entry}, 0)
	if len(out.Answered) != 0 || len(out.Refused) != 0 {
		t.Fatalf("a mixed pair was used or refused: %#v", out)
	}
	if n := counter.accepted.Load(); n != 0 {
		t.Fatalf("a mixed pair made %d TCP connection(s), want 0", n)
	}
}

// TestInventory_NoStoredCredentialIsSkippedWithoutDialing pins the "never mint,
// never enroll" contract: a secure entry with no token recorded at all is a
// server that WOULD need an SSH round trip to become usable, and this
// package must never trigger one — so it must not even attempt the HTTP
// call.
//
// The handler-hit assertion alone would also pass if an ssh mint failed
// EARLIER for some unrelated reason — it doesn't prove List never even
// attempted to enroll. The on-disk-config-unchanged and entry-unmutated
// assertions below prove the stronger claim: List truly never persists or
// touches anything, not just that this one request never landed.
func TestInventory_NoStoredCredentialIsSkippedWithoutDialing(t *testing.T) {
	handler, hits := shedsHandler(t, config.Shed{Name: "a", Status: config.StatusRunning})
	ts := httptest.NewServer(http.HandlerFunc(handler))
	defer ts.Close()

	entry := config.ServerEntry{
		Host:               "127.0.0.1",
		APIURL:             ts.URL,
		SSHPort:            2222,
		TLSCertFingerprint: "sha256:deadbeef", // UsesTLS() true, no token recorded
	}
	beforeEntry := entry

	cfgPath := filepath.Join(t.TempDir(), "config.yaml")
	cfg := &config.ClientConfig{Servers: map[string]config.ServerEntry{"srv": entry}}
	if err := cfg.SaveToPath(cfgPath); err != nil {
		t.Fatalf("save fixture config: %v", err)
	}
	before, err := os.ReadFile(cfgPath)
	if err != nil {
		t.Fatalf("read fixture config: %v", err)
	}

	got := Inventory(context.Background(), map[string]config.ServerEntry{"srv": entry}, 0).Sheds
	if len(got) != 0 {
		t.Fatalf("no stored credential must be skipped, got %#v", got)
	}
	if n := atomic.LoadInt32(hits); n != 0 {
		t.Fatalf("expected zero requests for a credential-less entry, got %d", n)
	}

	after, err := os.ReadFile(cfgPath)
	if err != nil {
		t.Fatalf("re-read fixture config: %v", err)
	}
	if !bytes.Equal(before, after) {
		t.Fatalf("List must never write to config.yaml:\nbefore:\n%s\nafter:\n%s", before, after)
	}
	if entry != beforeEntry {
		t.Fatalf("List must never mutate the caller's entry: got %#v, want %#v", entry, beforeEntry)
	}
}

// TestInventory_MTLSEntryWithNoCertFilesIsSkipped is the mtls twin of the above:
// AuthMode mtls but no cert/key path recorded (or an unreadable pair) is
// also a "would need to enroll" shape, never dialed — and, as above,
// strengthened to prove no persistence and no mutation rather than only
// "the handler was never hit".
func TestInventory_MTLSEntryWithNoCertFilesIsSkipped(t *testing.T) {
	handler, hits := shedsHandler(t, config.Shed{Name: "a", Status: config.StatusRunning})
	ts := httptest.NewTLSServer(http.HandlerFunc(handler))
	defer ts.Close()

	entry := config.ServerEntry{
		Host:               "127.0.0.1",
		APIURL:             ts.URL,
		SSHPort:            2222,
		AuthMode:           config.AuthModeMTLS,
		TLSCertFingerprint: servertls.Fingerprint(ts.Certificate().Raw),
		// ClientCertFile/ClientKeyFile deliberately unset.
	}
	beforeEntry := entry

	cfgPath := filepath.Join(t.TempDir(), "config.yaml")
	cfg := &config.ClientConfig{Servers: map[string]config.ServerEntry{"srv": entry}}
	if err := cfg.SaveToPath(cfgPath); err != nil {
		t.Fatalf("save fixture config: %v", err)
	}
	before, err := os.ReadFile(cfgPath)
	if err != nil {
		t.Fatalf("read fixture config: %v", err)
	}

	got := Inventory(context.Background(), map[string]config.ServerEntry{"srv": entry}, 0).Sheds
	if len(got) != 0 {
		t.Fatalf("an mtls entry with no cert files must be skipped, got %#v", got)
	}
	if n := atomic.LoadInt32(hits); n != 0 {
		t.Fatalf("expected zero requests for a credential-less mtls entry, got %d", n)
	}

	after, err := os.ReadFile(cfgPath)
	if err != nil {
		t.Fatalf("re-read fixture config: %v", err)
	}
	if !bytes.Equal(before, after) {
		t.Fatalf("List must never write to config.yaml:\nbefore:\n%s\nafter:\n%s", before, after)
	}
	if entry != beforeEntry {
		t.Fatalf("List must never mutate the caller's entry: got %#v, want %#v", entry, beforeEntry)
	}
}

func TestInventory_ConcurrentAcrossServers(t *testing.T) {
	const delay = 150 * time.Millisecond
	slow := func(name string) *httptest.Server {
		return httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			time.Sleep(delay)
			w.Header().Set("Content-Type", "application/json")
			_ = json.NewEncoder(w).Encode(config.ShedsResponse{
				Sheds: []config.Shed{{Name: name, Status: config.StatusRunning}},
			})
		}))
	}
	ts1, ts2 := slow("one"), slow("two")
	defer ts1.Close()
	defer ts2.Close()

	start := time.Now()
	got := Inventory(context.Background(), map[string]config.ServerEntry{
		"srv1": openEntry(ts1),
		"srv2": openEntry(ts2),
	}, 0).Sheds
	elapsed := time.Since(start)

	if len(got) != 2 {
		t.Fatalf("want 2 running sheds, got %#v", got)
	}
	// Sequential would be >= 2*delay; concurrent fan-out should land well
	// under that even with scheduling slack.
	if elapsed >= 2*delay {
		t.Fatalf("List took %s across 2 servers with a %s delay each; fan-out does not look concurrent", elapsed, delay)
	}
}

func TestInventory_OrderedByServerThenShedName(t *testing.T) {
	handlerA, _ := shedsHandler(t,
		config.Shed{Name: "zeta", Status: config.StatusRunning},
		config.Shed{Name: "alpha", Status: config.StatusRunning},
	)
	tsA := httptest.NewServer(handlerA)
	defer tsA.Close()
	handlerB, _ := shedsHandler(t, config.Shed{Name: "middle", Status: config.StatusRunning})
	tsB := httptest.NewServer(handlerB)
	defer tsB.Close()

	got := Inventory(context.Background(), map[string]config.ServerEntry{
		"bserver": openEntry(tsB),
		"aserver": openEntry(tsA),
	}, 0).Sheds

	var order [][2]string
	for _, r := range got {
		order = append(order, [2]string{r.Server, r.Name})
	}
	want := [][2]string{{"aserver", "alpha"}, {"aserver", "zeta"}, {"bserver", "middle"}}
	if len(order) != len(want) {
		t.Fatalf("got %#v, want %#v", order, want)
	}
	for i := range want {
		if order[i] != want[i] {
			t.Fatalf("got %#v, want %#v", order, want)
		}
	}
}

// TestInventory_TracksWhichServersAnswered covers the one bit Inventory adds
// over List, and the only thing it is for: telling "the fleet is idle" apart
// from "the fleet is unreachable", which is the difference between plan 019
// §3.2's two pinned empty-menu rows. Collapsing them would tell a user with a
// dead VPN that they have no sheds.
func TestInventory_TracksWhichServersAnswered(t *testing.T) {
	handler, _ := shedsHandler(t, config.Shed{Name: "a", Status: config.StatusRunning})
	up := httptest.NewServer(handler)
	defer up.Close()

	// A server that answers with no running sheds: reachable, just idle.
	idleHandler, _ := shedsHandler(t)
	idle := httptest.NewServer(idleHandler)
	defer idle.Close()

	// A server that is configured but not listening: httptest hands out a real
	// address and then it is closed, so the dial is refused rather than
	// hanging.
	down := httptest.NewServer(handler)
	downEntry := openEntry(down)
	down.Close()

	inv := Inventory(context.Background(), map[string]config.ServerEntry{
		"up":   openEntry(up),
		"idle": openEntry(idle),
		"down": downEntry,
	}, 2*time.Second)

	if got := len(inv.Sheds); got != 1 {
		t.Fatalf("sheds = %+v", inv.Sheds)
	}
	assertSeq(t, "Tried", inv.Tried, []string{"down", "idle", "up"})
	// `idle` answered with nothing running; `down` never answered. Both
	// contribute no sheds, and only one of them is a problem.
	assertSeq(t, "Answered", inv.Answered, []string{"idle", "up"})

	// And the row that falls out of a fleet where NOTHING answered.
	allDown := Inventory(context.Background(), map[string]config.ServerEntry{
		"down": downEntry,
	}, 2*time.Second)
	m := ListMenu(allDown)
	assertNoneRow(t, m.Items[0], "no shed-server answered", "down")
}

// TestFetchSheds_PresentsOnlyAValidLeafWhereItIsAsked: inventory's source
// never mints, so what it holds is all it has. An expired stored leaf is
// refused before any connection, whatever expiry the entry recorded (zero, or
// one that lies), and a pinned server that does not ask for a client
// certificate gets the handshake and no request (sol 1, sol 2). Negative
// control: a valid leaf against a server that asks is presented and answered.
func TestFetchSheds_PresentsOnlyAValidLeafWhereItIsAsked(t *testing.T) {
	user := "pat"
	start := func(t *testing.T, auth tls.ClientAuthType) (*httptest.Server, *countingListener, *int32) {
		handler, hits := shedsHandler(t, config.Shed{Name: "a", Status: config.StatusRunning})
		ts := httptest.NewUnstartedServer(handler)
		ln := &countingListener{Listener: ts.Listener}
		ts.Listener = ln
		ts.TLS = &tls.Config{ClientAuth: auth}
		ts.StartTLS()
		t.Cleanup(ts.Close)
		return ts, ln, hits
	}
	entryFor := func(ts *httptest.Server, notAfter, cached time.Time) config.ServerEntry {
		certPath, keyPath := writeClientCertUntil(t, &user, notAfter)
		return config.ServerEntry{Host: "127.0.0.1", APIURL: ts.URL, SSHPort: 2222, AuthMode: config.AuthModeMTLS,
			ClientCertFile: certPath, ClientKeyFile: keyPath, User: user, ClientCertExpiresAt: cached,
			TLSCertFingerprint: servertls.Fingerprint(ts.Certificate().Raw)}
	}
	now := time.Now()

	for _, cached := range []struct {
		name string
		at   time.Time
	}{{"a zero cached expiry", time.Time{}}, {"a cached expiry that lies", now.Add(24 * time.Hour)}} {
		t.Run("an expired leaf, "+cached.name, func(t *testing.T) {
			ts, ln, _ := start(t, tls.RequestClientCert)
			_, err := fetchSheds(context.Background(), entryFor(ts, now.Add(-time.Minute), cached.at), 5*time.Second)
			if !errors.Is(err, clienttoken.ErrCertificateExpired) {
				t.Errorf("err = %v, want ErrCertificateExpired", err)
			}
			if n := ln.accepted.Load(); n != 0 {
				t.Errorf("the server accepted %d connection(s), want 0", n)
			}
		})
	}

	t.Run("a server that does not ask", func(t *testing.T) {
		ts, _, hits := start(t, tls.NoClientCert)
		_, err := fetchSheds(context.Background(), entryFor(ts, now.Add(24*time.Hour), now.Add(24*time.Hour)), 5*time.Second)
		if !errors.Is(err, servertls.ErrClientCertificateNotPresented) {
			t.Errorf("err = %v, want ErrClientCertificateNotPresented", err)
		}
		if n := atomic.LoadInt32(hits); n != 0 {
			t.Errorf("the server saw %d request(s), want 0", n)
		}
	})

	t.Run("a valid leaf where it is asked (control)", func(t *testing.T) {
		ts, _, hits := start(t, tls.RequestClientCert)
		resp, err := fetchSheds(context.Background(), entryFor(ts, now.Add(24*time.Hour), time.Time{}), 5*time.Second)
		if err != nil || len(resp.Sheds) != 1 {
			t.Fatalf("fetchSheds = %+v, %v; want the one shed", resp, err)
		}
		if atomic.LoadInt32(hits) != 1 {
			t.Errorf("the server saw %d request(s), want 1", atomic.LoadInt32(hits))
		}
	})
}
