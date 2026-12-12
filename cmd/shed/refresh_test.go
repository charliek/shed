package main

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"fmt"
	"io"
	"math/big"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/charliek/shed/internal/clienttoken"
	"github.com/charliek/shed/internal/config"
	"github.com/charliek/shed/internal/servertls"
	"github.com/charliek/shed/sdk"
)

// namedCerts caches namedCert's certificates by name.
var namedCerts sync.Map // string -> *tls.Certificate

// namedCert returns a self-signed client certificate whose subject CN is name,
// so a server can tell which credential a request presented. These tests
// exercise the re-auth policy, not certificate issuance (mtls_client_test.go
// covers that against a real CA).
func namedCert(name string) *tls.Certificate {
	if c, ok := namedCerts.Load(name); ok {
		return c.(*tls.Certificate)
	}
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		panic(err)
	}
	tmpl := &x509.Certificate{SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: name},
		NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(48 * time.Hour)}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, key.Public(), key)
	if err != nil {
		panic(err)
	}
	leaf, err := x509.ParseCertificate(der)
	if err != nil {
		panic(err)
	}
	c, _ := namedCerts.LoadOrStore(name, &tls.Certificate{Certificate: [][]byte{der}, PrivateKey: key, Leaf: leaf})
	return c.(*tls.Certificate)
}

// presented is the subject CN of the client certificate r's connection
// presented, or "" for none.
func presented(r *http.Request) string {
	if r.TLS == nil || len(r.TLS.PeerCertificates) == 0 {
		return ""
	}
	return r.TLS.PeerCertificates[0].Subject.CommonName
}

// certServer starts a TLS server that asks for a client certificate (and
// verifies none: the handler decides by presented) and returns it with its
// pin. Every request is checked for an Authorization header, which a client
// never sends.
func certServer(t *testing.T, h http.HandlerFunc) (*httptest.Server, string) {
	t.Helper()
	srv := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if a := r.Header.Get("Authorization"); a != "" {
			t.Errorf("a request carried Authorization %q", a)
		}
		h(w, r)
	}))
	srv.TLS = &tls.Config{ClientAuth: tls.RequestClientCert}
	srv.StartTLS()
	t.Cleanup(srv.Close)
	return srv, servertls.Fingerprint(srv.Certificate().Raw)
}

// certSource builds a Source holding the certificate named held that mints the
// one named next on refresh (counting the mints, when mints is set), with
// far-future expiries so only the reactive path is exercised. next "" gives a
// source that cannot re-mint.
func certSource(held, next string, mints *atomic.Int32) *clienttoken.Source {
	var refresh func() (clienttoken.Credential, error)
	if next != "" {
		refresh = func() (clienttoken.Credential, error) {
			if mints != nil {
				mints.Add(1)
			}
			return clienttoken.MTLSCredential(namedCert(next), time.Now().Add(24*time.Hour)), nil
		}
	}
	return clienttoken.New(clienttoken.MTLSCredential(namedCert(held), time.Now().Add(24*time.Hour)), refresh)
}

func TestDoRequest401RefreshAndRetry(t *testing.T) {
	var hits int
	srv, pin := certServer(t, func(w http.ResponseWriter, r *http.Request) {
		hits++
		if presented(r) == "new" {
			_, _ = w.Write([]byte(`{"ok":true}`))
			return
		}
		w.WriteHeader(http.StatusUnauthorized)
	})

	var mints atomic.Int32
	c := newAPIClientWithSource(srv.URL, pin, certSource("stale", "new", &mints), DefaultTimeout)

	var out struct {
		OK bool `json:"ok"`
	}
	if err := c.doRequest("GET", "/x", nil, &out); err != nil {
		t.Fatalf("doRequest: %v", err)
	}
	if mints.Load() != 1 {
		t.Error("refresh should have been called on the 401")
	}
	if !out.OK {
		t.Error("the retry should have succeeded with the refreshed certificate")
	}
	if hits != 2 {
		t.Errorf("want 2 requests (401 then 200), got %d", hits)
	}
}

func TestDoRequest401RetryAtMostOnce(t *testing.T) {
	var hits int
	srv, pin := certServer(t, func(w http.ResponseWriter, _ *http.Request) {
		hits++
		w.WriteHeader(http.StatusUnauthorized)
	})

	var refreshes atomic.Int32
	c := newAPIClientWithSource(srv.URL, pin, certSource("stale", "new", &refreshes), DefaultTimeout)

	if err := c.doRequest("GET", "/x", nil, nil); err == nil {
		t.Error("expected an error when the 401 persists after refresh")
	}
	// One re-mint per refused certificate: the first for the initial send,
	// the second rejecting the retry's (sendWithReauth), with no third send.
	if refreshes.Load() != 2 {
		t.Errorf("refresh must run once per refused certificate (2), ran %d", refreshes.Load())
	}
	if hits != 2 {
		t.Errorf("want 2 requests (initial + one retry), got %d", hits)
	}
}

// TestDoRequest401StaticNoRetry: a source that cannot re-mint (not
// Refreshable), and an open client, must NOT retry on a 401.
func TestDoRequest401StaticNoRetry(t *testing.T) {
	var hits int
	srv, pin := certServer(t, func(w http.ResponseWriter, _ *http.Request) {
		hits++
		w.WriteHeader(http.StatusUnauthorized)
	})

	for name, c := range map[string]*APIClient{
		"a source that cannot re-mint": newAPIClientWithSource(srv.URL, pin, certSource("static", "", nil), DefaultTimeout),
		"an open client":               newAPIClient(srv.URL, pin, DefaultTimeout),
	} {
		t.Run(name, func(t *testing.T) {
			hits = 0
			if err := c.doRequest("GET", "/x", nil, nil); err == nil {
				t.Error("expected an error on 401")
			}
			if hits != 1 {
				t.Errorf("must not retry; want 1 request, got %d", hits)
			}
		})
	}
}

// TestDeleteShedWithProgress401RefreshAndRetry exercises the streaming delete
// path's own on-401 refresh (it bypasses doRequest): 401 → re-mint → 204 (done).
func TestDeleteShedWithProgress401RefreshAndRetry(t *testing.T) {
	var hits int
	srv, pin := certServer(t, func(w http.ResponseWriter, r *http.Request) {
		hits++
		if presented(r) == "new" {
			w.WriteHeader(http.StatusNoContent) // delete OK, no stream
			return
		}
		w.WriteHeader(http.StatusUnauthorized)
	})

	var mints atomic.Int32
	c := newAPIClientWithSource(srv.URL, pin, certSource("stale", "new", &mints), DefaultTimeout)

	if err := c.DeleteShedWithProgress("myshed", nil); err != nil {
		t.Fatalf("DeleteShedWithProgress: %v", err)
	}
	if mints.Load() != 1 {
		t.Error("refresh should have been called on the 401")
	}
	if hits != 2 {
		t.Errorf("want 2 requests (401 then 204), got %d", hits)
	}
}

func TestServerNameForEntry(t *testing.T) {
	orig := clientConfig
	defer func() { clientConfig = orig }()
	clientConfig = &config.ClientConfig{Servers: map[string]config.ServerEntry{
		"alpha": {Host: "a.example.test", SSHPort: 2222, APIURL: "https://a.example.test:8443", ClientCertFile: "/c/a.pem"},
		"beta":  {Host: "b.example.test", SSHPort: 2222, APIURL: "https://b.example.test:8443", ClientCertFile: "/c/b.pem"},
	}}
	a := clientConfig.Servers["alpha"]
	if got := serverNameForEntry(&a); got != "alpha" {
		t.Errorf("serverNameForEntry = %q, want alpha", got)
	}
	oneOff := config.ServerEntry{Host: "z.example.test", SSHPort: 1, ClientCertFile: "/c/z.pem"}
	if got := serverNameForEntry(&oneOff); got != "" {
		t.Errorf("a one-off entry should map to \"\", got %q", got)
	}
}

// issuerEntry writes cred as entry name's credential files and returns the
// mtls entry that names them, pinned to issuer's pin at a pinned https
// api_url nothing listens on (these tests make no request).
func issuerEntry(t *testing.T, issuer *mtlsServer, name string, cred sdk.Credential) config.ServerEntry {
	t.Helper()
	certPath, keyPath, err := config.WriteClientCredentials(name, []byte(cred.Bundle.ClientCert), cred.KeyPEM)
	if err != nil {
		t.Fatal(err)
	}
	return config.ServerEntry{
		Host: name + ".example.test", SSHPort: 2222, APIURL: "https://" + name + ".example.test:8443",
		TLSCertFingerprint: issuer.pin, AuthMode: config.AuthModeMTLS,
		ClientCertFile: certPath, ClientKeyFile: keyPath, ClientCertExpiresAt: cred.Bundle.ExpiresAt,
		User: certUserOf(t, cred),
	}
}

func TestProactiveRefreshOnNearExpiry(t *testing.T) {
	cfgPath := testClientConfig(t)
	issuer := newMTLSCredentialIssuer(t)
	entry := issuerEntry(t, issuer, "s", issuer.credential(t, "cli-key", farFromExpiry))
	entry.ClientCertExpiresAt = time.Now().Add(30 * time.Minute) // inside the 2h window
	putServerEntry(t, "s", entry)

	fresh := issuer.credential(t, "cli-key", farFromExpiry)
	mints := stubBootstrap(func() sdk.Credential { return fresh })

	e := clientConfig.Servers["s"]
	c := NewAPIClientFromEntry(&e, DefaultTimeout)
	if mints.Load() != 1 {
		t.Fatalf("mints = %d at construction, want 1 (proactively refreshed)", mints.Load())
	}
	if got := c.tokens.ClientCertificate(); got == nil || got.Leaf.SerialNumber.Text(16) != fresh.Bundle.CertSerial {
		t.Errorf("the client does not hold the fresh certificate")
	}
	// It is recorded in memory and on disk, and the mode is as it was.
	for _, cfg := range loadedAndInMemory(t, cfgPath) {
		got := cfg.Servers["s"]
		if !got.ClientCertExpiresAt.Equal(fresh.Bundle.ExpiresAt) || got.AuthMode != config.AuthModeMTLS {
			t.Errorf("entry after the refresh: %+v, want expiry %v and auth_mode mtls", got, fresh.Bundle.ExpiresAt)
		}
	}
}

// TestNoRefreshForAnOpenEntry: an open entry holds nothing, so nothing is
// wired to refresh it and nothing bootstraps, whatever its transport.
func TestNoRefreshForAnOpenEntry(t *testing.T) {
	testClientConfig(t)
	mints := stubBootstrap(func() sdk.Credential { return sdk.Credential{} })
	for name, entry := range map[string]config.ServerEntry{
		"plain http":   {Host: "h.example.test", HTTPPort: 8080, SSHPort: 2222, AuthMode: config.AuthModeOpen},
		"pinned https": {Host: "h.example.test", SSHPort: 2222, APIURL: "https://h.example.test:8443", TLSCertFingerprint: "sha256:00", AuthMode: config.AuthModeOpen},
	} {
		t.Run(name, func(t *testing.T) {
			c := NewAPIClientFromEntry(&entry, DefaultTimeout)
			if c.tokens.Refreshable() || !c.tokens.IsOpen() {
				t.Errorf("%+v: an open entry's source must be open and not refreshable", entry)
			}
		})
	}
	if mints.Load() != 0 {
		t.Errorf("an open entry bootstrapped %d time(s)", mints.Load())
	}
}

func TestServerNameForEntryAmbiguous(t *testing.T) {
	orig := clientConfig
	defer func() { clientConfig = orig }()
	// Two names aliasing the same endpoint: the lookup must refuse to guess
	// rather than return an arbitrary one, so a refresh never persists to the
	// wrong alias.
	clientConfig = &config.ClientConfig{Servers: map[string]config.ServerEntry{
		"primary": {Host: "h.example.test", SSHPort: 2222, APIURL: "https://h.example.test:8443", ClientCertFile: "/c/1.pem"},
		"alias":   {Host: "h.example.test", SSHPort: 2222, APIURL: "https://h.example.test:8443", ClientCertFile: "/c/2.pem"},
	}}
	e := config.ServerEntry{Host: "h.example.test", SSHPort: 2222, APIURL: "https://h.example.test:8443"}
	if got := serverNameForEntry(&e); got != "" {
		t.Errorf("ambiguous match must return \"\" (refuse to persist), got %q", got)
	}
}

// TestConcurrentRefreshNoRace drives the REAL `shed system df --all` fan-out:
// forEachServer reads clientConfig.Servers while the goroutines it spawns
// refresh + persist (write that same map). It must run clean under
// `go test -race` — exercising both configMu (the refresh-path writes) and
// forEachServer's snapshot-before-spawn (the launcher's reads). Calling
// forEachServer directly (rather than snapshotting in the test) is deliberate:
// it covers the launcher's own map reads, which a hand-rolled snapshot misses.
func TestConcurrentRefreshNoRace(t *testing.T) {
	testClientConfig(t)
	issuer := newMTLSCredentialIssuer(t)
	nearExpiry := time.Now().Add(30 * time.Minute) // inside the 2h window → all refresh
	for _, n := range []string{"s1", "s2", "s3", "s4", "s5", "s6", "s7", "s8"} {
		e := issuerEntry(t, issuer, n, issuer.credential(t, "cli-key", farFromExpiry))
		e.ClientCertExpiresAt = nearExpiry
		putServerEntry(t, n, e)
	}
	var mu sync.Mutex
	bootstrapCredentialFn = func(string, int, string, string, string) (sdk.Credential, error) {
		mu.Lock() // the issuer's helpers take a *testing.T
		defer mu.Unlock()
		return issuer.credential(t, "cli-key", farFromExpiry), nil
	}

	_ = forEachServer(clientConfig.Servers, func(_ string, entry config.ServerEntry) (struct{}, error) {
		_ = NewAPIClientFromEntry(&entry, DefaultTimeout)
		return struct{}{}, nil
	})
}

// TestStreamingPaths401RefreshAndRetry pins the reactive re-auth on the two SSE
// paths that used to bypass it — `shed create` and `shed image pull`.
//
// This was a live bug, not a hypothetical: restarting the dev server (whose
// token store is in-memory) invalidated every minted token, and the next
// `shed create` died with "UNAUTHORIZED: missing or invalid bearer token" while
// `shed list` self-healed. The code carried a comment claiming create was
// covered by its GetInfo pre-flight — but /api/info is bootstrap-EXEMPT in
// token mode, so it answers 200 with a stale credential and can never trigger a
// re-mint. Both streams now route through sendWithReauth like the delete path.
func TestStreamingPaths401RefreshAndRetry(t *testing.T) {
	// One handler for both cases: 401 until the re-minted certificate
	// arrives, then a minimal well-formed SSE stream ending in the terminal
	// event each caller expects.
	newSSEServer := func(t *testing.T, completeEvent string) (*httptest.Server, string, *int) {
		t.Helper()
		hits := 0
		srv, pin := certServer(t, func(w http.ResponseWriter, r *http.Request) {
			hits++
			if presented(r) != "new" {
				w.WriteHeader(http.StatusUnauthorized)
				return
			}
			w.Header().Set("Content-Type", "text/event-stream")
			w.WriteHeader(http.StatusOK)
			_, _ = w.Write([]byte(completeEvent))
		})
		return srv, pin, &hits
	}

	t.Run("create re-mints and retries once", func(t *testing.T) {
		srv, pin, hits := newSSEServer(t, "event: complete\ndata: {\"name\":\"myshed\"}\n\n")
		var mints atomic.Int32
		c := newAPIClientWithSource(srv.URL, pin, certSource("stale", "new", &mints), DefaultTimeout)

		shed, err := c.CreateShedWithProgress(&config.CreateShedRequest{Name: "myshed"}, false, nil)
		if err != nil {
			t.Fatalf("CreateShedWithProgress: %v", err)
		}
		if shed == nil || shed.Name != "myshed" {
			t.Errorf("shed = %+v, want name myshed", shed)
		}
		if mints.Load() != 1 {
			t.Error("the 401 did not trigger a re-mint")
		}
		if *hits != 2 {
			t.Errorf("server hits = %d, want 2 (401 then the retry)", *hits)
		}
	})

	t.Run("image pull re-mints and retries once", func(t *testing.T) {
		srv, pin, hits := newSSEServer(t, "event: complete\ndata: {\"docker_ref\":\"ghcr.io/x/y:v1\"}\n\n")
		var mints atomic.Int32
		c := newAPIClientWithSource(srv.URL, pin, certSource("stale", "new", &mints), DefaultTimeout)

		if _, err := c.PullImageWithProgress("ghcr.io/x/y:v1", "", "", false, false, nil); err != nil {
			t.Fatalf("PullImageWithProgress: %v", err)
		}
		if mints.Load() != 1 {
			t.Error("the 401 did not trigger a re-mint")
		}
		if *hits != 2 {
			t.Errorf("server hits = %d, want 2 (401 then the retry)", *hits)
		}
	})

	// The bound the whole retry policy rests on: a persistent 401 must not
	// re-mint forever. Each refused certificate is rejected once (the retry's
	// too, so the next request does not present it), and nothing is sent a
	// third time.
	t.Run("a persistent 401 re-mints once per refused certificate", func(t *testing.T) {
		hits := 0
		srv, pin := certServer(t, func(w http.ResponseWriter, _ *http.Request) {
			hits++
			w.WriteHeader(http.StatusUnauthorized)
		})
		var mints atomic.Int32
		c := newAPIClientWithSource(srv.URL, pin, certSource("stale", "also-stale", &mints), DefaultTimeout)

		if _, err := c.CreateShedWithProgress(&config.CreateShedRequest{Name: "myshed"}, false, nil); err == nil {
			t.Error("expected the persistent 401 to surface as an error")
		}
		if mints.Load() != 2 {
			t.Errorf("mints = %d, want 2 (one per refused certificate)", mints.Load())
		}
		if hits != 2 {
			t.Errorf("server hits = %d, want 2 (initial + one retry)", hits)
		}
	})
}

// TestDoRequestWithTimeoutReauth covers the long-timeout path (StartShed
// bodyless, CreateShed with a body) going through the shared re-auth policy.
func TestDoRequestWithTimeoutReauth(t *testing.T) {
	type rec struct {
		cert, ctype, body string // cert: the presented certificate's CN
	}
	shedJSON := `{"name":"myshed"}`

	calls := map[string]func(c *APIClient) error{
		"start": func(c *APIClient) error {
			_, err := c.StartShed("myshed")
			return err
		},
		"create": func(c *APIClient) error {
			_, err := c.CreateShed(&config.CreateShedRequest{Name: "myshed"})
			return err
		},
	}

	// newServer answers with the status returned by respond(n) for the n-th
	// request (1-based) and records every request.
	newServer := func(t *testing.T, respond func(n int, w http.ResponseWriter)) (*httptest.Server, string, *[]rec) {
		t.Helper()
		var mu sync.Mutex
		var recs []rec
		srv, pin := certServer(t, func(w http.ResponseWriter, r *http.Request) {
			b, _ := io.ReadAll(r.Body)
			mu.Lock()
			recs = append(recs, rec{presented(r), r.Header.Get("Content-Type"), string(b)})
			n := len(recs)
			mu.Unlock()
			respond(n, w)
		})
		return srv, pin, &recs
	}
	ok := func(w http.ResponseWriter) {
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte(shedJSON))
	}

	countingSource := func(mints *atomic.Int32) *clienttoken.Source { return certSource("stale", "new", mints) }

	for name, call := range calls {
		t.Run(name+"/401 then 200 retries with identical body and new certificate", func(t *testing.T) {
			srv, pin, recs := newServer(t, func(n int, w http.ResponseWriter) {
				if n == 1 {
					w.WriteHeader(http.StatusUnauthorized)
					return
				}
				ok(w)
			})
			var mints atomic.Int32
			c := newAPIClientWithSource(srv.URL, pin, countingSource(&mints), DefaultTimeout)
			if err := call(c); err != nil {
				t.Fatalf("call: %v", err)
			}
			if mints.Load() != 1 {
				t.Errorf("mints = %d, want 1", mints.Load())
			}
			if len(*recs) != 2 {
				t.Fatalf("requests = %d, want 2", len(*recs))
			}
			first, second := (*recs)[0], (*recs)[1]
			if first.cert != "stale" || second.cert != "new" {
				t.Errorf("certificates presented = %q then %q", first.cert, second.cert)
			}
			if first.body != second.body || first.ctype != second.ctype {
				t.Errorf("retry differs: %+v vs %+v", first, second)
			}
			if name == "create" && (second.body == "" || second.ctype != "application/json") {
				t.Errorf("create retry lost body/content-type: %+v", second)
			}
			if name == "start" && (second.body != "" || second.ctype != "") {
				t.Errorf("start must stay bodyless: %+v", second)
			}
		})

		t.Run(name+"/persistent 401 retries once then errors", func(t *testing.T) {
			srv, pin, recs := newServer(t, func(_ int, w http.ResponseWriter) { w.WriteHeader(http.StatusUnauthorized) })
			var mints atomic.Int32
			c := newAPIClientWithSource(srv.URL, pin, countingSource(&mints), DefaultTimeout)
			if err := call(c); err == nil {
				t.Fatal("expected the 401 to surface")
			}
			// One mint per refused certificate (the retry's is rejected too).
			if mints.Load() != 2 || len(*recs) != 2 {
				t.Errorf("mints = %d, requests = %d, want 2 and 2", mints.Load(), len(*recs))
			}
		})

		for _, status := range []int{http.StatusForbidden, http.StatusInternalServerError} {
			t.Run(fmt.Sprintf("%s/%d does not retry", name, status), func(t *testing.T) {
				srv, pin, recs := newServer(t, func(_ int, w http.ResponseWriter) { w.WriteHeader(status) })
				var mints atomic.Int32
				c := newAPIClientWithSource(srv.URL, pin, countingSource(&mints), DefaultTimeout)
				if err := call(c); err == nil {
					t.Fatal("expected an error")
				}
				if mints.Load() != 0 || len(*recs) != 1 {
					t.Errorf("mints = %d, requests = %d, want 0 and 1", mints.Load(), len(*recs))
				}
			})
		}

		t.Run(name+"/transport error does not retry", func(t *testing.T) {
			var hits int32
			ln, err := net.Listen("tcp", "127.0.0.1:0")
			if err != nil {
				t.Fatal(err)
			}
			go func() {
				for {
					conn, err := ln.Accept()
					if err != nil {
						return
					}
					atomic.AddInt32(&hits, 1)
					_ = conn.Close() // closed with no response
				}
			}()
			defer ln.Close()
			var mints atomic.Int32
			// The listener hangs up before any TLS: a transport error.
			c := newAPIClientWithSource("https://"+ln.Addr().String(), "sha256:00", countingSource(&mints), DefaultTimeout)
			if err := call(c); err == nil {
				t.Fatal("expected a transport error")
			}
			if mints.Load() != 0 || atomic.LoadInt32(&hits) != 1 {
				t.Errorf("mints = %d, connections = %d, want 0 and 1", mints.Load(), atomic.LoadInt32(&hits))
			}
		})

		t.Run(name+"/static source does not retry", func(t *testing.T) {
			srv, pin, recs := newServer(t, func(_ int, w http.ResponseWriter) { w.WriteHeader(http.StatusUnauthorized) })
			c := newAPIClientWithSource(srv.URL, pin, certSource("static", "", nil), DefaultTimeout)
			if err := call(c); err == nil {
				t.Fatal("expected an error")
			}
			if len(*recs) != 1 {
				t.Errorf("requests = %d, want 1", len(*recs))
			}
		})
	}

	// The deadline is SHARED by both attempts: the first attempt spends most of
	// it before its 401, so the retry — which would finish well inside a fresh
	// per-attempt budget — must run out of time. Asserting the retry actually
	// reached the server rules out a pass where the deadline expired before it.
	t.Run("deadline shared across attempts expires during the retry", func(t *testing.T) {
		retryEntered := make(chan struct{})
		srv, pin, _ := newServer(t, func(n int, w http.ResponseWriter) {
			if n == 1 {
				time.Sleep(700 * time.Millisecond)
				w.WriteHeader(http.StatusUnauthorized)
				return
			}
			close(retryEntered)
			time.Sleep(1000 * time.Millisecond)
			ok(w)
		})
		var mints atomic.Int32
		c := newAPIClientWithSource(srv.URL, pin, countingSource(&mints), DefaultTimeout)
		err := c.doRequestWithTimeout(http.MethodPost, "/x", nil, nil, 1500*time.Millisecond)
		if err == nil || !strings.Contains(err.Error(), "--timeout") {
			t.Fatalf("err = %v, want the --timeout hint", err)
		}
		if mints.Load() != 1 {
			t.Errorf("mints = %d, want 1", mints.Load())
		}
		select {
		case <-retryEntered:
		default:
			t.Error("the retry never reached the server; the deadline expired before it was sent")
		}
	})
}
