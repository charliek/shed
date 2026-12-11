package main

import (
	"context"
	"crypto/tls"
	"errors"
	"io"
	"log"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/charliek/shed/internal/clienttoken"
	"github.com/charliek/shed/internal/config"
	"github.com/charliek/shed/internal/servertls"
	"github.com/charliek/shed/internal/tunnels"
	"github.com/charliek/shed/sdk"
	sdkbootstrap "github.com/charliek/shed/sdk/bootstrap"
)

// The dispatch gate on the production paths (plan 047 U1, U2): an entry that
// must present a client certificate sends nothing without one, and nothing
// over plain http; an entry the client refuses dials nothing on any command.
// Each test counts the TCP connections its listener accepts, so "nothing was
// sent" means no connection, not merely no request.

// countingServer is a plain-http server that counts the connections it
// accepts and answers as an open server with no sheds.
func countingServer(t *testing.T) (*httptest.Server, *atomic.Int32) {
	t.Helper()
	var accepted atomic.Int32
	srv := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		switch r.URL.Path {
		case "/api/info":
			_, _ = io.WriteString(w, `{"name":"srv","http_port":0,"ssh_port":2222,"auth_mode":"open"}`)
		case "/api/sheds":
			_, _ = io.WriteString(w, `{"sheds":[]}`)
		default:
			w.WriteHeader(http.StatusNotFound)
			_, _ = io.WriteString(w, `{"error":{"code":"SHED_NOT_FOUND","message":"not found"}}`)
		}
	}))
	srv.Listener = acceptCounter{Listener: srv.Listener, n: &accepted}
	srv.Start()
	t.Cleanup(srv.Close)
	return srv, &accepted
}

// TestMTLSEntryWithFailedEnrolmentSendsNothing: an mtls entry holding no
// certificate whose enrolment fails (ssh cannot complete it: not a refusal)
// sends nothing. Every request path of the CLI returns the enrolment's error,
// and so does a tunnel's auth probe, and the server accepts no connection.
func TestMTLSEntryWithFailedEnrolmentSendsNothing(t *testing.T) {
	testClientConfig(t)
	m := newMTLSServer(t)
	entry := config.ServerEntry{Host: "127.0.0.1", SSHPort: 2222, APIURL: m.srv.URL, TLSCertFingerprint: m.pin,
		AuthMode: config.AuthModeMTLS}
	putServerEntry(t, "srv", entry)
	sshErr := errors.New("sdk/bootstrap: ssh exited 255: ssh: connect to host 127.0.0.1 port 2222: Connection refused")
	calls, _ := stubBootstrapIdentity(sdk.Credential{}, sshErr)

	c := NewAPIClientFromNamedEntry("srv", &entry, DefaultTimeout)
	if _, err := c.GetInfo(); !errors.Is(err, sshErr) {
		t.Errorf("GetInfo = %v, want the enrolment's error", err)
	}
	if _, err := c.ListSheds(); !errors.Is(err, sshErr) {
		t.Errorf("ListSheds = %v, want the enrolment's error", err)
	}
	if err := c.DeleteShedWithProgress("dev", nil); !errors.Is(err, sshErr) {
		t.Errorf("DeleteShedWithProgress = %v, want the enrolment's error", err)
	}
	if status, _ := c.Status(); status != serverStatusOffline {
		t.Errorf("Status = %q, want offline", status)
	}

	target, err := connectTargetFromEntry("srv", &entry)
	if err != nil {
		t.Fatalf("connectTargetFromEntry: %v", err)
	}
	source := tunnelCredentialSource(c, "srv", &entry, target)
	if source == nil {
		t.Fatal("an mtls entry got no tunnel credential source")
	}
	if err := probeConnectAuth(target, source, "dev"); err == nil || !strings.Contains(err.Error(), "Connection refused") {
		t.Errorf("probeConnectAuth = %v, want the enrolment's error", err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	if _, err := tunnels.NewConnectClient(target, source).Dial(ctx, "dev", 8080); !errors.Is(err, sshErr) {
		t.Errorf("Dial = %v, want the enrolment's error", err)
	}

	if calls.Load() == 0 {
		t.Fatal("no enrolment was attempted: the test proves nothing")
	}
	if got := m.accepted.Load(); got != 0 {
		t.Errorf("the server accepted %d connection(s), want 0 (a request without a certificate)", got)
	}
}

// TestMTLSEntryOnPlainHTTPSendsNothing: an mtls entry whose api_url is plain
// http, with a pin or without, holding a valid certificate, is a refused
// client (config.RefusedMTLSUnpinned): no request path of the CLI and no
// tunnel sends anything, nothing is enrolled, and the server accepts no
// connection. The negative control is the same entry over its pinned https
// endpoint, which is reached.
func TestMTLSEntryOnPlainHTTPSendsNothing(t *testing.T) {
	for _, pinned := range []bool{true, false} {
		name := "no pin"
		if pinned {
			name = "a pin over plain http"
		}
		t.Run(name, func(t *testing.T) {
			testClientConfig(t)
			m := newMTLSServer(t)
			plain, accepted := countingServer(t)
			entry := mtlsEntry(t, m, "srv", m.credential(t, "cli-key", farFromExpiry))
			entry.APIURL = plain.URL
			if !pinned {
				entry.TLSCertFingerprint = ""
			}
			putServerEntry(t, "srv", entry)
			calls, _ := stubBootstrapIdentity(sdk.Credential{}, errors.New("test: the bootstrap must not run"))

			c := NewAPIClientFromNamedEntry("srv", &entry, DefaultTimeout)
			_, err := c.GetInfo()
			if r, ok := config.AsEntryRefused(err); !ok || r.Kind != config.RefusedMTLSUnpinned {
				t.Fatalf("GetInfo = %v, want the RefusedMTLSUnpinned refusal", err)
			}
			if _, err := c.ListSheds(); !clienttoken.IsRefusal(err) {
				t.Errorf("ListSheds = %v, want the refusal", err)
			}
			if err := c.DeleteShedWithProgress("dev", nil); !clienttoken.IsRefusal(err) {
				t.Errorf("DeleteShedWithProgress = %v, want the refusal", err)
			}
			if status, _ := c.Status(); status != serverStatusRefused {
				t.Errorf("Status = %q, want refused", status)
			}
			if _, err := connectTargetFromEntry("srv", &entry); err == nil {
				t.Error("connectTargetFromEntry built a tunnel target")
			} else if r, ok := config.AsEntryRefused(err); !ok || r.Kind != config.RefusedMTLSUnpinned {
				t.Errorf("connectTargetFromEntry = %v, want the RefusedMTLSUnpinned refusal", err)
			}
			if calls.Load() != 0 {
				t.Errorf("the bootstrap ran %d time(s), want 0", calls.Load())
			}
			if got := accepted.Load(); got != 0 {
				t.Errorf("the plain listener accepted %d connection(s), want 0", got)
			}

			// The negative control: the same entry over its pinned endpoint.
			entry.APIURL, entry.TLSCertFingerprint = m.srv.URL, m.pin
			if _, err := NewAPIClientFromNamedEntry("srv", &entry, DefaultTimeout).GetInfo(); err != nil || m.accepted.Load() == 0 {
				t.Fatalf("negative control (pinned https) = %v, %d connection(s): the test proves nothing", err, m.accepted.Load())
			}
		})
	}
}

// TestRefusedEntryConsoleExecSSHConfigDialNothing (U2): with the only entry
// refused (no auth_mode), `shed console`, `shed exec` and `shed ssh-config`
// (one shed, and all), with and without --server and with the shed cached
// under that entry, fail with the refusal, send no request, run no ssh and no
// enrolment. The negative control is the same entry with auth_mode open,
// whose server is reached.
func TestRefusedEntryConsoleExecSSHConfigDialNothing(t *testing.T) {
	commands := []struct {
		name string
		run  func() error
	}{
		{"console", func() error { return runConsole(nil, []string{"dev"}) }},
		{"exec", func() error { return runExec(nil, []string{"dev", "true"}) }},
		{"ssh-config for one shed", func() error { return runSSHConfig(nil, []string{"dev"}) }},
		{"ssh-config for all sheds", func() error { return runSSHConfig(nil, nil) }},
	}
	setup := func(t *testing.T, mode, flag string) (*atomic.Int32, *atomic.Int32, *atomic.Int32) {
		t.Helper()
		testClientConfig(t)
		origServer, origExec := serverFlag, execSSH
		t.Cleanup(func() { serverFlag, execSSH = origServer, origExec })
		serverFlag = flag
		var execs atomic.Int32
		execSSH = func(string, []string, []string) error {
			execs.Add(1)
			return errors.New("test: ssh must not run")
		}
		srv, accepted := countingServer(t)
		putServerEntry(t, "srv", config.ServerEntry{Host: "127.0.0.1", SSHPort: 2222, APIURL: srv.URL, AuthMode: mode})
		if err := clientConfig.Update(func(c *config.ClientConfig) {
			c.DefaultServer = "srv"
			c.CacheShed("dev", "srv", "")
		}); err != nil {
			t.Fatal(err)
		}
		calls, _ := stubBootstrapIdentity(sdk.Credential{}, errors.New("test: the bootstrap must not run"))
		return accepted, &execs, calls
	}

	for _, flag := range []string{"", "srv"} {
		for _, cmd := range commands {
			t.Run(cmd.name+" --server="+flag, func(t *testing.T) {
				accepted, execs, calls := setup(t, "", flag)
				var err error
				stderr := captureStderr(t, func() { _ = captureStdout(t, func() { err = cmd.run() }) })
				if err == nil {
					t.Fatal("the command succeeded on a refused entry")
				}
				if cmd.name == "ssh-config for all sheds" {
					// It fails because no server answered, and prints the
					// refusal itself.
					const want = `server entry "srv" records no auth mode this client can use (no auth_mode)`
					if !strings.Contains(stderr, want) {
						t.Errorf("stderr = %q, want the refusal %q", stderr, want)
					}
				} else if r, ok := config.AsEntryRefused(err); !ok || r.Kind != config.RefusedAuthModeUnknown {
					t.Errorf("error = %v, want the RefusedAuthModeUnknown refusal", err)
				}
				if n := accepted.Load(); n != 0 {
					t.Errorf("the server accepted %d connection(s), want 0", n)
				}
				if n := execs.Load(); n != 0 {
					t.Errorf("ssh ran %d time(s), want 0", n)
				}
				if n := calls.Load(); n != 0 {
					t.Errorf("the bootstrap ran %d time(s), want 0", n)
				}
			})
		}
	}

	t.Run("negative control: auth_mode open reaches the server", func(t *testing.T) {
		accepted, _, _ := setup(t, config.AuthModeOpen, "")
		_ = captureStderr(t, func() { _ = captureStdout(t, func() { _ = runConsole(nil, []string{"dev"}) }) })
		if accepted.Load() == 0 {
			t.Fatal("an open entry's console reached nothing: the test proves nothing")
		}
	})
}

// TestUnusableRenewalKeepsTheHeldCertificateOfAnIdentityEntry: an entry with
// an identity file holds a certificate for that key, in its renewal window.
// The renewal is answered with a certificate the SDK cannot use. That is an
// unusable issuance, decided against the key the entry enrolled with: the
// client keeps the certificate it holds and the request is sent with it. (Had
// the key been dropped with the error, the issuance would be decided against
// no key, the identity check would fail, and the entry would be refused.)
func TestUnusableRenewalKeepsTheHeldCertificateOfAnIdentityEntry(t *testing.T) {
	testClientConfig(t)
	m := newMTLSServer(t)
	key := writeKey(t, t.TempDir(), "id_work")
	certPEM, keyPEM, serial := m.issueForSubject(t, keyFingerprint(t, key), testUser, farFromExpiry)
	entry := mtlsEntry(t, m, "srv", bundleOf(m.pin, certPEM, keyPEM, serial, farFromExpiry))
	entry.IdentityFile = key
	entry.ClientCertExpiresAt = time.Now().Add(time.Hour) // in the renewal window
	putServerEntry(t, "srv", entry)
	calls, _ := stubBootstrapIdentity(sdk.Credential{},
		&sdkbootstrap.UnusableCertificateError{Err: errors.New("sdk/bootstrap: parse issued certificate: test")})

	c := NewAPIClientFromNamedEntry("srv", &entry, DefaultTimeout)
	if _, err := c.GetInfo(); err != nil {
		t.Fatalf("GetInfo = %v, want the request sent with the held certificate", err)
	}
	if calls.Load() == 0 {
		t.Fatal("no renewal was attempted: the test proves nothing")
	}
	if got := m.lastSerial.Load().(string); !strings.EqualFold(got, serial) {
		t.Errorf("the request presented serial %q, want the held %q", got, serial)
	}
	if err := c.tokens.Err(); err != nil {
		t.Errorf("the client was ended: %v", err)
	}
}

// TestCertificateSourceIsRefusedOffPinnedHTTPS: a client built with a source
// that must present a client certificate, on a base URL that is not pinned
// https (plain http, or https with no pin), is refused when it is built,
// whoever built it, and dials nothing (neon 1). Negative control: an open
// entry's source on the same plain-http listener reaches it.
func TestCertificateSourceIsRefusedOffPinnedHTTPS(t *testing.T) {
	srv, accepted := countingServer(t)
	addr := strings.TrimPrefix(srv.URL, "http://")
	for _, tc := range []struct{ name, baseURL, pin string }{
		{"plain http with a pin", srv.URL, "sha256:00"},
		{"plain http with no pin", srv.URL, ""},
		{"https with no pin", "https://" + addr, ""},
	} {
		t.Run(tc.name, func(t *testing.T) {
			before := accepted.Load()
			c := newAPIClientWithSource(tc.baseURL, tc.pin, certSource("held", "next", nil), DefaultTimeout)
			_, err := c.GetInfo()
			var unpinned *unpinnedCertificateError
			if !errors.As(err, &unpinned) || !clienttoken.IsRefusal(err) {
				t.Errorf("GetInfo = %v, want the unpinned-certificate refusal", err)
			}
			if _, err := c.newHTTPClient(0).Get(tc.baseURL + "/api/info"); !errors.As(err, &unpinned) {
				t.Errorf("newHTTPClient: err = %v, want the unpinned-certificate refusal", err)
			}
			if n := accepted.Load() - before; n != 0 {
				t.Errorf("the listener accepted %d connection(s), want 0", n)
			}
		})
	}
	t.Run("an open source reaches plain http (control)", func(t *testing.T) {
		before := accepted.Load()
		c := newAPIClientWithSource(srv.URL, "", clienttoken.None(), DefaultTimeout)
		if _, err := c.GetInfo(); err != nil {
			t.Fatalf("GetInfo: %v", err)
		}
		if accepted.Load() == before {
			t.Error("the open client reached nothing: the test proves nothing")
		}
	})
}

// TestBundleWithNoPinnedHTTPSIsNeitherPresentedNorSaved: a bootstrap bundle
// that names no https port (only an http_port), or no TLS pin, is refused by
// the add before the certificate is presented anywhere (neon 1): no listener
// accepts a connection, and nothing is saved. The http_port is never used for
// the api_url. Negative control: the same bundle with its https port is
// taken.
func TestBundleWithNoPinnedHTTPSIsNeitherPresentedNorSaved(t *testing.T) {
	if got := apiURLFromBundle("127.0.0.1", sdk.Bundle{HTTPPort: 8080}, 0); got != "" {
		t.Errorf("apiURLFromBundle with only an http_port = %q, want \"\"", got)
	}
	if got := apiURLFromBundle("127.0.0.1", sdk.Bundle{HTTPPort: 8080, HTTPSPort: 8443}, 0); got != "https://127.0.0.1:8443" {
		t.Errorf("apiURLFromBundle with both = %q, want the https endpoint (control)", got)
	}

	for _, tc := range []struct {
		name    string
		mutate  func(b *sdk.Bundle, plainPort int)
		control bool
	}{
		{"no https port, an http_port", func(b *sdk.Bundle, p int) { b.HTTPSPort, b.HTTPPort = 0, p }, false},
		{"a negative https port, an http_port", func(b *sdk.Bundle, p int) { b.HTTPSPort, b.HTTPPort = -1, p }, false},
		{"no TLS pin", func(b *sdk.Bundle, p int) { b.TLSCertFingerprint, b.HTTPPort = "", p }, false},
		{"the https port (control)", func(b *sdk.Bundle, p int) { b.HTTPPort = p }, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			cfgPath := testClientConfig(t)
			withCleanAddFlags(t)
			serverAddTrustTOFU, serverAddName = true, "srv"
			m := newMTLSServer(t)
			plain, plainAccepted := countingServer(t)
			_, plainPort := hostPort(t, plain.URL)
			bundle := mtlsCredentialFor(t, m)
			tc.mutate(&bundle.Bundle, plainPort)
			hostKey, _ := testHostKey(t)
			stubHostKeyScan(t, hostKey, nil)
			stubBootstrapIdentity(bundle, nil)

			var err error
			_ = captureStdout(t, func() { err = runServerAdd(nil, []string{"127.0.0.1"}) })
			if tc.control {
				if err != nil {
					t.Fatalf("add = %v, want the bundle taken", err)
				}
				if m.accepted.Load() == 0 {
					t.Error("the pinned server accepted nothing: the test proves nothing")
				}
				return
			}
			if !errors.Is(err, errBundleNotPinnedHTTPS) {
				t.Fatalf("add = %v, want errBundleNotPinnedHTTPS", err)
			}
			if n := m.accepted.Load() + plainAccepted.Load(); n != 0 {
				t.Errorf("%d connection(s) accepted, want 0", n)
			}
			if _, statErr := os.Stat(cfgPath); !os.IsNotExist(statErr) {
				t.Errorf("config.yaml was written (err=%v)", statErr)
			}
		})
	}
}

// TestMTLSClientSendsNothingToAServerThatDoesNotAsk: holding a certificate is
// not presenting it (sol 2). A pinned TLS server that does not ask for a
// client certificate completes the handshake and gets no request from the
// CLI's clients: every request path fails locally. Negative control: an open
// entry's client is not held to it and reaches the same server.
func TestMTLSClientSendsNothingToAServerThatDoesNotAsk(t *testing.T) {
	var requests atomic.Int32
	srv := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		requests.Add(1)
		w.Header().Set("Content-Type", "application/json")
		_, _ = io.WriteString(w, `{"name":"srv","http_port":0,"ssh_port":2222,"auth_mode":"open"}`)
	}))
	srv.TLS = &tls.Config{ClientAuth: tls.NoClientCert}
	srv.Config.ErrorLog = log.New(io.Discard, "", 0)
	srv.StartTLS()
	t.Cleanup(srv.Close)
	pin := servertls.Fingerprint(srv.Certificate().Raw)

	c := newAPIClientWithSource(srv.URL, pin, certSource("held", "next", nil), DefaultTimeout)
	if _, err := c.GetInfo(); !errors.Is(err, servertls.ErrClientCertificateNotPresented) {
		t.Errorf("GetInfo = %v, want ErrClientCertificateNotPresented", err)
	}
	if _, err := c.StartShed("dev"); !errors.Is(err, servertls.ErrClientCertificateNotPresented) {
		t.Errorf("StartShed = %v, want ErrClientCertificateNotPresented", err)
	}
	if _, err := c.newHTTPClient(0).Get(srv.URL + "/api/info"); !errors.Is(err, servertls.ErrClientCertificateNotPresented) {
		t.Errorf("newHTTPClient: err = %v, want ErrClientCertificateNotPresented", err)
	}
	if n := requests.Load(); n != 0 {
		t.Errorf("the server saw %d request(s), want 0", n)
	}

	t.Run("an open client reaches it (control)", func(t *testing.T) {
		open := newAPIClientWithSource(srv.URL, pin, clienttoken.None(), DefaultTimeout)
		if _, err := open.GetInfo(); err != nil {
			t.Fatalf("GetInfo: %v", err)
		}
		if requests.Load() == 0 {
			t.Error("the open client reached nothing: the test proves nothing")
		}
	})
}

// TestServerRejectionThenFailedMintSendsNothingMore: the production rejection
// path records a Reject (sol 3, neon 3). The server turns away a certificate
// that is valid by its dates (revoked), the reactive renewal fails, and the
// next request fails in Ready with nothing dialled: the rejected certificate
// is not presented again. Negative control: the same failing renewal with a
// certificate the server accepts sends both requests.
func TestServerRejectionThenFailedMintSendsNothingMore(t *testing.T) {
	for _, rejected := range []bool{true, false} {
		name := "a rejected certificate"
		if !rejected {
			name = "an accepted certificate (control)"
		}
		t.Run(name, func(t *testing.T) {
			testClientConfig(t)
			m := newMTLSServer(t)
			cred := m.credential(t, "cli-key", farFromExpiry)
			entry := mtlsEntry(t, m, "srv", cred)
			putServerEntry(t, "srv", entry)
			if rejected {
				m.revoke(cred.Bundle.CertSerial)
			}
			mintErr := errors.New("sdk/bootstrap: ssh exited 255: ssh: connect to host 127.0.0.1 port 2222: operation timed out")
			calls, _ := stubBootstrapIdentity(sdk.Credential{}, mintErr)

			e := clientConfig.Servers["srv"]
			c := NewAPIClientFromEntry(&e, DefaultTimeout)
			_, first := c.GetInfo()
			// Requests, not only connections: a pooled connection carries a
			// second request without a new dial.
			connsAfterFirst, reqsAfterFirst := m.accepted.Load(), m.requests.Load()
			_, second := c.GetInfo()

			if !rejected {
				if first != nil || second != nil {
					t.Fatalf("GetInfo = %v, %v; want both answered", first, second)
				}
				if got := m.requests.Load(); got != 2 {
					t.Errorf("the server saw %d request(s), want 2", got)
				}
				return
			}
			if first == nil {
				t.Fatal("the first GetInfo succeeded with a revoked certificate")
			}
			if !errors.Is(second, mintErr) {
				t.Errorf("the second GetInfo = %v, want the renewal's error from Ready", second)
			}
			if n := m.accepted.Load() - connsAfterFirst; n != 0 {
				t.Errorf("the second request dialled %d connection(s), want 0", n)
			}
			if n := m.requests.Load() - reqsAfterFirst; n != 0 {
				t.Errorf("the second GetInfo sent %d request(s), want 0 (the rejected certificate presented again)", n)
			}
			if got := calls.Load(); got < 2 {
				t.Errorf("renewals = %d, want one per request (2)", got)
			}
		})
	}
}

// TestRetryNeverPresentsAnExpiredRenewal: the retry after a rejection passes
// the same check as the first send (sol r2 finding 1). The server turns away
// the certificate held (a 401), and the renewal returns a certificate whose
// leaf is already past its NotAfter by this client's clock (clock skew, a
// short TTL): the retry is not sent, and nothing is dialled for it. Negative
// control: a renewal that returns a valid certificate is retried and
// answered.
func TestRetryNeverPresentsAnExpiredRenewal(t *testing.T) {
	for _, expired := range []bool{true, false} {
		name := "the renewal returns an expired leaf"
		if !expired {
			name = "the renewal returns a valid leaf (control)"
		}
		t.Run(name, func(t *testing.T) {
			testClientConfig(t)
			m := newMTLSServer(t)
			held := m.credential(t, "cli-key", farFromExpiry)
			putServerEntry(t, "srv", mtlsEntry(t, m, "srv", held))
			m.revoke(held.Bundle.CertSerial)
			ttl := farFromExpiry
			if expired {
				ttl = alreadyExpired
			}
			mints := stubBootstrap(func() sdk.Credential { return m.credential(t, "cli-key", ttl) })

			e := clientConfig.Servers["srv"]
			c := NewAPIClientFromEntry(&e, DefaultTimeout)
			_, err := c.GetInfo()
			if mints.Load() == 0 {
				t.Fatal("no renewal ran: the test proves nothing")
			}
			if !expired {
				if err != nil {
					t.Fatalf("GetInfo = %v, want the retry answered", err)
				}
				if got := m.requests.Load(); got != 2 {
					t.Errorf("the server saw %d request(s), want 2", got)
				}
				return
			}
			if !errors.Is(err, clienttoken.ErrCertificateExpired) {
				t.Errorf("GetInfo = %v, want ErrCertificateExpired", err)
			}
			if got := m.accepted.Load(); got != 1 {
				t.Errorf("the server accepted %d connection(s), want 1 (the retry must dial nothing)", got)
			}
			if got := m.requests.Load(); got != 1 {
				t.Errorf("the server saw %d request(s), want 1", got)
			}
		})
	}
}

// TestRefusedRetryIsNotPresentedAgain: the retry's certificate, turned away
// too, is rejected in its turn (neon PR 3 finding 3). The server refuses the
// held certificate A (a 401), the re-mint returns B, and the retry with B is
// refused as well: no third send is made, and the next request does not
// present B. When the next renewal fails it sends nothing; when it returns C,
// C is the one certificate it presents. Negative control (the same sequence
// before the fix): the next request presented B again, the server saw one more
// request, and B was refused once more.
func TestRefusedRetryIsNotPresentedAgain(t *testing.T) {
	for _, nextFails := range []bool{true, false} {
		name := "the next renewal fails: nothing is sent"
		if !nextFails {
			name = "the next renewal returns C: only C is presented"
		}
		t.Run(name, func(t *testing.T) {
			testClientConfig(t)
			m := newMTLSServer(t)
			a := m.credential(t, "cli-key", farFromExpiry)
			b := m.credential(t, "cli-key", farFromExpiry)
			cc := m.credential(t, "cli-key", farFromExpiry)
			putServerEntry(t, "srv", mtlsEntry(t, m, "srv", a))
			m.revoke(a.Bundle.CertSerial, b.Bundle.CertSerial)
			mintErr := errors.New("sdk/bootstrap: ssh exited 255: ssh: connect to host 127.0.0.1 port 2222: operation timed out")
			var mints atomic.Int32
			bootstrapCredentialFn = func(string, int, string, string, string) (sdk.Credential, error) {
				switch mints.Add(1) {
				case 1:
					return b, nil
				default:
					if nextFails {
						return sdk.Credential{}, mintErr
					}
					return cc, nil
				}
			}

			e := clientConfig.Servers["srv"]
			c := NewAPIClientFromEntry(&e, DefaultTimeout)
			if _, err := c.GetInfo(); err == nil {
				t.Fatal("the first GetInfo succeeded with A and B both refused")
			}
			if got := m.requests.Load(); got != 2 {
				t.Fatalf("the first GetInfo sent %d request(s), want 2 (A, then B once)", got)
			}
			if got := m.lastSerial.Load(); got != b.Bundle.CertSerial {
				t.Fatalf("the retry presented %v, want B %s", got, b.Bundle.CertSerial)
			}
			_, second := c.GetInfo()
			if nextFails {
				if !errors.Is(second, mintErr) {
					t.Errorf("the second GetInfo = %v, want the renewal's error", second)
				}
				if got := m.requests.Load(); got != 2 {
					t.Errorf("the server saw %d request(s), want 2: B was presented again", got)
				}
				return
			}
			if second != nil {
				t.Fatalf("the second GetInfo = %v, want C answered", second)
			}
			if got := m.requests.Load(); got != 3 {
				t.Errorf("the server saw %d request(s), want 3: the second GetInfo presented B before C", got)
			}
			if got := m.lastSerial.Load(); got != cc.Bundle.CertSerial {
				t.Errorf("the second GetInfo presented %v, want C %s", got, cc.Bundle.CertSerial)
			}
		})
	}
}

// idleCloseCounter forwards to the client's transport and counts the calls to
// CloseIdleConnections.
type idleCloseCounter struct {
	http.RoundTripper
	n atomic.Int32
}

func (r *idleCloseCounter) CloseIdleConnections() {
	r.n.Add(1)
	if t, ok := r.RoundTripper.(interface{ CloseIdleConnections() }); ok {
		t.CloseIdleConnections()
	}
}

// TestFailedReMintStillDropsIdleConnections: a pooled connection carries the
// handshake identity the server just refused, so it is dropped whether or not
// the re-mint works (neon PR 3 finding 3). Rows: the re-mint fails, and the
// re-mint succeeds. Negative control: before the fix, a failed re-mint
// returned before the idle connections were closed.
func TestFailedReMintStillDropsIdleConnections(t *testing.T) {
	for _, mintFails := range []bool{true, false} {
		name := "the re-mint fails"
		if !mintFails {
			name = "the re-mint succeeds"
		}
		t.Run(name, func(t *testing.T) {
			testClientConfig(t)
			m := newMTLSServer(t)
			held := m.credential(t, "cli-key", farFromExpiry)
			putServerEntry(t, "srv", mtlsEntry(t, m, "srv", held))
			m.revoke(held.Bundle.CertSerial)
			if mintFails {
				stubBootstrapIdentity(sdk.Credential{}, errors.New("sdk/bootstrap: ssh exited 255: operation timed out"))
			} else {
				stubBootstrap(func() sdk.Credential { return m.credential(t, "cli-key", farFromExpiry) })
			}

			e := clientConfig.Servers["srv"]
			c := NewAPIClientFromEntry(&e, DefaultTimeout)
			counter := &idleCloseCounter{RoundTripper: c.transport}
			c.transport = counter
			_, err := c.GetInfo()
			if mintFails == (err == nil) {
				t.Fatalf("GetInfo = %v, mintFails %v", err, mintFails)
			}
			if got := counter.n.Load(); got != 1 {
				t.Errorf("idle connections closed %d time(s), want 1", got)
			}
		})
	}
}

// TestCLIAlertBeforePresentationRefusesNothing: through the CLI's request
// path, a certificate-shaped TLS alert answering the ClientHello (before any
// certificate was presented) is no refusal (neon PR 3 finding 3): nothing is
// re-minted and the held certificate is not rejected. Negative control: before
// the fix the alert was classified as a refusal and the held certificate
// re-minted.
func TestCLIAlertBeforePresentationRefusesNothing(t *testing.T) {
	testClientConfig(t)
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
				_, _ = conn.Read(buf)                                             // the ClientHello
				_, _ = conn.Write([]byte{0x15, 0x03, 0x03, 0x00, 0x02, 0x02, 42}) // fatal bad_certificate
			}()
		}
	}()
	m := newMTLSServer(t) // its CA issues the certificate; its listener is not dialled
	entry := mtlsEntry(t, m, "srv", m.credential(t, "cli-key", farFromExpiry))
	entry.APIURL = "https://" + ln.Addr().String()
	putServerEntry(t, "srv", entry)
	calls, _ := stubBootstrapIdentity(sdk.Credential{}, errors.New("no mint expected"))

	e := clientConfig.Servers["srv"]
	c := NewAPIClientFromEntry(&e, DefaultTimeout)
	_, err = c.GetInfo()
	if err == nil || !strings.Contains(err.Error(), "bad certificate") {
		t.Fatalf("GetInfo = %v, want the alert", err)
	}
	if n := calls.Load(); n != 0 {
		t.Errorf("%d re-mint(s), want 0: an alert before presentation was taken as a refusal", n)
	}
}
