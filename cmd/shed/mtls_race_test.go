package main

import (
	"net/http"
	"os"
	"path/filepath"
	"sync"
	"testing"

	"github.com/charliek/shed/internal/clienttoken"
	"github.com/charliek/shed/internal/config"
	"github.com/charliek/shed/sdk"
)

// ---------------------------------------------------------------------------
// Capture-vs-transmit.
//
// A request records the credential generation it is about to use, so that a
// rejection can be answered with "re-mint the thing that just failed" rather
// than "re-mint whatever is current". That recording is only meaningful if the
// generation recorded is the generation actually SENT — and a request sends its
// credential through two channels that, left to themselves, read the live
// source at two different moments: the Authorization header when the request is
// assembled, and the client certificate when the TLS stack runs the handshake.
//
// A refresh landing between those reads makes a request transmit generation N+1
// while having recorded N. The rejection is then attributed to N, Refresh(N)
// sees N as already superseded and mints nothing, and the single retry re-sends
// the very credential the server just rejected.
//
// These tests force that interleaving deterministically — the refresh runs
// inside the send hook, strictly between the capture and the transmission — and
// assert what the SERVER observed.
// ---------------------------------------------------------------------------

// refreshOnce returns a send wrapper that advances the client's credential
// exactly once, on the first send, after sendWithReauth has already captured.
// That is precisely the window the pinning closes.
func refreshOnce(t *testing.T, c *APIClient) func() {
	t.Helper()
	var once sync.Once
	return func() {
		once.Do(func() {
			_, gen := c.tokens.Current()
			if _, err := c.tokens.Refresh(gen); err != nil {
				t.Errorf("forced concurrent refresh: %v", err)
			}
		})
	}
}

// TestRequestTransmitsTheGenerationItRecorded covers the channel a credential
// travels on (the TLS handshake).
func TestRequestTransmitsTheGenerationItRecorded(t *testing.T) {
	// The mtls half: the certificate is chosen by the TLS stack during the
	// handshake, long after the request was built. This is the channel that had
	// no per-request identity at all.
	t.Run("mtls: the handshake presents the captured certificate", func(t *testing.T) {
		testClientConfig(t)
		m := newMTLSServer(t)

		captured := m.credential(t, "cli-key", farFromExpiry)
		putServerEntry(t, "srv", mtlsEntry(t, m, "srv", captured))

		racing := m.credential(t, "cli-key", farFromExpiry)
		if racing.Bundle.CertSerial == captured.Bundle.CertSerial {
			t.Fatal("test setup: the two credentials must be distinguishable by serial")
		}
		mints := stubBootstrap(func() sdk.Credential { return racing })

		e := clientConfig.Servers["srv"]
		c := NewAPIClientFromEntry(&e, DefaultTimeout)
		race := refreshOnce(t, c)

		resp, err := c.sendWithReauth(func(cred clienttoken.Credential) (*http.Response, error) {
			race() // a concurrent refresh lands AFTER the capture, BEFORE the handshake
			return c.sendRequest(http.MethodGet, "/api/info", nil, cred)
		}, connectFailure)
		if err != nil {
			t.Fatalf("request: %v", err)
		}
		defer resp.Body.Close()

		if got := mints.Load(); got != 1 {
			t.Fatalf("mints = %d, want 1 (only the forced race); a second mint means the retry fired", got)
		}
		if got := m.requests.Load(); got != 1 {
			t.Errorf("server saw %d requests, want 1 — the captured certificate should have been accepted first time", got)
		}
		if got := m.lastSerial.Load().(string); got != captured.Bundle.CertSerial {
			t.Errorf("the handshake presented serial %s, want the CAPTURED %s (the racing mint was %s) — "+
				"the request transmitted a generation it had not recorded",
				got, captured.Bundle.CertSerial, racing.Bundle.CertSerial)
		}
		if resp.StatusCode != http.StatusOK {
			t.Errorf("status = %d, want 200", resp.StatusCode)
		}
	})
}

// TestReauthRetriesWithTheCredentialRefreshReturned: when a caller's generation
// HAS been superseded, Refresh deliberately mints nothing and hands back the
// current credential. The retry must then use that returned credential — which
// is only possible because it is threaded through rather than re-read.
func TestReauthRetriesWithTheCredentialRefreshReturned(t *testing.T) {
	testClientConfig(t)
	m := newMTLSServer(t)

	stale := m.credential(t, "cli-key", farFromExpiry)
	putServerEntry(t, "srv", mtlsEntry(t, m, "srv", stale))

	replacement := m.credential(t, "cli-key", farFromExpiry)
	mints := stubBootstrap(func() sdk.Credential { return replacement })

	e := clientConfig.Servers["srv"]
	c := NewAPIClientFromEntry(&e, DefaultTimeout)

	// The captured generation is refused per-request (the server's real mtls
	// posture: the handshake succeeds, the identity is re-checked and denied).
	m.revoke(stale.Bundle.CertSerial)

	if _, err := c.GetInfo(); err != nil {
		t.Fatalf("GetInfo should have recovered: %v", err)
	}
	if got := mints.Load(); got != 1 {
		t.Errorf("mints = %d, want exactly 1", got)
	}
	if got := m.lastSerial.Load().(string); got != replacement.Bundle.CertSerial {
		t.Errorf("the retry presented %s, want the re-minted %s", got, replacement.Bundle.CertSerial)
	}
}

// TestMismatchedStoredPairReEnrolls: a credential store left holding a
// certificate and a key that do not go together — a crash between the two
// renames of a rotation — must behave exactly like a missing one. Failing
// instead would leave the user with an entry that cannot be used and cannot be
// repaired without deleting files by hand.
func TestMismatchedStoredPairReEnrolls(t *testing.T) {
	testClientConfig(t)
	m := newMTLSServer(t)

	stored := m.credential(t, "cli-key", farFromExpiry)
	entry := mtlsEntry(t, m, "srv", stored)
	// Replace the key with another enrollment's, leaving the certificate alone.
	other := m.credential(t, "cli-key", farFromExpiry)
	if err := os.WriteFile(entry.ClientKeyFile, other.KeyPEM, 0600); err != nil {
		t.Fatal(err)
	}
	putServerEntry(t, "srv", entry)

	issued := m.credential(t, "cli-key", farFromExpiry)
	mints := stubBootstrap(func() sdk.Credential { return issued })

	e := clientConfig.Servers["srv"]
	c := NewAPIClientFromEntry(&e, DefaultTimeout)
	if _, err := c.GetInfo(); err != nil {
		t.Fatalf("a mismatched stored pair must re-enroll, not fail: %v", err)
	}
	if got := mints.Load(); got != 1 {
		t.Errorf("mints = %d, want 1", got)
	}
	if got := m.lastSerial.Load().(string); got != issued.Bundle.CertSerial {
		t.Errorf("presented serial %s, want the freshly enrolled %s", got, issued.Bundle.CertSerial)
	}
	// The store is consistent again.
	stampedCert := filepath.Join(config.ServerCredsDir("srv"), "client.pem")
	stampedKey := filepath.Join(config.ServerCredsDir("srv"), "client.key")
	if _, err := config.LoadClientCredentials("srv", stampedCert, stampedKey); err != nil {
		t.Errorf("the re-enrolled pair does not load: %v", err)
	}
}
