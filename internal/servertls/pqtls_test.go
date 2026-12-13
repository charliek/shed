package servertls

import (
	"context"
	"crypto/tls"
	"io"
	"log"
	"net/http"
	"net/http/httptest"
	"sync/atomic"
	"testing"
)

// newHybridOnlyServer is a pinned TLS server whose ONLY curve is the
// post-quantum hybrid X25519MLKEM768, asking for a client certificate under
// auth. curve holds the group the last request's connection negotiated.
func newHybridOnlyServer(t *testing.T, auth tls.ClientAuthType) (srv *httptest.Server, pin string, curve *atomic.Uint32) {
	t.Helper()
	curve = &atomic.Uint32{}
	srv = httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.TLS != nil {
			curve.Store(uint32(r.TLS.CurveID))
		}
	}))
	srv.TLS = &tls.Config{ClientAuth: auth, CurvePreferences: []tls.CurveID{tls.X25519MLKEM768}}
	srv.Config.ErrorLog = log.New(io.Discard, "", 0) // the control's refused handshake
	srv.StartTLS()
	t.Cleanup(srv.Close)
	return srv, Fingerprint(srv.Certificate().Raw), curve
}

// TestPinnedTransportsNegotiateHybridKeyExchange holds post-quantum key
// exchange on in the clients every Go caller of a shed-server uses (the CLI's
// API client, the Connect tunnel, the roost provider's inventory): plan 050,
// R9. PinnedClientConfig sets no curve list, so crypto/tls offers its
// default, which includes the hybrid X25519MLKEM768 (since Go 1.24). Each
// transport reaches a server whose only curve is the hybrid, and the request
// arrives on a connection that negotiated it; a transport that stopped
// offering the hybrid could not connect at all.
//
// Negative control: the same transport with its curve list cut to classical
// X25519 is refused by that server, so the server's restriction is real.
func TestPinnedTransportsNegotiateHybridKeyExchange(t *testing.T) {
	cert := testClientCert(t)
	holding := func(context.Context) *tls.Certificate { return cert }

	for _, tc := range []struct {
		name string
		auth tls.ClientAuthType
		rt   func(pin string) http.RoundTripper
	}{
		{"PinnedTransport (open)", tls.NoClientCert, func(pin string) http.RoundTripper { return PinnedTransport(pin, nil) }},
		{"PinnedMTLSTransport (mtls)", tls.RequestClientCert, func(pin string) http.RoundTripper { return PinnedMTLSTransport(pin, holding) }},
	} {
		t.Run(tc.name, func(t *testing.T) {
			srv, pin, curve := newHybridOnlyServer(t, tc.auth)
			rt := tc.rt(pin)
			if c, ok := rt.(interface{ CloseIdleConnections() }); ok {
				t.Cleanup(c.CloseIdleConnections)
			}
			resp, err := (&http.Client{Transport: rt}).Get(srv.URL)
			if err != nil {
				t.Fatalf("GET from a hybrid-only server: %v", err)
			}
			_ = resp.Body.Close()
			if got := tls.CurveID(curve.Load()); got != tls.X25519MLKEM768 {
				t.Fatalf("negotiated %v, want X25519MLKEM768", got)
			}
		})
	}

	t.Run("a classical-only client is refused (control)", func(t *testing.T) {
		srv, pin, _ := newHybridOnlyServer(t, tls.NoClientCert)
		cfg := PinnedClientConfig(pin, nil)
		cfg.CurvePreferences = []tls.CurveID{tls.X25519}
		tr := &http.Transport{TLSClientConfig: cfg}
		t.Cleanup(tr.CloseIdleConnections)
		resp, err := (&http.Client{Transport: tr}).Get(srv.URL)
		if err == nil {
			_ = resp.Body.Close()
			t.Fatal("a classical-only client reached the hybrid-only server")
		}
	})
}
