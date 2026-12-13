package directory

import (
	"crypto/tls"
	"crypto/x509"
	"io"
	"log"
	"net/http"
	"net/http/httptest"
	"slices"
	"sync/atomic"
	"testing"
)

// TestHTTPClientNegotiatesHybridKeyExchange holds post-quantum key exchange
// on in the account service's client (plan 050, R9): its https transport
// sets no curve list, so crypto/tls offers its default, which includes the
// hybrid X25519MLKEM768 (since Go 1.24).
//
// The client is built as production builds it (no rootCAs, which would put
// a test TLS config in place of production's). Its transport's TLS config
// must leave the hybrid in: none, or one whose curve list is empty or names
// it. The handshake proof then runs on that transport with one change made
// in the test: a clone of its TLS config (a zero one when it has none) that
// trusts the service's certificate. The service's ONLY curve is the hybrid,
// and the request arrives on a connection that negotiated it.
//
// Negative control: a client with the same roots and only classical X25519
// is refused by that service, so the service's restriction is real.
func TestHTTPClientNegotiatesHybridKeyExchange(t *testing.T) {
	var curve atomic.Uint32
	srv := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.TLS != nil {
			curve.Store(uint32(r.TLS.CurveID))
		}
	}))
	srv.TLS = &tls.Config{CurvePreferences: []tls.CurveID{tls.X25519MLKEM768}}
	srv.Config.ErrorLog = log.New(io.Discard, "", 0) // the control's refused handshake
	srv.StartTLS()
	t.Cleanup(srv.Close)
	roots := x509.NewCertPool()
	roots.AddCert(srv.Certificate())

	t.Run("the production client negotiates the hybrid", func(t *testing.T) {
		hc, err := newHTTPClient(transportConfig{issuer: srv.URL})
		if err != nil {
			t.Fatal(err)
		}
		iss, ok := hc.Transport.(*issuerOnly)
		if !ok {
			t.Fatalf("client transport is %T, want *issuerOnly", hc.Transport)
		}
		tr, ok := iss.next.(*http.Transport)
		if !ok {
			t.Fatalf("issuer transport is %T, want *http.Transport", iss.next)
		}
		t.Cleanup(tr.CloseIdleConnections)
		if c := tr.TLSClientConfig; c != nil && len(c.CurvePreferences) > 0 && !slices.Contains(c.CurvePreferences, tls.X25519MLKEM768) {
			t.Fatalf("the production TLS config offers only %v, not X25519MLKEM768", c.CurvePreferences)
		}

		// Trust the service's certificate, and change nothing else.
		trusted := &tls.Config{}
		if tr.TLSClientConfig != nil {
			trusted = tr.TLSClientConfig.Clone()
		}
		trusted.RootCAs = roots
		tr.TLSClientConfig = trusted

		resp, err := hc.Get(srv.URL + "/")
		if err != nil {
			t.Fatalf("GET from a hybrid-only service: %v", err)
		}
		_ = resp.Body.Close()
		if got := tls.CurveID(curve.Load()); got != tls.X25519MLKEM768 {
			t.Fatalf("negotiated %v, want X25519MLKEM768", got)
		}
	})

	t.Run("a classical-only client is refused (control)", func(t *testing.T) {
		tr := &http.Transport{TLSClientConfig: &tls.Config{
			RootCAs:          roots,
			MinVersion:       tls.VersionTLS12,
			CurvePreferences: []tls.CurveID{tls.X25519},
		}}
		t.Cleanup(tr.CloseIdleConnections)
		resp, err := (&http.Client{Transport: tr}).Get(srv.URL + "/")
		if err == nil {
			_ = resp.Body.Close()
			t.Fatal("a classical-only client reached the hybrid-only service")
		}
	})
}
