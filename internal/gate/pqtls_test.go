package gate

import (
	"bufio"
	"crypto/tls"
	"crypto/x509"
	"net"
	"net/http"
	"testing"
	"time"
)

// guestTLSCurves is guestTLS with the guest offering only curves: a guest's
// TLS connection to name, verified against the shed's CA.
func (ce *credEnv) guestTLSCurves(fe string, name string, curves []tls.CurveID) (*tls.Conn, error) {
	raw, err := ce.guestRaw(fe, loopback)
	if err != nil {
		return nil, err
	}
	ce.cmu.Lock()
	pool := ce.cas[loopback]
	ce.cmu.Unlock()
	c := tls.Client(raw, &tls.Config{ServerName: name, RootCAs: pool, CurvePreferences: curves})
	_ = c.SetDeadline(time.Now().Add(5 * time.Second))
	if err := c.Handshake(); err != nil {
		_ = raw.Close()
		return nil, err
	}
	_ = c.SetDeadline(time.Time{})
	return c, nil
}

// hybridOnly makes a TLS config offer only the hybrid X25519MLKEM768.
func hybridOnly(c *tls.Config) { c.CurvePreferences = []tls.CurveID{tls.X25519MLKEM768} }

// TestTerminatedConnectionsNegotiateHybridKeyExchange holds post-quantum key
// exchange on at both ends of a connection the gate terminates (plan 050,
// R9). Neither the gate's terminating listener nor its upstream transports
// set a curve list, so crypto/tls offers its default, which leads with the
// hybrid X25519MLKEM768 (since Go 1.24). The upstream here offers ONLY the
// hybrid, so a gate transport without it fails the handshake rather than
// settling on X25519:
//
//   - a guest whose ONLY curve is the hybrid completes a handshake with the
//     terminating listener, and negotiates the hybrid;
//   - the request it sends reaches the upstream through the gate's ordinary
//     transport (pool.h) on a connection that negotiated the hybrid;
//   - a WebSocket upgrade reaches it through the gate's upgrade transport
//     (pool.ws, its own TLS config) on a connection that negotiated the
//     hybrid, and is switched.
//
// Controls: a classical-only client is refused by the upstream, so its
// restriction is real; a guest offering only classical X25519 negotiates
// X25519 with the gate, so the curve read is the one negotiated and not a
// constant.
func TestTerminatedConnectionsNegotiateHybridKeyExchange(t *testing.T) {
	for _, fe := range frontEnds {
		t.Run(fe, func(t *testing.T) {
			ce := newCredEnvUpTLS(t, false, hybridOnly)
			ce.loadStd()

			c, err := ce.guestTLSCurves(fe, "api.example.test", []tls.CurveID{tls.X25519MLKEM768})
			if err != nil {
				t.Fatalf("a hybrid-only guest's handshake with the gate: %v", err)
			}
			if got := c.ConnectionState().CurveID; got != tls.X25519MLKEM768 {
				t.Fatalf("the guest negotiated %v with the gate, want X25519MLKEM768", got)
			}
			resp, b := rawExchange(t, c, "GET /pq HTTP/1.1\r\nHost: api.example.test\r\n\r\n")
			if resp.StatusCode != http.StatusOK {
				t.Fatalf("%d %q", resp.StatusCode, b)
			}
			if got := ce.lastTo(t, "/pq").curve; got != tls.X25519MLKEM768 {
				t.Fatalf("the gate negotiated %v with the upstream (pool.h), want X25519MLKEM768", got)
			}

			ws, err := ce.guestTLSCurves(fe, "api.example.test", []tls.CurveID{tls.X25519MLKEM768})
			if err != nil {
				t.Fatalf("a hybrid-only guest's second handshake with the gate: %v", err)
			}
			wresp := get(t, ws, bufio.NewReader(ws), "GET /ws HTTP/1.1\r\nHost: api.example.test\r\nConnection: Upgrade\r\nUpgrade: websocket\r\nSec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\nSec-WebSocket-Version: 13\r\n\r\n")
			if wresp.StatusCode != http.StatusSwitchingProtocols {
				t.Fatalf("the WebSocket upgrade: status %d, want 101", wresp.StatusCode)
			}
			got := ce.lastTo(t, "/ws")
			if got.proto != 1 {
				t.Fatalf("the upgrade reached the upstream over HTTP/%d, want HTTP/1 (pool.ws)", got.proto)
			}
			if got.curve != tls.X25519MLKEM768 {
				t.Fatalf("the gate negotiated %v with the upstream (pool.ws), want X25519MLKEM768", got.curve)
			}

			roots := x509.NewCertPool()
			roots.AddCert(upCA)
			d := &net.Dialer{Timeout: 5 * time.Second}
			if uc, err := tls.DialWithDialer(d, "tcp", ce.up.Listener.Addr().String(), &tls.Config{
				ServerName: "api.example.test", RootCAs: roots, CurvePreferences: []tls.CurveID{tls.X25519},
			}); err == nil {
				_ = uc.Close()
				t.Fatal("a classical-only client completed a handshake with the hybrid-only upstream (control)")
			}

			classical, err := ce.guestTLSCurves(fe, "api.example.test", []tls.CurveID{tls.X25519})
			if err != nil {
				t.Fatalf("a classical-only guest's handshake (control): %v", err)
			}
			if got := classical.ConnectionState().CurveID; got != tls.X25519 {
				t.Fatalf("a classical-only guest negotiated %v, want X25519 (control)", got)
			}
		})
	}
}
