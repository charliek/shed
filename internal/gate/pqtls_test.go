package gate

import (
	"crypto/tls"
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

// TestTerminatedConnectionsNegotiateHybridKeyExchange holds post-quantum key
// exchange on at both ends of a connection the gate terminates (plan 050,
// R9). Neither the gate's terminating listener nor its upstream transport
// sets a curve list, so crypto/tls offers its default, which leads with the
// hybrid X25519MLKEM768 (since Go 1.24):
//
//   - a guest whose ONLY curve is the hybrid completes a handshake with the
//     terminating listener, and negotiates the hybrid;
//   - the request it sends reaches the upstream (a server with the default
//     curves, which prefers the hybrid when the client offers it) on a
//     connection that negotiated the hybrid, so the gate's upstream transport
//     offers it.
//
// Control: a guest offering only classical X25519 negotiates X25519, so the
// curve read is the one negotiated and not a constant.
func TestTerminatedConnectionsNegotiateHybridKeyExchange(t *testing.T) {
	for _, fe := range frontEnds {
		t.Run(fe, func(t *testing.T) {
			ce := newCredEnv(t, false)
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
				t.Fatalf("the gate negotiated %v with the upstream, want X25519MLKEM768", got)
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
