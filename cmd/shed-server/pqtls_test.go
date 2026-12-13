package main

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"net"
	"path/filepath"
	"testing"
	"time"

	"github.com/charliek/shed/internal/config"
	"github.com/charliek/shed/internal/servertls"
	"github.com/charliek/shed/internal/users"
	"github.com/charliek/shed/internal/users/userstest"
)

// hybridOnly is a curve list with nothing but the post-quantum hybrid.
var hybridOnly = []tls.CurveID{tls.X25519MLKEM768}

// mintTestClientCert is signTestClientAs with the private key kept: a client
// certificate a TLS client can present, issued through the real enrolment
// path (P-256 CSR -> CA.SignClientCSR).
func mintTestClientCert(t *testing.T, ca servertls.CA, user string) *tls.Certificate {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	csrDER, err := x509.CreateCertificateRequest(rand.Reader,
		&x509.CertificateRequest{SignatureAlgorithm: x509.ECDSAWithSHA256}, key)
	if err != nil {
		t.Fatal(err)
	}
	der, err := ca.SignClientCSR(csrDER, testClientFingerprint, user, "control", "cli", time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	return &tls.Certificate{Certificate: [][]byte{der}, PrivateKey: key}
}

// handshakeResult is one side's view of a handshake.
type handshakeResult struct {
	curve tls.CurveID
	err   error
}

// handshakeWith serves one TLS connection on loopback with serverCfg, dials
// it with clientCfg, and returns both sides' results.
func handshakeWith(t *testing.T, serverCfg, clientCfg *tls.Config) (server, client handshakeResult) {
	t.Helper()
	ln, err := tls.Listen("tcp", "127.0.0.1:0", serverCfg)
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	done := make(chan handshakeResult, 1)
	go func() {
		c, err := ln.Accept()
		if err != nil {
			done <- handshakeResult{err: err}
			return
		}
		defer c.Close()
		tc := c.(*tls.Conn)
		ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
		defer cancel()
		if err := tc.HandshakeContext(ctx); err != nil {
			done <- handshakeResult{err: err}
			return
		}
		done <- handshakeResult{curve: tc.ConnectionState().CurveID}
	}()
	dialer := &net.Dialer{Timeout: 10 * time.Second}
	conn, err := tls.DialWithDialer(dialer, "tcp", ln.Addr().String(), clientCfg)
	if err != nil {
		client.err = err
	} else {
		client.curve = conn.ConnectionState().CurveID
		_ = conn.Close()
	}
	select {
	case server = <-done:
	case <-time.After(15 * time.Second):
		t.Fatal("the server's handshake did not end")
	}
	return server, client
}

// TestHTTPSListenerNegotiatesHybridKeyExchange holds post-quantum key
// exchange on at the HTTPS listener (plan 050, R9). The listener runs with
// buildHTTPSTLSConfig, which sets no curve list, so crypto/tls offers its
// default, which leads with the hybrid X25519MLKEM768 (since Go 1.24). In
// each auth mode the listener is built for, a client whose ONLY curve is the
// hybrid completes a handshake, and both sides report the hybrid as the
// negotiated group. The client is the CLI's own (PinnedClientConfig), the
// server's pin and, in mtls, a certificate enrolled for a listed user.
//
// Negative control: the same client is refused by the same listener with its
// curve list cut to classical X25519, so the test sees a listener that
// stopped offering the hybrid.
func TestHTTPSListenerNegotiatesHybridKeyExchange(t *testing.T) {
	dir := t.TempDir()
	serverCert, serverDER, err := servertls.LoadOrGenerate(
		filepath.Join(dir, "tls.pem"), filepath.Join(dir, "tls.key"), nil)
	if err != nil {
		t.Fatal(err)
	}
	ca, err := servertls.LoadOrGenerateCA(filepath.Join(dir, "ca.pem"), filepath.Join(dir, "ca.key"))
	if err != nil {
		t.Fatal(err)
	}
	l := userstest.New()
	l.AddUser(users.User{Name: "alice"})
	l.AddKey("alice", users.Key{Fingerprint: testClientFingerprint, Source: users.SourceAdHoc})
	alices := mintTestClientCert(t, ca, "alice")
	pin := servertls.Fingerprint(serverDER)

	for _, mode := range []struct {
		name   string
		server *tls.Config
		cert   *tls.Certificate // the client's certificate; nil: none
	}{
		{
			name: "mtls",
			server: buildHTTPSTLSConfig(&config.ServerConfig{Auth: &config.AuthConfig{Mode: config.AuthModeMTLS}},
				serverCert, &ca, certificateAuthorized(l)),
			cert: alices,
		},
		{
			name:   "open",
			server: buildHTTPSTLSConfig(&config.ServerConfig{}, serverCert, nil, nil),
		},
	} {
		t.Run(mode.name, func(t *testing.T) {
			cert := mode.cert
			client := servertls.PinnedClientConfig(pin, func(context.Context) *tls.Certificate { return cert })
			client.CurvePreferences = hybridOnly

			t.Run("a hybrid-only client negotiates the hybrid", func(t *testing.T) {
				srv, cli := handshakeWith(t, mode.server, client)
				if cli.err != nil || srv.err != nil {
					t.Fatalf("handshake with only X25519MLKEM768: client %v, server %v", cli.err, srv.err)
				}
				if cli.curve != tls.X25519MLKEM768 || srv.curve != tls.X25519MLKEM768 {
					t.Fatalf("negotiated client %v, server %v; want X25519MLKEM768", cli.curve, srv.curve)
				}
			})
			t.Run("a classical-only listener refuses it (control)", func(t *testing.T) {
				classical := mode.server.Clone()
				classical.CurvePreferences = []tls.CurveID{tls.X25519}
				srv, cli := handshakeWith(t, classical, client)
				if cli.err == nil || srv.err == nil {
					t.Fatalf("handshake succeeded (client %v, server %v), want a refusal", cli.curve, srv.curve)
				}
			})
		})
	}
}
