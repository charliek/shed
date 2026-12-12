package sshd

import (
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/gliderlabs/ssh"
	gossh "golang.org/x/crypto/ssh"
)

// dialWithKeyExchanges completes an SSH handshake with addr offering only
// kexs, and returns the handshake's error (nil: the connection was made and
// authenticated). No channel is opened, so no backend is needed.
func dialWithKeyExchanges(t *testing.T, addr string, kexs ...string) error {
	t.Helper()
	client, err := gossh.Dial("tcp", addr, &gossh.ClientConfig{
		Config:          gossh.Config{KeyExchanges: kexs},
		User:            "some-shed",
		Auth:            []gossh.AuthMethod{gossh.PublicKeys(testSigner(t))},
		HostKeyCallback: gossh.InsecureIgnoreHostKey(),
		Timeout:         10 * time.Second,
	})
	if err != nil {
		return err
	}
	_ = client.Close()
	return nil
}

// TestSSHServerOffersHybridKeyExchange holds post-quantum key exchange on at
// the SSH front door (plan 050, R9). shed sets no key-exchange list, so the
// server offers x/crypto's default, which leads with the hybrid
// mlkem768x25519-sha256. A client that offers ONLY the hybrid must complete
// a handshake: with one algorithm on the client's side, a completed handshake
// is the proof that the hybrid was the one negotiated. A pin or a config
// change that dropped it from the server's list fails this test.
//
// Negative controls: a client offering only a key exchange x/crypto supports
// but the server does not offer by default (diffie-hellman-group16-sha512) is
// refused, so the client's restriction is real; and the same hybrid-only
// client is refused by a server whose list is cut to classical curve25519,
// so the test sees a server that stopped offering the hybrid.
func TestSSHServerOffersHybridKeyExchange(t *testing.T) {
	if gossh.KeyExchangeMLKEM768X25519 != "mlkem768x25519-sha256" {
		t.Fatalf("KeyExchangeMLKEM768X25519 = %q", gossh.KeyExchangeMLKEM768X25519)
	}
	serve := func(t *testing.T, serverKexs []string) string {
		t.Helper()
		s, err := NewServer(nil, filepath.Join(t.TempDir(), "host_key"), "127.0.0.1:0", nil, KeyAuth{})
		if err != nil {
			t.Fatal(err)
		}
		if serverKexs != nil {
			// The control's server: the product's config, its key-exchange
			// list cut. The product sets none.
			inner := s.sshServer.ServerConfigCallback
			s.sshServer.ServerConfigCallback = func(ctx ssh.Context) *gossh.ServerConfig {
				cfg := inner(ctx)
				cfg.KeyExchanges = serverKexs
				return cfg
			}
		}
		return serveForTest(t, s)
	}

	for _, tc := range []struct {
		name       string
		serverKexs []string // nil: the product's config as it is
		clientKexs []string
		wantOK     bool
	}{
		{"a hybrid-only client is admitted", nil, []string{gossh.KeyExchangeMLKEM768X25519}, true},
		{"a client offering only what the server does not is refused (control)", nil, []string{gossh.KeyExchangeDH16SHA512}, false},
		{"a classical-only server refuses the hybrid-only client (control)", []string{gossh.KeyExchangeCurve25519}, []string{gossh.KeyExchangeMLKEM768X25519}, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			addr := serve(t, tc.serverKexs)
			err := dialWithKeyExchanges(t, addr, tc.clientKexs...)
			switch {
			case tc.wantOK && err != nil:
				t.Fatalf("handshake offering only %v: %v", tc.clientKexs, err)
			case !tc.wantOK && err == nil:
				t.Fatalf("handshake offering only %v succeeded, want a refusal", tc.clientKexs)
			case !tc.wantOK && !strings.Contains(err.Error(), "no common algorithm for key exchange"):
				t.Fatalf("handshake offering only %v: %v, want no common key exchange", tc.clientKexs, err)
			}
		})
	}
}
