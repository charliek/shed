package main

import (
	"testing"

	"github.com/charliek/shed/internal/clienttoken"
	"github.com/charliek/shed/internal/config"
	"github.com/charliek/shed/internal/tunnels"
	"github.com/charliek/shed/sdk"
)

func TestConnectTargetFromEntry(t *testing.T) {
	t.Run("plain open entry → host:http_port, no pin", func(t *testing.T) {
		entry := &config.ServerEntry{Host: "host.example.test", HTTPPort: 8080, AuthMode: config.AuthModeOpen}
		got, err := connectTargetFromEntry("srv", entry)
		if err != nil {
			t.Fatal(err)
		}
		if got != (tunnels.ConnectTarget{Addr: "host.example.test:8080"}) {
			t.Errorf("plain entry = %+v, want addr=host.example.test:8080 and no pin", got)
		}
	})

	for _, mode := range []string{config.AuthModeMTLS, config.AuthModeOpen} {
		t.Run("https api_url + pin → tls target ("+mode+")", func(t *testing.T) {
			entry := &config.ServerEntry{
				Host: "host.example.test", HTTPPort: 8080,
				APIURL:             "https://host.example.test:8443",
				TLSCertFingerprint: "sha256:abc123",
				AuthMode:           mode,
			}
			got, err := connectTargetFromEntry("srv", entry)
			if err != nil {
				t.Fatal(err)
			}
			if got != (tunnels.ConnectTarget{Addr: "host.example.test:8443", TLSPin: "sha256:abc123"}) {
				t.Errorf("target = %+v, want host.example.test:8443 pinned to sha256:abc123", got)
			}
		})
	}

	t.Run("https api_url without a pin fails closed", func(t *testing.T) {
		entry := &config.ServerEntry{
			Host: "host.example.test", HTTPPort: 8080,
			APIURL:   "https://host.example.test:8443", // no tls_cert_fingerprint
			AuthMode: config.AuthModeOpen,
		}
		if _, err := connectTargetFromEntry("srv", entry); err == nil {
			t.Error("an https api_url without a pin must error, not dial unpinned")
		}
	})

	t.Run("https api_url without a port errors upfront", func(t *testing.T) {
		entry := &config.ServerEntry{
			Host: "host.example.test", HTTPPort: 8080,
			APIURL: "https://host.example.test", TLSCertFingerprint: "sha256:abc",
			AuthMode: config.AuthModeMTLS,
		}
		if _, err := connectTargetFromEntry("srv", entry); err == nil {
			t.Error("a port-less https api_url should error in resolution, not at dial time")
		}
	})

	t.Run("non-https api_url falls back to plain for an open entry", func(t *testing.T) {
		entry := &config.ServerEntry{
			Host: "host.example.test", HTTPPort: 8080,
			APIURL:   "http://host.example.test:8080",
			AuthMode: config.AuthModeOpen,
		}
		got, err := connectTargetFromEntry("srv", entry)
		if err != nil {
			t.Fatal(err)
		}
		if got != (tunnels.ConnectTarget{Addr: "host.example.test:8080"}) {
			t.Errorf("non-https api_url = %+v, want the plain host:port path", got)
		}
	})

	// Plan 047: the mode decides. An entry with no usable mode, and an mtls
	// entry with no pinned https api_url, are refused by name: no target.
	for _, tc := range []struct {
		name  string
		entry config.ServerEntry
		kind  config.RefusalKind
	}{
		{"no auth_mode", config.ServerEntry{Host: "host.example.test", HTTPPort: 8080}, config.RefusedAuthModeUnknown},
		{"auth_mode token", config.ServerEntry{Host: "host.example.test", HTTPPort: 8080, AuthMode: "token",
			APIURL: "https://host.example.test:8443", TLSCertFingerprint: "sha256:abc"}, config.RefusedAuthModeUnknown},
		{"mtls over plain http", config.ServerEntry{Host: "host.example.test", HTTPPort: 8080, AuthMode: config.AuthModeMTLS}, config.RefusedMTLSUnpinned},
		{"mtls over https with no pin", config.ServerEntry{Host: "host.example.test", AuthMode: config.AuthModeMTLS,
			APIURL: "https://host.example.test:8443"}, config.RefusedMTLSUnpinned},
	} {
		t.Run(tc.name+" is refused", func(t *testing.T) {
			got, err := connectTargetFromEntry("srv", &tc.entry)
			r, ok := config.AsEntryRefused(err)
			if !ok || r.Kind != tc.kind || r.Entry != "srv" {
				t.Fatalf("connectTargetFromEntry = %+v, %v; want srv refused (kind %d)", got, err, tc.kind)
			}
			if got != (tunnels.ConnectTarget{}) {
				t.Errorf("a refused entry produced a target: %+v", got)
			}
		})
	}
}

// TestTunnelCredentialSourceFollowsTheMode (plan 047 U3): the mode, not the
// transport, decides whether a tunnel presents a certificate. An open entry
// behind pinned TLS gets no source (nothing is ever minted for it); an mtls
// entry gets a certificate source, and one whose target has no pin gets a
// refused source, never a certificate source on an unpinned target.
func TestTunnelCredentialSourceFollowsTheMode(t *testing.T) {
	testClientConfig(t)
	pinned := tunnels.ConnectTarget{Addr: "host.example.test:8443", TLSPin: "sha256:abc"}

	t.Run("an open entry behind pinned TLS", func(t *testing.T) {
		entry := config.ServerEntry{Host: "host.example.test", SSHPort: 2222, APIURL: "https://host.example.test:8443",
			TLSCertFingerprint: "sha256:abc", AuthMode: config.AuthModeOpen}
		calls := stubBootstrap(func() sdk.Credential { t.Error("an open entry minted"); return sdk.Credential{} })
		c := NewAPIClientFromNamedEntry("srv", &entry, DefaultTimeout)
		if src := tunnelCredentialSource(c, "srv", &entry, pinned); src != nil {
			t.Errorf("an open entry got a tunnel source (refreshable %v)", src.Refreshable())
		}
		if !c.CredentialSource().IsOpen() || calls.Load() != 0 {
			t.Errorf("the open entry's client is not open (%d mint(s))", calls.Load())
		}
	})

	t.Run("an mtls entry", func(t *testing.T) {
		m := newMTLSServer(t)
		entry := mtlsEntry(t, m, "srv", m.credential(t, "cli-key", farFromExpiry))
		putServerEntry(t, "srv", entry)
		c := NewAPIClientFromNamedEntry("srv", &entry, DefaultTimeout)
		src := tunnelCredentialSource(c, "srv", &entry, pinned)
		if src == nil || src.Err() != nil || src.ClientCertificate() == nil {
			t.Fatalf("an mtls entry's tunnel source = %v, want one holding its certificate", src)
		}

		unpinned := tunnelCredentialSource(c, "srv", &entry, tunnels.ConnectTarget{Addr: "host.example.test:8080"})
		r, ok := config.AsEntryRefused(unpinned.Err())
		if !ok || r.Kind != config.RefusedMTLSUnpinned || !clienttoken.IsRefusal(unpinned.Err()) {
			t.Errorf("an unpinned target's source = %v, want refused as unpinned", unpinned.Err())
		}
	})
}
