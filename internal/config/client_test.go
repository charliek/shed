package config

import (
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestTunnelLogPaths(t *testing.T) {
	wantDir := filepath.Join(GetClientConfigDir(), "logs")
	if got := GetTunnelLogDir(); got != wantDir {
		t.Errorf("GetTunnelLogDir() = %q, want %q", got, wantDir)
	}
	wantPath := filepath.Join(wantDir, "tunnel-myproj.log")
	if got := GetTunnelLogPath("myproj"); got != wantPath {
		t.Errorf("GetTunnelLogPath(myproj) = %q, want %q", got, wantPath)
	}
}

func TestServerEntryBaseURL(t *testing.T) {
	tests := []struct {
		name  string
		entry ServerEntry
		want  string
	}{
		{
			name:  "legacy plain http from host+port",
			entry: ServerEntry{Host: "host.example", HTTPPort: 8080},
			want:  "http://host.example:8080",
		},
		{
			name:  "api_url overrides scheme+host+port",
			entry: ServerEntry{Host: "host.example", HTTPPort: 8080, APIURL: "https://host.example:8443"},
			want:  "https://host.example:8443",
		},
		{
			name:  "api_url trailing slash trimmed",
			entry: ServerEntry{Host: "host.example", HTTPPort: 8080, APIURL: "https://host.example:8443/"},
			want:  "https://host.example:8443",
		},
		{
			// An unbracketed IPv6 literal produces "http://::1:8080", which no
			// http.Client or url.Parse can make sense of — and the open-mode add
			// path writes exactly this kind of entry (no api_url).
			name:  "ipv6 literal is bracketed",
			entry: ServerEntry{Host: "::1", HTTPPort: 8080},
			want:  "http://[::1]:8080",
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got := tt.entry.BaseURL()
			if got != tt.want {
				t.Errorf("BaseURL() = %q, want %q", got, tt.want)
			}
			u, err := url.Parse(got)
			if err != nil {
				t.Fatalf("BaseURL() = %q does not parse: %v", got, err)
			}
			if u.Hostname() == "" || u.Port() == "" {
				t.Errorf("BaseURL() = %q parsed to host %q port %q", got, u.Hostname(), u.Port())
			}
		})
	}
}

// TestServerEntryMode is the one rule every client reads an entry by (plan
// 047): mtls and open are the two usable modes, recorded case-insensitively;
// an absent mode (a 0.9.x token entry, an open entry written before 0.16.0)
// and every other value are refused, naming the value, with no entry name set
// (the caller's). The transport never decides it.
func TestServerEntryMode(t *testing.T) {
	tests := []struct {
		name     string
		entry    ServerEntry
		want     string
		refused  bool
		recorded string
	}{
		{name: "mtls", entry: ServerEntry{AuthMode: "mtls"}, want: AuthModeMTLS},
		{name: "MTLS (any case)", entry: ServerEntry{AuthMode: "MTLS"}, want: AuthModeMTLS},
		{name: "open over plain http", entry: ServerEntry{Host: "h.example.test", HTTPPort: 8080, AuthMode: "open"}, want: AuthModeOpen},
		{name: "open behind pinned TLS", entry: ServerEntry{APIURL: "https://h.example.test:8443", TLSCertFingerprint: "sha256:aa", AuthMode: "Open"}, want: AuthModeOpen},
		{name: "absent over plain http (an open entry from before 0.16.0)", entry: ServerEntry{Host: "h.example.test", HTTPPort: 8080}, refused: true},
		{name: "absent behind TLS (a 0.9.x token entry)", entry: ServerEntry{APIURL: "https://h.example.test:8443", TLSCertFingerprint: "sha256:aa"}, refused: true},
		{name: "token", entry: ServerEntry{AuthMode: "token"}, refused: true, recorded: "token"},
		{name: "secure", entry: ServerEntry{AuthMode: "secure"}, refused: true, recorded: "secure"},
		{name: "unknown", entry: ServerEntry{AuthMode: "mtls2"}, refused: true, recorded: "mtls2"},
		// ASCII-only case folding, as in the Rust core: Unicode lookalikes
		// that strings.EqualFold folds onto a mode are refused.
		{name: "mtls with a long s (U+017F)", entry: ServerEntry{AuthMode: "mtl\u017f"}, refused: true, recorded: "mtl\u017f"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got, refusal := tt.entry.Mode()
			if tt.refused {
				if refusal == nil {
					t.Fatalf("Mode() = %q, want a refusal", got)
				}
				if got != "" || refusal.Kind != RefusedAuthModeUnknown || refusal.AuthMode != tt.recorded || refusal.Entry != "" {
					t.Errorf("Mode() = %q, %+v; want RefusedAuthModeUnknown recording %q", got, refusal, tt.recorded)
				}
				if tt.entry.IsMTLS() || tt.entry.IsOpen() {
					t.Error("a refused entry reads as mtls or open")
				}
				return
			}
			if refusal != nil || got != tt.want {
				t.Fatalf("Mode() = %q, %v; want %q", got, refusal, tt.want)
			}
			if tt.entry.IsMTLS() != (tt.want == AuthModeMTLS) || tt.entry.IsOpen() != (tt.want == AuthModeOpen) {
				t.Errorf("IsMTLS/IsOpen disagree with Mode %q", got)
			}
		})
	}
}

// TestMTLSTransportRefusal: an mtls entry's certificate is presented only over
// pinned HTTPS; an open entry may use any transport.
func TestMTLSTransportRefusal(t *testing.T) {
	tests := []struct {
		name    string
		entry   ServerEntry
		refused bool
	}{
		{"mtls over pinned https", ServerEntry{AuthMode: "mtls", APIURL: "https://h.example.test:8443", TLSCertFingerprint: "sha256:aa"}, false},
		{"mtls over https with no pin", ServerEntry{AuthMode: "mtls", APIURL: "https://h.example.test:8443"}, true},
		{"mtls with a pin over plain http", ServerEntry{AuthMode: "mtls", Host: "h.example.test", HTTPPort: 8080, TLSCertFingerprint: "sha256:aa"}, true},
		{"mtls with neither", ServerEntry{AuthMode: "mtls", Host: "h.example.test", HTTPPort: 8080}, true},
		{"open over plain http", ServerEntry{AuthMode: "open", Host: "h.example.test", HTTPPort: 8080}, false},
		{"a refused mode is not this refusal", ServerEntry{Host: "h.example.test", HTTPPort: 8080}, false},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			r := tt.entry.MTLSTransportRefusal()
			if (r != nil) != tt.refused {
				t.Fatalf("MTLSTransportRefusal() = %v, want refused=%v", r, tt.refused)
			}
			if r != nil && r.Kind != RefusedMTLSUnpinned {
				t.Errorf("kind = %v, want RefusedMTLSUnpinned", r.Kind)
			}
		})
	}
}

// TestKnownHostsAddRemove: the add/remove pair is what lets `shed server add`
// pin a host key for the bootstrap and then take back exactly that line if the
// add fails.
func TestKnownHostsAddRemove(t *testing.T) {
	lines := func(t *testing.T) []string {
		t.Helper()
		data, err := os.ReadFile(GetKnownHostsPath())
		if err != nil {
			if os.IsNotExist(err) {
				return nil
			}
			t.Fatal(err)
		}
		var out []string
		for _, ln := range strings.Split(string(data), "\n") {
			if strings.TrimSpace(ln) != "" {
				out = append(out, ln)
			}
		}
		return out
	}
	const keyA = "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA"
	const keyB = "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBB"

	t.Run("removing an entry that was never added is a no-op", func(t *testing.T) {
		withHomeShed(t)
		if err := RemoveKnownHost("nope.test", 2222, keyA); err != nil {
			t.Errorf("removing from a missing known_hosts: %v", err)
		}
		if err := AddKnownHost("a.test", 2222, keyA); err != nil {
			t.Fatal(err)
		}
		if err := RemoveKnownHost("a.test", 2222, keyB); err != nil {
			t.Errorf("removing a key that is not there: %v", err)
		}
		if got := lines(t); len(got) != 1 {
			t.Errorf("known_hosts = %v, want the one line left alone", got)
		}
	})

	t.Run("removes only the matching line", func(t *testing.T) {
		withHomeShed(t)
		for _, add := range []struct {
			host string
			port int
			key  string
		}{
			{"a.test", 2222, keyA},
			{"b.test", 2222, keyB},
			{"a.test", 2022, keyB}, // same host, different port: a different line
			{"ssh.test", 22, keyA}, // port 22 uses the unbracketed form
		} {
			if err := AddKnownHost(add.host, add.port, add.key); err != nil {
				t.Fatal(err)
			}
		}
		if err := RemoveKnownHost("a.test", 2222, keyA); err != nil {
			t.Fatal(err)
		}
		got := lines(t)
		want := []string{
			"[b.test]:2222 " + keyB,
			"[a.test]:2022 " + keyB,
			"ssh.test " + keyA,
		}
		if len(got) != len(want) {
			t.Fatalf("known_hosts = %v, want %v", got, want)
		}
		for i := range want {
			if got[i] != want[i] {
				t.Errorf("line %d = %q, want %q", i, got[i], want[i])
			}
		}

		// The port-22 form round-trips too.
		if err := RemoveKnownHost("ssh.test", 22, keyA); err != nil {
			t.Fatal(err)
		}
		if got := lines(t); len(got) != 2 {
			t.Errorf("known_hosts = %v, want the port-22 line removed", got)
		}
	})

	t.Run("removes one occurrence of a duplicated line", func(t *testing.T) {
		withHomeShed(t)
		for i := 0; i < 2; i++ {
			if err := AddKnownHost("a.test", 2222, keyA); err != nil {
				t.Fatal(err)
			}
		}
		if err := RemoveKnownHost("a.test", 2222, keyA); err != nil {
			t.Fatal(err)
		}
		if got := lines(t); len(got) != 1 {
			t.Errorf("known_hosts = %v, want exactly one line removed", got)
		}
	})
}
