package config

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"gopkg.in/yaml.v3"
)

// TestLoadRefusesTheEgressBlock: the egress block was removed (the proxy and
// its profiles are gone), so a config that still carries one, whatever it
// holds, is refused by name at load through both loaders, with a message that
// names the upgrade guide. The remote backend's half is in
// TestRemoteConfigValidation.
func TestLoadRefusesTheEgressBlock(t *testing.T) {
	tests := []struct {
		name string
		body string
	}{
		{"enabled", "egress:\n  enabled: true\n"},
		{"disabled", "egress:\n  enabled: false\n"},
		{"with profiles", "egress:\n  enabled: true\n  default: [github]\n  profiles:\n    github:\n      allow: [github.com]\n"},
		{"empty", "egress: {}\n"},
		{"null", "egress:\n"},
	}
	loaders := []struct {
		name string
		load func(string) (*ServerConfig, error)
	}{
		{"serve", LoadServerConfigFromPath},
		{"cli", LoadServerConfigForCLI},
	}
	for _, tt := range tests {
		for _, l := range loaders {
			t.Run(tt.name+"/"+l.name, func(t *testing.T) {
				path := filepath.Join(t.TempDir(), "server.yaml")
				body := "name: test\n" + platformBackendYAML(t) + tt.body
				if err := os.WriteFile(path, []byte(body), 0o600); err != nil {
					t.Fatal(err)
				}
				cfg, err := l.load(path)
				if err == nil {
					t.Fatal("loaded a config with an egress block; want a refusal")
				}
				if cfg != nil {
					t.Errorf("a refused load returned a config: %+v", cfg)
				}
				for _, want := range []string{`config key "egress" was removed`, EgressUpgradePage} {
					if !strings.Contains(err.Error(), want) {
						t.Errorf("error %q does not contain %q", err, want)
					}
				}
			})
		}
	}
}

// TestRejectRemovedEgressKey pins the scan itself: only the top-level key is
// refused, and malformed YAML is left to the typed unmarshal.
func TestRejectRemovedEgressKey(t *testing.T) {
	tests := []struct {
		name    string
		yaml    string
		refused bool
	}{
		{"no egress key", "name: x\nnetwork:\n  default_profile: isolated\n", false},
		{"egress block", "name: x\negress:\n  enabled: false\n", true},
		{"egress nested elsewhere is not the removed key", "name: x\nremote:\n  egress: 1\n", false},
		{"malformed yaml deferred to typed unmarshal", "name: [unterminated", false},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			err := rejectRemovedEgressKey([]byte(tt.yaml))
			if (err != nil) != tt.refused {
				t.Fatalf("rejectRemovedEgressKey = %v, refused want %v", err, tt.refused)
			}
		})
	}
}

// awkwardValue is valid YAML that the typed load ignores (an unknown
// top-level key) but that cannot be decoded into map[string]any: a mapping
// with a sequence as a key. The removed-key scans once decoded the whole
// document that way and skipped their check when it failed.
const awkwardValue = "x-notes:\n  ? [a, b]\n  : c\n"

// TestRemovedKeyScansSurviveAnUndecodableValue: an unrelated value the scans
// cannot decode into a map must not suppress the refusal, through both
// loaders, and a removed key reached through a merge key (<<) is refused as
// well.
func TestRemovedKeyScansSurviveAnUndecodableValue(t *testing.T) {
	// The backend block the platform's config does not already carry, for the
	// base_rootfs case (a second block of the same name is a duplicate key).
	otherBackend := "vz"
	if strings.Contains(platformBackendYAML(t), "\nvz:\n") {
		otherBackend = "firecracker"
	}
	var whole map[string]any
	if err := yaml.Unmarshal([]byte(awkwardValue), &whole); err == nil {
		t.Fatal("the reproducer decodes into map[string]any; it no longer exercises the bug")
	}
	tests := []struct {
		name string
		body string
		want string
	}{
		{"egress beside an undecodable value", awkwardValue + "egress:\n  enabled: true\n", `config key "egress" was removed`},
		{"egress before an undecodable value", "egress:\n  enabled: true\n" + awkwardValue, `config key "egress" was removed`},
		{"egress through a merge key", "x-base: &base\n  egress:\n    enabled: true\n<<: *base\n", `config key "egress" was removed`},
		{"egress through a merge sequence", "x-a: &a\n  log_level: info\nx-b: &b\n  egress: {}\n<<: [*a, *b]\n", `config key "egress" was removed`},
		{"egress through a merge, undecodable value too", awkwardValue + "x-base: &base\n  egress:\n    enabled: false\n<<: *base\n", `config key "egress" was removed`},
		{"public_exposure beside an undecodable value", awkwardValue + "public_exposure: true\n", `config key "public_exposure" was removed`},
		{"token mode beside an undecodable value", awkwardValue + "auth:\n  mode: token\n", `auth.mode: "token" was removed`},
		{"token mode through a merge inside auth", awkwardValue + "x-auth: &auth\n  mode: token\nauth:\n  <<: *auth\n", `auth.mode: "token" was removed`},
		{"renamed key beside an undecodable value", awkwardValue + "credentials: {}\n", `config key "credentials" was renamed`},
		{"miscased key beside an undecodable value", awkwardValue + "Egress: {}\n", `did you mean "egress"`},
		// Every other scan, beside the same value, each with its own diagnostic
		// so an unrelated validation error cannot satisfy the case.
		{"top-level default_image beside an undecodable value", awkwardValue + "default_image: x\n", `top-level config key "default_image" was removed`},
		{"backend base_rootfs beside an undecodable value", awkwardValue + otherBackend + ":\n  base_rootfs: x\n", `config key "base_rootfs" under "` + otherBackend + `" was removed`},
		{"internal_http_port beside an undecodable value", awkwardValue + "internal_http_port: 8081\n", `config key "internal_http_port" was removed`},
		{"http_bind beside an undecodable value", awkwardValue + "http_bind: 0.0.0.0\n", `config key "http_bind" was unified`},
		{"allow_insecure_exposure beside an undecodable value", awkwardValue + "allow_insecure_exposure: false\n", `config key "allow_insecure_exposure" was removed`},
		{"auth.http beside an undecodable value", awkwardValue + "auth:\n  http: {}\n", `config key "auth.http" was removed`},
		{"auth.http.tokens beside an undecodable value", awkwardValue + "auth:\n  http:\n    tokens: {}\n", `config key "auth.http.tokens" was removed`},
		{"removed remote key beside an undecodable value", awkwardValue + "remote:\n  sizes: {}\n", `config key remote.sizes was removed`},
		{"remote provider gce beside an undecodable value", awkwardValue + "remote:\n  provider: gce\n", `remote.provider: gce was removed`},
		{"unknown auth key beside an undecodable value", awkwardValue + "auth: {mdoe: mtls}\n", `field mdoe not found`},
		{"unknown client key beside an undecodable value", awkwardValue + "auth:\n  clients:\n    ci:\n      max_shed: 1\n", "auth.clients: yaml: unmarshal errors:\n  line 2: field max_shed not found"},
		{"unknown network key beside an undecodable value", awkwardValue + "network: {default_profle: isolated}\n", `field default_profle not found`},
		{"unknown remote key beside an undecodable value", awkwardValue + "remote: {max_runs: 1}\n", `field max_runs not found`},
	}
	for _, tt := range tests {
		for _, l := range scanLoaders {
			t.Run(tt.name+"/"+l.name, func(t *testing.T) {
				cfg, err := loadBody(t, l.load, tt.body)
				if err == nil {
					t.Fatalf("loaded %q; want a refusal", tt.body)
				}
				if cfg != nil {
					t.Errorf("a refused load returned a config: %+v", cfg)
				}
				if !strings.Contains(err.Error(), tt.want) {
					t.Errorf("error %q does not contain %q", err, tt.want)
				}
			})
		}
	}

	// The undecodable value alone is still a loadable config: the scans
	// read only the top-level keys.
	for _, l := range scanLoaders {
		t.Run("undecodable value alone loads/"+l.name, func(t *testing.T) {
			if _, err := loadBody(t, l.load, awkwardValue); err != nil {
				t.Fatalf("load: %v", err)
			}
		})
	}
}

// scanLoaders are the two config loaders every removed-key scan runs under.
var scanLoaders = []struct {
	name string
	load func(string) (*ServerConfig, error)
}{
	{"serve", LoadServerConfigFromPath},
	{"cli", LoadServerConfigForCLI},
}

// loadBody writes the platform's minimal config plus body and loads it.
func loadBody(t *testing.T, load func(string) (*ServerConfig, error), body string) (*ServerConfig, error) {
	t.Helper()
	path := filepath.Join(t.TempDir(), "server.yaml")
	if err := os.WriteFile(path, []byte("name: test\n"+platformBackendYAML(t)+body), 0o600); err != nil {
		t.Fatal(err)
	}
	return load(path)
}

// TestScansReadKeysAsTheTypedLoadDoes: the scans see each key and scanned
// value the way yaml.v3 decodes it for the typed load, so a spelling the
// typed load reads as a removed or misspelt key cannot slip past a scan that
// read the raw text instead. Through both loaders.
func TestScansReadKeysAsTheTypedLoadDoes(t *testing.T) {
	refused := []struct {
		name string
		body string
		want string
	}{
		// !!binary ZWdyZXNz is the key egress, as the typed load decodes it.
		{"binary egress key", "!!binary ZWdyZXNz: {enabled: true}\n", `config key "egress" was removed`},
		{"binary public_exposure key", "!!binary cHVibGljX2V4cG9zdXJl: true\n", `config key "public_exposure" was removed`},
		{"binary auth.mode value", "auth:\n  mode: !!binary dG9rZW4=\n", `auth.mode: "token" was removed`},
		{"binary remote.provider value", "remote:\n  provider: !!binary Z2Nl\n", `remote.provider: gce was removed`},
		// An alias to << is an ordinary key named <<, not a merge: the typed
		// load reads network from the real merge below it, and so must the scan.
		{"alias to << beside a real merge", "x-key: &key <<\n? *key\n: {network: {}}\n<<: {network: {default_profle: isolated}}\n", `field default_profle not found`},
		{"aliased key naming network", "x-k: &k network\n? *k\n: {default_profle: isolated}\n", `field default_profle not found`},
		{"aliased key naming egress", "x-k: &k egress\n*k : {}\n", `config key "egress" was removed`},
	}
	for _, tt := range refused {
		for _, l := range scanLoaders {
			t.Run(tt.name+"/"+l.name, func(t *testing.T) {
				cfg, err := loadBody(t, l.load, tt.body)
				if err == nil {
					t.Fatalf("loaded %q; want a refusal", tt.body)
				}
				if cfg != nil {
					t.Errorf("a refused load returned a config: %+v", cfg)
				}
				if !strings.Contains(err.Error(), tt.want) {
					t.Errorf("error %q does not contain %q", err, tt.want)
				}
				if tt.name == "binary egress key" && !strings.Contains(err.Error(), EgressUpgradePage) {
					t.Errorf("error %q does not name %s", err, EgressUpgradePage)
				}
			})
		}
	}

	// An ordinary aliased key, and an alias to << that merges nothing, load
	// with the value the typed load reads.
	for _, l := range scanLoaders {
		t.Run("aliased key loads/"+l.name, func(t *testing.T) {
			cfg, err := loadBody(t, l.load, "x-k: &k log_level\n*k : debug\n")
			if err != nil {
				t.Fatalf("load: %v", err)
			}
			if cfg.LogLevel != "debug" {
				t.Errorf("log_level = %q, want debug through the aliased key", cfg.LogLevel)
			}
		})
		t.Run("alias to << is an ignored key/"+l.name, func(t *testing.T) {
			cfg, err := loadBody(t, l.load, "x-key: &key <<\n? *key\n: {network: {default_profle: isolated}}\n")
			if err != nil {
				t.Fatalf("load: %v", err)
			}
			if got := cfg.NetworkDefaultProfile(); got != NetworkProfileOpen {
				t.Errorf("network default = %q, want the default %q (the aliased << merges nothing)", got, NetworkProfileOpen)
			}
		})
	}
}

// TestTopLevelMapping pins the parse the scans share, which is yaml.v3's own
// decode of the top-level keys: written keys win over merged ones, a quoted or
// aliased << is a plain key, a !!binary key is its decoded text, non-mapping
// documents are refused, keys that cannot be decoded are refused rather than
// skipped, and empty or malformed input is left to the typed load.
func TestTopLevelMapping(t *testing.T) {
	m, err := topLevelMapping([]byte("x: &x\n  log_level: debug\n  egress: 1\nlog_level: info\n<<: *x\n"))
	if err != nil {
		t.Fatal(err)
	}
	if v, _ := stringValue(m["log_level"]); v != "info" {
		t.Errorf("log_level = %q, want the written value info over the merged one", v)
	}
	if _, ok := m["egress"]; !ok {
		t.Error("the merged egress key is missing")
	}
	if _, ok := m["<<"]; ok {
		t.Error("the merge key itself is listed as a key")
	}
	m, err = topLevelMapping([]byte("x-a: &a\n  log_level: debug\nx-b: &b\n  log_level: warn\n  egress: 1\n<<: [*a, *b]\n"))
	if err != nil {
		t.Fatal(err)
	}
	if v, _ := stringValue(m["log_level"]); v != "debug" {
		t.Errorf("log_level = %q, want the earlier merge source's debug", v)
	}
	if _, ok := m["egress"]; !ok {
		t.Error("the egress key from the second merge source is missing")
	}
	if m, _ := topLevelMapping([]byte("\"<<\": 1\n")); m["<<"] == nil {
		t.Error("a quoted << is a plain key, not a merge")
	}
	m, err = topLevelMapping([]byte("x-key: &key <<\n? *key\n: {a: 1}\n<<: {egress: 1}\n"))
	if err != nil {
		t.Fatal(err)
	}
	if m["<<"] == nil || m["egress"] == nil {
		t.Errorf("keys = %v; want the aliased << as a plain key and egress from the real merge", keysOf(m))
	}
	if m, _ := topLevelMapping([]byte("!!binary ZWdyZXNz: 1\n")); m["egress"] == nil {
		t.Errorf("keys = %v; want the !!binary key decoded to egress", keysOf(m))
	}
	for _, body := range []string{"", "# only a comment\n", "~\n", "name: [unterminated"} {
		if m, err := topLevelMapping([]byte(body)); m != nil || err != nil {
			t.Errorf("topLevelMapping(%q) = %v, %v; want nil, nil", body, m, err)
		}
	}
	for _, body := range []string{"- egress\n", "egress\n"} {
		if _, err := topLevelMapping([]byte(body)); err == nil {
			t.Errorf("topLevelMapping(%q) = nil error; want a not-a-mapping refusal", body)
		}
		if err := rejectRemovedKeys([]byte(body)); err == nil {
			t.Errorf("rejectRemovedKeys(%q) = nil; want a not-a-mapping refusal", body)
		}
	}
	// A top-level key that is not a string cannot be read: the scan refuses
	// rather than skip its check (the typed load refuses it as well).
	body := "? [a, b]\n: c\negress: {}\n"
	if _, err := topLevelMapping([]byte(body)); err == nil || !strings.Contains(err.Error(), "top-level keys cannot be read") {
		t.Errorf("topLevelMapping(%q) = %v; want a cannot-be-read refusal", body, err)
	}
	if err := yaml.Unmarshal([]byte(body), DefaultServerConfig()); err == nil {
		t.Errorf("the typed load accepted %q; the scan's refusal is then the only one", body)
	}
}

func keysOf(m configMapping) []string {
	out := make([]string, 0, len(m))
	for k := range m {
		out = append(out, k)
	}
	return out
}
