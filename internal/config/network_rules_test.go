package config

import (
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"runtime"
	"slices"
	"strings"
	"testing"

	"gopkg.in/yaml.v3"

	"github.com/charliek/shed/internal/gate/policy"
)

// loadNetworkYAML loads a Firecracker config with the given network block
// (and any more top-level YAML) through the CLI loader, which runs the
// removed- and unknown-key scans and validation.
func loadNetworkYAML(t *testing.T, body string) (*ServerConfig, error) {
	t.Helper()
	p := filepath.Join(t.TempDir(), "server.yaml")
	if err := os.WriteFile(p, []byte("name: t\ndefault_backend: firecracker\nfirecracker: {}\n"+body), 0o600); err != nil {
		t.Fatal(err)
	}
	return LoadServerConfigForCLI(p)
}

func manyEntries(prefix string, n int) string {
	var b strings.Builder
	for i := 0; i < n; i++ {
		fmt.Fprintf(&b, "        - host: h%d.%s.example.test\n", i, prefix)
	}
	return b.String()
}

func TestRuleSetGrammar(t *testing.T) {
	tests := []struct {
		name    string
		body    string
		wantErr string // "" accepts
	}{
		{"plan example", `network:
  default_rules: [github, packages]
  rule_sets:
    staging:
      allow:
        - host: api.staging.example.test
        - host: "*.cdn.example.test"
        - host: db.staging.example.test
          ports: [5432]
  gate:
    user: shed-gate
    ports: {http: 15080, tls: 15443, tcp: 15000, dns: 15353}
    audit: false
`, ""},
		{"empty set", "network:\n  rule_sets:\n    audit-empty:\n      allow: []\n", ""},
		{"web ports on a wildcard", "network:\n  rule_sets:\n    s:\n      allow:\n        - host: \"*.example.test\"\n          ports: [80, 443]\n", ""},
		{"set name upper case", "network:\n  rule_sets:\n    Staging:\n      allow: []\n", `rule-set name "Staging"`},
		{"set name leading dash", "network:\n  rule_sets:\n    -x:\n      allow: []\n", `rule-set name "-x"`},
		{"set name too long", "network:\n  rule_sets:\n    " + strings.Repeat("a", 41) + ":\n      allow: []\n", "1 to 40 characters"},
		{"set name of 40", "network:\n  rule_sets:\n    " + strings.Repeat("a", 40) + ":\n      allow: []\n", ""},
		{"host upper case", "network:\n  rule_sets:\n    s:\n      allow:\n        - host: API.example.test\n", "network.rule_sets.s.allow[0] (API.example.test)"},
		{"host trailing dot", "network:\n  rule_sets:\n    s:\n      allow:\n        - host: a.example.test.\n", "trailing dot"},
		{"address literal", "network:\n  rule_sets:\n    s:\n      allow:\n        - host: 10.0.0.1\n", "address literal"},
		{"bare star", "network:\n  rule_sets:\n    s:\n      allow:\n        - host: \"*\"\n", `bare "*"`},
		{"inner star", "network:\n  rule_sets:\n    s:\n      allow:\n        - host: \"a.*.example.test\"\n", "whole first label"},
		{"no host", "network:\n  rule_sets:\n    s:\n      allow:\n        - ports: [443]\n", "network.rule_sets.s.allow[0]: empty host"},
		{"port zero", "network:\n  rule_sets:\n    s:\n      allow:\n        - host: a.example.test\n          ports: [0]\n", `allow[0] (a.example.test): ports[0]: "0" (int) is not a port`},
		{"port too high", "network:\n  rule_sets:\n    s:\n      allow:\n        - host: a.example.test\n          ports: [65536]\n", `ports[0]: "65536" (int) is not a port`},
		{"port huge", "network:\n  rule_sets:\n    s:\n      allow:\n        - host: a.example.test\n          ports: [99999999999999999999]\n", "ports[0]: "},
		{"fractional port", "network:\n  rule_sets:\n    s:\n      allow:\n        - host: a.example.test\n          ports: [22, 443.9]\n", `allow[0] (a.example.test): ports[1]: "443.9" (float) is not a port`},
		{"null port", "network:\n  rule_sets:\n    s:\n      allow:\n        - host: a.example.test\n          ports: [22, null]\n", "ports[1]: null is not a port"},
		{"string port", "network:\n  rule_sets:\n    s:\n      allow:\n        - host: a.example.test\n          ports: [\"443\"]\n", `ports[0]: "443" (str) is not a port`},
		{"ports not a list", "network:\n  rule_sets:\n    s:\n      allow:\n        - host: a.example.test\n          ports: 443\n", `ports: "443" (int) is not a list of ports`},
		{"null ports", "network:\n  rule_sets:\n    s:\n      allow:\n        - host: a.example.test\n          ports: null\n", "allow[0] (a.example.test): ports: null is not a list of ports (leave ports out for 80 and 443)"},
		{"empty ports value", "network:\n  rule_sets:\n    s:\n      allow:\n        - host: a.example.test\n          ports:\n", "ports: null is not a list of ports"},
		// Keys are read through aliases: an alias whose anchor is named
		// "ports" but points at "port" is the key "port".
		{"alias key to an unknown key", "x-keys: [&ports port]\nnetwork:\n  rule_sets:\n    s:\n      allow:\n        - host: a.example.test\n          *ports : [8443]\n", `allow[0] (a.example.test): unknown key "port"`},
		{"alias key to a known key", "x-keys: [&p ports]\nnetwork:\n  rule_sets:\n    s:\n      allow:\n        - host: a.example.test\n          *p : [8443]\n", ""},
		{"alias key on a set", "x-keys: [&allow deny]\nnetwork:\n  rule_sets:\n    s:\n      *allow : []\n", `network.rule_sets.s: unknown key "deny"`},
		{"ports twice", "network:\n  rule_sets:\n    s:\n      allow:\n        - host: a.example.test\n          ports: [22]\n          ports: [8443]\n", `mapping key "ports" already defined`},
		{"ports twice through an alias", "x-keys: [&p ports]\nnetwork:\n  rule_sets:\n    s:\n      allow:\n        - host: a.example.test\n          ports: [22]\n          *p : [8443]\n", `key "ports" is given twice`},
		{"allow twice", "network:\n  rule_sets:\n    s:\n      allow: []\n      allow:\n        - host: a.example.test\n", `mapping key "allow" already defined`},
		{"allow twice through an alias", "x-keys: [&a allow]\nnetwork:\n  rule_sets:\n    s:\n      allow: []\n      *a :\n        - host: a.example.test\n", `network.rule_sets.s: key "allow" is given twice`},
		{"hex port", "network:\n  rule_sets:\n    s:\n      allow:\n        - host: a.example.test\n          ports: [0x1bb]\n", ""},
		{"numeric host", "network:\n  rule_sets:\n    s:\n      allow:\n        - host: 5\n", `allow[0]: host: "5" (int) is not a string`},
		{"boolean host", "network:\n  rule_sets:\n    s:\n      allow:\n        - host: true\n", `allow[0]: host: "true" (bool) is not a string`},
		{"null host", "network:\n  rule_sets:\n    s:\n      allow:\n        - host: null\n", "allow[0]: host: null is not a string"},
		{"wildcard other port", "network:\n  rule_sets:\n    s:\n      allow:\n        - host: \"*.example.test\"\n          ports: [5432]\n", "wildcard entry may name only ports 80 and 443"},
		{"empty ports", "network:\n  rule_sets:\n    s:\n      allow:\n        - host: a.example.test\n          ports: []\n", "ports is empty"},
		{"ports not numbers", "network:\n  rule_sets:\n    s:\n      allow:\n        - host: a.example.test\n          ports: [https]\n", `network.rule_sets.s.allow[0] (a.example.test): ports[0]: "https" (str) is not a port`},
		// Paths and methods (plan 045 C1b).
		{"paths", rq("paths: [/v1]"), ""},
		{"paths and methods", rq("paths: [\"/acme/*\", /user, \"/*\", /, /a/b/]\n          methods: [GET, POST, PATCH, M-SEARCH, X_Y2]"), ""},
		{"methods alone", "network:\n  rule_sets:\n    s:\n      allow:\n        - host: a.example.test\n        - host: b.example.test\n          methods: [GET]\n", ""},
		{"paths with port 443", rq("ports: [443]\n          paths: [/v1]"), ""},
		{"paths with a pchar set", rq("paths: [\"/a-._~!$&'()+,=:@/*\"]"), ""},
		{"paths on a wildcard", "network:\n  rule_sets:\n    s:\n      allow:\n        - host: \"*.example.test\"\n          paths: [/v1]\n", `allow[0] (*.example.test): an entry with paths or methods must name an exact host`},
		{"methods on a wildcard", "network:\n  rule_sets:\n    s:\n      allow:\n        - host: \"*.example.test\"\n          methods: [GET]\n", "must name an exact host"},
		{"paths with port 80", rq("ports: [80]\n          paths: [/v1]"), "admits port 443 only"},
		{"paths with 80 and 443", rq("ports: [80, 443]\n          paths: [/v1]"), "admits port 443 only"},
		{"methods with another port", rq("ports: [8443]\n          methods: [GET]"), "admits port 443 only"},
		{"path relative", rq("paths: [v1]"), `paths[0] "v1": a path must start with '/'`},
		{"path empty", rq("paths: [\"\"]"), `paths[0] "": an empty path`},
		{"path inner star", rq("paths: [\"/a/*/b\"]"), `paths[0] "/a/*/b": '*' is allowed only as the last segment`},
		{"path star not a segment", rq("paths: [\"/acme*\"]"), "'*' is allowed only"},
		{"path double star", rq("paths: [\"/acme/**\"]"), "'*' is allowed only"},
		{"path query", rq("paths: [\"/a?b=1\"]"), "no query"},
		{"path fragment", rq("paths: [\"/a#b\"]"), "no query or fragment"},
		{"path percent", rq("paths: [/a%2Fb]"), "percent-encoded"},
		{"path semicolon", rq("paths: [\"/a;b\"]"), "';'"},
		{"path dot segment", rq("paths: [/a/./b]"), "dot segment"},
		{"path dot-dot segment", rq("paths: [/a/../b]"), "dot segment"},
		{"path dot-dot prefix", rq("paths: [\"/a/../*\"]"), "dot segment"},
		{"path empty segment", rq("paths: [//a]"), "empty segment"},
		{"path empty inner segment", rq("paths: [\"/a//*\"]"), "empty segment"},
		{"path space", rq("paths: [\"/a b\"]"), "a path character outside"},
		{"path non-ASCII", rq("paths: [\"/caf\u00e9\"]"), "a path character outside"},
		{"path backslash", rq("paths: [\"/a\\\\b\"]"), "a path character outside"},
		{"path too long", rq("paths: [/" + strings.Repeat("a", 256) + "]"), "longer than 256"},
		{"path twice", rq("paths: [/a, /a]"), `paths[1] "/a" is given twice`},
		{"paths empty", rq("paths: []"), "paths is empty (leave paths out for every path)"},
		{"paths null", rq("paths: null"), "paths: null is not a list of paths"},
		{"paths not a list", rq("paths: /v1"), "is not a list of paths"},
		{"path not a string", rq("paths: [5]"), `paths[0]: "5" (int) is not a string`},
		{"too many paths", rq("paths: [" + manyPaths(65) + "]"), "65 paths, more than 64"},
		{"64 paths", rq("paths: [" + manyPaths(64) + "]"), ""},
		{"method lower case", rq("methods: [get]"), `methods[0] "get": a method is an HTTP token in upper case`},
		{"method mixed case", rq("methods: [Get]"), "a method is an HTTP token in upper case"},
		{"method connect", rq("methods: [CONNECT]"), "CONNECT, TRACE and TRACK are never allowed"},
		{"method trace", rq("methods: [GET, TRACE]"), `methods[1] "TRACE"`},
		{"method digit first", rq("methods: [1GET]"), ""},
		{"method token punctuation", rq("methods: [\"M+X\", \"A.B\", \"X!\"]"), ""},
		{"method slash", rq("methods: [\"A/B\"]"), "a method is an HTTP token in upper case"},
		{"method track", rq("methods: [TRACK]"), "CONNECT, TRACE and TRACK are never allowed"},
		{"method too long", rq("methods: [" + strings.Repeat("A", 33) + "]"), "1 to 32 characters"},
		{"method twice", rq("methods: [GET, GET]"), "is given twice"},
		{"methods empty", rq("methods: []"), "methods is empty"},
		{"too many methods", rq("methods: [A, B, C, D, E, F, G, H, I, J, K, L, M, N, O, P, Q]"), "17 methods, more than 16"},
		{"unknown entry key", "network:\n  rule_sets:\n    s:\n      allow:\n        - host: a.example.test\n          port: 22\n", `allow[0] (a.example.test): unknown key "port"`},
		{"entry not a mapping", "network:\n  rule_sets:\n    s:\n      allow:\n        - a.example.test\n", "network.rule_sets.s.allow[0]: an entry is a mapping"},
		{"unknown set key", "network:\n  rule_sets:\n    s:\n      allow: []\n      deny: []\n", `network.rule_sets.s: unknown key "deny"`},
		{"credentials on a set", "network:\n  rule_sets:\n    s:\n      allow: []\n      credentials: []\n", `network.rule_sets.s: unknown key "credentials"`},
		{"256 entries", "network:\n  rule_sets:\n    s:\n      allow:\n" + manyEntries("s", 256), ""},
		{"257 entries", "network:\n  rule_sets:\n    s:\n      allow:\n" + manyEntries("s", 257), "network.rule_sets.s: 257 entries, more than 256"},
		{"unknown network key", "network:\n  rule_set: {}\n", "field rule_set not found"},
		{"unknown gate key", "network:\n  gate:\n    users: x\n", "field users not found"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			_, err := loadNetworkYAML(t, tt.body)
			if tt.wantErr == "" {
				if err != nil {
					t.Fatalf("refused: %v", err)
				}
				return
			}
			if err == nil || !strings.Contains(err.Error(), tt.wantErr) {
				t.Fatalf("error %v, want one containing %q", err, tt.wantErr)
			}
		})
	}
}

// rq is a rule-set document whose one entry, for a.example.test, adds the
// lines in extra (indented under the entry).
func rq(extra string) string {
	return "network:\n  rule_sets:\n    s:\n      allow:\n        - host: a.example.test\n          " + extra + "\n"
}

// manyPaths is n distinct path patterns, comma separated.
func manyPaths(n int) string {
	out := make([]string, 0, n)
	for i := 0; i < n; i++ {
		out = append(out, fmt.Sprintf("/p%d", i))
	}
	return strings.Join(out, ", ")
}

func TestRuleSetLimits(t *testing.T) {
	var b strings.Builder
	b.WriteString("network:\n  rule_sets:\n")
	for i := 0; i < MaxRuleSets+1; i++ {
		fmt.Fprintf(&b, "    s%d:\n      allow: []\n", i)
	}
	if _, err := loadNetworkYAML(t, b.String()); err == nil || !strings.Contains(err.Error(), "65 sets, more than 64") {
		t.Fatalf("65 sets: %v", err)
	}

	// Five full sets resolve to more entries than one shed's policy may
	// hold: refused as a default, fine as sets no list names together.
	b.Reset()
	b.WriteString("network:\n  rule_sets:\n")
	for i := 0; i < 5; i++ {
		fmt.Fprintf(&b, "    big%d:\n      allow:\n%s", i, manyEntries(fmt.Sprintf("big%d", i), 256))
	}
	sets := b.String()
	if _, err := loadNetworkYAML(t, sets); err != nil {
		t.Fatalf("five full sets: %v", err)
	}
	_, err := loadNetworkYAML(t, sets+"  default_rules: [big0, big1, big2, big3, big4]\n")
	if err == nil || !strings.Contains(err.Error(), "network.default_rules") || !strings.Contains(err.Error(), "more than 1024 entries") {
		t.Fatalf("1,280 default entries: %v", err)
	}
	if _, err := loadNetworkYAML(t, sets+"  default_rules: [big0, big1, big2, big3]\n"); err != nil {
		t.Fatalf("1,024 default entries: %v", err)
	}
}

func TestDefaultRules(t *testing.T) {
	tests := []struct {
		name    string
		body    string
		wantErr string
	}{
		{"built-in", "network:\n  default_rules: [github, models]\n", ""},
		{"own set", "network:\n  default_rules: [staging]\n  rule_sets:\n    staging:\n      allow: []\n", ""},
		{"missing set", "network:\n  default_rules: [github, staging]\n", `network.default_rules: rule set "staging" is not one this server has`},
		{"malformed name", "network:\n  default_rules: [GitHub]\n", `network.default_rules: rule-set name "GitHub"`},
		{"duplicates", "network:\n  default_rules: [github, github]\n", ""},
		{"null element", "network:\n  default_rules: [github, null]\n", "network.default_rules[1]: null is not a string"},
		{"only null", "network:\n  default_rules: [null]\n", "network.default_rules[0]: null is not a string"},
		{"number", "network:\n  default_rules: [5]\n", `network.default_rules[0]: "5" (int) is not a string`},
		// The typed load refuses it first.
		{"not a list", "network:\n  default_rules: github\n", "cannot unmarshal !!str `github`"},
		// Present, the field must be a list; leaving it out means none.
		{"null list", "network:\n  default_rules: null\n", "network.default_rules: null is not a list of rule-set names (leave the field out for no default rule sets)"},
		{"empty value", "network:\n  default_rules:\n", "network.default_rules: null is not a list"},
		{"empty list", "network:\n  default_rules: []\n", ""},
		{"left out", "network:\n  default_profile: open\n", ""},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			_, err := loadNetworkYAML(t, tt.body)
			if tt.wantErr == "" {
				if err != nil {
					t.Fatalf("refused: %v", err)
				}
				return
			}
			if err == nil || !strings.Contains(err.Error(), tt.wantErr) {
				t.Fatalf("error %v, want one containing %q", err, tt.wantErr)
			}
		})
	}
	cfg, err := loadNetworkYAML(t, "network:\n  default_rules: [packages, github, packages]\n")
	if err != nil {
		t.Fatal(err)
	}
	if got := cfg.NetworkDefaultRules(); !slices.Equal(got, []string{"github", "packages"}) {
		t.Errorf("default rules %v", got)
	}
}

// TestBuiltinGithubSetAdmitsTheGateCredentialHosts: every host the GitHub gate
// credential binds is in the built-in github set, so a shed on that set alone
// is not refused them. The Rust test of gate_rules() holds the same fixture to
// the credential's own table.
func TestBuiltinGithubSetAdmitsTheGateCredentialHosts(t *testing.T) {
	raw, err := os.ReadFile("../../crates/fixtures/network/github-gate-hosts.json")
	if err != nil {
		t.Fatal(err)
	}
	var doc struct {
		Hosts []string `json:"hosts"`
	}
	if err := json.Unmarshal(raw, &doc); err != nil {
		t.Fatal(err)
	}
	if len(doc.Hosts) == 0 {
		t.Fatal("fixture lists no hosts")
	}
	for _, h := range doc.Hosts {
		t.Run(h, func(t *testing.T) {
			found := false
			for _, e := range builtinRuleSets["github"] {
				// No ports: the entry admits 80 and 443.
				if e.Host == h && len(e.Ports) == 0 {
					found = true
				}
			}
			if !found {
				t.Errorf("the github gate credential binds %s, which the built-in github set lacks", h)
			}
		})
	}
}

func TestBuiltinRuleSets(t *testing.T) {
	if got, want := BuiltinRuleSetNames(), []string{"containers", "github", "models", "packages"}; !slices.Equal(got, want) {
		t.Fatalf("built-in sets %v, want %v", got, want)
	}
	// Each is valid by the same grammar as an operator's set.
	for name, entries := range builtinRuleSets {
		if err := policy.ValidateSetName(name); err != nil {
			t.Errorf("%s: %v", name, err)
		}
		if len(entries) == 0 || len(entries) > MaxRuleSetEntries {
			t.Errorf("%s: %d entries", name, len(entries))
		}
		for i, e := range entries {
			if err := policy.ValidateEntry(e); err != nil {
				t.Errorf("%s[%d]: %v", name, i, err)
			}
		}
	}

	var none *ServerConfig
	gh, ok := none.NetworkRuleSet("github")
	if !ok || !gh.BuiltIn || len(gh.Allow) == 0 {
		t.Fatalf("github on a nil config: %+v %v", gh, ok)
	}
	// What the lookup returns is a copy: changing it changes no later one.
	gh.Allow[0].Host = "changed.example.test"
	if again, _ := none.NetworkRuleSet("github"); again.Allow[0].Host == "changed.example.test" {
		t.Fatal("the built-in set was changed through a lookup")
	}
	if names := ruleSetNames(none.NetworkRuleSets()); !slices.Equal(names, BuiltinRuleSetNames()) {
		t.Errorf("sets on a nil config %v", names)
	}
}

func TestOperatorSetReplacesBuiltin(t *testing.T) {
	cfg, err := loadNetworkYAML(t, "network:\n  rule_sets:\n    github:\n      allow:\n        - host: git.example.test\n    staging:\n      allow: []\n")
	if err != nil {
		t.Fatal(err)
	}
	gh, ok := cfg.NetworkRuleSet("github")
	if !ok || gh.BuiltIn || len(gh.Allow) != 1 || gh.Allow[0].Host != "git.example.test" {
		t.Fatalf("github %+v", gh)
	}
	if got := cfg.ReplacedBuiltinRuleSets(); !slices.Equal(got, []string{"github"}) {
		t.Errorf("replaced %v", got)
	}
	sets := cfg.NetworkRuleSets()
	if got := ruleSetNames(sets); !slices.Equal(got, []string{"containers", "github", "models", "packages", "staging"}) {
		t.Errorf("sets %v", got)
	}
	for _, s := range sets {
		if s.BuiltIn != (s.Name != "github" && s.Name != "staging") {
			t.Errorf("%s built in = %v", s.Name, s.BuiltIn)
		}
	}
}

func TestGateConfig(t *testing.T) {
	var none *ServerConfig
	if none.GateUser() != "shed-gate" || none.GateAudit() {
		t.Fatalf("defaults %q %v", none.GateUser(), none.GateAudit())
	}
	if got := none.GatePorts(); got != (GatePorts{HTTP: 15080, TLS: 15443, TCP: 15000, DNS: 15353}) {
		t.Fatalf("default ports %+v", got)
	}
	cfg, err := loadNetworkYAML(t, "network:\n  gate:\n    user: gatekeeper\n    ports: {http: 25080, dns: 25353}\n    audit: true\n")
	if err != nil {
		t.Fatal(err)
	}
	if cfg.GateUser() != "gatekeeper" || !cfg.GateAudit() {
		t.Errorf("user %q audit %v", cfg.GateUser(), cfg.GateAudit())
	}
	if got := cfg.GatePorts(); got != (GatePorts{HTTP: 25080, TLS: 15443, TCP: 15000, DNS: 25353}) {
		t.Errorf("ports %+v (unset ones keep their defaults)", got)
	}

	tests := []struct {
		name    string
		body    string
		wantErr string
	}{
		{"root", "network:\n  gate:\n    user: root\n", "never runs as root"},
		{"bad user", "network:\n  gate:\n    user: \"Gate Keeper\"\n", "invalid network.gate.user"},
		{"low port", "network:\n  gate:\n    ports: {dns: 53}\n", "invalid network.gate.ports.dns: 53"},
		{"high port", "network:\n  gate:\n    ports: {tcp: 70000}\n", "invalid network.gate.ports.tcp: 70000"},
		{"two the same", "network:\n  gate:\n    ports: {http: 15443}\n", "network.gate.ports.tls: 15443 is also network.gate.ports.http"},
		{"the server's ssh port", "ssh_port: 15000\nnetwork:\n  gate: {}\n", "network.gate.ports.tcp: 15000 is also ssh_port"},
		// The default ports are checked with no gate block, or no network
		// block, at all.
		{"ssh port, no gate block", "ssh_port: 15000\nnetwork:\n  default_profile: open\n", "network.gate.ports.tcp: 15000 is also ssh_port"},
		{"ssh port, no network block", "ssh_port: 15353\n", "network.gate.ports.dns: 15353 is also ssh_port"},
		{"http port, no network block", "http_port: 15080\n", "network.gate.ports.http: 15080 is also http_port"},
		{"unknown port key", "network:\n  gate:\n    ports: {udp: 16000}\n", "field udp not found"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			_, err := loadNetworkYAML(t, tt.body)
			if err == nil || !strings.Contains(err.Error(), tt.wantErr) {
				t.Fatalf("error %v, want one containing %q", err, tt.wantErr)
			}
		})
	}
}

func TestClientRules(t *testing.T) {
	auth := "auth:\n  mode: mtls\n  ssh:\n    github_users: [someone]\n  clients:\n    ci-bot:\n      policy:\n        name_prefix: ci-bot-\n        max_sheds: 4\n        max_age: 30h\n"
	tests := []struct {
		name    string
		body    string
		wantErr string
	}{
		{"gated with rules", auth + "        network: gated\n        rules: [github]\n", ""},
		{"gated with the server's defaults", "network:\n  default_rules: [packages]\n" + auth + "        network: gated\n", ""},
		{"gated with neither", auth + "        network: gated\n", "auth.clients.ci-bot.policy.network is gated with no rules"},
		{"rules without gated", auth + "        network: open\n        rules: [github]\n", "auth.clients.ci-bot.policy.rules is allowed only with network: gated"},
		{"rules with the isolated default", auth + "        rules: [github]\n", "the client's sheds are isolated"},
		{"unknown set", auth + "        network: gated\n        rules: [github, staging]\n", `auth.clients.ci-bot.policy.rules: rule set "staging" is not one this server has`},
		{"malformed set", auth + "        network: gated\n        rules: [\"x y\"]\n", `auth.clients.ci-bot.policy.rules: rule-set name "x y"`},
		// A null element must not turn a pin into an empty list that then
		// inherits the server's default_rules.
		{"null pin", "network:\n  default_rules: [github]\n" + auth + "        network: gated\n        rules: [null]\n", "auth.clients.ci-bot.policy.rules[0]: null is not a string"},
		{"null among pins", auth + "        network: gated\n        rules: [staging, ~]\n", "auth.clients.ci-bot.policy.rules[1]: null is not a string"},
		{"numeric pin", auth + "        network: gated\n        rules: [42]\n", `auth.clients.ci-bot.policy.rules[0]: "42" (int) is not a string`},
		{"mapping pin", auth + "        network: gated\n        rules: [{name: github}]\n", "auth.clients.ci-bot.policy.rules[0]: a mapping is not a string"},
		{"pins not a list", auth + "        network: gated\n        rules: github\n", `auth.clients.ci-bot.policy.rules: "github" (str) is not a list`},
		// Present, rules must be a non-empty list: a null or empty one
		// would fall back to default_rules. Leaving it out does that.
		{"null rules", "network:\n  default_rules: [github]\n" + auth + "        network: gated\n        rules: null\n", "auth.clients.ci-bot.policy.rules: null is not a list of rule-set names (leave the field out for network.default_rules)"},
		{"empty rules value", "network:\n  default_rules: [github]\n" + auth + "        network: gated\n        rules:\n", "auth.clients.ci-bot.policy.rules: null is not a list"},
		{"empty rules list", "network:\n  default_rules: [github]\n" + auth + "        network: gated\n        rules: []\n", "auth.clients.ci-bot.policy.rules: an empty list (leave the field out for network.default_rules)"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			// Validated with the mode names (no backend yet enforces gated,
			// which validateNetworkBackend refuses on its own).
			// The key scans refuse a malformed list; the rest is
			// validateNetwork's.
			cfg, err := parseNetworkOnly(t, tt.body)
			if err == nil {
				err = cfg.validateNetwork()
			}
			if tt.wantErr == "" {
				if err != nil {
					t.Fatalf("refused: %v", err)
				}
				return
			}
			if err == nil || !strings.Contains(err.Error(), tt.wantErr) {
				t.Fatalf("error %v, want one containing %q", err, tt.wantErr)
			}
		})
	}

	cfg := &ServerConfig{Network: &NetworkConfig{DefaultRules: []string{"packages", "github"}}}
	if got := cfg.ClientNetworkRules(ServiceClientPolicy{Rules: []string{"models", "containers", "models"}}); !slices.Equal(got, []string{"containers", "models"}) {
		t.Errorf("pinned rules %v", got)
	}
	if got := cfg.ClientNetworkRules(ServiceClientPolicy{}); !slices.Equal(got, []string{"github", "packages"}) {
		t.Errorf("default rules %v", got)
	}
}

// parseNetworkOnly decodes a config body the way the loader does (the key
// scans, then the typed unmarshal) without its backend checks.
func parseNetworkOnly(t *testing.T, body string) (*ServerConfig, error) {
	t.Helper()
	data := []byte("name: t\n" + body)
	if err := rejectRemovedKeys(data); err != nil {
		return nil, err
	}
	var cfg ServerConfig
	if err := yaml.Unmarshal(data, &cfg); err != nil {
		return nil, err
	}
	return &cfg, nil
}

func TestResolveNetworkRules(t *testing.T) {
	cfg := &ServerConfig{Network: &NetworkConfig{RuleSets: map[string]RuleSetConfig{
		"staging": {Allow: []RuleEntryConfig{
			{Host: "db.staging.example.test", Ports: []int{5432, 5432}},
			{Host: "api.staging.example.test"},
			{Host: "*.cdn.example.test"},
		}},
		"overlap": {Allow: []RuleEntryConfig{
			{Host: "api.staging.example.test"},
			{Host: "db.staging.example.test", Ports: []int{5432}},
			{Host: "db.staging.example.test", Ports: []int{6432, 5432}},
		}},
		"empty": {Allow: []RuleEntryConfig{}},
	}}}

	pol, missing, err := cfg.ResolveNetworkRules([]string{"staging", "overlap", "staging"})
	if err != nil || len(missing) != 0 {
		t.Fatalf("resolve: %v missing %v", err, missing)
	}
	want := policy.Policy{Version: 1, Mode: "gated", Sets: []string{"overlap", "staging"}, Allow: []policy.Entry{
		{Host: "*.cdn.example.test"},
		{Host: "api.staging.example.test"},
		{Host: "db.staging.example.test", Ports: []int{5432}},
		{Host: "db.staging.example.test", Ports: []int{5432, 6432}},
	}}
	gotJSON, _ := json.Marshal(pol)
	wantJSON, _ := json.Marshal(want)
	if string(gotJSON) != string(wantJSON) {
		t.Fatalf("resolved\n got %s\nwant %s", gotJSON, wantJSON)
	}
	// Order does not matter: equal policies compare equal.
	again, _, _ := cfg.ResolveNetworkRules([]string{"overlap", "staging"})
	if againJSON, _ := json.Marshal(again); string(againJSON) != string(gotJSON) {
		t.Errorf("another order gave %s", againJSON)
	}

	// A set the server no longer has (and a malformed stored name) gives
	// nothing and is reported: stricter, never looser (R7).
	pol, missing, err = cfg.ResolveNetworkRules([]string{"staging", "gone", "Bad Name"})
	if err != nil {
		t.Fatal(err)
	}
	if !slices.Equal(missing, []string{"Bad Name", "gone"}) || !slices.Equal(pol.Sets, []string{"staging"}) || len(pol.Allow) != 3 {
		t.Errorf("missing %v sets %v allow %v", missing, pol.Sets, pol.Allow)
	}
	pol, missing, err = cfg.ResolveNetworkRules([]string{"gone"})
	if err != nil || !slices.Equal(missing, []string{"gone"}) || len(pol.Allow) != 0 || pol.Allow == nil {
		t.Errorf("only a missing set: %+v %v %v", pol, missing, err)
	}
	// An empty set reaches nothing, and encodes an empty list, not null.
	pol, _, _ = cfg.ResolveNetworkRules([]string{"empty"})
	if b, _ := json.Marshal(pol); string(b) != `{"version":1,"mode":"gated","audit":false,"sets":["empty"],"allow":[]}` {
		t.Errorf("empty set: %s", b)
	}

	// Audit comes from network.gate.audit.
	cfg.Network.Gate = &GateConfig{Audit: true}
	if pol, _, _ = cfg.ResolveNetworkRules([]string{"empty"}); !pol.Audit {
		t.Error("audit not carried")
	}

	// Too many entries: an error, and no policy (the shed stays closed).
	big := make([]RuleEntryConfig, 0, 256)
	for i := 0; i < 256; i++ {
		big = append(big, RuleEntryConfig{Host: fmt.Sprintf("h%d.example.test", i)})
	}
	for i := 0; i < 5; i++ {
		b := slices.Clone(big)
		for j := range b {
			b[j].Host = fmt.Sprintf("s%d-%s", i, b[j].Host)
		}
		cfg.Network.RuleSets[fmt.Sprintf("big%d", i)] = RuleSetConfig{Allow: b}
	}
	if _, _, err := cfg.ResolveNetworkRules([]string{"big0", "big1", "big2", "big3", "big4"}); !errors.Is(err, ErrTooManyRuleEntries) {
		t.Errorf("1,280 entries: %v", err)
	}
	if _, _, err := cfg.ResolveNetworkRules([]string{"big0", "big1", "big2", "big3"}); err != nil {
		t.Errorf("1,024 entries: %v", err)
	}
}

// Two rule sets that give one host different paths or methods both keep
// their entry (plan 045 P9: entryKey includes paths and methods), so the
// gate allows their union; an entry with paths or methods resolves to port
// 443; equal entries (paths and methods in any order) are kept once; and a
// plain entry for the same host stays beside them.
func TestResolveNetworkRulesPathsAndMethods(t *testing.T) {
	cfg, err := loadNetworkYAML(t, `network:
  rule_sets:
    forge-acme:
      allow:
        - host: api.example.test
          paths: ["/repos/acme/*", /user]
          methods: [POST, GET]
        - host: git.example.test
          paths: ["/acme/*"]
    forge-other:
      allow:
        - host: api.example.test
          ports: [443]
          paths: ["/repos/other/*"]
        - host: api.example.test
          paths: [/user, "/repos/acme/*"]
          methods: [GET, POST]
        - host: api.example.test
          methods: [GET]
    forge-plain:
      allow:
        - host: api.example.test
`)
	if err != nil {
		t.Fatal(err)
	}
	pol, missing, err := cfg.ResolveNetworkRules([]string{"forge-acme", "forge-other", "forge-plain"})
	if err != nil || len(missing) != 0 {
		t.Fatalf("resolve: %v missing %v", err, missing)
	}
	want := []policy.Entry{
		{Host: "api.example.test"},
		{Host: "api.example.test", Ports: []int{443}, Methods: []string{"GET"}},
		{Host: "api.example.test", Ports: []int{443}, Paths: []string{"/repos/acme/*", "/user"}, Methods: []string{"GET", "POST"}},
		{Host: "api.example.test", Ports: []int{443}, Paths: []string{"/repos/other/*"}},
		{Host: "git.example.test", Ports: []int{443}, Paths: []string{"/acme/*"}},
	}
	gotJSON, _ := json.Marshal(pol.Allow)
	wantJSON, _ := json.Marshal(want)
	if string(gotJSON) != string(wantJSON) {
		t.Fatalf("resolved\n got %s\nwant %s", gotJSON, wantJSON)
	}
	// The gate reads what the server resolved.
	data, _ := json.Marshal(pol)
	parsed, err := policy.Parse(data)
	if err != nil {
		t.Fatalf("the gate refuses the resolved policy: %v", err)
	}
	// Without the plain set: the union of the paths entries, 443 only.
	pol, _, _ = cfg.ResolveNetworkRules([]string{"forge-acme", "forge-other"})
	for _, c := range []struct {
		method, path string
		port         int
		want         bool
	}{
		{"GET", "/repos/acme/x", 443, true},
		{"POST", "/repos/acme/x", 443, true},
		{"DELETE", "/repos/acme/x", 443, false},
		{"DELETE", "/repos/other/x", 443, true}, // the second set's entry has no methods
		{"GET", "/elsewhere", 443, true},        // the methods-only entry
		{"POST", "/elsewhere", 443, false},
		{"GET", "/repos/acme/x", 80, false},
	} {
		if got := pol.AllowRequest("api.example.test", c.port, c.method, c.path).Allowed; got != c.want {
			t.Errorf("%s %s on %d: %v, want %v", c.method, c.path, c.port, got, c.want)
		}
	}
	if _, ok := pol.Match("api.example.test", 80); ok {
		t.Error("port 80 allowed to a host only paths entries name")
	}
	if !parsed.Terminates("git.example.test") || parsed.Terminates("other.example.test") {
		t.Error("termination wrong")
	}
	// The API reports a configured entry with its one port.
	set, _ := cfg.NetworkRuleSet("forge-acme")
	if !slices.Equal(set.Allow[1].Ports, []int{443}) || !slices.Equal(set.Allow[1].Paths, []string{"/acme/*"}) {
		t.Errorf("rule set entry %+v", set.Allow[1])
	}
}

func TestResolveShedNetworkPolicy(t *testing.T) {
	cfg := &ServerConfig{Network: &NetworkConfig{RuleSets: map[string]RuleSetConfig{
		"staging": {Allow: []RuleEntryConfig{{Host: "db.staging.example.test", Ports: []int{5432}}}},
	}}}
	for _, mode := range []string{"", NetworkProfileOpen, NetworkProfileIsolated, NetworkProfileNone} {
		if _, err := cfg.ResolveShedNetworkPolicy(&Shed{Name: "a", NetworkProfile: mode, NetworkRules: []string{"staging"}}); !errors.Is(err, ErrNotGated) {
			t.Errorf("mode %q: %v", mode, err)
		}
	}
	if _, err := cfg.ResolveShedNetworkPolicy(nil); !errors.Is(err, ErrNotGated) {
		t.Errorf("nil shed: %v", err)
	}
	r, err := cfg.ResolveShedNetworkPolicy(&Shed{Name: "a", NetworkProfile: NetworkProfileGated, NetworkRules: []string{"staging", "removed"}})
	if err != nil {
		t.Fatal(err)
	}
	if string(r.JSON) != `{"version":1,"mode":"gated","audit":false,"sets":["staging"],"allow":[{"host":"db.staging.example.test","ports":[5432]}]}` {
		t.Errorf("policy %s", r.JSON)
	}
	if !slices.Equal(r.Missing, []string{"removed"}) {
		t.Errorf("missing %v", r.Missing)
	}
	// What the server sends is what the gate accepts.
	parsed, err := policy.Parse(r.JSON)
	if err != nil {
		t.Fatalf("the gate refuses the resolved policy: %v", err)
	}
	if !parsed.PortRule("db.staging.example.test", 5432) || parsed.NameAllowed("api.staging.example.test") {
		t.Errorf("parsed %+v", parsed)
	}
	// A gated shed with no names reaches nothing.
	r, err = cfg.ResolveShedNetworkPolicy(&Shed{Name: "a", NetworkProfile: NetworkProfileGated})
	if err != nil || len(r.Policy.Allow) != 0 {
		t.Errorf("no names: %+v %v", r, err)
	}
}

func TestCheckNetworkRules(t *testing.T) {
	cfg := &ServerConfig{}
	if err := cfg.CheckNetworkRules(nil); err != nil {
		t.Errorf("none: %v", err)
	}
	if err := cfg.CheckNetworkRules([]string{"github", "packages"}); err != nil {
		t.Errorf("built-ins: %v", err)
	}
	err := cfg.CheckNetworkRules([]string{"github", "nope"})
	if err == nil || !strings.Contains(err.Error(), `rule set "nope" is not one this server has (it has containers, github, models or packages)`) {
		t.Errorf("unknown: %v", err)
	}
	many := make([]string, MaxRuleSets+1)
	for i := range many {
		many[i] = fmt.Sprintf("s%d", i)
	}
	if err := cfg.CheckNetworkRules(many); err == nil || !strings.Contains(err.Error(), "more than 64") {
		t.Errorf("65 names: %v", err)
	}
}

func TestShedNetworkRulesRoundTrip(t *testing.T) {
	in := Shed{Name: "a", NetworkProfile: NetworkProfileGated, NetworkRules: []string{"github", "staging"}}
	data, err := json.Marshal(in)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(data), `"network_rules":["github","staging"]`) {
		t.Errorf("record %s", data)
	}
	var out Shed
	if err := json.Unmarshal(data, &out); err != nil || !slices.Equal(out.NetworkRules, in.NetworkRules) {
		t.Errorf("round trip %v %v", out.NetworkRules, err)
	}
	// Omitted when empty.
	data, _ = json.Marshal(Shed{Name: "b", NetworkProfile: NetworkProfileOpen})
	if strings.Contains(string(data), "network_rules") {
		t.Errorf("open record %s", data)
	}
	// A create request carries them on the wire, and omits them when none.
	var req CreateShedRequest
	if err := json.Unmarshal([]byte(`{"name":"a","network":"gated","network_rules":["github"]}`), &req); err != nil || !slices.Equal(req.NetworkRules, []string{"github"}) {
		t.Errorf("create request %v %v", req.NetworkRules, err)
	}
	if data, _ := json.Marshal(CreateShedRequest{Name: "b"}); strings.Contains(string(data), "network_rules") {
		t.Errorf("create request %s", data)
	}
	// network_rules_missing is computed when a record is reported, and
	// never stored.
	data, _ = json.Marshal(Shed{Name: "c", NetworkRulesMissing: []string{"old"}})
	if !strings.Contains(string(data), `"network_rules_missing":["old"]`) {
		t.Errorf("record %s", data)
	}
	if y, _ := yaml.Marshal(Shed{Name: "c", NetworkRulesMissing: []string{"old"}}); strings.Contains(string(y), "missing") {
		t.Errorf("stored %s", y)
	}
}

// A name that was the server's own set when the shed was created never
// falls back to the built-in of the same name once that set is removed.
func TestRemovedOverrideFailsClosed(t *testing.T) {
	override := &ServerConfig{Network: &NetworkConfig{RuleSets: map[string]RuleSetConfig{
		"github":  {Allow: []RuleEntryConfig{}},
		"staging": {Allow: []RuleEntryConfig{{Host: "api.staging.example.test"}}},
	}}}
	created := []string{"github", "packages", "staging"}
	server := override.ServerRuleSetNames(created)
	if !slices.Equal(server, []string{"github", "staging"}) {
		t.Fatalf("server's own sets at create: %v", server)
	}
	if got := (&ServerConfig{}).ServerRuleSetNames(created); got != nil {
		t.Errorf("no rule_sets: %v", got)
	}
	sh := &Shed{Name: "a", NetworkProfile: NetworkProfileGated, NetworkRules: created, NetworkRulesServer: server}

	// While the override is there, it is what the shed gets.
	r, err := override.ResolveShedNetworkPolicy(sh)
	if err != nil {
		t.Fatal(err)
	}
	if len(r.Missing) != 0 || slices.ContainsFunc(r.Policy.Allow, func(e policy.Entry) bool { return e.Host == "github.com" }) {
		t.Fatalf("with the override: missing %v allow %v", r.Missing, r.Policy.Allow)
	}

	// The override removed (and staging with it): both are missing, and
	// the built-in github is not given.
	removed := &ServerConfig{}
	r, err = removed.ResolveShedNetworkPolicy(sh)
	if err != nil {
		t.Fatal(err)
	}
	if !slices.Equal(r.Missing, []string{"github", "staging"}) || !slices.Equal(r.Policy.Sets, []string{"packages"}) {
		t.Errorf("override removed: missing %v sets %v", r.Missing, r.Policy.Sets)
	}
	if slices.ContainsFunc(r.Policy.Allow, func(e policy.Entry) bool {
		return slices.ContainsFunc(builtinRuleSets["github"], func(g policy.Entry) bool { return g.Host == e.Host })
	}) {
		t.Errorf("the built-in github came back: %v", r.Policy.Allow)
	}

	// A name that was built in at create follows the config: an override
	// added later replaces it whole (plan 043 §3.2).
	builtIn := &Shed{Name: "b", NetworkProfile: NetworkProfileGated, NetworkRules: []string{"github"}}
	r, err = override.ResolveShedNetworkPolicy(builtIn)
	if err != nil || len(r.Policy.Allow) != 0 || len(r.Missing) != 0 {
		t.Errorf("later override: %+v %v", r, err)
	}
	r, err = removed.ResolveShedNetworkPolicy(builtIn)
	if err != nil || len(r.Policy.Allow) == 0 {
		t.Errorf("built-in: %+v %v", r, err)
	}
}

// The gate's ports are compared with the server's own only where a gate can
// run: Firecracker, or detect where it picks Firecracker.
func TestGatePortsOnlyWhereAGateRuns(t *testing.T) {
	detectIsFC := runtime.GOOS == "linux"
	tests := []struct {
		backend string
		checked bool
	}{
		{BackendFirecracker, true},
		{BackendDetect, detectIsFC},
		{BackendVZ, false},
		{BackendRemote, false},
	}
	for _, tt := range tests {
		t.Run(tt.backend, func(t *testing.T) {
			// The default tcp port, and an explicit pair that collide.
			for _, c := range []*ServerConfig{
				{DefaultBackend: tt.backend, SSHPort: 15000},
				{DefaultBackend: tt.backend, SSHPort: 2222, Network: &NetworkConfig{Gate: &GateConfig{Ports: GatePortsConfig{HTTP: 16000, TLS: 16000}}}},
			} {
				err := c.validateGate()
				if tt.checked && err == nil {
					t.Errorf("%+v: no collision found", c)
				}
				if !tt.checked && err != nil {
					t.Errorf("%+v: checked: %v", c, err)
				}
			}
			// A written gate block is still checked for what it says.
			c := &ServerConfig{DefaultBackend: tt.backend, Network: &NetworkConfig{Gate: &GateConfig{User: "root", Ports: GatePortsConfig{DNS: 53}}}}
			if err := c.validateGate(); err == nil {
				t.Error("a root gate user accepted")
			}
		})
	}
}

// A gated shed's sets as the current config gives them: present ones in
// name order with their entries, and the names that give it nothing.
func TestShedNetworkRuleSets(t *testing.T) {
	c := &ServerConfig{Network: &NetworkConfig{RuleSets: map[string]RuleSetConfig{
		"staging": {Allow: []RuleEntryConfig{{Host: "api.staging.example.test"}}},
	}}}
	sh := &Shed{Name: "g", NetworkProfile: NetworkProfileGated, NetworkRules: []string{"staging", "old", "models", "github"}, NetworkRulesServer: []string{"github", "staging"}}
	sets, missing := c.ShedNetworkRuleSets(sh)
	var names []string
	for _, s := range sets {
		names = append(names, s.Name)
	}
	// github was the server's own set: only a built-in of the name is left,
	// so it gives nothing (R7).
	if !slices.Equal(names, []string{"models", "staging"}) || !slices.Equal(missing, []string{"github", "old"}) {
		t.Errorf("sets %v missing %v", names, missing)
	}
	if !sets[0].BuiltIn || sets[1].BuiltIn || len(sets[1].Allow) != 1 {
		t.Errorf("%+v", sets)
	}
	if got := c.MissingShedNetworkRules(sh); !slices.Equal(got, []string{"github", "old"}) {
		t.Errorf("missing %v", got)
	}
	for _, other := range []*Shed{nil, {Name: "o", NetworkProfile: NetworkProfileOpen, NetworkRules: []string{"old"}}} {
		if sets, missing := c.ShedNetworkRuleSets(other); sets != nil || missing != nil {
			t.Errorf("%+v: %v %v", other, sets, missing)
		}
	}
}

// network.gate.resolvers (plan 044 V11, V16): IPv4 addresses with an
// optional port, checked on every backend, and refused on a server whose
// gate is Firecracker's.
func TestGateResolvers(t *testing.T) {
	detectIsFC := runtime.GOOS == "linux"
	for _, tt := range []struct {
		backend string
		refused bool
	}{
		{BackendFirecracker, true},
		{BackendDetect, detectIsFC},
		{BackendVZ, false},
		{BackendRemote, false},
	} {
		t.Run(tt.backend, func(t *testing.T) {
			c := &ServerConfig{DefaultBackend: tt.backend, Network: &NetworkConfig{Gate: &GateConfig{Resolvers: []string{"1.1.1.1", " 192.0.2.53:5353 "}}}}
			err := c.validateGate()
			if tt.refused {
				if err == nil || !strings.Contains(err.Error(), "network.gate.resolvers") || !strings.Contains(err.Error(), "VZ servers only") {
					t.Fatalf("validateGate = %v, want the key refused naming it", err)
				}
			} else if err != nil {
				t.Fatalf("validateGate = %v", err)
			}
			if got := c.GateResolvers(); !slices.Equal(got, []string{"1.1.1.1:53", "192.0.2.53:5353"}) {
				t.Errorf("GateResolvers = %v", got)
			}
			// An unset list is nothing to refuse.
			if err := (&ServerConfig{DefaultBackend: tt.backend, Network: &NetworkConfig{Gate: &GateConfig{}}}).validateGate(); err != nil {
				t.Errorf("no resolvers: %v", err)
			}
		})
	}
	for _, bad := range []string{"", "dns.example.test", "2001:db8::53", "[2001:db8::53]:53", "0.0.0.0", "224.0.0.1", "255.255.255.255", "192.0.2.53:0", "192.0.2.53:70000", "192.0.2.0/24"} {
		c := &ServerConfig{DefaultBackend: BackendVZ, Network: &NetworkConfig{Gate: &GateConfig{Resolvers: []string{bad}}}}
		if err := c.validateGate(); err == nil || !strings.Contains(err.Error(), "network.gate.resolvers") {
			t.Errorf("%q: validateGate = %v, want a refusal naming the key", bad, err)
		}
	}
	if got := (&ServerConfig{}).GateResolvers(); got != nil {
		t.Errorf("unset: %v", got)
	}
}

// The key goes through the strict decode, and a Firecracker server's load
// refuses it.
func TestGateResolversAtLoad(t *testing.T) {
	p := filepath.Join(t.TempDir(), "server.yaml")
	body := "name: t\ndefault_backend: firecracker\nfirecracker: {}\nnetwork:\n  gate:\n    resolvers: [1.1.1.1]\n"
	if err := os.WriteFile(p, []byte(body), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := LoadServerConfigForCLI(p); err == nil || !strings.Contains(err.Error(), "network.gate.resolvers") {
		t.Fatalf("load = %v, want the key refused", err)
	}
}

// The gate tries each resolver within one lookup's budget, so the list is
// bounded.
func TestGateResolversBounded(t *testing.T) {
	ups := make([]string, maxGateResolvers+1)
	for i := range ups {
		ups[i] = "192.0.2.53"
	}
	c := &ServerConfig{DefaultBackend: BackendVZ, Network: &NetworkConfig{Gate: &GateConfig{Resolvers: ups}}}
	if err := c.validateGate(); err == nil || !strings.Contains(err.Error(), "network.gate.resolvers has 9 entries") {
		t.Fatalf("validateGate = %v", err)
	}
	c.Network.Gate.Resolvers = ups[:maxGateResolvers]
	if err := c.validateGate(); err != nil {
		t.Fatalf("validateGate = %v", err)
	}
}

// On a VZ server (default_backend resolved, detect included) the settings
// only a Firecracker gate uses are refused at load, naming them (plan 044
// V16); network.gate.audit and network.gate.resolvers apply. Firecracker
// and remote are unchanged.
func TestGateUserAndPortsRefusedOnVZ(t *testing.T) {
	for _, tt := range []struct {
		name    string
		backend string
		gate    *GateConfig
		wantErr string
	}{
		{"vz user", BackendVZ, &GateConfig{User: "shed-gate"}, "network.gate.user"},
		{"vz ports", BackendVZ, &GateConfig{Ports: GatePortsConfig{DNS: 15353}}, "network.gate.ports"},
		{"vz audit and resolvers", BackendVZ, &GateConfig{Audit: true, Resolvers: []string{"1.1.1.1"}}, ""},
		{"vz no gate block", BackendVZ, nil, ""},
		{"firecracker user and ports", BackendFirecracker, &GateConfig{User: "shed-gate", Ports: GatePortsConfig{DNS: 15353}}, ""},
		{"remote user", BackendRemote, &GateConfig{User: "shed-gate"}, ""},
	} {
		t.Run(tt.name, func(t *testing.T) {
			c := &ServerConfig{DefaultBackend: tt.backend, Network: &NetworkConfig{Gate: tt.gate}}
			if tt.backend == BackendRemote {
				c.Remote = &RemoteConfig{Firewall: RemoteFirewallConfig{Mode: RemoteFirewallStatic}}
			}
			err := c.validateNetworkBackend()
			if tt.wantErr == "" {
				if err != nil {
					t.Fatalf("refused: %v", err)
				}
				return
			}
			if err == nil || !strings.Contains(err.Error(), tt.wantErr) || !strings.Contains(err.Error(), "vz server") {
				t.Fatalf("err = %v, want a refusal naming %s on a vz server", err, tt.wantErr)
			}
		})
	}
}

// The loader refuses them, after default_backend is resolved (the strict
// loader refuses a VZ server off macOS before it gets there); audit and
// resolvers load on a VZ server.
func TestGateUserAndPortsRefusedOnVZAtLoad(t *testing.T) {
	for _, tt := range []struct {
		name    string
		gate    string
		refused string // the key named in the refusal; "" loads
	}{
		{"user", "network:\n  gate:\n    user: shed-gate\n", "network.gate.user"},
		{"ports", "network:\n  gate:\n    ports:\n      tcp: 15001\n", "network.gate.ports"},
		{"audit and resolvers", "network:\n  gate:\n    audit: true\n    resolvers: [1.1.1.1]\n", ""},
	} {
		t.Run(tt.name, func(t *testing.T) {
			p := filepath.Join(t.TempDir(), "server.yaml")
			if err := os.WriteFile(p, []byte("name: t\ndefault_backend: vz\nvz: {}\n"+tt.gate), 0o600); err != nil {
				t.Fatal(err)
			}
			_, err := LoadServerConfigForCLI(p)
			if tt.refused == "" {
				if err != nil {
					t.Fatalf("load: %v", err)
				}
				return
			}
			if err == nil || !strings.Contains(err.Error(), tt.refused) {
				t.Errorf("load = %v, want %s refused", err, tt.refused)
			}
		})
	}
}
