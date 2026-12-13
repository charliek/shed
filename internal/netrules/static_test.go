package netrules

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"maps"
	"os"
	"reflect"
	"slices"
	"strings"
	"testing"

	"github.com/charliek/shed/internal/config"
	"github.com/charliek/shed/internal/gate/policy"
)

// staticShapes are the config shapes of internal/config's rule-set tests:
// no network block, the server's own sets (with audit off and on), an
// operator set replacing a built-in one, entries with paths and methods,
// sets too large together, and a user list (no account service).
func staticShapes() map[string]*config.ServerConfig {
	own := func() map[string]config.RuleSetConfig {
		return map[string]config.RuleSetConfig{
			"staging": {Allow: []config.RuleEntryConfig{
				{Host: "db.staging.example.test", Ports: []int{5432, 5432}},
				{Host: "api.staging.example.test"},
				{Host: "*.cdn.example.test"},
			}},
			"overlap": {Allow: []config.RuleEntryConfig{
				{Host: "api.staging.example.test"},
				{Host: "db.staging.example.test", Ports: []int{5432}},
				{Host: "db.staging.example.test", Ports: []int{6432, 5432}},
			}},
			"empty": {Allow: []config.RuleEntryConfig{}},
		}
	}
	big := map[string]config.RuleSetConfig{}
	for i := range 5 {
		allow := make([]config.RuleEntryConfig, 0, 256)
		for j := range 256 {
			allow = append(allow, config.RuleEntryConfig{Host: fmt.Sprintf("s%d-h%d.example.test", i, j)})
		}
		big[fmt.Sprintf("big%d", i)] = config.RuleSetConfig{Allow: allow}
	}
	return map[string]*config.ServerConfig{
		"nil":            nil,
		"no network":     {},
		"own sets":       {Network: &config.NetworkConfig{RuleSets: own()}},
		"own sets audit": {Network: &config.NetworkConfig{RuleSets: own(), Gate: &config.GateConfig{Audit: true}}},
		"override": {Network: &config.NetworkConfig{RuleSets: map[string]config.RuleSetConfig{
			"github":  {Allow: []config.RuleEntryConfig{}},
			"staging": {Allow: []config.RuleEntryConfig{{Host: "api.staging.example.test"}}},
		}}},
		"paths and methods": {Network: &config.NetworkConfig{RuleSets: map[string]config.RuleSetConfig{
			"forge-acme":  {Allow: []config.RuleEntryConfig{{Host: "forge.example.test", Paths: []string{"/acme/*", "/acme/*"}, Methods: []string{"POST", "GET"}}}},
			"forge-other": {Allow: []config.RuleEntryConfig{{Host: "forge.example.test", Paths: []string{"/other/*"}}}},
			"forge-plain": {Allow: []config.RuleEntryConfig{{Host: "forge.example.test"}, {Host: "forge.example.test", Methods: []string{"GET", "POST"}, Paths: []string{"/acme/*"}}}},
		}}},
		"too many": {Network: &config.NetworkConfig{RuleSets: big}},
		"user list": {Auth: &config.AuthConfig{Users: map[string]config.UserConfig{"alice": {}}},
			Network: &config.NetworkConfig{RuleSets: own()}},
	}
}

// staticSheds are the shed shapes those tests resolve.
func staticSheds() map[string]*config.Shed {
	gated := func(rules, server []string) *config.Shed {
		return &config.Shed{Name: "a", NetworkProfile: config.NetworkProfileGated, NetworkRules: rules, NetworkRulesServer: server}
	}
	return map[string]*config.Shed{
		"nil":                nil,
		"open with names":    {Name: "o", NetworkProfile: config.NetworkProfileOpen, NetworkRules: []string{"staging"}},
		"isolated":           {Name: "i", NetworkProfile: config.NetworkProfileIsolated},
		"stored mode empty":  {Name: "e", NetworkRules: []string{"github"}},
		"gated no names":     gated(nil, nil),
		"gated own":          gated([]string{"staging", "overlap", "staging"}, []string{"overlap", "staging"}),
		"gated empty set":    gated([]string{"empty"}, []string{"empty"}),
		"gated missing":      gated([]string{"staging", "gone", "Bad Name"}, []string{"staging"}),
		"gated built-in":     gated([]string{"github", "models"}, nil),
		"override recorded":  gated([]string{"github", "packages", "staging"}, []string{"github", "staging"}),
		"paths and methods":  gated([]string{"forge-acme", "forge-other", "forge-plain"}, []string{"forge-acme", "forge-other", "forge-plain"}),
		"too many":           gated([]string{"big0", "big1", "big2", "big3", "big4"}, nil),
		"at the bound":       gated([]string{"big0", "big1", "big2", "big3"}, nil),
		"recorded, now gone": gated([]string{"big0"}, []string{"big0"}),
	}
}

// sameErr reports whether two errors say the same (both nil, or the same
// text and the same answer to errors.Is for the sentinels callers test).
func sameErr(a, b error) bool {
	if (a == nil) != (b == nil) {
		return false
	}
	if a == nil {
		return true
	}
	return a.Error() == b.Error() &&
		errors.Is(a, config.ErrNotGated) == errors.Is(b, config.ErrNotGated) &&
		errors.Is(a, config.ErrTooManyRuleEntries) == errors.Is(b, config.ErrTooManyRuleEntries)
}

// staticGolden pins, per config shape and shed shape, what the config
// methods this catalog replaced answered: ServerConfig.NetworkRuleSets'
// names, ResolveShedNetworkRules, ShedNetworkRuleSets and
// MissingShedNetworkRules, deleted in plan 047 S1b once nothing called
// them. It was written from those methods, before they were deleted. A
// difference is a change to what a standalone server does: rewrite it
// (UPDATE_STATIC_GOLDEN=1 go test ./internal/netrules/ -run
// TestStaticMatchesConfig, from the catalog) only for a change meant to make
// one, such as a built-in set's hosts, and review the diff as that.
type staticGolden map[string]goldenConfig

const staticGoldenPath = "testdata/static_config.golden.json"

type goldenConfig struct {
	Names []string              `json:"names"`
	Sheds map[string]goldenShed `json:"sheds"`
}

// goldenShed is one shed shape's answers. A policy or a list of sets is
// held as the SHA-256 of its Go-syntax form (%#v, which tells nil from
// empty as reflect.DeepEqual does), beside what a reader needs to see what
// it is; the missing names are held whole (null for none, [] for empty).
type goldenShed struct {
	// ResolveShed's policy, its missing names and its error.
	PolicySets    []string `json:"policy_sets"`
	PolicyEntries int      `json:"policy_entries"`
	PolicyAudit   bool     `json:"policy_audit"`
	Policy        string   `json:"policy_sha256"`
	Missing       []string `json:"missing"`
	Err           string   `json:"err,omitempty"`
	NotGated      bool     `json:"not_gated,omitempty"`
	TooMany       bool     `json:"too_many,omitempty"`
	// ShedSets' sets (their names, and all of them as a digest) and its
	// missing names.
	SetNames    []string `json:"set_names"`
	Sets        string   `json:"sets_sha256"`
	SetsMissing []string `json:"sets_missing"`
	// Missing's names.
	MissingOnly []string `json:"missing_only"`
}

func goSyntaxDigest(v any) string {
	sum := sha256.Sum256([]byte(fmt.Sprintf("%#v", v)))
	return hex.EncodeToString(sum[:])
}

func goldenOf(pol policy.Policy, missing []string, err error, sets []config.RuleSet, setsMissing, missingOnly []string) goldenShed {
	g := goldenShed{
		PolicySets: pol.Sets, PolicyEntries: len(pol.Allow), PolicyAudit: pol.Audit, Policy: goSyntaxDigest(pol),
		Missing: missing, Sets: goSyntaxDigest(sets), SetsMissing: setsMissing, MissingOnly: missingOnly,
	}
	if err != nil {
		g.Err = err.Error()
		g.NotGated = errors.Is(err, config.ErrNotGated)
		g.TooMany = errors.Is(err, config.ErrTooManyRuleEntries)
	}
	for _, s := range sets {
		g.SetNames = append(g.SetNames, s.Name)
	}
	return g
}

// writeStaticGolden writes g with one shed shape a line.
func writeStaticGolden(g staticGolden) error {
	var b strings.Builder
	b.WriteString("{")
	for i, cname := range slices.Sorted(maps.Keys(g)) {
		c := g[cname]
		names, _ := json.Marshal(c.Names)
		key, _ := json.Marshal(cname)
		if i > 0 {
			b.WriteString(",")
		}
		fmt.Fprintf(&b, "\n%s: {\"names\": %s, \"sheds\": {", key, names)
		for j, sname := range slices.Sorted(maps.Keys(c.Sheds)) {
			line, err := json.Marshal(c.Sheds[sname])
			if err != nil {
				return err
			}
			skey, _ := json.Marshal(sname)
			if j > 0 {
				b.WriteString(",")
			}
			fmt.Fprintf(&b, "\n %s: %s", skey, line)
		}
		b.WriteString("}}")
	}
	b.WriteString("\n}\n")
	return os.WriteFile(staticGoldenPath, []byte(b.String()), 0o644)
}

func readStaticGolden(t *testing.T) staticGolden {
	t.Helper()
	data, err := os.ReadFile(staticGoldenPath)
	if err != nil {
		t.Fatal(err)
	}
	var g staticGolden
	if err := json.Unmarshal(data, &g); err != nil {
		t.Fatal(err)
	}
	return g
}

// With no account service, the static catalog answers exactly what the
// config's own methods answer (or, for the ones plan 047 S1b deleted, what
// they answered: staticGolden), for every shape of config and shed those
// methods are tested with.
func TestStaticMatchesConfig(t *testing.T) {
	names := append(config.BuiltinRuleSetNames(), "staging", "overlap", "empty", "forge-acme", "forge-other", "forge-plain",
		"big0", "big4", "gone", "Bad Name", "")
	checks := [][]string{nil, {"github", "packages"}, {"github", "nope"}, {"Bad Name"}, {"staging", "github", "staging"},
		{"big0", "big1", "big2", "big3", "big4"}, {"big0", "big1", "big2", "big3"}, {"forge-acme", "forge-plain"}}
	many := make([]string, 0, config.MaxRuleSets+1)
	for i := range config.MaxRuleSets + 1 {
		many = append(many, fmt.Sprintf("set%d", i))
	}
	checks = append(checks, many)

	shapes, sheds := staticShapes(), staticSheds()
	if os.Getenv("UPDATE_STATIC_GOLDEN") != "" {
		g := staticGolden{}
		for cname, cfg := range shapes {
			snap := Static(cfg).Snapshot()
			c := goldenConfig{Names: snap.Names(), Sheds: map[string]goldenShed{}}
			for sname, sh := range sheds {
				pol, missing, err := snap.ResolveShed(sh)
				sets, setsMissing := snap.ShedSets(sh)
				c.Sheds[sname] = goldenOf(pol, missing, err, sets, setsMissing, snap.Missing(sh))
			}
			g[cname] = c
		}
		if err := writeStaticGolden(g); err != nil {
			t.Fatal(err)
		}
	}
	golden := readStaticGolden(t)
	if len(golden) != len(shapes) {
		t.Fatalf("the golden has %d config shapes, the test %d", len(golden), len(shapes))
	}
	for cname, cfg := range shapes {
		t.Run(cname, func(t *testing.T) {
			want, ok := golden[cname]
			if !ok || len(want.Sheds) != len(sheds) {
				t.Fatalf("the golden has no answers for this shape, or not one per shed shape (%d)", len(want.Sheds))
			}
			snap := Static(cfg).Snapshot()
			if !snap.Trusted || snap.Received || snap.Marker || snap.Refused != "" || snap.Revision != 0 || snap.Digest != ([32]byte{}) || snap.Gen != 0 {
				t.Errorf("static snapshot %+v", snap)
			}
			if snap.People() != nil {
				t.Error("people published on a standalone server")
			}
			for _, user := range []string{"", "alice", "bob"} {
				if got, want := snap.UserOrigin(user), cfg.UserOrigin(user); got != want {
					t.Errorf("UserOrigin(%q) = %q, config %q", user, got, want)
				}
				if snap.HasUser(user) {
					t.Errorf("HasUser(%q) on a standalone server", user)
				}
			}

			if got := snap.Names(); !slices.Equal(got, want.Names) {
				t.Errorf("Names %v, config %v", got, want.Names)
			}
			for _, n := range names {
				got, origin, ok := snap.Lookup(n)
				want, wantOK := cfg.NetworkRuleSet(n)
				if ok != wantOK || !reflect.DeepEqual(got, want) {
					t.Errorf("Lookup(%q) = %+v %v, config %+v %v", n, got, ok, want, wantOK)
				}
				wantOrigin := Origin("")
				switch {
				case wantOK && want.BuiltIn:
					wantOrigin = OriginBuiltIn
				case wantOK:
					wantOrigin = OriginOperator
				}
				if origin != wantOrigin {
					t.Errorf("Lookup(%q) origin %q, want %q", n, origin, wantOrigin)
				}
			}
			for _, c := range checks {
				if got, want := snap.CheckNames(c), cfg.CheckNetworkRules(c); !sameErr(got, want) {
					t.Errorf("CheckNames(%v) = %v, config %v", c, got, want)
				}
			}
			for sname, sh := range sheds {
				pol, missing, err := snap.ResolveShed(sh)
				sets, setsMissing := snap.ShedSets(sh)
				got := goldenOf(pol, missing, err, sets, setsMissing, snap.Missing(sh))
				if !reflect.DeepEqual(got, want.Sheds[sname]) {
					gotJSON, _ := json.Marshal(got)
					wantJSON, _ := json.Marshal(want.Sheds[sname])
					t.Errorf("%s: the catalog answers\n%s\nthe config answered\n%s", sname, gotJSON, wantJSON)
				}
			}
		})
	}
}

// Each Snapshot of the static catalog is its own: a caller that changes
// one changes no other.
func TestStaticSnapshotsNotShared(t *testing.T) {
	c := Static(&config.ServerConfig{})
	a, b := c.Snapshot(), c.Snapshot()
	if a == b {
		t.Fatal("one snapshot shared")
	}
	a.Trusted = false
	if !c.Snapshot().Trusted {
		t.Error("a change to one snapshot reached the catalog")
	}
}

// A published layer wins a name over the operator's and the built-in sets,
// its entries are held as a configured entry is (paths or methods with no
// ports name 443), and a shed's stored network_rules still resolve through
// the config alone (a published set of the same name is not what the shed
// stored).
func TestLookupPublishedFirst(t *testing.T) {
	cfg := &config.ServerConfig{Network: &config.NetworkConfig{RuleSets: map[string]config.RuleSetConfig{
		"staging": {Allow: []config.RuleEntryConfig{{Host: "api.staging.example.test"}}},
	}}}
	snap := &Snapshot{cfg: cfg, Trusted: true, published: &Member{Version: 1, Revision: 3,
		People: People{Modes: []string{config.NetworkProfileGated}},
		RuleSets: map[string]RuleSet{
			"github":  {Allow: []policy.Entry{{Host: "github.example.test", Paths: []string{"/org/*"}}}},
			"staging": {Allow: []policy.Entry{}},
			"org":     {Allow: []policy.Entry{{Host: "org.example.test", Ports: []int{8443}}}},
		}}}
	for _, tt := range []struct {
		name   string
		origin Origin
		allow  []policy.Entry
	}{
		{"github", OriginOrganization, []policy.Entry{{Host: "github.example.test", Ports: []int{policy.TerminatedPort}, Paths: []string{"/org/*"}}}},
		{"staging", OriginOrganization, []policy.Entry{}},
		{"org", OriginOrganization, []policy.Entry{{Host: "org.example.test", Ports: []int{8443}}}},
		{"packages", OriginBuiltIn, nil},
	} {
		set, origin, ok := snap.Lookup(tt.name)
		if !ok || origin != tt.origin || set.Name != tt.name || set.BuiltIn != (tt.origin == OriginBuiltIn) {
			t.Errorf("Lookup(%q) = %+v %q %v", tt.name, set, origin, ok)
		}
		if tt.allow != nil && !reflect.DeepEqual(set.Allow, tt.allow) {
			t.Errorf("Lookup(%q) allow %+v, want %+v", tt.name, set.Allow, tt.allow)
		}
	}
	if !slices.Contains(snap.Names(), "org") || !slices.IsSorted(snap.Names()) {
		t.Errorf("Names %v", snap.Names())
	}
	if p := snap.People(); p == nil || !slices.Equal(p.Modes, []string{config.NetworkProfileGated}) {
		t.Errorf("People %+v", p)
	}
	sh := &config.Shed{Name: "a", NetworkProfile: config.NetworkProfileGated, NetworkRules: []string{"staging"}, NetworkRulesServer: []string{"staging"}}
	pol, missing, err := snap.ResolveShed(sh)
	if err != nil || len(missing) != 0 || len(pol.Allow) != 1 || pol.Allow[0].Host != "api.staging.example.test" {
		t.Errorf("stored operator name resolved %+v %v %v", pol, missing, err)
	}
}

// The tests below are internal/config's tests of the methods plan 047 S1b
// deleted (ResolveShedNetworkPolicy, ServerRuleSetNames,
// ShedNetworkRuleSets, MissingShedNetworkRules), with their expectations
// unchanged, through the static catalog that replaced them.

// A gated shed's stored names resolve into the policy the gate accepts; a
// shed in any other mode resolves to nothing.
func TestStaticResolveShed(t *testing.T) {
	snap := Static(&config.ServerConfig{Network: &config.NetworkConfig{RuleSets: map[string]config.RuleSetConfig{
		"staging": {Allow: []config.RuleEntryConfig{{Host: "db.staging.example.test", Ports: []int{5432}}}},
	}}}).Snapshot()
	for _, tt := range []struct {
		name string
		shed *config.Shed
	}{
		{"stored mode empty", &config.Shed{Name: "a", NetworkRules: []string{"staging"}}},
		{"open", &config.Shed{Name: "a", NetworkProfile: config.NetworkProfileOpen, NetworkRules: []string{"staging"}}},
		{"isolated", &config.Shed{Name: "a", NetworkProfile: config.NetworkProfileIsolated, NetworkRules: []string{"staging"}}},
		{"none", &config.Shed{Name: "a", NetworkProfile: config.NetworkProfileNone, NetworkRules: []string{"staging"}}},
		{"nil shed", nil},
	} {
		t.Run(tt.name, func(t *testing.T) {
			if _, _, err := snap.ResolveShed(tt.shed); !errors.Is(err, config.ErrNotGated) {
				t.Errorf("%v", err)
			}
		})
	}
	pol, missing, err := snap.ResolveShed(&config.Shed{Name: "a", NetworkProfile: config.NetworkProfileGated, NetworkRules: []string{"staging", "removed"}})
	if err != nil {
		t.Fatal(err)
	}
	raw, err := json.Marshal(pol)
	if err != nil {
		t.Fatal(err)
	}
	if string(raw) != `{"version":2,"mode":"gated","audit":false,"sets":["staging"],"allow":[{"host":"db.staging.example.test","ports":[5432],"sets":[0]}]}` {
		t.Errorf("policy %s", raw)
	}
	if !slices.Equal(missing, []string{"removed"}) {
		t.Errorf("missing %v", missing)
	}
	// What the server sends is what the gate accepts.
	parsed, err := policy.Parse(raw)
	if err != nil {
		t.Fatalf("the gate refuses the resolved policy: %v", err)
	}
	if !parsed.PortRule("db.staging.example.test", 5432) || parsed.NameAllowed("api.staging.example.test") {
		t.Errorf("parsed %+v", parsed)
	}
	// A gated shed with no names reaches nothing.
	pol, _, err = snap.ResolveShed(&config.Shed{Name: "a", NetworkProfile: config.NetworkProfileGated})
	if err != nil || len(pol.Allow) != 0 {
		t.Errorf("no names: %+v %v", pol, err)
	}
}

// A name that was the server's own set when the shed was created never
// falls back to the built-in of the same name once that set is removed.
func TestStaticRemovedOverrideFailsClosed(t *testing.T) {
	override := Static(&config.ServerConfig{Network: &config.NetworkConfig{RuleSets: map[string]config.RuleSetConfig{
		"github":  {Allow: []config.RuleEntryConfig{}},
		"staging": {Allow: []config.RuleEntryConfig{{Host: "api.staging.example.test"}}},
	}}}).Snapshot()
	created := []string{"github", "packages", "staging"}
	server := override.OperatorNames(created)
	if !slices.Equal(server, []string{"github", "staging"}) {
		t.Fatalf("server's own sets at create: %v", server)
	}
	if got := Static(&config.ServerConfig{}).Snapshot().OperatorNames(created); got != nil {
		t.Errorf("no rule_sets: %v", got)
	}
	sh := &config.Shed{Name: "a", NetworkProfile: config.NetworkProfileGated, NetworkRules: created, NetworkRulesServer: server}

	// While the override is there, it is what the shed gets.
	pol, missing, err := override.ResolveShed(sh)
	if err != nil {
		t.Fatal(err)
	}
	if len(missing) != 0 || slices.ContainsFunc(pol.Allow, func(e policy.Entry) bool { return e.Host == "github.com" }) {
		t.Fatalf("with the override: missing %v allow %v", missing, pol.Allow)
	}

	// The override removed (and staging with it): both are missing, and
	// the built-in github is not given.
	removed := Static(&config.ServerConfig{}).Snapshot()
	pol, missing, err = removed.ResolveShed(sh)
	if err != nil {
		t.Fatal(err)
	}
	if !slices.Equal(missing, []string{"github", "staging"}) || !slices.Equal(pol.Sets, []string{"packages"}) {
		t.Errorf("override removed: missing %v sets %v", missing, pol.Sets)
	}
	builtinGitHub, _, _ := removed.Lookup("github")
	if slices.ContainsFunc(pol.Allow, func(e policy.Entry) bool {
		return slices.ContainsFunc(builtinGitHub.Allow, func(g policy.Entry) bool { return g.Host == e.Host })
	}) {
		t.Errorf("the built-in github came back: %v", pol.Allow)
	}

	// A name that was built in at create follows the config: an override
	// added later replaces it whole (plan 043 §3.2).
	builtIn := &config.Shed{Name: "b", NetworkProfile: config.NetworkProfileGated, NetworkRules: []string{"github"}}
	pol, missing, err = override.ResolveShed(builtIn)
	if err != nil || len(pol.Allow) != 0 || len(missing) != 0 {
		t.Errorf("later override: %+v %v %v", pol, missing, err)
	}
	pol, _, err = removed.ResolveShed(builtIn)
	if err != nil || len(pol.Allow) == 0 {
		t.Errorf("built-in: %+v %v", pol, err)
	}
}

// A gated shed's sets as the current config gives them: present ones in
// name order with their entries, and the names that give it nothing.
func TestStaticShedSets(t *testing.T) {
	snap := Static(&config.ServerConfig{Network: &config.NetworkConfig{RuleSets: map[string]config.RuleSetConfig{
		"staging": {Allow: []config.RuleEntryConfig{{Host: "api.staging.example.test"}}},
	}}}).Snapshot()
	sh := &config.Shed{Name: "g", NetworkProfile: config.NetworkProfileGated, NetworkRules: []string{"staging", "old", "models", "github"}, NetworkRulesServer: []string{"github", "staging"}}
	sets, missing := snap.ShedSets(sh)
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
	if got := snap.Missing(sh); !slices.Equal(got, []string{"github", "old"}) {
		t.Errorf("missing %v", got)
	}
	for _, tt := range []struct {
		name string
		shed *config.Shed
	}{
		{"nil shed", nil},
		{"open", &config.Shed{Name: "o", NetworkProfile: config.NetworkProfileOpen, NetworkRules: []string{"old"}}},
	} {
		t.Run(tt.name, func(t *testing.T) {
			if sets, missing := snap.ShedSets(tt.shed); sets != nil || missing != nil {
				t.Errorf("%+v: %v %v", tt.shed, sets, missing)
			}
		})
	}
}

// A name the operator has a set of is stored as the operator's even when a
// published set of the same name wins it in the catalog, since a stored
// name is resolved through the config alone: once the operator removes the
// set, the shed gets nothing from the name, never the built-in set of the
// same name.
func TestOperatorNamesIgnoreThePublishedLayer(t *testing.T) {
	operator := &config.ServerConfig{Network: &config.NetworkConfig{RuleSets: map[string]config.RuleSetConfig{
		"github":  {Allow: []config.RuleEntryConfig{{Host: "git.example.test"}}},
		"staging": {Allow: []config.RuleEntryConfig{{Host: "api.staging.example.test"}}},
	}}}
	published := &Member{Version: 1, Revision: 1, RuleSets: map[string]RuleSet{
		"github":   {Allow: []policy.Entry{{Host: "org-git.example.test"}}},
		"packages": {Allow: []policy.Entry{{Host: "org-packages.example.test"}}},
	}}
	created := []string{"github", "packages", "staging"}
	for _, tt := range []struct {
		name string
		snap *Snapshot
	}{
		{"no published layer", Static(operator).Snapshot()},
		{"published sets of the same names", &Snapshot{cfg: operator, Trusted: true, published: published}},
	} {
		t.Run(tt.name, func(t *testing.T) {
			server := tt.snap.OperatorNames(created)
			if !slices.Equal(server, []string{"github", "staging"}) {
				t.Fatalf("the operator's sets at create: %v", server)
			}
			sh := &config.Shed{Name: "a", NetworkProfile: config.NetworkProfileGated, NetworkRules: created, NetworkRulesServer: server}
			// The operator's github and staging removed: both give nothing,
			// with the published layer still there or not.
			for _, after := range []*Snapshot{
				Static(&config.ServerConfig{}).Snapshot(),
				{cfg: &config.ServerConfig{}, Trusted: true, published: published},
			} {
				pol, missing, err := after.ResolveShed(sh)
				if err != nil {
					t.Fatal(err)
				}
				if !slices.Equal(missing, []string{"github", "staging"}) || !slices.Equal(pol.Sets, []string{"packages"}) {
					t.Errorf("removed: missing %v sets %v", missing, pol.Sets)
				}
				builtinGitHub, _ := (&config.ServerConfig{}).NetworkRuleSet("github")
				if slices.ContainsFunc(pol.Allow, func(e policy.Entry) bool {
					return slices.ContainsFunc(builtinGitHub.Allow, func(g policy.Entry) bool { return g.Host == e.Host })
				}) {
					t.Errorf("the built-in github came back: %v", pol.Allow)
				}
			}
		})
	}
}
