package netrules

import (
	"errors"
	"fmt"
	"reflect"
	"slices"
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

// With no account service, the static catalog answers exactly what the
// config's own methods answer, for every shape of config and shed those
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

	for cname, cfg := range staticShapes() {
		t.Run(cname, func(t *testing.T) {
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

			var listed []string
			for _, s := range cfg.NetworkRuleSets() {
				listed = append(listed, s.Name)
			}
			if got := snap.Names(); !slices.Equal(got, listed) {
				t.Errorf("Names %v, config %v", got, listed)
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
			for sname, sh := range staticSheds() {
				pol, missing, err := snap.ResolveShed(sh)
				wantPol, wantMissing, wantErr := cfg.ResolveShedNetworkRules(sh)
				if !reflect.DeepEqual(pol, wantPol) || !slices.Equal(missing, wantMissing) || !sameErr(err, wantErr) {
					t.Errorf("%s: ResolveShed = %+v %v %v\nconfig %+v %v %v", sname, pol, missing, err, wantPol, wantMissing, wantErr)
				}
				sets, missing := snap.ShedSets(sh)
				wantSets, wantMissing := cfg.ShedNetworkRuleSets(sh)
				if !reflect.DeepEqual(sets, wantSets) || !slices.Equal(missing, wantMissing) {
					t.Errorf("%s: ShedSets = %+v %v, config %+v %v", sname, sets, missing, wantSets, wantMissing)
				}
				if got, want := snap.Missing(sh), cfg.MissingShedNetworkRules(sh); !slices.Equal(got, want) || (got == nil) != (want == nil) {
					t.Errorf("%s: Missing = %#v, config %#v", sname, got, want)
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
