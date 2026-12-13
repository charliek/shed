package netrules

import (
	"slices"
	"testing"

	"github.com/charliek/shed/internal/config"
	"github.com/charliek/shed/internal/gate/policy"
)

// A shed's stored organization names (network_rules_organization) resolve
// through the published layer alone (plan 047 §3.3.4, R7): the published
// set of the name while the organization publishes it and the list is
// trusted; nothing once the set is removed or no layer is in force, never
// the operator's or the built-in set of the same name. Its network_rules
// resolve through the config as before, beside them.
func TestShedOrganizationNamesResolveThroughThePublishedLayerOnly(t *testing.T) {
	// The operator has a staging set; github is built in. The organization
	// publishes its own staging and github, and an org set.
	operator := &config.ServerConfig{Network: &config.NetworkConfig{RuleSets: map[string]config.RuleSetConfig{
		"staging": {Allow: []config.RuleEntryConfig{{Host: "api.staging.example.test"}}},
	}}}
	publishedAll := &Member{Version: 1, Revision: 4, RuleSets: map[string]RuleSet{
		"staging": {Allow: []policy.Entry{{Host: "org-staging.example.test"}}},
		"github":  {Allow: []policy.Entry{{Host: "org-git.example.test"}}},
		"org":     {Allow: []policy.Entry{{Host: "org.example.test", Ports: []int{8443}}}},
	}}
	// The same organization, staging and github since removed.
	publishedFewer := &Member{Version: 1, Revision: 5, RuleSets: map[string]RuleSet{
		"org": {Allow: []policy.Entry{{Host: "org.example.test", Ports: []int{8443}}}},
	}}
	builtinGitHub, _ := (&config.ServerConfig{}).NetworkRuleSet("github")
	// hostsOf are what a name of each origin would allow, to prove none
	// leaks in where it was not stored.
	operatorHosts := []string{"api.staging.example.test"}
	var builtInHosts []string
	for _, e := range builtinGitHub.Allow {
		builtInHosts = append(builtInHosts, e.Host)
	}
	if len(builtInHosts) == 0 {
		t.Fatal("test set-up: the built-in github set allows nothing")
	}

	sh := &config.Shed{Name: "p", NetworkProfile: config.NetworkProfileGated,
		NetworkRulesOrganization: []string{"staging", "org", "github", "staging"}}
	for _, tt := range []struct {
		name    string
		snap    *Snapshot
		hosts   []string // the allowed hosts, sorted
		sets    []string
		missing []string
	}{
		{"published and trusted", &Snapshot{cfg: operator, Trusted: true, published: publishedAll},
			[]string{"org-git.example.test", "org-staging.example.test", "org.example.test"}, []string{"github", "org", "staging"}, nil},
		{"two sets removed by the organization", &Snapshot{cfg: operator, Trusted: true, published: publishedFewer},
			[]string{"org.example.test"}, []string{"org"}, []string{"github", "staging"}},
		{"no layer: the list not trusted, or a standalone server", Static(operator).Snapshot(),
			nil, nil, []string{"github", "org", "staging"}},
		{"no layer and no operator sets", Static(&config.ServerConfig{}).Snapshot(),
			nil, nil, []string{"github", "org", "staging"}},
	} {
		t.Run(tt.name, func(t *testing.T) {
			pol, missing, err := tt.snap.ResolveShed(sh)
			if err != nil {
				t.Fatal(err)
			}
			var hosts []string
			for _, e := range pol.Allow {
				hosts = append(hosts, e.Host)
			}
			if !slices.Equal(hosts, tt.hosts) || !slices.Equal(pol.Sets, tt.sets) || !slices.Equal(missing, tt.missing) {
				t.Errorf("allow %v sets %v missing %v; want %v, %v, %v", hosts, pol.Sets, missing, tt.hosts, tt.sets, tt.missing)
			}
			for _, h := range append(slices.Clone(operatorHosts), builtInHosts...) {
				if slices.Contains(hosts, h) {
					t.Errorf("an organization name fell back to another origin's set: %s allowed", h)
				}
			}
			if got := tt.snap.Missing(sh); !slices.Equal(got, tt.missing) {
				t.Errorf("Missing %v, want %v", got, tt.missing)
			}
		})
	}
}

// Both lists of one shed: its network_rules by the config (with
// network_rules_server), its network_rules_organization by the published
// layer, together in one name order, each list's missing names together.
// A malformed stored organization name gives nothing.
func TestShedSetsBothOrigins(t *testing.T) {
	operator := &config.ServerConfig{Network: &config.NetworkConfig{RuleSets: map[string]config.RuleSetConfig{
		"staging": {Allow: []config.RuleEntryConfig{{Host: "api.staging.example.test"}}},
	}}}
	snap := &Snapshot{cfg: operator, Trusted: true, published: &Member{Version: 1, Revision: 1, RuleSets: map[string]RuleSet{
		"alpha": {Allow: []policy.Entry{{Host: "alpha.example.test"}}},
		"zulu":  {Allow: []policy.Entry{{Host: "zulu.example.test"}}},
	}}}
	sh := &config.Shed{Name: "p", NetworkProfile: config.NetworkProfileGated,
		NetworkRules: []string{"staging", "old"}, NetworkRulesServer: []string{"staging"},
		NetworkRulesOrganization: []string{"zulu", "alpha", "gone", "alpha,zulu"}}
	sets, missing := snap.ShedSets(sh)
	var names []string
	for _, s := range sets {
		names = append(names, s.Name)
	}
	if !slices.Equal(names, []string{"alpha", "staging", "zulu"}) || !slices.Equal(missing, []string{"alpha,zulu", "gone", "old"}) {
		t.Errorf("sets %v missing %v", names, missing)
	}
	if sets[1].Allow[0].Host != "api.staging.example.test" || sets[0].Allow[0].Host != "alpha.example.test" {
		t.Errorf("sets %+v", sets)
	}
	pol, _, err := snap.ResolveShed(sh)
	if err != nil || !slices.Equal(pol.Sets, []string{"alpha", "staging", "zulu"}) || len(pol.Allow) != 3 {
		t.Errorf("policy %+v %v", pol, err)
	}
	// Not gated: neither list gives anything.
	open := *sh
	open.NetworkProfile = config.NetworkProfileOpen
	if sets, missing := snap.ShedSets(&open); sets != nil || missing != nil {
		t.Errorf("open: %v %v", sets, missing)
	}
}

// Published sets are sets like any other in the policy (plan 048a F8): an
// entry an operator set and a published set give alike is one entry with
// both sets' indices, a name stored in both lists keeps two indices and is
// named once, and the published layer's own entries are left as they were.
func TestPolicySetsAcrossOrigins(t *testing.T) {
	operator := &config.ServerConfig{Network: &config.NetworkConfig{RuleSets: map[string]config.RuleSetConfig{
		"staging": {Allow: []config.RuleEntryConfig{{Host: "api.example.test"}}},
	}}}
	published := &Member{Version: 1, Revision: 1, RuleSets: map[string]RuleSet{
		"alpha":   {Allow: []policy.Entry{{Host: "api.example.test"}, {Host: "alpha.example.test"}}},
		"staging": {Allow: []policy.Entry{{Host: "api.example.test"}}},
	}}
	snap := &Snapshot{cfg: operator, Trusted: true, published: published}
	sh := &config.Shed{Name: "p", NetworkProfile: config.NetworkProfileGated,
		NetworkRules: []string{"staging"}, NetworkRulesServer: []string{"staging"}, NetworkRulesOrganization: []string{"staging", "alpha"}}
	pol, _, err := snap.ResolveShed(sh)
	if err != nil {
		t.Fatal(err)
	}
	if !slices.Equal(pol.Sets, []string{"alpha", "staging", "staging"}) || len(pol.Allow) != 2 ||
		pol.Allow[0].Host != "alpha.example.test" || !slices.Equal(pol.Allow[0].Sets, []int{0}) ||
		pol.Allow[1].Host != "api.example.test" || !slices.Equal(pol.Allow[1].Sets, []int{0, 1, 2}) {
		t.Fatalf("policy %+v", pol)
	}
	if got := pol.SetNames(pol.MatchSets("api.example.test", 443)); !slices.Equal(got, []string{"alpha", "staging"}) {
		t.Errorf("names %v", got)
	}
	for name, set := range published.RuleSets {
		for _, e := range set.Allow {
			if e.Sets != nil {
				t.Errorf("the published set %s was changed: %+v", name, e)
			}
		}
	}
}
