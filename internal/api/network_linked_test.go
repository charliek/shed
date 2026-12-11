package api

import (
	"encoding/json"
	"net/http"
	"slices"
	"strings"
	"testing"

	"github.com/charliek/shed/internal/config"
	"github.com/charliek/shed/internal/netrules"
)

// Plan 047 §3.5 on a server linked to an account service (auth.directory):
// the rule sets' origins, the people's settings and the revision on
// GET /api/network/rules; the origin per set, outside_settings, ca_missing
// and the fence reason rules_not_applied on a shed's network view. The
// standalone shape is held by network_golden_test.go.

// caFakeBackend is the gate fake with a CA store: the named sheds hold no
// CA.
type caFakeBackend struct {
	*gateFakeBackend
	noCA map[string]bool
}

func (b *caFakeBackend) CAReady(sh *config.Shed) bool { return !b.noCA[sh.Name] }

func linkedRulesServer(t *testing.T, be *caFakeBackend, snap *netrules.Snapshot) http.Handler {
	t.Helper()
	cat := &fakeCatalog{}
	cat.set(snap)
	s, h := peopleServer(t, be, cat)
	// The operator's network.gate.audit is on: whether it shows is the case.
	s.cfg.Network.Gate = &config.GateConfig{Audit: true}
	return h
}

func TestNetworkRulesRouteLinked(t *testing.T) {
	published := func() *netrules.Snapshot {
		return listedSnap(acmeMember(t, `{"modes":["gated","isolated"],"default_mode":"gated","default_rule_sets":["acme"],"published_rule_sets_only":true}`))
	}
	nothing := func() *netrules.Snapshot {
		return netrules.Linked(peopleConfig(), netrules.Layer{Trusted: true, HasUser: func(string) bool { return true }})
	}
	untrusted := func() *netrules.Snapshot {
		return netrules.Linked(peopleConfig(), netrules.Layer{Published: acmeMember(t, `{}`), Received: true})
	}
	for _, tt := range []struct {
		name  string
		snap  func() *netrules.Snapshot
		check func(t *testing.T, body []byte, resp config.NetworkRulesResponse)
	}{
		{"rules published: each set's origin, the people's settings, the revision", published,
			func(t *testing.T, _ []byte, resp config.NetworkRulesResponse) {
				origins := map[string]string{}
				for _, set := range resp.RuleSets {
					origins[set.Name] = set.Origin
				}
				want := map[string]string{"acme": "organization", "ops": "operator", "github": "built_in", "containers": "built_in", "models": "built_in", "packages": "built_in"}
				for n, o := range want {
					if origins[n] != o {
						t.Errorf("origin of %s = %q, want %q (all: %v)", n, origins[n], o, origins)
					}
				}
				if !resp.Linked || resp.Revision != 4 || resp.People == nil {
					t.Fatalf("linked %v revision %d people %+v", resp.Linked, resp.Revision, resp.People)
				}
				p := resp.People
				if !slices.Equal(p.Modes, []string{"gated", "isolated"}) || p.DefaultMode != "gated" || !slices.Equal(p.DefaultRuleSets, []string{"acme"}) || !p.PublishedRuleSetsOnly {
					t.Errorf("people %+v", p)
				}
			}},
		{"a linked server with nothing published: people is null, revision 0", nothing,
			func(t *testing.T, body []byte, resp config.NetworkRulesResponse) {
				if !strings.Contains(string(body), `"people":null,"revision":0}`) {
					t.Errorf("want people null and revision 0 at the end: %s", body)
				}
				if !resp.Linked || resp.People != nil || resp.Revision != 0 {
					t.Errorf("decoded %+v", resp)
				}
				for _, set := range resp.RuleSets {
					if set.Origin == "" || set.Origin == "organization" {
						t.Errorf("set %s has origin %q", set.Name, set.Origin)
					}
				}
			}},
		{"the list not trusted: the layer is gone, the revision with it", untrusted,
			func(t *testing.T, body []byte, resp config.NetworkRulesResponse) {
				if resp.People != nil || resp.Revision != 0 || slices.ContainsFunc(resp.RuleSets, func(s config.NetworkRuleSet) bool { return s.Name == "acme" }) {
					t.Errorf("an untrusted list still publishes: %s", body)
				}
			}},
	} {
		t.Run(tt.name, func(t *testing.T) {
			be := &caFakeBackend{gateFakeBackend: newGateFakeBackend(t)}
			h := linkedRulesServer(t, be, tt.snap())
			r := do(h, boundLeaf(cpAliceFP, "alice"), "GET", "/api/network/rules", "")
			if r.code != http.StatusOK {
				t.Fatalf("%d %s", r.code, r.body)
			}
			var resp config.NetworkRulesResponse
			if err := json.Unmarshal(r.body, &resp); err != nil {
				t.Fatal(err)
			}
			tt.check(t, r.body, resp)
		})
	}
}

func TestShedNetworkRouteLinked(t *testing.T) {
	// Each case builds its own backend: the record as a linked server stores
	// it (the operator's "ops", the built-in "github" and the organization's
	// "acme" in their own lists), then the case's change.
	newBackend := func(t *testing.T) *caFakeBackend {
		be := &caFakeBackend{gateFakeBackend: newGateFakeBackend(t), noCA: map[string]bool{}}
		box := be.sheds["box"]
		box.NetworkRules, box.NetworkRulesServer = []string{"github", "ops"}, []string{"ops"}
		box.NetworkRulesOrganization = []string{"acme"}
		box.UserOrigin = "directory"
		be.setShed(box)
		return be
	}
	withAcme := func() *netrules.Snapshot { return listedSnap(acmeMember(t, `{}`)) }
	// publishedOnly makes box outside the settings: it names the operator's
	// "ops" and the built-in "github" while only published sets are allowed.
	// The guard's report step computes outside_settings from it (S5).
	publishedOnly := func() *netrules.Snapshot {
		return listedSnap(acmeMember(t, `{"published_rule_sets_only":true}`))
	}
	acmeRemoved := func() *netrules.Snapshot {
		return listedSnap(member(t, `{"version":1,"revision":5,"rule_sets":{},"people":{}}`))
	}
	notReceived := func() *netrules.Snapshot {
		return netrules.Linked(peopleConfig(), netrules.Layer{Trusted: true, HasUser: func(string) bool { return true }})
	}
	for _, tt := range []struct {
		name   string
		change func(be *caFakeBackend)
		snap   func() *netrules.Snapshot
		check  func(t *testing.T, body []byte, resp config.ShedNetworkResponse)
		// as is the caller (default alice, a person).
		as string
	}{
		{name: "audit is off for a bound shed once the server has received rules", change: func(*caFakeBackend) {}, snap: withAcme,
			check: func(t *testing.T, body []byte, resp config.ShedNetworkResponse) {
				if resp.Audit {
					t.Errorf("a bound shed shows audit on: %s", body)
				}
			}},
		{name: "audit stays on before the server has received rules", change: func(*caFakeBackend) {}, snap: notReceived,
			check: func(t *testing.T, body []byte, resp config.ShedNetworkResponse) {
				if !resp.Audit {
					t.Errorf("audit off before any rules were received: %s", body)
				}
			}},
		{name: "audit stays on for a local admin's shed", as: "root", snap: withAcme,
			change: func(be *caFakeBackend) {
				box := be.sheds["box"]
				box.User, box.UserOrigin = "root", "local"
				be.setShed(box)
			},
			check: func(t *testing.T, body []byte, resp config.ShedNetworkResponse) {
				if !resp.Audit {
					t.Errorf("a local admin's shed shows audit off: %s", body)
				}
			}},
		{"origin per set, outside the settings, a CA held", func(*caFakeBackend) {}, publishedOnly,
			func(t *testing.T, _ []byte, resp config.ShedNetworkResponse) {
				origins := map[string]string{}
				for _, s := range resp.RuleSets {
					origins[s.Name] = s.Origin
				}
				if origins["acme"] != "organization" || origins["ops"] != "operator" || origins["github"] != "built_in" || len(origins) != 3 {
					t.Errorf("origins %v", origins)
				}
				if !resp.OutsideSettings || resp.CAMissing {
					t.Errorf("outside %v ca_missing %v", resp.OutsideSettings, resp.CAMissing)
				}
			}, ""},
		{"the backend holds no CA: ca_missing", func(be *caFakeBackend) { be.noCA["box"] = true }, withAcme,
			func(t *testing.T, _ []byte, resp config.ShedNetworkResponse) {
				if !resp.CAMissing {
					t.Error("the backend says no CA: ca_missing is not set")
				}
			}, ""},
		{"not outside the settings: no member", func(*caFakeBackend) {}, withAcme,
			func(t *testing.T, body []byte, resp config.ShedNetworkResponse) {
				if resp.OutsideSettings || strings.Contains(string(body), "outside_settings") {
					t.Errorf("outside_settings sent for a shed inside: %s", body)
				}
			}, ""},
		{"the fence's rules_not_applied reaches the answer", func(be *caFakeBackend) {
			be.fences["box"] = config.ShedFenceState{State: config.FenceStateClosed, Reason: "rules_not_applied"}
		}, withAcme,
			func(t *testing.T, _ []byte, resp config.ShedNetworkResponse) {
				if resp.Fence == nil || resp.Fence.Reason != "rules_not_applied" {
					t.Errorf("fence %+v", resp.Fence)
				}
			}, ""},
		{"any other fence text is dropped", func(be *caFakeBackend) {
			be.fences["box"] = config.ShedFenceState{State: config.FenceStateClosed, Reason: "10.0.0.7 is held"}
		}, withAcme,
			func(t *testing.T, _ []byte, resp config.ShedNetworkResponse) {
				if resp.Fence == nil || resp.Fence.Reason != "" {
					t.Errorf("fence %+v", resp.Fence)
				}
			}, ""},
		{"a removed organization set gives nothing and is missing, with no fallback", func(*caFakeBackend) {}, acmeRemoved,
			func(t *testing.T, body []byte, resp config.ShedNetworkResponse) {
				if !slices.Equal(resp.MissingRuleSets, []string{"acme"}) || len(resp.RuleSets) != 2 {
					t.Errorf("after the set is removed: %s", body)
				}
			}, ""},
	} {
		t.Run(tt.name, func(t *testing.T) {
			be := newBackend(t)
			tt.change(be)
			h := linkedRulesServer(t, be, tt.snap())
			leaf := boundLeaf(cpAliceFP, "alice")
			if tt.as == "root" {
				leaf = boundLeaf(cpRootFP, "root")
			}
			r := do(h, leaf, "GET", "/api/sheds/box/network", "")
			if r.code != http.StatusOK {
				t.Fatalf("%d %s", r.code, r.body)
			}
			var resp config.ShedNetworkResponse
			if err := json.Unmarshal(r.body, &resp); err != nil {
				t.Fatal(err)
			}
			tt.check(t, r.body, resp)
		})
	}
}
