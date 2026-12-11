package api

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"slices"
	"strings"
	"testing"

	"github.com/charliek/shed/internal/config"
)

// gatedFake is the owned-shed fake on a backend that enforces every mode,
// gated included, as Firecracker does.
type gatedFake struct{ *clientFakeBackend }

func (gatedFake) SupportsNetworkProfile(p string) bool { return config.ValidNetworkProfile(p) }

// noGatedFake is the owned-shed fake on a backend that enforces open,
// isolated and none but not gated: where the order of the refusals around
// an unsupported gated mode is checked.
type noGatedFake struct{ *clientFakeBackend }

func (noGatedFake) SupportsNetworkProfile(p string) bool {
	return p != config.NetworkProfileGated && config.ValidNetworkProfile(p)
}

// unavailableGateFake is the gated fake on a server whose gate cannot run
// now (backend.NetworkPrechecker).
type unavailableGateFake struct{ gatedFake }

func (unavailableGateFake) PrecheckNetwork(_ context.Context, mode string) (func(), error) {
	if mode != config.NetworkProfileGated {
		return func() {}, nil
	}
	return nil, fmt.Errorf("%w: the gate cannot run on this server (see the server log)", config.ErrNetworkEnforcementUnavailableSentinel)
}

// ciTestPolicy is the test client's policy with the name prefix the
// network tests' sheds use.
func ciTestPolicy() config.ServiceClientPolicy {
	p := defaultTestPolicy()
	p.NamePrefix = "ci-bot-"
	return p
}

func lastCreated(t *testing.T, b *clientFakeBackend) config.CreateShedRequest {
	t.Helper()
	c := b.createdSnapshot()
	if len(c) == 0 {
		t.Fatal("backend saw no create")
	}
	return c[len(c)-1]
}

func errOf(t *testing.T, rec *httptest.ResponseRecorder) (int, string, string) {
	t.Helper()
	var e config.APIError
	if err := json.Unmarshal(rec.Body.Bytes(), &e); err != nil {
		t.Fatalf("not an API error (status %d): %s", rec.Code, rec.Body)
	}
	return rec.Code, e.Error.Code, e.Error.Message
}

func TestNetworkRulesAtCreate(t *testing.T) {
	t.Run("admin gated takes the server's default rules", func(t *testing.T) {
		be := newClientFakeBackend()
		s, router := clientTestServer(t, gatedFake{be}, ciTestPolicy())
		s.cfg.Network = &config.NetworkConfig{DefaultRules: []string{"packages", "github"}}
		if r := do(router, adminLeaf(), "POST", "/api/sheds", `{"name":"a1","network":"gated"}`); r.code != http.StatusCreated {
			t.Fatalf("create = %d %s", r.code, r.body)
		}
		req := lastCreated(t, be)
		if req.Network != config.NetworkProfileGated || !slices.Equal(req.NetworkRules, []string{"github", "packages"}) {
			t.Errorf("backend saw network %q rules %v", req.Network, req.NetworkRules)
		}
	})
	t.Run("a gated default profile takes them too", func(t *testing.T) {
		be := newClientFakeBackend()
		s, router := clientTestServer(t, gatedFake{be}, ciTestPolicy())
		s.cfg.Network = &config.NetworkConfig{DefaultProfile: config.NetworkProfileGated, DefaultRules: []string{"models"}}
		if r := do(router, adminLeaf(), "POST", "/api/sheds", `{"name":"a1"}`); r.code != http.StatusCreated {
			t.Fatalf("create = %d %s", r.code, r.body)
		}
		if req := lastCreated(t, be); !slices.Equal(req.NetworkRules, []string{"models"}) {
			t.Errorf("rules %v", req.NetworkRules)
		}
	})
	t.Run("other modes store no rules", func(t *testing.T) {
		be := newClientFakeBackend()
		s, router := clientTestServer(t, gatedFake{be}, ciTestPolicy())
		s.cfg.Network = &config.NetworkConfig{DefaultRules: []string{"github"}}
		for _, mode := range []string{"open", "isolated", "none"} {
			if r := do(router, adminLeaf(), "POST", "/api/sheds", `{"name":"a-`+mode+`","network":"`+mode+`"}`); r.code != http.StatusCreated {
				t.Fatalf("%s create = %d %s", mode, r.code, r.body)
			}
			if req := lastCreated(t, be); req.NetworkRules != nil {
				t.Errorf("%s: rules %v", mode, req.NetworkRules)
			}
		}
	})
	t.Run("gated with no rules anywhere is 400 before the backend", func(t *testing.T) {
		be := newClientFakeBackend()
		_, router := clientTestServer(t, gatedFake{be}, ciTestPolicy())
		for _, accept := range []string{"application/json", "text/event-stream"} {
			r := do(router, adminLeaf(), "POST", "/api/sheds", `{"name":"a1","network":"gated"}`, "Accept", accept)
			if r.code != http.StatusBadRequest || r.errCode(t) != config.ErrNetworkRulesRequired {
				t.Errorf("%s: %d %s", accept, r.code, r.body)
			}
			if !strings.Contains(r.errMessage(t), "containers, github, models or packages") {
				t.Errorf("message %q does not name the sets on offer", r.errMessage(t))
			}
		}
		if len(be.createdSnapshot()) != 0 {
			t.Error("a refused create reached the backend")
		}
	})
	t.Run("gated where the backend cannot is still 422", func(t *testing.T) {
		be := newClientFakeBackend()
		s, router := clientTestServer(t, noGatedFake{be}, ciTestPolicy())
		s.cfg.Network = &config.NetworkConfig{DefaultRules: []string{"github"}}
		r := do(router, adminLeaf(), "POST", "/api/sheds", `{"name":"a1","network":"gated"}`)
		if r.code != http.StatusUnprocessableEntity || r.errCode(t) != config.ErrNetworkProfileUnsupported {
			t.Errorf("%d %s", r.code, r.body)
		}
	})
	t.Run("a gated client gets its pinned rules", func(t *testing.T) {
		be := newClientFakeBackend()
		p := ciTestPolicy()
		p.Network, p.Rules = config.NetworkProfileGated, []string{"packages", "github"}
		s, router := clientTestServer(t, gatedFake{be}, p)
		s.cfg.Network = &config.NetworkConfig{DefaultRules: []string{"models"}}
		if r := do(router, serviceLeaf(testClientName), "POST", "/api/sheds", `{"name":"ci-bot-a"}`); r.code != http.StatusCreated {
			t.Fatalf("create = %d %s", r.code, r.body)
		}
		if req := lastCreated(t, be); req.Network != config.NetworkProfileGated || !slices.Equal(req.NetworkRules, []string{"github", "packages"}) {
			t.Errorf("network %q rules %v", req.Network, req.NetworkRules)
		}
	})
	t.Run("a gated client with no rules gets the server's", func(t *testing.T) {
		be := newClientFakeBackend()
		p := ciTestPolicy()
		p.Network = config.NetworkProfileGated
		s, router := clientTestServer(t, gatedFake{be}, p)
		s.cfg.Network = &config.NetworkConfig{DefaultRules: []string{"models"}}
		if r := do(router, serviceLeaf(testClientName), "POST", "/api/sheds", `{"name":"ci-bot-a"}`); r.code != http.StatusCreated {
			t.Fatalf("create = %d %s", r.code, r.body)
		}
		if req := lastCreated(t, be); !slices.Equal(req.NetworkRules, []string{"models"}) {
			t.Errorf("rules %v", req.NetworkRules)
		}
	})
}

// The checks on the names a create asks for, driven directly (the handler
// cases are TestNetworkRefusalOrder's).
func TestNetworkRulesRequest(t *testing.T) {
	newServer := func(t *testing.T, p config.ServiceClientPolicy) *Server {
		s, _ := clientTestServer(t, gatedFake{newClientFakeBackend()}, p)
		s.cfg.Network = &config.NetworkConfig{
			DefaultRules: []string{"github"},
			RuleSets: map[string]config.RuleSetConfig{
				"staging": {Allow: []config.RuleEntryConfig{{Host: "api.staging.example.test"}}},
			},
		}
		return s
	}
	admin := implicitCaller()

	t.Run("refusals", func(t *testing.T) {
		s := newServer(t, ciTestPolicy())
		tests := []struct {
			name    string
			mode    string
			rules   []string
			wantMsg string
		}{
			{"rules with open", "open", []string{"github"}, "allowed only with network gated (this shed's network is open)"},
			{"rules with isolated", "isolated", []string{"github"}, "this shed's network is isolated"},
			{"rules with none", "none", []string{"github"}, "this shed's network is none"},
			{"unknown set", "gated", []string{"github", "prod"}, `rule set "prod" is not one this server has`},
			{"malformed name", "gated", []string{"Git Hub"}, `rule-set name "Git Hub"`},
		}
		for _, tt := range tests {
			t.Run(tt.name, func(t *testing.T) {
				rec := httptest.NewRecorder()
				if s.networkRulesRequestOK(rec, Caller{}, s.rules.Snapshot(), tt.mode, tt.rules) {
					t.Fatal("accepted")
				}
				code, ec, msg := errOf(t, rec)
				if code != http.StatusBadRequest || ec != config.ErrInvalidNetworkRules || !strings.Contains(msg, tt.wantMsg) {
					t.Errorf("%d %s %q, want 400 %s containing %q", code, ec, msg, config.ErrInvalidNetworkRules, tt.wantMsg)
				}
			})
		}
	})
	t.Run("the request's names win, sorted and each once", func(t *testing.T) {
		s := newServer(t, ciTestPolicy())
		rec := httptest.NewRecorder()
		req := &config.CreateShedRequest{Name: "a", NetworkRules: []string{"staging", "github", "staging"}}
		got, _, ok := s.resolveNetworkRules(rec, admin, s.rules.Snapshot(), nil, req, config.NetworkProfileGated)
		if !ok || !slices.Equal(got, []string{"github", "staging"}) {
			t.Fatalf("%v %v %s", got, ok, rec.Body)
		}
	})
	t.Run("a client naming its own sets, in any order", func(t *testing.T) {
		p := ciTestPolicy()
		p.Network, p.Rules = config.NetworkProfileGated, []string{"staging", "github"}
		s := newServer(t, p)
		c := Caller{Kind: CallerClient, Name: testClientName, Client: &config.ServiceClientConfig{Policy: p}}
		req := &config.CreateShedRequest{Name: "ci-bot-a", NetworkRules: []string{"github", "staging", "github"}}
		if rule := s.clientCreateRefusal(c, req); rule != "" {
			t.Fatalf("refused: %s", rule)
		}
		rec := httptest.NewRecorder()
		got, _, ok := s.resolveNetworkRules(rec, c, s.rules.Snapshot(), nil, req, config.NetworkProfileGated)
		if !ok || !slices.Equal(got, []string{"github", "staging"}) {
			t.Fatalf("%v %v %s", got, ok, rec.Body)
		}
	})
	t.Run("a client naming other sets breaks its policy", func(t *testing.T) {
		p := ciTestPolicy()
		p.Network, p.Rules = config.NetworkProfileGated, []string{"staging"}
		s := newServer(t, p)
		c := Caller{Kind: CallerClient, Name: testClientName, Client: &config.ServiceClientConfig{Policy: p}}
		for _, names := range [][]string{{"github"}, {"staging", "github"}} {
			req := &config.CreateShedRequest{Name: "ci-bot-a", NetworkRules: names}
			// The names are well formed, so they pass the 400 check, and
			// the policy refuses them (a 403).
			if !s.networkRulesRequestOK(httptest.NewRecorder(), c, s.rules.Snapshot(), config.NetworkProfileGated, names) {
				t.Fatalf("%v refused as a request", names)
			}
			rule := s.clientCreateRefusal(c, req)
			if !strings.Contains(rule, "network_rules") || !strings.Contains(rule, "the client's sheds get staging") {
				t.Errorf("%v: rule %q", names, rule)
			}
		}
		// A client with no rules of its own is held to the server's
		// default_rules.
		p.Rules = nil
		c.Client.Policy = p
		if rule := s.clientCreateRefusal(c, &config.CreateShedRequest{Name: "ci-bot-a", NetworkRules: []string{"staging"}}); !strings.Contains(rule, "the client's sheds get github") {
			t.Errorf("rule %q", rule)
		}
		if rule := s.clientCreateRefusal(c, &config.CreateShedRequest{Name: "ci-bot-a", NetworkRules: []string{"github"}}); rule != "" {
			t.Errorf("the default set refused: %q", rule)
		}
	})
}

// The order of a create's network refusals, through the handler: the mode's
// name (400), the rule sets asked for (400), the backend's support (422),
// then a service client's policy (403); network_rules as the request
// carries it, over JSON and over the SSE create.
func TestNetworkRefusalOrder(t *testing.T) {
	pinned := ciTestPolicy()
	pinned.Network, pinned.Rules = config.NetworkProfileGated, []string{"staging"}
	setup := func(t *testing.T, gatedBackend bool, p config.ServiceClientPolicy) (*clientFakeBackend, http.Handler) {
		be := newClientFakeBackend()
		var s *Server
		var router http.Handler
		if gatedBackend {
			s, router = clientTestServer(t, gatedFake{be}, p)
		} else {
			s, router = clientTestServer(t, noGatedFake{be}, p)
		}
		s.cfg.Network = &config.NetworkConfig{RuleSets: map[string]config.RuleSetConfig{
			"staging": {Allow: []config.RuleEntryConfig{{Host: "api.staging.example.test"}}},
		}}
		return be, router
	}
	tests := []struct {
		name    string
		client  bool
		gated   bool // the backend enforces gated
		network string
		rules   []string
		code    int
		errCode string
	}{
		{"client: bad mode beats bad rules", true, false, "bogus", []string{"Not A Name"}, http.StatusBadRequest, config.ErrInvalidNetworkProfile},
		{"client: malformed rules beat an unsupported mode", true, false, "gated", []string{"Not A Name"}, http.StatusBadRequest, config.ErrInvalidNetworkRules},
		{"client: rules with another mode beat an unsupported mode", true, false, "none", []string{"staging"}, http.StatusBadRequest, config.ErrInvalidNetworkRules},
		{"client: an unsupported mode beats the policy", true, false, "gated", []string{"github"}, http.StatusUnprocessableEntity, config.ErrNetworkProfileUnsupported},
		{"client: other sets break the policy", true, true, "gated", []string{"github"}, http.StatusForbidden, config.ErrPolicyViolation},
		// A client may not read the catalog: a set the server does not
		// have is refused as one it has but the client may not use.
		{"client: a set the server lacks breaks the policy alike", true, true, "", []string{"nope"}, http.StatusForbidden, config.ErrPolicyViolation},
		{"client: malformed rules beat the policy", true, true, "", []string{"Not A Name"}, http.StatusBadRequest, config.ErrInvalidNetworkRules},
		{"client: its own sets", true, true, "", []string{"staging"}, http.StatusCreated, ""},
		{"admin: bad mode beats bad rules", false, false, "bogus", []string{"nope"}, http.StatusBadRequest, config.ErrInvalidNetworkProfile},
		{"admin: bad rules beat an unsupported mode", false, false, "gated", []string{"nope"}, http.StatusBadRequest, config.ErrInvalidNetworkRules},
		{"admin: an unsupported mode", false, false, "gated", []string{"github"}, http.StatusUnprocessableEntity, config.ErrNetworkProfileUnsupported},
		{"admin: no rules anywhere", false, true, "gated", nil, http.StatusBadRequest, config.ErrNetworkRulesRequired},
		{"admin: no rules anywhere beats an unsupported mode", false, false, "gated", nil, http.StatusBadRequest, config.ErrNetworkRulesRequired},
		{"admin: named rules", false, true, "gated", []string{"staging", "github"}, http.StatusCreated, ""},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			for _, accept := range []string{"application/json", "text/event-stream"} {
				be, router := setup(t, tt.gated, pinned)
				req := map[string]any{"name": "ci-bot-a"}
				if tt.network != "" {
					req["network"] = tt.network
				}
				if tt.rules != nil {
					req["network_rules"] = tt.rules
				}
				raw, _ := json.Marshal(req)
				body := string(raw)
				leaf := adminLeaf()
				if tt.client {
					leaf = serviceLeaf(testClientName)
				}
				r := do(router, leaf, "POST", "/api/sheds", body, "Accept", accept)
				if tt.code == http.StatusCreated {
					want := http.StatusCreated
					if accept == "text/event-stream" {
						want = http.StatusOK // the stream's own status
					}
					if r.code != want {
						t.Fatalf("%s: %d %s", accept, r.code, r.body)
					}
					if req := lastCreated(t, be); req.Network != config.NetworkProfileGated || !slices.Equal(req.NetworkRules, config.NormalizeRuleNames(tt.rules)) {
						t.Errorf("%s: the backend got network %q rules %v", accept, req.Network, req.NetworkRules)
					}
					continue
				}
				if r.code != tt.code || r.errCode(t) != tt.errCode {
					t.Errorf("%s: %d %s, want %d %s", accept, r.code, r.body, tt.code, tt.errCode)
				}
				if len(be.createdSnapshot()) != 0 {
					t.Errorf("%s: a refused create reached the backend", accept)
				}
			}
		})
	}
}

// A gated create on a server whose gate cannot run now is a plain 503
// NETWORK_ENFORCEMENT_UNAVAILABLE over JSON and over the SSE create alike:
// the streamed create asks before it commits its 200. Other modes go on.
func TestGatedCreateUnavailableBeforeTheStream(t *testing.T) {
	for _, accept := range []string{"application/json", "text/event-stream"} {
		be := newClientFakeBackend()
		s, router := clientTestServer(t, unavailableGateFake{gatedFake{be}}, ciTestPolicy())
		s.cfg.Network = &config.NetworkConfig{RuleSets: map[string]config.RuleSetConfig{
			"staging": {Allow: []config.RuleEntryConfig{{Host: "api.staging.example.test"}}},
		}}
		r := do(router, adminLeaf(), "POST", "/api/sheds", `{"name":"g","network":"gated","network_rules":["staging"]}`, "Accept", accept)
		if r.code != http.StatusServiceUnavailable || r.errCode(t) != config.ErrNetworkEnforcementUnavailable {
			t.Errorf("%s: %d %s", accept, r.code, r.body)
		}
		if strings.Contains(string(r.body), "event:") {
			t.Errorf("%s: a stream was started: %s", accept, r.body)
		}
		if len(be.createdSnapshot()) != 0 {
			t.Errorf("%s: the create reached the backend", accept)
		}
		r = do(router, adminLeaf(), "POST", "/api/sheds", `{"name":"o","network":"open"}`, "Accept", accept)
		if len(be.createdSnapshot()) != 1 {
			t.Errorf("%s: an open create was stopped: %d %s", accept, r.code, r.body)
		}
	}
}

// R8 for a service client: a gated shed with no rule sets to give it (none
// named, none in its policy, no network.default_rules) is 400
// NETWORK_RULES_REQUIRED before the backend's support (422) and the
// client's policy (403); the answer names none of the server's sets.
func TestClientNetworkRulesRequiredOrder(t *testing.T) {
	isolated := ciTestPolicy()
	isolated.Network = config.NetworkProfileIsolated
	gatedNoRules := ciTestPolicy()
	gatedNoRules.Network = config.NetworkProfileGated
	for _, tt := range []struct {
		name    string
		p       config.ServiceClientPolicy
		gated   bool
		network string
	}{
		{"an isolated client asking gated, on a gating backend (beats 403)", isolated, true, "gated"},
		{"an isolated client asking gated, on a backend without gated (beats 422)", isolated, false, "gated"},
		{"a gated client with no sets, mode implied", gatedNoRules, true, ""},
		{"a gated client with no sets, on a backend without gated (beats 422)", gatedNoRules, false, "gated"},
	} {
		t.Run(tt.name, func(t *testing.T) {
			for _, accept := range []string{"application/json", "text/event-stream"} {
				be := newClientFakeBackend()
				var s *Server
				var router http.Handler
				if tt.gated {
					s, router = clientTestServer(t, gatedFake{be}, tt.p)
				} else {
					s, router = clientTestServer(t, noGatedFake{be}, tt.p)
				}
				s.cfg.Network = &config.NetworkConfig{RuleSets: map[string]config.RuleSetConfig{
					"secret-set": {Allow: []config.RuleEntryConfig{{Host: "api.staging.example.test"}}},
				}}
				body := `{"name":"ci-bot-a"}`
				if tt.network != "" {
					body = `{"name":"ci-bot-a","network":"` + tt.network + `"}`
				}
				r := do(router, serviceLeaf(testClientName), "POST", "/api/sheds", body, "Accept", accept)
				if r.code != http.StatusBadRequest || r.errCode(t) != config.ErrNetworkRulesRequired {
					t.Errorf("%s: %d %s", accept, r.code, r.body)
				}
				if strings.Contains(string(r.body), "secret-set") || strings.Contains(string(r.body), "github") {
					t.Errorf("%s: the answer names the server's sets: %s", accept, r.body)
				}
				if len(be.createdSnapshot()) != 0 {
					t.Errorf("%s: the create reached the backend", accept)
				}
			}
		})
	}
}

// A service client's rule-set names are answered from its own sets alone:
// a set the server has and one it has not get the same refusal, which
// names none of the server's sets.
func TestClientRuleNamesRevealNoCatalog(t *testing.T) {
	p := ciTestPolicy()
	p.Network, p.Rules = config.NetworkProfileGated, []string{"staging"}
	var bodies []string
	for _, name := range []string{"secret-set", "absent-set", "github"} {
		be := newClientFakeBackend()
		s, router := clientTestServer(t, gatedFake{be}, p)
		s.cfg.Network = &config.NetworkConfig{RuleSets: map[string]config.RuleSetConfig{
			"staging":    {Allow: []config.RuleEntryConfig{{Host: "api.staging.example.test"}}},
			"secret-set": {Allow: []config.RuleEntryConfig{{Host: "db.staging.example.test"}}},
		}}
		r := do(router, serviceLeaf(testClientName), "POST", "/api/sheds", `{"name":"ci-bot-a","network_rules":["`+name+`"]}`)
		if r.code != http.StatusForbidden || r.errCode(t) != config.ErrPolicyViolation {
			t.Fatalf("%s: %d %s", name, r.code, r.body)
		}
		var e config.APIError
		_ = json.Unmarshal(r.body, &e)
		msg := strings.ReplaceAll(e.Error.Message, name, "NAME")
		if strings.Contains(msg, "secret-set") || strings.Contains(msg, "absent-set") || strings.Contains(msg, "github") {
			t.Errorf("%s: names another set: %s", name, e.Error.Message)
		}
		bodies = append(bodies, msg)
	}
	if bodies[0] != bodies[1] || bodies[1] != bodies[2] {
		t.Errorf("the answers differ by whether the set exists:\n%s", strings.Join(bodies, "\n"))
	}
}

// Plan 045 G13, A16: a gated shed's owner/repo shorthand is the HTTPS URL,
// an open shed's stays the SSH URL, and an explicit URL is kept as given
// for either.
func TestRepoShorthandByMode(t *testing.T) {
	for _, tc := range []struct {
		network, repo, want string
	}{
		{"gated", "example/box", "https://github.com/example/box.git"},
		{"open", "example/box", "git@github.com:example/box.git"},
		{"gated", "git@github.com:example/box.git", "git@github.com:example/box.git"},
		{"gated", "https://git.example.test/example/box.git", "https://git.example.test/example/box.git"},
	} {
		be := newClientFakeBackend()
		s, router := clientTestServer(t, gatedFake{be}, ciTestPolicy())
		s.cfg.Network = &config.NetworkConfig{DefaultRules: []string{"github"}}
		body := fmt.Sprintf(`{"name":"a1","network":%q,"repo":%q}`, tc.network, tc.repo)
		if r := do(router, adminLeaf(), "POST", "/api/sheds", body); r.code != http.StatusCreated {
			t.Fatalf("%s %s: create = %d %s", tc.network, tc.repo, r.code, r.body)
		}
		if got := lastCreated(t, be).Repo; got != tc.want {
			t.Errorf("%s %s: backend saw repo %q, want %q", tc.network, tc.repo, got, tc.want)
		}
	}
}
