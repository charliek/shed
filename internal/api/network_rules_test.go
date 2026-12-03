package api

import (
	"encoding/json"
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
		s, router := clientTestServer(t, gatedFake{be}, defaultTestPolicy())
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
		s, router := clientTestServer(t, gatedFake{be}, defaultTestPolicy())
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
		s, router := clientTestServer(t, gatedFake{be}, defaultTestPolicy())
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
		_, router := clientTestServer(t, gatedFake{be}, defaultTestPolicy())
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
		s, router := clientTestServer(t, noGatedFake{be}, defaultTestPolicy())
		s.cfg.Network = &config.NetworkConfig{DefaultRules: []string{"github"}}
		r := do(router, adminLeaf(), "POST", "/api/sheds", `{"name":"a1","network":"gated"}`)
		if r.code != http.StatusUnprocessableEntity || r.errCode(t) != config.ErrNetworkProfileUnsupported {
			t.Errorf("%d %s", r.code, r.body)
		}
	})
	t.Run("a gated client gets its pinned rules", func(t *testing.T) {
		be := newClientFakeBackend()
		p := defaultTestPolicy()
		p.Network, p.Rules = config.NetworkProfileGated, []string{"packages", "github"}
		s, router := clientTestServer(t, gatedFake{be}, p)
		s.cfg.Network = &config.NetworkConfig{DefaultRules: []string{"models"}}
		if r := do(router, serviceLeaf(testClientName), "POST", "/api/sheds", `{"name":"nocturn-a"}`); r.code != http.StatusCreated {
			t.Fatalf("create = %d %s", r.code, r.body)
		}
		if req := lastCreated(t, be); req.Network != config.NetworkProfileGated || !slices.Equal(req.NetworkRules, []string{"github", "packages"}) {
			t.Errorf("network %q rules %v", req.Network, req.NetworkRules)
		}
	})
	t.Run("a gated client with no rules gets the server's", func(t *testing.T) {
		be := newClientFakeBackend()
		p := defaultTestPolicy()
		p.Network = config.NetworkProfileGated
		s, router := clientTestServer(t, gatedFake{be}, p)
		s.cfg.Network = &config.NetworkConfig{DefaultRules: []string{"models"}}
		if r := do(router, serviceLeaf(testClientName), "POST", "/api/sheds", `{"name":"nocturn-a"}`); r.code != http.StatusCreated {
			t.Fatalf("create = %d %s", r.code, r.body)
		}
		if req := lastCreated(t, be); !slices.Equal(req.NetworkRules, []string{"models"}) {
			t.Errorf("rules %v", req.NetworkRules)
		}
	})
}

// The create field is not on the wire yet, so the checks on names a create
// asks for are driven directly.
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
		s := newServer(t, defaultTestPolicy())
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
				if s.networkRulesRequestOK(rec, tt.mode, tt.rules) {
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
		s := newServer(t, defaultTestPolicy())
		rec := httptest.NewRecorder()
		req := &config.CreateShedRequest{Name: "a", NetworkRules: []string{"staging", "github", "staging"}}
		got, ok := s.resolveNetworkRules(rec, admin, req, config.NetworkProfileGated)
		if !ok || !slices.Equal(got, []string{"github", "staging"}) {
			t.Fatalf("%v %v %s", got, ok, rec.Body)
		}
	})
	t.Run("a client naming its own sets, in any order", func(t *testing.T) {
		p := defaultTestPolicy()
		p.Network, p.Rules = config.NetworkProfileGated, []string{"staging", "github"}
		s := newServer(t, p)
		c := Caller{Kind: CallerClient, Name: testClientName, Client: &config.ServiceClientConfig{Policy: p}}
		req := &config.CreateShedRequest{Name: "nocturn-a", NetworkRules: []string{"github", "staging", "github"}}
		if rule := s.clientCreateRefusal(c, req); rule != "" {
			t.Fatalf("refused: %s", rule)
		}
		rec := httptest.NewRecorder()
		got, ok := s.resolveNetworkRules(rec, c, req, config.NetworkProfileGated)
		if !ok || !slices.Equal(got, []string{"github", "staging"}) {
			t.Fatalf("%v %v %s", got, ok, rec.Body)
		}
	})
	t.Run("a client naming other sets breaks its policy", func(t *testing.T) {
		p := defaultTestPolicy()
		p.Network, p.Rules = config.NetworkProfileGated, []string{"staging"}
		s := newServer(t, p)
		c := Caller{Kind: CallerClient, Name: testClientName, Client: &config.ServiceClientConfig{Policy: p}}
		for _, names := range [][]string{{"github"}, {"staging", "github"}} {
			req := &config.CreateShedRequest{Name: "nocturn-a", NetworkRules: names}
			// The names are sets this server has, so they pass the 400
			// check, and the policy refuses them (a 403).
			if !s.networkRulesRequestOK(httptest.NewRecorder(), config.NetworkProfileGated, names) {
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
		if rule := s.clientCreateRefusal(c, &config.CreateShedRequest{Name: "nocturn-a", NetworkRules: []string{"staging"}}); !strings.Contains(rule, "the client's sheds get github") {
			t.Errorf("rule %q", rule)
		}
		if rule := s.clientCreateRefusal(c, &config.CreateShedRequest{Name: "nocturn-a", NetworkRules: []string{"github"}}); rule != "" {
			t.Errorf("the default set refused: %q", rule)
		}
	})
}

// The order of a create's network refusals, through the handler: the mode's
// name (400), the rule sets asked for (400), the backend's support (422),
// then a service client's policy (403). network_rules is set through the
// test hook until it is on the wire.
func TestNetworkRefusalOrder(t *testing.T) {
	pinned := defaultTestPolicy()
	pinned.Network, pinned.Rules = config.NetworkProfileGated, []string{"staging"}
	setup := func(t *testing.T, gatedBackend bool, p config.ServiceClientPolicy, rules []string) (*clientFakeBackend, http.Handler) {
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
		s.createRequestHook = func(req *config.CreateShedRequest) { req.NetworkRules = rules }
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
		{"client: bad mode beats bad rules", true, false, "bogus", []string{"nope"}, http.StatusBadRequest, config.ErrInvalidNetworkProfile},
		{"client: bad rules beat an unsupported mode", true, false, "gated", []string{"nope"}, http.StatusBadRequest, config.ErrInvalidNetworkRules},
		{"client: rules with another mode beat an unsupported mode", true, false, "none", []string{"staging"}, http.StatusBadRequest, config.ErrInvalidNetworkRules},
		{"client: an unsupported mode beats the policy", true, false, "gated", []string{"github"}, http.StatusUnprocessableEntity, config.ErrNetworkProfileUnsupported},
		{"client: other sets break the policy", true, true, "gated", []string{"github"}, http.StatusForbidden, config.ErrPolicyViolation},
		{"client: bad rules beat the policy", true, true, "", []string{"nope"}, http.StatusBadRequest, config.ErrInvalidNetworkRules},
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
				be, router := setup(t, tt.gated, pinned, tt.rules)
				body := `{"name":"nocturn-a"}`
				if tt.network != "" {
					body = `{"name":"nocturn-a","network":"` + tt.network + `"}`
				}
				leaf := adminLeaf()
				if tt.client {
					leaf = serviceLeaf(testClientName)
				}
				r := do(router, leaf, "POST", "/api/sheds", body, "Accept", accept)
				if tt.code == http.StatusCreated {
					if accept == "text/event-stream" {
						continue // the stream's own status; the JSON case checks the stored rules
					}
					if r.code != http.StatusCreated {
						t.Fatalf("%s: %d %s", accept, r.code, r.body)
					}
					if req := lastCreated(t, be); !slices.Equal(req.NetworkRules, config.NormalizeRuleNames(tt.rules)) {
						t.Errorf("stored rules %v", req.NetworkRules)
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
