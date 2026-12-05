package api

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"slices"
	"strings"
	"testing"

	"github.com/charliek/shed/internal/backend"
	"github.com/charliek/shed/internal/config"
)

// vzClientFake is the owned-shed fake reporting the VZ backend.
type vzClientFake struct{ *clientFakeBackend }

func (vzClientFake) Type() backend.Type { return backend.TypeVZ }

// The fakes answer for their network modes as the real backends do.
func (vzClientFake) SupportsNetworkProfile(p string) bool {
	return slices.Contains(config.VZNetworkModes, p)
}

func (*clientFakeBackend) SupportsNetworkProfile(p string) bool {
	return slices.Contains(config.FirecrackerNetworkModes, p)
}

func (*userFakeBackend) SupportsNetworkProfile(p string) bool {
	return slices.Contains(config.FirecrackerNetworkModes, p)
}

func (*activityBackend) SupportsNetworkProfile(p string) bool {
	return slices.Contains(config.FirecrackerNetworkModes, p)
}

func (*redactionBackend) SupportsNetworkProfile(p string) bool {
	return slices.Contains(config.FirecrackerNetworkModes, p)
}

// enforcementDownFake fails creates and starts the way the Firecracker backend
// does when its network-policy rules cannot be applied.
type enforcementDownFake struct{ *clientFakeBackend }

func (enforcementDownFake) CreateShed(context.Context, config.CreateShedRequest) (*config.Shed, error) {
	return nil, fmt.Errorf("network profile isolated for x: %w: nft -f: exit status 1", config.ErrNetworkEnforcementUnavailableSentinel)
}

func (enforcementDownFake) StartShed(context.Context, string) (*config.Shed, error) {
	return nil, fmt.Errorf("start x: %w: nft is not installed", config.ErrNetworkEnforcementUnavailableSentinel)
}

func lastCreatedNetwork(t *testing.T, b *clientFakeBackend) string {
	t.Helper()
	c := b.createdSnapshot()
	if len(c) == 0 {
		t.Fatal("backend saw no create")
	}
	return c[len(c)-1].Network
}

func TestNetworkProfileResolution(t *testing.T) {
	t.Run("admin default is the server default", func(t *testing.T) {
		be := newClientFakeBackend()
		s, router := clientTestServer(t, be, defaultTestPolicy())
		if r := do(router, adminLeaf(), "POST", "/api/sheds", `{"name":"a1"}`); r.code != http.StatusCreated {
			t.Fatalf("create = %d %s", r.code, r.body)
		}
		if got := lastCreatedNetwork(t, be); got != config.NetworkProfileOpen {
			t.Errorf("network = %q, want open", got)
		}
		s.cfg.Network = &config.NetworkConfig{DefaultProfile: config.NetworkProfileIsolated}
		if r := do(router, adminLeaf(), "POST", "/api/sheds", `{"name":"a2"}`); r.code != http.StatusCreated {
			t.Fatalf("create = %d %s", r.code, r.body)
		}
		if got := lastCreatedNetwork(t, be); got != config.NetworkProfileIsolated {
			t.Errorf("network = %q, want the isolated default", got)
		}
		// An explicit open overrides an isolated default.
		if r := do(router, adminLeaf(), "POST", "/api/sheds", `{"name":"a3","network":"open"}`); r.code != http.StatusCreated {
			t.Fatalf("create = %d %s", r.code, r.body)
		}
		if got := lastCreatedNetwork(t, be); got != config.NetworkProfileOpen {
			t.Errorf("network = %q, want open", got)
		}
	})
	t.Run("admin explicit", func(t *testing.T) {
		be := newClientFakeBackend()
		_, router := clientTestServer(t, be, defaultTestPolicy())
		if r := do(router, adminLeaf(), "POST", "/api/sheds", `{"name":"a1","network":"isolated"}`); r.code != http.StatusCreated {
			t.Fatalf("create = %d %s", r.code, r.body)
		}
		if got := lastCreatedNetwork(t, be); got != config.NetworkProfileIsolated {
			t.Errorf("network = %q, want isolated", got)
		}
	})
	t.Run("admin invalid is 400 before the backend", func(t *testing.T) {
		be := newClientFakeBackend()
		_, router := clientTestServer(t, be, defaultTestPolicy())
		for _, body := range []string{`{"name":"a1","network":"proxy-only"}`, `{"name":"a1","network":"Isolated"}`} {
			r := do(router, adminLeaf(), "POST", "/api/sheds", body)
			if r.code != http.StatusBadRequest || r.errCode(t) != config.ErrInvalidNetworkProfile {
				t.Errorf("%s = %d %s", body, r.code, r.body)
			}
			// SSE is no different: refused before the stream starts.
			r = do(router, adminLeaf(), "POST", "/api/sheds", body, "Accept", "text/event-stream")
			if r.code != http.StatusBadRequest {
				t.Errorf("%s (SSE) = %d %s", body, r.code, r.body)
			}
		}
		if len(be.createdSnapshot()) != 0 {
			t.Error("an invalid profile reached the backend")
		}
	})
	t.Run("client is pinned", func(t *testing.T) {
		be := newClientFakeBackend()
		_, router := clientTestServer(t, be, defaultTestPolicy())
		client := serviceLeaf(testClientName)
		// Omitted: the policy's profile (isolated by default).
		if r := do(router, client, "POST", "/api/sheds", `{"name":"nocturn-a"}`); r.code != http.StatusCreated {
			t.Fatalf("create = %d %s", r.code, r.body)
		}
		if got := lastCreatedNetwork(t, be); got != config.NetworkProfileIsolated {
			t.Errorf("network = %q, want isolated", got)
		}
		// The same value explicitly is fine.
		if r := do(router, client, "POST", "/api/sheds", `{"name":"nocturn-b","network":"isolated"}`); r.code != http.StatusCreated {
			t.Fatalf("create = %d %s", r.code, r.body)
		}
		// Anything else is a policy violation, whatever it is.
		n := len(be.createdSnapshot())
		for _, net := range []string{"open", "none"} {
			r := do(router, client, "POST", "/api/sheds", `{"name":"nocturn-c","network":"`+net+`"}`)
			if r.code != http.StatusForbidden || r.errCode(t) != config.ErrPolicyViolation || !strings.Contains(r.errMessage(t), "network") {
				t.Errorf("network %s = %d %s", net, r.code, r.body)
			}
		}
		if len(be.createdSnapshot()) != n {
			t.Error("a refused profile reached the backend")
		}
	})
	t.Run("client's explicit mode is checked before its policy", func(t *testing.T) {
		// A client pinned isolated that names a mode this server cannot
		// give gets that refusal, not the policy's 403: an unknown mode is
		// 400, gated with no rule sets to give it 400 (R8), a mode the
		// backend does not enforce (gated, on a backend without it) 422.
		be := newClientFakeBackend()
		_, router := clientTestServer(t, noGatedFake{be}, ciTestPolicy())
		client := serviceLeaf(testClientName)
		for _, tt := range []struct {
			network string
			rules   string
			code    int
			errCode string
		}{
			{"proxy-only", "", http.StatusBadRequest, config.ErrInvalidNetworkProfile},
			{"Isolated", "", http.StatusBadRequest, config.ErrInvalidNetworkProfile},
			{"gated", "", http.StatusBadRequest, config.ErrNetworkRulesRequired},
			{"gated", `,"network_rules":["github"]`, http.StatusUnprocessableEntity, config.ErrNetworkProfileUnsupported},
			// A supported mode other than the pinned one stays a 403.
			{"none", "", http.StatusForbidden, config.ErrPolicyViolation},
		} {
			for _, accept := range []string{"application/json", "text/event-stream"} {
				r := do(router, client, "POST", "/api/sheds", `{"name":"ci-bot-c","network":"`+tt.network+`"`+tt.rules+`}`, "Accept", accept)
				if r.code != tt.code || r.errCode(t) != tt.errCode {
					t.Errorf("network %s (%s) = %d %s, want %d %s", tt.network, accept, r.code, r.body, tt.code, tt.errCode)
				}
			}
		}
		// The order holds against the policy's other rules too: a mode
		// that is not a mode is a 400 even beside a refused local_dir.
		r := do(router, client, "POST", "/api/sheds", `{"name":"nocturn-c","network":"bogus","local_dir":"/etc"}`)
		if r.code != http.StatusBadRequest || r.errCode(t) != config.ErrInvalidNetworkProfile {
			t.Errorf("unknown mode with local_dir = %d %s", r.code, r.body)
		}
		if len(be.createdSnapshot()) != 0 {
			t.Error("a refused mode reached the backend")
		}
	})
	t.Run("client pinned open", func(t *testing.T) {
		be := newClientFakeBackend()
		p := defaultTestPolicy()
		p.Network = config.NetworkProfileOpen
		_, router := clientTestServer(t, be, p)
		client := serviceLeaf(testClientName)
		if r := do(router, client, "POST", "/api/sheds", `{"name":"nocturn-a"}`); r.code != http.StatusCreated {
			t.Fatalf("create = %d %s", r.code, r.body)
		}
		if got := lastCreatedNetwork(t, be); got != config.NetworkProfileOpen {
			t.Errorf("network = %q, want open", got)
		}
		if r := do(router, client, "POST", "/api/sheds", `{"name":"nocturn-b","network":"isolated"}`); r.code != http.StatusForbidden {
			t.Errorf("isolated on an open-pinned client = %d %s", r.code, r.body)
		}
	})
	t.Run("vz refuses non-open with 422", func(t *testing.T) {
		if config.VZFenceInBuild {
			// This build's VZ enforces every mode (plan 044): isolated reaches it.
			inner := newClientFakeBackend()
			_, router := clientTestServer(t, vzClientFake{inner}, defaultTestPolicy())
			if r := do(router, adminLeaf(), "POST", "/api/sheds", `{"name":"a1","network":"isolated"}`); r.code != http.StatusCreated {
				t.Fatalf("isolated on vz with the network helper = %d %s", r.code, r.body)
			}
			if got := lastCreatedNetwork(t, inner); got != config.NetworkProfileIsolated {
				t.Errorf("network = %q, want isolated", got)
			}
			return
		}
		inner := newClientFakeBackend()
		_, router := clientTestServer(t, vzClientFake{inner}, defaultTestPolicy())
		r := do(router, adminLeaf(), "POST", "/api/sheds", `{"name":"a1","network":"isolated"}`)
		if r.code != http.StatusUnprocessableEntity || r.errCode(t) != config.ErrNetworkProfileUnsupported {
			t.Errorf("isolated on vz = %d %s", r.code, r.body)
		}
		// A client pinned isolated (config validation forbids that on VZ,
		// but the API refuses it too).
		r = do(router, serviceLeaf(testClientName), "POST", "/api/sheds", `{"name":"nocturn-a"}`)
		if r.code != http.StatusUnprocessableEntity {
			t.Errorf("isolated client on vz = %d %s", r.code, r.body)
		}
		if len(inner.createdSnapshot()) != 0 {
			t.Error("a refused profile reached the backend")
		}
		// Open is fine on VZ.
		if r := do(router, adminLeaf(), "POST", "/api/sheds", `{"name":"a2","network":"open"}`); r.code != http.StatusCreated {
			t.Errorf("open on vz = %d %s", r.code, r.body)
		}
	})
	t.Run("enforcement unavailable is 503", func(t *testing.T) {
		be := enforcementDownFake{newClientFakeBackend(config.Shed{Name: "x", Status: config.StatusStopped})}
		_, router := clientTestServer(t, be, defaultTestPolicy())
		r := do(router, adminLeaf(), "POST", "/api/sheds", `{"name":"x2","network":"isolated"}`)
		if r.code != http.StatusServiceUnavailable || r.errCode(t) != config.ErrNetworkEnforcementUnavailable {
			t.Errorf("create = %d %s", r.code, r.body)
		}
		r = do(router, adminLeaf(), "POST", "/api/sheds/x/start", "")
		if r.code != http.StatusServiceUnavailable || r.errCode(t) != config.ErrNetworkEnforcementUnavailable {
			t.Errorf("start = %d %s", r.code, r.body)
		}
	})
}

// "nft: command not found" must never read as a missing shed: the sentinel
// is matched before the "not found" string fallback.
func TestMapBackendErrorNetworkSentinels(t *testing.T) {
	code, errCode, _ := mapBackendError(fmt.Errorf("%w: nft: command not found", config.ErrNetworkEnforcementUnavailableSentinel))
	if code != http.StatusServiceUnavailable || errCode != config.ErrNetworkEnforcementUnavailable {
		t.Errorf("enforcement = %d %s", code, errCode)
	}
	code, errCode, _ = mapBackendError(fmt.Errorf("%w: isolated", config.ErrNetworkProfileUnsupportedSentinel))
	if code != http.StatusUnprocessableEntity || errCode != config.ErrNetworkProfileUnsupported {
		t.Errorf("unsupported = %d %s", code, errCode)
	}
}

func TestNetworkProfilesFeature(t *testing.T) {
	fc := NewServer(newClientFakeBackend(), &config.ServerConfig{Name: "t"}, "", nil, nil)
	if !sliceHas(fc.serverFeatures(), FeatureNetworkProfiles) {
		t.Errorf("firecracker features %v lack %s", fc.serverFeatures(), FeatureNetworkProfiles)
	}
	vz := NewServer(vzClientFake{newClientFakeBackend()}, &config.ServerConfig{Name: "t"}, "", nil, nil)
	// VZ advertises it only on a build with the network helper (plan 044).
	if got := sliceHas(vz.serverFeatures(), FeatureNetworkProfiles); got != config.VZFenceInBuild {
		t.Errorf("vz advertises %s = %v, want %v", FeatureNetworkProfiles, got, config.VZFenceInBuild)
	}
	if FeatureNetworkProfiles != config.FeatureNetworkProfiles {
		t.Error("the CLI's token and the server's differ")
	}
}

// network_modes is advertised by every backend, and /api/info lists the
// modes the backend enforces, in order.
func TestNetworkModesInfo(t *testing.T) {
	vzModes := []string{"open"}
	if config.VZFenceInBuild {
		vzModes = []string{"open", "isolated", "gated", "none"}
	}
	for _, tt := range []struct {
		name string
		be   backend.Backend
		want []string
	}{
		{"firecracker", newClientFakeBackend(), []string{"open", "isolated", "gated", "none"}},
		{"vz", vzClientFake{newClientFakeBackend()}, vzModes},
	} {
		t.Run(tt.name, func(t *testing.T) {
			_, router := clientTestServer(t, tt.be, defaultTestPolicy())
			r := do(router, adminLeaf(), "GET", "/api/info", "")
			if r.code != http.StatusOK {
				t.Fatalf("info = %d %s", r.code, r.body)
			}
			var info config.ServerInfo
			if err := json.Unmarshal(r.body, &info); err != nil {
				t.Fatal(err)
			}
			// network_rules (the create field and the network routes) on
			// every backend: VZ answers the routes with a shed's mode.
			for _, f := range []string{FeatureNetworkModes, FeatureNetworkRules} {
				if !slices.Contains(info.Features, f) {
					t.Errorf("features %v lack %s", info.Features, f)
				}
			}
			if !slices.Equal(info.NetworkModes, tt.want) {
				t.Errorf("network_modes = %v, want %v", info.NetworkModes, tt.want)
			}
		})
	}
	if FeatureNetworkModes != config.FeatureNetworkModes || FeatureNetworkRules != config.FeatureNetworkRules {
		t.Error("the CLI's token and the server's differ")
	}
}

// The four modes at create: none and gated reach a Firecracker backend
// (gated with the server's default rule sets); both are refused on VZ (422
// naming mode and backend). The servers have default rule sets, so a gated
// create gets past NETWORK_RULES_REQUIRED (a 400, which comes first).
func TestNetworkModesAtCreate(t *testing.T) {
	be := newClientFakeBackend()
	s, router := clientTestServer(t, be, defaultTestPolicy())
	s.cfg.Network = &config.NetworkConfig{DefaultRules: []string{"github"}}
	if r := do(router, adminLeaf(), "POST", "/api/sheds", `{"name":"n1","network":"none"}`); r.code != http.StatusCreated {
		t.Fatalf("none on firecracker = %d %s", r.code, r.body)
	}
	if got := lastCreatedNetwork(t, be); got != config.NetworkProfileNone {
		t.Errorf("network = %q, want none", got)
	}
	if r := do(router, adminLeaf(), "POST", "/api/sheds", `{"name":"g1","network":"gated"}`); r.code != http.StatusCreated {
		t.Fatalf("gated on firecracker = %d %s", r.code, r.body)
	}
	if req := lastCreated(t, be); req.Network != config.NetworkProfileGated || !slices.Equal(req.NetworkRules, []string{"github"}) {
		t.Errorf("gated create: network %q rules %v, want gated with the default rules", req.Network, req.NetworkRules)
	}

	vz := newClientFakeBackend()
	s, router = clientTestServer(t, vzClientFake{vz}, defaultTestPolicy())
	s.cfg.Network = &config.NetworkConfig{DefaultRules: []string{"github"}}
	for _, mode := range []string{"none", "gated"} {
		r := do(router, adminLeaf(), "POST", "/api/sheds", `{"name":"v-`+mode+`","network":"`+mode+`"}`)
		if config.VZFenceInBuild {
			// This build's VZ enforces every mode (plan 044).
			if r.code != http.StatusCreated {
				t.Errorf("%s on vz with the network helper = %d %s", mode, r.code, r.body)
			}
			continue
		}
		if r.code != http.StatusUnprocessableEntity || r.errCode(t) != config.ErrNetworkProfileUnsupported ||
			!strings.Contains(string(r.body), mode) || !strings.Contains(string(r.body), "vz") {
			t.Errorf("%s on vz = %d %s", mode, r.code, r.body)
		}
	}
	if got := len(vz.createdSnapshot()); config.VZFenceInBuild && got != 2 || !config.VZFenceInBuild && got != 0 {
		t.Errorf("%d creates reached the vz backend (helper in build: %v)", got, config.VZFenceInBuild)
	}
}

// M9: a create body that still carries the removed egress member is refused
// by name, before the backend, whatever its value.
func TestCreateRefusesTheRemovedEgressMember(t *testing.T) {
	be := newClientFakeBackend()
	_, router := clientTestServer(t, be, defaultTestPolicy())
	for _, body := range []string{
		`{"name":"e1","egress":"proxy-only"}`,
		`{"name":"e1","egress":null}`,
		`{"name":"e1","network":"isolated","Egress":{"profile":"x"}}`,
	} {
		r := do(router, adminLeaf(), "POST", "/api/sheds", body)
		if r.code != http.StatusBadRequest || r.errCode(t) != config.ErrInvalidRequest ||
			!strings.Contains(string(r.body), "egress") || !strings.Contains(string(r.body), "network mode") {
			t.Errorf("%s = %d %s", body, r.code, r.body)
		}
	}
	if len(be.createdSnapshot()) != 0 {
		t.Error("a create with egress reached the backend")
	}
	// A body without it is unaffected.
	if r := do(router, adminLeaf(), "POST", "/api/sheds", `{"name":"e2","network":"open"}`); r.code != http.StatusCreated {
		t.Errorf("create = %d %s", r.code, r.body)
	}
}

// vzFenceDownFake is a VZ server whose fence passes the precheck but whose
// helper never reaches policy_active: the create fails after a streamed
// create has committed its 200 (plan 044 criterion 8).
type vzFenceDownFake struct {
	*clientFakeBackend
	prechecked *int
}

func (vzFenceDownFake) Type() backend.Type { return backend.TypeVZ }

func (vzFenceDownFake) SupportsNetworkProfile(p string) bool {
	return slices.Contains([]string{config.NetworkProfileOpen, config.NetworkProfileIsolated, config.NetworkProfileGated, config.NetworkProfileNone}, p)
}

func (f vzFenceDownFake) PrecheckNetwork(context.Context, string) (func(), error) {
	*f.prechecked++
	return func() {}, nil
}

func (vzFenceDownFake) CreateShed(context.Context, config.CreateShedRequest) (*config.Shed, error) {
	return nil, fmt.Errorf("start x: %w: shed x: the network helper did not apply the shed's state within 5s: no_child", config.ErrNetworkEnforcementUnavailableSentinel)
}

// Criterion 8: a restricted create whose helper never reaches
// policy_active is a 503 NETWORK_ENFORCEMENT_UNAVAILABLE over JSON, and a
// streamed create (200 committed after the precheck) ends with an error
// event carrying the same code; neither answers a shed.
func TestCreateFenceNeverActive(t *testing.T) {
	for _, accept := range []string{"application/json", "text/event-stream"} {
		t.Run(accept, func(t *testing.T) {
			n := 0
			be := vzFenceDownFake{newClientFakeBackend(), &n}
			_, router := clientTestServer(t, be, defaultTestPolicy())
			r := do(router, adminLeaf(), "POST", "/api/sheds", `{"name":"x","network":"isolated"}`, "Accept", accept)
			if n != 1 {
				t.Fatalf("prechecked %d times", n)
			}
			if accept == "application/json" {
				if r.code != http.StatusServiceUnavailable || r.errCode(t) != config.ErrNetworkEnforcementUnavailable {
					t.Fatalf("create = %d %s", r.code, r.body)
				}
				return
			}
			if r.code != http.StatusOK {
				t.Fatalf("streamed create = %d %s, want the stream's 200", r.code, r.body)
			}
			var errData string
			for _, block := range strings.Split(string(r.body), "\n\n") {
				if strings.HasPrefix(block, "event: complete") {
					t.Fatalf("the stream completed: %s", r.body)
				}
				if strings.HasPrefix(block, "event: error\n") {
					errData = strings.TrimPrefix(strings.SplitN(block, "\n", 2)[1], "data: ")
				}
			}
			var ev struct {
				Error config.APIErrorDetail `json:"error"`
			}
			if err := json.Unmarshal([]byte(errData), &ev); err != nil {
				t.Fatalf("no error event (%v): %s", err, r.body)
			}
			if ev.Error.Code != config.ErrNetworkEnforcementUnavailable {
				t.Errorf("error event %q, want %s", errData, config.ErrNetworkEnforcementUnavailable)
			}
		})
	}
}
