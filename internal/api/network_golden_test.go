package api

import (
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/charliek/shed/internal/config"
)

// Ruling B11 (plan 047 §3.5): on a server with no auth.directory the
// network routes answer byte for byte what v0.15.0 answered: every member
// plan 047 adds is omitted there, never sent empty or null. The files in
// testdata/standalone_*.golden.json were produced by running this test's
// requests against the v0.15.0 tag's code (git archive of the tag, this file
// and its helpers copied in, UPDATE_GOLDEN=1); the test holds today's code
// to them.

// goldenCheck compares got to testdata/name, writing it when UPDATE_GOLDEN
// is set.
func goldenCheck(t *testing.T, name string, got []byte) {
	t.Helper()
	path := filepath.Join("testdata", name)
	if os.Getenv("UPDATE_GOLDEN") == "1" {
		if err := os.WriteFile(path, got, 0o644); err != nil {
			t.Fatal(err)
		}
		return
	}
	want, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	if string(got) != string(want) {
		t.Errorf("%s differs from its golden:\n got: %s\nwant: %s", name, got, want)
	}
}

func TestStandaloneNetworkRoutesGolden(t *testing.T) {
	// Each case builds its own backend and server.
	type setup func(be *gateFakeBackend)
	gated := func(be *gateFakeBackend) {
		be.states["box"] = config.ShedGateState{State: config.GateStateRefused, Reason: "policy: bad entry"}
		be.fences["box"] = config.ShedFenceState{State: config.FenceStateClosed, Reason: config.FenceReasonFenceUnverified}
	}
	isolated := func(be *gateFakeBackend) {
		box := be.sheds["box"]
		box.NetworkProfile, box.NetworkRules, box.NetworkRulesServer = config.NetworkProfileIsolated, nil, nil
		be.setShed(box)
	}
	missing := func(be *gateFakeBackend) {
		box := be.sheds["box"]
		box.NetworkProfile, box.NetworkRules, box.NetworkRulesServer = config.NetworkProfileGated, []string{"gone"}, nil
		be.setShed(box)
	}
	for _, tt := range []struct {
		name, fp, path, golden string
		setup                  setup
	}{
		{"the rule sets", bobFP, "/api/network/rules", "standalone_network_rules.golden.json", gated},
		{"a gated shed, refused and fenced", aliceFP, "/api/sheds/box/network", "standalone_shed_network_gated.golden.json", gated},
		{"a shed that is not gated", aliceFP, "/api/sheds/box/network", "standalone_shed_network_isolated.golden.json", func(be *gateFakeBackend) { gated(be); isolated(be) }},
		{"a gated shed whose sets are all missing", aliceFP, "/api/sheds/box/network", "standalone_shed_network_missing.golden.json", func(be *gateFakeBackend) { gated(be); isolated(be); missing(be); delete(be.states, "box") }},
	} {
		t.Run(tt.name, func(t *testing.T) {
			be := newGateFakeBackend(t)
			tt.setup(be)
			_, h := networkTestServer(t, be, true)
			r := doAs(h, tt.fp, "GET", tt.path, "")
			if r.code != http.StatusOK {
				t.Fatalf("%s = %d %s", tt.path, r.code, r.body)
			}
			goldenCheck(t, tt.golden, r.body)
		})
	}

	t.Run("the record carries none of the new members", func(t *testing.T) {
		_, h := networkTestServer(t, newGateFakeBackend(t), true)
		r := doAs(h, aliceFP, "GET", "/api/sheds/box", "")
		if r.code != http.StatusOK {
			t.Fatalf("%d %s", r.code, r.body)
		}
		for _, k := range []string{"network_rules_organization", "network_outside_settings", "outside_settings", "ca_missing", `"origin"`, `"people"`, `"revision"`} {
			if containsKey(r.body, k) {
				t.Errorf("a standalone record carries %s: %s", k, r.body)
			}
		}
	})
}

func containsKey(b []byte, k string) bool { return strings.Contains(string(b), k) }
