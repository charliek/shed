package main

import (
	"bytes"
	"encoding/json"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/charliek/shed/internal/config"
)

// Ruling B11 (plan 047 §3.5): `shed network rules`, `shed network show` and
// `shed list -vv` print, for a standalone server's answers, byte for byte
// what v0.15.0 printed. The testdata/standalone_*.golden.txt files were
// produced by running this test's renders against the v0.15.0 tag's code
// (git archive of the tag, this file copied in, UPDATE_GOLDEN=1), over the
// API's own standalone answers (internal/api/testdata, produced from the same
// tag); the test holds today's code to them. The linked_*.golden.txt files
// are the same renders of a linked server's answers (internal/api).

func cliGolden(t *testing.T, name string, got []byte) {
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
		t.Errorf("%s differs from its golden:\n got:\n%s\nwant:\n%s", name, got, want)
	}
}

func apiGolden(t *testing.T, name string) []byte {
	t.Helper()
	b, err := os.ReadFile(filepath.Join("..", "..", "internal", "api", "testdata", name))
	if err != nil {
		t.Fatal(err)
	}
	return b
}

// utcLocal makes the renders' local times UTC for the test, so the goldens
// hold on any machine.
func utcLocal(t *testing.T) {
	t.Helper()
	was := time.Local
	time.Local = time.UTC
	t.Cleanup(func() { time.Local = was })
}

func decodeInto(t *testing.T, raw []byte, into any) {
	t.Helper()
	if err := json.Unmarshal(raw, into); err != nil {
		t.Fatal(err)
	}
}

func TestStandaloneNetworkRendersGolden(t *testing.T) {
	t.Run("network rules", func(t *testing.T) {
		utcLocal(t)
		raw := apiGolden(t, "standalone_network_rules.golden.json")
		var rules config.NetworkRulesResponse
		decodeInto(t, raw, &rules)
		var buf bytes.Buffer
		renderNetworkRules(&buf, &rules)
		cliGolden(t, "standalone_network_rules.golden.txt", buf.Bytes())
		// --json re-encodes the answer: the same bytes the server sent.
		back, err := json.Marshal(&rules)
		if err != nil {
			t.Fatal(err)
		}
		if string(back) != string(bytes.TrimSpace(raw)) {
			t.Errorf("--json re-encodes a standalone answer differently:\n%s", back)
		}
	})
	for _, name := range []string{"gated", "isolated", "missing"} {
		t.Run("network show "+name, func(t *testing.T) {
			utcLocal(t)
			var view config.ShedNetworkResponse
			decodeInto(t, apiGolden(t, "standalone_shed_network_"+name+".golden.json"), &view)
			var buf bytes.Buffer
			renderShedNetwork(&buf, &view)
			cliGolden(t, "standalone_shed_network_"+name+".golden.txt", buf.Bytes())
		})
	}
}

func TestStandaloneListDetailsGolden(t *testing.T) {
	created := time.Date(2026, 11, 11, 1, 2, 3, 0, time.UTC)
	sheds := func() []listedShed {
		return []listedShed{
			{server: "srv", shed: config.Shed{Name: "g", Status: config.StatusStopped, CreatedAt: created, NetworkProfile: "gated", NetworkRules: []string{"github", "old"}, NetworkRulesMissing: []string{"old"}}},
			{server: "srv", shed: config.Shed{Name: "o", Status: config.StatusStopped, CreatedAt: created, NetworkProfile: "open"}},
		}
	}
	t.Run("list -vv", func(t *testing.T) {
		var buf bytes.Buffer
		renderShedDetails(&buf, sheds(), false)
		cliGolden(t, "standalone_list_details.golden.txt", buf.Bytes())
	})
	t.Run("list --json", func(t *testing.T) {
		js, err := json.Marshal(shedListJSON(sheds()))
		if err != nil {
			t.Fatal(err)
		}
		cliGolden(t, "standalone_list_json.golden.txt", js)
	})
}

func TestLinkedNetworkRendersGolden(t *testing.T) {
	const rulesJSON = `{"rule_sets":[` +
		`{"name":"acme","built_in":false,"allow":[{"host":"acme.example.test"}],"origin":"organization"},` +
		`{"name":"github","built_in":true,"allow":[{"host":"github.com"}],"origin":"built_in"},` +
		`{"name":"ops","built_in":false,"allow":[{"host":"ops.example.test","ports":[8443]}],"origin":"operator"}],` +
		`"default_rules":["ops"],"audit":false,` +
		`"people":{"modes":["gated","isolated"],"default_mode":"gated","default_rule_sets":["acme"],"published_rule_sets_only":true},"revision":4}`
	const viewJSON = `{"name":"box","created_at":"2026-11-14T09:00:00Z","mode":"gated","rule_sets":[` +
		`{"name":"acme","built_in":false,"allow":[{"host":"docs.example.test","ports":[443],"paths":["/v1/*"]}],"origin":"organization"},` +
		`{"name":"ops","built_in":false,"allow":[{"host":"ops.example.test"}],"origin":"operator"}],` +
		`"gate":{"state":"loaded"},"outside_settings":true,"ca_missing":true}`
	created := time.Date(2026, 11, 11, 1, 2, 3, 0, time.UTC)

	rules := func(raw string) func(*bytes.Buffer, *testing.T) {
		return func(buf *bytes.Buffer, t *testing.T) {
			var r config.NetworkRulesResponse
			decodeInto(t, []byte(raw), &r)
			renderNetworkRules(buf, &r)
		}
	}
	view := func(raw string) func(*bytes.Buffer, *testing.T) {
		return func(buf *bytes.Buffer, t *testing.T) {
			var v config.ShedNetworkResponse
			decodeInto(t, []byte(raw), &v)
			renderShedNetwork(buf, &v)
		}
	}
	list := func(sh config.Shed) func(*bytes.Buffer, *testing.T) {
		return func(buf *bytes.Buffer, _ *testing.T) {
			sh.Name, sh.Status, sh.CreatedAt = "g", config.StatusStopped, created
			renderShedDetails(buf, []listedShed{{server: "srv", shed: sh}}, false)
		}
	}
	for _, tt := range []struct {
		name, golden string
		render       func(*bytes.Buffer, *testing.T)
	}{
		{"rules with the people's settings", "linked_network_rules.golden.txt", rules(rulesJSON)},
		{"published rules, none yet: no People block", "linked_network_rules_none.golden.txt",
			rules(`{"rule_sets":[{"name":"github","built_in":true,"allow":[{"host":"github.com"}],"origin":"built_in"}],"default_rules":[],"audit":false,"people":null,"revision":0}`)},
		{"a gated shed: origins, outside the settings, no CA", "linked_shed_network.golden.txt", view(viewJSON)},
		{"an open shed outside the settings, its fence waiting for the rules", "linked_shed_network_open.golden.txt",
			view(`{"name":"box","created_at":"2026-11-14T09:00:00Z","mode":"open","fence":{"state":"closed","reason":"rules_not_applied"},"outside_settings":true}`)},
		{"list -vv: a gated shed, both lists, outside the settings", "linked_list_details.golden.txt",
			list(config.Shed{NetworkProfile: "gated", NetworkRules: []string{"github"}, NetworkRulesOrganization: []string{"acme", "old"},
				NetworkRulesMissing: []string{"old"}, NetworkOutsideSettings: true})},
		{"list -vv: open, isolated and none sheds outside the settings warn too", "linked_list_details_other_modes.golden.txt",
			func(buf *bytes.Buffer, _ *testing.T) {
				var sheds []listedShed
				for _, mode := range []string{"open", "isolated", "none"} {
					sheds = append(sheds, listedShed{server: "srv", shed: config.Shed{Name: mode, Status: config.StatusStopped, CreatedAt: created, NetworkProfile: mode, NetworkOutsideSettings: true}})
				}
				sheds = append(sheds, listedShed{server: "srv", shed: config.Shed{Name: "inside", Status: config.StatusStopped, CreatedAt: created, NetworkProfile: "open"}})
				renderShedDetails(buf, sheds, false)
			}},
	} {
		t.Run(tt.name, func(t *testing.T) {
			utcLocal(t)
			var buf bytes.Buffer
			tt.render(&buf, t)
			cliGolden(t, tt.golden, buf.Bytes())
		})
	}
}
