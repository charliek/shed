package api

import (
	"bufio"
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/charliek/shed/internal/audit"
	"github.com/charliek/shed/internal/config"
	"github.com/charliek/shed/internal/gate"
)

// The network routes (plan 043 §3.6): the rule sets, a shed's network
// status, and the gate's log for the shed that holds the name now.

// gateFakeBackend is the users fake with a gate: alice's shed "box" is
// gated and running, and the gate's state for each shed is set by the test.
type gateFakeBackend struct {
	*userFakeBackend
	auditPath string
	states    map[string]config.ShedGateState
	// fences are the fence's state per shed (open when not set).
	fences map[string]config.ShedFenceState
}

func newGateFakeBackend(t *testing.T) *gateFakeBackend {
	be := &gateFakeBackend{
		userFakeBackend: newUserFakeBackend(),
		auditPath:       filepath.Join(t.TempDir(), "gate", "audit.jsonl"),
		states:          map[string]config.ShedGateState{},
		fences:          map[string]config.ShedFenceState{},
	}
	box := be.sheds["box"]
	box.NetworkProfile = config.NetworkProfileGated
	box.NetworkRules = []string{"github", "old", "staging"}
	box.NetworkRulesServer = []string{"staging"}
	box.IPAddress = "172.30.0.5"
	be.sheds["box"] = box
	be.states["box"] = config.ShedGateState{State: config.GateStateLoaded}
	return be
}

func (b *gateFakeBackend) SupportsNetworkProfile(p string) bool { return config.ValidNetworkProfile(p) }

func (b *gateFakeBackend) GateShedState(sh *config.Shed) (string, string, bool) {
	if sh.NetworkProfile != config.NetworkProfileGated || sh.Status != config.StatusRunning {
		return "", "", false
	}
	st, ok := b.states[sh.Name]
	if !ok {
		return config.GateStateDown, "no state", true
	}
	return st.State, st.Reason, true
}

func (b *gateFakeBackend) GateAuditPath(*config.Shed) string { return b.auditPath }

func (b *gateFakeBackend) FenceShedState(sh *config.Shed) (string, string, bool) {
	if sh.Status != config.StatusRunning || config.EffectiveNetworkProfile(sh.NetworkProfile) == config.NetworkProfileOpen {
		return "", "", false
	}
	if st, ok := b.fences[sh.Name]; ok {
		return st.State, st.Reason, true
	}
	return config.FenceStateOpen, "", true
}

// setShed replaces a shed of the fake (a new incarnation when CreatedAt
// changes).
func (b *gateFakeBackend) setShed(s config.Shed) {
	b.mu.Lock()
	defer b.mu.Unlock()
	b.sheds[s.Name] = s
}

func (b *gateFakeBackend) dropShed(name string) {
	b.mu.Lock()
	defer b.mu.Unlock()
	delete(b.sheds, name)
}

// networkTestServer is the users server over be, with an operator set
// "staging", one ("github") replacing the built-in of its name, a default,
// and audit as given.
func networkTestServer(t *testing.T, be *gateFakeBackend, auditOn bool) (*Server, http.Handler) {
	t.Helper()
	s, h := usersTestServer(t, be)
	s.cfg.Network = &config.NetworkConfig{
		DefaultRules: []string{"staging", "github"},
		RuleSets: map[string]config.RuleSetConfig{
			"staging": {Allow: []config.RuleEntryConfig{
				{Host: "api.staging.example.test"},
				{Host: "db.staging.example.test", Ports: []int{5432}},
			}},
			"github": {Allow: []config.RuleEntryConfig{{Host: "github.com"}}},
		},
		Gate: &config.GateConfig{Audit: auditOn},
	}
	return s, h
}

// gateLine is an audit line as the gate writes it for the shed incarnation
// (name, created).
func gateLine(name string, created time.Time, verdict, reason, host string, port int) gate.Record {
	return gate.Record{
		Event: gate.EventDecision, Shed: name, ShedCreatedAt: created.UTC().Format(time.RFC3339Nano),
		Source: "172.30.0.5", Protocol: gate.ProtoTLS, Verdict: verdict, Reason: reason, Host: host, Port: port,
	}
}

// writeGateLog appends recs to the gate's audit log at path, rotating at
// maxBytes (0: the gate's default).
func writeGateLog(t *testing.T, path string, maxBytes int64, recs ...gate.Record) {
	t.Helper()
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		t.Fatal(err)
	}
	l, err := gate.OpenAuditLog(path, maxBytes, 0)
	if err != nil {
		t.Fatal(err)
	}
	defer l.Close()
	for _, r := range recs {
		if err := l.Record(r); err != nil {
			t.Fatal(err)
		}
	}
}

func decodeLog(t *testing.T, r apiResp) config.NetworkLogResponse {
	t.Helper()
	if r.code != http.StatusOK {
		t.Fatalf("log = %d %s", r.code, r.body)
	}
	var resp config.NetworkLogResponse
	if err := json.Unmarshal(r.body, &resp); err != nil {
		t.Fatal(err)
	}
	return resp
}

func hosts(lines []config.NetworkLogLine) []string {
	out := make([]string, 0, len(lines))
	for _, l := range lines {
		out = append(out, l.Host)
	}
	return out
}

func TestNetworkRulesRoute(t *testing.T) {
	be := newGateFakeBackend(t)
	_, h := networkTestServer(t, be, true)
	r := doAs(h, bobFP, "GET", "/api/network/rules", "")
	if r.code != http.StatusOK {
		t.Fatalf("%d %s", r.code, r.body)
	}
	var resp config.NetworkRulesResponse
	if err := json.Unmarshal(r.body, &resp); err != nil {
		t.Fatal(err)
	}
	var names []string
	for _, set := range resp.RuleSets {
		names = append(names, set.Name)
		switch set.Name {
		case "github":
			if set.BuiltIn || !set.ReplacesBuiltIn || len(set.Allow) != 1 || set.Allow[0].Host != "github.com" {
				t.Errorf("github = %+v, want the server's, replacing the built-in", set)
			}
		case "staging":
			if set.BuiltIn || set.ReplacesBuiltIn || len(set.Allow) != 2 || !slices.Equal(set.Allow[1].Ports, []int{5432}) {
				t.Errorf("staging = %+v", set)
			}
		default:
			if !set.BuiltIn || set.ReplacesBuiltIn || len(set.Allow) == 0 {
				t.Errorf("%s = %+v, want a built-in", set.Name, set)
			}
		}
	}
	if !slices.Equal(names, []string{"containers", "github", "models", "packages", "staging"}) {
		t.Errorf("sets %v", names)
	}
	if !slices.Equal(resp.DefaultRules, []string{"github", "staging"}) || !resp.Audit {
		t.Errorf("default_rules %v audit %v", resp.DefaultRules, resp.Audit)
	}

	// A server with no network block: the built-ins, and empty lists, not
	// nulls.
	s2, h2 := usersTestServer(t, newGateFakeBackend(t))
	s2.cfg.Network = nil
	r = doAs(h2, aliceFP, "GET", "/api/network/rules", "")
	if r.code != http.StatusOK || !strings.Contains(string(r.body), `"default_rules":[]`) || !strings.Contains(string(r.body), `"audit":false`) {
		t.Errorf("no network block: %d %s", r.code, r.body)
	}
}

func TestShedNetworkRoute(t *testing.T) {
	t.Run("a gated shed: its sets, the missing one, audit and the gate", func(t *testing.T) {
		be := newGateFakeBackend(t)
		be.states["box"] = config.ShedGateState{State: config.GateStateRefused, Reason: "policy: bad entry"}
		_, h := networkTestServer(t, be, true)
		for _, fp := range []string{aliceFP, rootFP} {
			r := doAs(h, fp, "GET", "/api/sheds/box/network", "")
			if r.code != http.StatusOK {
				t.Fatalf("%d %s", r.code, r.body)
			}
			var resp config.ShedNetworkResponse
			if err := json.Unmarshal(r.body, &resp); err != nil {
				t.Fatal(err)
			}
			if resp.Name != "box" || !resp.CreatedAt.Equal(be.sheds["box"].CreatedAt) || resp.Mode != config.NetworkProfileGated {
				t.Errorf("identity and mode: %+v", resp)
			}
			if len(resp.RuleSets) != 2 || resp.RuleSets[0].Name != "github" || !resp.RuleSets[0].ReplacesBuiltIn || resp.RuleSets[1].Name != "staging" || resp.RuleSets[1].BuiltIn {
				t.Errorf("rule sets %+v", resp.RuleSets)
			}
			if !slices.Equal(resp.MissingRuleSets, []string{"old"}) || !resp.Audit || resp.PolicyError != "" {
				t.Errorf("missing %v audit %v error %q", resp.MissingRuleSets, resp.Audit, resp.PolicyError)
			}
			if resp.Gate == nil || resp.Gate.State != config.GateStateRefused || resp.Gate.Reason != "policy: bad entry" {
				t.Errorf("gate %+v", resp.Gate)
			}
		}
		if r := doAs(h, bobFP, "GET", "/api/sheds/box/network", ""); r.code != http.StatusNotFound || r.errCode(t) != config.ErrShedNotFound {
			t.Errorf("bob: %d %s", r.code, r.body)
		}
	})
	t.Run("an operator set removed that replaced a built-in gives nothing", func(t *testing.T) {
		be := newGateFakeBackend(t)
		box := be.sheds["box"]
		box.NetworkRulesServer = []string{"github", "staging"}
		be.setShed(box)
		s, h := networkTestServer(t, be, false)
		delete(s.cfg.Network.RuleSets, "github")
		var resp config.ShedNetworkResponse
		_ = json.Unmarshal(doAs(h, aliceFP, "GET", "/api/sheds/box/network", "").body, &resp)
		if !slices.Equal(resp.MissingRuleSets, []string{"github", "old"}) || len(resp.RuleSets) != 1 || resp.Audit {
			t.Errorf("%+v", resp)
		}
		// The record names them too (R7: shed list -vv).
		var rec config.Shed
		_ = json.Unmarshal(doAs(h, aliceFP, "GET", "/api/sheds/box", "").body, &rec)
		if !slices.Equal(rec.NetworkRulesMissing, []string{"github", "old"}) {
			t.Errorf("record's network_rules_missing %v", rec.NetworkRulesMissing)
		}
	})
	t.Run("organization names with no published set give nothing and are reported missing", func(t *testing.T) {
		be := newGateFakeBackend(t)
		box := be.sheds["box"]
		// Stored as the organization's only: the operator's staging and
		// the built-in github of the same names are not theirs.
		box.NetworkRules, box.NetworkRulesServer = nil, nil
		box.NetworkRulesOrganization = []string{"github", "staging"}
		box.UserOrigin = "directory"
		be.setShed(box)
		_, h := networkTestServer(t, be, false)
		r := doAs(h, aliceFP, "GET", "/api/sheds/box", "")
		var rec config.Shed
		if err := json.Unmarshal(r.body, &rec); err != nil {
			t.Fatal(err)
		}
		if !slices.Equal(rec.NetworkRulesOrganization, []string{"github", "staging"}) || !slices.Equal(rec.NetworkRulesMissing, []string{"github", "staging"}) {
			t.Errorf("record's organization names %v, missing %v", rec.NetworkRulesOrganization, rec.NetworkRulesMissing)
		}
		if strings.Contains(string(r.body), "origin") {
			t.Errorf("the record carries the user's origin: %s", r.body)
		}
		var resp config.ShedNetworkResponse
		_ = json.Unmarshal(doAs(h, aliceFP, "GET", "/api/sheds/box/network", "").body, &resp)
		if len(resp.RuleSets) != 0 || !slices.Equal(resp.MissingRuleSets, []string{"github", "staging"}) {
			t.Errorf("network view: sets %+v missing %v", resp.RuleSets, resp.MissingRuleSets)
		}
	})
	t.Run("a gate that holds nothing, a stopped shed, an open shed", func(t *testing.T) {
		be := newGateFakeBackend(t)
		delete(be.states, "box")
		_, h := networkTestServer(t, be, false)
		var resp config.ShedNetworkResponse
		_ = json.Unmarshal(doAs(h, aliceFP, "GET", "/api/sheds/box/network", "").body, &resp)
		if resp.Gate == nil || resp.Gate.State != config.GateStateDown {
			t.Errorf("down: %+v", resp.Gate)
		}
		box := be.sheds["box"]
		box.Status = config.StatusStopped
		be.setShed(box)
		r := doAs(h, aliceFP, "GET", "/api/sheds/box/network", "")
		if strings.Contains(string(r.body), `"gate"`) {
			t.Errorf("a stopped shed has no gate state: %s", r.body)
		}
		be.setShed(config.Shed{Name: "box", User: "alice", Status: config.StatusRunning, CreatedAt: box.CreatedAt, NetworkProfile: config.NetworkProfileIsolated})
		r = doAs(h, aliceFP, "GET", "/api/sheds/box/network", "")
		want := `{"name":"box","created_at":"2026-11-14T09:00:00Z","mode":"isolated","fence":{"state":"open"}}`
		if r.code != http.StatusOK || strings.TrimSpace(string(r.body)) != want {
			t.Errorf("isolated = %d %s, want the mode and the fence alone %s", r.code, r.body, want)
		}
		// A shed from before network profiles is open.
		be.setShed(config.Shed{Name: "box", User: "alice", Status: config.StatusRunning, CreatedAt: box.CreatedAt})
		if r := doAs(h, aliceFP, "GET", "/api/sheds/box/network", ""); !strings.Contains(string(r.body), `"mode":"open"`) {
			t.Errorf("legacy = %s", r.body)
		}
	})
	t.Run("a backend with no gate carries the mode and rules alone", func(t *testing.T) {
		be := newUserFakeBackend()
		box := be.sheds["box"]
		box.NetworkProfile, box.NetworkRules = config.NetworkProfileGated, []string{"github"}
		be.sheds["box"] = box
		_, h := usersTestServer(t, be)
		r := doAs(h, aliceFP, "GET", "/api/sheds/box/network", "")
		if r.code != http.StatusOK || strings.Contains(string(r.body), `"gate"`) || !strings.Contains(string(r.body), `"name":"github"`) {
			t.Errorf("%d %s", r.code, r.body)
		}
		if r := doAs(h, aliceFP, "GET", "/api/sheds/box/network/log", ""); r.code != http.StatusOK || strings.TrimSpace(string(r.body)) != `{"name":"box","created_at":"2026-11-14T09:00:00Z","lines":[],"truncated":false}` {
			t.Errorf("log %d %s", r.code, r.body)
		}
	})
	t.Run("too many entries is a policy error", func(t *testing.T) {
		be := newGateFakeBackend(t)
		s, h := networkTestServer(t, be, false)
		var many []config.RuleEntryConfig
		for i := range config.MaxResolvedRuleEntries + 1 {
			many = append(many, config.RuleEntryConfig{Host: fmt.Sprintf("h%d.example.test", i)})
		}
		s.cfg.Network.RuleSets["staging"] = config.RuleSetConfig{Allow: many}
		var resp config.ShedNetworkResponse
		_ = json.Unmarshal(doAs(h, aliceFP, "GET", "/api/sheds/box/network", "").body, &resp)
		if !strings.Contains(resp.PolicyError, "entries") {
			t.Errorf("policy error %q", resp.PolicyError)
		}
	})
}

// TestNetworkLogIncarnation: plan 043 R17. A name is reusable: the log route
// returns the lines of the shed that holds the name now, by its created_at,
// never an earlier shed's of the same name, nor another shed's.
func TestNetworkLogIncarnation(t *testing.T) {
	be := newGateFakeBackend(t)
	_, h := networkTestServer(t, be, false)
	now := be.sheds["box"].CreatedAt
	earlier := now.Add(-48 * time.Hour)
	writeGateLog(t, be.auditPath, 0,
		gateLine("box", earlier, "allow", "in_rules", "old-owner-1.example.test", 443),
		gateLine("box", now, "allow", "in_rules", "mine-1.example.test", 443),
		gateLine("boxx", now, "deny", "not_in_rules", "other-shed.example.test", 443),
		gateLine("box", earlier, "deny", "not_in_rules", "old-owner-2.example.test", 443),
		gate.Record{Event: gate.EventDecision, Source: "172.30.0.9", Protocol: gate.ProtoTCP, Verdict: "deny", Reason: "unknown_source"},
		gateLine("box", now.Add(time.Nanosecond), "deny", "not_in_rules", "next-ns.example.test", 443),
		gateLine("box", now, "deny", "not_in_rules", "mine-2.example.test", 443),
	)
	resp := decodeLog(t, doAs(h, aliceFP, "GET", "/api/sheds/box/network/log", ""))
	if got := hosts(resp.Lines); !slices.Equal(got, []string{"mine-2.example.test", "mine-1.example.test"}) || resp.Truncated {
		t.Fatalf("alice's box: %v (truncated %v)", got, resp.Truncated)
	}
	if resp.Lines[0].TS.IsZero() || resp.Lines[0].Verdict != "deny" || resp.Lines[0].Protocol != "tls" || resp.Lines[0].Port != 443 {
		t.Errorf("line shape: %+v", resp.Lines[0])
	}
	// The response names the incarnation it was read for; a line names no
	// shed, and carries not the log's seq (which counts every shed's).
	if resp.Name != "box" || !resp.CreatedAt.Equal(now) {
		t.Errorf("incarnation %q %v", resp.Name, resp.CreatedAt)
	}
	if body := string(doAs(h, aliceFP, "GET", "/api/sheds/box/network/log", "").body); strings.Contains(body, `"shed`) || strings.Contains(body, `"seq"`) {
		t.Errorf("a line names its shed or the log's seq: %s", body)
	}
	// Asked for this incarnation by its created_at: answered; for another:
	// 404 SHED_NOT_FOUND, the log and the status alike.
	for _, route := range []string{"/network/log", "/network"} {
		if r := doAs(h, aliceFP, "GET", "/api/sheds/box"+route+"?created_at="+sinceParam(now), ""); r.code != http.StatusOK {
			t.Errorf("%s this incarnation: %d %s", route, r.code, r.body)
		}
		r := doAs(h, aliceFP, "GET", "/api/sheds/box"+route+"?created_at="+sinceParam(earlier), "")
		if r.code != http.StatusNotFound || r.errCode(t) != config.ErrShedNotFound {
			t.Errorf("%s another incarnation: %d %s", route, r.code, r.body)
		}
		if r := doAs(h, aliceFP, "GET", "/api/sheds/box"+route+"?created_at=yesterday", ""); r.code != http.StatusBadRequest {
			t.Errorf("%s bad created_at: %d %s", route, r.code, r.body)
		}
		// Given as the zero time, or empty, it names no shed: a mismatch
		// (an explicit value is never read as "not given").
		for _, zero := range []string{"0001-01-01T00:00:00Z", ""} {
			r := doAs(h, aliceFP, "GET", "/api/sheds/box"+route+"?created_at="+zero, "")
			if (zero == "" && r.code != http.StatusBadRequest) || (zero != "" && (r.code != http.StatusNotFound || r.errCode(t) != config.ErrShedNotFound)) {
				t.Errorf("%s created_at=%q: %d %s", route, zero, r.code, r.body)
			}
		}
	}

	// The name taken again (alice deletes box; a new box is made): the
	// old lines stay the old shed's.
	box := be.sheds["box"]
	box.CreatedAt = now.Add(time.Hour)
	be.setShed(box)
	if resp := decodeLog(t, doAs(h, aliceFP, "GET", "/api/sheds/box/network/log", "")); len(resp.Lines) != 0 {
		t.Errorf("the new box reads an earlier box's lines: %v", hosts(resp.Lines))
	}
	// And the earlier shed's lines are the earlier shed's.
	box.CreatedAt = earlier
	be.setShed(box)
	if got := hosts(decodeLog(t, doAs(h, aliceFP, "GET", "/api/sheds/box/network/log", "")).Lines); !slices.Equal(got, []string{"old-owner-2.example.test", "old-owner-1.example.test"}) {
		t.Errorf("earlier incarnation: %v", got)
	}
	// Who may read it: as the record.
	if r := doAs(h, bobFP, "GET", "/api/sheds/box/network/log", ""); r.code != http.StatusNotFound {
		t.Errorf("bob: %d %s", r.code, r.body)
	}
	if r := doAs(h, rootFP, "GET", "/api/sheds/box/network/log", ""); r.code != http.StatusOK {
		t.Errorf("admin: %d %s", r.code, r.body)
	}
	if r := doAs(h, aliceFP, "GET", "/api/sheds/nosuch/network/log", ""); r.code != http.StatusNotFound {
		t.Errorf("unknown shed: %d", r.code)
	}
}

func TestNetworkLogQuery(t *testing.T) {
	be := newGateFakeBackend(t)
	_, h := networkTestServer(t, be, false)
	created := be.sheds["box"].CreatedAt
	var recs []gate.Record
	for i := range 6 {
		verdict, reason := "allow", "in_rules"
		switch i % 3 {
		case 1:
			verdict, reason = "deny", "not_in_rules"
		case 2:
			verdict, reason = "would_deny", "not_in_rules"
		}
		recs = append(recs, gateLine("box", created, verdict, reason, fmt.Sprintf("h%d.example.test", i), 443))
	}
	// A close line repeats its decision's verdict and is never a refusal.
	cl := gateLine("box", created, "would_deny", "closed", "h5.example.test", 443)
	cl.Event = gate.EventClose
	recs = append(recs, cl)
	writeGateLog(t, be.auditPath, 0, recs...)
	get := func(q string) config.NetworkLogResponse {
		return decodeLog(t, doAs(h, aliceFP, "GET", "/api/sheds/box/network/log"+q, ""))
	}

	if got := hosts(get("").Lines); len(got) != 7 || got[0] != "h5.example.test" || got[6] != "h0.example.test" {
		t.Errorf("every line, newest first: %v", got)
	}
	if got := hosts(get("?limit=2").Lines); !slices.Equal(got, []string{"h5.example.test", "h5.example.test"}) {
		t.Errorf("limit 2: %v", got)
	}
	for _, q := range []string{"?verdict=deny,would_deny", "?verdict=deny&verdict=would_deny", "?verdict=would_deny,deny,deny"} {
		if got := hosts(get(q).Lines); !slices.Equal(got, []string{"h5.example.test", "h4.example.test", "h2.example.test", "h1.example.test"}) {
			t.Errorf("%s: %v", q, got)
		}
	}
	if got := hosts(get("?verdict=deny&limit=1").Lines); !slices.Equal(got, []string{"h4.example.test"}) {
		t.Errorf("deny limit 1: %v", got)
	}
	for _, q := range []string{"?limit=0", "?limit=-1", "?limit=x", "?verdict=refused", "?verdict=", "?since=yesterday", "?follow=maybe"} {
		r := doAs(h, aliceFP, "GET", "/api/sheds/box/network/log"+q, "")
		if r.code != http.StatusBadRequest || r.errCode(t) != config.ErrInvalidRequest {
			t.Errorf("%s = %d %s, want 400", q, r.code, r.body)
		}
	}
	// since: lines at or after it.
	future := sinceParam(time.Now().Add(time.Hour))
	if got := get("?since=" + future).Lines; len(got) != 0 {
		t.Errorf("since the future: %v", hosts(got))
	}
	if got := get("?since=" + sinceParam(time.Now().Add(-time.Hour))).Lines; len(got) != 7 {
		t.Errorf("since an hour ago: %d lines", len(got))
	}
}

func sinceParam(t time.Time) string { return url.QueryEscape(t.UTC().Format(time.RFC3339Nano)) }

// TestNetworkLogLimitBound: a limit above the maximum is taken as it.
func TestNetworkLogLimitBound(t *testing.T) {
	be := newGateFakeBackend(t)
	_, h := networkTestServer(t, be, false)
	created := be.sheds["box"].CreatedAt
	recs := make([]gate.Record, 0, config.NetworkLogMaxLimit+5)
	for i := range config.NetworkLogMaxLimit + 5 {
		recs = append(recs, gateLine("box", created, "deny", "not_in_rules", fmt.Sprintf("h%d.example.test", i), 443))
	}
	writeGateLog(t, be.auditPath, 0, recs...)
	resp := decodeLog(t, doAs(h, aliceFP, "GET", "/api/sheds/box/network/log?limit=5000", ""))
	if len(resp.Lines) != config.NetworkLogMaxLimit || resp.Lines[0].Host != fmt.Sprintf("h%d.example.test", config.NetworkLogMaxLimit+4) || resp.Truncated {
		t.Errorf("%d lines, first %q, truncated %v", len(resp.Lines), resp.Lines[0].Host, resp.Truncated)
	}
	if n := len(decodeLog(t, doAs(h, aliceFP, "GET", "/api/sheds/box/network/log", "")).Lines); n != config.NetworkLogDefaultLimit {
		t.Errorf("default limit: %d lines", n)
	}
}

// TestNetworkLogFiles: the log is read across the gate's rotated files, a
// missing log is empty, a read stopped by its bound says so, and an
// unreadable log is a 500.
func TestNetworkLogFiles(t *testing.T) {
	be := newGateFakeBackend(t)
	s, h := networkTestServer(t, be, false)
	if resp := decodeLog(t, doAs(h, aliceFP, "GET", "/api/sheds/box/network/log", "")); len(resp.Lines) != 0 || resp.Truncated {
		t.Errorf("no log: %+v", resp)
	}
	created := be.sheds["box"].CreatedAt
	var recs []gate.Record
	for i := range 40 {
		recs = append(recs, gateLine("box", created, "deny", "not_in_rules", fmt.Sprintf("h%02d.example.test", i), 443))
	}
	// About 300 bytes a line: rotated every few lines, three old files
	// kept, so the oldest lines are gone.
	writeGateLog(t, be.auditPath, 1200, recs...)
	if _, err := os.Stat(be.auditPath + ".3"); err != nil {
		t.Fatalf("the log did not rotate: %v", err)
	}
	resp := decodeLog(t, doAs(h, aliceFP, "GET", "/api/sheds/box/network/log?limit=1000", ""))
	got := hosts(resp.Lines)
	if len(got) < 8 || got[0] != "h39.example.test" || resp.Truncated {
		t.Fatalf("across rotation: %v (truncated %v)", got, resp.Truncated)
	}
	for i := 1; i < len(got); i++ {
		if want := fmt.Sprintf("h%02d.example.test", 39-i); got[i] != want {
			t.Fatalf("not newest first without gaps: %v", got)
		}
	}

	// A read bound smaller than the log stops early and says so.
	s.networkLogBudget = audit.Budget{Lines: 3, Bytes: 1}
	resp = decodeLog(t, doAs(h, aliceFP, "GET", "/api/sheds/box/network/log?limit=1000", ""))
	if len(resp.Lines) != 3 || !resp.Truncated {
		t.Errorf("bounded read: %d lines, truncated %v", len(resp.Lines), resp.Truncated)
	}
	// Found enough within the bound: not truncated.
	if resp := decodeLog(t, doAs(h, aliceFP, "GET", "/api/sheds/box/network/log?limit=2", "")); resp.Truncated {
		t.Errorf("limit reached within the bound is not truncated")
	}
	s.networkLogBudget = audit.Budget{}

	if os.Geteuid() != 0 {
		if err := os.Chmod(be.auditPath, 0); err != nil {
			t.Fatal(err)
		}
		r := doAs(h, aliceFP, "GET", "/api/sheds/box/network/log", "")
		if r.code != http.StatusInternalServerError || strings.Contains(string(r.body), be.auditPath) {
			t.Errorf("unreadable log = %d %s", r.code, r.body)
		}
	}
}

// TestNetworkLogFollow: a follow sends the backlog oldest first, then new
// lines of the incarnation as they are written, and ends when the name
// names another incarnation.
func TestNetworkLogFollow(t *testing.T) {
	be := newGateFakeBackend(t)
	s, h := networkTestServer(t, be, false)
	s.networkLogPoll = 10 * time.Millisecond
	created := be.sheds["box"].CreatedAt
	writeGateLog(t, be.auditPath, 0,
		gateLine("box", created, "deny", "not_in_rules", "a.example.test", 443),
		gateLine("box", created, "allow", "in_rules", "b.example.test", 443),
		gateLine("box", created, "deny", "not_in_rules", "c.example.test", 443),
	)
	// As alice: her certificate on every request the server receives.
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		h.ServeHTTP(w, withClientCert(r, testClientCert(aliceFP, "control", time.Hour)))
	}))
	defer srv.Close()
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	req, _ := http.NewRequestWithContext(ctx, http.MethodGet, srv.URL+"/api/sheds/box/network/log?follow=1&verdict=deny&limit=1", nil)
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK || resp.Header.Get("Content-Type") != "application/x-ndjson" {
		t.Fatalf("follow = %d %s", resp.StatusCode, resp.Header.Get("Content-Type"))
	}
	sc := bufio.NewScanner(resp.Body)
	next := func() string {
		t.Helper()
		for sc.Scan() {
			if strings.TrimSpace(sc.Text()) == "" {
				continue
			}
			var l config.NetworkLogLine
			if err := json.Unmarshal(sc.Bytes(), &l); err != nil {
				t.Fatalf("line %q: %v", sc.Text(), err)
			}
			return l.Host
		}
		return ""
	}
	if got := next(); got != "c.example.test" {
		t.Fatalf("backlog: %q", got)
	}
	writeGateLog(t, be.auditPath, 0,
		gateLine("box", created, "allow", "in_rules", "d.example.test", 443),
		gateLine("box", created.Add(-time.Hour), "deny", "not_in_rules", "earlier.example.test", 443),
		gateLine("box", created, "deny", "not_in_rules", "e.example.test", 443),
		gateLine("box", created, "deny", "not_in_rules", "f.example.test", 443),
	)
	if a, b := next(), next(); a != "e.example.test" || b != "f.example.test" {
		t.Fatalf("followed: %q %q", a, b)
	}
	// The name taken by another shed: the stream ends.
	box := be.sheds["box"]
	box.CreatedAt = created.Add(time.Hour)
	be.setShed(box)
	if got := next(); got != "" {
		t.Errorf("after the name was taken again: %q", got)
	}
	if ctx.Err() != nil {
		t.Error("the stream did not end")
	}

	// A shed that is not gated has no log: the stream ends at once.
	be.setShed(config.Shed{Name: "open1", User: "alice", Status: config.StatusRunning, CreatedAt: created, NetworkProfile: config.NetworkProfileOpen})
	r := doAs(h, aliceFP, "GET", "/api/sheds/open1/network/log?follow=true", "")
	if r.code != http.StatusOK || len(strings.TrimSpace(string(r.body))) != 0 {
		t.Errorf("open shed follow = %d %q", r.code, r.body)
	}
	be.dropShed("open1")
}

// TestNetworkLogServiceClient: a service client reads its own shed's
// network status and log, and not the server's rule sets.
func TestNetworkLogServiceClient(t *testing.T) {
	created := time.Date(2026, 11, 20, 9, 0, 0, 0, time.UTC)
	be := newClientFakeBackend(
		config.Shed{Name: "ci-bot-x", Owner: testClientName, Status: config.StatusRunning, CreatedAt: created, NetworkProfile: config.NetworkProfileGated, NetworkRules: []string{"github"}},
		config.Shed{Name: "admins", Status: config.StatusRunning, CreatedAt: created},
	)
	_, h := clientTestServer(t, gatedFake{be}, defaultTestPolicy())
	r := do(h, serviceLeaf(testClientName), "GET", "/api/sheds/ci-bot-x/network", "")
	if r.code != http.StatusOK || !strings.Contains(string(r.body), `"mode":"gated"`) {
		t.Errorf("own shed: %d %s", r.code, r.body)
	}
	if r := do(h, serviceLeaf(testClientName), "GET", "/api/sheds/ci-bot-x/network/log", ""); r.code != http.StatusOK {
		t.Errorf("own log: %d %s", r.code, r.body)
	}
	for _, p := range []string{"/api/sheds/admins/network", "/api/sheds/admins/network/log"} {
		if r := do(h, serviceLeaf(testClientName), "GET", p, ""); r.code != http.StatusNotFound {
			t.Errorf("%s: %d %s", p, r.code, r.body)
		}
	}
	if r := do(h, serviceLeaf(testClientName), "GET", "/api/network/rules", ""); r.code != http.StatusForbidden {
		t.Errorf("rules: %d", r.code)
	}
}

// The route reports the fence beside the gate: a gated shed whose TAP is
// held down shows the fence closed with the reason, while the gate may
// still hold its policy; an open shed has no fence; a stored mode the
// server does not know is reported as it is, with the policy error saying
// it is fenced as none.
func TestShedNetworkReportsTheFence(t *testing.T) {
	be := newGateFakeBackend(t)
	_, h := networkTestServer(t, be, false)
	get := func(name string) config.ShedNetworkResponse {
		t.Helper()
		r := doAs(h, aliceFP, http.MethodGet, "/api/sheds/"+name+"/network", "")
		if r.code != http.StatusOK {
			t.Fatalf("%d %s", r.code, r.body)
		}
		var resp config.ShedNetworkResponse
		if err := json.Unmarshal(r.body, &resp); err != nil {
			t.Fatal(err)
		}
		return resp
	}
	if got := get("box"); got.Fence == nil || got.Fence.State != config.FenceStateOpen || got.Gate == nil || got.Gate.State != config.GateStateLoaded {
		t.Fatalf("box = %+v %+v, want the fence open and the gate loaded", got.Fence, got.Gate)
	}
	be.fences["box"] = config.ShedFenceState{State: config.FenceStateClosed, Reason: config.FenceReasonRulesHeld}
	got := get("box")
	if got.Fence == nil || got.Fence.State != config.FenceStateClosed || got.Fence.Reason != config.FenceReasonRulesHeld || got.Gate.State != config.GateStateLoaded {
		t.Errorf("box with its TAP down = %+v (gate %+v)", got.Fence, got.Gate)
	}
	// A reason that is not a code (a detail naming another shed, a pid or
	// a server) is never sent: the caller may be a service client.
	be.fences["box"] = config.ShedFenceState{State: config.FenceStateClosed, Reason: "the tables are held by shed-server pid 4242 (server \"lab-other\"); shed other-box could not be read"}
	if r := doAs(h, aliceFP, http.MethodGet, "/api/sheds/box/network", ""); strings.Contains(string(r.body), "4242") || strings.Contains(string(r.body), "other-box") || !strings.Contains(string(r.body), `"fence":{"state":"closed"}`) {
		t.Errorf("a detail reached the response: %s", r.body)
	}
	box := be.sheds["box"]
	odd := box
	odd.Name, odd.NetworkProfile = "odd", "gated-ish"
	be.setShed(odd)
	got = get("odd")
	if got.Mode != "gated-ish" || !strings.Contains(got.PolicyError, "fenced as none") || got.Gate != nil {
		t.Errorf("odd = %+v", got)
	}
	plain := box
	plain.Name, plain.NetworkProfile = "plain", config.NetworkProfileOpen
	be.setShed(plain)
	if got := get("plain"); got.Fence != nil || got.Gate != nil {
		t.Errorf("an open shed has a fence or gate: %+v", got)
	}
}

// A shed whose forwarding the server can show neither verified nor stopped
// (plan 044 P2: status error, reason "network enforcement unverified") has
// its network route answer 503 NETWORK_ENFORCEMENT_UNAVAILABLE, never a
// closed fence; an error of another reason is answered as before.
func TestShedNetworkUnverifiedIs503(t *testing.T) {
	be := newGateFakeBackend(t)
	_, h := networkTestServer(t, be, false)
	box := be.sheds["box"]
	box.Status, box.StatusReason = config.StatusError, config.StatusReasonNetworkUnverified
	be.setShed(box)
	r := doAs(h, aliceFP, http.MethodGet, "/api/sheds/box/network", "")
	if r.code != http.StatusServiceUnavailable || r.errCode(t) != config.ErrNetworkEnforcementUnavailable {
		t.Fatalf("unverified = %d %s, want 503 NETWORK_ENFORCEMENT_UNAVAILABLE", r.code, r.body)
	}
	if strings.Contains(string(r.body), `"fence"`) {
		t.Errorf("a fence was reported: %s", r.body)
	}
	// The record carries the status and its reason.
	var rec config.Shed
	_ = json.Unmarshal(doAs(h, aliceFP, http.MethodGet, "/api/sheds/box", "").body, &rec)
	if rec.Status != config.StatusError || rec.StatusReason != config.StatusReasonNetworkUnverified {
		t.Errorf("record = %s (%s)", rec.Status, rec.StatusReason)
	}
	box.StatusReason = config.StatusReasonCreateFailed
	be.setShed(box)
	if r := doAs(h, aliceFP, http.MethodGet, "/api/sheds/box/network", ""); r.code != http.StatusOK {
		t.Errorf("another error = %d %s", r.code, r.body)
	}
}
