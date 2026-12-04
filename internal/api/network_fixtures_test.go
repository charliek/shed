package api

import (
	"bytes"
	"encoding/json"
	"fmt"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"testing"
	"time"

	"github.com/charliek/shed/internal/config"
	"github.com/charliek/shed/internal/gate"
)

// The network routes' client fixtures (crates/fixtures/network/): what the
// handlers answer, recorded from them, so the desktop app's crates decode
// the server's own bytes (plan 043 §3.9). Recorded with
//
//	UPDATE_CLIENT_FIXTURES=1 go test ./internal/api/ -run TestNetworkClientFixtures
//
// Without it the test checks each committed file is what the handlers
// answer now. The built-in sets' contents are in rules.json and
// shed-gated.json: a change to them is recorded again with the command
// above.
const networkFixtureDir = "../../crates/fixtures/network"

// fixtureGateLog writes the gate's audit lines for the fixtures with fixed
// times and seqs (the format internal/audit writes: "ts", then "seq", then
// the gate's record).
func fixtureGateLog(t *testing.T, path string, recs []gate.Record, start time.Time) {
	t.Helper()
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		t.Fatal(err)
	}
	var buf bytes.Buffer
	for i, r := range recs {
		body, err := json.Marshal(r)
		if err != nil {
			t.Fatal(err)
		}
		ts := start.Add(time.Duration(i) * 7 * time.Second).UTC().Format(time.RFC3339Nano)
		fmt.Fprintf(&buf, `{"ts":%s,"seq":%d,%s`+"\n", strconv.Quote(ts), i+1, body[1:])
	}
	if err := os.WriteFile(path, buf.Bytes(), 0o600); err != nil {
		t.Fatal(err)
	}
}

func TestNetworkClientFixtures(t *testing.T) {
	be := newGateFakeBackend(t)
	box := be.sheds["box"]
	box.NetworkRules = []string{"models", "old", "staging"}
	box.NetworkRulesServer = []string{"staging"}
	be.setShed(box)
	be.setShed(config.Shed{Name: "plain", User: "alice", Status: config.StatusRunning, CreatedAt: box.CreatedAt, NetworkProfile: config.NetworkProfileOpen})
	s, h := usersTestServer(t, be)
	s.cfg.Network = &config.NetworkConfig{
		DefaultRules: []string{"github", "packages"},
		RuleSets: map[string]config.RuleSetConfig{
			"staging": {Allow: []config.RuleEntryConfig{
				{Host: "api.staging.example.test"},
				{Host: "*.cdn.example.test"},
				{Host: "db.staging.example.test", Ports: []int{5432}},
			}},
			"empty": {Allow: []config.RuleEntryConfig{}},
		},
	}
	get := func(fp, path string) []byte {
		t.Helper()
		r := doAs(h, fp, http.MethodGet, path, "")
		if r.code != http.StatusOK {
			t.Fatalf("%s: %d %s", path, r.code, r.body)
		}
		return r.body
	}

	files := map[string][]byte{}
	files["rules.json"] = get(aliceFP, "/api/network/rules")
	files["shed-gated.json"] = get(aliceFP, "/api/sheds/box/network")
	files["shed-open.json"] = get(aliceFP, "/api/sheds/plain/network")
	s.cfg.Network.Gate = &config.GateConfig{Audit: true}
	be.states["box"] = config.ShedGateState{State: config.GateStateRefused, Reason: "policy: the field \"paths\" needs TLS termination"}
	files["shed-gated-audit-refused.json"] = get(aliceFP, "/api/sheds/box/network")
	be.states["box"] = config.ShedGateState{State: config.GateStateDown, Reason: "the gate does not hold this server's current state"}
	files["shed-gated-down.json"] = get(aliceFP, "/api/sheds/box/network")
	s.cfg.Network.Gate = nil
	// The fence closed while the gate holds the policy: the shed's TAP is
	// held down (the server's rules are held).
	be.states["box"] = config.ShedGateState{State: config.GateStateLoaded}
	be.fences["box"] = config.ShedFenceState{State: config.FenceStateClosed, Reason: "the server's network rules are held (a shed's record cannot be read): no guarded shed's TAP comes up until every shed can be read"}
	files["shed-gated-fence-closed.json"] = get(aliceFP, "/api/sheds/box/network")
	delete(be.fences, "box")

	created := box.CreatedAt
	line := func(proto, verdict, reason, host string, port int) gate.Record {
		r := gateLine("box", created, verdict, reason, host, port)
		r.Protocol = proto
		return r
	}
	closed := line(gate.ProtoTLS, "allow", "closed", "github.com", 443)
	closed.Event, closed.Address = gate.EventClose, "140.82.112.3"
	up, down, ms := int64(812), int64(40210), int64(950)
	closed.BytesUp, closed.BytesDown, closed.DurationMS = &up, &down, &ms
	dns := line(gate.ProtoDNS, "deny", "not_in_rules", "telemetry.example.test", 53)
	dns.QType, dns.RCode = "A", "REFUSED"
	allowed := line(gate.ProtoTLS, "allow", "in_rules", "github.com", 443)
	allowed.Address = "140.82.112.3"
	tcp := line(gate.ProtoTCP, "deny", "not_resolved", "", 5432)
	tcp.Address = "203.0.113.9"
	// Under audit (after a restart with network.gate.audit on), a name
	// outside the rules is let through and recorded as would_deny.
	wouldDeny := line(gate.ProtoTLS, "would_deny", "not_in_rules", "cdn.other.example.test", 443)
	wouldDeny.Address = "198.51.100.20"
	fixtureGateLog(t, be.auditPath, []gate.Record{
		allowed,
		closed,
		line(gate.ProtoTLS, "deny", "not_in_rules", "evil.example.test", 443),
		dns,
		line(gate.ProtoHTTP, "deny", "not_in_rules", "evil.example.test", 80),
		tcp,
		line(gate.ProtoTLS, "deny", "no_server_name", "", 443),
		line(gate.ProtoTLS, "deny", "blocked_address", "metadata.example.test", 443),
		line(gate.ProtoTLS, "deny", "not_in_rules", "evil.example.test", 443),
		wouldDeny,
	}, time.Date(2026, 12, 3, 10, 0, 0, 0, time.UTC))
	files["log-refusals.json"] = get(aliceFP, "/api/sheds/box/network/log?verdict=deny,would_deny&limit=50")
	files["log-all.json"] = get(aliceFP, "/api/sheds/box/network/log?limit=3")
	files["log-empty.json"] = get(aliceFP, "/api/sheds/plain/network/log?verdict=deny,would_deny&limit=50")
	// Asked for by the incarnation it was shown for (created_at): the same
	// lines while it holds the name, and 404 SHED_NOT_FOUND once another
	// shed has it (the client then drops what it showed).
	at := "&created_at=" + url.QueryEscape(created.Format(time.RFC3339Nano))
	if string(get(aliceFP, "/api/sheds/box/network/log?verdict=deny,would_deny&limit=50"+at)) != string(files["log-refusals.json"]) {
		t.Error("created_at of the shed that holds the name changes the answer")
	}
	other := "&created_at=" + url.QueryEscape(created.Add(-time.Hour).Format(time.RFC3339Nano))
	r := doAs(h, aliceFP, http.MethodGet, "/api/sheds/box/network/log?verdict=deny,would_deny&limit=50"+other, "")
	if r.code != http.StatusNotFound {
		t.Fatalf("another incarnation: %d %s", r.code, r.body)
	}
	files["log-other-incarnation.json"] = r.body
	// A follow's line where lines may be missing (it fell behind what one
	// read reaches, or the log rotated past it): "gap" alone.
	files["follow-gap.json"] = []byte(config.NetworkLogGapLine)

	if os.Getenv("UPDATE_CLIENT_FIXTURES") == "1" {
		if err := os.MkdirAll(networkFixtureDir, 0o755); err != nil {
			t.Fatal(err)
		}
		for name, data := range files {
			var v any
			if err := json.Unmarshal(data, &v); err != nil {
				t.Fatal(err)
			}
			pretty, _ := json.MarshalIndent(v, "", "  ")
			if err := os.WriteFile(filepath.Join(networkFixtureDir, name), append(pretty, '\n'), 0o644); err != nil {
				t.Fatal(err)
			}
		}
		return
	}
	names := make([]string, 0, len(files))
	for name := range files {
		names = append(names, name)
	}
	sort.Strings(names)
	for _, name := range names {
		have, err := os.ReadFile(filepath.Join(networkFixtureDir, name))
		if err != nil {
			t.Errorf("read %s: %v (UPDATE_CLIENT_FIXTURES=1 go test ./internal/api/ -run TestNetworkClientFixtures writes it)", name, err)
			continue
		}
		if canonical(t, have) != canonical(t, files[name]) {
			t.Errorf("crates/fixtures/network/%s is not what the handler answers: run UPDATE_CLIENT_FIXTURES=1 go test ./internal/api/ -run TestNetworkClientFixtures\n have %s\n want %s", name, have, files[name])
		}
	}
}
