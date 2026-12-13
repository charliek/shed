package main

import (
	"bytes"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/charliek/shed/internal/config"
)

// The network commands, against the handlers' own answers
// (crates/fixtures/network, recorded from internal/api).

func networkFixture(t *testing.T, name string) []byte {
	t.Helper()
	b, err := os.ReadFile(filepath.Join("..", "..", "crates", "fixtures", "network", name))
	if err != nil {
		t.Fatal(err)
	}
	return b
}

func TestParseRulesFlag(t *testing.T) {
	for _, tt := range []struct {
		value, network string
		changed        bool
		want           []string
		wantErr        string
	}{
		{"", "", false, nil, ""},
		{"github", "", true, []string{"github"}, ""},
		{" github , packages,github", "gated", true, []string{"github", "packages"}, ""},
		{"github", "open", true, nil, "--rules goes with --network gated"},
		{"github", "none", true, nil, "--network none"},
		{"", "gated", true, nil, "empty name"},
		{"github,,packages", "", true, nil, "empty name"},
	} {
		got, err := parseRulesFlag(tt.value, tt.changed, tt.network)
		if tt.wantErr != "" {
			if err == nil || !strings.Contains(err.Error(), tt.wantErr) {
				t.Errorf("parseRulesFlag(%q, %v, %q) err = %v, want %q", tt.value, tt.changed, tt.network, err, tt.wantErr)
			}
			continue
		}
		if err != nil || !slices.Equal(got, tt.want) {
			t.Errorf("parseRulesFlag(%q, %v, %q) = %v, %v", tt.value, tt.changed, tt.network, got, err)
		}
	}
}

// runCreateRules runs `shed -s fake create box --network gated --rules
// <rules>`.
func runCreateRules(t *testing.T, f *fakeCreateServer, rules string) error {
	t.Helper()
	t.Cleanup(func() {
		createRules = ""
		if fl := createCmd.Flags().Lookup("rules"); fl != nil {
			fl.Changed = false
		}
	})
	if err := createCmd.Flags().Set("rules", rules); err != nil {
		t.Fatal(err)
	}
	return runCreateNetwork(t, f, "gated")
}

func TestCreateSendsRules(t *testing.T) {
	t.Run("named", func(t *testing.T) {
		f := newFakeCreateServer(t, []string{"overview", "network_profiles", "network_modes", "network_rules"})
		_ = runCreateRules(t, f, "staging,github")
		if len(f.creates) != 1 || !strings.Contains(f.creates[0], `"network":"gated"`) || !strings.Contains(f.creates[0], `"network_rules":["staging","github"]`) {
			t.Fatalf("creates = %v", f.creates)
		}
	})
	t.Run("not named: the server's defaults", func(t *testing.T) {
		f := newFakeCreateServer(t, []string{"overview", "network_modes"})
		_ = runCreateNetwork(t, f, "gated")
		if len(f.creates) != 1 || strings.Contains(f.creates[0], "network_rules") {
			t.Fatalf("creates = %v", f.creates)
		}
	})
}

// A server with network_modes but not network_rules accepts gated and
// ignores network_rules (it would give the shed its default sets): --rules
// is refused before anything is sent, naming the token.
func TestCreateRulesRefusedWithoutNetworkRules(t *testing.T) {
	f := newFakeCreateServer(t, []string{"overview", "network_profiles", "network_modes"})
	err := runCreateRules(t, f, "staging")
	if err == nil || !strings.Contains(err.Error(), "--rules") || !strings.Contains(err.Error(), "network_rules") {
		t.Fatalf("err = %v", err)
	}
	if len(f.creates) != 0 {
		t.Errorf("sent anyway: %v", f.creates)
	}
}

func TestCreateRulesRefusedByAnOlderServer(t *testing.T) {
	origNetwork := createNetwork
	t.Cleanup(func() { createNetwork = origNetwork })
	f := newFakeCreateServer(t, []string{"overview", "network_profiles"})
	// --network gated is refused first (an older server knows no gated).
	if err := runCreateRules(t, f, "github"); err == nil || !strings.Contains(err.Error(), "network_modes") {
		t.Fatalf("err = %v", err)
	}
	if len(f.creates) != 0 {
		t.Errorf("sent anyway: %v", f.creates)
	}
}

func TestNetworkLogParams(t *testing.T) {
	now := time.Date(2026, 12, 3, 12, 0, 0, 0, time.UTC)
	q, err := networkLogParams(20, true, "10m", now)
	if err != nil {
		t.Fatal(err)
	}
	if q.Get("limit") != "20" || q.Get("verdict") != "deny,would_deny" || q.Get("since") != "2026-12-03T11:50:00Z" {
		t.Errorf("params %v", q)
	}
	q, _ = networkLogParams(0, false, "2026-12-01T08:00:00+01:00", now)
	if q.Has("limit") || q.Has("verdict") || q.Get("since") != "2026-12-01T07:00:00Z" {
		t.Errorf("params %v", q)
	}
	for _, since := range []string{"yesterday", "-5m"} {
		if _, err := networkLogParams(0, false, since, now); err == nil {
			t.Errorf("--since %q accepted", since)
		}
	}
	if _, err := networkLogParams(-1, false, "", now); err == nil {
		t.Error("--limit -1 accepted")
	}
}

func TestRenderNetworkRules(t *testing.T) {
	var resp config.NetworkRulesResponse
	if err := json.Unmarshal(networkFixture(t, "rules.json"), &resp); err != nil {
		t.Fatal(err)
	}
	var buf bytes.Buffer
	renderNetworkRules(&buf, &resp)
	out := buf.String()
	for _, want := range []string{
		"Default rule sets: github, packages",
		"SET", "SOURCE", "HOST", "PORTS",
		"built in",
		"db.staging.example.test",
		"5432",
		"(no hosts)",
	} {
		if !strings.Contains(out, want) {
			t.Errorf("missing %q in:\n%s", want, out)
		}
	}
	if strings.Contains(out, "Audit") {
		t.Errorf("audit shown while off:\n%s", out)
	}
	// An entry with no ports reads 80 and 443.
	for _, l := range strings.Split(out, "\n") {
		if strings.Contains(l, "api.staging.example.test") && !strings.Contains(l, "80, 443") {
			t.Errorf("row %q", l)
		}
	}
}

// A terminated request's method, rule and credential names are shown in
// its line's detail (plan 045 G12).
func TestRenderNetworkLogTerminatedRequest(t *testing.T) {
	var buf bytes.Buffer
	renderNetworkLog(&buf, []config.NetworkLogLine{
		{Event: config.NetworkEventDecision, Verdict: "allow", Reason: "in_rules", Protocol: "tls", Host: "api.example.test", Port: 443, Method: "POST", Rule: "/acme/*", Credential: "forge"},
		{Event: config.NetworkEventDecision, Verdict: "deny", Reason: "method_refused", Protocol: "tls", Host: "api.example.test", Port: 443, Method: "DELETE"},
	}, false)
	out := buf.String()
	for _, want := range []string{"POST rule /acme/* credential forge", "method_refused", "DELETE"} {
		if !strings.Contains(out, want) {
			t.Errorf("missing %q in:\n%s", want, out)
		}
	}
}

// An allow line names the rule sets that allowed it in its detail (plan
// 048a F8), after a terminated request's rule and before its credentials;
// the names go through the safe-text path and are bounded; a line with no
// sets shows none.
func TestRenderNetworkLogRuleSet(t *testing.T) {
	long := strings.Repeat("set-name-", 12)
	var buf bytes.Buffer
	renderNetworkLog(&buf, []config.NetworkLogLine{
		{Event: config.NetworkEventDecision, Verdict: "allow", Reason: "in_rules", Protocol: "tls", Host: "github.com", Port: 443, Address: "192.0.2.1:443", RuleSet: "github,staging"},
		{Event: config.NetworkEventDecision, Verdict: "allow", Reason: "in_rules", Protocol: "tls", Host: "api.example.test", Port: 443, Method: "POST", Rule: "/acme/*", RuleSet: "forge", Credential: "forge"},
		{Event: config.NetworkEventDecision, Verdict: "allow", Reason: "in_rules", Protocol: "dns", Host: "db.example.test", QType: "A", RCode: "NOERROR", Address: "192.0.2.7", RuleSet: "ci"},
		{Event: config.NetworkEventDecision, Verdict: "allow", Reason: "in_rules", Protocol: "http", Host: "esc.example.test", Port: 80, RuleSet: "evil\x1b[2J"},
		{Event: config.NetworkEventDecision, Verdict: "allow", Reason: "in_rules", Protocol: "http", Host: "long.example.test", Port: 80, RuleSet: long},
		{Event: config.NetworkEventDecision, Verdict: "deny", Reason: "not_in_rules", Protocol: "tls", Host: "other.example.test", Port: 443},
	}, false)
	out := buf.String()
	for _, want := range []string{
		"set github,staging 192.0.2.1:443",
		"POST rule /acme/* set forge credential forge",
		"set ci A NOERROR 192.0.2.7",
		`set evil\u001b[2J`,
		"set " + long[:63] + "…",
	} {
		if !strings.Contains(out, want) {
			t.Errorf("missing %q in:\n%s", want, out)
		}
	}
	if strings.ContainsRune(out, 0x1b) {
		t.Error("a raw escape reached the terminal")
	}
	for _, l := range strings.Split(out, "\n") {
		if strings.Contains(l, "other.example.test") && strings.Contains(l, "set ") {
			t.Errorf("a refusal names a set: %q", l)
		}
	}
}

// An entry with paths and methods shows them beside its port (plan 045).
func TestRenderRuleEntryPathsAndMethods(t *testing.T) {
	var buf bytes.Buffer
	renderRuleSetEntries(&buf, []config.NetworkRuleSet{{Name: "forge", Allow: []config.NetworkRuleEntry{
		{Host: "api.example.test", Ports: []int{443}, Paths: []string{"/repos/acme/*", "/user"}, Methods: []string{"GET", "POST"}},
		{Host: "git.example.test", Ports: []int{443}, Methods: []string{"GET"}},
		// No ports given: such an entry admits 443 alone.
		{Host: "raw.example.test", Paths: []string{"/x"}},
	}}}, false)
	out := buf.String()
	for _, want := range []string{"443; paths /repos/acme/*, /user; methods GET, POST", "443; methods GET", "443; paths /x"} {
		if !strings.Contains(out, want) {
			t.Errorf("missing %q in:\n%s", want, out)
		}
	}
	if strings.Contains(out, "80, 443") {
		t.Errorf("a request-rule entry shows port 80:\n%s", out)
	}
}

func TestRenderShedNetwork(t *testing.T) {
	cases := map[string][]string{
		"shed-gated.json": {
			"Mode:       gated: only the hosts in its rule sets",
			"Rule sets:  models (built in), staging (this server)",
			"Missing:    old (the server no longer has them",
			"Gate:       loaded\n",
			"db.staging.example.test",
		},
		"shed-gated-audit-refused.json": {
			"Audit:      on",
			"Gate:       refused (the shed is closed): policy",
		},
		"shed-gated-down.json": {
			"Gate:       down (the shed is closed): the gate does not hold",
		},
		"shed-open.json": {
			"Mode:       open: no restrictions",
		},
	}
	for file, wants := range cases {
		var resp config.ShedNetworkResponse
		if err := json.Unmarshal(networkFixture(t, file), &resp); err != nil {
			t.Fatal(err)
		}
		var buf bytes.Buffer
		renderShedNetwork(&buf, &resp)
		for _, want := range wants {
			if !strings.Contains(buf.String(), want) {
				t.Errorf("%s: missing %q in:\n%s", file, want, buf.String())
			}
		}
		if file == "shed-open.json" && strings.Contains(buf.String(), "Rule sets") {
			t.Errorf("an open shed shows rule sets:\n%s", buf.String())
		}
	}
}

func TestRenderNetworkLog(t *testing.T) {
	var resp config.NetworkLogResponse
	if err := json.Unmarshal(networkFixture(t, "log-refusals.json"), &resp); err != nil {
		t.Fatal(err)
	}
	up, down, ms := int64(10), int64(2048), int64(1500)
	lines := append(slices.Clone(resp.Lines),
		config.NetworkLogLine{Event: config.NetworkEventClose, Verdict: "allow", Reason: "closed", Protocol: "tls", Host: "github.com", Port: 443, BytesUp: &up, BytesDown: &down, DurationMS: &ms},
		// A name from the guest is printed escaped.
		config.NetworkLogLine{Event: config.NetworkEventDecision, Verdict: "deny", Reason: "bad_name", Protocol: "tls", Host: "evil\x1b[2J.example.test", Port: 443},
		// An authority padded to put a false reason under REASON: quoted,
		// and cut to its column.
		config.NetworkLogLine{Event: config.NetworkEventDecision, Verdict: "deny", Reason: "bad_authority", Protocol: "http", Host: "a.example.test   not_in_rules                                                    x", Port: 80},
		// The gate writes a dialled address with its port: the port is
		// printed once (live finding 4).
		config.NetworkLogLine{Event: config.NetworkEventDecision, Verdict: "deny", Reason: "not_resolved", Protocol: "tcp", Address: "198.51.100.7:8443", Port: 8443},
	)
	var buf bytes.Buffer
	renderNetworkLog(&buf, lines, true)
	out := buf.String()
	for _, want := range []string{
		"TIME", "VERDICT", "DESTINATION",
		"evil.example.test:443",
		"telemetry.example.test:53",
		"A REFUSED",
		"203.0.113.9:5432",
		"would_deny",
		"closed", "sent 10 B, received 2048 B, 1.5s",
		`evil\u001b[2J.example.test:443`,
		`"a.example.test   not_in_rules         …":80`,
	} {
		if !strings.Contains(out, want) {
			t.Errorf("missing %q in:\n%s", want, out)
		}
	}
	if strings.ContainsRune(out, 0x1b) {
		t.Error("a raw escape reached the terminal")
	}
	if !strings.Contains(out, "198.51.100.7:8443 ") || strings.Contains(out, "8443:8443") {
		t.Errorf("the dialled address's port is not printed once:\n%s", out)
	}
}

// networkFakeServer serves alice's gated shed "box": its record, its network
// status and its log from the fixtures, and a follow that sends the backlog,
// one more line, and ends.
type networkFakeServer struct {
	*httptest.Server
	mu      sync.Mutex
	queries []url.Values
}

func newNetworkFakeServer(t *testing.T, statusFixture string, features ...string) *networkFakeServer {
	t.Helper()
	if features == nil {
		features = []string{"overview", "network_modes", "network_rules"}
	}
	f := &networkFakeServer{}
	status, refusals := networkFixture(t, statusFixture), networkFixture(t, "log-refusals.json")
	f.Server = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		switch r.URL.Path {
		case "/api/info":
			_ = json.NewEncoder(w).Encode(config.ServerInfo{Name: "fake", Backend: config.BackendFirecracker, Features: features})
		case "/api/sheds/box":
			_, _ = w.Write([]byte(`{"name":"box","status":"running","created_at":"2026-11-14T09:00:00Z"}`))
		case "/api/sheds/box/network":
			_, _ = w.Write(status)
		case "/api/sheds/box/network/log":
			f.mu.Lock()
			f.queries = append(f.queries, r.URL.Query())
			f.mu.Unlock()
			if r.URL.Query().Get("follow") != "true" {
				_, _ = w.Write(refusals)
				return
			}
			w.Header().Set("Content-Type", "application/x-ndjson")
			var resp config.NetworkLogResponse
			_ = json.Unmarshal(refusals, &resp)
			for i := len(resp.Lines) - 1; i >= 0; i-- {
				b, _ := json.Marshal(resp.Lines[i])
				fmt.Fprintf(w, "%s\n", b)
			}
			fmt.Fprint(w, "\n")
			// The server's gap line, as the fixture set documents it.
			var gap bytes.Buffer
			_ = json.Compact(&gap, networkFixture(t, "follow-gap.json"))
			fmt.Fprintf(w, "%s\n", gap.Bytes())
			fmt.Fprintf(w, `{"seq":99,"ts":"2026-12-03T10:05:00Z","event":"decision","protocol":"http","verdict":"deny","reason":"not_in_rules","host":"late.example.test","port":80}`+"\n")
		default:
			http.NotFound(w, r)
		}
	}))
	t.Cleanup(f.Close)
	return f
}

func runNetworkCmd(t *testing.T, f *networkFakeServer, run func() error) (string, error) {
	t.Helper()
	origConfig, origServer := clientConfig, serverFlag
	t.Cleanup(func() {
		clientConfig, serverFlag = origConfig, origServer
		networkLogLimit, networkLogDenied, networkLogSince, networkLogFollow = 0, false, "", false
		for _, n := range []string{"limit", "denied", "since", "follow"} {
			if fl := networkLogCmd.Flags().Lookup(n); fl != nil {
				fl.Changed = false
			}
		}
	})
	clientConfig = &config.ClientConfig{Servers: map[string]config.ServerEntry{"fake": {Host: "127.0.0.1", APIURL: f.URL, AuthMode: config.AuthModeOpen}}}
	serverFlag = "fake"
	var err error
	out := captureStdout(t, func() { err = run() })
	return out, err
}

// A gated shed none of whose rule sets resolve: show says so, and what it
// reaches follows from audit and the gate (audit on: every public host,
// recorded as would_deny; off: nothing through the gate; a gate that has
// closed it: nothing).
func TestRenderShedNetworkNoRuleSets(t *testing.T) {
	cases := []struct {
		name  string
		audit bool
		gate  string
		want  string
		not   string
	}{
		{"audit on", true, config.GateStateLoaded, "Reaches:    every public host: no rule set resolves, and with audit on each is let through and recorded as would_deny", "reaches nothing"},
		{"audit off", false, config.GateStateLoaded, "Reaches:    nothing through the gate: no rule set resolves", "every public host"},
		{"audit on, gate down", true, config.GateStateDown, "Reaches:    nothing: the gate has closed it", "every public host"},
	}
	for _, c := range cases {
		var resp config.ShedNetworkResponse
		if err := json.Unmarshal(networkFixture(t, "shed-gated.json"), &resp); err != nil {
			t.Fatal(err)
		}
		resp.RuleSets, resp.MissingRuleSets, resp.Audit = nil, []string{"old"}, c.audit
		resp.Gate = &config.ShedGateState{State: c.gate}
		var buf bytes.Buffer
		renderShedNetwork(&buf, &resp)
		out := buf.String()
		if !strings.Contains(out, "Rule sets:  none resolve") || !strings.Contains(out, c.want) || strings.Contains(out, c.not) {
			t.Errorf("%s:\n%s", c.name, out)
		}
	}
}

func TestNetworkLogCommand(t *testing.T) {
	f := newNetworkFakeServer(t, "shed-gated.json")
	out, err := runNetworkCmd(t, f, func() error {
		_ = networkLogCmd.Flags().Set("denied", "true")
		_ = networkLogCmd.Flags().Set("limit", "50")
		return runNetworkLog(networkLogCmd, []string{"box"})
	})
	if err != nil {
		t.Fatal(err)
	}
	if q := f.queries[0]; q.Get("verdict") != "deny,would_deny" || q.Get("limit") != "50" || q.Has("follow") || q.Get("created_at") != "2026-11-14T09:00:00Z" {
		t.Errorf("query %v", q)
	}
	// Newest last.
	first, last := strings.Index(out, "telemetry.example.test"), strings.Index(out, "cdn.other.example.test")
	if first < 0 || last < 0 || first > last {
		t.Errorf("not oldest first:\n%s", out)
	}

	out, err = runNetworkCmd(t, f, func() error {
		_ = networkLogCmd.Flags().Set("follow", "true")
		return runNetworkLog(networkLogCmd, []string{"box"})
	})
	if err != nil {
		t.Fatal(err)
	}
	if strings.Count(out, "TIME") != 1 || !strings.Contains(out, "late.example.test:80") || strings.Index(out, "telemetry") > strings.Index(out, "late.example.test") {
		t.Errorf("follow:\n%s", out)
	}
	// The gap is shown where it is, between the lines around it.
	if g := strings.Index(out, "… some lines were skipped"); g < 0 || g < strings.Index(out, "telemetry") || g > strings.Index(out, "late.example.test") {
		t.Errorf("follow gap:\n%s", out)
	}
	if q := f.queries[len(f.queries)-1]; q.Get("follow") != "true" {
		t.Errorf("follow query %v", q)
	}
}

func TestNetworkLogCommandOpenShed(t *testing.T) {
	f := newNetworkFakeServer(t, "shed-open.json")
	out, err := runNetworkCmd(t, f, func() error { return runNetworkLog(networkLogCmd, []string{"box"}) })
	if err != nil || !strings.Contains(out, "no network log") || len(f.queries) != 0 {
		t.Errorf("%v %q %v", err, out, f.queries)
	}
}

func TestNetworkCommandOlderServer(t *testing.T) {
	f := newNetworkFakeServer(t, "shed-gated.json", "overview", "network_modes")
	for name, run := range map[string]func() error{
		"rules": func() error { return runNetworkRules(networkRulesCmd, nil) },
		"show":  func() error { return runNetworkShow(networkShowCmd, []string{"box"}) },
		"log":   func() error { return runNetworkLog(networkLogCmd, []string{"box"}) },
	} {
		_, err := runNetworkCmd(t, f, run)
		if err == nil || !strings.Contains(err.Error(), "network_rules") || !strings.Contains(err.Error(), "upgrade shed-server") {
			t.Errorf("%s: err = %v", name, err)
		}
	}
	if len(f.queries) != 0 {
		t.Errorf("the log was asked for: %v", f.queries)
	}
}

func TestListDetailsRuleSets(t *testing.T) {
	created := time.Date(2026, 11, 11, 1, 2, 3, 0, time.UTC)
	sheds := []listedShed{
		{server: "srv", shed: config.Shed{Name: "g", Status: config.StatusStopped, CreatedAt: created, NetworkProfile: "gated", NetworkRules: []string{"github", "old"}, NetworkRulesMissing: []string{"old"}}},
		{server: "srv", shed: config.Shed{Name: "o", Status: config.StatusStopped, CreatedAt: created, NetworkProfile: "open"}},
	}
	var buf bytes.Buffer
	renderShedDetails(&buf, sheds, false)
	out := buf.String()
	if !strings.Contains(out, "Rule Sets:      github, old") || !strings.Contains(out, "no longer has rule set(s) old") {
		t.Errorf("-vv:\n%s", out)
	}
	if strings.Count(out, "Rule Sets:") != 1 {
		t.Errorf("an open shed shows rule sets:\n%s", out)
	}
	js := shedListJSON(sheds)
	if !slices.Equal(js[0].NetworkRules, []string{"github", "old"}) || !slices.Equal(js[0].NetworkRulesMissing, []string{"old"}) {
		t.Errorf("json %+v", js[0])
	}
}

// Whatever a destination from the guest holds, the REASON column holds the
// gate's reason at the place the header puts it.
func TestRenderNetworkLogColumnsHold(t *testing.T) {
	for _, host := range []string{
		"a.example.test" + strings.Repeat(" ", 40) + "in_rules",
		strings.Repeat("x", 300) + ".example.test",
		`q"uote's.example.test`,
		"tab\there.example.test",
		"",
	} {
		var buf bytes.Buffer
		renderNetworkLog(&buf, []config.NetworkLogLine{{Event: "decision", Verdict: "deny", Reason: "bad_authority", Protocol: "http", Host: host, Port: 8080}}, true)
		// Columns are characters on a terminal (the ellipsis is one).
		lines := strings.Split(strings.TrimRight(buf.String(), "\n"), "\n")
		col := strings.Index(lines[0], "REASON")
		row := []rune(lines[1])
		if len(lines) != 2 || len(row) < col+len("bad_authority") || string(row[col:col+len("bad_authority")]) != "bad_authority" {
			t.Errorf("host %q shifts the columns:\n%s", host, buf.String())
		}
		if before := string(row[:col]); strings.Contains(before, "in_rules") && !strings.Contains(before, `"`) {
			t.Errorf("host %q: a false reason outside quotes:\n%s", host, buf.String())
		}
	}
	if got := logField("abcdef", 4); got != "abc…" {
		t.Errorf("cut: %q", got)
	}
	if got := logField("a b", 10); got != `"a b"` {
		t.Errorf("quoted: %q", got)
	}
}

// The fence's state is shown beside the gate's: a gated shed whose TAP is
// held down reaches nothing for now, whatever the gate holds.
func TestRenderShedNetworkFence(t *testing.T) {
	var resp config.ShedNetworkResponse
	if err := json.Unmarshal(networkFixture(t, "shed-gated-fence-closed.json"), &resp); err != nil {
		t.Fatal(err)
	}
	var buf bytes.Buffer
	renderShedNetwork(&buf, &resp)
	out := buf.String()
	for _, want := range []string{
		"Fence:      closed (the shed has no network for now): the server's network rules are held and this shed's are not vouched for (see the server's log)",
		"Reaches:    nothing for now: the fence has closed it",
		"Gate:       loaded",
	} {
		if !strings.Contains(out, want) {
			t.Errorf("missing %q:\n%s", want, out)
		}
	}
	if got := fenceReasonWords("some_new_code\x1b[2J"); strings.Contains(got, "\x1b") {
		t.Errorf("an unknown code is shown raw: %q", got)
	}
	var openResp config.ShedNetworkResponse
	if err := json.Unmarshal(networkFixture(t, "shed-gated.json"), &openResp); err != nil {
		t.Fatal(err)
	}
	buf.Reset()
	renderShedNetwork(&buf, &openResp)
	if !strings.Contains(buf.String(), "Fence:      open\n") {
		t.Errorf("open fence not shown:\n%s", buf.String())
	}
}

// Plan 045: each gate credential is one line: its name, hosts and state,
// "missing (source offline)" when the last request got no answer; never a
// value or a placeholder (the response carries neither).
func TestRenderShedNetworkGateCredentials(t *testing.T) {
	resp := &config.ShedNetworkResponse{
		Name: "box", Mode: config.NetworkProfileGated,
		GateCredentials: []config.ShedGateCredential{
			{Name: "github", Hosts: []string{"api.example.test"}, State: config.GateCredentialHeld},
			{Name: "model", Hosts: []string{"model.example.test", "alt.example.test"}, State: config.GateCredentialMissing, Reason: config.GateCredentialReasonSourceOffline},
			{Name: "other", Hosts: []string{"other.example.test"}, State: config.GateCredentialCANotInstalled},
			{Name: "gh", Hosts: []string{"api.example.test", "codeload.example.test", "uploads.example.test"}, State: config.GateCredentialHeld,
				NotAllowed: []string{"codeload.example.test", "uploads.example.test"}},
			{Name: "none", Hosts: []string{"none.example.test"}, State: config.GateCredentialHostNotAllowed, NotAllowed: []string{"none.example.test"}},
			{Name: "late", Hosts: []string{"late.example.test"}, State: config.GateCredentialMissing, Reason: config.GateCredentialReasonNotPushed},
			{Name: "kept", Hosts: []string{"kept.example.test"}, State: config.GateCredentialMissing, Reason: config.GateCredentialReasonOwnerUnknown},
			{Name: "gone", Hosts: []string{"gone.example.test"}, State: config.GateCredentialMissing, Reason: config.GateCredentialReasonNotInAnswer},
			{Name: "moved", Hosts: []string{"moved.example.test"}, State: config.GateCredentialMissing, Reason: config.GateCredentialReasonBindingChanged},
		},
	}
	var b strings.Builder
	renderShedNetwork(&b, resp)
	out := b.String()
	for _, want := range []string{
		"Credential: github (api.example.test): held\n",
		"            model (model.example.test, alt.example.test): missing (source offline)\n",
		"other (other.example.test): CA not installed",
		"gh (api.example.test, codeload.example.test, uploads.example.test): held; host not allowed: codeload.example.test, uploads.example.test\n",
		"none (none.example.test): host not allowed (the shed's rule sets allow none of its hosts on 443)\n",
		"late (late.example.test): missing (the source answered, but the gate did not take the values)\n",
		"kept (kept.example.test): missing (withheld from the gate: the shed's user could not be checked against the user list)\n",
		"gone (gone.example.test): missing (not in the source's last answer, or the answer said nothing for this person; restore it there, then shed provision)\n",
		"moved (moved.example.test): missing (the source binds it to other hosts or headers than the shed has; shed provision takes the new binding)\n",
	} {
		if !strings.Contains(out, want) {
			t.Errorf("output lacks %q:\n%s", want, out)
		}
	}
	open := &config.ShedNetworkResponse{Name: "box", Mode: config.NetworkProfileOpen,
		GateCredentials: []config.ShedGateCredential{{Name: "github", Hosts: []string{"api.example.test"}, State: config.GateCredentialPlaceholderOnly}}}
	b.Reset()
	renderShedNetwork(&b, open)
	if !strings.Contains(b.String(), "github (api.example.test): placeholder only") {
		t.Errorf("open shed:\n%s", b.String())
	}
}
