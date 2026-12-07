package api

import (
	"bufio"
	"encoding/base64"
	"net/http"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"testing"
	"time"

	"github.com/charliek/shed/internal/authtoken"
	"github.com/charliek/shed/internal/delivery"
	"github.com/charliek/shed/internal/delivery/refsource"
)

// Contract version 3 on the machine transport: the stream's version is
// negotiated by X-Shed-Delivery-Versions (v3/CONTRACT.md, section 3a, "The
// version"), every request on a stream is of its version, and every answer
// is judged by its request's version.

// provisionFixturesV3 is version 3's fixture folder.
var provisionFixturesV3 = filepath.Join("..", "..", "tests", "provision-contract", "v3", "fixtures")

// openRawStream opens alice's delivery stream with exactly the given
// X-Shed-Delivery-Versions lines (none for nil) and returns the response.
func openRawStream(t *testing.T, h *deliveryHarness, client *http.Client, machine string, versions []string) *http.Response {
	t.Helper()
	req, err := http.NewRequest(http.MethodGet, h.srv.URL+delivery.StreamPath, nil)
	if err != nil {
		t.Fatal(err)
	}
	req.Header.Set("Accept", "text/event-stream")
	req.Header.Set(HeaderMachineID, machine)
	req.Header.Set(HeaderMachineName, "ada-laptop")
	for _, v := range versions {
		req.Header.Add(delivery.HeaderVersions, v)
	}
	resp, err := client.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	return resp
}

// readRequestEvent reads the stream until its first request event and
// returns that request.
func readRequestEvent(t *testing.T, r *bufio.Reader) *delivery.Request {
	t.Helper()
	for {
		line, err := r.ReadString('\n')
		if err != nil {
			t.Fatalf("the stream ended before a request: %v", err)
		}
		data, ok := strings.CutPrefix(strings.TrimRight(line, "\n"), "data: ")
		if !ok {
			continue
		}
		req, refusal := delivery.ParseRequest([]byte(data))
		if refusal != nil {
			t.Fatalf("request on the stream: %v", refusal)
		}
		return req
	}
}

// TestDeliveryVersionNegotiation (P-B): exactly one well-formed
// X-Shed-Delivery-Versions line naming 3 makes the stream version 3, its
// 200 says so and its requests are version 3; anything else is version 2,
// with version 2's three headers exactly and version 2 requests.
func TestDeliveryVersionNegotiation(t *testing.T) {
	cases := []struct {
		name     string
		versions []string
		want     int
	}{
		{"2,3", []string{"2,3"}, 3},
		{"3 alone", []string{"3"}, 3},
		{"unknown numbers ignored", []string{"2,3,4,999"}, 3},
		{"no header", nil, 2},
		{"empty", []string{""}, 2},
		{"a space", []string{"2, 3"}, 2},
		{"twice", []string{"2,3", "2,3"}, 2},
		{"a repeated number", []string{"3,3"}, 2},
		{"a leading zero", []string{"2,03"}, 2},
		{"no 3", []string{"2,4"}, 2},
		{"over 64 bytes", []string{strings.Repeat("9,", 31) + "3,4"}, 2},
		{"too many numbers", []string{"1,2,4,5,6,7,8,9,10,11,12,13,14,15,16,17,3"}, 2},
	}
	h := newDeliveryHarness(t, 30*time.Second)
	alice := h.client(h.cert(aliceFP, "alice", authtoken.ScopeCredentials))
	machine := refsource.NewMachineID()
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			resp := openRawStream(t, h, alice, machine, c.versions)
			defer func() {
				_ = resp.Body.Close()
				waitNoStream(t, h.s, "alice")
			}()
			if resp.StatusCode != http.StatusOK {
				t.Fatalf("status %d", resp.StatusCode)
			}
			got := resp.Header.Values(delivery.HeaderVersion)
			switch c.want {
			case 3:
				if len(got) != 1 || got[0] != "3" {
					t.Fatalf("%s %q, want 3", delivery.HeaderVersion, got)
				}
			default:
				if len(got) != 0 {
					t.Fatalf("a version 2 stream carries %s %q", delivery.HeaderVersion, got)
				}
			}
			ch := h.ask(aliceShed("widgets"))
			req := readRequestEvent(t, bufio.NewReader(resp.Body))
			if req.Version != c.want {
				t.Fatalf("a version %d request on a version %d stream", req.Version, c.want)
			}
			_ = resp.Body.Close()
			if res := waitResult(t, ch); res.Outcome != delivery.OutcomeNoAnswer {
				t.Fatalf("result %+v", res)
			}
		})
	}
}

// TestDeliveryTransportV3RefuseFixtures: every version 3 refuse fixture,
// sent by the reference source on a stream of its request's version, is
// refused with the fixture's status and rule, and nothing is accepted.
func TestDeliveryTransportV3RefuseFixtures(t *testing.T) {
	h := newDeliveryHarness(t, 30*time.Second)
	alice := h.client(h.cert(aliceFP, "alice", authtoken.ScopeCredentials))
	machine := refsource.NewMachineID()
	dir := filepath.Join(provisionFixturesV3, "answers", "refuse")
	entries, err := os.ReadDir(dir)
	if err != nil {
		t.Fatal(err)
	}
	var names []string
	for _, e := range entries {
		if strings.HasSuffix(e.Name(), ".json") {
			names = append(names, e.Name())
		}
	}
	sort.Strings(names)
	if len(names) < 200 {
		t.Fatalf("found %d refuse fixtures, want version 3's", len(names))
	}
	for _, n := range names {
		f, err := refsource.LoadAnswerFixture(filepath.Join(dir, n))
		if err != nil {
			t.Fatalf("%s: %v", n, err)
		}
		req := loadRequestFixtureFrom(t, provisionFixturesV3, f.Request)
		versions := "2,3"
		if req.Version == delivery.Version {
			versions = "none"
		}
		src := startSource(t, h.srv.URL, refsource.Config{Client: alice, MachineID: machine, Refuse: f, Versions: versions})
		src.next("stream")
		ch := h.ask(delivery.Params{Origin: delivery.OriginLocal, Reason: delivery.ReasonCreate, User: "alice", Shed: req.Shed, Placeholders: f.Placeholders})
		if got := src.next("request"); got.Version != req.Version {
			t.Fatalf("%s: a version %d request, want %d", n, got.Version, req.Version)
		}
		ans := src.next("answer")
		res := waitResult(t, ch)
		if ans.Status != f.Expect.Status || ans.Code != delivery.CodeAnswerRefused || ans.Rule != f.Expect.Rule {
			t.Errorf("%s: answered %d %s %s, want %d answer_refused %s", n, ans.Status, ans.Code, ans.Rule, f.Expect.Status, f.Expect.Rule)
		}
		if res.Outcome != delivery.OutcomeRefused || string(res.Rule) != f.Expect.Rule || res.Bundle != nil {
			t.Errorf("%s: result %+v, want refused under %s with nothing accepted", n, res, f.Expect.Rule)
		}
		src.stop()
		waitNoStream(t, h.s, "alice")
	}
}

// loadRequestFixtureFrom reads <fixtures>/requests/<name>.json's request.
func loadRequestFixtureFrom(t *testing.T, fixtures, name string) *delivery.Request {
	t.Helper()
	saved := provisionFixtures
	provisionFixtures = fixtures
	defer func() { provisionFixtures = saved }()
	return loadRequestFixture(t, name)
}

const (
	v3Token = "ghp_FixtureTokenNotACredential0001"
	v3Key   = "sk-fixture-model-key-not-a-key-0001"
)

func gateSourceConfig() refsource.Config {
	return refsource.Config{
		GitHub:   &refsource.GitHubGate{Token: v3Token, Login: "ada-example"},
		ModelKey: &refsource.ModelKeyGate{Key: v3Key},
		HostMap:  map[string]string{"github.com": "git.example.test", "api.anthropic.com": "api.model.example.test"},
	}
}

// TestDeliveryTransportGateCredentials: a version 3 source's gate
// credentials are accepted; the items hold placeholders, never the values;
// a shed that is not gated keeps no value, a gated one keeps them for its
// stage 1; a placeholder the shed has is kept, a new name gets a new one.
func TestDeliveryTransportGateCredentials(t *testing.T) {
	const known = "shedgate_abcdefghijklmnopqrstuvwxyz234567"
	for _, gated := range []bool{false, true} {
		t.Run(map[bool]string{false: "not gated", true: "gated"}[gated], func(t *testing.T) {
			h := newDeliveryHarness(t, 30*time.Second)
			alice := h.client(h.cert(aliceFP, "alice", authtoken.ScopeCredentials))
			cfg := gateSourceConfig()
			cfg.Client, cfg.MachineID, cfg.Versions = alice, refsource.NewMachineID(), "2,3"
			src := startSource(t, h.srv.URL, cfg)
			if ev := src.next("stream"); ev.Version != delivery.VersionGate {
				t.Fatalf("stream %+v", ev)
			}
			p := aliceShed("widgets")
			p.Gated = gated
			p.Placeholders = map[string]string{"github": known}
			ch := h.ask(p)
			if ans := src.next("answer"); ans.Status != http.StatusNoContent {
				t.Fatalf("answer %+v", ans)
			}
			res := waitResult(t, ch)
			if res.Outcome != delivery.OutcomeAccepted {
				t.Fatalf("result %+v", res)
			}
			creds := res.Bundle.GateCredentials()
			if len(creds) != 2 || creds[0].Placeholder != known || creds[1].Placeholder == known || !strings.HasPrefix(creds[1].Placeholder, "shedgate_") {
				t.Fatalf("gate credentials %+v", creds)
			}
			for _, it := range res.Bundle.Items() {
				for _, v := range []string{v3Token, v3Key} {
					if strings.Contains(string(it.Content), v) || strings.Contains(it.Value, v) {
						t.Fatalf("item %s holds a gate value", it.Name)
					}
				}
			}
			if hosts := string(res.Bundle.Items()[0].Content); !strings.Contains(hosts, "oauth_token: "+known+"\n") {
				t.Fatalf("hosts.yml %q", hosts)
			}
			values := res.Bundle.GateValues()
			if gated != (len(values) == 2) || gated && (string(values[0].Value) != v3Token || string(values[1].Value) != v3Key) {
				t.Fatalf("gated %v: %d values", gated, len(values))
			}
		})
	}
}

// TestDeliveryTransportDowngrade (P1, criterion 10): a version 3 source on
// a version 2 stream (an older server, or its header lost) sends no gate
// value and no item that holds one; gate credentials on version 2 (the
// negative control) and an answer claiming version 3 to a version 2
// request are refused.
func TestDeliveryTransportDowngrade(t *testing.T) {
	cases := []struct {
		name   string
		cfg    func(*refsource.Config)
		status int
		rule   string
	}{
		{"no header", func(c *refsource.Config) { c.Versions = "none" }, http.StatusNoContent, ""},
		{"header twice", func(c *refsource.Config) { c.Versions, c.VersionsTwice = "2,3", true }, http.StatusNoContent, ""},
		{"malformed header", func(c *refsource.Config) { c.Versions = "2, 3" }, http.StatusNoContent, ""},
		{"gate on v2", func(c *refsource.Config) { c.Versions, c.GateOnV2 = "none", true }, http.StatusUnprocessableEntity, "unknown_member"},
		{"version 3 to a v2 request", func(c *refsource.Config) { c.Versions, c.AnswerVersion = "none", "3" }, http.StatusUnprocessableEntity, "unsupported_version"},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			h := newDeliveryHarness(t, 30*time.Second)
			alice := h.client(h.cert(aliceFP, "alice", authtoken.ScopeCredentials))
			cfg := gateSourceConfig()
			cfg.Client, cfg.MachineID = alice, refsource.NewMachineID()
			c.cfg(&cfg)
			src := startSource(t, h.srv.URL, cfg)
			if ev := src.next("stream"); ev.Version != delivery.Version {
				t.Fatalf("stream %+v", ev)
			}
			p := aliceShed("widgets")
			p.Gated = true
			ch := h.ask(p)
			if req := src.next("request"); req.Version != delivery.Version {
				t.Fatalf("request %+v", req)
			}
			ans := src.next("answer")
			res := waitResult(t, ch)
			if ans.Status != c.status || ans.Rule != c.rule {
				t.Fatalf("answer %d %s %s, want %d %s", ans.Status, ans.Code, ans.Rule, c.status, c.rule)
			}
			if c.rule != "" {
				if res.Outcome != delivery.OutcomeRefused || res.Bundle != nil {
					t.Fatalf("result %+v", res)
				}
				return
			}
			if res.Outcome != delivery.OutcomeAccepted || res.Bundle.GateCredentials() != nil || len(res.Bundle.Items()) != 1 {
				t.Fatalf("result %+v, %d items", res, len(res.Bundle.Items()))
			}
			for _, it := range res.Bundle.Items() {
				for _, v := range []string{v3Token, v3Key, base64.StdEncoding.EncodeToString([]byte(v3Token))} {
					if strings.Contains(string(it.Content), v) || strings.Contains(it.Value, v) {
						t.Fatalf("a gate value reached a version 2 answer")
					}
				}
			}
			if len(res.Bundle.Problems()) != 2 {
				t.Fatalf("problems %+v", res.Bundle.Problems())
			}
		})
	}
}

// TestDeliveryStreamVersionOnTheBus: the registered stream carries its
// version, which the service reads.
func TestDeliveryStreamVersionOnTheBus(t *testing.T) {
	h := newDeliveryHarness(t, 30*time.Second)
	alice := h.client(h.cert(aliceFP, "alice", authtoken.ScopeCredentials))
	src := startSource(t, h.srv.URL, refsource.Config{Client: alice, MachineID: refsource.NewMachineID(), Versions: "2,3"})
	src.next("stream")
	st, ok := h.s.plugins.DeliveryStream("alice")
	if !ok || st.Version() != delivery.VersionGate {
		t.Fatalf("stream %v %v", st, ok)
	}
}
