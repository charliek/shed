package refsource

import (
	"encoding/base64"
	"encoding/json"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/charliek/shed/internal/delivery"
)

// v3 is the version 3 contract, from this package's directory.
var v3 = filepath.Join("..", "..", "..", "tests", "provision-contract", "v3")

func transcriptV3(t *testing.T, name string) *Transcript {
	t.Helper()
	tr, err := LoadTranscript(filepath.Join(v3, "fixtures", "stream", name+".json"))
	if err != nil {
		t.Fatal(err)
	}
	return tr
}

const (
	testToken = "ghp_FixtureTokenNotACredential0001"
	testKey   = "sk-fixture-model-key-not-a-key-0001"
)

// gateConfig is a source with both built-in gate credentials, its hosts
// moved under example.test.
func gateConfig() Config {
	return Config{
		GitHub:   &GitHubGate{Token: testToken, Login: "ada-example"},
		ModelKey: &ModelKeyGate{Key: testKey},
		HostMap: map[string]string{
			"github.com": "git.example.test", "gist.github.com": "gist.example.test",
			"api.github.com": "api.git.example.test", "codeload.github.com": "codeload.example.test",
			"uploads.github.com": "uploads.example.test", "api.anthropic.com": "api.model.example.test",
		},
	}
}

// answerDoc is a posted answer, decoded.
type answerDoc struct {
	Version  int `json:"version"`
	Items    []map[string]any
	Problems []map[string]string
	Gate     []struct {
		Name  string `json:"name"`
		Value string `json:"value"`
		Rules []struct {
			Host, Header, Scheme, Username string
		} `json:"rules"`
	} `json:"gate"`
}

func decodeAnswer(t *testing.T, body []byte) answerDoc {
	t.Helper()
	var d answerDoc
	if err := json.Unmarshal(body, &d); err != nil {
		t.Fatalf("answer: %v", err)
	}
	return d
}

// TestVersionsHeader: the source asks for 2,3 by default, sends no header
// with none, a list as given, and the header twice when told to.
func TestVersionsHeader(t *testing.T) {
	cases := []struct {
		versions string
		twice    bool
		want     []string
	}{
		{"", false, []string{"2,3"}},
		{"none", false, nil},
		{"2, 3", false, []string{"2, 3"}},
		{"2,3", true, []string{"2,3", "2,3"}},
	}
	for _, c := range cases {
		t.Run(c.versions, func(t *testing.T) {
			fake, srv := newFake(t, transcript(t, "request-event"), false)
			var ev events
			s := newSource(t, srv, Config{Silent: true, Versions: c.versions, VersionsTwice: c.twice}, &ev)
			if err := runStream(t, s); err != nil {
				t.Fatal(err)
			}
			fake.mu.Lock()
			got := fake.streamHeaders.Values(delivery.HeaderVersions)
			fake.mu.Unlock()
			if !slices.Equal(got, c.want) {
				t.Errorf("sent %q, want %q", got, c.want)
			}
		})
	}
}

// TestGateCredentialsOnVersion3: on a version 3 stream the source reports
// the stream's version, answers each request in its version with the
// built-in gate credentials at the mapped hosts and the desktop's
// hosts.yml and git config, and the server accepts the answers.
func TestGateCredentialsOnVersion3(t *testing.T) {
	tr := transcriptV3(t, "version-3-negotiated")
	fake, srv := newFake(t, tr, true)
	var ev events
	s := newSource(t, srv, gateConfig(), &ev)
	done := make(chan error, 1)
	go func() { done <- runStream(t, s) }()
	fake.waitPosts(t, len(tr.Expect.Requests))
	if err := <-done; err != nil {
		t.Fatal(err)
	}
	if st := ev.of("stream"); len(st) != 1 || st[0].Version != delivery.VersionGate {
		t.Fatalf("stream events %+v", st)
	}
	for _, r := range ev.of("request") {
		if r.Version != delivery.VersionGate {
			t.Errorf("request %s reported as version %d", r.ID, r.Version)
		}
	}
	posts := fake.received()
	if len(posts) != 2 {
		t.Fatalf("%d answers", len(posts))
	}
	for _, p := range posts {
		if p.status != 204 {
			t.Fatalf("answer %s: %d %s %s", p.id, p.status, p.code, p.rule)
		}
		d := decodeAnswer(t, p.body)
		if d.Version != 3 || len(d.Gate) != 2 || d.Gate[0].Name != "github" || d.Gate[1].Name != "anthropic-api-key" {
			t.Fatalf("answer %+v", d)
		}
		hosts := []string{}
		for _, r := range d.Gate[0].Rules {
			hosts = append(hosts, r.Host+" "+r.Scheme+" "+r.Username)
		}
		want := []string{"git.example.test basic ada-example", "gist.example.test basic ada-example",
			"api.git.example.test bearer ", "codeload.example.test bearer ", "uploads.example.test bearer "}
		if !slices.Equal(hosts, want) {
			t.Errorf("github rules %q", hosts)
		}
		if r := d.Gate[1].Rules; len(r) != 1 || r[0].Host != "api.model.example.test" || r[0].Header != "x-api-key" || r[0].Scheme != "raw" {
			t.Errorf("model rules %+v", r)
		}
		names := []string{}
		for _, it := range d.Items {
			names = append(names, it["name"].(string))
		}
		if !slices.Equal(names, []string{"github", "git-config", "api-keys.anthropic_api_key"}) {
			t.Fatalf("items %v", names)
		}
		hostsYML, _ := base64.StdEncoding.DecodeString(d.Items[0]["content"].(string))
		if string(hostsYML) != "git.example.test:\n    users:\n        ada-example:\n            oauth_token: "+testToken+
			"\n    git_protocol: https\n    oauth_token: "+testToken+"\n    user: ada-example\n" {
			t.Errorf("hosts.yml %q", hostsYML)
		}
		gitConfig, _ := base64.StdEncoding.DecodeString(d.Items[1]["content"].(string))
		if !strings.Contains(string(gitConfig), "[credential \"https://gist.example.test\"]\n\thelper =\n\thelper = !gh auth git-credential\n") {
			t.Errorf("git config %q", gitConfig)
		}
		if d.Items[2]["variable"] != DefaultModelVariable || d.Items[2]["value"] != testKey {
			t.Errorf("model item %v", d.Items[2])
		}
	}
}

// TestVersion2LeavesOutGateItems (P1(b)): on a version 2 stream the source
// answers version 2, sends no gate member and no item that holds a gate
// value (a missing_input problem for each instead), and no value at all.
func TestVersion2LeavesOutGateItems(t *testing.T) {
	tr := transcript(t, "request-event")
	fake, srv := newFake(t, tr, true)
	var ev events
	s := newSource(t, srv, gateConfig(), &ev)
	done := make(chan error, 1)
	go func() { done <- runStream(t, s) }()
	fake.waitPosts(t, 1)
	if err := <-done; err != nil {
		t.Fatal(err)
	}
	if st := ev.of("stream"); len(st) != 1 || st[0].Version != delivery.Version {
		t.Fatalf("stream events %+v", st)
	}
	p := fake.received()[0]
	if p.status != 204 {
		t.Fatalf("%d %s %s", p.status, p.code, p.rule)
	}
	if strings.Contains(string(p.body), testToken) || strings.Contains(string(p.body), testKey) ||
		strings.Contains(string(p.body), base64.StdEncoding.EncodeToString([]byte(testToken))[:20]) {
		t.Fatalf("a gate value went out on version 2")
	}
	d := decodeAnswer(t, p.body)
	if d.Version != 2 || d.Gate != nil || len(d.Items) != 1 || d.Items[0]["name"] != "git-config" {
		t.Fatalf("answer %+v", d)
	}
	var providers []string
	for _, pr := range d.Problems {
		if pr["code"] != "missing_input" {
			t.Errorf("problem %v", pr)
		}
		providers = append(providers, pr["provider"])
	}
	if !slices.Equal(providers, []string{"github", "api-keys"}) {
		t.Errorf("problems for %v", providers)
	}
}

// TestCannedGate: the canned file's gate member goes out as written on
// version 3, and on version 2 the items holding its values are left out.
func TestCannedGate(t *testing.T) {
	canned, err := ParseCanned([]byte(`{"items":[{"name":"k","provider":"api-keys","kind":"env","variable":"EXAMPLE_KEY","value":"` + testKey + `","fingerprint":"f"},` +
		`{"name":"plain","provider":"files","kind":"env","variable":"PLAIN","value":"x","fingerprint":"f"}],` +
		`"gate":[{"name":"k","value":"` + testKey + `","rules":[{"host":"api.model.example.test","header":"x-api-key","scheme":"raw"}]}]}`))
	if err != nil {
		t.Fatal(err)
	}
	for _, c := range []struct {
		name       string
		transcript *Transcript
		version    int
		items      int
	}{
		{"version 3", transcriptV3(t, "version-3-negotiated"), 3, 2},
		{"version 2", transcript(t, "request-event"), 2, 1},
	} {
		t.Run(c.name, func(t *testing.T) {
			fake, srv := newFake(t, c.transcript, true)
			var ev events
			s := newSource(t, srv, Config{Canned: canned}, &ev)
			done := make(chan error, 1)
			go func() { done <- runStream(t, s) }()
			fake.waitPosts(t, len(c.transcript.Expect.Requests))
			if err := <-done; err != nil {
				t.Fatal(err)
			}
			p := fake.received()[0]
			d := decodeAnswer(t, p.body)
			if p.status != 204 || d.Version != c.version || len(d.Items) != c.items || (c.version == 3) != (len(d.Gate) == 1) {
				t.Fatalf("version %d: %d %s, answer %+v", c.version, p.status, p.rule, d)
			}
		})
	}
}

// TestMisbehaviours: the negative controls a server must refuse, and the
// reasons left unanswered.
func TestMisbehaviours(t *testing.T) {
	cases := []struct {
		name       string
		transcript string
		v3         bool
		cfg        func(*Config)
		posts      int
		rule       string
	}{
		{"gate on v2", "request-event", false, func(c *Config) { c.GateOnV2 = true }, 1, "unknown_member"},
		{"version 3 to a v2 request", "request-event", false, func(c *Config) { c.AnswerVersion = "3" }, 1, "unsupported_version"},
		{"version 2 to a v3 request", "version-3-negotiated", true, func(c *Config) { c.AnswerVersion = "2" }, 2, "unsupported_version"},
		{"create only", "version-3-negotiated", true, func(c *Config) { c.AnswerReasons = []string{"create"} }, 1, ""},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			var tr *Transcript
			if c.v3 {
				tr = transcriptV3(t, c.transcript)
			} else {
				tr = transcript(t, c.transcript)
			}
			fake, srv := newFake(t, tr, true)
			cfg := gateConfig()
			c.cfg(&cfg)
			var ev events
			s := newSource(t, srv, cfg, &ev)
			done := make(chan error, 1)
			go func() { done <- runStream(t, s) }()
			fake.waitPosts(t, c.posts)
			if err := <-done; err != nil {
				t.Fatal(err)
			}
			posts := fake.received()
			if len(posts) != c.posts {
				t.Fatalf("%d answers, want %d", len(posts), c.posts)
			}
			for _, p := range posts {
				if c.rule == "" && p.status != 204 || c.rule != "" && p.rule != c.rule {
					t.Errorf("%d %s %s, want %q", p.status, p.code, p.rule, c.rule)
				}
			}
			if len(ev.of("request")) != len(tr.Expect.Requests) {
				t.Errorf("%d requests reported", len(ev.of("request")))
			}
		})
	}
}

func TestParseHostMap(t *testing.T) {
	m, err := ParseHostMap("github.com=git.example.test,api.anthropic.com=api.model.example.test")
	if err != nil || m["github.com"] != "git.example.test" || len(m) != 2 {
		t.Fatalf("%v %v", m, err)
	}
	for _, bad := range []string{"github.com", "=x", "x=", "a=b,,"} {
		if _, err := ParseHostMap(bad); err == nil {
			t.Errorf("%q accepted", bad)
		}
	}
}
