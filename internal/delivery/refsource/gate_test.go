package refsource

import (
	"encoding/base64"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/charliek/shed/internal/delivery"
)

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

// TestVersionsHeader: the source always names 2,3, once, and closes a 200
// that does not say version 3 without answering (a server older than the
// contract), reporting it refused.
func TestVersionsHeader(t *testing.T) {
	fake, srv := newFake(t, transcript(t, "request-event"), false)
	var ev events
	s := newSource(t, srv, Config{Silent: true}, &ev)
	if err := runStream(t, s); err != nil {
		t.Fatal(err)
	}
	fake.mu.Lock()
	got := fake.streamHeaders.Values(delivery.HeaderVersions)
	fake.mu.Unlock()
	if !slices.Equal(got, []string{VersionsOffered}) || VersionsOffered != "2,3" {
		t.Errorf("sent %q, want [2,3]", got)
	}
	for _, v := range []string{"", "2", "03", "2,3", "4"} {
		t.Run("200 with version "+v, func(t *testing.T) {
			tr := transcript(t, "request-event")
			if v == "" {
				delete(tr.Response.Headers, delivery.HeaderVersion)
			} else {
				tr.Response.Headers[delivery.HeaderVersion] = v
			}
			fake, srv := newFake(t, tr, false)
			var ev events
			s := newSource(t, srv, Config{}, &ev)
			if err := runStream(t, s); !errors.Is(err, errNotVersion3) {
				t.Fatalf("err = %v, want errNotVersion3", err)
			}
			if p := fake.received(); len(p) != 0 {
				t.Errorf("answered %d times on a stream that is not version 3", len(p))
			}
			if len(ev.of("request")) != 0 || len(ev.of("stream")) != 0 || len(ev.of("refused")) != 1 {
				t.Errorf("events %v", ev.list)
			}
		})
	}
}

// TestRefusedStreamHeldOpen: a 200 the source refuses, from a server that
// holds the stream open as a server older than v0.15 does, returns
// promptly: for a 200 that is not version 3, and for one whose stream id
// is not an id. The request is cancelled before its body is closed, so
// this holds for a client whose transport drains a body on close as well
// as for net/http's own, which closes an unread body without draining it.
func TestRefusedStreamHeldOpen(t *testing.T) {
	for _, tc := range []struct {
		name string
		edit func(map[string]string)
		want error
	}{
		{"version 2", func(h map[string]string) { h[delivery.HeaderVersion] = "2" }, errNotVersion3},
		{"no version", func(h map[string]string) { delete(h, delivery.HeaderVersion) }, errNotVersion3},
		{"bad stream id", func(h map[string]string) { h[delivery.HeaderStream] = "not-an-id" }, errBadStream},
	} {
		for _, transport := range []struct {
			name string
			rt   http.RoundTripper
		}{
			{"net/http", nil},
			{"draining transport", drainOnClose{http.DefaultTransport}},
		} {
			t.Run(tc.name+", "+transport.name, func(t *testing.T) {
				tr := transcript(t, "request-event")
				tc.edit(tr.Response.Headers)
				_, srv := newFake(t, tr, true)
				var ev events
				s := newSource(t, srv, Config{Client: &http.Client{Transport: transport.rt}}, &ev)
				done := make(chan error, 1)
				go func() { done <- runStream(t, s) }()
				select {
				case err := <-done:
					if !errors.Is(err, tc.want) {
						t.Fatalf("err = %v, want %v", err, tc.want)
					}
				case <-time.After(2 * time.Second):
					t.Fatal("RunStream still open 2 s after refusing a held stream")
				}
			})
		}
	}
}

// drainOnClose is a transport whose response bodies read to their end
// when closed, as a caller's wrapping transport may.
type drainOnClose struct{ base http.RoundTripper }

func (d drainOnClose) RoundTrip(req *http.Request) (*http.Response, error) {
	resp, err := d.base.RoundTrip(req)
	if err == nil {
		resp.Body = drainingBody{resp.Body}
	}
	return resp, err
}

type drainingBody struct{ io.ReadCloser }

func (b drainingBody) Close() error {
	_, _ = io.Copy(io.Discard, b.ReadCloser)
	return b.ReadCloser.Close()
}

// TestGateCredentialsOnVersion3: on a version 3 stream the source reports
// the stream's version, answers each request in its version with the
// built-in gate credentials at the mapped hosts and the desktop's
// hosts.yml and git config, and the server accepts the answers.
func TestGateCredentialsOnVersion3(t *testing.T) {
	tr := transcript(t, "version-3-negotiated")
	fake, srv := newFake(t, tr, true)
	var ev events
	s := newSource(t, srv, gateConfig(), &ev)
	done := make(chan error, 1)
	go func() { done <- runStream(t, s) }()
	fake.waitPosts(t, len(tr.Expect.Requests))
	if err := <-done; err != nil {
		t.Fatal(err)
	}
	if st := ev.of("stream"); len(st) != 1 || st[0].Version != delivery.Version {
		t.Fatalf("stream events %+v", st)
	}
	for _, r := range ev.of("request") {
		if r.Version != delivery.Version {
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

// TestCannedGate: the canned file's gate member goes out as written, with
// every item.
func TestCannedGate(t *testing.T) {
	canned, err := ParseCanned([]byte(`{"items":[{"name":"k","provider":"api-keys","kind":"env","variable":"EXAMPLE_KEY","value":"` + testKey + `","fingerprint":"f"},` +
		`{"name":"plain","provider":"files","kind":"env","variable":"PLAIN","value":"x","fingerprint":"f"}],` +
		`"gate":[{"name":"k","value":"` + testKey + `","rules":[{"host":"api.model.example.test","header":"x-api-key","scheme":"raw"}]}]}`))
	if err != nil {
		t.Fatal(err)
	}
	tr := transcript(t, "version-3-negotiated")
	fake, srv := newFake(t, tr, true)
	var ev events
	s := newSource(t, srv, Config{Canned: canned}, &ev)
	done := make(chan error, 1)
	go func() { done <- runStream(t, s) }()
	fake.waitPosts(t, len(tr.Expect.Requests))
	if err := <-done; err != nil {
		t.Fatal(err)
	}
	p := fake.received()[0]
	d := decodeAnswer(t, p.body)
	if p.status != 204 || d.Version != 3 || len(d.Items) != 2 || len(d.Gate) != 1 {
		t.Fatalf("%d %s, answer %+v", p.status, p.rule, d)
	}
}

// TestMisbehaviours: the negative controls a server must refuse, and the
// reasons left unanswered.
func TestMisbehaviours(t *testing.T) {
	cases := []struct {
		name       string
		transcript string
		cfg        func(*Config)
		posts      int
		rule       string
	}{
		{"version 2 to a v3 request", "version-3-negotiated", func(c *Config) { c.AnswerVersion = "2" }, 2, "unsupported_version"},
		{"create only", "version-3-negotiated", func(c *Config) { c.AnswerReasons = []string{"create"} }, 1, ""},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			tr := transcript(t, c.transcript)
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
