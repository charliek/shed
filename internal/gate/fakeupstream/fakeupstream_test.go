package fakeupstream

import (
	"bufio"
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"io"
	"net"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"
)

// Test values only (never a real credential).
const (
	testToken       = "ghp_fakeupstreamTESTtoken0123456789abcd"
	testModelKey    = "sk-ant-fakeupstream-TEST-key-0123456789"
	testPlaceholder = "shedgate_abcdefghijklmnopqrstuvwxyz234567"
	testWrong       = "ghp_wrongWRONGwrong0123456789abcdefghij"
)

type fixture struct {
	t      *testing.T
	s      *Server
	dir    string
	client *http.Client
	h1     *http.Client
}

func start(t *testing.T, git string, gitHosts []string) *fixture {
	t.Helper()
	dir := t.TempDir()
	tok := filepath.Join(dir, "token")
	key := filepath.Join(dir, "model-key")
	if err := os.WriteFile(tok, []byte(testToken+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(key, []byte(testModelKey+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	state := filepath.Join(dir, "state")
	s, err := New(Config{Dir: state, Listen: "127.0.0.1:0", TokenFile: tok, ModelKeyFile: key, Git: git, GitHosts: gitHosts})
	if err != nil {
		t.Fatal(err)
	}
	go func() { _ = s.Serve() }()
	t.Cleanup(func() {
		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		_ = s.Shutdown(ctx)
	})
	pool := x509.NewCertPool()
	pool.AddCert(s.CA().Cert)
	addr := s.Addr().String()
	dial := func(ctx context.Context, network, _ string) (net.Conn, error) {
		return (&net.Dialer{}).DialContext(ctx, network, addr)
	}
	mk := func(h2 bool) *http.Client {
		tr := &http.Transport{DialContext: dial, TLSClientConfig: &tls.Config{RootCAs: pool}, ForceAttemptHTTP2: h2}
		if !h2 {
			tr.TLSClientConfig.NextProtos = []string{"http/1.1"}
			tr.TLSNextProto = map[string]func(string, *tls.Conn) http.RoundTripper{}
		}
		return &http.Client{Transport: tr, Timeout: 30 * time.Second}
	}
	return &fixture{t: t, s: s, dir: dir, client: mk(true), h1: mk(false)}
}

func (f *fixture) do(c *http.Client, method, url string, hdr map[string]string, body io.Reader) (*http.Response, string) {
	f.t.Helper()
	req, err := http.NewRequest(method, url, body)
	if err != nil {
		f.t.Fatal(err)
	}
	for k, v := range hdr {
		req.Header.Set(k, v)
	}
	resp, err := c.Do(req)
	if err != nil {
		f.t.Fatal(err)
	}
	defer resp.Body.Close()
	b, _ := io.ReadAll(resp.Body)
	return resp, string(b)
}

func readJSONL[T any](t *testing.T, path string) []T {
	t.Helper()
	b, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	var out []T
	sc := bufio.NewScanner(strings.NewReader(string(b)))
	for sc.Scan() {
		var v T
		if err := json.Unmarshal(sc.Bytes(), &v); err != nil {
			t.Fatalf("%s: %v", path, err)
		}
		out = append(out, v)
	}
	return out
}

func basic(user, pass string) string {
	return "Basic " + base64.StdEncoding.EncodeToString([]byte(user+":"+pass))
}

// Every credential shape: the real value passes on h2 and on HTTP/1.1; a
// placeholder, a wrong value, a malformed header and none are answered
// 401; every value received is in the 0600 received file with its
// outcome, and the request log holds no value.
func TestCredentialShapes(t *testing.T) {
	f := start(t, "go", nil)
	git := "https://github.example.test/shed-ref/fake.git/info/refs?service=git-upload-pack"
	cases := []struct {
		name    string
		c       *http.Client
		method  string
		url     string
		hdr     map[string]string
		status  int
		outcome string
	}{
		{"git basic", f.client, "GET", git, map[string]string{"Authorization": basic("shed-ref", testToken)}, 200, OutcomeOK},
		{"git basic h1", f.h1, "GET", git, map[string]string{"Authorization": basic("x", testToken)}, 200, OutcomeOK},
		{"git placeholder", f.client, "GET", git, map[string]string{"Authorization": basic("shed-ref", testPlaceholder)}, 401, OutcomePlaceholder},
		{"git wrong", f.client, "GET", git, map[string]string{"Authorization": basic("shed-ref", testWrong)}, 401, OutcomeWrong},
		{"git bearer", f.client, "GET", git, map[string]string{"Authorization": "Bearer " + testToken}, 401, OutcomeMalformed},
		{"git none", f.client, "GET", git, nil, 401, OutcomeAbsent},
		{"api bearer", f.client, "GET", "https://api.github.example.test/user", map[string]string{"Authorization": "Bearer " + testToken}, 200, OutcomeOK},
		{"api token", f.h1, "GET", "https://api.github.example.test/user", map[string]string{"Authorization": "token " + testToken}, 200, OutcomeOK},
		{"api placeholder", f.client, "GET", "https://api.github.example.test/user", map[string]string{"Authorization": "token " + testPlaceholder}, 401, OutcomePlaceholder},
		{"api wrong", f.client, "GET", "https://api.github.example.test/user", map[string]string{"Authorization": "Bearer " + testWrong}, 401, OutcomeWrong},
		{"model key", f.client, "POST", "https://api.anthropic.example.test/v1/messages", map[string]string{"x-api-key": testModelKey}, 200, OutcomeOK},
		{"model token is wrong", f.client, "POST", "https://api.anthropic.example.test/v1/messages", map[string]string{"x-api-key": testToken}, 401, OutcomeWrong},
		{"model placeholder", f.client, "POST", "https://api.anthropic.example.test/v1/messages", map[string]string{"x-api-key": testPlaceholder}, 401, OutcomePlaceholder},
		{"model none", f.client, "POST", "https://api.anthropic.example.test/v1/messages", nil, 401, OutcomeAbsent},
	}
	for _, c := range cases {
		var body io.Reader
		if c.method == "POST" {
			body = strings.NewReader(`{"model":"fake","stream":true,"messages":[]}`)
		}
		resp, text := f.do(c.c, c.method, c.url, c.hdr, body)
		if resp.StatusCode != c.status {
			t.Errorf("%s: status %d, want %d (%s)", c.name, resp.StatusCode, c.status, text)
		}
		if c.name == "git none" && !strings.HasPrefix(resp.Header.Get("WWW-Authenticate"), "Basic") {
			t.Errorf("git none: no Basic challenge (git asks its credential helper only after one)")
		}
		if c.name == "git basic" && (resp.Proto != "HTTP/2.0" || resp.Header.Get("Content-Type") != "application/x-git-upload-pack-advertisement") {
			t.Errorf("git basic: %s %s", resp.Proto, resp.Header.Get("Content-Type"))
		}
		if c.name == "api token" && !strings.Contains(text, `"login":"shed-ref"`) {
			t.Errorf("api token: %s", text)
		}
		if c.name == "model key" {
			if resp.Header.Get("Content-Type") != "text/event-stream" || !strings.Contains(text, "event: message_stop") || strings.Count(text, "event: content_block_delta\n") != 3 {
				t.Errorf("model key: %s\n%s", resp.Header.Get("Content-Type"), text)
			}
		}
	}

	reqs := readJSONL[requestEntry](t, filepath.Join(f.s.cfg.Dir, RequestsFile))
	if len(reqs) != len(cases) {
		t.Fatalf("%d requests logged, want %d", len(reqs), len(cases))
	}
	for i, c := range cases {
		if reqs[i].Outcome != c.outcome || reqs[i].Status != c.status {
			t.Errorf("%s: logged %s %d, want %s %d", c.name, reqs[i].Outcome, reqs[i].Status, c.outcome, c.status)
		}
	}
	got := readJSONL[receivedEntry](t, filepath.Join(f.s.cfg.Dir, ReceivedFile))
	var values []string
	for _, r := range got {
		values = append(values, r.Value)
	}
	for _, want := range []string{testToken, testModelKey, testPlaceholder, testWrong} {
		if !slices.Contains(values, want) {
			t.Errorf("the received file lacks a value it was sent (%d values)", len(values))
		}
	}
	// The absent cases add nothing; every other case one entry.
	if len(got) != len(cases)-2 {
		t.Errorf("%d values received, want %d", len(got), len(cases)-2)
	}
	for _, name := range []string{ReceivedFile, RequestsFile} {
		st, err := os.Stat(filepath.Join(f.s.cfg.Dir, name))
		if err != nil || st.Mode().Perm() != 0o600 {
			t.Errorf("%s: mode %v (%v), want 0600", name, st.Mode().Perm(), err)
		}
	}
	reqText, _ := os.ReadFile(filepath.Join(f.s.cfg.Dir, RequestsFile))
	for _, v := range []string{testToken, testModelKey, testPlaceholder, testWrong, base64.StdEncoding.EncodeToString([]byte("shed-ref:" + testToken))} {
		if strings.Contains(string(reqText), v) {
			t.Errorf("the request log holds a credential value")
		}
	}
}

// The accepted values are read again at every request: a second line (a
// provision with a new value) is accepted without a restart.
func TestValuesReadAgain(t *testing.T) {
	f := start(t, "go", nil)
	url := "https://api.github.example.test/user"
	if resp, _ := f.do(f.client, "GET", url, map[string]string{"Authorization": "Bearer " + testWrong}, nil); resp.StatusCode != 401 {
		t.Fatalf("status %d", resp.StatusCode)
	}
	if err := os.WriteFile(filepath.Join(f.dir, "token"), []byte(testToken+"\n"+testWrong+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if resp, _ := f.do(f.client, "GET", url, map[string]string{"Authorization": "Bearer " + testWrong}, nil); resp.StatusCode != 200 {
		t.Fatalf("status %d after the file changed", resp.StatusCode)
	}
}

// An unknown host is a 404; the CA is kept across restarts (the roots a
// server's config holds stay good); one CA file without the other is an
// error.
func TestUnknownHostAndCA(t *testing.T) {
	f := start(t, "go", nil)
	if resp, _ := f.do(f.client, "GET", "https://github.example.test/x", nil, nil); resp.StatusCode != 401 {
		t.Fatalf("status %d", resp.StatusCode)
	}
	first := f.s.CA().PEM
	again, err := EnsureCA(f.s.cfg.Dir)
	if err != nil || string(again.PEM) != string(first) {
		t.Fatalf("the CA was not kept: %v", err)
	}
	st, err := os.Stat(filepath.Join(f.s.cfg.Dir, CAKeyFile))
	if err != nil || st.Mode().Perm() != 0o600 {
		t.Fatalf("the CA key's mode: %v %v", st.Mode().Perm(), err)
	}
	lone := t.TempDir()
	if err := os.WriteFile(filepath.Join(lone, CAFile), first, 0o644); err != nil {
		t.Fatal(err)
	}
	if _, err := EnsureCA(lone); err == nil {
		t.Fatal("a CA without its key was accepted")
	}
	// The serving certificate does not name a host it does not serve.
	pool := x509.NewCertPool()
	pool.AddCert(f.s.CA().Cert)
	c, err := tls.Dial("tcp", f.s.Addr().String(), &tls.Config{RootCAs: pool, ServerName: "other.example.test"})
	if err == nil {
		_ = c.Close()
		t.Fatal("the certificate is good for a name not served")
	}
	if resp, _ := f.do(f.client, "GET", "https://127.0.0.1/user", nil, nil); resp.StatusCode != 404 {
		t.Fatalf("an unknown host: status %d", resp.StatusCode)
	}
}

func TestConfigRefusals(t *testing.T) {
	dir := t.TempDir()
	for _, cfg := range []Config{
		{Dir: dir, Listen: "127.0.0.1:0", Repo: "../x.git"},
		{Dir: dir, Listen: "127.0.0.1:0", Repo: "x"},
		{Dir: dir, Listen: "127.0.0.1:0", Git: "svn"},
		{Dir: dir, Listen: "127.0.0.1:0", GitHosts: []string{"a.example.test"}, APIHosts: []string{"A.example.test"}},
		{Dir: dir, Listen: "127.0.0.1:0", GitHosts: []string{"a.example.test:443"}},
		{Dir: "", Listen: "127.0.0.1:0"},
	} {
		if s, err := New(cfg); err == nil {
			_ = s.ln.Close()
			t.Errorf("accepted %+v", cfg)
		}
	}
}

// git clone, commit and push through each backend, with git's own client
// (h2 where its libcurl has it), the token from a credential helper.
func TestGitCloneCommitPush(t *testing.T) {
	gitPath, err := exec.LookPath("git")
	if err != nil {
		t.Skip("no git")
	}
	for _, mode := range []string{"go", "http-backend"} {
		t.Run(mode, func(t *testing.T) {
			if mode == "http-backend" {
				if _, err := findHTTPBackend(); err != nil {
					t.Skipf("no http-backend: %v", err)
				}
			}
			f := start(t, mode, []string{"127.0.0.1"})
			if f.s.GitKind() != mode {
				t.Fatalf("backend %s, want %s", f.s.GitKind(), mode)
			}
			home := t.TempDir()
			env := []string{
				"PATH=" + os.Getenv("PATH"), "HOME=" + home, "LANG=C",
				"GIT_CONFIG_NOSYSTEM=1", "GIT_CONFIG_GLOBAL=" + os.DevNull, "GIT_TERMINAL_PROMPT=0",
				"GIT_SSL_CAINFO=" + f.s.CA().PEMPath,
				"GIT_AUTHOR_NAME=t", "GIT_AUTHOR_EMAIL=t@example.test", "GIT_COMMITTER_NAME=t", "GIT_COMMITTER_EMAIL=t@example.test",
			}
			helper := "credential.helper=!f() { test \"$1\" = get && printf 'username=shed-ref\\npassword=%s\\n' " + testToken + "; }; f"
			git := func(dir string, args ...string) string {
				t.Helper()
				cmd := exec.Command(gitPath, append([]string{"-c", helper}, args...)...)
				cmd.Env, cmd.Dir = env, dir
				out, err := cmd.CombinedOutput()
				if err != nil {
					t.Fatalf("git %v: %v\n%s", args, err, out)
				}
				return string(out)
			}
			url := "https://" + f.s.Addr().String() + "/shed-ref/fake.git"
			git(home, "clone", "-q", url, "work")
			work := filepath.Join(home, "work")
			if err := os.WriteFile(filepath.Join(work, "c5.txt"), []byte("pushed through the fake\n"), 0o644); err != nil {
				t.Fatal(err)
			}
			git(work, "add", "c5.txt")
			git(work, "commit", "-q", "-m", "c5")
			git(work, "push", "-q", "origin", "HEAD:refs/heads/c5-push")
			if mode == "go" {
				if got := f.s.PushedRefs(); !slices.Equal(got, []string{"refs/heads/c5-push"}) {
					t.Fatalf("pushed %v", got)
				}
			} else {
				// The seed carries the install hook a live case reads back.
				for name, want := range map[string]string{".shed/provision.yaml": SeedProvisionYAML, ".shed/install.sh": SeedInstallHook} {
					got, err := os.ReadFile(filepath.Join(work, filepath.FromSlash(name)))
					if err != nil || string(got) != want {
						t.Fatalf("the clone's %s = %q (%v), want %q", name, got, err, want)
					}
				}
				if fi, err := os.Stat(filepath.Join(work, ".shed", "install.sh")); err != nil || fi.Mode()&0o100 == 0 {
					t.Fatalf("the seeded install hook is not executable: %v %v", fi, err)
				}
				repo := filepath.Join(f.s.cfg.Dir, GitDir, "shed-ref", "fake.git")
				if _, err := runGit(gitPath, f.s.cfg.Dir, "", "--git-dir="+repo, "rev-parse", "--verify", "refs/heads/c5-push"); err != nil {
					t.Fatalf("the push did not land: %v", err)
				}
				if out := git(home, "ls-remote", url); !strings.Contains(out, "refs/heads/main") || !strings.Contains(out, "refs/heads/c5-push") {
					t.Fatalf("ls-remote: %s", out)
				}
			}
			got := readJSONL[receivedEntry](t, filepath.Join(f.s.cfg.Dir, ReceivedFile))
			if len(got) == 0 || !slices.ContainsFunc(got, func(r receivedEntry) bool { return r.Value == testToken && r.Outcome == OutcomeOK && r.Kind == "basic" }) {
				t.Fatalf("the token was not received as Basic: %d entries", len(got))
			}
			reqs := readJSONL[requestEntry](t, filepath.Join(f.s.cfg.Dir, RequestsFile))
			if !slices.ContainsFunc(reqs, func(r requestEntry) bool {
				return r.Method == "POST" && strings.HasSuffix(r.Path, "/git-receive-pack") && r.Status == 200 && r.Outcome == OutcomeOK
			}) {
				t.Fatalf("no accepted receive-pack: %+v", reqs)
			}
		})
	}
}
