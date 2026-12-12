package refsource

import (
	"bytes"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"strconv"
	"strings"

	"github.com/charliek/shed/internal/delivery"
)

// Gate credentials. The reference source can deliver two
// canned gate credentials the way the desktop app does: a GitHub token
// (gh's hosts.yml, the git credential helper, and the token at the gate
// for the GitHub hosts) and a model key (an env variable, and the key at
// the gate for the model's API host). The hosts are the real ones by
// default; HostMap points them elsewhere (a test's fakes under
// example.test).

// The built-in hosts: the GitHub hosts gh and git reach (A3, P18(f)), and
// the model API's.
const (
	githubHost   = "github.com"
	gistHost     = "gist.github.com"
	githubAPI    = "api.github.com"
	codeloadHost = "codeload.github.com"
	uploadsHost  = "uploads.github.com"
	modelAPIHost = "api.anthropic.com"
)

// DefaultGitHubLogin is the login hosts.yml names when none is given.
const DefaultGitHubLogin = "shed-ref"

// DefaultModelVariable is the model key's env variable when none is given.
const DefaultModelVariable = "ANTHROPIC_API_KEY"

// GitHubGate is a GitHub token to deliver at the gate.
type GitHubGate struct {
	Token string
	// Login is hosts.yml's user, and the Basic username at github.com and
	// gist.github.com (DefaultGitHubLogin when empty).
	Login string
}

// ModelKeyGate is a model API key to deliver at the gate.
type ModelKeyGate struct {
	Key string
	// Variable is the env variable that carries it in the shed
	// (DefaultModelVariable when empty).
	Variable string
}

// ParseHostMap reads "from=to,from2=to2": each built-in host from is
// replaced by to wherever the source writes it. Empty is no map.
func ParseHostMap(s string) (map[string]string, error) {
	out := map[string]string{}
	if s == "" {
		return out, nil
	}
	for _, pair := range strings.Split(s, ",") {
		from, to, ok := strings.Cut(pair, "=")
		if !ok || from == "" || to == "" {
			return nil, fmt.Errorf("host map entry %q is not from=to", pair)
		}
		out[from] = to
	}
	return out, nil
}

// host is h after the host map.
func (s *Source) host(h string) string {
	if to, ok := s.cfg.HostMap[h]; ok {
		return to
	}
	return h
}

// wireRule and wireCred are a gate credential's wire form.
type wireRule struct {
	Host     string `json:"host"`
	Header   string `json:"header"`
	Scheme   string `json:"scheme"`
	Username string `json:"username,omitempty"`
}

type wireCred struct {
	Name  string     `json:"name"`
	Value string     `json:"value"`
	Rules []wireRule `json:"rules"`
}

type wireItem struct {
	Name        string `json:"name"`
	Provider    string `json:"provider"`
	Kind        string `json:"kind"`
	Stage       int    `json:"stage,omitempty"`
	Base        string `json:"base,omitempty"`
	Path        string `json:"path,omitempty"`
	Mode        string `json:"mode,omitempty"`
	Content     string `json:"content,omitempty"`
	Variable    string `json:"variable,omitempty"`
	Value       string `json:"value,omitempty"`
	Fingerprint string `json:"fingerprint"`
}

// fingerprint is the same for the same content: sha256 of it, cut short.
func fingerprint(kind string, content []byte) string {
	h := sha256.Sum256(append([]byte(kind+"\x00"), content...))
	return "ref-" + hex.EncodeToString(h[:12])
}

func fileItem(name, provider, path string, content []byte) wireItem {
	return wireItem{
		Name: name, Provider: provider, Kind: "file", Stage: 1, Base: "home", Path: path, Mode: "0600",
		Content: base64.StdEncoding.EncodeToString(content), Fingerprint: fingerprint("file", content),
	}
}

// builtins are the built-in gate credentials' items and credentials.
func (s *Source) builtins() (items []wireItem, creds []wireCred) {
	if g := s.cfg.GitHub; g != nil && g.Token != "" {
		login := g.Login
		if login == "" {
			login = DefaultGitHubLogin
		}
		host := s.host(githubHost)
		hosts := fmt.Sprintf("%s:\n    users:\n        %s:\n            oauth_token: %s\n    git_protocol: https\n    oauth_token: %s\n    user: %s\n",
			host, login, g.Token, g.Token, login)
		var git strings.Builder
		for _, h := range []string{githubHost, gistHost} {
			fmt.Fprintf(&git, "[credential \"https://%s\"]\n\thelper =\n\thelper = !gh auth git-credential\n", s.host(h))
		}
		items = append(items,
			fileItem("github", "github", ".config/gh/hosts.yml", []byte(hosts)),
			fileItem("git-config", "git-config", ".config/git/config", []byte(git.String())))
		creds = append(creds, wireCred{Name: "github", Value: g.Token, Rules: []wireRule{
			{Host: s.host(githubHost), Header: "Authorization", Scheme: "basic", Username: login},
			{Host: s.host(gistHost), Header: "Authorization", Scheme: "basic", Username: login},
			{Host: s.host(githubAPI), Header: "Authorization", Scheme: "bearer"},
			{Host: s.host(codeloadHost), Header: "Authorization", Scheme: "bearer"},
			{Host: s.host(uploadsHost), Header: "Authorization", Scheme: "bearer"},
		}})
	}
	if m := s.cfg.ModelKey; m != nil && m.Key != "" {
		variable := m.Variable
		if variable == "" {
			variable = DefaultModelVariable
		}
		items = append(items, wireItem{
			Name: "api-keys." + strings.ToLower(variable), Provider: "api-keys", Kind: "env",
			Variable: variable, Value: m.Key, Fingerprint: fingerprint("env", []byte(m.Key)),
		})
		creds = append(creds, wireCred{Name: "anthropic-api-key", Value: m.Key, Rules: []wireRule{
			{Host: s.host(modelAPIHost), Header: "x-api-key", Scheme: "raw"},
		}})
	}
	return items, creds
}

// rawList splits a JSON list into its elements; ok is false when raw is not
// a list, an explicit null included (a canned file may hold what the server
// must refuse, sent as is).
func rawList(raw json.RawMessage) (out []json.RawMessage, ok bool) {
	if len(raw) == 0 {
		return nil, true
	}
	if bytes.Equal(bytes.TrimSpace(raw), []byte("null")) {
		return nil, false
	}
	if err := json.Unmarshal(raw, &out); err != nil {
		return nil, false
	}
	return out, true
}

// answerBody is the answer to req from the canned items and problems, the
// canned gate entries and the built-in credentials, in req's version (or
// AnswerVersion). The gate member goes out when there is any gate entry.
func (s *Source) answerBody(req *delivery.Request) ([]byte, error) {
	version := strconv.Itoa(req.Version)
	if s.cfg.AnswerVersion != "" {
		version = s.cfg.AnswerVersion
	}
	items, itemsOK := rawList(s.cfg.Canned.Items)
	problems, problemsOK := rawList(s.cfg.Canned.Problems)
	cannedGate, gateOK := rawList(s.cfg.Canned.Gate)
	if !itemsOK || !problemsOK || !gateOK {
		// Not lists: sent as they are, nothing added.
		return s.rawBody(req.ID, version), nil
	}
	bItems, bCreds := s.builtins()
	for _, it := range bItems {
		b, err := json.Marshal(it)
		if err != nil {
			return nil, err
		}
		items = append(items, b)
	}
	gate := append([]json.RawMessage(nil), cannedGate...)
	for _, c := range bCreds {
		b, err := json.Marshal(c)
		if err != nil {
			return nil, err
		}
		gate = append(gate, b)
	}
	var b bytes.Buffer
	fmt.Fprintf(&b, `{"version":%s,"id":%q,"items":`, version, req.ID)
	writeList(&b, items)
	b.WriteString(`,"problems":`)
	writeList(&b, problems)
	if len(gate) > 0 || len(s.cfg.Canned.Gate) > 0 {
		b.WriteString(`,"gate":`)
		writeList(&b, gate)
	}
	b.WriteString("}")
	return b.Bytes(), nil
}

// rawBody is the answer with the canned members exactly as written.
func (s *Source) rawBody(id, version string) []byte {
	items, problems := s.cfg.Canned.Items, s.cfg.Canned.Problems
	if len(items) == 0 {
		items = json.RawMessage("[]")
	}
	if len(problems) == 0 {
		problems = json.RawMessage("[]")
	}
	var b bytes.Buffer
	fmt.Fprintf(&b, `{"version":%s,"id":%q,"items":`, version, id)
	b.Write(items)
	b.WriteString(`,"problems":`)
	b.Write(problems)
	if len(s.cfg.Canned.Gate) > 0 {
		b.WriteString(`,"gate":`)
		b.Write(s.cfg.Canned.Gate)
	}
	b.WriteString("}")
	return b.Bytes()
}

func writeList(b *bytes.Buffer, list []json.RawMessage) {
	b.WriteString("[")
	for i, el := range list {
		if i > 0 {
			b.WriteString(",")
		}
		b.Write(el)
	}
	b.WriteString("]")
}
