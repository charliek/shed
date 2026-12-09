package refsource

import (
	"bytes"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"strconv"
	"strings"

	"github.com/charliek/shed/internal/delivery"
)

// Version 3 (gate credentials). The reference source can deliver two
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

// member is one member of a canned element as walk reads it: its depth
// (0: the element's own), its name ("" for a list's element) and, for a
// string, its decoded text.
type member struct {
	depth    int
	name     string
	text     string
	isString bool
}

// errNotInspectable is a canned element walk cannot read for certain: not
// one JSON object, a member name given twice in one object (a decoder
// would keep one of them), or, flat, a member whose value is an object or
// a list.
var errNotInspectable = errors.New("not inspectable")

// walk reads raw, one canned element, with a token stream, so nothing in
// it is read twice or skipped: every member, at every depth, with its name
// and, for a string, its decoded text. flat refuses a member that is an
// object or a list (an item's or a problem's: the server refuses them, but
// on a version 2 stream they would go out).
func walk(raw json.RawMessage, flat bool) ([]member, error) {
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.UseNumber()
	tok, err := dec.Token()
	if err != nil || tok != json.Delim('{') {
		return nil, errNotInspectable
	}
	var out []member
	if err := walkObject(dec, 0, flat, &out); err != nil {
		return nil, err
	}
	if _, err := dec.Token(); err != io.EOF {
		return nil, errNotInspectable
	}
	return out, nil
}

// walkObject reads an object's members, its opening brace read.
func walkObject(dec *json.Decoder, depth int, flat bool, out *[]member) error {
	seen := map[string]bool{}
	for dec.More() {
		k, err := dec.Token()
		if err != nil {
			return errNotInspectable
		}
		name, _ := k.(string)
		if seen[name] {
			return errNotInspectable
		}
		seen[name] = true
		if err := walkValue(dec, depth, name, flat, out); err != nil {
			return err
		}
	}
	if _, err := dec.Token(); err != nil {
		return errNotInspectable
	}
	return nil
}

// walkValue reads one value, of a member named name at depth.
func walkValue(dec *json.Decoder, depth int, name string, flat bool, out *[]member) error {
	tok, err := dec.Token()
	if err != nil {
		return errNotInspectable
	}
	m := member{depth: depth, name: name}
	if text, ok := tok.(string); ok {
		m.text, m.isString = text, true
	}
	*out = append(*out, m)
	switch tok {
	case json.Delim('{'):
		if flat {
			return errNotInspectable
		}
		return walkObject(dec, depth+1, flat, out)
	case json.Delim('['):
		if flat {
			return errNotInspectable
		}
		for dec.More() {
			if err := walkValue(dec, depth+1, "", flat, out); err != nil {
				return err
			}
		}
		if _, err := dec.Token(); err != nil {
			return errNotInspectable
		}
	}
	return nil
}

// gateValues are the values of the canned gate entries and of the built-in
// credentials; ok is false when a canned entry cannot be read for certain
// for its value: walk refuses it, its value is not one string member named
// exactly value, or another of its members is named value in another case
// (a decoder matching names without case would read that one).
func gateValues(canned []json.RawMessage, builtin []wireCred) (out []string, ok bool) {
	for _, raw := range canned {
		members, err := walk(raw, false)
		if err != nil {
			return nil, false
		}
		var value *string
		for _, m := range members {
			if m.depth != 0 || !strings.EqualFold(m.name, "value") {
				continue
			}
			if m.name != "value" || !m.isString {
				return nil, false
			}
			value = &m.text
		}
		if value == nil {
			return nil, false
		}
		if *value != "" {
			out = append(out, *value)
		}
	}
	for _, c := range builtin {
		out = append(out, c.Value)
	}
	return out, true
}

// ErrFailClosed is a version 2 answer the source will not send: its canned
// input cannot be read well enough to be sure no gate value goes out in it
// (P1(b)). The source sends nothing and stops.
var ErrFailClosed = errors.New("the canned answer cannot be inspected for gate values: nothing is sent on a version 2 stream")

// heldBackProvider is the provider a held-back item's or problem's
// missing_input problem names when its own cannot be shown.
const heldBackProvider = "refsource"

// heldBackMessage is every held-back item's and problem's message.
const heldBackMessage = "held at the gate: not sent on a version 2 stream"

// inspect reports whether a canned item or problem (raw) holds a gate value
// anywhere, as the server's leftover rule looks (delivery.GateScanner: its
// views and forms): its whole text, and, read by walk, every member's name
// and string value, and a file's content decoded as the server decodes it
// (a content the server would not decode is held back). provider is its
// provider; ok is false when walk cannot read it for certain (not one
// object, a member name given twice, a member that is an object or a list),
// so it cannot be inspected.
func inspect(raw json.RawMessage, sc *delivery.GateScanner) (provider string, holds, ok bool) {
	members, err := walk(raw, true)
	if err != nil {
		return "", false, false
	}
	holds = sc.Holds(string(raw))
	for _, m := range members {
		if sc.Holds(m.name) {
			holds = true
		}
		if !m.isString {
			continue
		}
		if m.name == "provider" {
			provider = m.text
		}
		if sc.Holds(m.text) {
			holds = true
		}
		if m.name == "content" {
			b, ok := serverDecoded(m.text)
			if !ok || sc.Holds(string(b)) {
				holds = true
			}
		}
	}
	return provider, holds, true
}

// serverDecoded is a file's content as the server decodes it: padded
// standard base64, strictly, with no line break; ok is false when the
// server would not decode it.
func serverDecoded(content string) ([]byte, bool) {
	if strings.ContainsAny(content, "\r\n") {
		return nil, false
	}
	b, err := base64.StdEncoding.Strict().DecodeString(content)
	return b, err == nil
}

// heldBack is the missing_input problem for a held-back item or problem:
// its provider when that is a valid name holding no value, else a fixed
// one; the message fixed. The problem is inspected too: one holding a
// value (it cannot, but nothing is sent unchecked) is ErrFailClosed.
func heldBack(provider string, sc *delivery.GateScanner) (json.RawMessage, error) {
	if !delivery.ValidName(provider) || sc.Holds(provider) {
		provider = heldBackProvider
	}
	p, err := json.Marshal(map[string]string{"provider": provider, "code": "missing_input", "message": heldBackMessage})
	if err != nil {
		return nil, err
	}
	if _, holds, ok := inspect(p, sc); !ok || holds {
		return nil, ErrFailClosed
	}
	return p, nil
}

// answerBody is the answer to req from the canned items and problems, the
// canned gate entries and the built-in credentials. The gate member goes
// out only on a version 3 request on a version 3 stream (or with
// GateOnV2). Otherwise (P1(b)) every item and every problem that holds a
// gate value in any member, in any of the forms the server's leftover rule
// knows, is held back, with a fixed missing_input problem in its place; and
// canned input that cannot be inspected is not sent at all (ErrFailClosed).
func (s *Source) answerBody(req *delivery.Request, streamVersion int) ([]byte, error) {
	version := strconv.Itoa(req.Version)
	if s.cfg.AnswerVersion != "" {
		version = s.cfg.AnswerVersion
	}
	gateOn := (req.Version == delivery.VersionGate && streamVersion == delivery.VersionGate) || s.cfg.GateOnV2

	items, itemsOK := rawList(s.cfg.Canned.Items)
	problems, problemsOK := rawList(s.cfg.Canned.Problems)
	cannedGate, gateOK := rawList(s.cfg.Canned.Gate)
	bItems, bCreds := s.builtins()
	protect := len(s.cfg.Canned.Gate) > 0 || len(bCreds) > 0
	if !itemsOK || !problemsOK || !gateOK {
		if !gateOn && protect {
			return nil, ErrFailClosed
		}
		// Not lists: sent as they are, nothing added.
		return s.rawBody(req.ID, version, gateOn), nil
	}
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
	if !gateOn && protect {
		values, ok := gateValues(cannedGate, bCreds)
		if !ok {
			return nil, ErrFailClosed
		}
		sc := delivery.NewGateScanner(values)
		var keptItems, keptProblems, added []json.RawMessage
		for _, list := range []struct {
			in   []json.RawMessage
			kept *[]json.RawMessage
		}{{items, &keptItems}, {problems, &keptProblems}} {
			for _, el := range list.in {
				provider, holds, ok := inspect(el, sc)
				if !ok {
					return nil, ErrFailClosed
				}
				if !holds {
					*list.kept = append(*list.kept, el)
					continue
				}
				p, err := heldBack(provider, sc)
				if err != nil {
					return nil, err
				}
				added = append(added, p)
			}
		}
		items, problems = keptItems, append(keptProblems, added...)
	}
	var b bytes.Buffer
	fmt.Fprintf(&b, `{"version":%s,"id":%q,"items":`, version, req.ID)
	writeList(&b, items)
	b.WriteString(`,"problems":`)
	writeList(&b, problems)
	if gateOn && (len(gate) > 0 || len(s.cfg.Canned.Gate) > 0) {
		b.WriteString(`,"gate":`)
		writeList(&b, gate)
	}
	b.WriteString("}")
	return b.Bytes(), nil
}

// rawBody is the answer with the canned members exactly as written.
func (s *Source) rawBody(id, version string, gateOn bool) []byte {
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
	if gateOn && len(s.cfg.Canned.Gate) > 0 {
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
