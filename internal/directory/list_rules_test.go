package directory

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"net/http"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/charliek/shed/internal/config"
	"github.com/charliek/shed/internal/netrules"
	"github.com/charliek/shed/internal/users"
)

// rulesBody is a good answer with one user and rules as given (omitted
// when ""), written as text so that a member's spelling is kept.
func rulesBody(rules string) []byte {
	member := ""
	if rules != "" {
		member = `"rules":` + rules + `,`
	}
	return []byte(`{"contract":1,"organization":"example","version":"` + strings.Repeat("0123456789abcdef", 4) +
		`","generated_at":"2026-11-16T06:00:00Z",` + member +
		`"users":[{"name":"ada","admin":true,"keys":[{"key":"ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIBy7bQtK7HKLg24Jda/ypO5MK6DYapUE7szlye2w4Phe","label":"laptop"}]}]}`)
}

// rulesV1 is a member of version 1 holding every member, with an entry
// whose empty paths and methods the normal form leaves out, a repeated port
// it keeps, and an empty rule set.
const rulesV1 = `{"version":1,"revision":7,"rule_sets":{"team-git":{"allow":[{"host":"git.example.test","paths":["/team/*"],"methods":["GET","POST"]},{"host":"api.git.example.test","ports":[443,443]}]},"packages":{"allow":[{"host":"packages.example.test","paths":[],"methods":[]},{"host":"*.files.example.test"}]},"empty":{"allow":[]}},"people":{"default_mode":"gated","default_rule_sets":["team-git"],"modes":["gated","none"],"published_rule_sets_only":true}}`

// TestDecodeListRulesBoundary holds DecodeList to the version-1 boundary's
// table, row by row: a client stating 1 reads rules by its version; a
// client stating 0 ignores the member whole, whatever it holds, exactly as
// before.
func TestDecodeListRulesBoundary(t *testing.T) {
	const minimal = `"revision":1,"rule_sets":{},"people":{}`
	for _, tc := range []struct {
		name, rules string
		code        netrules.Code // "" with held false: nothing published
		held        bool          // a member of version 1 is held
	}{
		{name: "no rules"},
		{name: "version 0", rules: `{"version":0}`},
		{name: "version 0 beside other members", rules: `{"version":0,"rule_sets":{"a":1,"a":2},"people":null,"x":[1e400]}`},
		{name: "not an object", rules: `[{"version":1}]`, code: netrules.CodeJSON},
		{name: "a string", rules: `"1"`, code: netrules.CodeJSON},
		{name: "null", rules: `null`, code: netrules.CodeJSON},
		{name: "version missing", rules: `{` + minimal + `}`, code: netrules.CodeVersion},
		{name: "version named twice", rules: `{"version":0,"version":0}`, code: netrules.CodeJSON},
		{name: "version named twice, escaped", rules: `{"version":0,"ver\u0073ion":1,` + minimal + `}`, code: netrules.CodeJSON},
		{name: "version named twice, both escaped", rules: `{"\u0076ersion":1,"versio\u006e":1,` + minimal + `}`, code: netrules.CodeJSON},
		{name: "version escaped", rules: `{"\u0076ersion":1,` + minimal + `}`, held: true},
		{name: "version null", rules: `{"version":null,` + minimal + `}`, code: netrules.CodeJSON},
		{name: "version 1.0", rules: `{"version":1.0,` + minimal + `}`, code: netrules.CodeVersion},
		{name: "version 1e0", rules: `{"version":1e0,` + minimal + `}`, code: netrules.CodeVersion},
		{name: "version -1", rules: `{"version":-1,` + minimal + `}`, code: netrules.CodeVersion},
		{name: "version -0", rules: `{"version":-0,` + minimal + `}`, code: netrules.CodeVersion},
		{name: "version a string", rules: `{"version":"1",` + minimal + `}`, code: netrules.CodeVersion},
		{name: "version 1", rules: `{"version":1,` + minimal + `}`, held: true},
		{name: "version 2", rules: `{"version":2,` + minimal + `}`, code: netrules.CodeVersion},
	} {
		t.Run(tc.name, func(t *testing.T) {
			body := rulesBody(tc.rules)
			l, err := DecodeList(body, worldOrg, 1)
			switch {
			case tc.code != "":
				checkRefusal(t, "stated 1", err, tc.code)
			case err != nil:
				t.Fatalf("stated 1: refused: %v", err)
			case tc.held != (l.Rules != nil):
				t.Errorf("stated 1: rules held = %v, want %v", l.Rules != nil, tc.held)
			}
			l, err = DecodeList(body, worldOrg, 0)
			if err != nil || l.Rules != nil {
				t.Errorf("stated 0: %v, rules %v: want the member ignored whole", err, l)
			}
		})
	}
}

// TestDecodeListRulesVersion1 checks a member of version 1 is held exactly:
// its revision, every rule set and entry in normal form (an empty paths or
// methods left out, a repeated port kept), its people, its bytes as
// received and their SHA-256.
func TestDecodeListRulesVersion1(t *testing.T) {
	l, err := DecodeList(rulesBody(rulesV1), worldOrg, 1)
	if err != nil {
		t.Fatal(err)
	}
	m := l.Rules
	if m == nil {
		t.Fatal("no rules held")
	}
	if m.Version != 1 || m.Revision != 7 {
		t.Errorf("version %d revision %d, want 1 and 7", m.Version, m.Revision)
	}
	if !bytes.Equal(m.Raw, []byte(rulesV1)) {
		t.Errorf("raw\n got %s\nwant %s", m.Raw, rulesV1)
	}
	if m.Digest != sha256.Sum256([]byte(rulesV1)) {
		t.Errorf("digest is not the SHA-256 of the member's bytes")
	}
	got, err := m.NormalForm()
	if err != nil {
		t.Fatal(err)
	}
	const want = `{"people":{"modes":["gated","none"],"default_mode":"gated","default_rule_sets":["team-git"],"published_rule_sets_only":true},"revision":7,` +
		`"rule_sets":{"empty":{"allow":[]},"packages":{"allow":[{"host":"packages.example.test"},{"host":"*.files.example.test"}]},` +
		`"team-git":{"allow":[{"host":"git.example.test","paths":["/team/*"],"methods":["GET","POST"]},{"host":"api.git.example.test","ports":[443,443]}]}},"version":1}`
	if string(got) != want {
		t.Errorf("normal form\n got %s\nwant %s", got, want)
	}
	// The members the normal form leaves out mean the same as absent: a
	// member written without them is held the same, with another digest.
	same := strings.Replace(rulesV1, `,"paths":[],"methods":[]`, ``, 1)
	l2, err := DecodeList(rulesBody(same), worldOrg, 1)
	if err != nil {
		t.Fatal(err)
	}
	if got2, _ := l2.Rules.NormalForm(); string(got2) != want || l2.Rules.Digest == m.Digest {
		t.Errorf("without the empty members: %s (digest equal %v), want the same normal form and another digest", got2, l2.Rules.Digest == m.Digest)
	}
	// The digest is over the bytes as received, never a re-encoding: the
	// same member with other whitespace or key spacing has its own bytes,
	// each digest is the SHA-256 of exactly those, and they all differ.
	var indented bytes.Buffer
	if err := json.Indent(&indented, []byte(rulesV1), "", "  "); err != nil {
		t.Fatal(err)
	}
	digests := map[[32]byte]string{m.Digest: "as written"}
	for name, variant := range map[string]string{
		"indented":            indented.String(),
		"spaced keys":         strings.ReplaceAll(rulesV1, `":`, `" : `),
		"spaced after commas": strings.ReplaceAll(rulesV1, `,"`, `, "`),
		"inside the braces":   "{\n\t " + strings.TrimSuffix(strings.TrimPrefix(rulesV1, "{"), "}") + " \n}",
	} {
		lv, err := DecodeList(rulesBody(variant), worldOrg, 1)
		if err != nil || lv.Rules == nil {
			t.Fatalf("%s: %v, rules %v", name, err, lv)
		}
		if !bytes.Equal(lv.Rules.Raw, []byte(variant)) {
			t.Errorf("%s: raw\n got %q\nwant %q", name, lv.Rules.Raw, variant)
		}
		if lv.Rules.Digest != sha256.Sum256([]byte(variant)) {
			t.Errorf("%s: digest is not the SHA-256 of its exact bytes", name)
		}
		if got, _ := lv.Rules.NormalForm(); string(got) != want {
			t.Errorf("%s: normal form %s, want the same as written", name, got)
		}
		if other, ok := digests[lv.Rules.Digest]; ok {
			t.Errorf("%s: the same digest as %s", name, other)
		}
		digests[lv.Rules.Digest] = name
	}
	empty, err := netrules.DecodeMember([]byte(`{"version":1,"revision":2,"rule_sets":{},"people":{"default_rule_sets":[],"published_rule_sets_only":false}}`), 1)
	if err != nil {
		t.Fatal(err)
	}
	if got, _ := empty.NormalForm(); string(got) != `{"people":{},"revision":2,"rule_sets":{},"version":1}` {
		t.Errorf("an empty people in normal form: %s", got)
	}
}

// TestRulesHeadersSent checks every GET /v1/directory carries the three
// rules headers, once each, with the pair RulesRevisions answers, read once
// for the pull: the retry after a 401 sends the same pair, though the
// callback would now answer another.
func TestRulesHeadersSent(t *testing.T) {
	for _, tc := range []struct {
		name              string
		accepted, inForce uint64
	}{
		{"the highest revision", netrules.MaxRevision, netrules.MaxRevision},
		{"in force below accepted", netrules.MaxRevision, 5},
		{"none", 0, 0},
	} {
		t.Run(tc.name, func(t *testing.T) {
			fs := newFakeService(t)
			unauthorized := served{status: http.StatusUnauthorized, header: http.Header{"Www-Authenticate": {`Bearer error="invalid_token"`}}, body: []byte(`{"error":{"code":"invalid_token","message":"m"}}`)}
			fs.tokens = []served{goodToken, goodToken}
			fs.directory = []served{unauthorized, {status: 200, header: http.Header{"Content-Type": {"application/json"}}, body: rulesBody(rulesV1)}}
			calls := 0
			clock := worldClock
			c := fs.clientWith(t, ClientConfig{
				Organization: worldOrg, Now: fixedClock(&clock), StatedRulesVersion: 1,
				RulesRevisions: func() (uint64, uint64) {
					calls++
					if calls > 1 {
						return 1, 1
					}
					return tc.accepted, tc.inForce
				},
			})
			p, err := c.Pull(context.Background())
			if err != nil {
				t.Fatal(err)
			}
			if p.List.Rules == nil || p.List.Rules.Revision != 7 {
				t.Errorf("rules not held: %+v", p.List.Rules)
			}
			if calls != 1 || len(fs.dirHeader) != 2 {
				t.Fatalf("RulesRevisions called %d times for %d directory requests, want once for 2", calls, len(fs.dirHeader))
			}
			for i, h := range fs.dirHeader {
				checkRulesHeaders(t, i, h, "1", strconv.FormatUint(tc.accepted, 10), strconv.FormatUint(tc.inForce, 10))
			}
		})
	}
}

// TestRulesRevisionsUnstatable checks a pair of revisions the headers
// cannot carry (above netrules.MaxRevision, or in force above accepted)
// fails the pull, KindInternal, before any request is sent: no token
// request and no directory request.
func TestRulesRevisionsUnstatable(t *testing.T) {
	for _, tc := range []struct {
		name              string
		accepted, inForce uint64
	}{
		{"accepted above the highest", netrules.MaxRevision + 1, 0},
		{"both above the highest", netrules.MaxRevision + 1, netrules.MaxRevision + 1},
		{"the largest", ^uint64(0), 1},
		{"in force above accepted", 7, 8},
		{"in force with none accepted", 0, 1},
	} {
		t.Run(tc.name, func(t *testing.T) {
			fs := newFakeService(t)
			fs.directory = []served{{status: 200, header: http.Header{"Content-Type": {"application/json"}}, body: rulesBody(rulesV1)}}
			clock := worldClock
			c := fs.clientWith(t, ClientConfig{
				Organization: worldOrg, Now: fixedClock(&clock), StatedRulesVersion: 1,
				RulesRevisions: func() (uint64, uint64) { return tc.accepted, tc.inForce },
			})
			_, err := c.Pull(context.Background())
			if err == nil {
				t.Fatal("a good pull")
			}
			f := asFailure(t, err)
			if f.Kind != KindInternal || f.Step != StepDirectory {
				t.Errorf("%s %s: %v, want directory internal", f.Step, f.Kind, err)
			}
			if n := len(fs.tokenForms) + len(fs.dirHeader); n != 0 {
				t.Errorf("%d requests sent, want none", n)
			}
		})
	}
}

// TestRulesHeadersProduction checks a client given no rules options (as
// production builds it: a server that states no version) sends 0 on each
// of the three headers, and ignores a rules member it is sent.
func TestRulesHeadersProduction(t *testing.T) {
	fs := newFakeService(t)
	fs.directory = []served{{status: 200, header: http.Header{"Content-Type": {"application/json"}}, body: rulesBody(`{"version":2,"bogus":null}`)}}
	p, err := fs.client(t, worldOrg).Pull(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	if p.List.Rules != nil {
		t.Errorf("rules held by a client that states 0")
	}
	checkRulesHeaders(t, 0, fs.dirHeader[0], "0", "0", "0")
}

func checkRulesHeaders(t *testing.T, i int, h http.Header, version, accepted, inForce string) {
	t.Helper()
	for name, want := range map[string]string{
		HeaderRulesVersion:          version,
		HeaderRulesRevisionAccepted: accepted,
		HeaderRulesRevisionInForce:  inForce,
	} {
		if got := h.Values(name); len(got) != 1 || got[0] != want {
			t.Errorf("request %d: %s %q, want %q once", i, name, got, want)
		}
	}
}

// TestStatedRulesVersionBounds checks a client, and a runtime, states only
// a version it enforces: 0 or netrules.StatedVersion; any other is refused
// when it is built.
func TestStatedRulesVersionBounds(t *testing.T) {
	for v, ok := range map[int]bool{-1: false, 0: true, netrules.StatedVersion: true, netrules.StatedVersion + 1: false, 999: false} {
		_, err := NewClient(ClientConfig{Enrolment: worldEnrolment(t, worldIssuer), Organization: worldOrg, StatedRulesVersion: v})
		if (err == nil) != ok {
			t.Errorf("client stating %d: %v, want accepted %v", v, err, ok)
		}
		line, _ := newTestKey(t)
		lookup := mustLookup(t, LookupOptions{LocalAdmins: map[string]config.UserConfig{"ops": localAdmin(line)}}, nil)
		rt, err := NewRuntime(RuntimeOptions{
			Lookup: lookup, StateDir: filepath.Join(t.TempDir(), "directory"), Issuer: worldIssuer,
			Refresh: time.Hour, Trust: 72 * time.Hour, StatedRulesVersion: v,
		})
		if (err == nil) != ok {
			t.Errorf("runtime stating %d: %v, want accepted %v", v, err, ok)
		}
		if rt != nil {
			rt.cancel()
		}
	}
}

// TestRulesRefusalNamesNoValue checks a refusal names its fault by position
// only: a member that holds the access token the client sent (a long one,
// longer than any truncation) or a newline, in a path, a method, a host, a
// set's name, a member's name or a name it lists, is refused with neither
// the token (nor its first 16 bytes) nor the newline in the failure's text,
// which is what the status shows, nor in the line the runtime logs.
func TestRulesRefusalNamesNoValue(t *testing.T) {
	tok := "tok" + strings.Repeat("Zq9", 100)
	head := tok[:16]
	set := func(name, allow string) string {
		return `{"version":1,"revision":1,"rule_sets":{` + name + `:{"allow":[` + allow + `]}},"people":{}}`
	}
	for _, tc := range []struct {
		name, rules string
		code        netrules.Code
	}{
		{"a path", set(`"s"`, `{"host":"git.example.test","paths":["/`+tok+`?"]}`), netrules.CodeEntry},
		{"a path given twice", set(`"s"`, `{"host":"git.example.test","paths":["/`+tok[:200]+`","/`+tok[:200]+`"]}`), netrules.CodeEntry},
		{"a method", set(`"s"`, `{"host":"git.example.test","methods":["`+tok+`"]}`), netrules.CodeEntry},
		{"a method given twice", set(`"s"`, `{"host":"git.example.test","methods":["`+strings.ToUpper(tok[:32])+`","`+strings.ToUpper(tok[:32])+`"]}`), netrules.CodeEntry},
		{"a host", set(`"s"`, `{"host":"`+tok+`.example.test"}`), netrules.CodeEntry},
		{"a wildcard host", set(`"s"`, `{"host":"*.`+tok+`\n"}`), netrules.CodeEntry},
		{"a set's name", set(`"bad\n`+tok+`"`, ``), netrules.CodeSetName},
		{"a good set's name, a bad entry", set(`"`+strings.ToLower(tok[:30])+`"`, `{"host":"git.example.test","ports":[443],"paths":["/a\n"]}`), netrules.CodeEntry},
		{"a null under a set's name", set(`"bad\n`+tok+`"`, `null`), netrules.CodeJSON},
		{"a member the contract does not give", `{"version":1,"revision":1,"rule_sets":{},"people":{},"bad\n` + tok + `":1}`, netrules.CodeMember},
		{"a null under a member the contract does not give", `{"version":1,"revision":1,"rule_sets":{},"people":{},"bad\n` + tok + `":{"x":null}}`, netrules.CodeJSON},
		{"a member given twice", `{"version":1,"revision":1,"rule_sets":{},"people":{},"bad\n` + tok + `":1,"bad\n` + tok + `":2}`, netrules.CodeJSON},
		{"a mode", `{"version":1,"revision":1,"rule_sets":{},"people":{"modes":["` + tok + `\n"]}}`, netrules.CodeMode},
		{"a default mode", `{"version":1,"revision":1,"rule_sets":{},"people":{"default_mode":"` + tok + `\n"}}`, netrules.CodeDefaultMode},
		{"a default rule set", `{"version":1,"revision":1,"rule_sets":{},"people":{"default_rule_sets":["` + tok + `\n"]}}`, netrules.CodeDefaultRuleSets},
	} {
		t.Run(tc.name, func(t *testing.T) {
			fs := newFakeService(t)
			fs.tokens = []served{{status: http.StatusOK, header: goodToken.header,
				body: []byte(`{"access_token":"` + tok + `","token_type":"bearer","expires_in":600,"scope":"directory:read"}`)}}
			fs.directory = []served{{status: 200, header: http.Header{"Content-Type": {"application/json"}}, body: rulesBody(tc.rules)}}
			_, err := fs.statedClient(t, worldOrg, 1).Pull(context.Background())
			if err == nil {
				t.Fatal("a good pull")
			}
			f := asFailure(t, err)
			if f.Rules != tc.code {
				t.Errorf("refused %q, want %q: %v", f.Rules, tc.code, err)
			}
			_, line, _ := describeFailure(f, err, worldClock, users.DirectoryListNone)
			for what, text := range map[string]string{"the failure": err.Error(), "the log line": line} {
				if strings.Contains(text, head) || strings.Contains(text, strings.ToLower(head)) || strings.Contains(text, strings.ToUpper(head)) || strings.ContainsAny(text, "\n\r") || strings.Contains(text, CredentialMarker) {
					t.Errorf("%s names a value: %q", what, text)
				}
			}
		})
	}
}

// TestRulesRefusedPull checks an answer refused for its rules member is a
// failed pull that names the refusal's code, matched by ErrRulesRefused,
// and that the same answer is good to a client stating 0.
func TestRulesRefusedPull(t *testing.T) {
	body := rulesBody(`{"version":1,"revision":7,"rule_sets":{"s":{"allow":[{"host":"*.files.example.test","ports":[22]}]}},"people":{}}`)
	fs := newFakeService(t)
	fs.directory = []served{{status: 200, header: http.Header{"Content-Type": {"application/json"}}, body: body}}
	_, err := fs.statedClient(t, worldOrg, 1).Pull(context.Background())
	if err == nil {
		t.Fatal("a good pull")
	}
	f := asFailure(t, err)
	if f.Kind != KindBadAnswer || f.Rules != netrules.CodeEntry || !errors.Is(err, ErrRulesRefused) {
		t.Errorf("kind %s rules %q is %v: %v, want bad-answer, entry, ErrRulesRefused", f.Kind, f.Rules, errors.Is(err, ErrRulesRefused), err)
	}
	if !strings.Contains(err.Error(), "rules_refused:entry") {
		t.Errorf("%q does not name rules_refused:entry", err)
	}
	// Scrubbed text keeps the code (the token is in the refused host).
	other := asFailure(t, scrub(&Failure{Err: &netrules.Refusal{Code: netrules.CodeEntry, Detail: "opaque-token"}, Rules: netrules.CodeEntry}, "opaque-token"))
	if other.Rules != netrules.CodeEntry || !errors.Is(other, ErrRulesRefused) {
		t.Errorf("scrubbed: rules %q, is %v", other.Rules, errors.Is(other, ErrRulesRefused))
	}
	if _, err := classifyServed(served{status: 200, header: http.Header{}, body: body}, worldOrg, 0); err != nil {
		t.Errorf("stated 0: %v, want the member ignored", err)
	}
	if _, err := classifyServed(served{status: 200, header: http.Header{}, body: rulesBody(rulesV1)}, worldOrg, 1); err != nil {
		t.Errorf("a member the client accepts: %v", err)
	}
}

// TestRulesClientFixturesTurnOnStated checks each failed client fixture
// that states a version fails for its rules member alone: the failure names
// a code, and the same answer read by a client stating 0 is good.
func TestRulesClientFixturesTurnOnStated(t *testing.T) {
	n := 0
	for _, rel := range fixtureFiles(t, "fixtures/client", ".json") {
		c := loadClientFixture(t, rel)
		if c.Stated == nil || c.Expect.Result != "failed" {
			continue
		}
		n++
		s := c.served(t)
		_, err := classifyServed(s, worldOrg, c.stated())
		if f, ok := err.(*Failure); !ok || f.Rules == "" {
			t.Errorf("%s: %v is not a refusal of the rules member", c.Name, err)
		}
		if _, err := classifyServed(s, worldOrg, 0); err != nil {
			t.Errorf("%s: stated 0: %v, want a good pull", c.Name, err)
		}
	}
	if n == 0 {
		t.Fatal("no failed fixture states a version")
	}
}

// TestKeptCopyKeepsRules checks the kept copy carries the rules member
// through users.json unchanged: read back by a runtime stating the same
// version, its list holds the member with the same bytes and digest; read
// back stating 0, none.
func TestKeptCopyKeepsRules(t *testing.T) {
	body := rulesBody(rulesV1)
	l, err := DecodeList(body, worldOrg, 1)
	if err != nil {
		t.Fatal(err)
	}
	e := worldEnrolment(t, worldIssuer)
	data, err := marshalCopy(e, &Pull{List: l, Body: body, FetchedAt: worldClock})
	if err != nil {
		t.Fatal(err)
	}
	now := worldClock.Add(time.Hour)
	c, err := parseCopy(data, e, worldOrg, 1, 72*time.Hour, now)
	if err != nil {
		t.Fatal(err)
	}
	got := c.list.Rules
	if got == nil || !bytes.Equal(got.Raw, l.Rules.Raw) || got.Digest != l.Rules.Digest {
		t.Fatalf("the copy's rules %+v, want the pull's", got)
	}
	a, _ := got.NormalForm()
	b, _ := l.Rules.NormalForm()
	if !bytes.Equal(a, b) {
		t.Errorf("the copy's rules\n got %s\nwant %s", a, b)
	}
	c, err = parseCopy(data, e, worldOrg, 0, 72*time.Hour, now)
	if err != nil || c.list.Rules != nil {
		t.Errorf("stated 0: %v, rules %v: want none", err, c.list.Rules)
	}
}

// TestRuntimeStatesItsVersion checks the runtime's client states the
// runtime's version (RuntimeOptions.StatedRulesVersion), 0 when unset.
func TestRuntimeStatesItsVersion(t *testing.T) {
	for _, v := range []int{0, netrules.StatedVersion} {
		line, _ := newTestKey(t)
		lookup := mustLookup(t, LookupOptions{LocalAdmins: map[string]config.UserConfig{"ops": localAdmin(line)}}, nil)
		rt, err := NewRuntime(RuntimeOptions{
			Lookup: lookup, StateDir: filepath.Join(t.TempDir(), "directory"), Issuer: worldIssuer,
			Refresh: time.Hour, Trust: 72 * time.Hour, StatedRulesVersion: v,
		})
		if err != nil {
			t.Fatal(err)
		}
		c, err := rt.clientFor(worldEnrolment(t, worldIssuer))
		if err != nil {
			t.Fatal(err)
		}
		if c.stated != v {
			t.Errorf("runtime stating %d: its client states %d", v, c.stated)
		}
		rt.cancel()
	}
}

// TestClientFixturesStatingOne reads every client fixture that states no
// version as a client stating 1 would: none of them carries a member of
// version 1 or a rules member such a client refuses, so each classifies
// the same and holds no rules.
func TestClientFixturesStatingOne(t *testing.T) {
	for _, rel := range fixtureFiles(t, "fixtures/client", ".json") {
		c := loadClientFixture(t, rel)
		if c.Stated != nil {
			continue
		}
		p, err := classifyServed(c.served(t), worldOrg, 1)
		c.check(t, "stating 1", p, err)
		if err == nil && p.List.Rules != nil {
			t.Errorf("%s: stating 1, rules held", c.Name)
		}
	}
}
