package refserver

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"
)

// The organization's rules (the directory contract, "Rules, version 1"):
// the request headers, the answer the table of "What the service sends"
// gives, 503 RULES_SERVER_AHEAD, the list's version, and rules.json and
// rules-member.json in a control directory.

// testSets and testPeople are a document that is not empty.
const (
	testSets   = `{"team-git":{"allow":[{"host":"git.example.test","paths":["/team/*"],"methods":["GET"]}]},"packages":{"allow":[{"host":"packages.example.test"}]}}`
	testPeople = `{"default_mode":"gated","default_rule_sets":["team-git"],"modes":["gated","none"],"published_rule_sets_only":true}`
)

func published(rev uint64, sets, people string, servers map[string]string) Rules {
	r := Rules{Revision: rev, Document: RulesDocument{RuleSets: json.RawMessage(sets), People: json.RawMessage(people)}}
	for name, p := range servers {
		if r.Document.Servers == nil {
			r.Document.Servers = map[string]json.RawMessage{}
		}
		r.Document.Servers[name] = json.RawMessage(p)
	}
	return r
}

// cleared is the empty document rules.clear stores.
func cleared(rev uint64) Rules { return published(rev, `{}`, `{}`, nil) }

// pullWith pulls srv-a's list with the given request headers (each value
// its own header line).
func (s *scenario) pullWith(headers map[string][]string) *httptest.ResponseRecorder {
	req := httptest.NewRequest(http.MethodGet, pathDirectory, nil)
	req.Header.Set("Authorization", "Bearer "+s.signBearer(s.bearerParts(srvA)))
	for name, vals := range headers {
		for _, v := range vals {
			req.Header.Add(name, v)
		}
	}
	return s.do(req)
}

// states is the three rules headers, each once.
func states(version, accepted, inForce string) map[string][]string {
	return map[string][]string{
		headerRulesVersion:  {version},
		headerRulesAccepted: {accepted},
		headerRulesInForce:  {inForce},
	}
}

// answer is a 200's rules member (its exact bytes) and its number of users.
func answer(t *testing.T, rec *httptest.ResponseRecorder) (rules string, users int, version string) {
	t.Helper()
	if rec.Code != http.StatusOK {
		t.Fatalf("%d %s, want 200", rec.Code, rec.Body)
	}
	var body struct {
		Rules   json.RawMessage `json:"rules"`
		Users   []any           `json:"users"`
		Version string          `json:"version"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &body); err != nil {
		t.Fatal(err)
	}
	return string(body.Rules), len(body.Users), body.Version
}

// TestRulesAnswerTable holds the answer to the table of "What the service
// sends", row by row, for a server that states 0, 1 and 999: never
// published, a document that is not empty, and the empty document (after a
// clear, or stored empty in normal form).
func TestRulesAnswerTable(t *testing.T) {
	const worldUsers = 3
	member7 := `{"version":1,"revision":7,"rule_sets":` + testSets + `,"people":` + testPeople + `}`
	emptyMember := func(rev int) string {
		return fmt.Sprintf(`{"version":1,"revision":%d,"rule_sets":{},"people":{}}`, rev)
	}
	for _, tc := range []struct {
		name   string
		rules  Rules
		stated string
		member string
		users  int
	}{
		{"never published, stated 1", Rules{}, "1", `{"version":0}`, worldUsers},
		{"never published, stated 0", Rules{}, "0", `{"version":0}`, worldUsers},
		{"never published, stated 999", Rules{}, "999", `{"version":0}`, worldUsers},
		{"a document, stated 1", published(7, testSets, testPeople, nil), "1", member7, worldUsers},
		{"a document, stated 999", published(7, testSets, testPeople, nil), "999", member7, worldUsers},
		{"a document, stated 0: withheld", published(7, testSets, testPeople, nil), "0", `{"version":0}`, 0},
		{"rule sets only, stated 0: withheld", published(7, testSets, `{}`, nil), "0", `{"version":0}`, 0},
		{"people only, stated 0: withheld", published(7, `{}`, `{"default_mode":"none"}`, nil), "0", `{"version":0}`, 0},
		{"one server's own people only, stated 0: withheld", published(7, `{}`, `{}`, map[string]string{"srv-b": `{"modes":["none"],"default_mode":"none"}`}), "0", `{"version":0}`, 0},
		{"cleared, stated 1", cleared(8), "1", emptyMember(8), worldUsers},
		{"cleared, stated 0: the legacy body", cleared(8), "0", `{"version":0}`, worldUsers},
		{"empty in normal form, stated 1", published(3, `{}`, `{"default_rule_sets":[],"published_rule_sets_only":false}`, map[string]string{"srv-b": `{}`}), "1", emptyMember(3), worldUsers},
		{"empty in normal form, stated 0: the legacy body", published(3, `{}`, `{"default_rule_sets":[],"published_rule_sets_only":false}`, map[string]string{"srv-b": `{"published_rule_sets_only":false}`}), "0", `{"version":0}`, worldUsers},
	} {
		t.Run(tc.name, func(t *testing.T) {
			s := newWorld(t)
			s.in.rules = tc.rules
			rules, users, _ := answer(t, s.pullWith(states(tc.stated, "0", "0")))
			if rules != tc.member || users != tc.users {
				t.Errorf("rules %s with %d users, want %s with %d", rules, users, tc.member, tc.users)
			}
		})
	}
}

// TestRulesPerServer checks a server's own people settings replace the
// default ones whole, never member by member, and that another server's
// own settings leave a server's default ones alone.
func TestRulesPerServer(t *testing.T) {
	own := `{"default_mode":"isolated","modes":["isolated","gated"]}`
	for _, tc := range []struct {
		name    string
		servers map[string]string
		people  string
	}{
		{"its own", map[string]string{"srv-a": own, "srv-b": `{"default_mode":"none"}`}, own},
		{"its own, empty", map[string]string{"srv-a": `{}`}, `{}`},
		{"another's only", map[string]string{"srv-b": own}, testPeople},
	} {
		t.Run(tc.name, func(t *testing.T) {
			s := newWorld(t)
			s.in.rules = published(4, testSets, testPeople, tc.servers)
			rules, _, _ := answer(t, s.pullWith(states("1", "0", "0")))
			if want := `{"version":1,"revision":4,"rule_sets":` + testSets + `,"people":` + tc.people + `}`; rules != want {
				t.Errorf("rules %s, want %s", rules, want)
			}
		})
	}
}

// TestRulesServerAhead checks a server whose accepted revision is above the
// stored one is answered 503 RULES_SERVER_AHEAD, with no Retry-After and no
// echo of the header, whatever it states; at or below the stored revision
// it is answered.
func TestRulesServerAhead(t *testing.T) {
	for _, tc := range []struct {
		name     string
		rules    Rules
		stated   string
		accepted string
		want     int
	}{
		{"nothing published, accepted 1", Rules{}, "1", "1", 503},
		{"nothing published, accepted 0", Rules{}, "1", "0", 200},
		{"stored 3, accepted 4", published(3, testSets, testPeople, nil), "1", "4", 503},
		{"stored 3, accepted 4, stated 0", published(3, testSets, testPeople, nil), "0", "4", 503},
		{"stored 3, accepted the largest", published(3, testSets, testPeople, nil), "1", "9007199254740991", 503},
		{"stored 3, accepted 3", published(3, testSets, testPeople, nil), "1", "3", 200},
		{"stored 3, accepted 2", published(3, testSets, testPeople, nil), "1", "2", 200},
		{"cleared to 8, accepted 9", cleared(8), "1", "9", 503},
		{"cleared to 8, accepted 8", cleared(8), "1", "8", 200},
		{"a raw member, accepted above everything", Rules{Member: []byte(`{"version":0}`)}, "1", "9007199254740991", 200},
	} {
		t.Run(tc.name, func(t *testing.T) {
			s := newWorld(t)
			s.in.rules = tc.rules
			rec := s.pullWith(states(tc.stated, tc.accepted, "0"))
			if rec.Code != tc.want {
				t.Fatalf("%d %s, want %d", rec.Code, rec.Body, tc.want)
			}
			if tc.want != http.StatusServiceUnavailable {
				return
			}
			if code := v1Error(t, rec); code != "RULES_SERVER_AHEAD" {
				t.Errorf("code %s", code)
			}
			if ra := rec.Header().Values("Retry-After"); len(ra) != 0 {
				t.Errorf("Retry-After %v", ra)
			}
			if strings.Contains(rec.Body.String(), tc.accepted) {
				t.Errorf("the answer echoes the header: %s", rec.Body)
			}
		})
	}
}

// TestRulesHeadersGrammar checks each header is read as the contract's
// grammar says: a value given once, its digits with no leading zero (the
// whitespace around it aside), within its range; anything else counts as
// 0, never as the number it resembles.
func TestRulesHeadersGrammar(t *testing.T) {
	for _, tc := range []struct {
		name   string
		header string
		values []string
		want   uint64
	}{
		{"version 0", headerRulesVersion, []string{"0"}, 0},
		{"version 1", headerRulesVersion, []string{"1"}, 1},
		{"version 999", headerRulesVersion, []string{"999"}, 999},
		{"version with whitespace around", headerRulesVersion, []string{" \t1 "}, 1},
		{"version absent", headerRulesVersion, nil, 0},
		{"version twice, equal", headerRulesVersion, []string{"1", "1"}, 0},
		{"version empty", headerRulesVersion, []string{""}, 0},
		{"version 01", headerRulesVersion, []string{"01"}, 0},
		{"version 00", headerRulesVersion, []string{"00"}, 0},
		{"version +1", headerRulesVersion, []string{"+1"}, 0},
		{"version -1", headerRulesVersion, []string{"-1"}, 0},
		{"version 1.0", headerRulesVersion, []string{"1.0"}, 0},
		{"version 1e0", headerRulesVersion, []string{"1e0"}, 0},
		{"version 1000", headerRulesVersion, []string{"1000"}, 0},
		{"version 1 1", headerRulesVersion, []string{"1 1"}, 0},
		{"version 1, 1", headerRulesVersion, []string{"1, 1"}, 0},
		{"version a fullwidth digit", headerRulesVersion, []string{"１"}, 0},
		{"accepted 7", headerRulesAccepted, []string{"7"}, 7},
		{"accepted the largest", headerRulesAccepted, []string{"9007199254740991"}, 9007199254740991},
		{"accepted above the largest", headerRulesAccepted, []string{"9007199254740992"}, 0},
		{"accepted 17 digits", headerRulesAccepted, []string{"10000000000000000"}, 0},
		{"accepted 0x7", headerRulesAccepted, []string{"0x7"}, 0},
		{"accepted 07", headerRulesAccepted, []string{"07"}, 0},
		{"accepted twice", headerRulesAccepted, []string{"7", "7"}, 0},
		{"in force 5", headerRulesInForce, []string{"5"}, 5},
		{"in force above the largest", headerRulesInForce, []string{"9007199254740992"}, 0},
		{"in force +5", headerRulesInForce, []string{"+5"}, 0},
	} {
		t.Run(tc.name, func(t *testing.T) {
			h := http.Header{}
			for _, v := range tc.values {
				h.Add(tc.header, v)
			}
			stated, accepted, inForce := rulesHeaders(h)
			got := map[string]uint64{headerRulesVersion: uint64(stated), headerRulesAccepted: accepted, headerRulesInForce: inForce}
			for name, v := range got {
				want := uint64(0)
				if name == tc.header {
					want = tc.want
				}
				if v != want {
					t.Errorf("%s = %d, want %d", name, v, want)
				}
			}
		})
	}
}

// TestRulesHeadersMalformedOnTheWire checks the grammar through a pull: a
// malformed stated version is withheld, a malformed accepted revision is
// not ahead, and in force above accepted is not checked.
func TestRulesHeadersMalformedOnTheWire(t *testing.T) {
	s := newWorld(t)
	s.in.rules = published(3, testSets, testPeople, nil)
	if _, users, _ := answer(t, s.pullWith(states("01", "0", "0"))); users != 0 {
		t.Errorf("stated 01: %d users, want withheld", users)
	}
	if _, users, _ := answer(t, s.pullWith(map[string][]string{headerRulesVersion: {"1", "1"}})); users != 0 {
		t.Errorf("stated twice: %d users, want withheld", users)
	}
	if rules, _, _ := answer(t, s.pullWith(states("1", "04", "0"))); !strings.Contains(rules, `"revision":3`) {
		t.Errorf("accepted 04: %s, want the member", rules)
	}
	if rules, _, _ := answer(t, s.pullWith(states("1", "2", "3"))); !strings.Contains(rules, `"revision":3`) {
		t.Errorf("in force above accepted: %s, want the member", rules)
	}
}

// TestRulesLogLine checks each pull logs one line with the three values as
// numbers, never a header's text.
func TestRulesLogLine(t *testing.T) {
	s := newWorld(t)
	var mu sync.Mutex
	var lines []string
	s.srv.logf = func(format string, args ...any) {
		mu.Lock()
		defer mu.Unlock()
		lines = append(lines, fmt.Sprintf(format, args...))
	}
	s.in.rules = published(9, testSets, testPeople, nil)
	for _, tc := range []struct {
		headers map[string][]string
		inForce string
	}{
		{states("1", "7", "+6"), "0"},
		{states(" 1 ", "  7", "6"), "6"},
	} {
		mu.Lock()
		lines = nil
		mu.Unlock()
		answer(t, s.pullWith(tc.headers))
		mu.Lock()
		var pulls []string
		for _, l := range lines {
			if strings.HasPrefix(l, "directory pull") {
				pulls = append(pulls, l)
			}
		}
		mu.Unlock()
		want := "directory pull by " + srvA + ": rules version 1, revision accepted 7, revision in force " + tc.inForce
		if len(pulls) != 1 || pulls[0] != want {
			t.Errorf("log %q, want one line %q", pulls, want)
		}
	}
}

// TestRulesVersionMoves checks the list's version moves with the rules
// alone (the users unchanged), and stays with them.
func TestRulesVersionMoves(t *testing.T) {
	s := newWorld(t)
	hdr := states("1", "0", "0")
	_, _, none := answer(t, s.pullWith(hdr))
	s.in.rules = published(7, testSets, testPeople, nil)
	_, _, v7 := answer(t, s.pullWith(hdr))
	_, _, again := answer(t, s.pullWith(hdr))
	s.in.rules = published(7, testSets, `{"default_mode":"none"}`, nil)
	_, _, other := answer(t, s.pullWith(hdr))
	s.in.rules = published(8, testSets, testPeople, nil)
	_, _, v8 := answer(t, s.pullWith(hdr))
	if v7 == none || v7 != again || other == v7 || v8 == v7 || v8 == other {
		t.Errorf("versions: nothing %s, revision 7 %s then %s, other people %s, revision 8 %s", none, v7, again, other, v8)
	}
	// The organization is hashed too: another organization, the same rules
	// and users, another version.
	b := []byte(`[]`)
	if listVersion("example", versionZero, b) == listVersion("other", versionZero, b) {
		t.Error("the version does not move with the organization")
	}
	// A raw member with no canonical form: each part is framed, so moving
	// bytes from one part to the next moves it.
	if listVersion("ab", []byte("c"), b) == listVersion("a", []byte("bc"), b) {
		t.Error("the parts are not framed")
	}
}

// TestRulesVersionIsContent checks the version is the answer's content
// (rule 12): the same people in another key order, at the same revision,
// keep it, though the bytes served differ; a change of the users moves it.
func TestRulesVersionIsContent(t *testing.T) {
	s := newWorld(t)
	hdr := states("1", "0", "0")
	s.in.rules = published(7, testSets, `{"default_mode":"none","modes":["none"]}`, nil)
	rulesA, _, vA := answer(t, s.pullWith(hdr))
	s.in.rules = published(7, testSets, `{"modes":["none"],"default_mode":"none"}`, nil)
	rulesB, _, vB := answer(t, s.pullWith(hdr))
	if rulesA == rulesB {
		t.Fatalf("the control: the two members are served alike: %s", rulesA)
	}
	if vA != vB {
		t.Errorf("the same content in another key order: versions %s and %s", vA, vB)
	}
	s.in.users = s.in.users[1:]
	if _, _, vC := answer(t, s.pullWith(hdr)); vC == vB {
		t.Errorf("a user removed, the version stays %s", vC)
	}
}

// racingInputs are inputs whose Users runs change before answering, on
// each of its first changes calls: a change made while a pull reads.
type racingInputs struct {
	Inputs
	rules   func() (Rules, error)
	change  func(call int)
	changes int
	calls   int
}

func (r *racingInputs) Rules() (Rules, error) { return r.rules() }

func (r *racingInputs) Users() ([]User, error) {
	r.calls++
	if r.calls <= r.changes {
		r.change(r.calls)
	}
	return r.Inputs.Users()
}

// TestRulesUsersOneSnapshot checks a pull never pairs the users of one
// state with the rules of another: rules published (and a user removed)
// between the pull's read of the rules and of the users is read again
// whole; rules that change at every read fail the pull after
// snapshotAttempts reads.
func TestRulesUsersOneSnapshot(t *testing.T) {
	for _, tc := range []struct {
		name    string
		changes int
		status  int
		users   int
	}{
		{"once: read again, then withheld", 1, http.StatusOK, 0},
		{"at every read: a failed lookup", snapshotAttempts, http.StatusServiceUnavailable, 0},
	} {
		t.Run(tc.name, func(t *testing.T) {
			s := newWorld(t)
			ri := &racingInputs{Inputs: s.in, rules: s.in.Rules, changes: tc.changes}
			ri.change = func(call int) {
				s.in.mu.Lock()
				defer s.in.mu.Unlock()
				s.in.rules = published(uint64(call), testSets, testPeople, nil)
				s.in.users = s.in.users[1:]
			}
			s.srv.inputs = ri
			rec := s.pullWith(states("0", "0", "0"))
			if rec.Code != tc.status {
				t.Fatalf("%d %s, want %d", rec.Code, rec.Body, tc.status)
			}
			if ri.calls != tc.changes+boolInt(tc.status == http.StatusOK) {
				t.Errorf("the users were read %d times", ri.calls)
			}
			if tc.status == http.StatusOK {
				if rules, users, _ := answer(t, rec); users != tc.users || rules != `{"version":0}` {
					t.Errorf("rules %s with %d users, want withheld", rules, users)
				}
			} else if code := v1Error(t, rec); code != "UNAVAILABLE" {
				t.Errorf("code %s", code)
			}
		})
	}
}

func boolInt(b bool) int {
	if b {
		return 1
	}
	return 0
}

// TestControlDirRulesSnapshot checks the control directory's rules are
// compared by the file's identity too: rules.json, or rules-member.json,
// replaced and put back with the same bytes while the users are read, is
// read again.
func TestControlDirRulesSnapshot(t *testing.T) {
	for _, tc := range []struct{ file, good, other string }{
		{"rules.json", `{"revision": 5, "document": {"rule_sets": {}, "people": {}}}`, `{"revision": 6, "document": {"rule_sets": ` + testSets + `, "people": {}}}`},
		{"rules-member.json", `{"version": 0}`, `{"version": 1}`},
	} {
		t.Run(tc.file, func(t *testing.T) {
			c, tok := enrolledControl(t)
			c.write(tc.file, tc.good)
			cd := c.srv.inputs.(*ControlDir)
			replace := func(content string) {
				tmp := filepath.Join(c.dir, tc.file+".tmp")
				if err := os.WriteFile(tmp, []byte(content), 0o600); err != nil {
					t.Fatal(err)
				}
				if err := os.Rename(tmp, filepath.Join(c.dir, tc.file)); err != nil {
					t.Fatal(err)
				}
			}
			ri := &racingInputs{Inputs: cd, rules: cd.Rules, changes: 1, change: func(int) {
				replace(tc.other)
				replace(tc.good)
			}}
			c.srv.inputs = ri
			if status, b := c.pullRaw(tok, states("1", "0", "0")); status != http.StatusOK {
				t.Fatalf("%d %s", status, b)
			}
			if ri.calls != 2 {
				t.Errorf("the users were read %d times, want 2: the replaced file went unseen", ri.calls)
			}
		})
	}
}

// pullRaw pulls over HTTP with the rules headers and returns the raw body.
func (c *controlServer) pullRaw(tok string, headers map[string][]string) (int, []byte) {
	c.t.Helper()
	req, _ := http.NewRequest(http.MethodGet, c.url(pathDirectory), nil)
	req.Header.Set("Authorization", "Bearer "+tok)
	for name, vals := range headers {
		for _, v := range vals {
			req.Header.Add(name, v)
		}
	}
	res, err := http.DefaultClient.Do(req)
	if err != nil {
		c.t.Fatal(err)
	}
	defer res.Body.Close()
	b, _ := io.ReadAll(res.Body)
	return res.StatusCode, b
}

// enrolledControl is a control server with one user and one enrolled
// server, and its access token.
func enrolledControl(t *testing.T) (*controlServer, string) {
	t.Helper()
	c := newControlServer(t)
	c.write("users.json", `[{"name":"ada","admin":true,"keys":[{"key":"`+newSSHKey(t)+`","label":"laptop"}]}]`)
	c.write("codes", "build-1 code-one\n")
	id, key, status := c.enrol("code-one")
	if status != http.StatusCreated {
		t.Fatalf("enrol: %d", status)
	}
	tok, status := c.token(id, key)
	if status != http.StatusOK {
		t.Fatalf("token: %d", status)
	}
	return c, tok
}

// TestControlDirRules runs rules.json through a control directory over
// HTTP: missing is never published; a document is served and resolved by
// the enrolled server's name; lowering the revision makes the server
// ahead; and rules-member.json, when there, is served byte for byte to a
// server that states 1 or 0, whatever rules.json holds.
func TestControlDirRules(t *testing.T) {
	c, tok := enrolledControl(t)
	one := states("1", "0", "0")
	if status, b := c.pullRaw(tok, one); status != 200 || !bytes.Contains(b, []byte(`"rules":{"version":0}`)) {
		t.Fatalf("no rules.json: %d %s", status, b)
	}
	c.write("rules.json", `{"revision": 5, "document": {"rule_sets": `+testSets+`, "people": `+testPeople+`, "servers": {"build-1": {"default_mode": "none"}}}}`)
	want := `"rules":{"version":1,"revision":5,"rule_sets":` + testSets + `,"people":{"default_mode":"none"}}`
	if status, b := c.pullRaw(tok, one); status != 200 || !bytes.Contains(b, []byte(want)) {
		t.Fatalf("rules.json: %d %s, want %s", status, b, want)
	}
	if status, b := c.pullRaw(tok, states("1", "5", "5")); status != 200 {
		t.Fatalf("accepted the stored revision: %d %s", status, b)
	}
	// The test lowers the stored revision: the server is now ahead.
	c.write("rules.json", `{"revision": 4, "document": {"rule_sets": {}, "people": {}}}`)
	if status, b := c.pullRaw(tok, states("1", "5", "5")); status != 503 || !bytes.Contains(b, []byte("RULES_SERVER_AHEAD")) {
		t.Fatalf("lowered: %d %s", status, b)
	}

	// A raw member wins, byte for byte (a member named twice, spaces and
	// all), for a server that states 1 or 0, and is never ahead.
	raw := "{ \"version\": 1, \"version\": 1,\n  \"revision\": 2 }"
	c.write("rules-member.json", raw)
	for _, h := range []map[string][]string{one, states("0", "0", "0"), states("1", "9007199254740991", "0")} {
		status, b := c.pullRaw(tok, h)
		if status != 200 || !bytes.Contains(b, []byte(`"rules":`+raw+`,"users":[{`)) {
			t.Fatalf("rules-member.json, headers %v: %d %s", h, status, b)
		}
	}
	if err := os.Remove(filepath.Join(c.dir, "rules-member.json")); err != nil {
		t.Fatal(err)
	}
	if status, _ := c.pullRaw(tok, states("1", "5", "5")); status != 503 {
		t.Fatalf("rules-member.json removed: %d, want rules.json's 503 again", status)
	}
}

// TestControlDirRulesChecks checks rules.json and rules-member.json are
// read as the other inputs are (no symbolic link, not writable by group or
// others), rules.json strictly, and its document held to the contract:
// each failure is a failed lookup.
func TestControlDirRulesChecks(t *testing.T) {
	good := `{"revision": 5, "document": {"rule_sets": ` + testSets + `, "people": ` + testPeople + `}}`
	write := func(name, content string) func(dir string) error {
		return func(dir string) error { return os.WriteFile(filepath.Join(dir, name), []byte(content), 0o600) }
	}
	rules := func(content string) func(dir string) error { return write("rules.json", content) }
	for name, setup := range map[string]func(dir string) error{
		"rules.json a symbolic link": func(dir string) error {
			p := filepath.Join(dir, "real.json")
			if err := os.WriteFile(p, []byte(good), 0o600); err != nil {
				return err
			}
			return os.Symlink(p, filepath.Join(dir, "rules.json"))
		},
		"rules-member.json a symbolic link": func(dir string) error {
			p := filepath.Join(dir, "real.json")
			if err := os.WriteFile(p, []byte(`{"version":0}`), 0o600); err != nil {
				return err
			}
			return os.Symlink(p, filepath.Join(dir, "rules-member.json"))
		},
		"rules.json writable by group": func(dir string) error {
			p := filepath.Join(dir, "rules.json")
			if err := os.WriteFile(p, []byte(good), 0o600); err != nil {
				return err
			}
			return os.Chmod(p, 0o620)
		},
		"rules-member.json empty": write("rules-member.json", " \n"),
		// Names are matched exactly: a case variant is a member the format
		// does not name, never another spelling of one.
		"People beside people":               rules(`{"revision": 5, "document": {"rule_sets": {}, "people": {"default_mode": "none"}, "People": {}}}`),
		"People alone":                       rules(`{"revision": 5, "document": {"rule_sets": {}, "People": {}}}`),
		"Rule_sets beside rule_sets":         rules(`{"revision": 5, "document": {"rule_sets": {}, "Rule_sets": {}, "people": {}}}`),
		"Revision beside revision":           rules(`{"revision": 5, "Revision": 6, "document": {"rule_sets": {}, "people": {}}}`),
		"Revision alone":                     rules(`{"Revision": 5, "document": {"rule_sets": {}, "people": {}}}`),
		"Servers beside people":              rules(`{"revision": 5, "document": {"rule_sets": {}, "people": {}, "Servers": {"build-1": {}}}}`),
		"Document":                           rules(`{"revision": 5, "Document": {"rule_sets": {}, "people": {}}}`),
		"not an object":                      rules(`[]`),
		"null":                               rules(`null`),
		"trailing data":                      rules(good + `{}`),
		"a member twice":                     rules(`{"revision": 5, "revision": 5, "document": {"rule_sets": {}, "people": {}}}`),
		"an unknown member":                  rules(`{"revision": 5, "document": {"rule_sets": {}, "people": {}}, "note": "x"}`),
		"an unknown document member":         rules(`{"revision": 5, "document": {"rule_sets": {}, "people": {}, "server": {}}}`),
		"revision missing":                   rules(`{"document": {"rule_sets": {}, "people": {}}}`),
		"revision 0":                         rules(`{"revision": 0, "document": {"rule_sets": {}, "people": {}}}`),
		"revision 05":                        rules(`{"revision": "05", "document": {"rule_sets": {}, "people": {}}}`),
		"revision a string":                  rules(`{"revision": "5", "document": {"rule_sets": {}, "people": {}}}`),
		"revision 5.0":                       rules(`{"revision": 5.0, "document": {"rule_sets": {}, "people": {}}}`),
		"revision above the largest":         rules(`{"revision": 9007199254740992, "document": {"rule_sets": {}, "people": {}}}`),
		"document missing":                   rules(`{"revision": 5}`),
		"document null":                      rules(`{"revision": 5, "document": null}`),
		"people missing":                     rules(`{"revision": 5, "document": {"rule_sets": {}}}`),
		"people null":                        rules(`{"revision": 5, "document": {"rule_sets": {}, "people": null}}`),
		"servers null":                       rules(`{"revision": 5, "document": {"rule_sets": {}, "people": {}, "servers": null}}`),
		"servers an array":                   rules(`{"revision": 5, "document": {"rule_sets": {}, "people": {}, "servers": []}}`),
		"a server's people not an object":    rules(`{"revision": 5, "document": {"rule_sets": {}, "people": {}, "servers": {"build-1": []}}}`),
		"a server's people a client refuses": rules(`{"revision": 5, "document": {"rule_sets": {}, "people": {}, "servers": {"build-1": {"modes": []}}}}`),
		"an entry a client refuses":          rules(`{"revision": 5, "document": {"rule_sets": {"s": {"allow": [{"host": "127.0.0.1"}]}}, "people": {}}}`),
	} {
		t.Run(name, func(t *testing.T) {
			dir := controlDir(t)
			if err := setup(dir); err != nil {
				t.Fatal(err)
			}
			if r, err := openControl(t, dir).Rules(); err == nil {
				t.Fatalf("read: %+v", r)
			}
		})
	}
	// The good file, and none, as controls.
	dir := controlDir(t)
	if r, err := openControl(t, dir).Rules(); err != nil || r.Revision != 0 || r.Member != nil {
		t.Fatalf("no file: %+v %v", r, err)
	}
	if err := rules(good)(dir); err != nil {
		t.Fatal(err)
	}
	if r, err := openControl(t, dir).Rules(); err != nil || r.Revision != 5 {
		t.Fatalf("the good file: %+v %v", r, err)
	}
}

// abaWrite is the writer of the ABA sequence on a control directory, under
// the writer protocol's exclusive lock: rules.json moved aside, restrictive
// rules and ada written, then (after usersRead) ada removed and the very
// rules.json put back, so its bytes and identity match the first read.
func abaWrite(t *testing.T, c *controlServer, cd *ControlDir, locked, midway chan struct{}, usersRead <-chan struct{}) {
	unlock, err := cd.LockExclusive()
	if err != nil {
		t.Error(err)
		return
	}
	defer unlock()
	close(locked)
	dir := c.dir
	if err := os.Rename(filepath.Join(dir, "rules.json"), filepath.Join(dir, "rules.json.orig")); err != nil {
		t.Error(err)
		return
	}
	writePrivate(t, filepath.Join(dir, "rules.json"), `{"revision": 6, "document": {"rule_sets": `+testSets+`, "people": `+testPeople+`}}`)
	writePrivate(t, filepath.Join(dir, "users.json"), `[{"name":"ada","admin":false,"keys":[{"key":"`+newSSHKey(t)+`","label":"laptop"}]}]`)
	close(midway)
	select {
	case <-usersRead:
	case <-time.After(5 * time.Second):
		t.Error("the pull never read the users")
	}
	writePrivate(t, filepath.Join(dir, "users.json"), `[]`)
	if err := os.Rename(filepath.Join(dir, "rules.json.orig"), filepath.Join(dir, "rules.json")); err != nil {
		t.Error(err)
	}
}

// writePrivate replaces path whole: a temporary file renamed over it.
func writePrivate(t *testing.T, path, content string) {
	tmp := path + ".tmp"
	if err := os.WriteFile(tmp, []byte(content), 0o600); err != nil {
		t.Error(err)
		return
	}
	if err := os.Rename(tmp, path); err != nil {
		t.Error(err)
	}
}

// abaInputs runs the ABA writer while the pull reads the users: it starts
// the writer, waits for its midway point (or a short while, when the
// writer cannot take its lock), then reads the users.
type abaInputs struct {
	*ControlDir
	t         *testing.T
	c         *controlServer
	midway    chan struct{}
	usersRead chan struct{}
	done      chan struct{}
	started   bool
}

func (a *abaInputs) Users() ([]User, error) {
	if a.started {
		return a.ControlDir.Users()
	}
	a.started = true
	go func() {
		defer close(a.done)
		abaWrite(a.t, a.c, a.ControlDir, make(chan struct{}), a.midway, a.usersRead)
	}()
	reached := false
	select {
	case <-a.midway:
		reached = true
	case <-time.After(300 * time.Millisecond):
	}
	users, err := a.ControlDir.Users()
	close(a.usersRead)
	if reached {
		<-a.done
	}
	return users, err
}

// abaControl is a control server whose server is enrolled, with no users
// and the empty document at revision 5 (a server that states 0 gets the
// legacy body and every user).
func abaControl(t *testing.T) (*controlServer, string, *ControlDir) {
	t.Helper()
	c, tok := enrolledControl(t)
	c.write("users.json", `[]`)
	c.write("rules.json", `{"revision": 5, "document": {"rule_sets": {}, "people": {}}}`)
	return c, tok, c.srv.inputs.(*ControlDir)
}

// TestControlDirLockABA checks the writer protocol closes what the re-read
// cannot: a writer that, under its exclusive lock, replaces rules.json,
// adds ada, removes her and puts the very file back while a pull reads.
// The pull holds the shared lock, so the writer waits for it, and the
// answer is the state before (no user), never ada with version 0.
func TestControlDirLockABA(t *testing.T) {
	c, tok, cd := abaControl(t)
	a := &abaInputs{ControlDir: cd, t: t, c: c, midway: make(chan struct{}), usersRead: make(chan struct{}), done: make(chan struct{})}
	c.srv.inputs = a
	status, b := c.pullRaw(tok, states("0", "0", "0"))
	select {
	case <-a.done:
	case <-time.After(5 * time.Second):
		t.Fatal("the writer did not finish")
	}
	if status != http.StatusOK {
		t.Fatalf("%d %s", status, b)
	}
	var body struct {
		Rules json.RawMessage `json:"rules"`
		Users []User          `json:"users"`
	}
	if err := json.Unmarshal(b, &body); err != nil {
		t.Fatal(err)
	}
	if len(body.Users) != 0 {
		t.Errorf("rules %s with users %v: a state that never existed", body.Rules, body.Users)
	}
}

// TestControlDirLockBlocksPull checks a pull waits while a writer holds the
// exclusive lock through the ABA sequence, then answers one consistent
// state: the one the writer left.
func TestControlDirLockBlocksPull(t *testing.T) {
	c, tok, cd := abaControl(t)
	locked, midway, usersRead := make(chan struct{}), make(chan struct{}), make(chan struct{})
	writerDone := make(chan struct{})
	go func() {
		defer close(writerDone)
		abaWrite(t, c, cd, locked, midway, usersRead)
	}()
	<-locked
	type result struct {
		status int
		body   []byte
	}
	pulled := make(chan result, 1)
	go func() {
		status, b := c.pullRaw(tok, states("0", "0", "0"))
		pulled <- result{status, b}
	}()
	<-midway
	select {
	case r := <-pulled:
		t.Fatalf("the pull answered while the writer held the lock: %d %s", r.status, r.body)
	case <-time.After(300 * time.Millisecond):
	}
	close(usersRead)
	<-writerDone
	select {
	case r := <-pulled:
		if r.status != http.StatusOK || !bytes.Contains(r.body, []byte(`"rules":{"version":0},"users":[]`)) {
			t.Errorf("after the writer: %d %s, want the state it left", r.status, r.body)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("the pull did not answer after the writer released its lock")
	}
}

// TestControlDirLockFile checks .lock is made 0600 when missing, and that a
// symbolic link or a group-writable file there fails the pull's lock.
func TestControlDirLockFile(t *testing.T) {
	dir := controlDir(t)
	cd := openControl(t, dir)
	release, err := cd.Snapshot()
	if err != nil {
		t.Fatal(err)
	}
	release()
	if fi, err := os.Lstat(filepath.Join(dir, lockFile)); err != nil || !fi.Mode().IsRegular() || fi.Mode().Perm() != 0o600 {
		t.Fatalf(".lock: %v %v", fi, err)
	}
	if err := os.Chmod(filepath.Join(dir, lockFile), 0o620); err != nil {
		t.Fatal(err)
	}
	if _, err := cd.Snapshot(); err == nil {
		t.Error("a group-writable .lock was locked")
	}
	if err := os.Remove(filepath.Join(dir, lockFile)); err != nil {
		t.Fatal(err)
	}
	target := filepath.Join(t.TempDir(), "elsewhere")
	if err := os.Symlink(target, filepath.Join(dir, lockFile)); err != nil {
		t.Fatal(err)
	}
	if _, err := cd.Snapshot(); err == nil {
		t.Error("a symbolic link at .lock was followed")
	}
	if _, err := os.Lstat(target); !errors.Is(err, os.ErrNotExist) {
		t.Error("the link's target was made")
	}
}

// TestControlDirDisabledUnderTheLock checks the server's own record is the
// snapshot's first read: a pull that passed the record before a writer's
// exclusive lock, and waits for it, sees the server the writer disabled,
// and is refused 403 SERVER_DISABLED, ahead of its rules being ahead
// (accepted 5 against a stored 3).
func TestControlDirDisabledUnderTheLock(t *testing.T) {
	c := newControlServer(t)
	c.write("users.json", `[]`)
	c.write("rules.json", `{"revision": 3, "document": {"rule_sets": {}, "people": {}}}`)
	c.write("codes", "build-1 code-one\n")
	id, key, status := c.enrol("code-one")
	if status != http.StatusCreated {
		t.Fatalf("enrol: %d", status)
	}
	tok, status := c.token(id, key)
	if status != http.StatusOK {
		t.Fatalf("token: %d", status)
	}
	cd := c.srv.inputs.(*ControlDir)
	unlock, err := cd.LockExclusive()
	if err != nil {
		t.Fatal(err)
	}
	// The pull has read the record (not yet disabled) once it logs its
	// headers; it then waits for the lock.
	logged := make(chan struct{})
	var once sync.Once
	c.srv.logf = func(format string, args ...any) {
		if strings.HasPrefix(format, "directory pull by") {
			once.Do(func() { close(logged) })
		}
	}
	type result struct {
		status int
		body   []byte
	}
	pulled := make(chan result, 1)
	go func() {
		status, b := c.pullRaw(tok, states("1", "5", "5"))
		pulled <- result{status, b}
	}()
	select {
	case <-logged:
	case r := <-pulled:
		unlock()
		t.Fatalf("the pull answered before the writer released its lock: %d %s", r.status, r.body)
	case <-time.After(5 * time.Second):
		unlock()
		t.Fatal("the pull never read the server's record")
	}
	writePrivate(t, filepath.Join(c.dir, "disabled"), id+"\n")
	unlock()
	select {
	case r := <-pulled:
		if r.status != http.StatusForbidden || !bytes.Contains(r.body, []byte(`"SERVER_DISABLED"`)) {
			t.Errorf("a server disabled under the lock: %d %s, want 403 SERVER_DISABLED", r.status, r.body)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("the pull did not answer after the writer released its lock")
	}
}
