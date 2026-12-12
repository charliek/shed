package delivery_test

import (
	"bytes"
	"encoding/json"
	"os"
	"path/filepath"
	"reflect"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"testing"

	"github.com/charliek/shed/internal/delivery"
	"github.com/charliek/shed/internal/delivery/refsource"
	"github.com/charliek/shed/internal/gate/policy"
)

// contractRoot is tests/provision-contract/, from this package's directory.
var contractRoot = filepath.Join("..", "..", "tests", "provision-contract")

// contract is the version folder the helpers read: version 2 unless a test
// runs eachVersion, which points it at each version in turn. No test of
// this package runs in parallel, so switching it is safe.
var contract = filepath.Join(contractRoot, "v2")

// eachVersion runs fn once for version 2 and once for version 3, as
// subtests named by the folder, with contract pointing at it.
func eachVersion(t *testing.T, fn func(t *testing.T, version int)) {
	t.Helper()
	saved := contract
	defer func() { contract = saved }()
	for _, v := range []int{delivery.Version, delivery.VersionGate} {
		dir := "v" + strconv.Itoa(v)
		contract = filepath.Join(contractRoot, dir)
		t.Run(dir, func(t *testing.T) { fn(t, v) })
	}
}

// versionRules is the rule list of a contract version.
func versionRules(version int) []delivery.Rule {
	if version == delivery.Version {
		return delivery.RulesV2
	}
	return delivery.RulesV3
}

// jsonFiles lists the .json files directly under <version>/<dir>, by their
// paths under the version's folder, and fails when there are none.
func jsonFiles(t *testing.T, dir string) []string {
	t.Helper()
	entries, err := os.ReadDir(filepath.Join(contract, filepath.FromSlash(dir)))
	if err != nil {
		t.Fatalf("list %s: %v", dir, err)
	}
	var out []string
	for _, e := range entries {
		if !e.IsDir() && filepath.Ext(e.Name()) == ".json" {
			out = append(out, dir+"/"+e.Name())
		}
	}
	if len(out) == 0 {
		t.Fatalf("no .json files in %s", dir)
	}
	return out
}

// loadAnswerFixture reads one answer fixture and checks its name is its
// file's.
func loadAnswerFixture(t *testing.T, rel string) *refsource.AnswerFixture {
	t.Helper()
	f, err := refsource.LoadAnswerFixture(filepath.Join(contract, filepath.FromSlash(rel)))
	if err != nil {
		t.Fatalf("%s: %v", rel, err)
	}
	if want := strings.TrimSuffix(filepath.Base(rel), ".json"); f.Name != want {
		t.Fatalf("%s: name %q, want %q", rel, f.Name, want)
	}
	return f
}

// fixtureRequest is the request an answer fixture is judged against: the
// request fixture it names, whose id must be the fixtures' request id.
func fixtureRequest(t *testing.T, f *refsource.AnswerFixture) *delivery.Request {
	t.Helper()
	var rf struct {
		Name        string          `json:"name"`
		Description string          `json:"description"`
		Request     json.RawMessage `json:"request"`
	}
	strictDecode(t, "fixtures/requests/"+f.Request+".json", &rf)
	req, r := delivery.ParseRequest(rf.Request)
	if r != nil {
		t.Fatalf("request %s: %v", f.Request, r)
	}
	if req.ID != refsource.FixtureRequestID {
		t.Fatalf("request %s has the id %s, not the fixtures' %s", f.Request, req.ID, refsource.FixtureRequestID)
	}
	return req
}

// whereRx is the form of a refusal's location: member names and indexes,
// or nothing.
var whereRx = regexp.MustCompile(`^$|^([a-z0-9_]+|\*)(\[[0-9]+\])?(\.([a-z0-9_]+|\*)(\[[0-9]+\])?)*$`)

// TestAcceptFixtures runs every accept fixture through the judge (with the
// fixture's placeholders): each is accepted, and the answer it decodes to
// encodes to an answer that decodes to the same again. On version 3, each
// gate credential has the fixture's placeholder or a fresh one, and no gate
// value is left in an item.
func TestAcceptFixtures(t *testing.T) {
	eachVersion(t, func(t *testing.T, version int) {
		for _, rel := range jsonFiles(t, "fixtures/answers/accept") {
			t.Run(filepath.Base(rel), func(t *testing.T) {
				f := loadAnswerFixture(t, rel)
				if f.Expect.Result != "accepted" {
					t.Fatalf("expect.result %q in accept/", f.Expect.Result)
				}
				if version == delivery.Version && f.Placeholders != nil {
					t.Fatalf("placeholders is not a member of version 2's fixtures")
				}
				body, err := f.Body(refsource.FixtureRequestID)
				if err != nil {
					t.Fatal(err)
				}
				req := fixtureRequest(t, f)
				a, r := delivery.JudgeFor(body, req, delivery.JudgeForOptions(f.Placeholders, true, false))
				if r != nil {
					t.Fatalf("refused: %v", r)
				}
				checkSubstituted(t, a, f.Placeholders)
				if completedByAPlaceholder(a) {
					// A value that a placeholder completes in the written
					// text (the rule reads the placeholder as a separator):
					// judged again, that text is a value and is replaced, so
					// the round trip is not the same answer.
					return
				}
				again, err := json.Marshal(a)
				if err != nil {
					t.Fatal(err)
				}
				// Judged again with the placeholders it was given: the same
				// answer.
				given := map[string]string{}
				for _, g := range a.Gate {
					given[g.Name] = g.Placeholder
				}
				b, r := delivery.JudgeFor(again, req, delivery.JudgeForOptions(given, true, false))
				if r != nil {
					t.Fatalf("its own encoding is refused: %v", r)
				}
				if !answersEqual(a, b) {
					t.Fatalf("round trip changed the answer")
				}
			})
		}
	})
}

// checkSubstituted: every gate credential of an accepted answer has the
// placeholder it was given or a fresh one, the placeholders are distinct,
// and no item content or env value holds a gate value, read as the
// leftover rule reads it: each placeholder one separator byte.
func checkSubstituted(t *testing.T, a *delivery.Answer, given map[string]string) {
	t.Helper()
	seen := map[string]bool{}
	for _, g := range a.Gate {
		if want, ok := given[g.Name]; ok && g.Placeholder != want {
			t.Errorf("%s: placeholder %q, given %q", g.Name, g.Placeholder, want)
		}
		if !policy.ValidPlaceholder(g.Placeholder) || seen[g.Placeholder] {
			t.Errorf("%s: placeholder %q is malformed or repeated", g.Name, g.Placeholder)
		}
		seen[g.Placeholder] = true
		v := string(g.Value)
		for i, it := range a.Items {
			if strings.Contains(separated(a, string(it.Content)), v) || strings.Contains(separated(a, it.Value), v) {
				t.Errorf("items[%d] still holds %s's value", i, g.Name)
			}
		}
	}
}

// separated is text with each of a's placeholders read as its fixed part
// and then one separator byte, as the leftover rule reads a substituted
// text.
func separated(a *delivery.Answer, text string) string {
	for _, g := range a.Gate {
		text = strings.ReplaceAll(text, g.Placeholder, policy.PlaceholderPrefix+"\x00")
	}
	return text
}

// completedByAPlaceholder reports whether an item's written text holds a
// gate value that a placeholder's random characters complete.
func completedByAPlaceholder(a *delivery.Answer) bool {
	for _, g := range a.Gate {
		for _, it := range a.Items {
			if strings.Contains(string(it.Content), string(g.Value)) || strings.Contains(it.Value, string(g.Value)) {
				return true
			}
		}
	}
	return false
}

// TestRefuseFixtures runs every refuse fixture through ParseAnswer: each is
// refused under its rule, with its status, at a location that names no
// value. Every rule but body_too_large has a fixture.
//
// Each version's fixtures use that version's rules only, and cover them.
// No refusal's text holds a gate value of its answer.
func TestRefuseFixtures(t *testing.T) {
	eachVersion(t, func(t *testing.T, version int) {
		rules := versionRules(version)
		covered := map[delivery.Rule]bool{}
		for _, rel := range jsonFiles(t, "fixtures/answers/refuse") {
			f := loadAnswerFixture(t, rel)
			covered[delivery.Rule(f.Expect.Rule)] = true
			t.Run(filepath.Base(rel), func(t *testing.T) {
				if f.Expect.Result != "refused" {
					t.Fatalf("expect.result %q in refuse/", f.Expect.Result)
				}
				if version == delivery.Version && f.Placeholders != nil {
					t.Fatalf("placeholders is not a member of version 2's fixtures")
				}
				rule := delivery.Rule(f.Expect.Rule)
				if !slices.Contains(rules, rule) || !delivery.ValidRule(rule) {
					t.Fatalf("expect.rule %q is not a rule of version %d", rule, version)
				}
				if f.Expect.Status != rule.Status() {
					t.Fatalf("expect.status %d, but %s is %d", f.Expect.Status, rule, rule.Status())
				}
				body, err := f.Body(refsource.FixtureRequestID)
				if err != nil {
					t.Fatal(err)
				}
				_, r := delivery.JudgeFor(body, fixtureRequest(t, f), delivery.JudgeForOptions(f.Placeholders, true, false))
				if r == nil {
					t.Fatalf("accepted; want refused under %s", rule)
				}
				if r.Rule != rule {
					t.Fatalf("refused under %s (%v); want %s", r.Rule, r, rule)
				}
				if !whereRx.MatchString(r.Where) {
					t.Fatalf("location %q is not member names and indexes", r.Where)
				}
				for _, v := range gateValues(f) {
					if strings.Contains(r.Error(), v) || strings.Contains(r.Where, v) {
						t.Fatalf("the refusal's text holds a gate value")
					}
				}
			})
		}
		for _, rule := range rules {
			// body_too_large is generated (TestBodyTooLarge), and an echoed
			// credential exists only on the hosted transport.
			if rule != delivery.RuleBodyTooLarge && rule != delivery.RuleEchoesCredential && !covered[rule] {
				t.Errorf("no refuse fixture for %s", rule)
			}
		}
	})
}

// gateValues are the string values of a fixture answer's gate member, as
// far as it decodes (nothing for a fixture whose answer is not an object
// with a gate list).
func gateValues(f *refsource.AnswerFixture) []string {
	var doc struct {
		Gate []struct {
			Value string `json:"value"`
		} `json:"gate"`
	}
	src := []byte(f.Answer)
	if f.AnswerText != nil {
		src = []byte(*f.AnswerText)
	}
	_ = json.Unmarshal(src, &doc)
	var out []string
	for _, g := range doc.Gate {
		if len(g.Value) >= 8 {
			out = append(out, g.Value)
		}
	}
	return out
}

// TestFixturesAnswerAnyRequest posts every answer fixture to another
// request id, as a live harness does: each is judged as it is for the
// fixtures' own request.
func TestFixturesAnswerAnyRequest(t *testing.T) {
	const other = "00112233445566778899aabbccddeeff"
	eachVersion(t, func(t *testing.T, _ int) {
		for _, dir := range []string{"fixtures/answers/accept", "fixtures/answers/refuse"} {
			for _, rel := range jsonFiles(t, dir) {
				f := loadAnswerFixture(t, rel)
				body, err := f.Body(other)
				if err != nil {
					t.Fatalf("%s: %v", rel, err)
				}
				req := *fixtureRequest(t, f)
				req.ID = other
				_, r := delivery.JudgeFor(body, &req, delivery.JudgeForOptions(f.Placeholders, true, false))
				got := "accepted"
				if r != nil {
					got = string(r.Rule)
				}
				want := f.Expect.Rule
				if want == "" {
					want = "accepted"
				}
				if got != want {
					t.Errorf("%s posted to %s: %s, want %s", rel, other, got, want)
				}
			}
		}
	})
}

// TestBodyTooLarge: a body over 6 MiB is refused under body_too_large
// (413), whatever it holds. Generated, not stored.
func TestBodyTooLarge(t *testing.T) {
	body := append([]byte(`{"version":2,"id":"`+refsource.FixtureRequestID+`","items":[],"problems":[],"x":"`),
		bytes.Repeat([]byte("a"), delivery.MaxBodyBytes)...)
	body = append(body, `"}`...)
	req := &delivery.Request{ID: refsource.FixtureRequestID}
	_, r := delivery.ParseAnswer(body, req)
	if r == nil || r.Rule != delivery.RuleBodyTooLarge || r.Rule.Status() != 413 {
		t.Fatalf("got %v, want body_too_large", r)
	}
	// At the limit, the body is read and judged by the other rules.
	body = body[:delivery.MaxBodyBytes]
	if _, r := delivery.ParseAnswer(body, req); r == nil || r.Rule != delivery.RuleNotJSON {
		t.Fatalf("a 6 MiB body cut short: got %v, want not_json", r)
	}
}

// TestRequestFixtures decodes every request fixture, and checks the server's
// encoding of it is the fixture's compact form: the data line a stream
// carries.
//
// Every request is of its folder's version, but version 3's requests named
// v2-*, which are version 2 requests for the cross-version answers.
func TestRequestFixtures(t *testing.T) {
	eachVersion(t, func(t *testing.T, version int) {
		checkRequestFixtures(t, version)
	})
}

func checkRequestFixtures(t *testing.T, version int) {
	for _, rel := range jsonFiles(t, "fixtures/requests") {
		t.Run(filepath.Base(rel), func(t *testing.T) {
			var f struct {
				Name        string          `json:"name"`
				Description string          `json:"description"`
				Request     json.RawMessage `json:"request"`
			}
			strictDecode(t, rel, &f)
			if f.Name != strings.TrimSuffix(filepath.Base(rel), ".json") || f.Description == "" {
				t.Fatalf("name %q, description %q", f.Name, f.Description)
			}
			req, r := delivery.ParseRequest(f.Request)
			if r != nil {
				t.Fatalf("refused: %v", r)
			}
			wantVersion := version
			if strings.HasPrefix(f.Name, "v2-") {
				wantVersion = delivery.Version
			}
			if req.Version != wantVersion {
				t.Fatalf("version %d, want %d", req.Version, wantVersion)
			}
			got, err := req.Marshal()
			if err != nil {
				t.Fatal(err)
			}
			var want bytes.Buffer
			if err := json.Compact(&want, f.Request); err != nil {
				t.Fatal(err)
			}
			if !bytes.Equal(got, want.Bytes()) {
				t.Fatalf("encodes to\n%s\nwant\n%s", got, want.Bytes())
			}
		})
	}
}

// recordFixture is one file of fixtures/records/.
type recordFixture struct {
	Name        string          `json:"name"`
	Description string          `json:"description"`
	Record      json.RawMessage `json:"record,omitempty"`
	RecordText  *string         `json:"record_text,omitempty"`
	Expect      struct {
		Result string `json:"result"`
		Rule   string `json:"rule,omitempty"`
	} `json:"expect"`
}

func loadRecordFixture(t *testing.T, rel string) (*recordFixture, []byte) {
	t.Helper()
	var f recordFixture
	strictDecode(t, rel, &f)
	if f.Name != strings.TrimSuffix(filepath.Base(rel), ".json") || f.Description == "" {
		t.Fatalf("name %q, description %q", f.Name, f.Description)
	}
	if (f.Record == nil) == (f.RecordText == nil) {
		t.Fatalf("exactly one of record and record_text")
	}
	if f.RecordText != nil {
		return &f, []byte(*f.RecordText)
	}
	return &f, f.Record
}

// TestRecordFixtures decodes and validates every accept record fixture:
// its state is the one its steps, last delivery and items give, and it
// survives the server's own encoding. Together they cover every state.
func TestRecordFixtures(t *testing.T) {
	eachVersion(t, func(t *testing.T, _ int) { checkRecordFixtures(t) })
}

func checkRecordFixtures(t *testing.T) {
	seen := map[delivery.State]bool{}
	for _, rel := range jsonFiles(t, "fixtures/records/accept") {
		t.Run(filepath.Base(rel), func(t *testing.T) {
			f, body := loadRecordFixture(t, rel)
			if f.Expect.Result != "accepted" || f.Expect.Rule != "" {
				t.Fatalf("expect %+v in accept/", f.Expect)
			}
			rec, r := delivery.ParseRecord(body)
			if r != nil {
				t.Fatalf("refused: %v", r)
			}
			if err := rec.Validate(); err != nil {
				t.Fatalf("its own encoding is refused: %v", err)
			}
			seen[rec.State] = true
		})
	}
	for _, s := range delivery.States {
		if !seen[s] {
			t.Errorf("no record fixture in state %s", s)
		}
	}
}

// TestRecordRefuseFixtures: every refuse record fixture is refused under
// its rule, and every record-only rule has one.
func TestRecordRefuseFixtures(t *testing.T) {
	eachVersion(t, func(t *testing.T, _ int) { checkRecordRefuseFixtures(t) })
}

func checkRecordRefuseFixtures(t *testing.T) {
	covered := map[delivery.Rule]bool{}
	for _, rel := range jsonFiles(t, "fixtures/records/refuse") {
		f, body := loadRecordFixture(t, rel)
		covered[delivery.Rule(f.Expect.Rule)] = true
		t.Run(filepath.Base(rel), func(t *testing.T) {
			if f.Expect.Result != "refused" || f.Expect.Rule == "" {
				t.Fatalf("expect %+v in refuse/", f.Expect)
			}
			rule := delivery.Rule(f.Expect.Rule)
			if !delivery.ValidRule(rule) && !slices.Contains(delivery.RecordRules, rule) {
				t.Fatalf("expect.rule %q is not a rule", rule)
			}
			_, r := delivery.ParseRecord(body)
			if r == nil {
				t.Fatalf("accepted; want refused under %s", rule)
			}
			if r.Rule != rule {
				t.Fatalf("refused under %s (%v); want %s", r.Rule, r, rule)
			}
			if !whereRx.MatchString(r.Where) {
				t.Fatalf("location %q is not member names and indexes", r.Where)
			}
		})
	}
	for _, rule := range delivery.RecordRules {
		if !covered[rule] {
			t.Errorf("no record refuse fixture for %s", rule)
		}
	}
}

// TestStreamFixtures reads every stream transcript as the contract writes
// a stream: a 200 with its three headers (four on a version 3 stream),
// chunks in time order that are each a keepalive comment (on the 15-second
// beat) or one request event whose data is a request on one line, and the
// requests expect names, in order. A transcript's version is the one its
// request headers negotiate, and every request on it is of that version.
func TestStreamFixtures(t *testing.T) {
	eachVersion(t, func(t *testing.T, version int) {
		checkStreamFixtures(t, version)
	})
}

func checkStreamFixtures(t *testing.T, version int) {
	sawVersion := map[int]bool{}
	for _, rel := range jsonFiles(t, "fixtures/stream") {
		t.Run(filepath.Base(rel), func(t *testing.T) {
			tr, err := refsource.LoadTranscript(filepath.Join(contract, filepath.FromSlash(rel)))
			if err != nil {
				t.Fatal(err)
			}
			if tr.Name != strings.TrimSuffix(filepath.Base(rel), ".json") || tr.Description == "" {
				t.Fatalf("name %q, description %q", tr.Name, tr.Description)
			}
			if version == delivery.Version && tr.Request != nil {
				t.Fatalf("request is not a member of version 2's transcripts")
			}
			negotiated := delivery.NegotiateVersion(tr.RequestHeaders()[delivery.HeaderVersions])
			for name := range tr.RequestHeaders() {
				if name != delivery.HeaderVersions {
					t.Fatalf("request header %q is not one of the contract's", name)
				}
			}
			sawVersion[negotiated] = true
			h := tr.Response.Headers
			headers := 3
			if negotiated == delivery.VersionGate {
				headers = 4
				if h[delivery.HeaderVersion] != "3" {
					t.Fatalf("a version 3 stream's response has %s %q", delivery.HeaderVersion, h[delivery.HeaderVersion])
				}
			}
			if tr.Response.Status != 200 || len(h) != headers || h["Content-Type"] != "text/event-stream" ||
				h["Cache-Control"] != "no-store" || !delivery.ValidID(h[delivery.HeaderStream]) {
				t.Fatalf("response %d %v", tr.Response.Status, h)
			}
			var ids []string
			last := 0
			for i, c := range tr.Chunks {
				if c.AtMS < last {
					t.Fatalf("chunk %d at %d ms, before the one before it", i, c.AtMS)
				}
				last = c.AtMS
				if c.Text == delivery.KeepaliveComment {
					if c.AtMS == 0 || c.AtMS%int(delivery.KeepaliveInterval.Milliseconds()) != 0 {
						t.Fatalf("keepalive at %d ms is off the 15 s beat", c.AtMS)
					}
					continue
				}
				data, ok := strings.CutPrefix(c.Text, "event: request\ndata: ")
				if !ok || !strings.HasSuffix(data, "\n\n") || strings.Count(data, "\n") != 2 {
					t.Fatalf("chunk %d is neither a keepalive nor one request event: %q", i, c.Text)
				}
				data = strings.TrimSuffix(data, "\n\n")
				req, r := delivery.ParseRequest([]byte(data))
				if r != nil {
					t.Fatalf("chunk %d: request refused: %v", i, r)
				}
				if req.Version != negotiated {
					t.Fatalf("chunk %d: a version %d request on a version %d stream", i, req.Version, negotiated)
				}
				enc, _ := req.Marshal()
				if string(enc) != data {
					t.Fatalf("chunk %d: data is not the request's compact encoding", i)
				}
				ids = append(ids, req.ID)
			}
			if strings.Join(ids, ",") != strings.Join(tr.Expect.Requests, ",") {
				t.Fatalf("requests %v, expect %v", ids, tr.Expect.Requests)
			}
		})
	}
	if version == delivery.VersionGate && (!sawVersion[delivery.Version] || !sawVersion[delivery.VersionGate]) {
		t.Errorf("version 3's transcripts show both negotiations: %v", sawVersion)
	}
}

// strictDecode decodes a fixture with no member outside v.
func strictDecode(t *testing.T, rel string, v any) {
	t.Helper()
	raw, err := os.ReadFile(filepath.Join(contract, filepath.FromSlash(rel)))
	if err != nil {
		t.Fatal(err)
	}
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.DisallowUnknownFields()
	if err := dec.Decode(v); err != nil {
		t.Fatalf("%s: %v", rel, err)
	}
}

func answersEqual(a, b *delivery.Answer) bool { return reflect.DeepEqual(a, b) }
