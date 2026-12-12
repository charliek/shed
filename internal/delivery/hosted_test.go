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
)

// The hosted fixtures (CONTRACT.md, "Hosted exchanges" and "Hosted
// replies"), each version's, held to their closed languages here. The
// exchanges run against the reference account service in
// internal/directory/refserver, which reads version 2's until it speaks
// version 3 (plan 048's H3 moves it); version 3's are only held to their
// language until then. A server's classification of the replies, through
// its hosted client and this package's hosted source, is
// internal/directory's TestHostedRepliesClassified (version 3's).

// hostedReply is one reply of a hosted/replies fixture.
type hostedReply struct {
	Status      *int              `json:"status"`
	Headers     map[string]string `json:"headers"`
	Body        json.RawMessage   `json:"body"`
	Text        *string           `json:"text"`
	Answer      string            `json:"answer"`
	Generate    string            `json:"generate"`
	Silent      bool              `json:"silent"`
	Unreachable bool              `json:"unreachable"`
}

type hostedReplyFixture struct {
	Name        string        `json:"name"`
	Description string        `json:"description"`
	Request     string        `json:"request"`
	Token       *hostedReply  `json:"token"`
	Calls       []hostedReply `json:"calls"`
	Expect      struct {
		Result string `json:"result"`
		Reason string `json:"reason"`
		Rule   string `json:"rule"`
		// Gate (version 3) is what a values request's reply does at the
		// gate: applied, cleared or kept.
		Gate string `json:"gate"`
	} `json:"expect"`
}

// replyGenerators are the generated 200 bodies of each version's reply
// language.
var replyGenerators = map[int][]string{
	delivery.Version:     {"oversize", "truncated", "echo_bearer"},
	delivery.VersionGate: {"oversize", "truncated", "echo_bearer", "echo_bearer_gate"},
}

// isValuesFixture reports whether a request fixture's reason is start or
// refresh: a request for gate credentials' values alone.
func isValuesFixture(t *testing.T, name string) bool {
	t.Helper()
	var rf struct {
		Name        string          `json:"name"`
		Description string          `json:"description"`
		Request     json.RawMessage `json:"request"`
	}
	strictDecode(t, "fixtures/requests/"+name+".json", &rf)
	req, r := delivery.ParseRequest(rf.Request)
	if r != nil {
		t.Fatalf("request %s: %v", name, r)
	}
	return req.Reason == delivery.ReasonStart || req.Reason == delivery.ReasonRefresh
}

// checkReply holds one reply to the language: a status, or exactly one of
// silent and unreachable; at most one body form; answer and generate only
// on a call's 200 (answer on any call status, as call-created shows).
func checkReply(t *testing.T, version int, rel, where string, r *hostedReply, call bool) {
	t.Helper()
	if r.Silent || r.Unreachable {
		if r.Status != nil || r.Headers != nil || r.Body != nil || r.Text != nil || r.Answer != "" || r.Generate != "" || (r.Silent && r.Unreachable) {
			t.Errorf("%s %s: a silent or unreachable reply has nothing else", rel, where)
		}
		return
	}
	if r.Status == nil || *r.Status < 100 || *r.Status > 599 || r.Headers == nil {
		t.Errorf("%s %s: no status or headers", rel, where)
		return
	}
	forms := 0
	for _, has := range []bool{r.Body != nil, r.Text != nil, r.Answer != "", r.Generate != ""} {
		if has {
			forms++
		}
	}
	if forms > 1 {
		t.Errorf("%s %s: more than one body form", rel, where)
	}
	if (r.Answer != "" || r.Generate != "") && !call {
		t.Errorf("%s %s: answer and generate are a call's", rel, where)
	}
	if r.Generate != "" && (*r.Status != 200 || !slices.Contains(replyGenerators[version], r.Generate)) {
		t.Errorf("%s %s: generate %q on %d", rel, where, r.Generate, *r.Status)
	}
	if r.Answer != "" {
		dir, name, ok := strings.Cut(r.Answer, "/")
		if !ok || (dir != "accept" && dir != "refuse") {
			t.Errorf("%s %s: answer %q is not accept/<name> or refuse/<name>", rel, where, r.Answer)
			return
		}
		if _, err := os.Stat(filepath.Join(contract, "fixtures", "answers", dir, name+".json")); err != nil {
			t.Errorf("%s %s: answer %q: %v", rel, where, r.Answer, err)
		}
	}
}

// TestHostedReplyFixtures holds every hosted/replies fixture of each
// version to its closed language: a request fixture that exists, a token
// reply and calls in the reply language, a second call only after a 401,
// and an expectation that names a result, a failure reason the record knows
// and, exactly for answer_refused, an answer rule; on version 3, and
// exactly for a values request, what happens at the gate, as the result
// allows.
func TestHostedReplyFixtures(t *testing.T) {
	eachVersion(t, checkHostedReplyFixtures)
}

func checkHostedReplyFixtures(t *testing.T, version int) {
	for _, rel := range jsonFiles(t, "fixtures/hosted/replies") {
		t.Run(filepath.Base(rel), func(t *testing.T) {
			var f hostedReplyFixture
			strictDecode(t, rel, &f)
			if f.Name != strings.TrimSuffix(filepath.Base(rel), ".json") || f.Description == "" {
				t.Fatalf("name %q, description %q", f.Name, f.Description)
			}
			if _, err := os.Stat(filepath.Join(contract, "fixtures", "requests", f.Request+".json")); err != nil {
				t.Fatalf("request %q: %v", f.Request, err)
			}
			if f.Token != nil {
				checkReply(t, version, rel, "token", f.Token, false)
			}
			if len(f.Calls) > 2 {
				t.Fatalf("%d calls: one, and one more after a 401", len(f.Calls))
			}
			for i := range f.Calls {
				checkReply(t, version, rel, "call", &f.Calls[i], true)
				if i == 1 && (f.Calls[0].Status == nil || *f.Calls[0].Status != 401) {
					t.Errorf("a second call after a first that is not a 401")
				}
			}
			if len(f.Calls) == 0 && f.Token == nil {
				t.Fatalf("neither a token reply nor a call")
			}
			e := f.Expect
			switch e.Result {
			case "accepted", "not_applicable":
				if e.Reason != "" || e.Rule != "" {
					t.Errorf("expect %+v: a reason or rule on %s", e, e.Result)
				}
			case "failed":
				if !slices.Contains(delivery.FailureReasons, delivery.StepReason(e.Reason)) ||
					delivery.StepReason(e.Reason) == delivery.ReasonWriteFailed || delivery.StepReason(e.Reason) == delivery.ReasonImageTooOld {
					t.Errorf("expect.reason %q is not a source failure", e.Reason)
				}
				if (e.Reason == string(delivery.ReasonAnswerRefused)) != (e.Rule != "") {
					t.Errorf("expect.rule %q with reason %q", e.Rule, e.Reason)
				}
				if e.Rule != "" && !delivery.ValidRule(delivery.Rule(e.Rule)) {
					t.Errorf("expect.rule %q is not a rule", e.Rule)
				}
			default:
				t.Errorf("expect.result %q", e.Result)
			}
			values := isValuesFixture(t, f.Request)
			switch {
			case version == delivery.Version && e.Gate != "":
				t.Errorf("expect.gate is not a member of version 2's replies")
			case version == delivery.Version:
			case values != (e.Gate != ""):
				t.Errorf("expect.gate %q for a request that is a values request: %v", e.Gate, values)
			case e.Gate == "":
			case e.Result == "not_applicable" && e.Gate != "cleared",
				e.Result == "failed" && e.Gate != "kept",
				e.Result == "accepted" && e.Gate != "applied" && e.Gate != "kept":
				t.Errorf("expect.gate %q with result %s", e.Gate, e.Result)
			}
		})
	}
}

// TestHostedReplyAnswersAreJudged: a reply that carries an answer fixture
// expects what that fixture's own judgement gives (accepted, or refused
// under its rule), so the two folders cannot drift apart; and an accepted
// answer to a values request is applied exactly when it has a gate member.
func TestHostedReplyAnswersAreJudged(t *testing.T) {
	eachVersion(t, func(t *testing.T, _ int) { checkHostedReplyAnswers(t) })
}

func checkHostedReplyAnswers(t *testing.T) {
	n := 0
	for _, rel := range jsonFiles(t, "fixtures/hosted/replies") {
		var f hostedReplyFixture
		strictDecode(t, rel, &f)
		last := f.Calls
		if len(last) == 0 || last[len(last)-1].Answer == "" || *last[len(last)-1].Status != 200 {
			continue
		}
		af := loadAnswerFixture(t, "fixtures/answers/"+last[len(last)-1].Answer+".json")
		if af.Request != f.Request {
			t.Errorf("%s: the answer fixture answers %s, the reply's request is %s", rel, af.Request, f.Request)
		}
		switch {
		case af.Expect.Result == "accepted" && f.Expect.Result != "accepted":
			t.Errorf("%s: an accepted answer, expect %+v", rel, f.Expect)
		case af.Expect.Result == "refused" && (f.Expect.Reason != string(delivery.ReasonAnswerRefused) || f.Expect.Rule != af.Expect.Rule):
			t.Errorf("%s: an answer refused under %s, expect %+v", rel, af.Expect.Rule, f.Expect)
		}
		n++
		if f.Expect.Result != "accepted" || f.Expect.Gate == "" {
			continue
		}
		body, err := af.Body(refsource.FixtureRequestID)
		if err != nil {
			t.Fatalf("%s: %v", rel, err)
		}
		a, r := delivery.ParseAnswer(body, fixtureRequest(t, af))
		if r != nil {
			t.Fatalf("%s: %v", rel, r)
		}
		if (a.Gate != nil) != (f.Expect.Gate == "applied") {
			t.Errorf("%s: expect.gate %s for an answer whose gate member is there: %v", rel, f.Expect.Gate, a.Gate != nil)
		}
	}
	if n == 0 {
		t.Fatal("no reply carries an answer fixture")
	}
}

// hostedExchangeMembers are the closed language of hosted/exchanges: the
// directory contract's exchange members, a request's body_bytes and a
// response's answer.
var (
	hostedScenarioMembers = []string{"name", "description", "before", "assertion", "token", "request", "response", "then"}
	hostedStepMembers     = []string{"before", "assertion", "token", "request", "response"}
	hostedRequestMembers  = []string{"method", "path", "headers", "body", "body_bytes"}
	hostedResponseMembers = []string{"status", "headers", "body", "text", "answer"}
	hostedSetUpSteps      = []string{"users.remove", "users.set_admin", "servers.disable", "clock.set", "lookups.fail", "limits.exhaust", "sources.set", "deliveries.deny"}
	// hostedAnswerMembers are a response answer's members, by version:
	// version 3 adds what the answer holds (items, gate).
	hostedAnswerMembers = map[int][]string{
		delivery.Version:     {"result"},
		delivery.VersionGate: {"result", "items", "gate"},
	}
)

func membersIn(t *testing.T, where string, raw json.RawMessage, allowed []string) map[string]json.RawMessage {
	t.Helper()
	var m map[string]json.RawMessage
	if err := json.Unmarshal(raw, &m); err != nil {
		t.Fatalf("%s: %v", where, err)
	}
	for k := range m {
		if !slices.Contains(allowed, k) {
			t.Errorf("%s: member %q is not in the language", where, k)
		}
	}
	return m
}

// oldVersionExchange is the one exchange whose body is of another version
// than its folder's.
const oldVersionExchange = "deliveries-old-version"

// gateVariableRx is an env item's variable (CONTRACT.md, section 2).
var gateVariableRx = regexp.MustCompile(`^[A-Z_][A-Z0-9_]{0,127}$`)

// checkStoredGate holds a sources.set step's gate credentials to section
// 2's rules (judged as an answer to req would be) and to what makes them
// storable as marked credentials: one rule with no username each, and a
// name that is an environment variable's gate name.
func checkStoredGate(t *testing.T, where string, gate json.RawMessage, req *delivery.Request) {
	t.Helper()
	body := []byte(`{"version":3,"id":"` + req.ID + `","items":[],"problems":[],"gate":` + string(gate) + `}`)
	a, r := delivery.ParseAnswer(body, req)
	if r != nil {
		t.Errorf("%s: the gate credentials break %s: %v", where, r.Rule, r)
		return
	}
	for _, g := range a.Gate {
		variable := strings.ToUpper(strings.ReplaceAll(g.Name, "-", "_"))
		if !gateVariableRx.MatchString(variable) || strings.ToLower(strings.ReplaceAll(variable, "_", "-")) != g.Name {
			t.Errorf("%s: %s is not an environment variable's gate name", where, g.Name)
		}
		if len(g.Rules) != 1 || g.Rules[0].Username != "" {
			t.Errorf("%s: %s has %d rules (a username: %v), not one rule with no username", where, g.Name, len(g.Rules), len(g.Rules) > 0 && g.Rules[0].Username != "")
		}
	}
}

// sameGate reports whether two gate lists hold the same credentials, by
// name in any order, each with the same value and rules.
func sameGate(t *testing.T, a, b json.RawMessage) bool {
	t.Helper()
	canon := func(raw json.RawMessage) map[string]string {
		var list []map[string]json.RawMessage
		if err := json.Unmarshal(raw, &list); err != nil {
			t.Fatalf("gate %s: %v", raw, err)
		}
		out := map[string]string{}
		for _, c := range list {
			var name string
			_ = json.Unmarshal(c["name"], &name)
			b, _ := json.Marshal(c) // map keys sorted: a canonical form
			out[name] = string(b)
		}
		return out
	}
	return reflect.DeepEqual(canon(a), canon(b))
}

// TestHostedExchangeFixtures holds every hosted/exchanges fixture of each
// version to its closed language (members, set-up steps, a response's
// answer), and checks every request body sent to /v1/deliveries that the
// service should answer is a request of this version. On version 3 it also
// holds the gate credentials a sources.set step stores, and an answer's
// expected gate to the person's stored source; a values request's answer
// names its items (none) and its gate, which it always has.
func TestHostedExchangeFixtures(t *testing.T) {
	eachVersion(t, checkHostedExchangeFixtures)
}

func checkHostedExchangeFixtures(t *testing.T, version int) {
	for _, rel := range jsonFiles(t, "fixtures/hosted/exchanges") {
		t.Run(filepath.Base(rel), func(t *testing.T) {
			raw, err := os.ReadFile(filepath.Join(contract, filepath.FromSlash(rel)))
			if err != nil {
				t.Fatal(err)
			}
			top := membersIn(t, rel, raw, hostedScenarioMembers)
			var name string
			_ = json.Unmarshal(top["name"], &name)
			if name != strings.TrimSuffix(filepath.Base(rel), ".json") {
				t.Errorf("name %q", name)
			}
			steps := []map[string]json.RawMessage{top}
			if then, ok := top["then"]; ok {
				var more []json.RawMessage
				if err := json.Unmarshal(then, &more); err != nil {
					t.Fatal(err)
				}
				for _, st := range more {
					steps = append(steps, membersIn(t, rel+" then", st, hostedStepMembers))
				}
			}
			// stored is each person's stored gate credentials, by the
			// sources.set steps run so far ([] for a source that releases
			// none).
			stored := map[string]json.RawMessage{}
			var pending []json.RawMessage // sources.set gates, checked against the next request
			for _, st := range steps {
				if b, ok := st["before"]; ok {
					var list []map[string]json.RawMessage
					if err := json.Unmarshal(b, &list); err != nil {
						t.Fatal(err)
					}
					for _, s := range list {
						for k, v := range s {
							if len(s) != 1 || !slices.Contains(hostedSetUpSteps, k) {
								t.Errorf("set-up step %v is not one the language names", s)
							}
							if k != "sources.set" {
								continue
							}
							var user string
							if json.Unmarshal(v, &user) == nil {
								stored[user] = json.RawMessage(`[]`)
								continue
							}
							if version == delivery.Version {
								t.Errorf("sources.set %s: version 2's takes a user name only", v)
								continue
							}
							src := membersIn(t, rel+" sources.set", v, []string{"user", "gate"})
							if json.Unmarshal(src["user"], &user) != nil || user == "" || src["gate"] == nil {
								t.Errorf("sources.set %s: a user and a gate", v)
								continue
							}
							stored[user] = src["gate"]
							pending = append(pending, src["gate"])
						}
					}
				}
				req := membersIn(t, rel+" request", st["request"], hostedRequestMembers)
				resp := membersIn(t, rel+" response", st["response"], hostedResponseMembers)
				var path string
				_ = json.Unmarshal(req["path"], &path)
				if path != "/v1/deliveries" {
					continue
				}
				// Every body sent to the service carries this version, the
				// refused bodies included, but deliveries-old-version's,
				// whose point is an older one.
				var sent struct {
					Version *json.RawMessage `json:"version"`
				}
				if req["body"] != nil && json.Unmarshal(req["body"], &sent) == nil && name != oldVersionExchange {
					if sent.Version == nil || string(*sent.Version) != strconv.Itoa(version) {
						t.Errorf("a body sent to /v1/deliveries is not of version %d", version)
					}
				}
				spec, ok := resp["answer"]
				if !ok {
					continue
				}
				if !bytes.Equal(resp["status"], []byte("200")) {
					t.Errorf("answer on %s", resp["status"])
				}
				r, refusal := delivery.ParseRequest(req["body"])
				if refusal != nil {
					t.Fatalf("the request judged against is refused: %v", refusal)
				}
				if r.Version != version {
					t.Errorf("the request judged against is of version %d", r.Version)
				}
				for _, g := range pending {
					checkStoredGate(t, rel+" sources.set", g, r)
				}
				pending = nil
				a := membersIn(t, rel+" answer", spec, hostedAnswerMembers[version])
				if !bytes.Equal(a["result"], []byte(`"accepted"`)) {
					t.Errorf("answer.result %s: only accepted is in the language", a["result"])
				}
				values := r.Reason == delivery.ReasonStart || r.Reason == delivery.ReasonRefresh
				var items string
				if a["items"] != nil && (json.Unmarshal(a["items"], &items) != nil || (items != "some" && items != "none")) {
					t.Errorf("answer.items %s: some or none", a["items"])
				}
				if version == delivery.VersionGate && values && (items != "none" || a["gate"] == nil) {
					t.Errorf("a values request's answer names no items and its gate: items %q, gate %s", items, a["gate"])
				}
				if items == "none" && !values {
					t.Errorf("answer.items none for a %s", r.Reason)
				}
				if g := a["gate"]; g != nil {
					want, ok := stored[r.User]
					if !ok {
						t.Errorf("answer.gate for %q, who has no source", r.User)
					} else if !sameGate(t, g, want) {
						t.Errorf("answer.gate %s, the source stores %s", g, want)
					}
				}
			}
			if len(pending) != 0 {
				t.Errorf("a sources.set gate no request is judged after")
			}
		})
	}
}
