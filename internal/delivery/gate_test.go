package delivery_test

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"log"
	"net/url"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/charliek/shed/internal/delivery"
	"github.com/charliek/shed/internal/delivery/deliverytest"
	"github.com/charliek/shed/internal/gate/policy"
	"github.com/charliek/shed/internal/gatecred"
)

// Contract version 3's gate credentials on the server side (plan 045 C3):
// substitution, the leftover rule, the value rules, the judge's
// placeholders, and the start and refresh requests.

const gateID = "0123456789abcdef0123456789abcdef"

// v3Request is a version 3 create request, judged against.
func v3Request() *delivery.Request {
	return &delivery.Request{Version: delivery.VersionGate, ID: gateID, Reason: delivery.ReasonCreate,
		Deadline: "2026-11-23T10:00:30Z", User: "ada",
		Shed: delivery.RequestShed{Name: "widgets", ID: "q6c3g4ymb5m2dkxwe7kyz5hhzu", Backend: delivery.BackendFirecracker, ProjectDir: "/home/shed/widgets"}}
}

func gateCred(name, value string) map[string]any {
	return map[string]any{"name": name, "value": value,
		"rules": []map[string]any{{"host": "api.example.test", "header": "Authorization", "scheme": "bearer"}}}
}

func fileItem(name, path string, content []byte) map[string]any {
	return map[string]any{"name": name, "provider": "files", "kind": "file", "stage": 1, "base": "home", "path": path,
		"mode": "0600", "content": base64.StdEncoding.EncodeToString(content), "fingerprint": "fp"}
}

func envItem(name, variable, value string) map[string]any {
	return map[string]any{"name": name, "provider": "api-keys", "kind": "env", "variable": variable, "value": value, "fingerprint": "fp"}
}

func gateBody(t *testing.T, items, problems []map[string]any, gate []map[string]any) []byte {
	t.Helper()
	if items == nil {
		items = []map[string]any{}
	}
	if problems == nil {
		problems = []map[string]any{}
	}
	doc := map[string]any{"version": 3, "id": gateID, "items": items, "problems": problems}
	if gate != nil {
		doc["gate"] = gate
	}
	b, err := json.Marshal(doc)
	if err != nil {
		t.Fatal(err)
	}
	return b
}

// TestSubstitution: every occurrence of each value, in file contents and
// env values, several times in one item, becomes its placeholder; the
// placeholders given are kept, a new name gets a fresh one, and nothing
// else changes.
func TestSubstitution(t *testing.T) {
	const tok = "ghp_FixtureTokenNotACredential0001"
	const key = "sk-fixture-model-key-not-a-key-0001"
	body := gateBody(t, []map[string]any{
		fileItem("hosts", ".config/gh/hosts.yml", []byte("a: "+tok+"\nb: "+tok+tok+"\nc: "+key+"\n")),
		envItem("key", "EXAMPLE_KEY", "Bearer "+key),
		envItem("plain", "PLAIN", "nothing-here"),
	}, nil, []map[string]any{gateCred("github", tok), gateCred("model", key)})
	known := "shedgate_abcdefghijklmnopqrstuvwxyz234567"
	a, r := delivery.JudgeFor(body, v3Request(), delivery.JudgeForOptions(map[string]string{"github": known, "gone": "shedgate_zzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzz"}, true, false))
	if r != nil {
		t.Fatal(r)
	}
	gh, model := a.Gate[0].Placeholder, a.Gate[1].Placeholder
	if gh != known || !policy.ValidPlaceholder(model) || model == known {
		t.Fatalf("placeholders %q %q", gh, model)
	}
	if got := string(a.Items[0].Content); got != "a: "+gh+"\nb: "+gh+gh+"\nc: "+model+"\n" {
		t.Fatalf("content %q", got)
	}
	if a.Items[1].Value != "Bearer "+model || a.Items[2].Value != "nothing-here" {
		t.Fatalf("env values %q %q", a.Items[1].Value, a.Items[2].Value)
	}
	if string(a.Gate[0].Value) != tok || string(a.Gate[1].Value) != key {
		t.Fatal("the gate member's values changed")
	}
	// A second judgement with no placeholders makes fresh, distinct ones.
	b, r := delivery.JudgeFor(body, v3Request(), delivery.JudgeForOptions(nil, true, false))
	if r != nil {
		t.Fatal(r)
	}
	if b.Gate[0].Placeholder == gh || b.Gate[0].Placeholder == b.Gate[1].Placeholder {
		t.Fatalf("fresh placeholders %q %q", b.Gate[0].Placeholder, b.Gate[1].Placeholder)
	}
}

// TestNewPlaceholder: shedgate_ and 32 of [a-z2-7], from crypto/rand.
func TestNewPlaceholder(t *testing.T) {
	seen := map[string]bool{}
	for range 200 {
		p := delivery.NewPlaceholder()
		if len(p) != 41 || !strings.HasPrefix(p, "shedgate_") || !policy.ValidPlaceholder(p) || seen[p] {
			t.Fatalf("placeholder %q", p)
		}
		for _, c := range p[len("shedgate_"):] {
			if (c < 'a' || c > 'z') && (c < '2' || c > '7') {
				t.Fatalf("placeholder %q", p)
			}
		}
		seen[p] = true
	}
}

// TestValidGateValue: 16 to 1,024 bytes of [A-Za-z0-9._~+/=-], never
// holding shedgate_.
func TestValidGateValue(t *testing.T) {
	cases := []struct {
		v  string
		ok bool
	}{
		{strings.Repeat("a", 16), true},
		{strings.Repeat("a", 15), false},
		{strings.Repeat("a", 1024), true},
		{strings.Repeat("a", 1025), false},
		{"AZaz09._~+/=-abc", true},
		{"has space inside!", false},
		{"colon:in-the-value", false},
		{"percent%41-value-x", false},
		{"x-shedgate_abcdefgh", false},
		{"café-not-ascii-value", false},
		{"tab\tin-the-value-x", false},
	}
	for _, c := range cases {
		if got := delivery.ValidGateValue(c.v); got != c.ok {
			t.Errorf("ValidGateValue(%q) = %v, want %v", c.v, got, c.ok)
		}
	}
}

// encodings are the forms of P5(d) the leftover rule finds, each as the
// text that holds the value.
func encodings(v string) map[string]string {
	b := []byte(v)
	out := map[string]string{
		"raw":           v,
		"percent-upper": strings.ReplaceAll(url.QueryEscape(v), "+", "%20"),
		"percent-every": func() string {
			var s strings.Builder
			for _, c := range b {
				fmt.Fprintf(&s, "%%%02X", c)
			}
			return s.String()
		}(),
		"percent-lower": func() string {
			var s strings.Builder
			for _, c := range b {
				fmt.Fprintf(&s, "%%%02x", c)
			}
			return s.String()
		}(),
		"hex-lower":   hex.EncodeToString(b),
		"hex-upper":   strings.ToUpper(hex.EncodeToString(b)),
		"json-u":      `\u00` + hex.EncodeToString(b[:1]) + v[1:],
		"json-slash":  strings.ReplaceAll(v, "/", `\/`),
		"json-u-last": v[:len(v)-1] + `\u00` + hex.EncodeToString(b[len(b)-1:]),
	}
	for k := range 3 {
		prefix := []byte("xy")[:k]
		out[fmt.Sprintf("base64-%d", k)] = base64.StdEncoding.EncodeToString(append(prefix, b...))
		out[fmt.Sprintf("base64url-%d", k)] = base64.RawURLEncoding.EncodeToString(append(prefix, b...))
	}
	return out
}

// TestLeftoverEveryFormAndPlace (P5(d), P18(c)): a gate value left in any
// of the forms, in any place but the gate member, refuses the answer under
// gate_value_in_item at that place; the refusal never holds the value or
// any form of it.
func TestLeftoverEveryFormAndPlace(t *testing.T) {
	// A value with / and + and ~, so every form differs from the raw one.
	const v = "Fixture+Value/Not=A-Credential_07~~~"
	forms := encodings(v)
	gate := []map[string]any{gateCred("leak", v)}
	type place struct {
		where string
		body  func(text string) []byte
	}
	places := []place{
		{"items[0].content", func(s string) []byte {
			return gateBody(t, []map[string]any{fileItem("f", ".config/f", []byte("x "+s+"\n"))}, nil, gate)
		}},
		{"items[0].value", func(s string) []byte {
			return gateBody(t, []map[string]any{envItem("e", "EXAMPLE", "x "+s)}, nil, gate)
		}},
		{"problems[0].message", func(s string) []byte {
			return gateBody(t, nil, []map[string]any{{"provider": "api-keys", "code": "command_failed", "message": "m " + s}}, gate)
		}},
	}
	for _, p := range places {
		for name, text := range forms {
			if name == "raw" && p.where != "problems[0].message" {
				continue // replaced by the substitution: no leftover (TestSubstitution)
			}
			t.Run(p.where+"/"+name, func(t *testing.T) {
				_, r := delivery.JudgeFor(p.body(text), v3Request(), delivery.JudgeForOptions(nil, true, false))
				if r == nil || r.Rule != delivery.RuleGateValueInItem || r.Where != p.where {
					t.Fatalf("got %v, want gate_value_in_item at %s", r, p.where)
				}
				for _, f := range forms {
					if strings.Contains(r.Error(), f) || strings.Contains(r.Where, f) {
						t.Fatalf("the refusal holds a form of the value: %q", r.Error())
					}
				}
			})
		}
	}
	// The places with narrower alphabets, each with a value that fits.
	lower := "fixture-lowercase-value-07"
	upper := "FIXTURE_UPPER_VALUE_07"
	finger := "Fixture_Finger-Value_07"
	pathV := "Fixture.Value-in.a.path_7"
	narrow := []struct {
		where, value string
		items        []map[string]any
		problems     []map[string]any
	}{
		{"items[0].name", lower, []map[string]any{fileItem("n."+lower, ".config/n", []byte("x"))}, nil},
		{"items[0].provider", lower, []map[string]any{func() map[string]any {
			it := fileItem("n", ".config/n", []byte("x"))
			it["provider"] = lower
			return it
		}()}, nil},
		{"items[0].variable", upper, []map[string]any{envItem("n", "X_"+upper, "x")}, nil},
		{"items[0].fingerprint", finger, []map[string]any{func() map[string]any {
			it := fileItem("n", ".config/n", []byte("x"))
			it["fingerprint"] = finger
			return it
		}()}, nil},
		{"items[0].path", pathV, []map[string]any{fileItem("n", ".config/"+pathV, []byte("x"))}, nil},
		{"items[0].path", pathV, []map[string]any{fileItem("n", ".config/"+hex.EncodeToString([]byte(pathV)), []byte("x"))}, nil},
		{"items[0].path", pathV, []map[string]any{fileItem("n", ".config/"+strings.ToUpper(hex.EncodeToString([]byte(pathV))), []byte("x"))}, nil},
		{"items[0].path", pathV, []map[string]any{fileItem("n", ".config/%46"+pathV[1:], []byte("x"))}, nil},
		{"problems[0].provider", lower, nil, []map[string]any{{"provider": lower, "code": "signed_out", "message": ""}}},
	}
	for i, c := range narrow {
		t.Run(fmt.Sprintf("%s/%d", c.where, i), func(t *testing.T) {
			_, r := delivery.JudgeFor(gateBody(t, c.items, c.problems, []map[string]any{gateCred("leak", c.value)}), v3Request(), delivery.JudgeForOptions(nil, true, false))
			if r == nil || r.Rule != delivery.RuleGateValueInItem || r.Where != c.where {
				t.Fatalf("got %v, want gate_value_in_item at %s", r, c.where)
			}
			if strings.Contains(r.Error(), c.value) {
				t.Fatalf("the refusal holds the value: %q", r.Error())
			}
		})
	}
}

// TestLeftoverOrder: the substitution's size rules come before the
// leftover rule, and the leftover rule names the first place in order.
func TestLeftoverOrder(t *testing.T) {
	const v = "fixture-value-0123456789"
	body := gateBody(t, []map[string]any{
		fileItem("a", ".config/a", []byte(v)),
		fileItem("b", ".config/b", []byte(hex.EncodeToString([]byte(v)))),
		envItem("c", "C", base64.StdEncoding.EncodeToString([]byte(v))),
	}, nil, []map[string]any{gateCred("k", v)})
	_, r := delivery.JudgeFor(body, v3Request(), delivery.JudgeForOptions(nil, true, false))
	if r == nil || r.Rule != delivery.RuleGateValueInItem || r.Where != "items[1].content" {
		t.Fatalf("got %v", r)
	}
	// The size rules again come before the leftover rule: a file the
	// substitution grows past 1 MiB and a leftover in an earlier item are
	// file_too_large; an env value grown past 8,192 bytes is value_too_long
	// at its item, before a leftover in the item ahead of it.
	a16 := strings.Repeat("a", 16)
	body = gateBody(t, []map[string]any{
		envItem("e", "E", hex.EncodeToString([]byte(a16))),
		fileItem("big", ".config/big", []byte(strings.Repeat(a16, 409216/16))),
	}, nil, []map[string]any{gateCred("a16", a16)})
	if _, r := delivery.JudgeFor(body, v3Request(), delivery.JudgeForOptions(nil, true, false)); r == nil || r.Rule != delivery.RuleFileTooLarge || r.Where != "items[1].content" {
		t.Fatalf("size then leftover: got %v", r)
	}
	body = gateBody(t, []map[string]any{
		fileItem("f", ".config/f", []byte(hex.EncodeToString([]byte(a16)))),
		envItem("e", "E", strings.Repeat(a16, 3200/16)),
	}, nil, []map[string]any{gateCred("a16", a16)})
	if _, r := delivery.JudgeFor(body, v3Request(), delivery.JudgeForOptions(nil, true, false)); r == nil || r.Rule != delivery.RuleValueTooLong || r.Where != "items[1].value" {
		t.Fatalf("value size then leftover: got %v", r)
	}
	// With the sizes in bounds, the same leftover is found.
	body = gateBody(t, []map[string]any{
		fileItem("f", ".config/f", []byte(hex.EncodeToString([]byte(a16)))),
		envItem("e", "E", a16),
	}, nil, []map[string]any{gateCred("a16", a16)})
	if _, r := delivery.JudgeFor(body, v3Request(), delivery.JudgeForOptions(nil, true, false)); r == nil || r.Rule != delivery.RuleGateValueInItem || r.Where != "items[0].content" {
		t.Fatalf("leftover: got %v", r)
	}
}

// TestGateRulesOnVersion2: an answer to a version 2 request is judged by
// version 2 whatever it claims: gate is an unknown member, version 3 is
// unsupported; a version 3 request refuses version 2.
func TestGateRulesOnVersion2(t *testing.T) {
	v2 := v3Request()
	v2.Version = delivery.Version
	withGate := strings.Replace(string(gateBody(t, nil, nil, []map[string]any{gateCred("k", "fixture-value-0123456789")})), `"version":3`, `"version":2`, 1)
	if _, r := delivery.JudgeFor([]byte(withGate), v2, delivery.JudgeForOptions(nil, true, false)); r == nil || r.Rule != delivery.RuleUnknownMember {
		t.Fatalf("gate on v2: %v", r)
	}
	if _, r := delivery.JudgeFor(gateBody(t, nil, nil, nil), v2, delivery.JudgeForOptions(nil, true, false)); r == nil || r.Rule != delivery.RuleUnsupportedVer {
		t.Fatalf("version 3 to v2: %v", r)
	}
	plain := strings.Replace(string(gateBody(t, nil, nil, nil)), `"version":3`, `"version":2`, 1)
	if _, r := delivery.JudgeFor([]byte(plain), v3Request(), delivery.JudgeForOptions(nil, true, false)); r == nil || r.Rule != delivery.RuleUnsupportedVer {
		t.Fatalf("version 2 to v3: %v", r)
	}
	if a, r := delivery.JudgeFor([]byte(plain), v2, delivery.JudgeForOptions(nil, true, false)); r != nil || a.Gate != nil || a.Version != 2 {
		t.Fatalf("version 2 to v2: %v %+v", r, a)
	}
}

// The no-substitution switch's tests are gate_switch_test.go (no gatetest
// tag) and gate_switch_on_test.go (the tag).

// hexOf is v as lower-case hex.
func hexOf(v string) string { return hex.EncodeToString([]byte(v)) }

// ---- start and refresh (ValuesRequester) ----

// valuesFixture is a service whose source is alice's machine on a stream
// of the given version, answering with answer.
type valuesFixture struct {
	src  *deliverytest.Source
	svc  *delivery.Service
	req  *delivery.ValuesRequester
	shed delivery.RequestShed
}

func newValuesFixture(t *testing.T, version int, answer func(*delivery.Request) []byte) *valuesFixture {
	t.Helper()
	f := &valuesFixture{src: deliverytest.NewSource()}
	f.svc = delivery.NewService(f.src, 5*time.Second)
	f.src.Attach(f.svc)
	f.src.SetVersion("alice", version)
	f.src.Set("alice", deliverytest.Answer, answer)
	f.shed = delivery.RequestShed{Name: "box", ID: "boxid", Backend: delivery.BackendFirecracker, ProjectDir: "/home/shed/box"}
	f.req = delivery.NewValuesRequester(f.svc, func(name string) (delivery.RequestShed, error) {
		if name != "box" {
			return delivery.RequestShed{}, errors.New("no such shed")
		}
		return f.shed, nil
	})
	return f
}

func valuesRequest(reason string, names []string, apply func(context.Context, []gatecred.Value, []string, []string) error) gatecred.ValuesRequest {
	return gatecred.ValuesRequest{
		Shed: gatecred.Incarnation{Name: "box", CreatedAt: time.Date(2026, 12, 1, 0, 0, 0, 0, time.UTC)},
		ID:   "boxid", User: "alice", Origin: delivery.OriginLocal, Reason: reason, Seq: 1, Credentials: storedMetas(names...), Apply: apply,
	}
}

// storedMetas are the shed's stored gate credentials of names, with the
// rules sentinelAnswer gives them.
func storedMetas(names ...string) []gatecred.Meta {
	rules := map[string][]policy.CredentialRule{
		"github":   {{Host: "api.git.example.test", Header: "Authorization", Scheme: "bearer"}},
		"model":    {{Host: "api.model.example.test", Header: "x-api-key", Scheme: "raw"}},
		"new-name": {{Host: "new.example.test", Header: "Authorization", Scheme: "bearer"}},
	}
	var out []gatecred.Meta
	for _, n := range names {
		out = append(out, gatecred.Meta{Name: n, Placeholder: "shedgate_" + (n + strings.Repeat("a", 32))[:32], Rules: rules[n]})
	}
	return out
}

// sentinelAnswer answers with an item whose body holds a sentinel and with
// three gate credentials.
const itemSentinel = "SENTINEL-ITEM-BODY-NEVER-SEEN"

func sentinelAnswer(req *delivery.Request) []byte {
	return deliverytest.GateAnswerOf(req.ID,
		[]deliverytest.FileItem{{Name: "f", Provider: "files", Stage: 1, Base: delivery.BaseHome, Path: ".config/f", Mode: "0600", Content: []byte(itemSentinel)}},
		[]deliverytest.EnvItem{{Name: "e", Provider: "api-keys", Variable: "E", Value: itemSentinel}},
		[]delivery.Problem{{Provider: "files", Code: "unreadable", Message: itemSentinel}},
		[]deliverytest.GateCred{
			{Name: "github", Value: "ghp_FixtureTokenNotACredential0001", Rules: []deliverytest.GateRule{{Host: "api.git.example.test", Header: "Authorization", Scheme: "bearer"}}},
			{Name: "model", Value: "sk-fixture-model-key-not-a-key-0001", Rules: []deliverytest.GateRule{{Host: "api.model.example.test", Header: "x-api-key", Scheme: "raw"}}},
			{Name: "new-name", Value: "fixture-new-name-value-0001", Rules: []deliverytest.GateRule{{Host: "new.example.test", Header: "Authorization", Scheme: "bearer"}}},
		})
}

// captureLog sends the standard logger to a buffer for the test.
func captureLog(t *testing.T) *lockedBuffer {
	t.Helper()
	b := &lockedBuffer{}
	prev := log.Writer()
	log.SetOutput(b)
	t.Cleanup(func() { log.SetOutput(prev) })
	return b
}

type lockedBuffer struct {
	mu sync.Mutex
	b  bytes.Buffer
}

func (l *lockedBuffer) Write(p []byte) (int, error) {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.b.Write(p)
}

func (l *lockedBuffer) String() string {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.b.String()
}

// TestValuesRequestStartAndRefresh: a version 3 request of reason start or
// refresh goes to the machine; its answer's items and problems are dropped
// (the itemSentinel reaches no log and no Apply), and only the values of the
// names the shed has are applied (a new name is ignored).
func TestValuesRequestStartAndRefresh(t *testing.T) {
	for _, reason := range []string{gatecred.ReasonStart, gatecred.ReasonRefresh} {
		t.Run(reason, func(t *testing.T) {
			logs := captureLog(t)
			f := newValuesFixture(t, delivery.VersionGate, sentinelAnswer)
			var got []gatecred.Value
			var reasons [][]string
			err := f.req.RequestValues(context.Background(), valuesRequest(reason, []string{"github", "model"}, func(_ context.Context, v []gatecred.Value, absent, changed []string) error {
				got, reasons = v, [][]string{absent, changed}
				return nil
			}))
			if err != nil {
				t.Fatal(err)
			}
			reqs := f.src.Requests()
			if len(reqs) != 1 || reqs[0].Version != delivery.VersionGate || string(reqs[0].Reason) != reason || reqs[0].Shed.ID != "boxid" {
				t.Fatalf("requests %+v", reqs)
			}
			var names []string
			for _, v := range got {
				names = append(names, v.Name)
			}
			if !slices.Equal(names, []string{"github", "model"}) || string(got[0].Value) != "ghp_FixtureTokenNotACredential0001" {
				t.Fatalf("applied %v", names)
			}
			if reasons[0] != nil || reasons[1] != nil {
				t.Fatalf("absent %v changed %v for an answer with every name, bound alike", reasons[0], reasons[1])
			}
			if strings.Contains(logs.String(), itemSentinel) || strings.Contains(logs.String(), "ghp_Fixture") {
				t.Fatalf("the log holds an item body or a value: %q", logs.String())
			}
		})
	}
}

// TestValuesRequestKeepsOnlyTheStoredRules (branch review #2): a start or
// refresh answer's value is taken only for a credential whose rules equal
// the shed's stored ones (as a set). The source that now binds github to
// another host (its config edited, its key rotated, before any provision)
// gets no value taken for github, which stays missing until the next
// provision; model, unchanged, is taken. The log names the credential,
// never a value.
func TestValuesRequestKeepsOnlyTheStoredRules(t *testing.T) {
	logs := captureLog(t)
	f := newValuesFixture(t, delivery.VersionGate, sentinelAnswer)
	var got []gatecred.Value
	var absent, changed []string
	r := valuesRequest(gatecred.ReasonRefresh, []string{"github", "model", "gone"}, func(_ context.Context, v []gatecred.Value, a, c []string) error {
		got, absent, changed = v, a, c
		return nil
	})
	// The shed has github bound to its former host, and a credential the
	// source no longer gives.
	r.Credentials[0].Rules = []policy.CredentialRule{{Host: "old.git.example.test", Header: "Authorization", Scheme: "bearer"}}
	r.Credentials[2].Rules = []policy.CredentialRule{{Host: "gone.example.test", Header: "Authorization", Scheme: "bearer"}}
	if err := f.req.RequestValues(context.Background(), r); err != nil {
		t.Fatal(err)
	}
	if len(got) != 1 || got[0].Name != "model" {
		t.Fatalf("applied %v, want model alone", got)
	}
	// The machine source's answer records the two reasons too (P-e).
	if !slices.Equal(changed, []string{"github"}) || !slices.Equal(absent, []string{"gone"}) {
		t.Fatalf("changed %v absent %v, want [github] and [gone]", changed, absent)
	}
	if !strings.Contains(logs.String(), "gate credential github to other rules") {
		t.Fatalf("the log does not name the changed credential: %q", logs.String())
	}
	if strings.Contains(logs.String(), "ghp_Fixture") || strings.Contains(logs.String(), "api.git.example.test") {
		t.Fatalf("the log holds a value or a rule: %q", logs.String())
	}
	// The same rules in another order, or a header in another case, are
	// the same rules.
	two := []policy.CredentialRule{{Host: "api.git.example.test", Header: "authorization", Scheme: "Bearer"}}
	r = valuesRequest(gatecred.ReasonRefresh, []string{"github"}, func(_ context.Context, v []gatecred.Value, _, _ []string) error {
		got = v
		return nil
	})
	r.Credentials[0].Rules = two
	f2 := newValuesFixture(t, delivery.VersionGate, sentinelAnswer)
	if err := f2.req.RequestValues(context.Background(), r); err != nil {
		t.Fatal(err)
	}
	if len(got) != 1 || got[0].Name != "github" {
		t.Fatalf("applied %v, want github", got)
	}
}

// TestValuesRequestOnlyToVersion3Machines: a version 2 stream and an
// offline or unbound machine are sent nothing; a directory user's request
// goes to the account service, never to their machine (with no account
// service reachable yet it is no answer, not ErrNoGateSource).
func TestValuesRequestOnlyToVersion3Machines(t *testing.T) {
	apply := func(context.Context, []gatecred.Value, []string, []string) error {
		t.Error("applied")
		return nil
	}
	t.Run("version 2 stream", func(t *testing.T) {
		f := newValuesFixture(t, delivery.Version, sentinelAnswer)
		if err := f.req.RequestValues(context.Background(), valuesRequest(gatecred.ReasonStart, []string{"github"}, apply)); !errors.Is(err, delivery.ErrNoGateSource) {
			t.Fatalf("err = %v", err)
		}
		if n := len(f.src.Requests()); n != 0 {
			t.Fatalf("%d requests", n)
		}
	})
	t.Run("offline", func(t *testing.T) {
		f := newValuesFixture(t, delivery.VersionGate, sentinelAnswer)
		f.src.Set("alice", deliverytest.Offline, nil)
		if err := f.req.RequestValues(context.Background(), valuesRequest(gatecred.ReasonStart, []string{"github"}, apply)); !errors.Is(err, delivery.ErrNoGateSource) {
			t.Fatalf("err = %v", err)
		}
	})
	t.Run("the account service", func(t *testing.T) {
		f := newValuesFixture(t, delivery.VersionGate, sentinelAnswer)
		f.svc.SetOrigin(func(string) string { return delivery.OriginDirectory })
		r := valuesRequest(gatecred.ReasonRefresh, []string{"github"}, apply)
		r.Origin = delivery.OriginDirectory
		err := f.req.RequestValues(context.Background(), r)
		if err == nil || errors.Is(err, delivery.ErrNoGateSource) || errors.Is(err, gatecred.ErrStale) || !strings.Contains(err.Error(), "source_offline") {
			t.Fatalf("err = %v, want no answer (source_offline)", err)
		}
		if n := len(f.src.Requests()); n != 0 {
			t.Fatalf("%d requests", n)
		}
	})
}

// TestValuesRequestChecks: an origin that changed, a shed made again
// under its name (another id), a reason that is not start or refresh, and
// a refused answer apply nothing; Apply's own refusal (a stale answer) is
// returned.
func TestValuesRequestChecks(t *testing.T) {
	apply := func(context.Context, []gatecred.Value, []string, []string) error {
		t.Error("applied")
		return nil
	}
	t.Run("origin changed", func(t *testing.T) {
		f := newValuesFixture(t, delivery.VersionGate, sentinelAnswer)
		f.svc.SetOrigin(func(string) string { return delivery.OriginDirectory })
		if err := f.req.RequestValues(context.Background(), valuesRequest(gatecred.ReasonStart, []string{"github"}, apply)); !errors.Is(err, delivery.ErrShedOriginChanged) {
			t.Fatalf("err = %v", err)
		}
	})
	t.Run("another incarnation", func(t *testing.T) {
		f := newValuesFixture(t, delivery.VersionGate, sentinelAnswer)
		f.shed.ID = "otherid"
		if err := f.req.RequestValues(context.Background(), valuesRequest(gatecred.ReasonStart, []string{"github"}, apply)); !errors.Is(err, gatecred.ErrStale) {
			t.Fatalf("err = %v", err)
		}
		if n := len(f.src.Requests()); n != 0 {
			t.Fatalf("%d requests", n)
		}
	})
	t.Run("not start or refresh", func(t *testing.T) {
		f := newValuesFixture(t, delivery.VersionGate, sentinelAnswer)
		if err := f.req.RequestValues(context.Background(), valuesRequest("create", []string{"github"}, apply)); err == nil {
			t.Fatal("a create values request was sent")
		}
	})
	t.Run("refused answer", func(t *testing.T) {
		f := newValuesFixture(t, delivery.VersionGate, func(req *delivery.Request) []byte {
			return deliverytest.AnswerOf(req.ID, nil, nil, nil) // version 2 to a version 3 request
		})
		if err := f.req.RequestValues(context.Background(), valuesRequest(gatecred.ReasonStart, []string{"github"}, apply)); err == nil {
			t.Fatal("a refused answer was applied")
		}
	})
	t.Run("stale", func(t *testing.T) {
		f := newValuesFixture(t, delivery.VersionGate, sentinelAnswer)
		err := f.req.RequestValues(context.Background(), valuesRequest(gatecred.ReasonStart, []string{"github"}, func(context.Context, []gatecred.Value, []string, []string) error {
			return gatecred.ErrStale
		}))
		if !errors.Is(err, gatecred.ErrStale) {
			t.Fatalf("err = %v", err)
		}
	})
}

// TestValuesRequestSequence (P12): with the store, an answer to an older
// request is not applied after a newer one's, and an accepted answer
// replaces the whole set (a name absent from it loses its value).
func TestValuesRequestSequence(t *testing.T) {
	dir := t.TempDir()
	store := gatecred.NewStore(func(string) string { return dir })
	inc := gatecred.Incarnation{Name: "box", CreatedAt: time.Date(2026, 12, 1, 0, 0, 0, 0, time.UTC)}
	metas := []gatecred.Meta{
		{Name: "github", Placeholder: delivery.NewPlaceholder(), Rules: []policy.CredentialRule{{Host: "api.git.example.test", Header: "Authorization", Scheme: policy.SchemeBearer}}},
		{Name: "model", Placeholder: delivery.NewPlaceholder(), Rules: []policy.CredentialRule{{Host: "api.model.example.test", Header: "x-api-key", Scheme: policy.SchemeRaw}}},
	}
	if err := store.Replace(inc, gatecred.Owner{User: "alice", Origin: delivery.OriginLocal}, "", metas); err != nil {
		t.Fatal(err)
	}
	only := func(name string) func(*delivery.Request) []byte {
		return func(req *delivery.Request) []byte {
			full := sentinelAnswer(req)
			var doc map[string]any
			_ = json.Unmarshal(full, &doc)
			var kept []any
			for _, g := range doc["gate"].([]any) {
				if g.(map[string]any)["name"] == name {
					kept = append(kept, g)
				}
			}
			doc["gate"] = kept
			b, _ := json.Marshal(doc)
			return b
		}
	}
	f := newValuesFixture(t, delivery.VersionGate, only("github"))
	applyAt := func(seq uint64) func(context.Context, []gatecred.Value, []string, []string) error {
		return func(_ context.Context, v []gatecred.Value, _, _ []string) error {
			if !store.Load(inc, seq, v) {
				return gatecred.ErrStale
			}
			return nil
		}
	}
	older, newer := store.Begin(inc), store.Begin(inc)
	r := valuesRequest(gatecred.ReasonStart, []string{"github", "model"}, applyAt(newer))
	if err := f.req.RequestValues(context.Background(), r); err != nil {
		t.Fatal(err)
	}
	if _, vs := store.Values(inc); len(vs) != 1 || vs[0].Name != "github" {
		t.Fatalf("after the newer answer: %v", vs)
	}
	f.src.Set("alice", deliverytest.Answer, sentinelAnswer)
	r = valuesRequest(gatecred.ReasonStart, []string{"github", "model"}, applyAt(older))
	if err := f.req.RequestValues(context.Background(), r); !errors.Is(err, gatecred.ErrStale) {
		t.Fatalf("the older answer: %v", err)
	}
	if _, vs := store.Values(inc); len(vs) != 1 {
		t.Fatalf("the older answer was applied: %d values", len(vs))
	}
}
