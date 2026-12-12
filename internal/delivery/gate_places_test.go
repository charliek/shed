package delivery_test

import (
	"encoding/base64"
	"encoding/hex"
	"fmt"
	"strings"
	"testing"

	"github.com/charliek/shed/internal/delivery"
)

// The leftover rule's places, order, views and forms as the contract pins
// them (plan 045 P-H, P-I; C3 review round 1).

// rawAnswer is a version 3 answer to v3Request written as given: members
// in the order written, so the document's order is the test's.
func rawAnswer(members string) []byte {
	return []byte(`{"version":3,"id":"` + gateID + `",` + members + `}`)
}

const gateOf = `{"name":"k","value":"%s","rules":[{"host":"api.example.test","header":"Authorization","scheme":"bearer"}]}`

func gateJSON(values ...string) string {
	parts := make([]string, 0, len(values))
	for i, v := range values {
		parts = append(parts, strings.Replace(strings.Replace(gateOf, "%s", v, 1), `"name":"k"`, `"name":"k`+string(rune('0'+i))+`"`, 1))
	}
	return `"gate":[` + strings.Join(parts, ",") + `]`
}

func judgeRaw(t *testing.T, body []byte) *delivery.Refusal {
	t.Helper()
	_, r := delivery.JudgeFor(body, v3Request(), delivery.JudgeForOptions(nil, true, false))
	return r
}

func wantLeftover(t *testing.T, r *delivery.Refusal, where string) {
	t.Helper()
	if r == nil || r.Rule != delivery.RuleGateValueInItem || r.Where != where {
		t.Fatalf("got %v, want gate_value_in_item at %s", r, where)
	}
}

// TestLeftoverPlacesInDocumentOrder: the id first; then the items and the
// problems in the order the document gives them, each one's members in its
// order; the gate member's own fields after everything else (P-I).
func TestLeftoverPlacesInDocumentOrder(t *testing.T) {
	const v = "fixture-lowercase-value-07"
	msg := `{"provider":"api-keys","code":"command_failed","message":"` + hex.EncodeToString([]byte(v)) + `"}`
	item := `{"fingerprint":"` + v + `","name":"n.` + v + `","provider":"files","kind":"file","stage":1,"base":"home","path":".config/n","mode":"0600","content":"eA==" }`
	t.Run("id first", func(t *testing.T) {
		// The id is the request's: a value inside it is still a leftover,
		// before every other place, here before an item and a problem that
		// hold it too (a scan that read the id last would name them).
		inID := gateID[4:24]
		withID := `{"fingerprint":"` + inID + `","name":"n","provider":"files","kind":"file","stage":1,"base":"home","path":".config/n","mode":"0600","content":"eA=="}`
		idMsg := `{"provider":"api-keys","code":"command_failed","message":"` + inID + `"}`
		wantLeftover(t, judgeRaw(t, rawAnswer(`"items":[`+withID+`],"problems":[`+idMsg+`],`+gateJSON(inID))), "id")
		wantLeftover(t, judgeRaw(t, rawAnswer(`"problems":[`+idMsg+`],"items":[`+withID+`],`+gateJSON(inID))), "id")
	})
	t.Run("problems before items", func(t *testing.T) {
		wantLeftover(t, judgeRaw(t, rawAnswer(`"problems":[`+msg+`],"items":[`+item+`],`+gateJSON(v))), "problems[0].message")
	})
	t.Run("items before problems", func(t *testing.T) {
		wantLeftover(t, judgeRaw(t, rawAnswer(`"items":[`+item+`],"problems":[`+msg+`],`+gateJSON(v))), "items[0].fingerprint")
	})
	t.Run("an item's members in its order", func(t *testing.T) {
		swapped := `{"name":"n.` + v + `","fingerprint":"` + v + `","provider":"files","kind":"file","stage":1,"base":"home","path":".config/n","mode":"0600","content":"eA=="}`
		wantLeftover(t, judgeRaw(t, rawAnswer(`"items":[`+swapped+`],"problems":[],`+gateJSON(v))), "items[0].name")
	})
	t.Run("a problem's members in its order", func(t *testing.T) {
		p := `{"message":"` + v + `","provider":"` + v + `","code":"signed_out"}`
		wantLeftover(t, judgeRaw(t, rawAnswer(`"items":[],"problems":[`+p+`],`+gateJSON(v))), "problems[0].message")
	})
	t.Run("gate fields after everything, whatever the document's order", func(t *testing.T) {
		g := `"gate":[{"name":"k","value":"` + v + `","rules":[{"host":"` + v + `.example.test","header":"Authorization","scheme":"bearer"}]}]`
		wantLeftover(t, judgeRaw(t, rawAnswer(g+`,"items":[],"problems":[`+msg+`]`)), "problems[0].message")
		wantLeftover(t, judgeRaw(t, rawAnswer(g+`,"items":[],"problems":[]`)), "gate[0].rules[0].host")
	})
}

// TestLeftoverGateFields (P-I): a value in a credential's name, or in a
// rule's host, header or username, of its own credential or another's, is
// refused at that field, before anything is stored.
func TestLeftoverGateFields(t *testing.T) {
	const low = "fixture-lowercase-value-07"
	const hv = "Fixture_Header-Value.07"
	const leak = "Fixture+Value/Not=A-Credential_07~~~"
	rule := func(host, header, scheme, username string) string {
		s := `{"host":"` + host + `","header":"` + header + `","scheme":"` + scheme + `"`
		if username != "" {
			s += `,"username":"` + username + `"`
		}
		return s + "}"
	}
	cred := func(name, value string, rules ...string) string {
		return `{"name":"` + name + `","value":"` + value + `","rules":[` + strings.Join(rules, ",") + `]}`
	}
	ok := rule("api.example.test", "Authorization", "bearer", "")
	cases := []struct {
		name, gate, where string
	}{
		{"name", cred(low, low, ok), "gate[0].name"},
		{"name of another", cred("first", low, ok) + "," + cred("n."+low, "Other-Value-0000001", ok), "gate[1].name"},
		{"host", cred("k", low, rule(low+".example.test", "Authorization", "bearer", "")), "gate[0].rules[0].host"},
		{"host hex", cred("k", low, ok, rule(hex.EncodeToString([]byte(low))+".example.test", "Authorization", "bearer", "")), "gate[0].rules[1].host"},
		{"header", cred("k", hv, rule("api.example.test", "X-"+hv, "raw", "")), "gate[0].rules[0].header"},
		{"username", cred("k", leak, rule("git.example.test", "Authorization", "basic", "user-"+leak)), "gate[0].rules[0].username"},
		{"username base64", cred("k", leak, rule("git.example.test", "Authorization", "basic", base64.StdEncoding.EncodeToString([]byte(leak)))), "gate[0].rules[0].username"},
		{"cross credential", cred("first", leak, rule(low+".example.test", "Authorization", "bearer", "")) + "," + cred("second", low, ok), "gate[0].rules[0].host"},
		{"name before rules", cred(low, low, rule(low+".example.test", "Authorization", "bearer", "")), "gate[0].name"},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			r := judgeRaw(t, rawAnswer(`"items":[],"problems":[],"gate":[`+c.gate+`]`))
			wantLeftover(t, r, c.where)
			for _, v := range []string{low, hv, leak} {
				if strings.Contains(r.Error(), v) {
					t.Fatalf("the refusal holds a value: %q", r.Error())
				}
			}
		})
	}
}

// TestLeftoverContentAsWritten (P-H): a file's content is looked at as
// written too, the base64 text of its bytes after substitution: a
// base64-shaped value written as the text itself is found, though the
// decoded bytes do not hold it.
func TestLeftoverContentAsWritten(t *testing.T) {
	const v = "QUJDREVGR0hJSktM" // the base64 text of ABCDEFGHIJKL
	item := `{"name":"f","provider":"files","kind":"file","stage":1,"base":"home","path":".config/f","mode":"0600","content":"` + v + `","fingerprint":"fp"}`
	wantLeftover(t, judgeRaw(t, rawAnswer(`"items":[`+item+`],"problems":[],`+gateJSON(v))), "items[0].content")
	// After substitution the text is the substituted bytes' base64: a
	// replaced value leaves nothing behind in it.
	const w = "Fixture-Raw-Value-0001"
	raw := `{"name":"f","provider":"files","kind":"file","stage":1,"base":"home","path":".config/f","mode":"0600","content":"` +
		base64.StdEncoding.EncodeToString([]byte("token "+w+"\n")) + `","fingerprint":"fp"}`
	if r := judgeRaw(t, rawAnswer(`"items":[`+raw+`],"problems":[],`+gateJSON(w))); r != nil {
		t.Fatalf("a replaced value refused: %v", r)
	}
}

// TestGateScannerForms pins the views and forms: base64 of the value's
// whole 3-byte groups at each start (so a value inside a longer encoding
// is found), hex in lower or upper case but not mixed, percent escapes
// undone once with an invalid one kept, and JSON's \uXXXX (a surrogate
// pair as one character) and \/ undone, every other backslash kept.
func TestGateScannerForms(t *testing.T) {
	const v = "Fixture+Value/Not=A-Credential_07~~~"
	bs := string(rune(92)) // a backslash
	sc := delivery.NewGateScanner([]string{v})
	found := map[string]string{
		"raw": "x" + v + "y",
	}
	for k := 0; k < 3; k++ {
		for tail := 0; tail < 3; tail++ {
			buf := append(append([]byte("xy")[:k], v...), []byte("!!")[:tail]...)
			whole := append(append([]byte("<<<"), buf...), '>')
			found[fmt.Sprintf("base64 std %d %d", k, tail)] = base64.StdEncoding.EncodeToString(whole)
			found[fmt.Sprintf("base64 url %d %d", k, tail)] = base64.RawURLEncoding.EncodeToString(whole)
		}
	}
	found["hex lower"] = hex.EncodeToString([]byte(v))
	found["hex upper"] = strings.ToUpper(hex.EncodeToString([]byte(v)))
	found["percent upper"] = "%46ixture%2BValue%2FNot%3DA-Credential_07~~~"
	found["percent lower"] = "%46ixture%2bValue%2fNot%3dA-Credential_07~~~"
	found["percent after an invalid escape"] = "%zz%46ixture+Value/Not=A-Credential_07~~~"
	found["json u"] = bs + "u0046ixture+Value" + bs + "/Not=A-Credential_07~~~"
	found["json u upper"] = "Fixture+Value/Not" + bs + "u003DA-Credential_07~~~"
	found["json after a surrogate pair"] = bs + "uD83D" + bs + "uDE00" + bs + "u0046ixture+Value/Not=A-Credential_07~~~"
	found["json after a kept backslash"] = bs + bs + "u0046ixture+Value/Not=A-Credential_07~~~"
	for name, text := range found {
		if !sc.Holds(text) {
			t.Errorf("%s: %q not found", name, text)
		}
	}
	h := hex.EncodeToString([]byte(v))
	i := strings.IndexAny(h, "abcdef")
	notFound := map[string]string{
		"hex mixed":            h[:i] + strings.ToUpper(h[i:i+1]) + h[i+1:],
		"percent twice":        strings.ReplaceAll(found["percent upper"], "%", "%25"),
		"other backslash kept": "Fixture+Value/Not=A-C" + bs + "redential_07~~~",
		"unpaired half kept":   "Fixture+Value/Not=A-Credential_07~~" + bs + "uD83D~",
		"empty":                "",
	}
	for name, text := range notFound {
		if sc.Holds(text) {
			t.Errorf("%s: %q found", name, text)
		}
	}
	if delivery.NewGateScanner(nil).Holds(v) {
		t.Error("an empty scanner found something")
	}
}
