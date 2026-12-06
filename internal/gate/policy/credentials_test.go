package policy

import (
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"testing"
)

const testPH = "shedgate_abcdefghijklmnopqrstuvwxyz234567"

func credPolicy(creds string) string {
	return `{"version":1,"mode":"gated","allow":[{"host":"api.example.test"}],"credentials":` + creds + `}`
}

func TestParseCredentials(t *testing.T) {
	p := mustParse(t, credPolicy(`[
	 {"name":"forge","placeholder":"`+testPH+`","rules":[
	   {"host":"api.example.test","header":"Authorization","scheme":"Bearer"},
	   {"host":"git.example.test","header":"authorization","scheme":"basic","username":"x-access-token"}]},
	 {"name":"model.v2","placeholder":"shedgate_zyxwvutsrqponmlkjihgfedcba765432","rules":[
	   {"host":"api.example.test","header":"x-api-key","scheme":"RAW"}]}]`))
	if len(p.Credentials) != 2 || p.Credentials[0].Rules[0].Scheme != SchemeBearer || p.Credentials[1].Rules[0].Scheme != SchemeRaw {
		t.Fatalf("parsed %+v", p.Credentials)
	}
	if !p.Terminates("api.example.test") || !p.Terminates("git.example.test") || p.Terminates("other.example.test") {
		t.Fatal("Terminates")
	}
	if b := p.Bindings("api.example.test"); len(b) != 2 || b[0].Credential != "forge" || b[1].Header != "x-api-key" {
		t.Fatalf("bindings %+v", b)
	}
	if !p.HasCredential("model.v2") || p.HasCredential("x") || !p.BindsTo("forge", "git.example.test") || p.BindsTo("model.v2", "git.example.test") {
		t.Fatal("HasCredential / BindsTo")
	}
	// Round trip.
	again := mustParse(t, string(mustMarshal(t, p)))
	if fmt.Sprint(again.Credentials) != fmt.Sprint(p.Credentials) {
		t.Fatalf("round trip %+v", again.Credentials)
	}
	// An empty list is no credentials.
	if p := mustParse(t, credPolicy(`[]`)); len(p.Credentials) != 0 || p.Terminates("api.example.test") {
		t.Fatal("empty list")
	}
}

// Every refusal; none of their errors says the placeholder, a host, a
// header or a username (the sentinel strings).
func TestCredentialRefusals(t *testing.T) {
	rule := func(extra string) string {
		return `{"name":"c","placeholder":"` + testPH + `","rules":[` + extra + `]}`
	}
	ok := `{"host":"api.example.test","header":"Authorization","scheme":"bearer"}`
	many := func(n int, f func(i int) string) string {
		var parts []string
		for i := 0; i < n; i++ {
			parts = append(parts, f(i))
		}
		return strings.Join(parts, ",")
	}
	cases := map[string]string{
		"null":               `null`,
		"not a list":         `{}`,
		"entry not object":   `["SENTINEL"]`,
		"unknown member":     `[{"name":"c","placeholder":"` + testPH + `","rules":[],"SENTINEL":1}]`,
		"no name":            `[{"placeholder":"` + testPH + `","rules":[]}]`,
		"bad name":           `[{"name":"Upper","placeholder":"` + testPH + `","rules":[]}]`,
		"long name":          `[{"name":"` + strings.Repeat("a", 65) + `","placeholder":"` + testPH + `","rules":[]}]`,
		"dup name":           `[` + rule(ok) + `,{"name":"c","placeholder":"shedgate_zyxwvutsrqponmlkjihgfedcba765432","rules":[]}]`,
		"bad placeholder":    `[{"name":"c","placeholder":"shedgate_SENTINEL","rules":[]}]`,
		"placeholder digits": `[{"name":"c","placeholder":"shedgate_abcdefghijklmnopqrstuvwxyz234561","rules":[]}]`,
		"dup placeholder":    `[` + rule(ok) + `,{"name":"d","placeholder":"` + testPH + `","rules":[]}]`,
		"no rules":           `[{"name":"c","placeholder":"` + testPH + `"}]`,
		"rules null":         `[{"name":"c","placeholder":"` + testPH + `","rules":null}]`,
		"too many rules":     `[` + rule(many(17, func(int) string { return ok })) + `]`,
		"wildcard host":      `[` + rule(`{"host":"*.sentinel.example.test","header":"a","scheme":"raw"}`) + `]`,
		"bad host":           `[` + rule(`{"host":"SENTINEL.example.test","header":"a","scheme":"raw"}`) + `]`,
		"address host":       `[` + rule(`{"host":"127.0.0.1:443","header":"a","scheme":"raw"}`) + `]`,
		"bad header":         `[` + rule(`{"host":"api.example.test","header":"SENTINEL header","scheme":"raw"}`) + `]`,
		"host header":        `[` + rule(`{"host":"api.example.test","header":"Host","scheme":"raw"}`) + `]`,
		"content-length":     `[` + rule(`{"host":"api.example.test","header":"content-length","scheme":"raw"}`) + `]`,
		"transfer-encoding":  `[` + rule(`{"host":"api.example.test","header":"Transfer-Encoding","scheme":"raw"}`) + `]`,
		"connection":         `[` + rule(`{"host":"api.example.test","header":"Connection","scheme":"raw"}`) + `]`,
		"upgrade":            `[` + rule(`{"host":"api.example.test","header":"Upgrade","scheme":"raw"}`) + `]`,
		"te":                 `[` + rule(`{"host":"api.example.test","header":"TE","scheme":"raw"}`) + `]`,
		"trailer":            `[` + rule(`{"host":"api.example.test","header":"Trailer","scheme":"raw"}`) + `]`,
		"keep-alive":         `[` + rule(`{"host":"api.example.test","header":"Keep-Alive","scheme":"raw"}`) + `]`,
		"proxy-":             `[` + rule(`{"host":"api.example.test","header":"Proxy-SENTINEL","scheme":"raw"}`) + `]`,
		"bad scheme":         `[` + rule(`{"host":"api.example.test","header":"a","scheme":"SENTINEL"}`) + `]`,
		"username on raw":    `[` + rule(`{"host":"api.example.test","header":"a","scheme":"raw","username":"SENTINEL"}`) + `]`,
		"username colon":     `[` + rule(`{"host":"api.example.test","header":"a","scheme":"basic","username":"SENTINEL:x"}`) + `]`,
		"username control":   `[` + rule(`{"host":"api.example.test","header":"a","scheme":"basic","username":"SENTINEL\u0001"}`) + `]`,
		"username empty":     `[` + rule(`{"host":"api.example.test","header":"a","scheme":"basic","username":""}`) + `]`,
		"rule unknown":       `[` + rule(`{"host":"api.example.test","header":"a","scheme":"raw","SENTINEL":1}`) + `]`,
		"rule paths":         `[` + rule(`{"host":"api.example.test","header":"a","scheme":"raw","paths":["/"]}`) + `]`,
		"name given twice":   `[{"name":"c","name":"d","placeholder":"` + testPH + `","rules":[]}]`,
		"rules given twice":  `[{"name":"c","placeholder":"` + testPH + `","rules":[],"rules":[` + ok + `]}]`,
		"case variant":       `[{"Name":"c","placeholder":"` + testPH + `","rules":[]}]`,
		"rule case variant":  `[` + rule(`{"host":"api.example.test","Header":"a","scheme":"raw"}`) + `]`,
		"rule host twice":    `[` + rule(`{"host":"api.example.test","host":"git.example.test","header":"a","scheme":"raw"}`) + `]`,
		"a value as a key":   `[{"name":"c","placeholder":"` + testPH + `","rules":[],"SENTINELvalue0123456789":"x"}]`,
		"malformed key":      `[{"name":"c","placeholder":"` + testPH + `","rules":[],"SENTINEL`,
		"too many":           `[` + many(65, func(i int) string { return fmt.Sprintf(`{"name":"c%d","placeholder":"%s","rules":[]}`, i, testPH) }) + `]`,
	}
	for name, creds := range cases {
		t.Run(name, func(t *testing.T) {
			_, err := Parse([]byte(credPolicy(creds)))
			if err == nil {
				t.Fatalf("accepted %s", creds)
			}
			if errors.Is(err, ErrNeedsTermination) {
				t.Fatalf("%v is ErrNeedsTermination", err)
			}
			for _, s := range []string{"SENTINEL", "sentinel", testPH, "api.example.test", "Authorization"} {
				if strings.Contains(err.Error(), s) {
					t.Fatalf("the error %q says %q", err, s)
				}
			}
		})
	}
}

// The credentials member given twice, or in another case, is refused
// (the last one never silently wins), and the error quotes nothing.
func TestCredentialsMemberExact(t *testing.T) {
	one := `[{"name":"c","placeholder":"` + testPH + `","rules":[]}]`
	for name, doc := range map[string]string{
		"twice":      `{"version":1,"mode":"gated","allow":[],"credentials":[],"credentials":` + one + `}`,
		"case":       `{"version":1,"mode":"gated","allow":[],"Credentials":` + one + `}`,
		"both cases": `{"version":1,"mode":"gated","allow":[],"credentials":[],"CREDENTIALS":` + one + `}`,
	} {
		t.Run(name, func(t *testing.T) {
			_, err := Parse([]byte(doc))
			if err == nil {
				t.Fatal("accepted")
			}
			if strings.Contains(err.Error(), testPH) || strings.Contains(err.Error(), "Credentials") || strings.Contains(err.Error(), "CREDENTIALS") {
				t.Fatalf("the error %q quotes the document", err)
			}
		})
	}
}

// The Go form is validated the same (Validate): a policy built in Go with
// bad credentials is refused.
func TestValidateCredentials(t *testing.T) {
	p := &Policy{Version: 1, Mode: ModeGated, Credentials: []Credential{{Name: "c", Placeholder: testPH,
		Rules: []CredentialRule{{Host: "api.example.test", Header: "Proxy-Authorization", Scheme: "bearer"}}}}}
	if err := p.Validate(); err == nil {
		t.Fatal("a Proxy- header passed Validate")
	}
	p.Credentials[0].Rules[0].Header = "Authorization"
	if err := p.Validate(); err != nil {
		t.Fatal(err)
	}
	// Paths and methods on an allow rule still need C1b.
	if _, err := Parse([]byte(`{"version":1,"mode":"gated","allow":[{"host":"a.example.test","methods":["GET"]}]}`)); !errors.Is(err, ErrNeedsTermination) {
		t.Fatalf("methods: %v", err)
	}
}

func TestPlaceholderGrammar(t *testing.T) {
	for s, want := range map[string]bool{
		testPH:                                true,
		"shedgate_" + strings.Repeat("a", 31): false,
		"shedgate_" + strings.Repeat("a", 33): false,
		"shedgate_" + strings.Repeat("A", 32): false,
		"shedgate_" + strings.Repeat("1", 32): false,
		"Shedgate_" + strings.Repeat("a", 32): false,
		"shedgate-" + strings.Repeat("a", 32): false,
		"shedgate_" + strings.Repeat("2", 32): true,
	} {
		if ValidPlaceholder(s) != want {
			t.Errorf("%q: %v", s, !want)
		}
	}
}

func mustMarshal(t *testing.T, p *Policy) []byte {
	t.Helper()
	b, err := json.Marshal(p)
	if err != nil {
		t.Fatal(err)
	}
	return b
}
