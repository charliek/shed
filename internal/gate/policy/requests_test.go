package policy

import (
	"encoding/json"
	"net/url"
	"path"
	"strings"
	"testing"
)

// Paths and methods (plan 045 C1b) are read, and refused, by the same
// grammar as the server's config.
func TestParseRequestRules(t *testing.T) {
	p := mustParse(t, `{"version":2,"mode":"gated","sets":["s"],"allow":[
		{"host":"api.example.test","ports":[443],"paths":["/repos/acme/*","/user"],"methods":["GET","POST"],"sets":[0]},
		{"host":"git.example.test","paths":["/acme/*"],"sets":[0]},
		{"host":"hooks.example.test","methods":["POST"],"sets":[0]}]}`)
	if len(p.Allow) != 3 || len(p.Allow[0].Paths) != 2 || len(p.Allow[0].Methods) != 2 {
		t.Fatalf("parsed %+v", p.Allow)
	}
	// No ports: 443 alone.
	if _, ok := p.Match("git.example.test", 443); !ok {
		t.Fatal("443 refused")
	}
	if _, ok := p.Match("git.example.test", 80); ok {
		t.Fatal("80 allowed to a host only a paths entry names")
	}
	for _, h := range []string{"api.example.test", "git.example.test", "hooks.example.test"} {
		if !p.Terminates(h) || !p.RequestRulesFor(h) {
			t.Fatalf("%s not terminated", h)
		}
	}
	if !p.TerminatesAny() {
		t.Fatal("TerminatesAny")
	}
	plain := mustParse(t, `{"version":2,"mode":"gated","sets":["s"],"allow":[{"host":"api.example.test","sets":[0]}]}`)
	if plain.TerminatesAny() || plain.Terminates("api.example.test") {
		t.Fatal("a plain policy terminates")
	}
	// Round trip.
	b, err := json.Marshal(p)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := Parse(b); err != nil {
		t.Fatalf("round trip: %v (%s)", err, b)
	}
}

func TestParseRefusesRequestRules(t *testing.T) {
	entry := func(e string) string { return `{"version":2,"mode":"gated","sets":["s"],"allow":[` + e + `]}` }
	for name, body := range map[string]string{
		"paths null":         entry(`{"host":"a.example.test","paths":null,"sets":[0]}`),
		"paths empty":        entry(`{"host":"a.example.test","paths":[],"sets":[0]}`),
		"paths not a list":   entry(`{"host":"a.example.test","paths":"/x","sets":[0]}`),
		"path not a string":  entry(`{"host":"a.example.test","paths":[5],"sets":[0]}`),
		"path null element":  entry(`{"host":"a.example.test","paths":[null],"sets":[0]}`),
		"methods null":       entry(`{"host":"a.example.test","methods":null,"sets":[0]}`),
		"methods empty":      entry(`{"host":"a.example.test","methods":[],"sets":[0]}`),
		"ports null":         entry(`{"host":"a.example.test","ports":null,"paths":["/x"],"sets":[0]}`),
		"ports null methods": entry(`{"host":"a.example.test","methods":["GET"],"ports":null,"sets":[0]}`),
		"TRACK":              entry(`{"host":"a.example.test","methods":["TRACK"],"sets":[0]}`),
		"method slash":       entry(`{"host":"a.example.test","methods":["A/B"],"sets":[0]}`),
		"wildcard host":      entry(`{"host":"*.example.test","paths":["/x"],"sets":[0]}`),
		"port 80":            entry(`{"host":"a.example.test","ports":[80],"paths":["/x"],"sets":[0]}`),
		"ports 80 and 443":   entry(`{"host":"a.example.test","ports":[80,443],"methods":["GET"],"sets":[0]}`),
		"other port":         entry(`{"host":"a.example.test","ports":[8443],"paths":["/x"],"sets":[0]}`),
		"relative":           entry(`{"host":"a.example.test","paths":["x"],"sets":[0]}`),
		"inner star":         entry(`{"host":"a.example.test","paths":["/a/*/b"],"sets":[0]}`),
		"star suffix":        entry(`{"host":"a.example.test","paths":["/a*"],"sets":[0]}`),
		"query":              entry(`{"host":"a.example.test","paths":["/a?b"],"sets":[0]}`),
		"percent":            entry(`{"host":"a.example.test","paths":["/a%2e"],"sets":[0]}`),
		"semicolon":          entry(`{"host":"a.example.test","paths":["/a;b"],"sets":[0]}`),
		"dot":                entry(`{"host":"a.example.test","paths":["/a/./b"],"sets":[0]}`),
		"dot-dot":            entry(`{"host":"a.example.test","paths":["/.."],"sets":[0]}`),
		"empty segment":      entry(`{"host":"a.example.test","paths":["/a//b"],"sets":[0]}`),
		"space":              entry(`{"host":"a.example.test","paths":["/a b"],"sets":[0]}`),
		"escaped control":    entry(`{"host":"a.example.test","paths":["/a\u0000"],"sets":[0]}`),
		"non-ASCII":          entry(`{"host":"a.example.test","paths":["/é"],"sets":[0]}`),
		"too long":           entry(`{"host":"a.example.test","paths":["/` + strings.Repeat("a", MaxPathPatternLen) + `"],"sets":[0]}`),
		"twice":              entry(`{"host":"a.example.test","paths":["/a","/a"],"sets":[0]}`),
		"lower-case method":  entry(`{"host":"a.example.test","methods":["get"],"sets":[0]}`),
		"CONNECT":            entry(`{"host":"a.example.test","methods":["CONNECT"],"sets":[0]}`),
		"TRACE":              entry(`{"host":"a.example.test","methods":["TRACE"],"sets":[0]}`),
		"method twice":       entry(`{"host":"a.example.test","methods":["GET","GET"],"sets":[0]}`),
		"method with space":  entry(`{"host":"a.example.test","methods":["GE T"],"sets":[0]}`),
		"method too long":    entry(`{"host":"a.example.test","methods":["` + strings.Repeat("A", MaxMethodLen+1) + `"],"sets":[0]}`),
		"paths given twice":  entry(`{"host":"a.example.test","paths":["/a"],"paths":["/b"],"sets":[0]}`),
		"paths case variant": entry(`{"host":"a.example.test","Paths":["/a"],"sets":[0]}`),
	} {
		t.Run(name, func(t *testing.T) {
			if _, err := Parse([]byte(body)); err == nil {
				t.Fatalf("accepted %s", body)
			}
		})
	}
	many := func(n int, f func(i int) string) string {
		out := make([]string, n)
		for i := range out {
			out[i] = f(i)
		}
		return strings.Join(out, ",")
	}
	if _, err := Parse([]byte(entry(`{"host":"a.example.test","paths":[` + many(MaxEntryPaths, func(i int) string { return `"/p` + strings.Repeat("x", i) + `"` }) + `],"sets":[0]}`))); err != nil {
		t.Fatalf("%d paths: %v", MaxEntryPaths, err)
	}
	if _, err := Parse([]byte(entry(`{"host":"a.example.test","paths":[` + many(MaxEntryPaths+1, func(i int) string { return `"/p` + strings.Repeat("x", i) + `"` }) + `],"sets":[0]}`))); err == nil {
		t.Fatalf("%d paths accepted", MaxEntryPaths+1)
	}
	if _, err := Parse([]byte(entry(`{"host":"a.example.test","methods":[` + many(MaxEntryMethods+1, func(i int) string { return `"M` + strings.Repeat("X", i) + `"` }) + `],"sets":[0]}`))); err == nil {
		t.Fatalf("%d methods accepted", MaxEntryMethods+1)
	}
}

func TestMatchPath(t *testing.T) {
	for _, c := range []struct {
		pattern, path string
		want          bool
	}{
		{"/acme/*", "/acme/", true},
		{"/acme/*", "/acme/x", true},
		{"/acme/*", "/acme/x/y", true},
		{"/acme/*", "/acme", false},
		{"/acme/*", "/acmex/y", false},
		{"/acme/*", "/ACME/x", false},
		{"/user", "/user", true},
		{"/user", "/user/", false},
		{"/user", "/users", false},
		{"/*", "/", true},
		{"/*", "/anything", true},
		{"/", "/", true},
		{"/", "/x", false},
	} {
		if got := MatchPath(c.pattern, c.path); got != c.want {
			t.Errorf("MatchPath(%q, %q) = %v, want %v", c.pattern, c.path, got, c.want)
		}
	}
}

func TestCheckRequestPath(t *testing.T) {
	for p, ok := range map[string]bool{
		"/":              true,
		"/a/b":           true,
		"/a/b/":          true,
		"/a%20b":         true,
		"/a...b":         true,
		"/.well-known/x": true,
		"/a%41":          true,
		"/a%2":           false, // does not decode (net/http refuses it before)
		"":               false,
		"*":              false,
		"a":              false,
		"//":             false,
		"//a":            false,
		"/a//b":          false,
		"/.":             false,
		"/..":            false,
		"/a/./b":         false,
		"/a/../b":        false,
		"/a/..":          false,
		"/a/%2e%2e/b":    false,
		"/a/%2E%2e/b":    false,
		"/a/.%2E/b":      false,
		"/a%2fb":         false,
		"/a%2Fb":         false,
		"/a%5cb":         false,
		"/a%5Cb":         false,
		"/a;b":           false,
		"/a\\b":          false,
		"/a%3bb":         false,
		"/a%3Bb":         false,
		"/a%252e%252e/b": false, // decodes twice to a dot segment
		"/a%252F":        false,
		"/a%255c":        false,
		"/a%253b":        false,
		"/a%25252e":      false, // three times
		"/a%25%32%65":    false, // "%2e" once decoded
		"/a%2525":        false,
		"/a%zz":          false, // does not decode
		"/a%2541":        true,  // a nested escape of 'A'
		"/a%25":          false, // a literal '%': does not decode twice
		"/a%25zz":        false,
		"/a%25%2532e":    false, // "%%32e" once decoded
		"/a%2541%2542":   true,
	} {
		if got := CheckRequestPath(p) == nil; got != ok {
			t.Errorf("CheckRequestPath(%q) passes = %v, want %v", p, got, ok)
		}
	}
}

// The union of the entries for a host (P9).
func TestAllowRequestUnion(t *testing.T) {
	p := mustParse(t, `{"version":2,"mode":"gated","sets":["s"],"allow":[
		{"host":"api.example.test","paths":["/repos/acme/*","/user"],"methods":["GET","POST"],"sets":[0]},
		{"host":"api.example.test","paths":["/repos/acme/x/*"],"sets":[0]},
		{"host":"api.example.test","methods":["HEAD"],"sets":[0]},
		{"host":"plain.example.test","sets":[0]},
		{"host":"plain.example.test","paths":["/only/*"],"sets":[0]}]}`)
	for _, c := range []struct {
		host, method, path string
		port               int
		want               RequestDecision
	}{
		{"api.example.test", "GET", "/repos/acme/a", 443, RequestDecision{Allowed: true, Rule: "/repos/acme/*"}},
		{"api.example.test", "GET", "/repos/acme/x/y", 443, RequestDecision{Allowed: true, Rule: "/repos/acme/x/*"}},
		{"api.example.test", "DELETE", "/repos/acme/x/y", 443, RequestDecision{Allowed: true, Rule: "/repos/acme/x/*"}},
		{"api.example.test", "DELETE", "/repos/acme/a", 443, RequestDecision{MethodRefused: true}},
		{"api.example.test", "get", "/user", 443, RequestDecision{MethodRefused: true}},
		{"api.example.test", "HEAD", "/anything", 443, RequestDecision{Allowed: true}},
		{"api.example.test", "GET", "/anything", 443, RequestDecision{MethodRefused: true}}, // the HEAD entry matched the path
		{"api.example.test", "GET", "/user", 80, RequestDecision{}},
		{"other.example.test", "GET", "/user", 443, RequestDecision{}},
		{"plain.example.test", "DELETE", "/x", 443, RequestDecision{Allowed: true}},
		{"plain.example.test", "GET", "/only/x", 443, RequestDecision{Allowed: true, Rule: "/only/*"}},
		{"plain.example.test", "GET", "/x", 80, RequestDecision{Allowed: true}},
	} {
		got := p.AllowRequest(c.host, c.port, c.method, c.path)
		if got.Allowed != c.want.Allowed || got.Rule != c.want.Rule || got.MethodRefused != c.want.MethodRefused {
			t.Errorf("AllowRequest(%s, %d, %s, %s) = %+v, want %+v", c.host, c.port, c.method, c.path, got, c.want)
		}
		if got.Allowed && !p.HasEntry(got.Entry) {
			t.Errorf("AllowRequest(%s, %s): its entry %+v is not the policy's", c.method, c.path, got.Entry)
		}
	}
	paths := mustParse(t, `{"version":2,"mode":"gated","sets":["s"],"allow":[{"host":"api.example.test","paths":["/a/*"],"sets":[0]}]}`)
	if d := paths.AllowRequest("api.example.test", 443, "GET", "/b"); d.Allowed || d.MethodRefused {
		t.Fatalf("outside the paths: %+v", d)
	}
	// Equal length: the exact pattern before the "/*" one, in one entry
	// or across two; and the entry it is from.
	tie := mustParse(t, `{"version":2,"mode":"gated","sets":["s"],"allow":[
		{"host":"api.example.test","paths":["/acme/*"],"sets":[0]},
		{"host":"api.example.test","paths":["/acme/a","/acme/*"],"methods":["GET"],"sets":[0]}]}`)
	d := tie.AllowRequest("api.example.test", 443, "GET", "/acme/a")
	if d.Rule != "/acme/a" || len(d.Entry.Methods) != 1 {
		t.Fatalf("tie: %+v", d)
	}
	if d := tie.AllowRequest("api.example.test", 443, "GET", "/acme/b"); d.Rule != "/acme/*" {
		t.Fatalf("prefix: %+v", d)
	}
	if !tie.HasEntry(tie.Allow[0]) || tie.HasEntry(Entry{Host: "api.example.test", Paths: []string{"/acme/a"}}) {
		t.Fatal("HasEntry")
	}
	// A "/*" pattern ranks by its literal prefix: "/" above "/*",
	// "/dir/" above "/dir/*", in one entry or across two.
	lit := mustParse(t, `{"version":2,"mode":"gated","sets":["s"],"allow":[
		{"host":"api.example.test","paths":["/*","/dir/*"],"sets":[0]},
		{"host":"api.example.test","paths":["/","/dir/"],"sets":[0]}]}`)
	for path, want := range map[string]string{"/": "/", "/dir/": "/dir/", "/dir/x": "/dir/*", "/x": "/*"} {
		if d := lit.AllowRequest("api.example.test", 443, "GET", path); d.Rule != want {
			t.Errorf("%s: rule %q, want %q", path, d.Rule, want)
		}
	}
	one := mustParse(t, `{"version":2,"mode":"gated","sets":["s"],"allow":[{"host":"api.example.test","paths":["/dir/*","/dir/"],"sets":[0]}]}`)
	if d := one.AllowRequest("api.example.test", 443, "GET", "/dir/"); d.Rule != "/dir/" {
		t.Errorf("one entry: %+v", d)
	}
}

// Request-rule entries never carry plaintext: MatchPlain and PortRule pass
// over them (plan 045 P9).
func TestRequestRulesAreNotPlain(t *testing.T) {
	p := mustParse(t, `{"version":2,"mode":"gated","sets":["s"],"allow":[
		{"host":"api.example.test","ports":[443],"paths":["/a/*"],"sets":[0]},
		{"host":"both.example.test","paths":["/a/*"],"sets":[0]},
		{"host":"both.example.test","ports":[80],"sets":[0]}]}`)
	if _, ok := p.MatchPlain("api.example.test", 443); ok {
		t.Fatal("MatchPlain took a paths entry")
	}
	if _, ok := p.Match("api.example.test", 443); !ok {
		t.Fatal("Match refused 443")
	}
	if p.PortRule("api.example.test", 443) {
		t.Fatal("PortRule took a paths entry")
	}
	if _, ok := p.MatchPlain("both.example.test", 80); !ok {
		t.Fatal("the plain entry for 80 refused")
	}
}

func TestRefusedMethod(t *testing.T) {
	for m, want := range map[string]bool{"TRACE": true, "trace": true, "Track": true, "CONNECT": true, "GET": false, "TRACES": false} {
		if RefusedMethod(m) != want {
			t.Errorf("RefusedMethod(%q) != %v", m, want)
		}
	}
	for m, ok := range map[string]bool{"GET": true, "1GET": true, "M+X": true, "A.B": true, "X!#$%&'*+-.^_`|~9": true, "get": false, "Get": false, "A/B": false, "A B": false, "A:B": false, "": false, "TRACK": false} {
		if got := ValidateMethod(m) == nil; got != ok {
			t.Errorf("ValidateMethod(%q) passes = %v, want %v", m, got, ok)
		}
	}
}

// FuzzRequestPath: a path CheckRequestPath passes holds no dot or empty
// segment once decoded, so a "/*" prefix it matches is a prefix of what
// any server that decodes and cleans it reads; a valid pattern is a path
// the check passes (an exact one) and matches itself.
func FuzzRequestPath(f *testing.F) {
	for _, s := range []string{"/acme/x", "/acme/%2e%2e/x", "/acme/..%2f", "/acme//x", "/acme/./x", "/acme/x;y", "/acme/%252e", "/", "/acme/a%5cb", "/acme/%2", "/acme/%"} {
		f.Add(s, "/acme/*")
	}
	f.Add("/user", "/user")
	for _, s := range []string{"/acme/%3b", "/acme/%252e%252e/", "/acme/%25%32%65", "/acme/%25252f", "/acme/%25%2532e", "/acme/%2541%25"} {
		f.Add(s, "/acme/*")
	}
	f.Fuzz(func(t *testing.T, p, pattern string) {
		if ValidatePathPattern(pattern) == nil {
			body := strings.TrimSuffix(pattern, "*")
			if CheckRequestPath(body) != nil {
				t.Fatalf("valid pattern %q: its path %q fails the request check", pattern, body)
			}
			if !MatchPath(pattern, body) {
				t.Fatalf("valid pattern %q does not match %q", pattern, body)
			}
		}
		if CheckRequestPath(p) != nil {
			return
		}
		if p[0] != '/' || strings.Contains(p, "//") {
			t.Fatalf("passed %q", p)
		}
		u, err := url.PathUnescape(p)
		if err != nil {
			t.Fatalf("passed %q, which does not decode", p)
		}
		// Once decoded: no ';' (a path parameter), and no escape left that
		// a second decoding would turn into structure.
		if strings.ContainsAny(u, ";\\") {
			t.Fatalf("passed %q: decodes to %q", p, u)
		}
		// Checked on the once-decoded string itself: no escape of '.',
		// '/', '\\', ';' or '%' in any case, and it decodes again.
		lu := strings.ToLower(u)
		for _, esc := range []string{"%2e", "%2f", "%5c", "%3b", "%25"} {
			if strings.Contains(lu, esc) {
				t.Fatalf("passed %q: once decoded %q holds %s", p, u, esc)
			}
		}
		u2, err := url.PathUnescape(u)
		if err != nil {
			t.Fatalf("passed %q: once decoded %q does not decode again", p, u)
		}
		for _, s := range strings.Split(u2, "/")[1:] {
			if s == "." || s == ".." {
				t.Fatalf("passed %q: decodes twice to a dot segment (%q)", p, u2)
			}
		}
		if strings.Count(u2, "/") != strings.Count(p, "/") || strings.ContainsAny(u2, ";\\") {
			t.Fatalf("passed %q: decodes twice to %q", p, u2)
		}
		for _, s := range strings.Split(u, "/")[1:] {
			if s == "." || s == ".." {
				t.Fatalf("passed %q: decodes to a dot segment (%q)", p, u)
			}
		}
		if strings.Contains(u, "//") || strings.Contains(u, "\\") {
			t.Fatalf("passed %q: decodes to %q", p, u)
		}
		if ValidatePathPattern(pattern) != nil || !strings.HasSuffix(pattern, "/*") || !MatchPath(pattern, p) {
			return
		}
		prefix := strings.TrimSuffix(pattern, "*")
		if c := path.Clean(u); !strings.HasPrefix(c+"/", prefix) {
			t.Fatalf("%q matches %q but cleans to %q", p, pattern, c)
		}
	})
}
