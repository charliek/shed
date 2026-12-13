package policy

import (
	"encoding/json"
	"fmt"
	"slices"
	"strings"
	"testing"
)

func mustParse(t *testing.T, s string) *Policy {
	t.Helper()
	p, err := Parse([]byte(s))
	if err != nil {
		t.Fatalf("Parse(%s): %v", s, err)
	}
	return p
}

func TestParseExample(t *testing.T) {
	p := mustParse(t, `{"version": 2, "mode": "gated", "audit": false,
	 "sets": ["github", "staging"],
	 "allow": [{"host": "github.com", "sets": [0]}, {"host": "db.staging.example.test", "ports": [5432], "sets": [1]}]}`)
	if p.Version != 2 || p.Mode != ModeGated || p.Audit || len(p.Sets) != 2 || len(p.Allow) != 2 {
		t.Fatalf("parsed %+v", p)
	}
	if got := p.Allow[1].Ports; len(got) != 1 || got[0] != 5432 {
		t.Fatalf("ports %v", got)
	}
}

func TestParseEmptyAllow(t *testing.T) {
	for _, s := range []string{
		`{"version":2,"mode":"gated","allow":[]}`,
		`{"version":2,"mode":"gated","allow":null}`,
		`{"version":2,"mode":"gated"}`,
	} {
		p := mustParse(t, s)
		if len(p.Allow) != 0 || p.NameAllowed("api.example.test") {
			t.Fatalf("%s: allows something", s)
		}
	}
}

func TestParseRefuses(t *testing.T) {
	cases := []struct{ name, body string }{
		{"credentials null", `{"version":2,"mode":"gated","allow":[],"credentials":null}`},
		{"unknown top member", `{"version":2,"mode":"gated","allow":[],"rules":[]}`},
		{"case-folded member", `{"version":2,"mode":"gated","Allow":[]}`},
		{"unknown entry member", `{"version":2,"mode":"gated","sets":["s"],"allow":[{"host":"a.example.test","comment":"x","sets":[0]}]}`},
		{"version 1", `{"version":1,"mode":"gated","allow":[]}`},
		{"version 1 with sets", `{"version":1,"mode":"gated","sets":["s"],"allow":[{"host":"a.example.test","sets":[0]}]}`},
		{"version 3", `{"version":3,"mode":"gated","allow":[]}`},
		{"version string", `{"version":"1","mode":"gated","allow":[]}`},
		{"version float", `{"version":1.5,"mode":"gated","allow":[]}`},
		{"no version", `{"mode":"gated","allow":[]}`},
		{"mode open", `{"version":2,"mode":"open","allow":[]}`},
		{"no mode", `{"version":2,"allow":[]}`},
		{"audit string", `{"version":2,"mode":"gated","audit":"yes","allow":[]}`},
		{"bad set name", `{"version":2,"mode":"gated","sets":["Bad"],"allow":[]}`},
		{"no host", `{"version":2,"mode":"gated","sets":["s"],"allow":[{"ports":[443]}]}`},
		{"empty ports", `{"version":2,"mode":"gated","sets":["s"],"allow":[{"host":"a.example.test","ports":[],"sets":[0]}]}`},
		{"port 0", `{"version":2,"mode":"gated","sets":["s"],"allow":[{"host":"a.example.test","ports":[0],"sets":[0]}]}`},
		{"port 65536", `{"version":2,"mode":"gated","sets":["s"],"allow":[{"host":"a.example.test","ports":[65536],"sets":[0]}]}`},
		{"wildcard other port", `{"version":2,"mode":"gated","sets":["s"],"allow":[{"host":"*.example.test","ports":[8080],"sets":[0]}]}`},
		{"entry not object", `{"version":2,"mode":"gated","sets":["s"],"allow":["a.example.test"]}`},
		{"not an object", `[]`},
		{"null", `null`},
		{"trailing data", `{"version":2,"mode":"gated","allow":[]} {}`},
		{"trailing bracket", `{"version":2,"mode":"gated","allow":[]} ]`},
		{"trailing brace", `{"version":2,"mode":"gated","allow":[]}}`},
		{"trailing comma", `{"version":2,"mode":"gated","allow":[]},`},
		{"trailing in a member", `{"version":2,"mode":"gated","sets":["s"],"allow":[{"host":"a.example.test","ports":[443],"sets":[0]}]}]`},
		{"bad host", `{"version":2,"mode":"gated","sets":["s"],"allow":[{"host":"1.2.3.4","sets":[0]}]}`},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			_, err := Parse([]byte(c.body))
			if err == nil {
				t.Fatalf("accepted %s", c.body)
			}
		})
	}
}

func TestLimits(t *testing.T) {
	build := func(n int) string {
		var e []string
		for i := 0; i < n; i++ {
			e = append(e, fmt.Sprintf(`{"host":"h%d.example.test","sets":[0]}`, i))
		}
		return `{"version":2,"mode":"gated","sets":["s"],"allow":[` + strings.Join(e, ",") + `]}`
	}
	if _, err := Parse([]byte(build(MaxEntries))); err != nil {
		t.Fatalf("%d entries refused: %v", MaxEntries, err)
	}
	if _, err := Parse([]byte(build(MaxEntries + 1))); err == nil {
		t.Fatalf("%d entries accepted", MaxEntries+1)
	}
	var sets []string
	for i := 0; i <= MaxSets; i++ {
		sets = append(sets, fmt.Sprintf("%q", fmt.Sprintf("s%d", i)))
	}
	if _, err := Parse([]byte(`{"version":2,"mode":"gated","sets":[` + strings.Join(sets, ",") + `],"allow":[]}`)); err == nil {
		t.Fatalf("%d sets accepted", MaxSets+1)
	}
}

func TestValidateHost(t *testing.T) {
	good := []string{
		"github.com", "api.example.test", "*.example.test", "*.com", "a-b.example.test",
		"xn--bcher-kva.example.test", "localhost", "a1.example.test", "1a.example.test",
		strings.Repeat("a", 63) + ".example.test",
	}
	for _, h := range good {
		if err := ValidateHost(h); err != nil {
			t.Errorf("ValidateHost(%q) = %v", h, err)
		}
	}
	bad := []string{
		"", "*", "*.", "a.*.example.test", "*a.example.test", "**.example.test", "*.*.example.test",
		"1.2.3.4", "127.0.0.1", "0x7f.1", "2130706433", "a.example.123", "::1", "[::1]",
		"example.test.", "Example.test", "exämple.test", "a..example.test", ".example.test",
		"-a.example.test", "a-.example.test", "a_b.example.test", "a.example.test:443",
		"a b.example.test", strings.Repeat("a", 64) + ".example.test",
		strings.Repeat("abcdefghi.", 26) + "test",
	}
	for _, h := range bad {
		if err := ValidateHost(h); err == nil {
			t.Errorf("ValidateHost(%q) accepted", h)
		}
	}
}

func TestCanonicalName(t *testing.T) {
	cases := []struct {
		in, want string
		ok       bool
	}{
		{"api.example.test", "api.example.test", true},
		{"API.Example.TEST", "api.example.test", true},
		{"api.example.test.", "", false},
		{"", "", false},
		{"127.0.0.1", "", false},
		{"exämple.test", "", false},
		{"*.example.test", "", false},
		{"a..example.test", "", false},
		{"api.example.test\x00", "", false},
	}
	for _, c := range cases {
		got, err := CanonicalName(c.in)
		if (err == nil) != c.ok || got != c.want {
			t.Errorf("CanonicalName(%q) = %q, %v; want %q ok=%v", c.in, got, err, c.want, c.ok)
		}
	}
}

func TestMatch(t *testing.T) {
	p := mustParse(t, `{"version":2,"mode":"gated","sets":["s"],"allow":[
		{"host":"api.example.test","sets":[0]},
		{"host":"*.cdn.example.test","sets":[0]},
		{"host":"db.example.test","ports":[5432],"sets":[0]},
		{"host":"both.example.test","ports":[443,8443],"sets":[0]},
		{"host":"*.web.example.test","ports":[443],"sets":[0]}]}`)
	cases := []struct {
		name string
		port int
		want bool
	}{
		{"api.example.test", 443, true},
		{"api.example.test", 80, true},
		{"api.example.test", 8080, false},
		{"x.api.example.test", 443, false},
		{"a.cdn.example.test", 443, true},
		{"a.b.c.cdn.example.test", 80, true},
		{"cdn.example.test", 443, false}, // the apex is not matched by "*."
		{"xcdn.example.test", 443, false},
		{"db.example.test", 5432, true},
		{"db.example.test", 443, false}, // explicit ports replace 80 and 443
		{"both.example.test", 8443, true},
		{"both.example.test", 80, false},
		{"a.web.example.test", 443, true},
		{"a.web.example.test", 80, false},
		{"other.example.test", 443, false},
	}
	for _, c := range cases {
		if _, got := p.Match(c.name, c.port); got != c.want {
			t.Errorf("Match(%s, %d) = %v, want %v", c.name, c.port, got, c.want)
		}
	}
	// Case on the wire: canonicalize first, then match.
	if n, err := CanonicalName("A.CDN.Example.Test"); err != nil {
		t.Fatal(err)
	} else if _, ok := p.Match(n, 443); !ok {
		t.Fatalf("upper-case name not matched after canonicalization")
	}
	if !p.NameAllowed("db.example.test") || p.NameAllowed("cdn.example.test") || !p.NameAllowed("z.cdn.example.test") {
		t.Fatalf("NameAllowed wrong")
	}
	if !p.PortRule("db.example.test", 5432) || p.PortRule("db.example.test", 5433) ||
		p.PortRule("api.example.test", 443) || p.PortRule("a.cdn.example.test", 443) || !p.PortRule("both.example.test", 8443) {
		t.Fatalf("PortRule wrong")
	}
	if !p.RemembersName("db.example.test") || !p.RemembersName("both.example.test") || p.RemembersName("api.example.test") || p.RemembersName("a.web.example.test") {
		t.Fatalf("RemembersName wrong")
	}
}

func TestRoundTrip(t *testing.T) {
	in := Policy{Version: Version, Mode: ModeGated, Audit: true, Sets: []string{"github", "staging"},
		Allow: []Entry{{Host: "github.com", Sets: []int{0}}, {Host: "db.example.test", Ports: []int{5432}, Sets: []int{0, 1}}}}
	b, err := json.Marshal(in)
	if err != nil {
		t.Fatal(err)
	}
	out, err := Parse(b)
	if err != nil {
		t.Fatalf("Parse(Marshal) = %v (%s)", err, b)
	}
	if !out.Audit || len(out.Allow) != 2 || !slices.Equal(out.Allow[1].Sets, []int{0, 1}) {
		t.Fatalf("round trip %+v", out)
	}
}

// Every entry names the sets that give it (version 2): at least one index
// into the policy's sets, increasing, each once.
func TestEntrySets(t *testing.T) {
	doc := func(sets, entrySets string) string {
		return `{"version":2,"mode":"gated","sets":` + sets + `,"allow":[{"host":"a.example.test"` + entrySets + `}]}`
	}
	p := mustParse(t, doc(`["a","b","c"]`, `,"sets":[0,2]`))
	if !slices.Equal(p.Allow[0].Sets, []int{0, 2}) {
		t.Fatalf("sets %v", p.Allow[0].Sets)
	}
	for name, body := range map[string]string{
		"no sets":          doc(`["a"]`, ``),
		"empty sets":       doc(`["a"]`, `,"sets":[]`),
		"null sets":        doc(`["a"]`, `,"sets":null`),
		"unsorted":         doc(`["a","b"]`, `,"sets":[1,0]`),
		"twice":            doc(`["a","b"]`, `,"sets":[0,0]`),
		"out of range":     doc(`["a"]`, `,"sets":[1]`),
		"negative":         doc(`["a"]`, `,"sets":[-1]`),
		"no policy sets":   `{"version":2,"mode":"gated","allow":[{"host":"a.example.test","sets":[0]}]}`,
		"not a list":       doc(`["a"]`, `,"sets":0`),
		"a name":           doc(`["a"]`, `,"sets":["a"]`),
		"a fraction":       doc(`["a"]`, `,"sets":[0.5]`),
		"a null":           doc(`["a","b"]`, `,"sets":[null]`),
		"a null first":     doc(`["a","b"]`, `,"sets":[null,1]`),
		"a null last":      doc(`["a","b"]`, `,"sets":[0,null]`),
		"a string index":   doc(`["a"]`, `,"sets":["0"]`),
		"a bool":           doc(`["a"]`, `,"sets":[true]`),
		"minus one":        doc(`["a","b"]`, `,"sets":[-1,1]`),
		"an exponent":      doc(`["a","b"]`, `,"sets":[1e0]`),
		"given twice":      doc(`["a","b"]`, `,"sets":[0],"sets":[1]`),
		"case variant":     doc(`["a"]`, `,"Sets":[0]`),
		"trailing in sets": doc(`["a"]`, `,"sets":[0]]`),
	} {
		t.Run(name, func(t *testing.T) {
			if _, err := Parse([]byte(body)); err == nil {
				t.Fatalf("accepted %s", body)
			}
		})
	}
	// A null element is refused at parse, by its entry and index, never
	// read as set 0.
	for _, s := range []string{`[null]`, `[null,1]`, `[0,null]`} {
		t.Run("null element "+s, func(t *testing.T) {
			_, err := Parse([]byte(doc(`["a","b"]`, `,"sets":`+s)))
			if err == nil || !strings.Contains(err.Error(), "allow[0]: sets[") {
				t.Errorf("sets %s: %v", s, err)
			}
		})
	}
	// Built in Go, the same.
	in := Policy{Version: Version, Mode: ModeGated, Sets: []string{"a"}, Allow: []Entry{{Host: "a.example.test"}}}
	if err := in.Validate(); err == nil {
		t.Fatal("an entry with no sets passed Validate")
	}
}

// A decision's sets are the union of the sets of every entry that allows
// it: an entry two sets give alike names both, and so do two overlapping
// entries from two sets; an entry that does not allow it adds nothing.
func TestSetMasks(t *testing.T) {
	p := mustParse(t, `{"version":2,"mode":"gated","sets":["alpha","beta","gamma","gamma"],"allow":[
		{"host":"*.web.example.test","sets":[0]},
		{"host":"api.web.example.test","sets":[1]},
		{"host":"both.example.test","sets":[0,2]},
		{"host":"db.example.test","ports":[5432],"sets":[0]},
		{"host":"db.example.test","ports":[5432,6543],"sets":[2]},
		{"host":"db.example.test","ports":[6543],"sets":[3]},
		{"host":"paths.example.test","paths":["/a/*"],"sets":[1]},
		{"host":"paths.example.test","methods":["GET"],"sets":[2]},
		{"host":"paths.example.test","ports":[80],"sets":[0]}]}`)
	names := func(m SetMask) string { return strings.Join(p.SetNames(m), ",") }
	for _, c := range []struct {
		what, got, want string
	}{
		{"overlapping entries", names(p.MatchSets("api.web.example.test", 443)), "alpha,beta"},
		{"the wildcard alone", names(p.MatchSets("www.web.example.test", 80)), "alpha"},
		{"one entry, two sets", names(p.MatchSets("both.example.test", 443)), "alpha,gamma"},
		{"no entry", names(p.MatchSets("other.test", 443)), ""},
		{"no port", names(p.MatchSets("db.example.test", 443)), ""},
		{"request-rule entries on 443", names(p.MatchSets("paths.example.test", 443)), "beta,gamma"},
		{"plain: request-rule entries left out", names(p.MatchPlainSets("paths.example.test", 80)), "alpha"},
		{"plain on 443: none", names(p.MatchPlainSets("paths.example.test", 443)), ""},
		{"port rule: two entries", names(p.PortRuleSets("db.example.test", 5432)), "alpha,gamma"},
		{"port rule: two indices, one name", names(p.PortRuleSets("db.example.test", 6543)), "gamma"},
		{"port rule: no wildcard, no implied port", names(p.PortRuleSets("api.web.example.test", 443)), ""},
		{"name: every entry for it", names(p.NameAllowedSets("db.example.test")), "alpha,gamma"},
		{"name: none", names(p.NameAllowedSets("other.test")), ""},
		{"request: both entries", names(p.AllowRequest("paths.example.test", 443, "GET", "/a/x").Sets), "beta,gamma"},
		{"request: the paths entry", names(p.AllowRequest("paths.example.test", 443, "POST", "/a/x").Sets), "beta"},
		{"request: the methods entry", names(p.AllowRequest("paths.example.test", 443, "GET", "/b").Sets), "gamma"},
		{"request refused", names(p.AllowRequest("paths.example.test", 443, "POST", "/b").Sets), ""},
	} {
		t.Run(c.what, func(t *testing.T) {
			if c.got != c.want {
				t.Errorf("%q, want %q", c.got, c.want)
			}
		})
	}
	// Each matcher's mask is empty exactly when its bool says no.
	if _, ok := p.Match("api.web.example.test", 443); !ok || p.MatchSets("api.web.example.test", 443) == 0 {
		t.Fatal("Match and MatchSets differ")
	}
	if p.PortRule("db.example.test", 443) || p.PortRuleSets("db.example.test", 443) != 0 {
		t.Fatal("PortRule and PortRuleSets differ")
	}
	// HasEntry does not read the sets: a change only to which sets give an
	// entry leaves it the policy's.
	e := p.Allow[1]
	e.Sets = []int{0, 3}
	if !p.HasEntry(e) || !p.HasEntry(Entry{Host: "api.web.example.test"}) {
		t.Fatal("HasEntry compared the sets")
	}
	if p.HasEntry(Entry{Host: "api.web.example.test", Ports: []int{443}, Sets: []int{1}}) {
		t.Fatal("HasEntry ignored the ports")
	}
}
