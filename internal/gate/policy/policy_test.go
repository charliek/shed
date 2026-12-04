package policy

import (
	"encoding/json"
	"errors"
	"fmt"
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
	p := mustParse(t, `{"version": 1, "mode": "gated", "audit": false,
	 "sets": ["github", "staging"],
	 "allow": [{"host": "github.com"}, {"host": "db.staging.example.test", "ports": [5432]}]}`)
	if p.Version != 1 || p.Mode != ModeGated || p.Audit || len(p.Sets) != 2 || len(p.Allow) != 2 {
		t.Fatalf("parsed %+v", p)
	}
	if got := p.Allow[1].Ports; len(got) != 1 || got[0] != 5432 {
		t.Fatalf("ports %v", got)
	}
}

func TestParseEmptyAllow(t *testing.T) {
	for _, s := range []string{
		`{"version":1,"mode":"gated","allow":[]}`,
		`{"version":1,"mode":"gated","allow":null}`,
		`{"version":1,"mode":"gated"}`,
	} {
		p := mustParse(t, s)
		if len(p.Allow) != 0 || p.NameAllowed("api.example.test") {
			t.Fatalf("%s: allows something", s)
		}
	}
}

func TestParseRefuses(t *testing.T) {
	cases := []struct {
		name, body  string
		termination bool
	}{
		{"credentials member", `{"version":1,"mode":"gated","allow":[],"credentials":[]}`, true},
		{"credentials null", `{"version":1,"mode":"gated","allow":[],"credentials":null}`, true},
		{"paths", `{"version":1,"mode":"gated","allow":[{"host":"a.example.test","paths":["/x"]}]}`, true},
		{"methods", `{"version":1,"mode":"gated","allow":[{"host":"a.example.test","methods":["GET"]}]}`, true},
		{"unknown top member", `{"version":1,"mode":"gated","allow":[],"rules":[]}`, false},
		{"case-folded member", `{"version":1,"mode":"gated","Allow":[]}`, false},
		{"unknown entry member", `{"version":1,"mode":"gated","allow":[{"host":"a.example.test","comment":"x"}]}`, false},
		{"version 2", `{"version":2,"mode":"gated","allow":[]}`, false},
		{"version string", `{"version":"1","mode":"gated","allow":[]}`, false},
		{"version float", `{"version":1.5,"mode":"gated","allow":[]}`, false},
		{"no version", `{"mode":"gated","allow":[]}`, false},
		{"mode open", `{"version":1,"mode":"open","allow":[]}`, false},
		{"no mode", `{"version":1,"allow":[]}`, false},
		{"audit string", `{"version":1,"mode":"gated","audit":"yes","allow":[]}`, false},
		{"bad set name", `{"version":1,"mode":"gated","sets":["Bad"],"allow":[]}`, false},
		{"no host", `{"version":1,"mode":"gated","allow":[{"ports":[443]}]}`, false},
		{"empty ports", `{"version":1,"mode":"gated","allow":[{"host":"a.example.test","ports":[]}]}`, false},
		{"port 0", `{"version":1,"mode":"gated","allow":[{"host":"a.example.test","ports":[0]}]}`, false},
		{"port 65536", `{"version":1,"mode":"gated","allow":[{"host":"a.example.test","ports":[65536]}]}`, false},
		{"wildcard other port", `{"version":1,"mode":"gated","allow":[{"host":"*.example.test","ports":[8080]}]}`, false},
		{"entry not object", `{"version":1,"mode":"gated","allow":["a.example.test"]}`, false},
		{"not an object", `[]`, false},
		{"null", `null`, false},
		{"trailing data", `{"version":1,"mode":"gated","allow":[]} {}`, false},
		{"trailing bracket", `{"version":1,"mode":"gated","allow":[]} ]`, false},
		{"trailing brace", `{"version":1,"mode":"gated","allow":[]}}`, false},
		{"trailing comma", `{"version":1,"mode":"gated","allow":[]},`, false},
		{"trailing in a member", `{"version":1,"mode":"gated","allow":[{"host":"a.example.test","ports":[443]}]}]`, false},
		{"bad host", `{"version":1,"mode":"gated","allow":[{"host":"1.2.3.4"}]}`, false},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			_, err := Parse([]byte(c.body))
			if err == nil {
				t.Fatalf("accepted %s", c.body)
			}
			if got := errors.Is(err, ErrNeedsTermination); got != c.termination {
				t.Fatalf("ErrNeedsTermination = %v, want %v (%v)", got, c.termination, err)
			}
		})
	}
}

func TestLimits(t *testing.T) {
	build := func(n int) string {
		var e []string
		for i := 0; i < n; i++ {
			e = append(e, fmt.Sprintf(`{"host":"h%d.example.test"}`, i))
		}
		return `{"version":1,"mode":"gated","allow":[` + strings.Join(e, ",") + `]}`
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
	if _, err := Parse([]byte(`{"version":1,"mode":"gated","sets":[` + strings.Join(sets, ",") + `],"allow":[]}`)); err == nil {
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
	p := mustParse(t, `{"version":1,"mode":"gated","allow":[
		{"host":"api.example.test"},
		{"host":"*.cdn.example.test"},
		{"host":"db.example.test","ports":[5432]},
		{"host":"both.example.test","ports":[443,8443]},
		{"host":"*.web.example.test","ports":[443]}]}`)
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
	in := Policy{Version: 1, Mode: ModeGated, Audit: true, Sets: []string{"github"},
		Allow: []Entry{{Host: "github.com"}, {Host: "db.example.test", Ports: []int{5432}}}}
	b, err := json.Marshal(in)
	if err != nil {
		t.Fatal(err)
	}
	out, err := Parse(b)
	if err != nil {
		t.Fatalf("Parse(Marshal) = %v (%s)", err, b)
	}
	if !out.Audit || len(out.Allow) != 2 {
		t.Fatalf("round trip %+v", out)
	}
}
