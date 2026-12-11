package netrules

import (
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// The rules corpus (tests/directory-contract/v1/fixtures/rules/) runs
// through DecodeMember and through the directory reader in
// internal/directory (TestRulesCorpus). These are the decoder's own cases.

// TestDecodeMemberIgnored checks what reads as nothing published: any
// member to a reader stating 0, and a member of version 0, whatever else it
// holds, to one stating 1.
func TestDecodeMemberIgnored(t *testing.T) {
	for _, tc := range []struct {
		raw    string
		stated int
	}{
		{`{"version":1,"x":null,"x":1}`, 0},
		{`null`, 0},
		{`[`, 0},
		{`{"version":0}`, 1},
		{`{"version":0,"rule_sets":null,"rule_sets":[],"people":{"a":1,"a":2}}`, 1},
	} {
		m, err := DecodeMember([]byte(tc.raw), tc.stated)
		if m != nil || err != nil {
			t.Errorf("%s stated %d: %v, %v; want nothing", tc.raw, tc.stated, m, err)
		}
	}
}

// TestDecodeMemberPrecedence checks the order of the codes: the boundary
// (rules, then version) first, then json before every other code, so a
// member with a fault of each kind is refused with the earlier code.
func TestDecodeMemberPrecedence(t *testing.T) {
	for _, tc := range []struct {
		raw  string
		want Code
	}{
		{`{"revision":null,"rule_sets":{},"people":{}}`, CodeVersion},
		{`{"version":2,"revision":null,"rule_sets":{},"people":{}}`, CodeVersion},
		{`{"version":1,"revision":0,"rule_sets":{},"people":{},"x":null}`, CodeJSON},
		{`{"version":1,"revision":0,"rule_sets":[],"people":{}}`, CodeJSON},
		{`{"version":1,"revision":1,"rule_sets":{"s":{"allow":[{"host":"Bad"}]}},"people":{"published_rule_sets_only":0}}`, CodeJSON},
		{`{"version":1,"revision":1,"rule_sets":{"s":{"allow":[],"x":1,"x":2}},"people":{}}`, CodeJSON},
	} {
		_, err := DecodeMember([]byte(tc.raw), 1)
		var r *Refusal
		if !errors.As(err, &r) || r.Code != tc.want {
			t.Errorf("%s: %v, want %s", tc.raw, err, tc.want)
		}
	}
}

// TestDecodeMemberNormalForm checks the typed member is in normal form: an
// empty paths, methods or default_rule_sets is nil, a repeated port stays.
func TestDecodeMemberNormalForm(t *testing.T) {
	m, err := DecodeMember([]byte(`{"version":1,"revision":3,"rule_sets":{"s":{"allow":[{"host":"s.example.test","ports":[80,80],"paths":[],"methods":[]}]}},"people":{"default_rule_sets":[],"published_rule_sets_only":false}}`), 1)
	if err != nil {
		t.Fatal(err)
	}
	e := m.RuleSets["s"].Allow[0]
	if e.Paths != nil || e.Methods != nil || len(e.Ports) != 2 {
		t.Errorf("entry %+v, want no paths or methods and ports [80 80]", e)
	}
	if m.People.DefaultRuleSets != nil || m.People.PublishedRuleSetsOnly {
		t.Errorf("people %+v, want the zero value", m.People)
	}
	got, err := m.NormalForm()
	if err != nil {
		t.Fatal(err)
	}
	const want = `{"people":{},"revision":3,"rule_sets":{"s":{"allow":[{"host":"s.example.test","ports":[80,80]}]}},"version":1}`
	if string(got) != want {
		t.Errorf("normal form\n got %s\nwant %s", got, want)
	}
}

// TestNormalFormNoHTMLEscape checks the normal form writes '&', '<' and
// '>' as themselves, as any JSON writer does, not as \u0026 and the like.
func TestNormalFormNoHTMLEscape(t *testing.T) {
	m, err := DecodeMember([]byte(`{"version":1,"revision":1,"rule_sets":{"s":{"allow":[{"host":"s.example.test","paths":["/a&b"],"methods":["A&B"]}]}},"people":{}}`), 1)
	if err != nil {
		t.Fatal(err)
	}
	got, err := m.NormalForm()
	if err != nil {
		t.Fatal(err)
	}
	const want = `{"people":{},"revision":1,"rule_sets":{"s":{"allow":[{"host":"s.example.test","paths":["/a&b"],"methods":["A&B"]}]}},"version":1}`
	if string(got) != want {
		t.Errorf("normal form\n got %s\nwant %s", got, want)
	}
}

// TestVersionAboveNamesItsBound checks a version above what the client
// reads names the bound it is above: the version stated, or, for a caller
// stating more, the highest this server reads.
func TestVersionAboveNamesItsBound(t *testing.T) {
	for _, tc := range []struct {
		stated int
		member string
		want   string
	}{
		{1, `{"version":2}`, "above the version this server states (1)"},
		{2, `{"version":2}`, "above the highest version this server reads (1)"},
		{3, `{"version":3}`, "above the highest version this server reads (1)"},
	} {
		_, err := DecodeMember([]byte(tc.member), tc.stated)
		var r *Refusal
		if !errors.As(err, &r) || r.Code != CodeVersion || !strings.Contains(r.Detail, tc.want) {
			t.Errorf("stated %d, %s: %v, want version naming %q", tc.stated, tc.member, err, tc.want)
		}
	}
}

// TestEntryFaultPorts checks a port outside 1 to 65535 is refused entry,
// naming the port by its position.
func TestEntryFaultPorts(t *testing.T) {
	for _, port := range []string{"0", "65536"} {
		_, err := DecodeMember([]byte(`{"version":1,"revision":1,"rule_sets":{"s":{"allow":[{"host":"db.example.test","ports":[443,`+port+`]}]}},"people":{}}`), 1)
		var r *Refusal
		if !errors.As(err, &r) || r.Code != CodeEntry || !strings.Contains(r.Detail, "rule_sets[0].allow[0]: ports[1] is not") || !strings.Contains(r.Detail, "from 1 to 65535") {
			t.Errorf("port %s: %v, want entry naming ports[1] and 1 to 65535", port, err)
		}
	}
}

// TestEntryFaultNamesEveryCorpusFault checks every refuse document of the
// rules corpus refused entry names the rule it breaks: none falls through
// to entryFault's unnamed answer.
func TestEntryFaultNamesEveryCorpusFault(t *testing.T) {
	dir := filepath.Join("..", "..", "tests", "directory-contract", "v1", "fixtures", "rules", "refuse")
	files, err := filepath.Glob(filepath.Join(dir, "*.json"))
	if err != nil || len(files) == 0 {
		t.Fatalf("no refuse documents in %s: %v", dir, err)
	}
	n := 0
	for _, f := range files {
		data, err := os.ReadFile(f)
		if err != nil {
			t.Fatal(err)
		}
		var doc struct {
			Member json.RawMessage `json:"member"`
			Stated int             `json:"stated"`
			Code   Code            `json:"code"`
		}
		if err := json.Unmarshal(data, &doc); err != nil {
			t.Fatalf("%s: %v", f, err)
		}
		if doc.Code != CodeEntry {
			continue
		}
		n++
		_, err = DecodeMember(doc.Member, doc.Stated)
		var r *Refusal
		if !errors.As(err, &r) || r.Code != CodeEntry {
			t.Errorf("%s: %v, want entry", filepath.Base(f), err)
			continue
		}
		if strings.Contains(r.Detail, entryFaultUnnamed) {
			t.Errorf("%s: %q names no rule", filepath.Base(f), r.Detail)
		}
	}
	if n == 0 {
		t.Fatal("no refuse document is refused entry")
	}
}

// TestRefusal checks a refusal's names: rules_refused:<code>, matched by
// ErrRefused, and every code in the contract's order.
func TestRefusal(t *testing.T) {
	r := &Refusal{Code: CodeEntry, Detail: "where"}
	if r.Reason() != "rules_refused:entry" || r.Error() != "rules_refused:entry: where" || !errors.Is(r, ErrRefused) {
		t.Errorf("%q %q %v", r.Reason(), r.Error(), errors.Is(r, ErrRefused))
	}
	want := []Code{"json", "member", "version", "revision", "set_name", "set_count", "entry_count", "entry", "mode", "default_mode", "default_rule_sets"}
	if len(Codes) != len(want) {
		t.Fatalf("%d codes, want %d", len(Codes), len(want))
	}
	for i := range want {
		if Codes[i] != want[i] {
			t.Errorf("code %d is %s, want %s", i, Codes[i], want[i])
		}
	}
}
