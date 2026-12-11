package refserver

import (
	"bytes"
	"encoding/json"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"testing"

	"github.com/charliek/shed/internal/directory"
	"github.com/charliek/shed/internal/netrules"
)

// rawMember is one member of a JSON object: its name, decoded, and its
// value's exact bytes.
type rawMember struct {
	name  string
	value json.RawMessage
}

// rawMembers is an object's members in order, a name named twice kept
// twice, each value's bytes as written; false when raw is not an object a
// decoder reads.
func rawMembers(raw []byte) ([]rawMember, bool) {
	dec := json.NewDecoder(bytes.NewReader(raw))
	if tok, err := dec.Token(); err != nil || tok != json.Delim('{') {
		return nil, false
	}
	var out []rawMember
	for dec.More() {
		tok, err := dec.Token()
		if err != nil {
			return nil, false
		}
		var v json.RawMessage
		if err := dec.Decode(&v); err != nil {
			return nil, false
		}
		out = append(out, rawMember{tok.(string), v})
	}
	if _, err := dec.Token(); err != nil {
		return nil, false
	}
	return out, true
}

// corpusDocument is the rules.json a service would hold for member: its
// revision members as the file's revision, its rule_sets and people members
// as the document's, each value's bytes as written (a member named twice
// stays twice). It is "" with why when member's fault is not one a document
// can carry: the member is not an object, its version is not exactly one
// 1 (a service writes the version, a document has none), or it has a
// member that is not revision, rule_sets or people (the member's own top
// level, which the service writes, not the document).
func corpusDocument(member []byte) (doc, why string) {
	ms, ok := rawMembers(member)
	if !ok {
		return "", "not an object"
	}
	var top, inner []string
	versions := 0
	for _, m := range ms {
		switch m.name {
		case "version":
			versions++
			if string(m.value) != "1" {
				return "", "a version other than 1"
			}
		case "revision":
			top = append(top, `"revision":`+string(m.value))
		case "rule_sets", "people":
			inner = append(inner, `"`+m.name+`":`+string(m.value))
		default:
			return "", "a member of the member's own top level"
		}
	}
	if versions != 1 {
		return "", "a version other than 1"
	}
	top = append(top, `"document":{`+strings.Join(inner, ",")+`}`)
	return "{" + strings.Join(top, ",") + "}", ""
}

// corpusFile is a fixtures/rules document, its member's bytes as written.
func corpusFile(t *testing.T, path string) (member []byte, stated string) {
	t.Helper()
	b, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	ms, ok := rawMembers(b)
	if !ok {
		t.Fatalf("%s: not an object", path)
	}
	for _, m := range ms {
		switch m.name {
		case "member":
			member = m.value
		case "stated":
			stated = string(m.value)
		}
	}
	return member, stated
}

// corpusSkipped are the refuse documents whose fault a document cannot
// carry, and why: the service writes the member's version and its own top
// level, so a fault there is never one a service could publish from a
// document. Listed, so the set cannot grow unseen.
var corpusSkipped = map[string]string{
	"precedence-version-before-json.json": "a version other than 1",
	"rules-a-number.json":                 "not an object",
	"rules-a-string.json":                 "not an object",
	"rules-an-array.json":                 "not an object",
	"rules-null.json":                     "not an object",
	"unknown-member.json":                 "a member of the member's own top level",
	"version-a-boolean.json":              "a version other than 1",
	"version-a-string.json":               "a version other than 1",
	"version-above-stated.json":           "a version other than 1",
	"version-decimal.json":                "a version other than 1",
	"version-exponent.json":               "a version other than 1",
	"version-huge.json":                   "a version other than 1",
	"version-minus-zero.json":             "a version other than 1",
	"version-missing.json":                "a version other than 1",
	"version-named-twice-escaped.json":    "a version other than 1",
	"version-named-twice.json":            "a version other than 1",
	"version-negative.json":               "a version other than 1",
	"version-null.json":                   "a version other than 1",
}

// TestRulesCorpusThroughTheService runs fixtures/rules through the
// service's own path: each accept document a client stating 1 takes,
// published as a document (its revision, rule_sets and people, bytes as
// written, escaped names included), is accepted and answered with a member
// the client accepts, meaning the same; each refuse document whose fault is
// in its revision, rule_sets or people is refused as a document, so the
// service never publishes what a client refuses.
func TestRulesCorpusThroughTheService(t *testing.T) {
	dir := filepath.Join(contractDir, "fixtures", "rules")
	accepted := 0
	for _, path := range corpusPaths(t, filepath.Join(dir, "accept")) {
		member, stated := corpusFile(t, path)
		name := filepath.Base(path)
		doc, why := corpusDocument(member)
		if stated != "1" || why != "" {
			// A member of version 0, or one a client stating 0 reads:
			// never a document's answer to a client stating 1.
			continue
		}
		accepted++
		t.Run("accept/"+name, func(t *testing.T) {
			r, err := decodeRules([]byte(doc))
			if err != nil {
				t.Fatalf("the document %s is refused: %v", doc, err)
			}
			want, err := netrules.DecodeMember(member, netrules.StatedVersion)
			if err != nil {
				t.Fatal(err)
			}
			wantNF, _ := want.NormalForm()
			s := newWorld(t)
			s.in.rules = r
			rec := s.pullWith(states("1", "0", "0"))
			if rec.Code != 200 {
				t.Fatalf("%d %s", rec.Code, rec.Body)
			}
			l, err := directory.DecodeList(rec.Body.Bytes(), "example", netrules.StatedVersion)
			if err != nil {
				t.Fatalf("the client refuses the answer: %v\n%s", err, rec.Body)
			}
			if l.Rules == nil {
				t.Fatalf("no rules held from %s", rec.Body)
			}
			if got, _ := l.Rules.NormalForm(); !bytes.Equal(got, wantNF) {
				t.Errorf("answered\n %s\nwant the member's meaning\n %s", got, wantNF)
			}
		})
	}
	if accepted < 40 {
		t.Errorf("%d accept documents published, want the 40 a client stating 1 takes", accepted)
	}
	skipped := map[string]string{}
	refused := 0
	for _, path := range corpusPaths(t, filepath.Join(dir, "refuse")) {
		member, stated := corpusFile(t, path)
		name := filepath.Base(path)
		if stated != "1" {
			t.Fatalf("%s: stated %s; this test holds documents to a client stating 1", name, stated)
		}
		doc, why := corpusDocument(member)
		if why != "" {
			skipped[name] = why
			continue
		}
		refused++
		t.Run("refuse/"+name, func(t *testing.T) {
			if _, err := decodeRules([]byte(doc)); err == nil {
				t.Errorf("the document %s is accepted; a client refuses its member", doc)
			}
		})
	}
	for name, why := range skipped {
		if corpusSkipped[name] != why {
			t.Errorf("refuse/%s skipped (%s) and not listed so", name, why)
		}
	}
	for name := range corpusSkipped {
		if _, ok := skipped[name]; !ok {
			t.Errorf("refuse/%s is listed as skipped and was run or is gone", name)
		}
	}
	if refused < 150 {
		t.Errorf("only %d refuse documents run as documents", refused)
	}
}

func corpusPaths(t *testing.T, dir string) []string {
	t.Helper()
	paths, err := filepath.Glob(filepath.Join(dir, "*.json"))
	if err != nil || len(paths) == 0 {
		t.Fatalf("%s: %v (%d files)", dir, err, len(paths))
	}
	sort.Strings(paths)
	return paths
}
