package directory

import (
	"errors"
	"path"
	"slices"
	"strconv"
	"strings"
	"testing"

	"github.com/charliek/shed/internal/netrules"
)

// rulesCorpusDoc is one file of fixtures/rules: its member's exact bytes
// (never a re-encoding: a refuse document may name a member twice), the
// version stated and, for a refuse document, the code.
type rulesCorpusDoc struct {
	name   string
	member []byte
	stated int
	code   netrules.Code
}

// loadRulesCorpus reads fixtures/rules/<dir>/ in the closed language
// CONTRACT.md gives it: {"member", "stated"} under accept/, {"member",
// "stated", "code"} under refuse/, each member named once.
func loadRulesCorpus(t *testing.T, dir string) []rulesCorpusDoc {
	t.Helper()
	want := []string{"member", "stated"}
	if dir == "refuse" {
		want = append(want, "code")
	}
	var docs []rulesCorpusDoc
	for _, rel := range fixtureFiles(t, "fixtures/rules/"+dir, ".json") {
		top, err := parseDocument(readFixture(t, rel))
		if err != nil {
			t.Fatalf("%s: %v", rel, err)
		}
		if top.duplicate() || len(top) != len(want) {
			t.Fatalf("%s: the members are not exactly %v", rel, want)
		}
		for _, m := range top {
			if !slices.Contains(want, m.name) {
				t.Fatalf("%s: the member %q is not in the corpus language", rel, m.name)
			}
		}
		d := rulesCorpusDoc{name: strings.TrimSuffix(path.Base(rel), ".json")}
		d.member, _ = top.one("member")
		s, _ := top.one("stated")
		n, err := strconv.Atoi(string(s))
		if err != nil || n < 0 || n > 999 || string(s) != strconv.Itoa(n) {
			t.Fatalf("%s: stated %s is not an integer from 0 to 999", rel, s)
		}
		d.stated = n
		if dir == "refuse" {
			c, _ := top.one("code")
			code, ok := rawString(c)
			if !ok || !slices.Contains(netrules.Codes, netrules.Code(code)) {
				t.Fatalf("%s: code %s is not one of the contract's", rel, c)
			}
			d.code = netrules.Code(code)
		}
		docs = append(docs, d)
	}
	return docs
}

// corpusBody is a directory answer carrying member as its rules, byte for
// byte, and one user: what a client's reader of a body is given.
func corpusBody(member []byte) []byte {
	return []byte(`{"contract":1,"organization":"example","version":"` + strings.Repeat("0123456789abcdef", 4) +
		`","generated_at":"2026-11-16T06:00:00Z","rules":` + string(member) +
		`,"users":[{"name":"ada","admin":true,"keys":[{"key":"ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIBy7bQtK7HKLg24Jda/ypO5MK6DYapUE7szlye2w4Phe","label":"laptop"}]}]}`)
}

// TestRulesCorpus runs every document of the rules corpus through the
// reader shed applies to a body (DecodeList, the member placed in an
// answer as its rules) and through netrules.DecodeMember alone: an accept
// document is accepted, a refuse document refused with exactly its code.
// Every code of the contract's table is refused at least once.
func TestRulesCorpus(t *testing.T) {
	for _, d := range loadRulesCorpus(t, "accept") {
		t.Run("accept/"+d.name, func(t *testing.T) {
			if _, err := netrules.DecodeMember(d.member, d.stated); err != nil {
				t.Errorf("DecodeMember refuses it: %v", err)
			}
			if _, err := DecodeList(corpusBody(d.member), worldOrg, d.stated); err != nil {
				t.Errorf("DecodeList refuses it: %v", err)
			}
		})
	}
	codes := map[netrules.Code]int{}
	for _, d := range loadRulesCorpus(t, "refuse") {
		codes[d.code]++
		t.Run("refuse/"+d.name, func(t *testing.T) {
			_, err := netrules.DecodeMember(d.member, d.stated)
			checkRefusal(t, "DecodeMember", err, d.code)
			l, err := DecodeList(corpusBody(d.member), worldOrg, d.stated)
			if l != nil {
				t.Errorf("DecodeList returned a list with its error")
			}
			checkRefusal(t, "DecodeList", err, d.code)
		})
	}
	for _, c := range netrules.Codes {
		if codes[c] == 0 {
			t.Errorf("no refuse document has the code %s", c)
		}
	}
}

// checkRefusal holds err to a refusal of the member with code.
func checkRefusal(t *testing.T, how string, err error, code netrules.Code) {
	t.Helper()
	var r *netrules.Refusal
	switch {
	case err == nil:
		t.Errorf("%s accepts it, want %s", how, code)
	case !errors.As(err, &r) || !errors.Is(err, ErrRulesRefused):
		t.Errorf("%s: %v is not a refusal of the rules member", how, err)
	case r.Code != code:
		t.Errorf("%s: refused %s (%v), want %s", how, r.Code, err, code)
	case !strings.HasPrefix(err.Error(), "rules_refused:"+string(code)+": "):
		t.Errorf("%s: %q does not name rules_refused:%s", how, err, code)
	}
}
