package delivery

import (
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"strings"
	"testing"

	"github.com/charliek/shed/internal/gatecred"
)

// The substitution in one pass and the overlap rule (contract v3,
// "Substitution and the leftover rule"; C3 review round 2, item 1).

const subID = "0123456789abcdef0123456789abcdef"

func subReq() *Request {
	return &Request{Version: VersionGate, ID: subID, Reason: ReasonCreate, Deadline: "2026-11-23T10:00:30Z", User: "ada",
		Shed: RequestShed{Name: "widgets", ID: "q6c3g4ymb5m2dkxwe7kyz5hhzu", Backend: BackendFirecracker, ProjectDir: "/home/shed/widgets"}}
}

func subBody(t *testing.T, items []map[string]any, gate ...map[string]any) []byte {
	t.Helper()
	if items == nil {
		items = []map[string]any{}
	}
	b, err := json.Marshal(map[string]any{"version": 3, "id": subID, "items": items, "problems": []any{}, "gate": gate})
	if err != nil {
		t.Fatal(err)
	}
	return b
}

func subCred(name, value string) map[string]any {
	return map[string]any{"name": name, "value": value, "rules": []map[string]any{{"host": "api.example.test", "header": "Authorization", "scheme": "bearer"}}}
}

func subFile(content string) map[string]any {
	return map[string]any{"name": "f", "provider": "files", "kind": "file", "stage": 1, "base": "home", "path": ".config/f",
		"mode": "0600", "content": base64.StdEncoding.EncodeToString([]byte(content)), "fingerprint": "fp"}
}

func subEnv(value string) map[string]any {
	return map[string]any{"name": "e", "provider": "api-keys", "kind": "env", "variable": "EXAMPLE", "value": value, "fingerprint": "fp"}
}

// subItems is the text as a file's content and as an env value, with the
// place each is refused at.
func subItems(text string) []struct {
	place string
	items []map[string]any
} {
	return []struct {
		place string
		items []map[string]any
	}{
		{"items[0].content", []map[string]any{subFile(text)}},
		{"items[0].value", []map[string]any{subEnv(text)}},
	}
}

// TestOverlappingOccurrencesRefused: two occurrences sharing a byte (two
// values, one value with itself, a value and another's form, a value and
// another in a decoded view) are refused at the text's place, whatever the
// credentials' order: the substitution would break one, leaving most of it
// in the guest.
func TestOverlappingOccurrencesRefused(t *testing.T) {
	v1, v2 := "SENTINEL-ONE-0000AAAA", "AAAASENTINEL-TWO-2222"
	self := "XYZ-sentinel-0000XYZ"
	two := "SENTINEL-TWO-2222"
	h := hex.EncodeToString([]byte(two))
	formV := "SENTINEL-ONE-0000" + h[:4]
	cases := []struct {
		name string
		text string
		gate [][]map[string]any
	}{
		{"two values", "k: " + v1[:len(v1)-4] + v2, [][]map[string]any{{subCred("a", v1), subCred("b", v2)}, {subCred("b", v2), subCred("a", v1)}}},
		{"one value with itself", "k=" + self[:len(self)-3] + self, [][]map[string]any{{subCred("a", self)}}},
		{"a value and another's hex", "SENTINEL-ONE-0000" + h, [][]map[string]any{{subCred("a", formV), subCred("b", two)}, {subCred("b", two), subCred("a", formV)}}},
		{"a value and another percent-escaped", v1 + "%53ENTINEL-TWO-2222", [][]map[string]any{{subCred("a", v1), subCred("b", v2)}, {subCred("b", v2), subCred("a", v1)}}},
	}
	for _, c := range cases {
		for _, it := range subItems(c.text) {
			for k, gate := range c.gate {
				t.Run(fmt.Sprintf("%s %s order %d", c.name, it.place, k), func(t *testing.T) {
					a, r := JudgeFor(subBody(t, it.items, gate...), subReq(), JudgeForOptions(nil, true, false))
					if r == nil {
						t.Fatalf("accepted; the guest gets %q%q", a.Items[0].Content, a.Items[0].Value)
					}
					if r.Rule != RuleGateValueInItem || r.Where != it.place {
						t.Fatalf("got %v, want gate_value_in_item at %s", r, it.place)
					}
				})
			}
		}
	}
}

// TestPlaceholderReading (C3 review rounds 2 and 3, item 1): the leftover
// rule reads each placeholder the substitution wrote as its fixed part
// (shedgate_) as written and its random part as one separator byte. The
// fixed part is in the guest whatever the placeholder, so a value it
// completes is refused, in either order of the credentials; the random
// part never completes or splits a value, so the verdict does not depend
// on it; and the text is read once (a placeholder is never read again).
func TestPlaceholderReading(t *testing.T) {
	known := map[string]string{"one": "shedgate_" + strings.Repeat("a", 32)}
	t.Run("the fixed part completes a value", func(t *testing.T) {
		v1 := "AAAAAAAAAAAAAAAA"
		for _, fixed := range []string{"shedgate", "shed", "s"} {
			v2 := strings.Repeat("B", 20-len(fixed)) + fixed
			for _, it := range subItems(v2[:20-len(fixed)] + v1) {
				for k, gate := range [][]map[string]any{{subCred("one", v1), subCred("two", v2)}, {subCred("two", v2), subCred("one", v1)}} {
					_, r := JudgeFor(subBody(t, it.items, gate...), subReq(), JudgeForOptions(known, true, false))
					if r == nil || r.Rule != RuleGateValueInItem || r.Where != it.place {
						t.Errorf("%s in %s, order %d: %v, want gate_value_in_item at %s", v2, it.place, k, r, it.place)
					}
				}
			}
		}
	})
	t.Run("the random part does not matter", func(t *testing.T) {
		// A value that a placeholder ending in q would complete (its tail
		// not periodic, so no form of it is in the content's base64).
		const tail = "abcdefghijklmno"
		for _, it := range subItems("AAAAAAAAAAAAAAAA" + tail) {
			body := subBody(t, it.items, subCred("two", "q"+tail), subCred("one", "AAAAAAAAAAAAAAAA"))
			for i := 0; i < 200; i++ {
				if _, r := JudgeFor(body, subReq(), JudgeForOptions(nil, true, false)); r != nil {
					t.Fatalf("%s, judgement %d: %v", it.place, i, r)
				}
			}
			for _, q := range []string{"q", "z"} {
				p := "shedgate_" + strings.Repeat("b", 31) + q
				if _, r := JudgeFor(body, subReq(), JudgeForOptions(map[string]string{"one": p}, true, false)); r != nil {
					t.Fatalf("%s, placeholder ending %s: %v", it.place, q, r)
				}
			}
		}
	})
	t.Run("a value inside a placeholder", func(t *testing.T) {
		known := "shedgate_" + strings.Repeat("abcdefgh", 4)
		vA, vB := "Fixture+A/Value=00000000", known[9:28]
		for _, gate := range [][]map[string]any{{subCred("a", vA), subCred("b", vB)}, {subCred("b", vB), subCred("a", vA)}} {
			a, r := JudgeFor(subBody(t, []map[string]any{subEnv("x " + vA)}, gate...), subReq(), JudgeForOptions(map[string]string{"a": known}, true, false))
			if r != nil || a.Items[0].Value != "x "+known {
				t.Fatalf("got %v, value %q", r, a.Items[0].Value)
			}
		}
	})
	t.Run("one pass, leftmost first", func(t *testing.T) {
		const v = "Fixture-Value-16"
		st := substituteText("x"+v+v+"y", []GateCredential{{Value: v, Placeholder: "P"}}, [][]string{formsOf(v)}, false)
		if st.out != "xPPy" || st.scan != "xshedgate_\x00shedgate_\x00y" || st.broken {
			t.Fatalf("%+v", st)
		}
	})
}

// TestContentReadAsSent (C3 review round 3, item 2): a file's content is
// read, besides as its bytes after the substitution, as the answer carried
// it (the base64 of the bytes before), each group that encodes a replaced
// byte read as one separator byte. So a separator never completes a value
// there, and a value in the content's base64 after a replaced one is found
// whatever the replaced one's length.
func TestContentReadAsSent(t *testing.T) {
	known := map[string]string{"one": "shedgate_" + strings.Repeat("a", 32)}
	t.Run("a separator completes nothing", func(t *testing.T) {
		v1 := "SENTINEL-one-0000001"
		// The base64 of the content as the bytes scan reads it after the
		// substitution: the first value as shedgate_ and one 0x00.
		v2 := base64.StdEncoding.EncodeToString([]byte("ABCDEFGHIJKLshedgate_\x00MNOPQRST"))
		a, r := JudgeFor(subBody(t, []map[string]any{subFile("ABCDEFGHIJKL" + v1 + "MNOPQRST")}, subCred("one", v1), subCred("two", v2)), subReq(), JudgeForOptions(known, true, false))
		if r != nil {
			t.Fatalf("refused: %v", r)
		}
		if got := string(a.Items[0].Content); got != "ABCDEFGHIJKL"+known["one"]+"MNOPQRST" {
			t.Fatalf("content %q", got)
		}
	})
	t.Run("a value after a replaced one", func(t *testing.T) {
		d := "SENTINEL-raw-key-0001" // 21 bytes: 7 whole groups
		v2 := base64.StdEncoding.EncodeToString([]byte(d))
		for l := 20; l <= 25; l++ {
			v1 := "SENTINEL-one-" + strings.Repeat("0", l-13)
			pre := strings.Repeat("k", (3-(l+1)%3)%3) // d at a multiple of 3 in the content
			text := pre + v1 + "\n" + d
			if !strings.Contains(base64.StdEncoding.EncodeToString([]byte(text)), v2) {
				t.Fatalf("length %d: the content as sent does not hold the value", l)
			}
			_, r := JudgeFor(subBody(t, []map[string]any{subFile(text)}, subCred("one", v1), subCred("two", v2)), subReq(), JudgeForOptions(known, true, false))
			if r == nil || r.Rule != RuleGateValueInItem || r.Where != "items[0].content" {
				t.Errorf("length %d: %v, want gate_value_in_item at items[0].content", l, r)
			}
		}
	})
	t.Run("every group touching a replaced byte", func(t *testing.T) {
		const v = "Fixture-Value-16"
		for pre := 0; pre < 3; pre++ {
			text := strings.Repeat("k", pre) + v + "tail"
			st := substituteText(text, []GateCredential{{Value: v, Placeholder: "P"}}, [][]string{formsOf(v)}, true)
			enc := base64.StdEncoding.EncodeToString([]byte(text))
			var want strings.Builder
			for g := 0; g*4 < len(enc); g++ {
				if g*3+3 > pre && g*3 < pre+len(v) {
					want.WriteByte(0)
				} else {
					want.WriteString(enc[g*4 : g*4+4])
				}
			}
			if st.sent != want.String() {
				t.Errorf("pre %d: %q, want %q", pre, st.sent, want.String())
			}
		}
	})
}

// TestFormScanStopsAtTheFirst (C3 review round 3, item 3): a text where
// every value's form occurs all along, clear of the values as written,
// costs the form scan one occurrence, not one per occurrence: the first
// that is not exactly a value as written refuses the text. Before, a
// crafted 5.6 MB answer of this shape took over 20 s to judge.
func TestFormScanStopsAtTheFirst(t *testing.T) {
	const alpha = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789"
	p := ""
	for i := 0; i < 64; i++ {
		p += string(alpha[(i*37)%len(alpha)])
	}
	long := strings.Repeat(p, 40)
	var creds []GateCredential
	var forms [][]string
	for k := 0; k < 64; k++ {
		v := long[k : k+1024]
		creds = append(creds, GateCredential{Value: gatecred.Secret(v), Placeholder: "shedgate_" + strings.Repeat("a", 32)})
		forms = append(forms, formsOf(v))
	}
	h := hex.EncodeToString([]byte(long))
	body := strings.Repeat(h, 256<<10/len(h)+1)[:256<<10]
	text := body + "%" + bs() + " " + string(creds[0].Value)
	st := substituteText(text, creds, forms, true)
	if !st.broken {
		t.Fatal("the text is not refused")
	}
	spans := []span{{len(text) - 1024, len(text)}}
	if broken, steps := formBroken(text, spans, forms); !broken || steps > 1 {
		t.Fatalf("broken %v after %d occurrences, want one", broken, steps)
	}
	// Exact occurrences are stepped past, at most one per value as written.
	v := string(creds[0].Value)
	clean := strings.Repeat("%"+bs()+" "+v, 8)
	var cs []span
	for i := 0; i < 8; i++ {
		cs = append(cs, span{i*(len(v)+3) + 3, (i + 1) * (len(v) + 3)})
	}
	if broken, steps := formBroken(clean, cs, forms[:1]); broken || steps != 16 {
		t.Fatalf("broken %v after %d occurrences, want 16 (each value in the two decoded views)", broken, steps)
	}
}

// bs is one backslash.
func bs() string { return string(rune(92)) }

// TestFormsFoundAtEveryAlignment: every form at every alignment, inside a
// longer encoding, in a file's content and in an env value, is refused.
func TestFormsFoundAtEveryAlignment(t *testing.T) {
	const v = "SENTINEL+not/a=real-value_0123~"
	bs := string(rune(92))
	pctMixed := func(b []byte) string {
		var s strings.Builder
		for i, c := range b {
			if i%2 == 0 {
				fmt.Fprintf(&s, "%%%02x", c)
			} else {
				fmt.Fprintf(&s, "%%%02X", c)
			}
		}
		return s.String()
	}
	jsonU := func(b []byte) string {
		var s strings.Builder
		s.WriteString(bs + "uD83D" + bs + "uDE00")
		for i, c := range b {
			switch {
			case i%3 == 0:
				fmt.Fprintf(&s, "%su%04X", bs, c)
			case i%3 == 1:
				fmt.Fprintf(&s, "%su%04x", bs, c)
			case c == '/':
				s.WriteString(bs + "/")
			default:
				s.WriteByte(c)
			}
		}
		return s.String()
	}
	for pre := 0; pre < 6; pre++ {
		for post := 0; post < 4; post++ {
			blob := []byte(strings.Repeat("Q", pre) + v + strings.Repeat("R", post))
			for name, enc := range map[string]string{
				"std": base64.StdEncoding.EncodeToString(blob), "rawstd": base64.RawStdEncoding.EncodeToString(blob),
				"url": base64.URLEncoding.EncodeToString(blob), "rawurl": base64.RawURLEncoding.EncodeToString(blob),
				"hexl": hex.EncodeToString(blob), "hexu": strings.ToUpper(hex.EncodeToString(blob)),
				"pct": pctMixed(blob), "json": jsonU(blob),
			} {
				for _, it := range subItems("x=" + enc) {
					if _, r := JudgeFor(subBody(t, it.items, subCred("k", v)), subReq(), JudgeForOptions(nil, true, false)); r == nil || r.Rule != RuleGateValueInItem || r.Where != it.place {
						t.Errorf("pre %d post %d %s in %s: %v", pre, post, name, it.place, r)
					}
				}
			}
		}
	}
}
