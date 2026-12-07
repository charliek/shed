package delivery

import (
	"encoding/base64"
	"sort"
	"strings"
	"unicode/utf16"
	"unicode/utf8"

	"github.com/charliek/shed/internal/gate/policy"
)

// The substitution (contract v3, "Substitution and the leftover rule"):
// each substituted text (a file item's decoded content, an env item's
// value) is read once from its first byte, every gate value replaced where
// it starts by its credential's placeholder; the leftover rule then reads
// the result with each placeholder it put there as its fixed part as
// written and its random part as one separator byte, a file's content
// also as the answer carried it, and refuses a text in which the
// substitution broke an occurrence (overlap).

// separator is what the leftover rule reads in the place of a
// placeholder's random part: a byte in no gate value and in none of a
// value's forms, so the random characters never complete or split a value.
// The fixed part (policy.PlaceholderPrefix) is read as written: it is in
// the guest whatever the random part, so a value it completes is refused.
const separator = 0x00

// substituted is one text after the substitution.
type substituted struct {
	// out is the text with every value replaced, in one pass.
	out string
	// scan is out as the leftover rule reads it: each inserted placeholder
	// is its fixed part as written and then the one byte separator.
	scan string
	// sent, for a file's content (substituteText's sent), is the content
	// as the answer carried it (the padded standard base64 of the bytes
	// before the substitution: under the strict decoding the only text that
	// decodes to them), each 4-character group that encodes a byte of a
	// replaced occurrence read as the one byte separator.
	sent string
	// broken: the leftover rule refuses the text whatever else it holds.
	// An occurrence of a value as written shares a byte with another
	// occurrence (of a value as written, or of any value in any form in any
	// view) without being exactly its bytes: the substitution broke it, so
	// the rule could not find what is left of it. Or, found on the way, an
	// occurrence of a value in a form or view the substitution left alone.
	broken bool
}

// span is the bytes [start, end) of a text.
type span struct{ start, end int }

// substituteText substitutes creds' values in t. forms are each
// credential's forms (formsOf), in creds' order; sent asks for the text as
// the answer carried it (a file's content).
//
//   - Every occurrence of every value as written is found, stepping one
//     byte at a time. No two values start at the same byte (one would be
//     inside the other, gate_nested_value), so each start names one value.
//   - Two of them sharing a byte (two values overlapping, or one value
//     overlapping itself) is broken.
//   - The text is read once from its first byte: where a value starts it is
//     replaced and the reading goes on after it; an occurrence starting
//     inside a replaced one is not replaced. A placeholder is never read
//     again.
//   - When none of them overlap, the occurrences of every value in every
//     form, in every view of t, are found (stepping one byte at a time),
//     each as the bytes of t it was read from, until one is not exactly
//     an occurrence of a value as written (formBroken).
func substituteText(t string, creds []GateCredential, forms [][]string, sent bool) substituted {
	var starts []uint8
	broken := false
	for ci, c := range creds {
		v := string(c.Value)
		eachIndex(t, v, func(s int) bool {
			if starts == nil {
				starts = make([]uint8, len(t))
			}
			if starts[s] != 0 {
				// Two values starting together: one is inside the other,
				// which the gate rules refuse first. Kept the first.
				broken = true
				return true
			}
			starts[s] = uint8(ci + 1)
			return true
		})
	}
	if starts == nil {
		st := substituted{out: t, scan: t}
		if sent {
			st.sent = base64.StdEncoding.EncodeToString([]byte(t))
		}
		return st
	}
	var spans []span
	var who []int
	reach := 0
	for p, ci := range starts {
		if ci == 0 {
			continue
		}
		e := p + len(creds[ci-1].Value)
		if p < reach {
			broken = true
		}
		reach = max(reach, e)
		spans = append(spans, span{p, e})
		who = append(who, int(ci-1))
	}
	var out, scan strings.Builder
	out.Grow(len(t))
	scan.Grow(len(t))
	last := 0
	for i, sp := range spans {
		if sp.start < last {
			continue
		}
		out.WriteString(t[last:sp.start])
		out.WriteString(creds[who[i]].Placeholder)
		scan.WriteString(t[last:sp.start])
		scan.WriteString(policy.PlaceholderPrefix)
		scan.WriteByte(separator)
		last = sp.end
	}
	out.WriteString(t[last:])
	scan.WriteString(t[last:])
	if !broken {
		broken, _ = formBroken(t, spans, forms)
	}
	st := substituted{out: out.String(), scan: scan.String(), broken: broken}
	if sent {
		st.sent = sentReading(t, spans)
	}
	return st
}

// sentReading is t's padded standard base64 with each 4-character group
// that encodes a byte of one of spans read as the one byte separator.
func sentReading(t string, spans []span) string {
	enc := base64.StdEncoding.EncodeToString([]byte(t))
	var b strings.Builder
	b.Grow(len(enc))
	k := 0
	for g := 0; g*4 < len(enc); g++ {
		lo, hi := g*3, g*3+3
		for k < len(spans) && spans[k].end <= lo {
			k++
		}
		if k < len(spans) && spans[k].start < hi {
			b.WriteByte(separator)
			continue
		}
		b.WriteString(enc[g*4 : g*4+4])
	}
	return b.String()
}

// formBroken reports whether an occurrence of any value in any form, in any
// view of t, is not exactly the bytes of one of spans (the occurrences of
// the values as written, disjoint and in order), taken as the bytes of t it
// was read from. One that shares a byte with a span is broken by the
// substitution; one clear of every span is a value the substitution leaves,
// which the leftover rule would refuse at the same place anyway. Either
// way the text is refused, so the scan stops at the first: only exact
// occurrences (at most one per span, per view and form) are stepped past,
// which keeps it linear in the text. steps is the occurrences looked at.
func formBroken(t string, spans []span, forms [][]string) (broken bool, steps int) {
	for _, v := range viewsOf(t, true) {
		for _, fs := range forms {
			for k, f := range fs {
				if k == 0 && v.from == nil {
					// The values as written in t as it is: the spans
					// themselves, checked already.
					continue
				}
				eachIndex(v.text, f, func(s int) bool {
					steps++
					a, b := v.source(s, s+len(f))
					i := sort.Search(len(spans), func(i int) bool { return spans[i].end > a })
					if i < len(spans) && spans[i].start == a && spans[i].end == b {
						return true
					}
					broken = true
					return false
				})
				if broken {
					return true, steps
				}
			}
		}
	}
	return false, steps
}

// eachIndex calls f with the start of every occurrence of pat in s,
// stepping one byte at a time (so overlapping occurrences are all found),
// until f returns false.
func eachIndex(s, pat string, f func(start int) bool) {
	if pat == "" {
		return
	}
	for i := 0; i <= len(s)-len(pat); {
		j := strings.Index(s[i:], pat)
		if j < 0 {
			return
		}
		if !f(i + j) {
			return
		}
		i += j + 1
	}
}

// view is one of the leftover rule's views of a text: the text as it is,
// or decoded (percent escapes, or JSON's). from and to, when kept, are each
// view byte's source: the bytes [from, to) of the text it was decoded from
// (nil: the view is the text as it is, or the sources were not kept).
type view struct {
	text     string
	from, to []int32
	decoded  bool
}

// source is the bytes of the text that the view's bytes [s, e) were read
// from.
func (v view) source(s, e int) (int, int) {
	if !v.decoded {
		return s, e
	}
	return int(v.from[s]), int(v.to[e-1])
}

// viewsOf is text's views: as it is; with its percent escapes undone (when
// it holds a %); with its JSON escapes undone (when it holds a backslash).
// keep keeps each view byte's source.
func viewsOf(text string, keep bool) []view {
	views := []view{{text: text}}
	if strings.IndexByte(text, '%') >= 0 {
		views = append(views, percentView(text, keep))
	}
	if strings.IndexByte(text, '\\') >= 0 {
		views = append(views, jsonView(text, keep))
	}
	return views
}

// viewWriter builds a decoded view, keeping each byte's source when keep.
type viewWriter struct {
	b        strings.Builder
	keep     bool
	from, to []int32
}

func newViewWriter(n int, keep bool) *viewWriter {
	w := &viewWriter{keep: keep}
	w.b.Grow(n)
	if keep {
		w.from, w.to = make([]int32, 0, n), make([]int32, 0, n)
	}
	return w
}

// write adds out, read from the source bytes [from, to).
func (w *viewWriter) write(out string, from, to int) {
	w.b.WriteString(out)
	if w.keep {
		for range len(out) {
			w.from = append(w.from, int32(from))
			w.to = append(w.to, int32(to))
		}
	}
}

func (w *viewWriter) view() view {
	return view{text: w.b.String(), from: w.from, to: w.to, decoded: true}
}

// percentView undoes every %XX escape (hex digits in either case) in s
// once, keeping an invalid one as written.
func percentView(s string, keep bool) view {
	w := newViewWriter(len(s), keep)
	for i := 0; i < len(s); i++ {
		if s[i] == '%' && i+2 < len(s) {
			if hi, ok := hexDigit(s[i+1]); ok {
				if lo, ok := hexDigit(s[i+2]); ok {
					w.write(string([]byte{hi<<4 | lo}), i, i+3)
					i += 2
					continue
				}
			}
		}
		w.write(s[i:i+1], i, i+1)
	}
	return w.view()
}

// jsonView undoes JSON's \/ and \uXXXX escapes (either case) in s once: a
// surrogate pair is one character, an unpaired half is kept as written,
// and every other backslash is kept, the scan going on at the character
// after it.
func jsonView(s string, keep bool) view {
	w := newViewWriter(len(s), keep)
	var buf [utf8.UTFMax]byte
	for i := 0; i < len(s); i++ {
		if s[i] != '\\' || i+1 >= len(s) {
			w.write(s[i:i+1], i, i+1)
			continue
		}
		if s[i+1] == '/' {
			w.write("/", i, i+2)
			i++
			continue
		}
		r, ok := unicodeEscape(s, i)
		if !ok {
			w.write(s[i:i+1], i, i+1)
			continue
		}
		if utf16.IsSurrogate(r) {
			if r2, ok := unicodeEscape(s, i+6); ok {
				if pair := utf16.DecodeRune(r, r2); pair != utf8.RuneError {
					n := utf8.EncodeRune(buf[:], pair)
					w.write(string(buf[:n]), i, i+12)
					i += 11
					continue
				}
			}
			// An unpaired half: kept as written, each byte its own.
			for k := i; k < i+6; k++ {
				w.write(s[k:k+1], k, k+1)
			}
			i += 5
			continue
		}
		n := utf8.EncodeRune(buf[:], r)
		w.write(string(buf[:n]), i, i+6)
		i += 5
	}
	return w.view()
}
