package gate

import (
	"encoding/base64"
	"net/http"
	"slices"
	"strings"

	"github.com/charliek/shed/internal/gate/policy"
)

// The swap (plan 045 G4, P7e, P18a): on a terminated connection, for a
// request that passed the checks, a header a credential's rule binds is
// rewritten only when it is exactly the placeholder in the rule's scheme.
// Anything else (another token, a malformed header, an absent one) passes
// as it is, and the placeholder is never added.

// swapValue returns v with placeholder replaced by value when v is exactly
// the placeholder in scheme's form, and ok; otherwise v and false.
//
//   - bearer: "Bearer <placeholder>" or "token <placeholder>" (the word in
//     any ASCII case, one space), the same word kept;
//   - basic: "Basic " (any ASCII case) and the standard base64 of
//     "<user>:<placeholder>", the guest's user kept unless username is set;
//   - raw: the placeholder alone.
func swapValue(v, scheme, username, placeholder, value string) (string, bool) {
	if placeholder == "" || value == "" {
		return v, false
	}
	switch scheme {
	case policy.SchemeRaw:
		if v == placeholder {
			return value, true
		}
	case policy.SchemeBearer:
		word, rest, ok := strings.Cut(v, " ")
		if ok && rest == placeholder && (asciiEqualFold(word, "bearer") || asciiEqualFold(word, "token")) {
			return word + " " + value, true
		}
	case policy.SchemeBasic:
		word, user, pass, ok := decodeBasic(v)
		if ok && pass == placeholder {
			if username != "" {
				user = username
			}
			return word + " " + base64.StdEncoding.EncodeToString([]byte(user+":"+value)), true
		}
	}
	return v, false
}

// decodeBasic reads a Basic authorization value: the word "Basic" in any
// case, one space, and the standard (padded) base64 of "user:password",
// split at the first ':'. The decoded text must be printable ASCII.
func decodeBasic(v string) (word, user, pass string, ok bool) {
	word, enc, found := strings.Cut(v, " ")
	if !found || !asciiEqualFold(word, "basic") || enc == "" {
		return "", "", "", false
	}
	// The decoder skips CR and LF; the encoded text must be the alphabet
	// alone, so what is swapped is what the guest sent.
	for i := 0; i < len(enc); i++ {
		if !base64Char(enc[i]) {
			return "", "", "", false
		}
	}
	raw, err := base64.StdEncoding.Strict().DecodeString(enc)
	if err != nil {
		return "", "", "", false
	}
	for _, c := range raw {
		if c < 0x20 || c > 0x7e {
			return "", "", "", false
		}
	}
	user, pass, found = strings.Cut(string(raw), ":")
	if !found {
		return "", "", "", false
	}
	return word, user, pass, true
}

// boundHeader is one credential rule for the request's host, with the
// shed's value for it ("" when the gate holds none).
type boundHeader struct {
	b     policy.Binding
	value string
}

// duplicateBound reports whether h carries a bound header more than once
// (P7e): such a request is refused.
func duplicateBound(h http.Header, bound []boundHeader) bool {
	for _, b := range bound {
		if len(h[http.CanonicalHeaderKey(b.b.Header)]) > 1 {
			return true
		}
	}
	return false
}

// swapHeaders applies the bindings to h in place and returns the ones it
// applied. A binding whose header is absent, or whose value is not exactly
// the placeholder form, or whose credential has no value at the gate,
// changes nothing. Each header is matched against the value the guest sent
// and replaced at most once: two rules on one header never chain (the
// value one wrote is never read as another's placeholder). The caller has
// refused a request with a bound header given twice (duplicateBound); a
// header with more than one value is left alone here too.
func swapHeaders(h http.Header, bound []boundHeader) []boundHeader {
	var used []boundHeader
	done := map[string]bool{}
	for _, b := range bound {
		key := http.CanonicalHeaderKey(b.b.Header)
		if done[key] {
			continue
		}
		vals := h[key]
		if len(vals) != 1 {
			continue
		}
		nv, ok := swapValue(vals[0], b.b.Scheme, b.b.Username, b.b.Placeholder, b.value)
		if !ok {
			continue
		}
		h[key] = []string{nv}
		done[key] = true
		used = append(used, b)
	}
	return used
}

// credentialNames are the sorted, distinct credential names of bs.
func credentialNames(bs []boundHeader) []string {
	var out []string
	for _, b := range bs {
		if !slices.Contains(out, b.b.Credential) {
			out = append(out, b.b.Credential)
		}
	}
	slices.Sort(out)
	return out
}

// asciiEqualFold is strings.EqualFold for ASCII only: a non-ASCII letter
// that folds to an ASCII one (the Kelvin sign to k) is not equal.
func asciiEqualFold(a, b string) bool {
	if len(a) != len(b) {
		return false
	}
	for i := 0; i < len(a); i++ {
		x, y := a[i], b[i]
		if x >= 'A' && x <= 'Z' {
			x += 'a' - 'A'
		}
		if y >= 'A' && y <= 'Z' {
			y += 'a' - 'A'
		}
		if x != y {
			return false
		}
	}
	return true
}

// base64Char reports whether c is in the standard base64 alphabet or '='.
func base64Char(c byte) bool {
	switch {
	case c >= 'A' && c <= 'Z', c >= 'a' && c <= 'z', c >= '0' && c <= '9':
		return true
	}
	return c == '+' || c == '/' || c == '='
}
