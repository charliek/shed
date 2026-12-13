package policy

import (
	"errors"
	"fmt"
	"net/url"
	"slices"
	"strings"
)

// Request rules (plan 045 G7, P7d, P9): an entry may carry paths and
// methods. Such an entry names an exact host and admits port 443 only, and
// the gate terminates TLS to its host so that it can check each request.
//
// A path pattern is an exact absolute path ("/user") or a prefix that ends
// in "/*" ("/acme/*" matches "/acme/" and everything below it, never
// "/acme"). It is matched, byte for byte, against the escaped path the gate
// forwards (never the query). A pattern holds no other '*', no query, no
// percent-encoding, no ';', no dot segment and no empty segment; its
// characters are those a path segment may carry unescaped (RFC 3986 pchar,
// without '%' and ';'): A-Z a-z 0-9 - . _ ~ ! $ & ' ( ) + , = : @ and '/'.
//
// A method is an HTTP token (RFC 9110) with no lower-case letter, compared
// exactly with the request's; CONNECT, TRACE and TRACK are refused (and the
// gate refuses them on every terminated request, whatever the rules).

// The request rules' limits.
const (
	// MaxEntryPaths bounds the path patterns of one entry.
	MaxEntryPaths = 64
	// MaxEntryMethods bounds the methods of one entry.
	MaxEntryMethods = 16
	// MaxPathPatternLen is the longest path pattern.
	MaxPathPatternLen = 256
	// MaxMethodLen is the longest method.
	MaxMethodLen = 32
)

// TerminatedPort is the one port an entry with paths or methods admits.
const TerminatedPort = 443

// HasRequestRules reports whether the entry carries paths or methods.
func (e Entry) HasRequestRules() bool { return len(e.Paths) > 0 || len(e.Methods) > 0 }

// validateRequestRules checks an entry's paths and methods (ValidateEntry).
// Its errors name a pattern or a method by its index, never its text.
func validateRequestRules(e Entry) error {
	if !e.HasRequestRules() {
		return nil
	}
	if e.Wildcard() {
		return errors.New("an entry with paths or methods must name an exact host, not a wildcard")
	}
	if len(e.Ports) > 0 && (len(e.Ports) != 1 || e.Ports[0] != TerminatedPort) {
		return fmt.Errorf("an entry with paths or methods admits port %d only (omit ports, or give [%d])", TerminatedPort, TerminatedPort)
	}
	if len(e.Paths) > MaxEntryPaths {
		return fmt.Errorf("%d paths, more than %d", len(e.Paths), MaxEntryPaths)
	}
	for i, p := range e.Paths {
		if err := ValidatePathPattern(p); err != nil {
			return fmt.Errorf("paths[%d]: %w", i, err)
		}
		if slices.Index(e.Paths, p) != i {
			return fmt.Errorf("paths[%d]: given twice", i)
		}
	}
	if len(e.Methods) > MaxEntryMethods {
		return fmt.Errorf("%d methods, more than %d", len(e.Methods), MaxEntryMethods)
	}
	for i, m := range e.Methods {
		if err := ValidateMethod(m); err != nil {
			return fmt.Errorf("methods[%d]: %w", i, err)
		}
		if slices.Index(e.Methods, m) != i {
			return fmt.Errorf("methods[%d]: given twice", i)
		}
	}
	return nil
}

// patternChar reports whether c may appear in a path pattern (besides '/'
// and a final '*').
func patternChar(c byte) bool {
	switch {
	case c >= 'a' && c <= 'z', c >= 'A' && c <= 'Z', c >= '0' && c <= '9':
		return true
	}
	return strings.IndexByte("-._~!$&'()+,=:@", c) >= 0
}

// ValidatePathPattern checks a path pattern (see the package's request
// rules). Its errors never quote the pattern.
func ValidatePathPattern(p string) error {
	switch {
	case p == "":
		return errors.New("an empty path")
	case len(p) > MaxPathPatternLen:
		return fmt.Errorf("a path longer than %d characters", MaxPathPatternLen)
	case p[0] != '/':
		return errors.New("a path must start with '/'")
	}
	body := p
	if strings.HasSuffix(p, "/*") {
		body = p[:len(p)-1] // keeps the '/': "/acme/"
	}
	for i := 0; i < len(body); i++ {
		c := body[i]
		switch {
		case c == '/' || patternChar(c):
		case c == '*':
			return errors.New("'*' is allowed only as the last segment, after '/' (\"/name/*\")")
		case c == '%':
			return errors.New("a path may not be percent-encoded")
		case c == '?' || c == '#':
			return errors.New("a path pattern has no query or fragment (the query is never matched)")
		case c == ';':
			return errors.New("a path may not contain ';'")
		default:
			return errors.New("a path character outside A-Z a-z 0-9 - . _ ~ ! $ & ' ( ) + , = : @ and '/'")
		}
	}
	if err := checkSegments(body); err != nil {
		return err
	}
	return nil
}

// checkSegments refuses a dot segment ("." or "..") and an empty segment
// (two '/' in a row) in p, an absolute path; a trailing '/' is allowed.
func checkSegments(p string) error {
	segs := strings.Split(p[1:], "/")
	for i, s := range segs {
		switch {
		case s == "." || s == "..":
			return errors.New("a dot segment (\".\" or \"..\")")
		case s == "" && i != len(segs)-1:
			return errors.New("an empty segment (\"//\")")
		}
	}
	return nil
}

// ValidateMethod checks a method of a rule: an HTTP token of 1 to
// MaxMethodLen characters with no lower-case letter, not CONNECT, TRACE or
// TRACK.
func ValidateMethod(m string) error {
	if m == "" || len(m) > MaxMethodLen {
		return fmt.Errorf("a method is 1 to %d characters", MaxMethodLen)
	}
	for i := 0; i < len(m); i++ {
		if c := m[i]; !isTchar(c) || c >= 'a' && c <= 'z' {
			return errors.New("a method is an HTTP token in upper case (A-Z, 0-9 and !#$%&'*+-.^_`|~)")
		}
	}
	if RefusedMethod(m) {
		return errors.New("CONNECT, TRACE and TRACK are never allowed")
	}
	return nil
}

// RefusedMethod reports whether the gate refuses method on every
// terminated request, whatever the rules: CONNECT (a tunnel), and TRACE and
// TRACK (which echo the request, a swapped credential included), in any
// case.
func RefusedMethod(m string) bool {
	switch strings.ToUpper(m) {
	case "CONNECT", "TRACE", "TRACK":
		return true
	}
	return false
}

// MatchPath reports whether pattern (valid) matches path (the escaped path
// a request forwards): equal to an exact pattern, or below a "/*" prefix.
func MatchPath(pattern, path string) bool {
	if strings.HasSuffix(pattern, "/*") {
		return strings.HasPrefix(path, pattern[:len(pattern)-1])
	}
	return pattern == path
}

// CheckRequestPath checks the escaped path a terminated request forwards
// (P7d), before any rule is matched: an absolute path with no ';' or '\',
// no percent-encoded '.', '/', '\' or ';' (any case), no dot segment and no
// empty segment (a trailing '/' is allowed), whose escapes all decode; and,
// decoded once, no escape of '.', '/', '\', ';' or '%' (a nested escape,
// such as "%252e", which an upstream that decodes twice would read as
// structure), and nothing that does not decode again (a '%' not followed
// by two hex digits, such as "%25%2532e", once decoded "%%32e"). So a
// '%25' passes only as the start of a nested escape of another character
// ("%2541"); a literal '%' in a path is refused.
func CheckRequestPath(p string) error {
	if p == "" || p[0] != '/' {
		return errors.New("not an absolute path")
	}
	for i := 0; i < len(p); i++ {
		switch c := p[i]; c {
		case ';':
			return errors.New("';' in the path")
		case '\\':
			return errors.New("'\\' in the path")
		}
	}
	if structuralEscape(p, false) {
		return errors.New("a percent-encoded '.', '/', '\\' or ';' in the path")
	}
	u, err := url.PathUnescape(p)
	if err != nil {
		return errors.New("an escape that does not decode")
	}
	if structuralEscape(u, true) {
		return errors.New("a nested escape of '.', '/', '\\', ';' or '%' in the path")
	}
	if _, err := url.PathUnescape(u); err != nil {
		return errors.New("a '%' that, decoded once, does not decode again")
	}
	return checkSegments(p)
}

// structuralEscape reports whether s holds a percent escape of '.', '/',
// '\' or ';' (any case), or of '%' too when pct.
func structuralEscape(s string, pct bool) bool {
	for i := 0; i+2 < len(s); i++ {
		if s[i] != '%' {
			continue
		}
		switch strings.ToLower(s[i+1 : i+3]) {
		case "2e", "2f", "5c", "3b":
			return true
		case "25":
			if pct {
				return true
			}
		}
	}
	return false
}

// RequestDecision is what an entry list says of one request.
type RequestDecision struct {
	// Allowed: an entry for the host and port allows the method and path.
	Allowed bool
	// Rule is the most specific path pattern that allowed it: the longest,
	// an exact one before a "/*" one of the same length ("": an entry with
	// no paths allowed it, and no path pattern did).
	Rule string
	// Entry is the entry Rule is from (the one that admitted the request).
	Entry Entry
	// Sets is the union of the sets of every entry that allowed it.
	Sets SetMask
	// MethodRefused: refused, and an entry's paths (or an entry with no
	// paths) matched the path, so it was a method rule that refused it.
	MethodRefused bool
}

// AllowRequest decides a request to host (canonical) on port by the union
// of the entries that cover host and port (P9): an entry with neither paths
// nor methods allows every method and path; one with paths allows the
// paths it names, one with methods the methods it names (both: the two
// together). path must have passed CheckRequestPath.
func (p *Policy) AllowRequest(host string, port int, method, path string) RequestDecision {
	var d RequestDecision
	best := -1
	pathMatched := false
	for _, e := range p.Allow {
		if !e.MatchesName(host) || !e.hasPort(port) {
			continue
		}
		rule, ok := e.matchPath(path)
		if !ok {
			continue
		}
		pathMatched = true
		if len(e.Methods) > 0 && !slices.Contains(e.Methods, method) {
			continue
		}
		d.Allowed = true
		d.Sets |= e.mask()
		if r := ruleRank(rule); r > best {
			best, d.Rule, d.Entry = r, rule, e
		}
	}
	d.MethodRefused = !d.Allowed && pathMatched
	return d
}

// ruleRank orders the patterns that allowed a request, most specific
// highest: by the length of what they match literally (a "/*" pattern by
// its prefix: "/acme/*" as "/acme/"), an exact pattern above a "/*" one of
// that length ("/" above "/*", "/dir/" above "/dir/*"), and "" (an entry
// with no paths) lowest.
func ruleRank(rule string) int {
	if rule == "" {
		return 0
	}
	if strings.HasSuffix(rule, "/*") {
		return 2 * (len(rule) - 1)
	}
	return 2*len(rule) + 1
}

// matchPath reports whether the entry's paths allow path (an entry with no
// paths allows every path) and its most specific matching pattern.
func (e Entry) matchPath(path string) (string, bool) {
	if len(e.Paths) == 0 {
		return "", true
	}
	rule, ok := "", false
	for _, pat := range e.Paths {
		if MatchPath(pat, path) && (!ok || ruleRank(pat) > ruleRank(rule)) {
			rule, ok = pat, true
		}
	}
	return rule, ok
}

// HasEntry reports whether the policy still holds an entry equal to e: the
// same host, ports, paths and methods. Its sets are not compared: a change
// to which sets give an entry leaves what it allows as it was.
func (p *Policy) HasEntry(e Entry) bool {
	for _, have := range p.Allow {
		if have.Host == e.Host && slices.Equal(have.Ports, e.Ports) &&
			slices.Equal(have.Paths, e.Paths) && slices.Equal(have.Methods, e.Methods) {
			return true
		}
	}
	return false
}

// RequestRulesFor reports whether an entry with paths or methods names host
// (canonical): the gate terminates TLS to it (when the rules allow it on
// 443).
func (p *Policy) RequestRulesFor(host string) bool {
	for _, e := range p.Allow {
		if e.HasRequestRules() && e.Host == host {
			return true
		}
	}
	return false
}

// TerminatesAny reports whether the policy may terminate any host: it binds
// a credential or carries a request rule.
func (p *Policy) TerminatesAny() bool {
	if len(p.Credentials) > 0 {
		return true
	}
	for _, e := range p.Allow {
		if e.HasRequestRules() {
			return true
		}
	}
	return false
}
