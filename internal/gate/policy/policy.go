// Package policy is the gate's resolved policy, version 2: what one gated
// shed may reach, by host name and port. The server computes it from the
// shed's rule sets and pushes it to the gate (plan 043 §3.2); the gate
// parses it here and refuses the whole policy on anything it does not know.
//
// This package is a leaf (standard library only) so the server's config
// validation can share the host grammar without importing the gate.
//
// The wire form:
//
//	{"version": 2, "mode": "gated", "audit": false,
//	 "sets": ["github", "staging"],
//	 "allow": [{"host": "github.com", "sets": [0]},
//	           {"host": "db.staging.example.test", "ports": [5432], "sets": [1]}],
//	 "credentials": [{"name": "github", "placeholder": "shedgate_...",
//	   "rules": [{"host": "api.github.com", "header": "Authorization", "scheme": "bearer"}]}]}
//
// The optional credentials member (plan 045 G9) names the gate credentials
// bound to the shed: names, placeholders and rules, never a value. An entry
// may carry paths and methods (plan 045 G7, requests.go):
//
//	{"host": "api.github.com", "ports": [443], "paths": ["/repos/acme/*"], "methods": ["GET"], "sets": [0]}
//
// Each entry's sets (version 2) are indices into the top-level sets: the
// rule sets that give the entry, so that a decision can name them. An entry
// two sets give alike is one entry with both indices.
//
// A host a credential rule or an entry with paths or methods names is
// terminated by the gate (when the rules allow it on 443); the values
// travel beside the policy, in the shed's state.
package policy

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"slices"
	"strings"

	"github.com/charliek/shed/internal/gate/strictjson"
)

// The policy's fixed values and limits.
const (
	// Version is the only policy version this gate reads (2: entries
	// carry their sets).
	Version = 2
	// ModeGated is the only mode a resolved policy carries: an open,
	// isolated or none shed has no policy at the gate.
	ModeGated = "gated"
	// MaxEntries bounds the allow list of one resolved policy.
	MaxEntries = 1024
	// MaxSets bounds the rule-set names one policy lists (a SetMask holds
	// one bit for each).
	MaxSets = 64
	// MaxSetNameLen is the longest rule-set name.
	MaxSetNameLen = 40
	// MaxNameLen is the longest DNS name (RFC 1035, without the root dot).
	MaxNameLen = 253
)

// WebPorts are the ports an entry without ports allows. A wildcard entry may
// name no other port.
var WebPorts = []int{80, 443}

// terminatedPorts are the ports an entry with paths or methods allows.
var terminatedPorts = []int{TerminatedPort}

// Entry allows one host pattern on some ports, and, with paths or methods,
// only the requests they name (requests.go).
type Entry struct {
	// Host is a lower-case DNS name in its ASCII form, or "*.name" (one or
	// more labels to the left of name, never name itself).
	Host string `json:"host"`
	// Ports lists the allowed ports; empty means 80 and 443 (443 alone for
	// an entry with paths or methods).
	Ports []int `json:"ports,omitempty"`
	// Paths are path patterns; empty allows every path.
	Paths []string `json:"paths,omitempty"`
	// Methods are the methods allowed; empty allows every method.
	Methods []string `json:"methods,omitempty"`
	// Sets are the indices, into the policy's sets, of the rule sets that
	// give this entry: at least one, increasing, each once. A rule set's
	// own entries (outside a policy) carry none.
	Sets []int `json:"sets,omitempty"`
}

// Wildcard reports whether the entry is a "*.name" pattern.
func (e Entry) Wildcard() bool { return strings.HasPrefix(e.Host, "*.") }

// EffectivePorts is Ports, or when Ports is empty 80 and 443 (443 alone for
// an entry with paths or methods: plaintext would bypass them, P9).
func (e Entry) EffectivePorts() []int {
	if len(e.Ports) == 0 {
		if e.HasRequestRules() {
			return terminatedPorts
		}
		return WebPorts
	}
	return e.Ports
}

// MatchesName reports whether the entry's host pattern covers name, which
// must be canonical (CanonicalName).
func (e Entry) MatchesName(name string) bool {
	if e.Wildcard() {
		suffix := e.Host[1:] // ".name"
		return len(name) > len(suffix) && strings.HasSuffix(name, suffix)
	}
	return e.Host == name
}

func (e Entry) hasPort(port int) bool {
	for _, p := range e.EffectivePorts() {
		if p == port {
			return true
		}
	}
	return false
}

// Policy is one shed's resolved policy.
type Policy struct {
	Version int    `json:"version"`
	Mode    string `json:"mode"`
	// Audit allows a name outside the rules and records it as would_deny.
	// The gate's address guard still applies.
	Audit bool `json:"audit"`
	// Sets names the rule sets the allow list came from, in the shed's
	// order; each entry's Sets index it.
	Sets  []string `json:"sets,omitempty"`
	Allow []Entry  `json:"allow"`
	// Credentials are the gate credentials bound to the shed (names,
	// placeholders and rules; never a value).
	Credentials []Credential `json:"credentials,omitempty"`
}

var (
	policyKeys = []string{"version", "mode", "audit", "sets", "allow", "credentials"}
)

// Parse decodes and validates a resolved policy. It refuses the whole
// policy for an unknown member (member names are matched exactly, not
// case-folded), an empty or null "paths" or "methods", a version other than 2,
// a mode other than "gated", or any entry or credential that Validate
// refuses. An absent or null "allow" is an empty list: a gated shed that
// reaches nothing. An absent "credentials" is none; a null one is refused.
func Parse(data []byte) (*Policy, error) {
	// Exact names, each once (a repeated credentials member is refused,
	// never read as its last copy); the errors quote no unknown name.
	top, err := strictjson.Members(data, policyKeys...)
	if err != nil {
		return nil, fmt.Errorf("policy: %w", err)
	}
	var p Policy
	raw, ok := top["version"]
	if !ok {
		return nil, errors.New("policy: no version")
	}
	if err := strictUnmarshal(raw, &p.Version); err != nil {
		return nil, fmt.Errorf("policy: version: %w", err)
	}
	if raw, ok := top["mode"]; ok {
		if err := strictUnmarshal(raw, &p.Mode); err != nil {
			return nil, fmt.Errorf("policy: mode: %w", err)
		}
	}
	if raw, ok := top["audit"]; ok {
		if err := strictUnmarshal(raw, &p.Audit); err != nil {
			return nil, fmt.Errorf("policy: audit: %w", err)
		}
	}
	if raw, ok := top["sets"]; ok {
		if err := strictUnmarshal(raw, &p.Sets); err != nil {
			return nil, fmt.Errorf("policy: sets: %w", err)
		}
	}
	if raw, ok := top["allow"]; ok {
		var entries []json.RawMessage
		if err := strictUnmarshal(raw, &entries); err != nil {
			return nil, fmt.Errorf("policy: allow: %w", err)
		}
		if len(entries) > MaxEntries {
			return nil, fmt.Errorf("policy: %d entries, more than %d", len(entries), MaxEntries)
		}
		for i, er := range entries {
			e, err := parseEntry(er)
			if err != nil {
				return nil, fmt.Errorf("policy: allow[%d]: %w", i, err)
			}
			p.Allow = append(p.Allow, e)
		}
	}
	if raw, ok := top["credentials"]; ok {
		creds, err := parseCredentials(raw)
		if err != nil {
			return nil, err
		}
		p.Credentials = creds
	}
	if err := p.Validate(); err != nil {
		return nil, err
	}
	return &p, nil
}

func parseEntry(raw json.RawMessage) (Entry, error) {
	m, err := strictjson.Members(raw, "host", "ports", "paths", "methods", "sets")
	if err != nil {
		return Entry{}, err
	}
	var e Entry
	hr, ok := m["host"]
	if !ok {
		return Entry{}, errors.New("no host")
	}
	if err := strictUnmarshal(hr, &e.Host); err != nil {
		return Entry{}, fmt.Errorf("host: %w", err)
	}
	if pr, ok := m["ports"]; ok && !bytes.Equal(bytes.TrimSpace(pr), []byte("null")) {
		if err := strictUnmarshal(pr, &e.Ports); err != nil {
			return Entry{}, fmt.Errorf("ports: %w", err)
		}
		if len(e.Ports) == 0 {
			return Entry{}, errors.New("ports is empty: omit it for 80 and 443")
		}
	}
	for _, f := range []struct {
		k   string
		dst *[]string
	}{{"paths", &e.Paths}, {"methods", &e.Methods}} {
		r, ok := m[f.k]
		if !ok {
			continue
		}
		if bytes.Equal(bytes.TrimSpace(r), []byte("null")) {
			return Entry{}, fmt.Errorf("%s is null: omit it to allow every one", f.k)
		}
		if err := strictUnmarshal(r, f.dst); err != nil {
			return Entry{}, fmt.Errorf("%s is not a list of strings", f.k)
		}
		if len(*f.dst) == 0 {
			return Entry{}, fmt.Errorf("%s is empty: omit it to allow every one", f.k)
		}
	}
	// Sets is required (Validate refuses an entry with none); a null is none.
	// Each element must be an integer: decoded into []int, a null element
	// would read as 0 (set 0), so it is decoded through pointers.
	if sr, ok := m["sets"]; ok {
		var sets []*int
		if err := strictUnmarshal(sr, &sets); err != nil {
			return Entry{}, errors.New("sets is not a list of indices")
		}
		for i, s := range sets {
			if s == nil || *s < 0 {
				return Entry{}, fmt.Errorf("sets[%d] is not an index", i)
			}
			e.Sets = append(e.Sets, *s)
		}
	}
	// An entry with paths or methods omits ports or gives [443]: a null
	// does not stand for either.
	if pr, ok := m["ports"]; ok && e.HasRequestRules() && bytes.Equal(bytes.TrimSpace(pr), []byte("null")) {
		return Entry{}, errors.New("ports is null: an entry with paths or methods omits ports or gives [443]")
	}
	return e, nil
}

// strictUnmarshal decodes exactly one JSON value.
func strictUnmarshal(data []byte, v any) error {
	dec := json.NewDecoder(bytes.NewReader(data))
	if err := dec.Decode(v); err != nil {
		return err
	}
	// The value must be the whole input: anything after it but white space,
	// a stray closing bracket included, is refused.
	if _, err := dec.Token(); !errors.Is(err, io.EOF) {
		return errors.New("trailing data after the value")
	}
	return nil
}

// Validate checks a policy built in code (Parse calls it too).
func (p *Policy) Validate() error {
	if p.Version != Version {
		return fmt.Errorf("policy: version %d, this gate reads %d", p.Version, Version)
	}
	if p.Mode != ModeGated {
		return fmt.Errorf("policy: mode %q, want %q", p.Mode, ModeGated)
	}
	if len(p.Sets) > MaxSets {
		return fmt.Errorf("policy: %d sets, more than %d", len(p.Sets), MaxSets)
	}
	for _, s := range p.Sets {
		if err := ValidateSetName(s); err != nil {
			return fmt.Errorf("policy: %w", err)
		}
	}
	if len(p.Allow) > MaxEntries {
		return fmt.Errorf("policy: %d entries, more than %d", len(p.Allow), MaxEntries)
	}
	for i, e := range p.Allow {
		if err := ValidateEntry(e); err != nil {
			return fmt.Errorf("policy: allow[%d]: %w", i, err)
		}
		if err := validateEntrySets(e.Sets, len(p.Sets)); err != nil {
			return fmt.Errorf("policy: allow[%d]: %w", i, err)
		}
	}
	return validateCredentials(p.Credentials)
}

// validateEntrySets checks an entry's sets: at least one, each an index
// below n (the policy's sets), increasing.
func validateEntrySets(sets []int, n int) error {
	if len(sets) == 0 {
		return errors.New("no sets: every entry names the rule sets that give it")
	}
	for i, s := range sets {
		if s < 0 || s >= n {
			return fmt.Errorf("sets[%d]: %d is not the index of one of the policy's %d sets", i, s, n)
		}
		if i > 0 && s <= sets[i-1] {
			return fmt.Errorf("sets[%d]: not increasing (each index once, in order)", i)
		}
	}
	return nil
}

// ValidateEntry checks one entry: its host pattern, its ports (1 to 65535;
// a wildcard entry only 80 and 443), and its paths and methods (an exact
// host, port 443 only; requests.go).
func ValidateEntry(e Entry) error {
	if err := ValidateHost(e.Host); err != nil {
		return err
	}
	for _, port := range e.Ports {
		if port < 1 || port > 65535 {
			return fmt.Errorf("port %d is outside 1 to 65535", port)
		}
		if e.Wildcard() && port != 80 && port != 443 {
			return fmt.Errorf("%s: a wildcard entry may name only ports 80 and 443, not %d", e.Host, port)
		}
	}
	return validateRequestRules(e)
}

// ValidateSetName checks a rule-set name: [a-z0-9][a-z0-9-]{0,39}.
func ValidateSetName(s string) error {
	if s == "" || len(s) > MaxSetNameLen {
		return fmt.Errorf("rule-set name %q: 1 to %d characters", s, MaxSetNameLen)
	}
	for i := 0; i < len(s); i++ {
		c := s[i]
		ok := c >= 'a' && c <= 'z' || c >= '0' && c <= '9' || c == '-' && i > 0
		if !ok {
			return fmt.Errorf("rule-set name %q: lower-case letters, digits and '-' (not first)", s)
		}
	}
	return nil
}

// ValidateHost checks a rule's host pattern: a lower-case DNS name in its
// ASCII form, or "*.name". No address literal, no bare "*", no "*" anywhere
// but as the whole first label, no trailing dot.
func ValidateHost(h string) error {
	switch h {
	case "":
		return errors.New("empty host")
	case "*":
		return errors.New(`a bare "*" is not a host`)
	}
	base := strings.TrimPrefix(h, "*.")
	if strings.Contains(base, "*") {
		return fmt.Errorf("host %q: '*' is allowed only as the whole first label (\"*.name\")", h)
	}
	if err := validName(base); err != nil {
		return fmt.Errorf("host %q: %w", h, err)
	}
	return nil
}

// CanonicalName checks a name the gate meets on the wire (a TLS server name,
// an HTTP authority, a DNS question) and returns it lower-cased. A trailing
// dot, a non-ASCII character, an address literal or anything else the rule
// grammar refuses is refused.
func CanonicalName(s string) (string, error) {
	for i := 0; i < len(s); i++ {
		if s[i] >= 0x80 {
			return "", errors.New("non-ASCII name (internationalised names travel in their xn-- form)")
		}
	}
	n := strings.ToLower(s)
	if err := validName(n); err != nil {
		return "", err
	}
	return n, nil
}

// validName checks a lower-case DNS name: labels of 1 to 63 characters of
// a-z, 0-9 and '-' (not first or last), 253 characters in all, no trailing
// dot, and a last label that is not numeric (so no IPv4 literal in any of
// its spellings: 1.2.3.4, 0x7f.1, 2130706433).
func validName(n string) error {
	if n == "" {
		return errors.New("empty name")
	}
	if len(n) > MaxNameLen {
		return fmt.Errorf("longer than %d characters", MaxNameLen)
	}
	if strings.HasSuffix(n, ".") {
		return errors.New("trailing dot")
	}
	labels := strings.Split(n, ".")
	for _, l := range labels {
		if l == "" {
			return errors.New("empty label")
		}
		if len(l) > 63 {
			return fmt.Errorf("label %q is longer than 63 characters", l)
		}
		for i := 0; i < len(l); i++ {
			c := l[i]
			switch {
			case c >= 'a' && c <= 'z', c >= '0' && c <= '9':
			case c == '-':
				if i == 0 || i == len(l)-1 {
					return fmt.Errorf("label %q starts or ends with '-'", l)
				}
			case c >= 'A' && c <= 'Z':
				return errors.New("must be lower case")
			case c >= 0x80:
				return errors.New("non-ASCII: write internationalised names in their xn-- form")
			default:
				return fmt.Errorf("character %q is not allowed in a host name", c)
			}
		}
	}
	if numericLabel(labels[len(labels)-1]) {
		return errors.New("an address literal is not a host name")
	}
	return nil
}

func isHexDigit(c byte) bool { return c >= '0' && c <= '9' || c >= 'a' && c <= 'f' }

// numericLabel reports whether a label reads as a number: decimal, or hex
// with a 0x prefix (how URL parsers read IPv4 parts).
func numericLabel(l string) bool {
	if strings.HasPrefix(l, "0x") {
		for i := 2; i < len(l); i++ {
			c := l[i]
			if !isHexDigit(c) {
				return false
			}
		}
		return true
	}
	for i := 0; i < len(l); i++ {
		if l[i] < '0' || l[i] > '9' {
			return false
		}
	}
	return true
}

// SetMask holds indices into a policy's sets, bit i for index i (MaxSets
// fits).
type SetMask uint64

// mask is the SetMask of the entry's sets.
func (e Entry) mask() SetMask {
	var m SetMask
	for _, i := range e.Sets {
		if i >= 0 && i < MaxSets {
			m |= 1 << uint(i)
		}
	}
	return m
}

// setsOf is the union of the sets of the entries that allows accepts.
func (p *Policy) setsOf(allows func(Entry) bool) SetMask {
	var m SetMask
	for _, e := range p.Allow {
		if allows(e) {
			m |= e.mask()
		}
	}
	return m
}

// SetNames returns the names of m's sets in the policy's order, each name
// once (two indices may carry one name).
func (p *Policy) SetNames(m SetMask) []string {
	var out []string
	for i, name := range p.Sets {
		if i < MaxSets && m&(1<<uint(i)) != 0 && !slices.Contains(out, name) {
			out = append(out, name)
		}
	}
	return out
}

func (e Entry) allows(name string, port int) bool { return e.MatchesName(name) && e.hasPort(port) }

func (e Entry) allowsPlain(name string, port int) bool {
	return !e.HasRequestRules() && e.allows(name, port)
}

func (e Entry) portRule(name string, port int) bool {
	return !e.Wildcard() && e.Host == name && !e.HasRequestRules() && slices.Contains(e.Ports, port)
}

// Match returns the first entry that allows name on port. name must be
// canonical (CanonicalName). An entry with paths or methods allows its host
// on 443 only for the requests it names: a terminated request is decided by
// AllowRequest.
func (p *Policy) Match(name string, port int) (Entry, bool) {
	for _, e := range p.Allow {
		if e.allows(name, port) {
			return e, true
		}
	}
	return Entry{}, false
}

// MatchSets is the union of the sets of every entry Match would accept: the
// sets that allow name on port (0: none does).
func (p *Policy) MatchSets(name string, port int) SetMask {
	return p.setsOf(func(e Entry) bool { return e.allows(name, port) })
}

// MatchPlain is Match among the entries without paths or methods: what
// may carry plaintext (an entry with request rules admits only TLS on 443,
// where each request is checked).
func (p *Policy) MatchPlain(name string, port int) (Entry, bool) {
	for _, e := range p.Allow {
		if e.allowsPlain(name, port) {
			return e, true
		}
	}
	return Entry{}, false
}

// MatchPlainSets is MatchSets among the entries MatchPlain reads.
func (p *Policy) MatchPlainSets(name string, port int) SetMask {
	return p.setsOf(func(e Entry) bool { return e.allowsPlain(name, port) })
}

// NameAllowed reports whether any entry covers name, on any port: the
// resolver answers only these names (outside audit).
func (p *Policy) NameAllowed(name string) bool {
	return slices.ContainsFunc(p.Allow, func(e Entry) bool { return e.MatchesName(name) })
}

// NameAllowedSets is the union of the sets of every entry that covers name.
func (p *Policy) NameAllowedSets(name string) SetMask {
	return p.setsOf(func(e Entry) bool { return e.MatchesName(name) })
}

// PortRule reports whether an exact-host entry for name, without paths or
// methods, lists port explicitly: what the gate's listener for ports other
// than 80 and 443 requires.
func (p *Policy) PortRule(name string, port int) bool {
	return slices.ContainsFunc(p.Allow, func(e Entry) bool { return e.portRule(name, port) })
}

// PortRuleSets is the union of the sets of every entry PortRule accepts.
func (p *Policy) PortRuleSets(name string, port int) SetMask {
	return p.setsOf(func(e Entry) bool { return e.portRule(name, port) })
}

// RemembersName reports whether the resolver must remember the addresses it
// answers for name: an exact-host entry for it names a port other than 80
// and 443.
func (p *Policy) RemembersName(name string) bool {
	for _, e := range p.Allow {
		if e.Wildcard() || e.Host != name {
			continue
		}
		for _, q := range e.Ports {
			if q != 80 && q != 443 {
				return true
			}
		}
	}
	return false
}
