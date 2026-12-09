package policy

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"slices"
	"strings"

	"github.com/charliek/shed/internal/gate/strictjson"
)

// The credential limits (plan 045 C1).
const (
	// MaxCredentials bounds the credentials one policy binds.
	MaxCredentials = 64
	// MaxCredentialRules bounds one credential's rules.
	MaxCredentialRules = 16
	// MaxCredentialNameLen is the longest credential name.
	MaxCredentialNameLen = 64
	// MaxHeaderNameLen is the longest header name a rule may bind.
	MaxHeaderNameLen = 128
	// MaxUsernameLen is the longest username a basic rule may name.
	MaxUsernameLen = 255
	// PlaceholderPrefix starts every placeholder; 32 lower-case base32
	// characters (a-z, 2-7) follow it.
	PlaceholderPrefix = "shedgate_"
	placeholderBody   = 32
)

// The schemes a credential rule writes the value in (plan 045 G4).
const (
	// SchemeBearer: "Bearer <value>" or "token <value>", the word the guest
	// sent kept.
	SchemeBearer = "bearer"
	// SchemeBasic: Basic with "user:<value>", the guest's user kept unless
	// the rule names one.
	SchemeBasic = "basic"
	// SchemeRaw: the header's whole value.
	SchemeRaw = "raw"
)

// Credential is one gate credential bound to the shed: its name, the
// placeholder the guest holds instead of its value, and where the gate may
// put the value. The value itself is never in a policy.
type Credential struct {
	Name        string           `json:"name"`
	Placeholder string           `json:"placeholder"`
	Rules       []CredentialRule `json:"rules"`
}

// CredentialRule says the credential's value may go to Host, in Header,
// written per Scheme.
type CredentialRule struct {
	// Host is an exact host name (never "*.name").
	Host string `json:"host"`
	// Header is a header name (token grammar); compared canonically.
	Header string `json:"header"`
	// Scheme is SchemeBearer, SchemeBasic or SchemeRaw.
	Scheme string `json:"scheme"`
	// Username replaces the guest's user in a basic header (basic only).
	Username string `json:"username,omitempty"`
}

var (
	credentialKeys = []string{"name", "placeholder", "rules"}
	ruleKeys       = []string{"host", "header", "scheme", "username"}
)

// parseCredentials decodes the credentials member strictly. Its errors name
// a credential by its index (and its name when the name is valid), never
// anything else the member holds.
func parseCredentials(raw json.RawMessage) ([]Credential, error) {
	if bytes.Equal(bytes.TrimSpace(raw), []byte("null")) {
		return nil, errors.New("policy: credentials is null (omit it for none)")
	}
	var items []json.RawMessage
	if err := strictUnmarshal(raw, &items); err != nil {
		return nil, errors.New("policy: credentials is not a list")
	}
	if len(items) > MaxCredentials {
		return nil, fmt.Errorf("policy: %d credentials, more than %d", len(items), MaxCredentials)
	}
	out := make([]Credential, 0, len(items))
	for i, it := range items {
		c, err := parseCredential(it)
		if err != nil {
			return nil, fmt.Errorf("policy: %s: %w", credLabel(i, c.Name), err)
		}
		out = append(out, c)
	}
	return out, nil
}

// credLabel names credential i in an error: its index, and its name when
// the name is a valid one.
func credLabel(i int, name string) string {
	if validCredentialName(name) {
		return fmt.Sprintf("credentials[%d] (%s)", i, name)
	}
	return fmt.Sprintf("credentials[%d]", i)
}

// members reads one object of the credentials member exactly (strictjson).
func members(raw json.RawMessage, allowed []string) (map[string]json.RawMessage, error) {
	return strictjson.Members(raw, allowed...)
}

func stringMember(m map[string]json.RawMessage, k string, required bool) (string, error) {
	raw, ok := m[k]
	if !ok {
		if required {
			return "", fmt.Errorf("no %s", k)
		}
		return "", nil
	}
	s, err := strictjson.String(raw)
	if err != nil {
		return "", fmt.Errorf("%s is not a string", k)
	}
	return s, nil
}

func parseCredential(raw json.RawMessage) (Credential, error) {
	var c Credential
	m, err := members(raw, credentialKeys)
	if err != nil {
		return c, err
	}
	if c.Name, err = stringMember(m, "name", true); err != nil {
		return Credential{}, err
	}
	if c.Placeholder, err = stringMember(m, "placeholder", true); err != nil {
		return c, err
	}
	rr, ok := m["rules"]
	if !ok {
		return c, errors.New("no rules")
	}
	var rules []json.RawMessage
	if err := strictUnmarshal(rr, &rules); err != nil || rules == nil {
		return c, errors.New("rules is not a list")
	}
	if len(rules) > MaxCredentialRules {
		return c, fmt.Errorf("%d rules, more than %d", len(rules), MaxCredentialRules)
	}
	c.Rules = make([]CredentialRule, 0, len(rules))
	for j, r := range rules {
		rm, err := members(r, ruleKeys)
		if err != nil {
			return c, fmt.Errorf("rules[%d]: %w", j, err)
		}
		var rule CredentialRule
		for _, f := range []struct {
			k   string
			dst *string
			req bool
		}{{"host", &rule.Host, true}, {"header", &rule.Header, true}, {"scheme", &rule.Scheme, true}, {"username", &rule.Username, false}} {
			if *f.dst, err = stringMember(rm, f.k, f.req); err != nil {
				return c, fmt.Errorf("rules[%d]: %w", j, err)
			}
		}
		if _, ok := rm["username"]; ok && rule.Username == "" {
			return c, fmt.Errorf("rules[%d]: username is empty (omit it to keep the guest's)", j)
		}
		rule.Scheme = strings.ToLower(rule.Scheme)
		c.Rules = append(c.Rules, rule)
	}
	return c, nil
}

// validateCredentials checks the credentials of a policy. Its errors name a
// credential by its index (and its valid name), never its placeholder, a
// rule's host or header, or a username.
func validateCredentials(creds []Credential) error {
	if len(creds) > MaxCredentials {
		return fmt.Errorf("policy: %d credentials, more than %d", len(creds), MaxCredentials)
	}
	names := make(map[string]bool, len(creds))
	placeholders := make(map[string]bool, len(creds))
	for i, c := range creds {
		label := credLabel(i, c.Name)
		if !validCredentialName(c.Name) {
			return fmt.Errorf("policy: %s: the name is not 1 to %d characters of a-z, 0-9, '.', '_' and '-' (a letter or digit first)", label, MaxCredentialNameLen)
		}
		if names[c.Name] {
			return fmt.Errorf("policy: %s: the name is given twice", label)
		}
		names[c.Name] = true
		if !ValidPlaceholder(c.Placeholder) {
			return fmt.Errorf("policy: %s: the placeholder is not %s and 32 characters of a-z and 2-7", label, PlaceholderPrefix)
		}
		if placeholders[c.Placeholder] {
			return fmt.Errorf("policy: %s: the placeholder is another credential's", label)
		}
		placeholders[c.Placeholder] = true
		if len(c.Rules) > MaxCredentialRules {
			return fmt.Errorf("policy: %s: %d rules, more than %d", label, len(c.Rules), MaxCredentialRules)
		}
		for j, r := range c.Rules {
			if err := validateRule(r); err != nil {
				return fmt.Errorf("policy: %s: rules[%d]: %w", label, j, err)
			}
		}
	}
	return nil
}

func validateRule(r CredentialRule) error {
	if strings.HasPrefix(r.Host, "*") {
		return errors.New("the host must be an exact name, not a wildcard")
	}
	if ValidateHost(r.Host) != nil {
		return errors.New("the host is not a valid host name")
	}
	if !validHeaderName(r.Header) {
		return fmt.Errorf("the header is not a header name of 1 to %d token characters", MaxHeaderNameLen)
	}
	if forbiddenHeader(r.Header) {
		return errors.New("the header is a hop-by-hop or framing header, which a credential may not set")
	}
	scheme := strings.ToLower(r.Scheme)
	switch scheme {
	case SchemeBearer, SchemeRaw, SchemeBasic:
	default:
		return errors.New("the scheme is not bearer, basic or raw")
	}
	if r.Username != "" {
		if scheme != SchemeBasic {
			return errors.New("a username applies to the basic scheme only")
		}
		if len(r.Username) > MaxUsernameLen {
			return fmt.Errorf("the username is longer than %d bytes", MaxUsernameLen)
		}
		for i := 0; i < len(r.Username); i++ {
			if c := r.Username[i]; c < 0x20 || c > 0x7e || c == ':' {
				return errors.New("the username has a character that is not printable ASCII, or a ':'")
			}
		}
	}
	return nil
}

// validCredentialName reports whether s matches [a-z0-9][a-z0-9._-]{0,63}.
func validCredentialName(s string) bool {
	if s == "" || len(s) > MaxCredentialNameLen {
		return false
	}
	for i := 0; i < len(s); i++ {
		c := s[i]
		switch {
		case c >= 'a' && c <= 'z', c >= '0' && c <= '9':
		case (c == '.' || c == '_' || c == '-') && i > 0:
		default:
			return false
		}
	}
	return true
}

// ValidPlaceholder reports whether s is a placeholder: PlaceholderPrefix and
// 32 characters of a-z and 2-7.
func ValidPlaceholder(s string) bool {
	if len(s) != len(PlaceholderPrefix)+placeholderBody || !strings.HasPrefix(s, PlaceholderPrefix) {
		return false
	}
	for i := len(PlaceholderPrefix); i < len(s); i++ {
		if c := s[i]; (c < 'a' || c > 'z') && (c < '2' || c > '7') {
			return false
		}
	}
	return true
}

// isTchar reports whether c is an RFC 9110 token character.
func isTchar(c byte) bool {
	switch {
	case c >= 'a' && c <= 'z', c >= 'A' && c <= 'Z', c >= '0' && c <= '9':
		return true
	}
	return strings.IndexByte("!#$%&'*+-.^_`|~", c) >= 0
}

func validHeaderName(s string) bool {
	if s == "" || len(s) > MaxHeaderNameLen {
		return false
	}
	for i := 0; i < len(s); i++ {
		if !isTchar(s[i]) {
			return false
		}
	}
	return true
}

// forbiddenHeader reports whether a credential may not set header (P7f):
// the hop-by-hop and framing headers, compared case-insensitively (as
// canonical names compare).
func forbiddenHeader(h string) bool {
	l := strings.ToLower(h)
	switch l {
	case "host", "content-length", "transfer-encoding", "connection", "upgrade", "te", "trailer", "keep-alive":
		return true
	}
	return strings.HasPrefix(l, "proxy-")
}

// Terminates reports whether a credential rule, or an entry with paths or
// methods, names host (canonical): the gate terminates TLS to it (when the
// rules allow it on 443).
func (p *Policy) Terminates(host string) bool {
	if p.RequestRulesFor(host) {
		return true
	}
	for _, c := range p.Credentials {
		for _, r := range c.Rules {
			if r.Host == host {
				return true
			}
		}
	}
	return false
}

// Binding is one credential rule for a host: what the gate swaps.
type Binding struct {
	Credential  string
	Placeholder string
	Header      string // as the rule names it
	Scheme      string // lower case
	Username    string
}

// Bindings returns the credential rules for host (canonical), in policy
// order.
func (p *Policy) Bindings(host string) []Binding {
	var out []Binding
	for _, c := range p.Credentials {
		for _, r := range c.Rules {
			if r.Host == host {
				out = append(out, Binding{Credential: c.Name, Placeholder: c.Placeholder, Header: r.Header,
					Scheme: strings.ToLower(r.Scheme), Username: r.Username})
			}
		}
	}
	return out
}

// HasCredential reports whether the policy binds a credential named name.
func (p *Policy) HasCredential(name string) bool {
	for _, c := range p.Credentials {
		if c.Name == name {
			return true
		}
	}
	return false
}

// Credential returns the credential named name (ok false: none).
func (p *Policy) Credential(name string) (Credential, bool) {
	if p == nil {
		return Credential{}, false
	}
	for _, c := range p.Credentials {
		if c.Name == name {
			return c, true
		}
	}
	return Credential{}, false
}

// SameBinding reports whether a and b bind a value alike (plan 045 P2,
// branch review #1): the same placeholder and the same rules as a set (each
// rule's host and header compared canonically, its scheme in any case, its
// username exactly). A value held for a may go on under b only then: a
// credential whose rules or placeholder changed under the same name is a
// new binding, and its old value must not follow it.
func SameBinding(a, b Credential) bool {
	return a.Placeholder == b.Placeholder && SameRules(a.Rules, b.Rules)
}

// SameRules reports whether a and b are the same rules as a set (see
// SameBinding).
func SameRules(a, b []CredentialRule) bool {
	covers := func(x, y []CredentialRule) bool {
		for _, r := range x {
			if !slices.ContainsFunc(y, func(o CredentialRule) bool { return sameRule(r, o) }) {
				return false
			}
		}
		return true
	}
	return covers(a, b) && covers(b, a)
}

func sameRule(a, b CredentialRule) bool {
	return strings.EqualFold(a.Host, b.Host) && strings.EqualFold(a.Header, b.Header) &&
		strings.EqualFold(a.Scheme, b.Scheme) && a.Username == b.Username
}

// HasBinding reports whether the policy still has binding b for host: the
// same credential, placeholder, header (compared canonically), scheme and
// username.
func (p *Policy) HasBinding(host string, b Binding) bool {
	for _, have := range p.Bindings(host) {
		if have.Credential == b.Credential && have.Placeholder == b.Placeholder &&
			strings.EqualFold(have.Header, b.Header) && have.Scheme == b.Scheme && have.Username == b.Username {
			return true
		}
	}
	return false
}

// BindsTo reports whether the credential named name has a rule for host.
func (p *Policy) BindsTo(name, host string) bool {
	for _, c := range p.Credentials {
		if c.Name != name {
			continue
		}
		for _, r := range c.Rules {
			if r.Host == host {
				return true
			}
		}
	}
	return false
}
