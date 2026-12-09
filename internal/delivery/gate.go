package delivery

import (
	"crypto/rand"
	"encoding/base32"
	"encoding/base64"
	"encoding/hex"
	"strings"

	"github.com/charliek/shed/internal/gate/policy"
	"github.com/charliek/shed/internal/gatecred"
)

// The answer's gate member (contract v3, plan 045 G2, G3, P5): credentials
// whose values the gate holds and swaps in on the way out, while the shed
// holds a placeholder. The server judges the member, gives each credential
// its placeholder, replaces each value with it in every item's decoded
// content and env value, and refuses an answer that still carries a value
// anywhere else. A value is never logged, stored or put in an error: a
// refusal names a rule and a place.

// The gate member's limits (the gate's own, internal/gate/policy).
const (
	// MaxGateCredentials is the most credentials one answer's gate holds.
	MaxGateCredentials = policy.MaxCredentials
	// MaxGateRules is the most rules one gate credential holds.
	MaxGateRules = policy.MaxCredentialRules
	// MinGateValueBytes and MaxGateValueBytes bound a gate value.
	MinGateValueBytes = 16
	MaxGateValueBytes = 1024
	// MaxGateHeaderBytes bounds a rule's header name.
	MaxGateHeaderBytes = policy.MaxHeaderNameLen
	// MaxGateUsernameBytes bounds a basic rule's username.
	MaxGateUsernameBytes = policy.MaxUsernameLen
)

// GateCredential is one credential of a version 3 answer's gate member: its
// name, its value (memory only; printed redacted), the placeholder the
// server gave it, and its rules.
type GateCredential struct {
	Name        string
	Value       gatecred.Secret
	Placeholder string
	Rules       []policy.CredentialRule
}

var (
	gateMembers       = []string{"name", "value", "rules"}
	gateKinds         = map[string]nodeKind{"name": kindString, "value": kindString, "rules": kindArray}
	gateRuleMembers   = []string{"host", "header", "scheme", "username"}
	gateRuleRequired  = []string{"host", "header", "scheme"}
	gateRuleKinds     = map[string]nodeKind{"host": kindString, "header": kindString, "scheme": kindString, "username": kindString}
	gateAnswerMembers = append(append([]string{}, answerMembers...), "gate")
)

// parseGate applies the gate rules to the gate member's credentials, in the
// contract's order: each credential (its members, name, value, rules), each
// of its rules, then the rules across credentials.
func parseGate(nodes []*node) ([]GateCredential, *Refusal) {
	out := make([]GateCredential, 0, len(nodes))
	for i, n := range nodes {
		c, r := parseGateCredential(n, index("gate", i))
		if r != nil {
			return nil, r
		}
		out = append(out, c)
	}
	if r := checkGateAcross(out); r != nil {
		return nil, r
	}
	return out, nil
}

func parseGateCredential(n *node, where string) (GateCredential, *Refusal) {
	var c GateCredential
	if n.kind != kindObject {
		return c, refuse(RuleWrongType, where)
	}
	if r := checkMembers(n, where, gateMembers, gateMembers); r != nil {
		return c, r
	}
	if r := checkTypes(n, where, gateMembers, gateKinds); r != nil {
		return c, r
	}
	c.Name = n.get("name").text
	if !validGateName(c.Name) {
		return c, refuse(RuleGateBadName, join(where, "name"))
	}
	value := n.get("value").text
	if !ValidGateValue(value) {
		return c, refuse(RuleGateValueInvalid, join(where, "value"))
	}
	c.Value = gatecred.Secret(value)
	rules := n.get("rules").elems
	switch {
	case len(rules) == 0:
		return c, refuse(RuleGateNoRules, join(where, "rules"))
	case len(rules) > MaxGateRules:
		return c, refuse(RuleGateTooManyRules, join(where, "rules"))
	}
	c.Rules = make([]policy.CredentialRule, 0, len(rules))
	for j, rn := range rules {
		rule, r := parseGateRule(rn, index(join(where, "rules"), j))
		if r != nil {
			return c, r
		}
		c.Rules = append(c.Rules, rule)
	}
	return c, nil
}

func parseGateRule(n *node, where string) (policy.CredentialRule, *Refusal) {
	var rule policy.CredentialRule
	if n.kind != kindObject {
		return rule, refuse(RuleWrongType, where)
	}
	if r := checkMembers(n, where, gateRuleMembers, gateRuleRequired); r != nil {
		return rule, r
	}
	if r := checkTypes(n, where, gateRuleMembers, gateRuleKinds); r != nil {
		return rule, r
	}
	rule.Host, rule.Header, rule.Scheme = n.get("host").text, n.get("header").text, n.get("scheme").text
	if strings.Contains(rule.Host, "*") || policy.ValidateHost(rule.Host) != nil {
		return rule, refuse(RuleGateBadHost, join(where, "host"))
	}
	if !validGateHeader(rule.Header) {
		return rule, refuse(RuleGateBadHeader, join(where, "header"))
	}
	if refusedGateHeader(rule.Header) {
		return rule, refuse(RuleGateRefusedHeader, join(where, "header"))
	}
	switch rule.Scheme {
	case policy.SchemeBearer, policy.SchemeBasic, policy.SchemeRaw:
	default:
		return rule, refuse(RuleGateBadScheme, join(where, "scheme"))
	}
	if u := n.get("username"); u != nil {
		rule.Username = u.text
		if rule.Scheme != policy.SchemeBasic || !validGateUsername(rule.Username) {
			return rule, refuse(RuleGateBadUsername, join(where, "username"))
		}
	}
	return rule, nil
}

// checkGateAcross applies the rules that compare credentials, in order: a
// name given twice, a value given twice, a value inside another.
func checkGateAcross(creds []GateCredential) *Refusal {
	for j := range creds {
		for i := 0; i < j; i++ {
			if creds[i].Name == creds[j].Name {
				return refuse(RuleGateDuplicateName, join(index("gate", j), "name"))
			}
		}
	}
	for j := range creds {
		for i := 0; i < j; i++ {
			if creds[i].Value == creds[j].Value {
				return refuse(RuleGateDuplicateValue, join(index("gate", j), "value"))
			}
		}
	}
	for j := range creds {
		for i := 0; i < j; i++ {
			a, b := string(creds[i].Value), string(creds[j].Value)
			if strings.Contains(a, b) || strings.Contains(b, a) {
				return refuse(RuleGateNestedValue, join(index("gate", j), "value"))
			}
		}
	}
	return nil
}

// validGateName reports whether s matches [a-z0-9][a-z0-9._-]{0,63}.
func validGateName(s string) bool {
	if s == "" || len(s) > 64 {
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

// ValidGateValue reports whether v may be a gate value (plan 045 P5a):
// 16 to 1,024 bytes of A-Z, a-z, 0-9 and . _ ~ + / = -, and no
// "shedgate_" in it (so no value can pass for a placeholder or part of
// one).
func ValidGateValue(v string) bool {
	if len(v) < MinGateValueBytes || len(v) > MaxGateValueBytes || strings.Contains(v, policy.PlaceholderPrefix) {
		return false
	}
	for i := 0; i < len(v); i++ {
		c := v[i]
		switch {
		case c >= 'A' && c <= 'Z', c >= 'a' && c <= 'z', c >= '0' && c <= '9':
		case strings.IndexByte("._~+/=-", c) >= 0:
		default:
			return false
		}
	}
	return true
}

// validGateHeader reports whether h is 1 to 128 token characters.
func validGateHeader(h string) bool {
	if h == "" || len(h) > MaxGateHeaderBytes {
		return false
	}
	for i := 0; i < len(h); i++ {
		c := h[i]
		switch {
		case c >= 'a' && c <= 'z', c >= 'A' && c <= 'Z', c >= '0' && c <= '9':
		case strings.IndexByte("!#$%&'*+-.^_`|~", c) >= 0:
		default:
			return false
		}
	}
	return true
}

// refusedGateHeader reports whether a credential may not set h: a
// hop-by-hop or framing header, in any case.
func refusedGateHeader(h string) bool {
	switch l := strings.ToLower(h); l {
	case "host", "content-length", "transfer-encoding", "connection", "upgrade", "te", "trailer", "keep-alive":
		return true
	default:
		return strings.HasPrefix(l, "proxy-")
	}
}

// validGateUsername reports whether u is 1 to 255 bytes of printable ASCII
// with no ':'.
func validGateUsername(u string) bool {
	if u == "" || len(u) > MaxGateUsernameBytes {
		return false
	}
	for i := 0; i < len(u); i++ {
		if c := u[i]; c < 0x20 || c > 0x7e || c == ':' {
			return false
		}
	}
	return true
}

// NewPlaceholder is a fresh placeholder: "shedgate_" and 32 characters of
// a-z and 2-7 from crypto/rand.
func NewPlaceholder() string {
	var b [20]byte
	if _, err := rand.Read(b[:]); err != nil {
		panic("delivery: no randomness for a placeholder: " + err.Error())
	}
	return policy.PlaceholderPrefix + strings.ToLower(base32.StdEncoding.EncodeToString(b[:]))
}

// assignPlaceholders gives each credential its name's placeholder from
// known (the shed's metadata), or a fresh one for a name it does not have.
func assignPlaceholders(creds []GateCredential, known map[string]string) {
	used := map[string]bool{}
	for _, c := range creds {
		if p, ok := known[c.Name]; ok && policy.ValidPlaceholder(p) {
			used[p] = true
		}
	}
	for i := range creds {
		if p, ok := known[creds[i].Name]; ok && policy.ValidPlaceholder(p) {
			creds[i].Placeholder = p
			continue
		}
		p := NewPlaceholder()
		for used[p] {
			p = NewPlaceholder()
		}
		used[p] = true
		creds[i].Placeholder = p
	}
}

// substitute replaces every gate value in the items' decoded contents and
// env values with its credential's placeholder (plan 045 G3), each text in
// one pass (substituteText), then applies the size rules again, item by
// item (file_too_large for a file, value_too_long for an env item), then
// total_too_large and env_too_large: a placeholder is longer than the
// shortest value. It returns each item's text as the leftover rule reads
// it.
func substitute(a *Answer) ([]substituted, *Refusal) {
	forms := make([][]string, len(a.Gate))
	for i, c := range a.Gate {
		forms[i] = formsOf(string(c.Value))
	}
	scans := make([]substituted, len(a.Items))
	for i := range a.Items {
		it := &a.Items[i]
		switch it.Kind {
		case KindFile:
			st := substituteText(string(it.Content), a.Gate, forms, true)
			if st.out != string(it.Content) {
				it.Content = []byte(st.out)
			}
			scans[i] = st
		case KindEnv:
			st := substituteText(it.Value, a.Gate, forms, false)
			it.Value = st.out
			scans[i] = st
		}
	}
	for i, it := range a.Items {
		switch {
		case it.Kind == KindFile && len(it.Content) > MaxFileBytes:
			return nil, refuse(RuleFileTooLarge, join(index("items", i), "content"))
		case it.Kind == KindEnv && len(it.Value) > MaxValueBytes:
			return nil, refuse(RuleValueTooLong, join(index("items", i), "value"))
		}
	}
	total := 0
	for _, it := range a.Items {
		total += len(it.Content)
	}
	if total > MaxTotalFileBytes {
		return nil, refuse(RuleTotalTooLarge, "items")
	}
	if EnvFileSize(a.Items) > MaxEnvFileBytes {
		return nil, refuse(RuleEnvTooLarge, "items")
	}
	return scans, nil
}

// leftover finds a gate value still in the answer after substitution
// (plan 045 P5d, P18c, P-H, P-I), and refuses it under gate_value_in_item
// at the first place that holds one, naming the place, never the value.
// The places, in order: the answer's id; then the items and the problems
// in the order the document gives them (items before problems or after),
// each item's and each problem's members in the order the document gives
// them (a file's content in two representations: the decoded bytes after
// substitution, and the content as the answer carried it, the padded
// standard base64 of the bytes before it, with each 4-character group that
// encodes a byte of a replaced occurrence read as one separator byte);
// then, after everything else, each gate credential's name and
// each of its rules' host, header, scheme and username, credential by
// credential (P-I: they are stored in the shed's metadata). root is the
// answer's parsed document; scans are the items' substituted texts as the
// rule reads them (substitute): each inserted placeholder its fixed part
// as written and then one separator byte, and a text whose substitution
// broke an occurrence refused at its place.
func leftover(a *Answer, root *node, scans []substituted) *Refusal {
	if len(a.Gate) == 0 {
		return nil
	}
	values := make([]string, 0, len(a.Gate))
	for _, c := range a.Gate {
		values = append(values, string(c.Value))
	}
	sc := NewGateScanner(values)
	if sc.Holds(a.ID) {
		return refuse(RuleGateValueInItem, "id")
	}
	for _, top := range root.members {
		switch top.name {
		case "items":
			for i, n := range top.val.elems {
				if where := leftoverItem(sc, scans[i], n); where != "" {
					return refuse(RuleGateValueInItem, join(index("items", i), where))
				}
			}
		case "problems":
			for j, n := range top.val.elems {
				for _, m := range n.members {
					if sc.Holds(m.val.text) {
						return refuse(RuleGateValueInItem, join(index("problems", j), m.name))
					}
				}
			}
		}
	}
	for i, c := range a.Gate {
		where := index("gate", i)
		if sc.Holds(c.Name) {
			return refuse(RuleGateValueInItem, join(where, "name"))
		}
		for j, rule := range c.Rules {
			rw := index(join(where, "rules"), j)
			for _, f := range []struct{ name, text string }{
				{"host", rule.Host}, {"header", rule.Header}, {"scheme", rule.Scheme}, {"username", rule.Username},
			} {
				if sc.Holds(f.text) {
					return refuse(RuleGateValueInItem, join(rw, f.name))
				}
			}
		}
	}
	return nil
}

// leftoverItem is the first member of item n that holds a gate value, in
// the document's order, or "". st is the item's substituted text (its
// content's decoded bytes, or its env value) as the rule reads it.
func leftoverItem(sc *GateScanner, st substituted, n *node) string {
	for _, m := range n.members {
		switch m.name {
		case "content":
			if st.broken || sc.Holds(st.scan) || sc.Holds(st.sent) {
				return m.name
			}
		case "value":
			if st.broken || sc.Holds(st.scan) {
				return m.name
			}
		default:
			if sc.Holds(m.val.text) {
				return m.name
			}
		}
	}
	return ""
}

// GateScanner finds gate values in text the way the leftover rule does
// (contract v3, "Substitution and the leftover rule"): a value is in a
// text when any of its forms occurs in any view of the text. The views:
// the text as it is; with every %XX escape (either case) undone once, an
// invalid one kept; with every JSON \uXXXX escape (a surrogate pair as one
// character, an unpaired half kept as written) and \/ undone once, every
// other backslash kept. The forms: the value; the standard and the
// URL-safe base64, unpadded, of its whole 3-byte groups starting at its
// byte 0, 1 or 2 (the value at each of the three alignments in a longer
// encoding, with every group that holds a byte outside it left out); its
// hex in lower case and in upper case. It is a guard against the
// encodings a source would use by mistake, not a proof. The reference
// source filters a version 2 answer with it too.
type GateScanner struct {
	forms [][]string
}

// NewGateScanner returns the scanner for values (an empty value is left
// out).
func NewGateScanner(values []string) *GateScanner {
	sc := &GateScanner{}
	for _, v := range values {
		if v != "" {
			sc.forms = append(sc.forms, formsOf(v))
		}
	}
	return sc
}

// formsOf is v's forms, each once.
func formsOf(v string) []string {
	out := []string{v}
	add := func(f string) {
		if f != "" && !containsT(out, f) {
			out = append(out, f)
		}
	}
	for a := 0; a < 3 && a < len(v); a++ {
		whole := v[a : a+(len(v)-a)/3*3]
		add(base64.RawStdEncoding.EncodeToString([]byte(whole)))
		add(base64.RawURLEncoding.EncodeToString([]byte(whole)))
	}
	h := hex.EncodeToString([]byte(v))
	add(h)
	add(strings.ToUpper(h))
	return out
}

// Holds reports whether text holds one of the scanner's values in one of
// its forms, in one of its views.
func (sc *GateScanner) Holds(text string) bool {
	if sc == nil || len(sc.forms) == 0 || text == "" {
		return false
	}
	for _, view := range viewsOf(text, false) {
		for _, forms := range sc.forms {
			for _, f := range forms {
				if strings.Contains(view.text, f) {
					return true
				}
			}
		}
	}
	return false
}

// unicodeEscape reads a \uXXXX escape at s[i:], if there is one.
func unicodeEscape(s string, i int) (rune, bool) {
	if i+6 > len(s) || s[i] != '\\' || s[i+1] != 'u' {
		return 0, false
	}
	var r rune
	for _, c := range []byte(s[i+2 : i+6]) {
		d, ok := hexDigit(c)
		if !ok {
			return 0, false
		}
		r = r<<4 | rune(d)
	}
	return r, true
}

func hexDigit(c byte) (byte, bool) {
	switch {
	case c >= '0' && c <= '9':
		return c - '0', true
	case c >= 'a' && c <= 'f':
		return c - 'a' + 10, true
	case c >= 'A' && c <= 'F':
		return c - 'A' + 10, true
	}
	return 0, false
}

// GateMetas is creds' metadata: name, placeholder and rules, never a
// value.
func GateMetas(creds []GateCredential) []gatecred.Meta {
	out := make([]gatecred.Meta, 0, len(creds))
	for _, c := range creds {
		out = append(out, gatecred.Meta{Name: c.Name, Placeholder: c.Placeholder, Rules: append([]policy.CredentialRule(nil), c.Rules...)})
	}
	return out
}
