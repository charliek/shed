// Package netrules is the network rules an organization publishes through
// its account service: the directory answer's rules member (the directory
// contract, "Rules, version 1"), read strictly into its typed form.
//
// This file holds the member's types, its strict decoder and its refusal
// codes (the contract's code table, which the rules corpus under
// tests/directory-contract/v1/fixtures/rules/ holds both sides to). The
// validation of an entry is the config's own (config.ValidateRuleEntry), so
// a published rule set is held to exactly the rules of network.rule_sets.
package netrules

import (
	"bytes"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"slices"

	"github.com/charliek/shed/internal/config"
	"github.com/charliek/shed/internal/gate/policy"
)

// StatedVersion is the rules version a server enforces: what a server
// linked to an account service states in X-Shed-Rules-Version on every
// pull (cmd/shed-server's newDirectoryUsers), now that create, start,
// assign, the launch recheck and the re-push enforce every member of
// version 1 (plan 047 A1).
const StatedVersion = 1

// Limits of a member of version 1.
const (
	// MaxRevision is the largest revision: 2^53-1, the largest integer
	// every JSON reader holds exactly.
	MaxRevision = 1<<53 - 1
	// MaxRuleSets bounds rule_sets.
	MaxRuleSets = config.MaxRuleSets
	// MaxSetEntries bounds one rule set's allow.
	MaxSetEntries = config.MaxRuleSetEntries
	// MaxDefaultEntries bounds the distinct entries default_rule_sets
	// resolves to (as config.ResolvedRuleEntryKey counts them).
	MaxDefaultEntries = config.MaxResolvedRuleEntries
)

// Code is why a member was refused: the contract's code table.
type Code string

// The refusal codes, in the contract's order.
const (
	CodeJSON            Code = "json"
	CodeMember          Code = "member"
	CodeVersion         Code = "version"
	CodeRevision        Code = "revision"
	CodeSetName         Code = "set_name"
	CodeSetCount        Code = "set_count"
	CodeEntryCount      Code = "entry_count"
	CodeEntry           Code = "entry"
	CodeMode            Code = "mode"
	CodeDefaultMode     Code = "default_mode"
	CodeDefaultRuleSets Code = "default_rule_sets"
)

// Codes are every refusal code, in the contract's order.
var Codes = []Code{
	CodeJSON, CodeMember, CodeVersion, CodeRevision, CodeSetName, CodeSetCount,
	CodeEntryCount, CodeEntry, CodeMode, CodeDefaultMode, CodeDefaultRuleSets,
}

// ErrRefused is matched (errors.Is) by every Refusal.
var ErrRefused = errors.New("the rules member is refused")

// Refusal is a member refused whole: a failed refresh, never a partial one.
type Refusal struct {
	Code Code
	// Detail says where and which rule, by position only (rule_sets[2],
	// allow[12].paths[1]) and fixed text: it never holds a value of the
	// member (a host, a path, a method, a set's name, a member's name the
	// contract does not give), so nothing the service sent (a credential
	// it echoed, a control character) reaches a log or a status through it.
	Detail string
}

// Reason is the refusal as a failed pull names it: rules_refused:<code>.
func (r *Refusal) Reason() string { return "rules_refused:" + string(r.Code) }

func (r *Refusal) Error() string { return r.Reason() + ": " + r.Detail }

// Is makes every Refusal match ErrRefused.
func (r *Refusal) Is(target error) bool { return target == ErrRefused }

// refuse is a Refusal. Its arguments are positions, counts, limits and
// this package's fixed strings, never a value of the member.
func refuse(code Code, format string, args ...any) *Refusal {
	return &Refusal{Code: code, Detail: fmt.Sprintf(format, args...)}
}

// Member is a rules member of version 1, accepted. Its typed fields are in
// the contract's normal form (an empty default_rule_sets, paths or methods
// is nil; published_rule_sets_only false is the zero value); Raw is the
// member as it was received, and Digest its SHA-256: the change identity.
type Member struct {
	Version  int
	Revision uint64
	RuleSets map[string]RuleSet
	People   People
	Raw      []byte
	Digest   [32]byte
}

// RuleSet is one published rule set: the hosts it allows. An empty Allow
// allows nothing.
type RuleSet struct {
	Allow []policy.Entry `json:"allow"`
}

// People is the settings for the persons the list gives this server.
// Every member is optional; its JSON is its normal form.
type People struct {
	// Modes are the network modes a person may choose; nil: any the server
	// enforces.
	Modes []string `json:"modes,omitempty"`
	// DefaultMode is the mode of a person who names none; "": the server's
	// own default.
	DefaultMode string `json:"default_mode,omitempty"`
	// DefaultRuleSets are the rule sets of a person who names none, in a
	// mode that takes rule sets; nil: none from the organization.
	DefaultRuleSets []string `json:"default_rule_sets,omitempty"`
	// PublishedRuleSetsOnly: a person may name only rule sets of this
	// member.
	PublishedRuleSetsOnly bool `json:"published_rule_sets_only,omitempty"`
}

// NormalForm is the member's content as JSON in normal form, keys sorted:
// {"people", "revision", "rule_sets", "version"}, with no HTML escaping (a
// path or method may hold '&').
func (m *Member) NormalForm() ([]byte, error) {
	var b bytes.Buffer
	enc := json.NewEncoder(&b)
	enc.SetEscapeHTML(false)
	if err := enc.Encode(map[string]any{
		"version":   m.Version,
		"revision":  m.Revision,
		"rule_sets": m.RuleSets,
		"people":    m.People,
	}); err != nil {
		return nil, err
	}
	return bytes.TrimSuffix(b.Bytes(), []byte("\n")), nil
}

// DecodeMember reads raw, the value of a directory answer's rules member
// (its exact bytes, which have passed the answer's JSON checks), as a
// client that states stated reads it ("The version-1 boundary"):
//
//   - stated 0: the member is ignored whole, whatever it holds;
//   - an object whose version, named once, is exactly 0: nothing
//     published, the rest ignored;
//   - version from 1 to stated (and to StatedVersion): read strictly;
//   - anything else: a *Refusal with its code.
//
// It returns nil and no error when nothing is published.
func DecodeMember(raw []byte, stated int) (*Member, error) {
	if stated <= 0 {
		return nil, nil
	}
	root, err := parseValue(raw)
	if err != nil {
		return nil, refuse(CodeJSON, "rules is not JSON")
	}
	if root.kind != kindObject {
		return nil, refuse(CodeJSON, "rules is not an object")
	}
	// The boundary: version, read by name.
	switch n := root.count("version"); {
	case n == 0:
		return nil, refuse(CodeVersion, "rules has no version")
	case n > 1:
		return nil, refuse(CodeJSON, "rules names version twice")
	}
	v := root.get("version")
	if v.kind == kindNull {
		return nil, refuse(CodeJSON, "rules.version is null")
	}
	version, ok := v.exactInt()
	switch {
	case !ok:
		return nil, refuse(CodeVersion, "rules.version is not an exact integer")
	case version == 0:
		return nil, nil
	case version > uint64(stated):
		return nil, refuse(CodeVersion, "rules.version is above the version this server states (%d)", stated)
	case version > StatedVersion:
		return nil, refuse(CodeVersion, "rules.version is above the highest version this server reads (%d)", StatedVersion)
	}

	// Read strictly: json before every other code.
	if err := root.checkJSON("rules"); err != nil {
		return nil, err
	}
	m, err := readMember(root)
	if err != nil {
		return nil, err
	}
	m.Version = int(version)
	m.Raw = slices.Clone(raw)
	m.Digest = sha256.Sum256(raw)
	return m, nil
}

// memberNames, setNames, peopleNames and entryNames are the members of each
// object of a member of version 1.
var (
	memberNames = []string{"version", "revision", "rule_sets", "people"}
	setMembers  = []string{"allow"}
	peopleNames = []string{"modes", "default_mode", "default_rule_sets", "published_rule_sets_only"}
	entryNames  = []string{"host", "ports", "paths", "methods"}
	// knownNames are every name above: the only member names a refusal
	// may print.
	knownNames = slices.Concat(memberNames, setMembers, peopleNames, entryNames)
)

// checkJSON is the json code over the whole member: no object names a
// member twice and no null stands anywhere; rule_sets, each rule set and
// people are objects; each allow is an array of objects; and
// published_rule_sets_only is a boolean. Where a member is missing or
// unknown, the other codes say so.
func (n *node) checkJSON(where string) error {
	if err := n.noNullOrRepeat(where); err != nil {
		return err
	}
	if sets := n.get("rule_sets"); sets != nil {
		if sets.kind != kindObject {
			return refuse(CodeJSON, "rule_sets is not an object")
		}
		for si, s := range sets.members {
			if s.value.kind != kindObject {
				return refuse(CodeJSON, "rule_sets[%d] is not an object", si)
			}
			allow := s.value.get("allow")
			if allow == nil {
				continue
			}
			if allow.kind != kindArray {
				return refuse(CodeJSON, "rule_sets[%d].allow is not an array", si)
			}
			for i, e := range allow.elems {
				if e.kind != kindObject {
					return refuse(CodeJSON, "rule_sets[%d].allow[%d] is not an object", si, i)
				}
			}
		}
	}
	if p := n.get("people"); p != nil {
		if p.kind != kindObject {
			return refuse(CodeJSON, "people is not an object")
		}
		if o := p.get("published_rule_sets_only"); o != nil && o.kind != kindBool {
			return refuse(CodeJSON, "people.published_rule_sets_only is not a boolean")
		}
	}
	return nil
}

// noNullOrRepeat refuses a null anywhere under n, and an object anywhere
// under n that names a member twice. where names n by position: a member
// by its name when it is one the contract gives, otherwise (a rule set, a
// member it does not give) by its index.
func (n *node) noNullOrRepeat(where string) error {
	switch n.kind {
	case kindNull:
		return refuse(CodeJSON, "%s is null", where)
	case kindObject:
		seen := make(map[string]bool, len(n.members))
		for i, m := range n.members {
			if seen[m.name] {
				return refuse(CodeJSON, "%s names a member twice (its member %d)", where, i)
			}
			seen[m.name] = true
			child := fmt.Sprintf("%s{%d}", where, i)
			switch {
			case where == "rules.rule_sets":
				child = fmt.Sprintf("rule_sets[%d]", i)
			case slices.Contains(knownNames, m.name):
				child = where + "." + m.name
			}
			if err := m.value.noNullOrRepeat(child); err != nil {
				return err
			}
		}
	case kindArray:
		for i, e := range n.elems {
			if err := e.noNullOrRepeat(fmt.Sprintf("%s[%d]", where, i)); err != nil {
				return err
			}
		}
	}
	return nil
}

// readMember reads a member that passed checkJSON.
func readMember(root *node) (*Member, error) {
	if err := root.only("rules", memberNames, "revision", "rule_sets", "people"); err != nil {
		return nil, err
	}
	revision, ok := root.get("revision").exactInt()
	if !ok || revision < 1 || revision > MaxRevision {
		return nil, refuse(CodeRevision, "rules.revision is not an exact integer from 1 to %d", uint64(MaxRevision))
	}
	m := &Member{Revision: revision, RuleSets: map[string]RuleSet{}}

	sets := root.get("rule_sets")
	if len(sets.members) > MaxRuleSets {
		return nil, refuse(CodeSetCount, "rule_sets has %d sets, more than %d", len(sets.members), MaxRuleSets)
	}
	for i, s := range sets.members {
		if policy.ValidateSetName(s.name) != nil {
			return nil, refuse(CodeSetName, "rule_sets[%d]: the name is not 1 to %d characters of a-z, 0-9 and '-', not starting with '-'", i, policy.MaxSetNameLen)
		}
	}
	for i, s := range sets.members {
		set, err := readSet(fmt.Sprintf("rule_sets[%d]", i), s.value)
		if err != nil {
			return nil, err
		}
		m.RuleSets[s.name] = set
	}

	people, err := readPeople(root.get("people"), sets)
	if err != nil {
		return nil, err
	}
	m.People = people
	return m, nil
}

// readSet reads one rule set, where names it: exactly {"allow": [...]},
// at most MaxSetEntries entries, each as config.ValidateRuleEntry accepts
// it.
func readSet(where string, v *node) (RuleSet, error) {
	if err := v.only(where, setMembers, "allow"); err != nil {
		return RuleSet{}, err
	}
	allow := v.get("allow")
	if len(allow.elems) > MaxSetEntries {
		return RuleSet{}, refuse(CodeEntryCount, "%s: %d entries, more than %d", where, len(allow.elems), MaxSetEntries)
	}
	out := RuleSet{Allow: make([]policy.Entry, 0, len(allow.elems))}
	for i, e := range allow.elems {
		entry, err := readEntry(fmt.Sprintf("%s.allow[%d]", where, i), e)
		if err != nil {
			return RuleSet{}, err
		}
		out.Allow = append(out.Allow, entry)
	}
	return out, nil
}

// readEntry reads one entry: its members by type, then the config's own
// validation (config.ValidateRuleEntry). An empty paths or methods is
// absent (normal form).
func readEntry(where string, v *node) (policy.Entry, error) {
	if err := v.only(where, entryNames, "host"); err != nil {
		return policy.Entry{}, err
	}
	host, ok := v.get("host").str()
	if !ok {
		return policy.Entry{}, refuse(CodeEntry, "%s: host is not a string", where)
	}
	e := config.RuleEntryConfig{Host: host}
	if p := v.get("ports"); p != nil {
		if p.kind != kindArray {
			return policy.Entry{}, refuse(CodeEntry, "%s: ports is not an array", where)
		}
		e.Ports = make([]int, 0, len(p.elems))
		for i, el := range p.elems {
			port, ok := el.exactInt()
			if !ok || port > 65535 {
				return policy.Entry{}, refuse(CodeEntry, "%s: ports[%d] is not an exact integer from 1 to 65535", where, i)
			}
			e.Ports = append(e.Ports, int(port))
		}
	}
	var err error
	if e.Paths, err = v.strings(where, "paths"); err != nil {
		return policy.Entry{}, err
	}
	if e.Methods, err = v.strings(where, "methods"); err != nil {
		return policy.Entry{}, err
	}
	// The config's verdict; its text (written for server.yaml, quoting the
	// values) is not used: entryFault names the rule broken, by position.
	if config.ValidateRuleEntry("entry", e) != nil {
		return policy.Entry{}, refuse(CodeEntry, "%s: %s", where, entryFault(e))
	}
	return policy.Entry{Host: e.Host, Ports: e.Ports, Paths: e.Paths, Methods: e.Methods}, nil
}

// entryFault names, by position and fixed text, the rule of "Entries" an
// entry the config refuses breaks, in the config's own order
// (config.ValidateRuleEntry): ports empty, then paths and methods, then
// host and ports. It never quotes a value.
func entryFault(e config.RuleEntryConfig) string {
	pe := policy.Entry{Host: e.Host, Ports: e.Ports, Paths: e.Paths, Methods: e.Methods}
	if e.Ports != nil && len(e.Ports) == 0 {
		return "ports is empty"
	}
	if pe.HasRequestRules() {
		switch {
		case pe.Wildcard():
			return "an entry with paths or methods names a *. host"
		case len(e.Ports) > 0 && !slices.Equal(e.Ports, []int{policy.TerminatedPort}):
			return "an entry with paths or methods has ports other than [443]"
		case len(e.Paths) > policy.MaxEntryPaths:
			return fmt.Sprintf("more than %d paths", policy.MaxEntryPaths)
		}
		for i, p := range e.Paths {
			if policy.ValidatePathPattern(p) != nil {
				return fmt.Sprintf("paths[%d] is not a path pattern", i)
			}
			if slices.Index(e.Paths, p) != i {
				return fmt.Sprintf("paths[%d] is given twice", i)
			}
		}
		if len(e.Methods) > policy.MaxEntryMethods {
			return fmt.Sprintf("more than %d methods", policy.MaxEntryMethods)
		}
		for i, m := range e.Methods {
			if policy.ValidateMethod(m) != nil {
				return fmt.Sprintf("methods[%d] is not a method", i)
			}
			if slices.Index(e.Methods, m) != i {
				return fmt.Sprintf("methods[%d] is given twice", i)
			}
		}
	}
	if policy.ValidateHost(e.Host) != nil {
		return "host is not a host name, or *. and a host name"
	}
	for i, port := range e.Ports {
		if port < 1 || port > 65535 {
			return fmt.Sprintf("ports[%d] is not from 1 to 65535", i)
		}
		if pe.Wildcard() && port != 80 && port != 443 {
			return fmt.Sprintf("ports[%d]: a *. host takes only 80 and 443", i)
		}
	}
	return entryFaultUnnamed
}

// entryFaultUnnamed is entryFault's answer when it finds no rule broken:
// it never should (the rules corpus holds every entry fault to a named
// one, TestEntryFaultNamesEveryCorpusFault).
const entryFaultUnnamed = "the entry breaks a rule of Entries"

// strings reads an entry's optional array of strings; empty or absent is
// nil.
func (n *node) strings(where, name string) ([]string, error) {
	v := n.get(name)
	if v == nil {
		return nil, nil
	}
	if v.kind != kindArray {
		return nil, refuse(CodeEntry, "%s: %s is not an array of strings", where, name)
	}
	var out []string
	for _, el := range v.elems {
		s, ok := el.str()
		if !ok {
			return nil, refuse(CodeEntry, "%s: %s is not an array of strings", where, name)
		}
		out = append(out, s)
	}
	return out, nil
}

// readPeople reads people: modes, default_mode, default_rule_sets (names of
// sets, their resolved entries at most MaxDefaultEntries) and
// published_rule_sets_only.
func readPeople(v *node, sets *node) (People, error) {
	var p People
	if err := v.only("people", peopleNames); err != nil {
		return p, err
	}
	if modes := v.get("modes"); modes != nil {
		if modes.kind != kindArray || len(modes.elems) == 0 {
			return p, refuse(CodeMode, "people.modes is not a non-empty array")
		}
		for i, el := range modes.elems {
			s, ok := el.str()
			if !ok || !config.ValidNetworkProfile(s) {
				return p, refuse(CodeMode, "people.modes[%d] is not one of %s", i, config.NetworkProfileChoices())
			}
			if slices.Contains(p.Modes, s) {
				return p, refuse(CodeMode, "people.modes[%d] is given twice", i)
			}
			p.Modes = append(p.Modes, s)
		}
	}
	// default_mode is judged against modes only once modes is valid
	// (above): a fault of modes is refused mode, whatever default_mode
	// holds.
	if dm := v.get("default_mode"); dm != nil {
		s, ok := dm.str()
		switch {
		case !ok || !config.ValidNetworkProfile(s):
			return p, refuse(CodeDefaultMode, "people.default_mode is not one of %s", config.NetworkProfileChoices())
		case p.Modes != nil && !slices.Contains(p.Modes, s):
			return p, refuse(CodeDefaultMode, "people.default_mode is not one of people.modes")
		}
		p.DefaultMode = s
	} else if p.Modes != nil {
		return p, refuse(CodeDefaultMode, "people.default_mode is missing while people.modes is present")
	}
	if d := v.get("default_rule_sets"); d != nil {
		if d.kind != kindArray {
			return p, refuse(CodeDefaultRuleSets, "people.default_rule_sets is not an array of strings")
		}
		seen := map[string]bool{}
		for i, el := range d.elems {
			s, ok := el.str()
			switch {
			case !ok:
				return p, refuse(CodeDefaultRuleSets, "people.default_rule_sets[%d] is not a string", i)
			case seen[s]:
				return p, refuse(CodeDefaultRuleSets, "people.default_rule_sets[%d] is given twice", i)
			case sets.get(s) == nil:
				return p, refuse(CodeDefaultRuleSets, "people.default_rule_sets[%d] names a set rule_sets lacks", i)
			}
			seen[s] = true
			p.DefaultRuleSets = append(p.DefaultRuleSets, s)
		}
		if n := resolvedEntries(sets, p.DefaultRuleSets); n > MaxDefaultEntries {
			return p, refuse(CodeDefaultRuleSets, "people.default_rule_sets resolves to %d entries, more than %d", n, MaxDefaultEntries)
		}
	}
	if o := v.get("published_rule_sets_only"); o != nil {
		p.PublishedRuleSetsOnly = o.b
	}
	return p, nil
}

// resolvedEntries counts the distinct entries of the named sets, each
// entry identified as a resolved policy identifies it
// (config.ResolvedRuleEntryKey). The sets have been read.
func resolvedEntries(sets *node, names []string) int {
	seen := map[string]bool{}
	for _, name := range names {
		for _, e := range sets.get(name).get("allow").elems {
			c := config.RuleEntryConfig{}
			c.Host, _ = e.get("host").str()
			if p := e.get("ports"); p != nil {
				for _, el := range p.elems {
					port, _ := el.exactInt()
					c.Ports = append(c.Ports, int(port))
				}
			}
			c.Paths, _ = e.strings("", "paths")
			c.Methods, _ = e.strings("", "methods")
			seen[config.ResolvedRuleEntryKey(c)] = true
		}
	}
	return len(seen)
}

// only refuses (member) an object holding a member outside names, or
// lacking one of required.
func (n *node) only(where string, names []string, required ...string) error {
	for i, m := range n.members {
		if !slices.Contains(names, m.name) {
			return refuse(CodeMember, "%s: its member %d is not one this version names", where, i)
		}
	}
	for _, r := range required {
		if n.get(r) == nil {
			return refuse(CodeMember, "%s has no %s", where, r)
		}
	}
	return nil
}

// The kinds of JSON value.
type kind int

const (
	kindNull kind = iota
	kindBool
	kindNumber
	kindString
	kindArray
	kindObject
)

// node is one JSON value as written: an object's members in document order
// (a name given twice kept twice), a number's text as it stands.
type node struct {
	kind    kind
	b       bool
	text    string // a string's value, or a number's literal text
	elems   []*node
	members []member
}

type member struct {
	name  string
	value *node
}

// parseValue reads raw as one JSON value with nothing after it.
func parseValue(raw []byte) (*node, error) {
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.UseNumber()
	n, err := parseNode(dec)
	if err != nil {
		return nil, err
	}
	if _, err := dec.Token(); !errors.Is(err, io.EOF) {
		return nil, errors.New("data after the value")
	}
	return n, nil
}

func parseNode(dec *json.Decoder) (*node, error) {
	tok, err := dec.Token()
	if err != nil {
		return nil, err
	}
	switch t := tok.(type) {
	case nil:
		return &node{kind: kindNull}, nil
	case bool:
		return &node{kind: kindBool, b: t}, nil
	case json.Number:
		return &node{kind: kindNumber, text: string(t)}, nil
	case string:
		return &node{kind: kindString, text: t}, nil
	case json.Delim:
		switch t {
		case '[':
			n := &node{kind: kindArray, elems: []*node{}}
			for dec.More() {
				e, err := parseNode(dec)
				if err != nil {
					return nil, err
				}
				n.elems = append(n.elems, e)
			}
			_, err := dec.Token()
			return n, err
		case '{':
			n := &node{kind: kindObject}
			for dec.More() {
				nt, err := dec.Token()
				if err != nil {
					return nil, err
				}
				name, _ := nt.(string)
				v, err := parseNode(dec)
				if err != nil {
					return nil, err
				}
				n.members = append(n.members, member{name: name, value: v})
			}
			_, err := dec.Token()
			return n, err
		}
	}
	return nil, fmt.Errorf("unexpected %v", tok)
}

// count is how many times an object names name.
func (n *node) count(name string) int {
	c := 0
	for _, m := range n.members {
		if m.name == name {
			c++
		}
	}
	return c
}

// get is an object's member name (the first, if named twice), nil when
// absent or when n is no object.
func (n *node) get(name string) *node {
	if n == nil || n.kind != kindObject {
		return nil
	}
	for _, m := range n.members {
		if m.name == name {
			return m.value
		}
	}
	return nil
}

// str is a string's value.
func (n *node) str() (string, bool) {
	if n == nil || n.kind != kindString {
		return "", false
	}
	return n.text, true
}

// exactInt is a number written as an exact non-negative integer: one or
// more digits, no sign, fraction or exponent, at most MaxRevision (a larger
// one is out of every member's range).
func (n *node) exactInt() (uint64, bool) {
	if n == nil || n.kind != kindNumber || n.text == "" || len(n.text) > 16 {
		return 0, false
	}
	var v uint64
	for i := 0; i < len(n.text); i++ {
		c := n.text[i]
		if c < '0' || c > '9' {
			return 0, false
		}
		v = v*10 + uint64(c-'0')
	}
	if v > MaxRevision {
		return 0, false
	}
	return v, true
}
