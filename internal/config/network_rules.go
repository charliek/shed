package config

import (
	"encoding/json"
	"errors"
	"fmt"
	"net/netip"
	"regexp"
	"runtime"
	"slices"
	"strings"

	"gopkg.in/yaml.v3"

	"github.com/charliek/shed/internal/gate/policy"
)

// Rule sets (plan 043 §3.2): a rule set is a named list of hosts a gated
// shed may reach. A shed stores the names of its sets; the server resolves
// them against its config into the gate's policy when the shed starts.

// Rule-set limits.
const (
	// MaxRuleSets bounds network.rule_sets, and the rule-set names one shed
	// (or one list in the config) may name.
	MaxRuleSets = policy.MaxSets
	// MaxRuleSetEntries bounds one rule set's allow list.
	MaxRuleSetEntries = 256
	// MaxResolvedRuleEntries bounds one shed's resolved policy.
	MaxResolvedRuleEntries = policy.MaxEntries
)

// The gate's defaults (network.gate).
const (
	DefaultGateUser     = "shed-gate"
	DefaultGateHTTPPort = 15080
	DefaultGateTLSPort  = 15443
	DefaultGateTCPPort  = 15000
	DefaultGateDNSPort  = 15353
	// minGatePort is the lowest port the gate may listen on: it runs without
	// privilege, so it cannot bind a port below 1024.
	minGatePort = 1024
)

// ErrNotGated is returned when a shed that is not gated is resolved: only a
// gated shed has a policy at the gate.
var ErrNotGated = errors.New("the shed is not gated")

// ErrTooManyRuleEntries is wrapped when rule sets resolve to more entries
// than one shed's policy may hold.
var ErrTooManyRuleEntries = fmt.Errorf("rule sets resolve to more than %d entries", MaxResolvedRuleEntries)

// RuleSetConfig is one set under network.rule_sets.
type RuleSetConfig struct {
	// Allow lists the hosts the set allows; empty (allow: []) allows
	// nothing.
	Allow []RuleEntryConfig `yaml:"allow"`

	// unknown are keys other than allow, and bad a key that cannot be read
	// (not a string, or given twice), refused by validation (which can name
	// the set).
	unknown []string
	bad     string
}

// yamlPair is one key and value of a mapping, the key resolved.
type yamlPair struct {
	key string
	val *yaml.Node
}

// mappingPairs reads n's keys for the custom decoders. Each key is resolved
// through any alias to the scalar it names, so an alias whose anchor is
// called "ports" but which points at "port" is the key "port". A key that
// is not a scalar, or that appears twice once resolved, is refused (bad):
// yaml's own decoder refuses a duplicate key, and a custom decoder that
// kept the last one would let a later value replace a refused one.
func mappingPairs(n *yaml.Node) (pairs []yamlPair, bad string) {
	seen := map[string]bool{}
	for i := 0; i+1 < len(n.Content); i += 2 {
		k := resolveAlias(n.Content[i])
		if k == nil || k.Kind != yaml.ScalarNode {
			return nil, fmt.Sprintf("a key that is %s, not a name", describeNode(k))
		}
		if seen[k.Value] {
			return nil, fmt.Sprintf("key %q is given twice", k.Value)
		}
		seen[k.Value] = true
		pairs = append(pairs, yamlPair{key: k.Value, val: n.Content[i+1]})
	}
	return pairs, ""
}

// UnmarshalYAML reads a set, keeping its unknown keys for validation so the
// refusal can name the set (the strict decoder's message would not).
func (s *RuleSetConfig) UnmarshalYAML(n *yaml.Node) error {
	*s = RuleSetConfig{}
	if isNullNode(n) {
		return nil
	}
	n = resolveAlias(n)
	if n.Kind != yaml.MappingNode {
		return fmt.Errorf("line %d: a rule set is a mapping with an allow list", n.Line)
	}
	pairs, bad := mappingPairs(n)
	if bad != "" {
		s.bad = bad
		return nil
	}
	for _, p := range pairs {
		if p.key != "allow" {
			s.unknown = append(s.unknown, p.key)
			continue
		}
		if err := p.val.Decode(&s.Allow); err != nil {
			return err
		}
	}
	return nil
}

// RuleEntryConfig is one entry of a rule set's allow list.
type RuleEntryConfig struct {
	// Host is a lower-case DNS name, or "*.name" (one or more labels to the
	// left of name, never name itself).
	Host string `yaml:"host"`
	// Ports are the allowed ports (default 80 and 443; 443 alone for an
	// entry with paths or methods). An entry with any other port must name
	// an exact host.
	Ports []int `yaml:"ports,omitempty"`
	// Paths are path patterns (an exact absolute path, or a prefix ending
	// in "/*"); Methods are HTTP methods. Either makes the gate terminate
	// TLS to the host and check each request (plan 045 G7): the entry must
	// name an exact host and admits port 443 only. Absent: every path,
	// every method.
	Paths   []string `yaml:"paths,omitempty"`
	Methods []string `yaml:"methods,omitempty"`

	// keys refused by validation, and a value that did not decode.
	unknown []string
	bad     string
}

// UnmarshalYAML reads an entry, keeping what the grammar refuses (other
// keys, a value of the wrong type) for validation, which names the set and
// the entry.
func (e *RuleEntryConfig) UnmarshalYAML(n *yaml.Node) error {
	*e = RuleEntryConfig{}
	n = resolveAlias(n)
	if n == nil || n.Kind != yaml.MappingNode {
		e.bad = "an entry is a mapping with a host and optional ports"
		return nil
	}
	pairs, bad := mappingPairs(n)
	if bad != "" {
		e.bad = bad
		return nil
	}
	for _, p := range pairs {
		var err error
		switch p.key {
		case "host":
			if e.Host, err = strictString(p.val); err != nil {
				err = fmt.Errorf(": %w", err)
			}
		case "ports":
			// Present, ports must be a list: a null one is refused, so
			// only leaving it out gives 80 and 443.
			e.Ports, err = strictPortList(p.val)
		case "paths":
			e.Paths, err = strictStringList(p.val, "paths", "every path")
		case "methods":
			e.Methods, err = strictStringList(p.val, "methods", "every method")
		default:
			e.unknown = append(e.unknown, p.key)
		}
		if err != nil && e.bad == "" {
			// The helpers' messages start with ": " or "[i]: ".
			e.bad = p.key + err.Error()
		}
	}
	return nil
}

// strictString reads a YAML string scalar. A null, a number, a boolean or
// any other kind is refused: yaml would turn it into a string silently.
func strictString(n *yaml.Node) (string, error) {
	n = resolveAlias(n)
	if n == nil || n.Kind != yaml.ScalarNode || n.ShortTag() != "!!str" {
		return "", fmt.Errorf("%s is not a string", describeNode(n))
	}
	return n.Value, nil
}

// The strict readers' errors start with ": " or "[i]: ", so the caller
// prefixes the field's name: "network.default_rules[2]: null is not a string".

// strictNameList reads a YAML sequence of rule-set names: each element a
// string. A null element, which yaml would drop and so turn a pinned list
// into an empty one, is refused, and so is any other scalar type. An absent
// field (n nil) is nil; a field that is present must be a list, so a null
// value (`rules:` with nothing after it) is refused rather than read as
// absent. omitted says what leaving the field out means, for the message.
func strictNameList(n *yaml.Node, omitted string) ([]string, error) {
	if n == nil {
		return nil, nil
	}
	n = resolveAlias(n)
	if isNullNode(n) {
		return nil, fmt.Errorf(": null is not a list of rule-set names (leave the field out for %s)", omitted)
	}
	if n.Kind != yaml.SequenceNode {
		return nil, fmt.Errorf(": %s is not a list of rule-set names", describeNode(n))
	}
	out := make([]string, 0, len(n.Content))
	for i, el := range n.Content {
		s, err := strictString(el)
		if err != nil {
			return nil, fmt.Errorf("[%d]: %w (each element is a rule-set name)", i, err)
		}
		out = append(out, s)
	}
	return out, nil
}

// strictStringList reads a YAML sequence of strings (an entry's paths or
// methods): a null, an empty list, or an element that is not a string is
// refused, so only leaving the field out gives what omitted names.
func strictStringList(n *yaml.Node, what, omitted string) ([]string, error) {
	n = resolveAlias(n)
	if isNullNode(n) {
		return nil, fmt.Errorf(": null is not a list of %s (leave %s out for %s)", what, what, omitted)
	}
	if n.Kind != yaml.SequenceNode {
		return nil, fmt.Errorf(": %s is not a list of %s", describeNode(n), what)
	}
	if len(n.Content) == 0 {
		return nil, fmt.Errorf(" is empty (leave %s out for %s)", what, omitted)
	}
	out := make([]string, 0, len(n.Content))
	for i, el := range n.Content {
		v, err := strictString(el)
		if err != nil {
			return nil, fmt.Errorf("[%d]: %w", i, err)
		}
		out = append(out, v)
	}
	return out, nil
}

// strictPortList reads a YAML sequence of ports: each an integer from 1 to
// 65535. A null element, a fraction (yaml would truncate 443.9 to 443), a
// string or anything else is refused. An absent field (n nil) is nil (80 and
// 443); a present one must be a list, so a null value is refused.
func strictPortList(n *yaml.Node) ([]int, error) {
	if n == nil {
		return nil, nil
	}
	n = resolveAlias(n)
	if isNullNode(n) {
		return nil, errors.New(": null is not a list of ports (leave ports out for 80 and 443)")
	}
	if n.Kind != yaml.SequenceNode {
		return nil, fmt.Errorf(": %s is not a list of ports", describeNode(n))
	}
	out := make([]int, 0, len(n.Content))
	for i, el := range n.Content {
		el = resolveAlias(el)
		if el == nil || el.Kind != yaml.ScalarNode || el.ShortTag() != "!!int" {
			return nil, fmt.Errorf("[%d]: %s is not a port (an integer from 1 to 65535)", i, describeNode(el))
		}
		var v int64
		if err := el.Decode(&v); err != nil || v < 1 || v > 65535 {
			return nil, fmt.Errorf("[%d]: %s is not a port (an integer from 1 to 65535)", i, describeNode(el))
		}
		out = append(out, int(v))
	}
	return out, nil
}

// describeNode names a node's value for an error.
func describeNode(n *yaml.Node) string {
	n = resolveAlias(n)
	switch {
	case n == nil:
		return "nothing"
	case n.Kind == yaml.ScalarNode && n.ShortTag() == "!!null":
		return "null"
	case n.Kind == yaml.ScalarNode:
		return fmt.Sprintf("%q (%s)", n.Value, strings.TrimPrefix(n.ShortTag(), "!!"))
	case n.Kind == yaml.SequenceNode:
		return "a list"
	case n.Kind == yaml.MappingNode:
		return "a mapping"
	}
	return "a value"
}

// rejectMalformedRuleLists refuses a rule-set name list that the typed load
// would misread: network.default_rules or a service client's policy.rules
// with a null element (yaml drops it, so a client pinned to [null] would
// silently inherit default_rules), or an element that is not a string. Run
// with the other key scans, before the typed load; the error names the
// field. (Ports in a rule set are read strictly by RuleEntryConfig.)
func rejectMalformedRuleLists(data []byte) error {
	raw, err := topLevelMapping(data)
	if err != nil || raw == nil {
		return err
	}
	network, err := mappingOf(raw["network"], "network")
	if err != nil {
		return err
	}
	if network != nil {
		if _, err := strictNameList(network["default_rules"], "no default rule sets"); err != nil {
			return fmt.Errorf("network.default_rules%w", err)
		}
	}
	auth, err := mappingOf(raw["auth"], "auth")
	if err != nil || auth == nil {
		return err
	}
	clients, err := mappingOf(auth["clients"], "auth.clients")
	if err != nil || clients == nil {
		return err
	}
	names := make([]string, 0, len(clients))
	for name := range clients {
		names = append(names, name)
	}
	slices.Sort(names)
	for _, name := range names {
		client, err := mappingOf(clients[name], "auth.clients."+name)
		if err != nil || client == nil {
			if err != nil {
				return err
			}
			continue
		}
		pol, err := mappingOf(client["policy"], "auth.clients."+name+".policy")
		if err != nil {
			return err
		}
		if pol == nil {
			continue
		}
		rules, err := strictNameList(pol["rules"], "network.default_rules")
		if err != nil {
			return fmt.Errorf("auth.clients.%s.policy.rules%w", name, err)
		}
		// An empty pin would also fall back to default_rules: say it by
		// leaving the field out.
		if pol["rules"] != nil && len(rules) == 0 {
			return fmt.Errorf("auth.clients.%s.policy.rules: an empty list (leave the field out for network.default_rules)", name)
		}
	}
	return nil
}

// GateConfig is network.gate: the settings of the gate that carries a gated
// shed's traffic. Every field is optional.
type GateConfig struct {
	// User is the system user the gate runs as (default shed-gate). Never
	// root.
	User string `yaml:"user,omitempty"`
	// Ports are the gate's listening ports on the bridge's gateway address.
	Ports GatePortsConfig `yaml:"ports,omitempty"`
	// Audit allows a gated shed every public host and records what its
	// rules would have refused (one server-wide switch).
	Audit bool `yaml:"audit,omitempty"`
	// Resolvers are the upstream resolvers a VZ server's gate asks, each an
	// IPv4 address with an optional port (default 53), in place of the
	// ones macOS reports. VZ only in this release: a Firecracker server's
	// gate asks the host's resolvers, which its firewall lets the gate
	// reach, and refuses the key.
	Resolvers []string `yaml:"resolvers,omitempty"`
}

// GatePortsConfig are the gate's four ports; 0 takes the default.
type GatePortsConfig struct {
	HTTP int `yaml:"http,omitempty"`
	TLS  int `yaml:"tls,omitempty"`
	TCP  int `yaml:"tcp,omitempty"`
	DNS  int `yaml:"dns,omitempty"`
}

// GatePorts are the gate's effective ports.
type GatePorts struct {
	HTTP, TLS, TCP, DNS int
}

// RuleSet is one effective rule set: a built-in or one of the server's own.
type RuleSet struct {
	Name string
	// BuiltIn is true for a set from the binary that the config does not
	// replace.
	BuiltIn bool
	Allow   []policy.Entry
}

// builtinRuleSets are the starter sets (plan 043 Q3), embedded in the
// binary. An operator's set of the same name replaces one whole.
//
// Built from a recorded audit run (plan 043 §5.4): one full-image shed,
// gated in audit mode on an empty set, cloning, installing with apt, npm,
// pip, go and cargo, pulling a container image, and starting each coding
// agent in the image as far as its sign-in. Every host here was seen
// exactly, so no entry is a wildcard; an entry without ports allows 80 and
// 443. Three more in github were not seen but are the hosts the GitHub gate
// credential binds (gist.github.com, codeload.github.com, uploads.github.com;
// crates/fixtures/network/github-gate-hosts.json lists them). Four were not seen but are added on purpose: ports.ubuntu.com (the
// arm64 mirror; the audit host was amd64), and ghcr.io, its blob host
// pkg-containers.githubusercontent.com and production.cloudflare.docker.com
// (registry hosts the run's single Docker Hub pull did not reach).
//
// Left out: ab.chatgpt.com (an experiments and feature-flag endpoint, which
// looks like telemetry and was not needed to reach sign-in); an image's own
// third-party apt sources (an operator adds them in their own set);
// tuf-repo-cdn.sigstore.dev (a download's attestation check, not needed to
// install); objects.githubusercontent.com (not seen).
// The agents were not signed in, so what they call after sign-in is not
// here.
var builtinRuleSets = map[string][]policy.Entry{
	"github": {
		{Host: "github.com"},
		{Host: "github.com", Ports: []int{22}},
		{Host: "api.github.com"},
		{Host: "raw.githubusercontent.com"},
		{Host: "release-assets.githubusercontent.com"},
		// Appended after the audited hosts (a Rust test reads the set by
		// position): the hosts the GitHub gate credential binds.
		{Host: "gist.github.com"},
		{Host: "codeload.github.com"},
		{Host: "uploads.github.com"},
	},
	"packages": {
		{Host: "archive.ubuntu.com"},
		{Host: "security.ubuntu.com"},
		{Host: "ports.ubuntu.com"},
		{Host: "download.docker.com"},
		{Host: "cli.github.com"},
		{Host: "registry.npmjs.org"},
		{Host: "pypi.org"},
		{Host: "files.pythonhosted.org"},
		{Host: "proxy.golang.org"},
		{Host: "sum.golang.org"},
		{Host: "index.crates.io"},
		{Host: "static.crates.io"},
		{Host: "nodejs.org"},
		{Host: "dl.google.com"},
		{Host: "static.rust-lang.org"},
		{Host: "sh.rustup.rs"},
		{Host: "mise-versions.jdx.dev"},
	},
	"containers": {
		{Host: "registry-1.docker.io"},
		{Host: "auth.docker.io"},
		{Host: "production.cloudfront.docker.com"},
		{Host: "production.cloudflare.docker.com"},
		{Host: "ghcr.io"},
		{Host: "pkg-containers.githubusercontent.com"},
	},
	"models": {
		{Host: "api.anthropic.com"},
		{Host: "platform.claude.com"},
		{Host: "api.openai.com"},
		{Host: "auth.openai.com"},
		{Host: "api2.cursor.sh"},
		{Host: "models.opencode.ai"},
	},
}

// BuiltinRuleSetNames are the names of the built-in rule sets, sorted.
func BuiltinRuleSetNames() []string {
	names := make([]string, 0, len(builtinRuleSets))
	for n := range builtinRuleSets {
		names = append(names, n)
	}
	slices.Sort(names)
	return names
}

// NetworkRuleSet is the effective rule set name: the server's own, or else
// the built-in one.
func (c *ServerConfig) NetworkRuleSet(name string) (RuleSet, bool) {
	if c != nil && c.Network != nil {
		if s, ok := c.Network.RuleSets[name]; ok {
			allow := make([]policy.Entry, 0, len(s.Allow))
			for _, e := range s.Allow {
				allow = append(allow, ruleEntry(e))
			}
			return RuleSet{Name: name, Allow: allow}, true
		}
	}
	if b, ok := builtinRuleSets[name]; ok {
		allow := make([]policy.Entry, 0, len(b))
		for _, e := range b {
			allow = append(allow, policy.Entry{Host: e.Host, Ports: slices.Clone(e.Ports)})
		}
		return RuleSet{Name: name, BuiltIn: true, Allow: allow}, true
	}
	return RuleSet{}, false
}

// ruleEntry is a configured entry as a rule set holds it: an entry with
// paths or methods names its one port, 443, when it names none (plan 045
// P9: plaintext to its host would bypass them).
func ruleEntry(e RuleEntryConfig) policy.Entry {
	out := policy.Entry{Host: e.Host, Ports: slices.Clone(e.Ports), Paths: slices.Clone(e.Paths), Methods: slices.Clone(e.Methods)}
	if out.HasRequestRules() && len(out.Ports) == 0 {
		out.Ports = []int{policy.TerminatedPort}
	}
	return out
}

// NetworkRuleSets are every effective rule set, sorted by name.
func (c *ServerConfig) NetworkRuleSets() []RuleSet {
	names := BuiltinRuleSetNames()
	if c != nil && c.Network != nil {
		for n := range c.Network.RuleSets {
			names = append(names, n)
		}
	}
	names = NormalizeRuleNames(names)
	out := make([]RuleSet, 0, len(names))
	for _, n := range names {
		if s, ok := c.NetworkRuleSet(n); ok {
			out = append(out, s)
		}
	}
	return out
}

// ReplacedBuiltinRuleSets are the built-in sets the server's own rule sets
// replace, sorted (the server logs them at start).
func (c *ServerConfig) ReplacedBuiltinRuleSets() []string {
	var out []string
	if c == nil || c.Network == nil {
		return nil
	}
	for n := range c.Network.RuleSets {
		if _, ok := builtinRuleSets[n]; ok {
			out = append(out, n)
		}
	}
	slices.Sort(out)
	return out
}

// NetworkDefaultRules is network.default_rules, sorted and each once.
func (c *ServerConfig) NetworkDefaultRules() []string {
	if c == nil || c.Network == nil {
		return nil
	}
	return NormalizeRuleNames(c.Network.DefaultRules)
}

// ClientNetworkRules are the rule sets every gated shed of a service client
// gets: its policy.rules, or else network.default_rules (sorted, each once).
func (c *ServerConfig) ClientNetworkRules(p ServiceClientPolicy) []string {
	if len(p.Rules) > 0 {
		return NormalizeRuleNames(p.Rules)
	}
	return c.NetworkDefaultRules()
}

// GateUser is network.gate.user, or shed-gate.
func (c *ServerConfig) GateUser() string {
	if c != nil && c.Network != nil && c.Network.Gate != nil && c.Network.Gate.User != "" {
		return c.Network.Gate.User
	}
	return DefaultGateUser
}

// GatePorts are the gate's ports: network.gate.ports, each defaulted.
func (c *ServerConfig) GatePorts() GatePorts {
	p := GatePorts{HTTP: DefaultGateHTTPPort, TLS: DefaultGateTLSPort, TCP: DefaultGateTCPPort, DNS: DefaultGateDNSPort}
	if c == nil || c.Network == nil || c.Network.Gate == nil {
		return p
	}
	g := c.Network.Gate.Ports
	for _, f := range []struct {
		set int
		dst *int
	}{{g.HTTP, &p.HTTP}, {g.TLS, &p.TLS}, {g.TCP, &p.TCP}, {g.DNS, &p.DNS}} {
		if f.set != 0 {
			*f.dst = f.set
		}
	}
	return p
}

// GateAudit is network.gate.audit.
func (c *ServerConfig) GateAudit() bool {
	return c != nil && c.Network != nil && c.Network.Gate != nil && c.Network.Gate.Audit
}

// GateResolvers are network.gate.resolvers as "address:port" (port 53 when
// an entry names none), in the order written; nil when unset. Entries are
// validated at load; one that does not parse is skipped here.
func (c *ServerConfig) GateResolvers() []string {
	if c == nil || c.Network == nil || c.Network.Gate == nil {
		return nil
	}
	var out []string
	for _, r := range c.Network.Gate.Resolvers {
		if ap, err := parseGateResolver(r); err == nil {
			out = append(out, ap.String())
		}
	}
	return out
}

// maxGateResolvers bounds network.gate.resolvers: the gate tries each in
// turn within one lookup's budget (the gate's own bound).
const maxGateResolvers = 8

// parseGateResolver reads one network.gate.resolvers entry: an IPv4
// address, or an IPv4 address and a port ("192.0.2.53:5353").
func parseGateResolver(s string) (netip.AddrPort, error) {
	s = strings.TrimSpace(s)
	var addr netip.Addr
	port := uint16(53)
	if a, err := netip.ParseAddr(s); err == nil {
		addr = a
	} else {
		ap, err := netip.ParseAddrPort(s)
		if err != nil {
			return netip.AddrPort{}, errors.New("not an IPv4 address with an optional port")
		}
		if ap.Port() == 0 {
			return netip.AddrPort{}, errors.New("port 0")
		}
		addr, port = ap.Addr(), ap.Port()
	}
	switch {
	case !addr.Is4():
		return netip.AddrPort{}, errors.New("not an IPv4 address")
	case addr.IsUnspecified(), addr.IsMulticast(), addr == netip.AddrFrom4([4]byte{255, 255, 255, 255}):
		return netip.AddrPort{}, errors.New("not a unicast address")
	}
	return netip.AddrPortFrom(addr, port), nil
}

// NormalizeRuleNames sorts names and keeps each once (nil for none): the
// form a shed stores and a policy lists, so equal lists compare equal.
func NormalizeRuleNames(names []string) []string {
	if len(names) == 0 {
		return nil
	}
	out := slices.Clone(names)
	slices.Sort(out)
	return slices.Compact(out)
}

// CheckRuleNameSyntax checks rule-set names without the server's sets: at
// most MaxRuleSets names, each well formed. It reveals nothing of which
// sets the server has (a service client, which may not read the catalog,
// is answered from it alone).
func CheckRuleNameSyntax(names []string) error {
	names = NormalizeRuleNames(names)
	if len(names) > MaxRuleSets {
		return fmt.Errorf("%d rule sets, more than %d", len(names), MaxRuleSets)
	}
	for _, n := range names {
		if err := policy.ValidateSetName(n); err != nil {
			return err
		}
	}
	return nil
}

// CheckNetworkRules checks rule-set names a create or the config asks for:
// at most MaxRuleSets names, each well formed and a set this server has, and
// together at most MaxResolvedRuleEntries entries. The error names the
// first that is not.
func (c *ServerConfig) CheckNetworkRules(names []string) error {
	if err := CheckRuleNameSyntax(names); err != nil {
		return err
	}
	names = NormalizeRuleNames(names)
	for _, n := range names {
		if _, ok := c.NetworkRuleSet(n); !ok {
			return fmt.Errorf("rule set %q is not one this server has (it has %s)", n, JoinChoices(ruleSetNames(c.NetworkRuleSets())))
		}
	}
	_, _, err := c.ResolveNetworkRules(names)
	return err
}

func ruleSetNames(sets []RuleSet) []string {
	out := make([]string, 0, len(sets))
	for _, s := range sets {
		out = append(out, s.Name)
	}
	return out
}

// ResolveNetworkRules resolves rule-set names into the gate's policy
// (version 1, mode gated, network.gate.audit). The output is deterministic:
// the sets sorted and each once, the entries each once (ports, paths and
// methods sorted, each once) and sorted by host, ports, paths and methods,
// so equal policies compare equal. Entries are never merged: two sets that
// give one host different paths or methods both keep their entry, and the
// gate allows their union (plan 045 P9).
//
// A name the server has no set for (a set removed from the config since the
// shed was created, or a malformed name) contributes nothing and is returned
// in missing (plan 043 R7): missing rules make a shed stricter, never
// looser. More than MaxResolvedRuleEntries entries is an error
// (ErrTooManyRuleEntries); the shed is then given no policy, so it stays
// closed.
func (c *ServerConfig) ResolveNetworkRules(names []string) (pol policy.Policy, missing []string, err error) {
	return c.resolveNetworkRules(names, nil)
}

// resolveNetworkRules is ResolveNetworkRules where each name in serverOnly
// must be one of the server's own sets (network.rule_sets): one that is not
// any more is missing, even when a built-in set has its name.
func (c *ServerConfig) resolveNetworkRules(names, serverOnly []string) (pol policy.Policy, missing []string, err error) {
	var sets []RuleSet
	for _, n := range NormalizeRuleNames(names) {
		set, ok := c.ShedRuleSet(n, serverOnly)
		if !ok {
			missing = append(missing, n)
			continue
		}
		sets = append(sets, set)
	}
	pol, err = ResolveRuleSets(c.GateAudit(), sets)
	return pol, missing, err
}

// ResolveRuleSets resolves rule sets, in name order and each once, into the
// gate's policy (version 1, mode gated, audit as given): ResolveNetworkRules'
// output for sets already looked up (the catalog of internal/netrules looks
// them up in more than this config). More than MaxResolvedRuleEntries
// entries is ErrTooManyRuleEntries.
func ResolveRuleSets(audit bool, sets []RuleSet) (policy.Policy, error) {
	pol := policy.Policy{Version: policy.Version, Mode: policy.ModeGated, Audit: audit, Allow: []policy.Entry{}}
	seen := map[string]bool{}
	for _, set := range sets {
		pol.Sets = append(pol.Sets, set.Name)
		for _, e := range set.Allow {
			e.Ports = normalizePorts(e.Ports)
			e.Paths = normalizeStrings(e.Paths)
			e.Methods = normalizeStrings(e.Methods)
			k := entryKey(e)
			if seen[k] {
				continue
			}
			seen[k] = true
			pol.Allow = append(pol.Allow, e)
		}
	}
	if len(pol.Allow) > MaxResolvedRuleEntries {
		return policy.Policy{}, fmt.Errorf("%w (%d)", ErrTooManyRuleEntries, len(pol.Allow))
	}
	slices.SortFunc(pol.Allow, func(a, b policy.Entry) int {
		if c := strings.Compare(a.Host, b.Host); c != 0 {
			return c
		}
		if c := slices.Compare(a.Ports, b.Ports); c != 0 {
			return c
		}
		if c := slices.Compare(a.Paths, b.Paths); c != 0 {
			return c
		}
		return slices.Compare(a.Methods, b.Methods)
	})
	if err := pol.Validate(); err != nil {
		return policy.Policy{}, err
	}
	return pol, nil
}

// ShedRuleSet is the set a shed's rule-set name n gives it: the effective
// set of that name, unless n is malformed, or the shed recorded it as the
// server's own set (serverOnly) and the server now has only a built-in of
// that name. ok is false when the name gives nothing (plan 043 R7).
func (c *ServerConfig) ShedRuleSet(n string, serverOnly []string) (RuleSet, bool) {
	if policy.ValidateSetName(n) != nil {
		return RuleSet{}, false
	}
	set, ok := c.NetworkRuleSet(n)
	if ok && set.BuiltIn && slices.Contains(serverOnly, n) {
		// The server's own set of this name was removed since the shed was
		// created: the built-in of the same name is not what the shed was
		// given, so it gets nothing from the name (R7).
		return RuleSet{}, false
	}
	return set, ok
}

// ShedNetworkRuleSets are a gated shed's rule sets as the current config
// gives them: each of its names the server has, in name order, with its
// entries, and the names that give it nothing (missing; R7), sorted. A shed
// that is not gated has neither.
func (c *ServerConfig) ShedNetworkRuleSets(sh *Shed) (sets []RuleSet, missing []string) {
	if sh == nil || EffectiveNetworkProfile(sh.NetworkProfile) != NetworkProfileGated {
		return nil, nil
	}
	for _, n := range NormalizeRuleNames(sh.NetworkRules) {
		set, ok := c.ShedRuleSet(n, sh.NetworkRulesServer)
		if !ok {
			missing = append(missing, n)
			continue
		}
		sets = append(sets, set)
	}
	return sets, missing
}

// MissingShedNetworkRules are ShedNetworkRuleSets' missing names alone: a
// shed record's network_rules_missing.
func (c *ServerConfig) MissingShedNetworkRules(sh *Shed) []string {
	_, missing := c.ShedNetworkRuleSets(sh)
	return missing
}

func normalizePorts(ports []int) []int {
	if len(ports) == 0 {
		return nil
	}
	out := slices.Clone(ports)
	slices.Sort(out)
	return slices.Compact(out)
}

// normalizeStrings sorts a list and keeps each once (nil for none).
func normalizeStrings(v []string) []string {
	if len(v) == 0 {
		return nil
	}
	out := slices.Clone(v)
	slices.Sort(out)
	return slices.Compact(out)
}

// ResolvedRuleEntryKey identifies a configured entry as a resolved policy
// counts it (resolveNetworkRules): ruleEntry's port for an entry with paths
// or methods, then its ports, paths and methods each sorted and once.
// Entries of equal keys are one entry of a resolved policy.
func ResolvedRuleEntryKey(e RuleEntryConfig) string {
	pe := ruleEntry(e)
	pe.Ports = normalizePorts(pe.Ports)
	pe.Paths = normalizeStrings(pe.Paths)
	pe.Methods = normalizeStrings(pe.Methods)
	return entryKey(pe)
}

// entryKey identifies an entry by everything it allows: its host, ports,
// paths and methods (normalized). A space, which no host, path pattern or
// method holds, separates the parts.
func entryKey(e policy.Entry) string {
	var b strings.Builder
	b.WriteString(e.Host)
	for _, p := range e.Ports {
		fmt.Fprintf(&b, ",%d", p)
	}
	b.WriteString(" paths")
	for _, p := range e.Paths {
		b.WriteString(" " + p)
	}
	b.WriteString(" methods")
	for _, m := range e.Methods {
		b.WriteString(" " + m)
	}
	return b.String()
}

// ResolvedNetworkPolicy is one shed's resolved policy.
type ResolvedNetworkPolicy struct {
	// Policy is the typed policy.
	Policy policy.Policy
	// JSON is Policy as the gate reads it (gate.ShedState.Policy).
	JSON json.RawMessage
	// Missing are the shed's rule-set names the server no longer has (or,
	// for a name recorded as the server's own set, has only as a built-in);
	// they contributed nothing. Plan 043 R7: the caller logs them and
	// reports them in shed list -vv; it does not refuse the shed.
	Missing []string
}

// ServerRuleSetNames are the names among names that are the server's own
// rule sets (network.rule_sets) rather than built-in ones, sorted and each
// once: what a gated shed stores beside its names at create
// (Shed.NetworkRulesServer).
func (c *ServerConfig) ServerRuleSetNames(names []string) []string {
	if c == nil || c.Network == nil {
		return nil
	}
	var out []string
	for _, n := range NormalizeRuleNames(names) {
		if _, ok := c.Network.RuleSets[n]; ok {
			out = append(out, n)
		}
	}
	return out
}

// ResolveShedNetworkPolicy resolves a gated shed's stored rule-set names
// against the current config (ResolveNetworkRules). A name the shed recorded
// as the server's own set (Shed.NetworkRulesServer) that the config now has
// only as a built-in is missing: removing an operator's set that replaced a
// built-in never gives a running shed the built-in's hosts. A shed that is not gated
// is ErrNotGated. A gated shed with no names resolves to an empty allow
// list: it reaches nothing. On an error the shed must be given no policy,
// which leaves it closed.
func (c *ServerConfig) ResolveShedNetworkPolicy(sh *Shed) (*ResolvedNetworkPolicy, error) {
	if sh == nil || EffectiveNetworkProfile(sh.NetworkProfile) != NetworkProfileGated {
		return nil, ErrNotGated
	}
	pol, missing, err := c.ResolveShedNetworkRules(sh)
	if err != nil {
		return nil, err
	}
	data, err := json.Marshal(pol)
	if err != nil {
		return nil, fmt.Errorf("shed %s: encoding its policy: %w", sh.Name, err)
	}
	return &ResolvedNetworkPolicy{Policy: pol, JSON: data, Missing: missing}, nil
}

// backendRunsGate reports whether the server's backend can run a gate:
// Firecracker, named or as what detect picks on this host. Run at config
// load, before detect is resolved.
func (c *ServerConfig) backendRunsGate() bool {
	b, err := ResolveBackend(c.DefaultBackend, runtime.GOOS, runtime.GOARCH)
	return err == nil && b == BackendFirecracker
}

// validateGateBackend refuses, on a VZ server (default_backend resolved,
// detect included), the gate settings only a Firecracker gate uses (plan
// 044 V16): network.gate.user (VZ's helper runs as the server's own user)
// and network.gate.ports (it listens on no port: every guest connection
// ends in its stack). A setting the server would ignore hides a wrong
// config, so it is refused, naming it. network.gate.audit and
// network.gate.resolvers apply on VZ. Run after default_backend is
// resolved.
func (c *ServerConfig) validateGateBackend() error {
	if c.DefaultBackend != BackendVZ || c.Network == nil || c.Network.Gate == nil {
		return nil
	}
	g := c.Network.Gate
	if g.User != "" {
		return fmt.Errorf("network.gate.user is not supported on a %s server: its network helper runs as the server's own user (remove it)", BackendVZ)
	}
	if g.Ports != (GatePortsConfig{}) {
		return fmt.Errorf("network.gate.ports is not supported on a %s server: its network helper listens on no port (remove it)", BackendVZ)
	}
	return nil
}

// ResolveShedNetworkRules is ResolveShedNetworkPolicy's typed policy,
// without encoding it: for a caller that bounds the encoded size first
// (control.BuildSetState).
func (c *ServerConfig) ResolveShedNetworkRules(sh *Shed) (policy.Policy, []string, error) {
	if sh == nil || EffectiveNetworkProfile(sh.NetworkProfile) != NetworkProfileGated {
		return policy.Policy{}, nil, ErrNotGated
	}
	pol, missing, err := c.resolveNetworkRules(sh.NetworkRules, sh.NetworkRulesServer)
	if err != nil {
		return policy.Policy{}, missing, fmt.Errorf("shed %s: %w", sh.Name, err)
	}
	return pol, missing, nil
}

// gateUserPattern is a conventional system user name.
var gateUserPattern = regexp.MustCompile(`^[a-z_][a-z0-9_-]{0,31}$`)

// validateNetworkRules checks rule sets, default_rules, the gate's settings
// and every service client's policy.rules. Part of validateNetwork, so both
// loaders run it.
func (c *ServerConfig) validateNetworkRules() error {
	if n := c.Network; n != nil {
		if len(n.RuleSets) > MaxRuleSets {
			return fmt.Errorf("network.rule_sets: %d sets, more than %d", len(n.RuleSets), MaxRuleSets)
		}
		names := make([]string, 0, len(n.RuleSets))
		for name := range n.RuleSets {
			names = append(names, name)
		}
		slices.Sort(names)
		for _, name := range names {
			if err := validateRuleSet(name, n.RuleSets[name]); err != nil {
				return err
			}
		}
		if err := c.CheckNetworkRules(n.DefaultRules); err != nil {
			return fmt.Errorf("network.default_rules: %w", err)
		}
	}
	// The gate's effective ports are checked whether or not network.gate is
	// written: the gate takes its default ports without it.
	if err := c.validateGate(); err != nil {
		return err
	}
	if c.Auth == nil {
		return nil
	}
	clients := make([]string, 0, len(c.Auth.Clients))
	for name := range c.Auth.Clients {
		clients = append(clients, name)
	}
	slices.Sort(clients)
	for _, name := range clients {
		p := c.Auth.Clients[name].Policy
		key := "auth.clients." + name + ".policy"
		gated := p.NetworkProfile() == NetworkProfileGated
		if len(p.Rules) > 0 && !gated {
			return fmt.Errorf("%s.rules is allowed only with network: %s (the client's sheds are %s)", key, NetworkProfileGated, p.NetworkProfile())
		}
		if err := c.CheckNetworkRules(p.Rules); err != nil {
			return fmt.Errorf("%s.rules: %w", key, err)
		}
		if gated && len(p.Rules) == 0 && len(c.NetworkDefaultRules()) == 0 {
			return fmt.Errorf("%s.network is %s with no rules, and network.default_rules is empty: set %s.rules or network.default_rules", key, NetworkProfileGated, key)
		}
	}
	return nil
}

// validateRuleSet checks one network.rule_sets entry; the error names the
// set and the entry.
func validateRuleSet(name string, s RuleSetConfig) error {
	key := "network.rule_sets." + name
	if err := policy.ValidateSetName(name); err != nil {
		return fmt.Errorf("network.rule_sets: %w", err)
	}
	if s.bad != "" {
		return fmt.Errorf("%s: %s", key, s.bad)
	}
	if len(s.unknown) > 0 {
		return fmt.Errorf("%s: unknown key %q (a rule set has only allow)", key, s.unknown[0])
	}
	if len(s.Allow) > MaxRuleSetEntries {
		return fmt.Errorf("%s: %d entries, more than %d", key, len(s.Allow), MaxRuleSetEntries)
	}
	for i, e := range s.Allow {
		ek := fmt.Sprintf("%s.allow[%d]", key, i)
		if e.Host != "" {
			ek = fmt.Sprintf("%s.allow[%d] (%s)", key, i, e.Host)
		}
		if err := ValidateRuleEntry(ek, e); err != nil {
			return err
		}
	}
	return nil
}

// ValidateRuleEntry checks one entry of a rule set's allow list, as
// network.rule_sets does: no unknown key, a non-empty ports when given, its
// paths and methods (validateRequestRules), and its host and ports
// (policy.ValidateEntry). ek names the entry in the error. The rules
// published by an account service (internal/netrules) are held to it too.
func ValidateRuleEntry(ek string, e RuleEntryConfig) error {
	if len(e.unknown) > 0 {
		return fmt.Errorf("%s: unknown key %q (an entry has host, ports, paths and methods)", ek, e.unknown[0])
	}
	if e.bad != "" {
		return fmt.Errorf("%s: %s", ek, e.bad)
	}
	if e.Ports != nil && len(e.Ports) == 0 {
		return fmt.Errorf("%s: ports is empty (omit it for 80 and 443)", ek)
	}
	if err := validateRequestRules(ek, e); err != nil {
		return err
	}
	if err := policy.ValidateEntry(policy.Entry{Host: e.Host, Ports: e.Ports, Paths: e.Paths, Methods: e.Methods}); err != nil {
		return fmt.Errorf("%s: %w", ek, err)
	}
	return nil
}

// validateRequestRules checks an entry's paths and methods (plan 045 G7,
// P9) with messages that quote the pattern or method: an exact host, port
// 443 only, and each pattern and method by the gate's grammar, once.
func validateRequestRules(ek string, e RuleEntryConfig) error {
	if len(e.Paths) == 0 && len(e.Methods) == 0 {
		return nil
	}
	if strings.HasPrefix(e.Host, "*.") {
		return fmt.Errorf("%s: an entry with paths or methods must name an exact host, not a wildcard (the gate terminates TLS to the one host it names)", ek)
	}
	if len(e.Ports) > 0 && !slices.Equal(e.Ports, []int{policy.TerminatedPort}) {
		return fmt.Errorf("%s: an entry with paths or methods admits port %d only (omit ports, or write [%d]): plaintext would bypass its rules", ek, policy.TerminatedPort, policy.TerminatedPort)
	}
	if len(e.Paths) > policy.MaxEntryPaths {
		return fmt.Errorf("%s: %d paths, more than %d", ek, len(e.Paths), policy.MaxEntryPaths)
	}
	for i, p := range e.Paths {
		if err := policy.ValidatePathPattern(p); err != nil {
			return fmt.Errorf("%s: paths[%d] %q: %w (a pattern is an exact absolute path, or a prefix ending in \"/*\")", ek, i, truncateForError(p), err)
		}
		if slices.Index(e.Paths, p) != i {
			return fmt.Errorf("%s: paths[%d] %q is given twice", ek, i, p)
		}
	}
	if len(e.Methods) > policy.MaxEntryMethods {
		return fmt.Errorf("%s: %d methods, more than %d", ek, len(e.Methods), policy.MaxEntryMethods)
	}
	for i, m := range e.Methods {
		if err := policy.ValidateMethod(m); err != nil {
			return fmt.Errorf("%s: methods[%d] %q: %w", ek, i, truncateForError(m), err)
		}
		if slices.Index(e.Methods, m) != i {
			return fmt.Errorf("%s: methods[%d] %q is given twice", ek, i, m)
		}
	}
	return nil
}

// truncateForError bounds a value an error quotes.
func truncateForError(s string) string {
	const limit = 64
	if len(s) > limit {
		return s[:limit] + "..."
	}
	return s
}

// validateGate checks network.gate: a user that is a plain system user name
// and not root, and ports from 1024 to 65535.
//
// On a server whose backend can run a gate (backendRunsGate), the four
// effective ports (defaults applied, so this runs with no network.gate block
// too) must also differ from each other and from every port the server's
// own listeners use, whatever addresses each binds: the gate binds the
// bridge's gateway address and the server its bind_address, which may cover
// it, and a rule that compares ports alone is simpler and never lets two
// listeners collide. A VZ or remote server runs no gate, so its ports are
// not compared.
func (c *ServerConfig) validateGate() error {
	g := &GateConfig{}
	if c.Network != nil && c.Network.Gate != nil {
		g = c.Network.Gate
	}
	if g.User != "" {
		if !gateUserPattern.MatchString(g.User) {
			return fmt.Errorf("invalid network.gate.user %q (a system user name: lower-case letters, digits, '_' and '-')", g.User)
		}
		if g.User == "root" {
			return fmt.Errorf("network.gate.user: the gate never runs as root")
		}
	}
	for _, f := range []struct {
		name string
		port int
	}{{"http", g.Ports.HTTP}, {"tls", g.Ports.TLS}, {"tcp", g.Ports.TCP}, {"dns", g.Ports.DNS}} {
		if f.port != 0 && (f.port < minGatePort || f.port > 65535) {
			return fmt.Errorf("invalid network.gate.ports.%s: %d (must be %d to 65535: the gate runs without privilege)", f.name, f.port, minGatePort)
		}
	}
	if len(g.Resolvers) > maxGateResolvers {
		return fmt.Errorf("network.gate.resolvers has %d entries (at most %d)", len(g.Resolvers), maxGateResolvers)
	}
	for _, r := range g.Resolvers {
		if _, err := parseGateResolver(r); err != nil {
			return fmt.Errorf("invalid network.gate.resolvers entry %q: %v (want an IPv4 address with an optional port, such as 192.0.2.53 or 192.0.2.53:5353)", r, err)
		}
	}
	if !c.backendRunsGate() {
		return nil
	}
	if len(g.Resolvers) > 0 {
		return fmt.Errorf("network.gate.resolvers is not supported on a %s server: its gate asks the host's resolvers, which its firewall lets the gate reach; in this release the setting applies to VZ servers only (remove it)", BackendFirecracker)
	}
	p := c.GatePorts()
	used := map[int]string{}
	for _, own := range []struct {
		name string
		port int
	}{{"http_port", c.HTTPPort}, {"https_port", c.HTTPSPort}, {"ssh_port", c.SSHPort}} {
		if own.port > 0 {
			used[own.port] = own.name
		}
	}
	for _, f := range []struct {
		name string
		port int
	}{{"http", p.HTTP}, {"tls", p.TLS}, {"tcp", p.TCP}, {"dns", p.DNS}} {
		if other, ok := used[f.port]; ok {
			return fmt.Errorf("network.gate.ports.%s: %d is also %s", f.name, f.port, other)
		}
		used[f.port] = "network.gate.ports." + f.name
	}
	return nil
}
