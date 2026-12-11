package netrules

import (
	"fmt"
	"slices"
	"strings"

	"github.com/charliek/shed/internal/config"
	"github.com/charliek/shed/internal/gate/policy"
)

// Origin is where a rule set comes from. One name has one winning origin:
// the organization's (published), then the operator's (network.rule_sets),
// then the built-in one.
type Origin string

// The origins, in the order a name is looked up.
const (
	OriginOrganization Origin = "organization"
	OriginOperator     Origin = "operator"
	OriginBuiltIn      Origin = "built_in"
)

// Catalog is the one seam rule resolution goes through: the server's rule
// sets (its own and the built-in ones) and, on a server linked to an account
// service, the layer the organization publishes. One resolution, admission
// or push takes one Snapshot and reads only it, so a change that arrives
// meanwhile is never half seen.
type Catalog interface {
	Snapshot() *Snapshot
}

// Snapshot is the catalog at one moment. It is never changed once made.
type Snapshot struct {
	cfg *config.ServerConfig
	// published is the organization's member in force (nil: none, which is
	// also the case once the list is not trusted).
	published *Member
	// hasUser reports whether the list the layer came with names a user
	// (nil: there is no list).
	hasUser func(string) bool

	// Digest is the SHA-256 of the published member's bytes (zero: no
	// member of version 1 held), and Revision its revision.
	Digest   [32]byte
	Revision uint64
	// Gen is the fan-out generation current when the snapshot was taken.
	Gen uint64
	// Received: the server has received published rules (its kept copy
	// holds a member of version 1, or the refusal marker exists). Marker:
	// the refusal marker exists.
	Received bool
	Marker   bool
	// Trusted: the list (and with it the layer) is trusted. A standalone
	// server's catalog is always trusted.
	Trusted bool
	// Refused is the code of the last failed pull when it was refused for
	// its rules ("": none).
	Refused string
}

// Lookup is the rule set name names, with its origin: the organization's,
// else the operator's, else the built-in one. With no published layer it is
// exactly the server's own set, else its built-in one.
func (s *Snapshot) Lookup(name string) (config.RuleSet, Origin, bool) {
	if s.published != nil {
		if set, ok := s.published.RuleSets[name]; ok {
			return publishedSet(name, set), OriginOrganization, true
		}
	}
	set, ok := s.cfg.NetworkRuleSet(name)
	if !ok {
		return config.RuleSet{}, "", false
	}
	if set.BuiltIn {
		return set, OriginBuiltIn, true
	}
	return set, OriginOperator, true
}

// publishedSet is a published set as a rule set holds it: an entry with
// paths or methods and no ports names its one port, 443, as a configured
// entry does (the config's ruleEntry).
func publishedSet(name string, set RuleSet) config.RuleSet {
	allow := make([]policy.Entry, 0, len(set.Allow))
	for _, e := range set.Allow {
		out := policy.Entry{Host: e.Host, Ports: slices.Clone(e.Ports), Paths: slices.Clone(e.Paths), Methods: slices.Clone(e.Methods)}
		if out.HasRequestRules() && len(out.Ports) == 0 {
			out.Ports = []int{policy.TerminatedPort}
		}
		allow = append(allow, out)
	}
	return config.RuleSet{Name: name, Allow: allow}
}

// Names are the names of every rule set the snapshot has, of every origin,
// sorted and each once.
func (s *Snapshot) Names() []string {
	names := config.BuiltinRuleSetNames()
	if s.cfg != nil && s.cfg.Network != nil {
		for n := range s.cfg.Network.RuleSets {
			names = append(names, n)
		}
	}
	if s.published != nil {
		for n := range s.published.RuleSets {
			names = append(names, n)
		}
	}
	return config.NormalizeRuleNames(names)
}

// OperatorNames are the names among names that the operator has a set of
// (network.rule_sets), sorted and each once (nil for none): what a gated
// shed stores beside its names at create (Shed.NetworkRulesServer), so that
// removing the operator's set never gives the shed a built-in set of the
// same name. They are read from the config alone, as a stored name is
// resolved (config.ShedRuleSet): a published set of the same name does not
// hide the operator's here.
func (s *Snapshot) OperatorNames(names []string) []string {
	var out []string
	for _, n := range config.NormalizeRuleNames(names) {
		if set, ok := s.cfg.NetworkRuleSet(n); ok && !set.BuiltIn {
			out = append(out, n)
		}
	}
	return out
}

// HasUser reports whether the list the published layer came with names
// user. A standalone server has no such list: false.
func (s *Snapshot) HasUser(name string) bool {
	return s.hasUser != nil && s.hasUser(name)
}

// UserOrigin is the origin of user name by the server's config (the
// config's UserOrigin).
func (s *Snapshot) UserOrigin(name string) string {
	return s.cfg.UserOrigin(name)
}

// People are the published settings for persons (nil: none published).
func (s *Snapshot) People() *People {
	if s.published == nil {
		return nil
	}
	p := s.published.People
	return &p
}

// CheckNames checks rule-set names a create asks for: at most MaxRuleSets
// names, each well formed and a set the snapshot has, and together at most
// config.MaxResolvedRuleEntries entries. The error names the first that is
// not (config.CheckNetworkRules' checks and words, over the snapshot).
func (s *Snapshot) CheckNames(names []string) error {
	if err := config.CheckRuleNameSyntax(names); err != nil {
		return err
	}
	var sets []config.RuleSet
	for _, n := range config.NormalizeRuleNames(names) {
		set, _, ok := s.Lookup(n)
		if !ok {
			return fmt.Errorf("rule set %q is not one this server has (it has %s)", n, config.JoinChoices(s.Names()))
		}
		sets = append(sets, set)
	}
	_, err := config.ResolveRuleSets(s.cfg.GateAudit(), sets)
	return err
}

// ShedSets are a gated shed's rule sets as the snapshot gives them: each of
// its names that gives it a set, in name order, with its entries, and the
// names that give it nothing (missing; plan 043 R7), sorted and each once.
// Its network_rules resolve with network_rules_server through the config
// alone (config.ShedRuleSet), exactly as on a server with no account
// service; its network_rules_organization resolve through the published
// layer alone (organizationSet), so a stored organization name never gives
// an operator or built-in set, and gives nothing once the organization has
// removed its set or the list is not trusted. A shed that is not gated has
// neither.
func (s *Snapshot) ShedSets(sh *config.Shed) (sets []config.RuleSet, missing []string) {
	if sh == nil || config.EffectiveNetworkProfile(sh.NetworkProfile) != config.NetworkProfileGated {
		return nil, nil
	}
	for _, n := range config.NormalizeRuleNames(sh.NetworkRules) {
		set, ok := s.cfg.ShedRuleSet(n, sh.NetworkRulesServer)
		if !ok {
			missing = append(missing, n)
			continue
		}
		sets = append(sets, set)
	}
	if len(sh.NetworkRulesOrganization) == 0 {
		return sets, missing
	}
	for _, n := range config.NormalizeRuleNames(sh.NetworkRulesOrganization) {
		set, ok := s.organizationSet(n)
		if !ok {
			missing = append(missing, n)
			continue
		}
		sets = append(sets, set)
	}
	// One name order over both lists (a stable sort: a name stored in both,
	// which no create writes, keeps its config set first).
	slices.SortStableFunc(sets, func(a, b config.RuleSet) int { return strings.Compare(a.Name, b.Name) })
	return sets, config.NormalizeRuleNames(missing)
}

// organizationSet is the set a shed's stored organization name n gives it:
// the published set of that name, and nothing else. A malformed name, a name
// the organization no longer publishes, and any name while no layer is in
// force (none published, or the list not trusted) give nothing.
func (s *Snapshot) organizationSet(n string) (config.RuleSet, bool) {
	if s.published == nil || policy.ValidateSetName(n) != nil {
		return config.RuleSet{}, false
	}
	set, ok := s.published.RuleSets[n]
	if !ok {
		return config.RuleSet{}, false
	}
	return publishedSet(n, set), true
}

// Missing are ShedSets' missing names alone: a shed record's
// network_rules_missing.
func (s *Snapshot) Missing(sh *config.Shed) []string {
	_, missing := s.ShedSets(sh)
	return missing
}

// ResolveShed resolves a gated shed's stored rule-set names into the gate's
// policy, and returns the names that gave it nothing (missing). Its
// network_rules resolve with network_rules_server through the config alone
// (config.ShedRuleSet): a name the shed recorded as the server's own set
// that the config now has only as a built-in gives nothing. Its
// network_rules_organization resolve through the published layer alone
// (ShedSets): a removed organization set gives nothing and never falls
// back to an operator or built-in set of the same name. The sets are
// deduplicated and bounded as config.ResolveRuleSets does. The operator's
// audit mode is in the policy unless AuditOff holds for the shed. A shed that is
// not gated is config.ErrNotGated; a gated shed with no names resolves to an
// empty allow list. On an error the shed must be given no policy, which
// leaves it closed.
func (s *Snapshot) ResolveShed(sh *config.Shed) (policy.Policy, []string, error) {
	if sh == nil || config.EffectiveNetworkProfile(sh.NetworkProfile) != config.NetworkProfileGated {
		return policy.Policy{}, nil, config.ErrNotGated
	}
	sets, missing := s.ShedSets(sh)
	pol, err := config.ResolveRuleSets(s.cfg.GateAudit() && !AuditOff(s, sh), sets)
	if err != nil {
		return policy.Policy{}, missing, fmt.Errorf("shed %s: %w", sh.Name, err)
	}
	return pol, missing, nil
}
