package control

import (
	"encoding/json"
	"fmt"
	"net/netip"
	"slices"
	"strconv"
	"strings"

	"github.com/charliek/shed/internal/config"
	"github.com/charliek/shed/internal/gate"
	"github.com/charliek/shed/internal/gate/policy"
	"github.com/charliek/shed/internal/netrules"
)

// StateShed is one running gated shed for BuildSetState: its source IPv4
// address and its record (name, created_at, id, mode and rule-set names).
type StateShed struct {
	Addr netip.Addr
	Shed *config.Shed
	// Gate is the shed's gate credentials and CA (plan 045 P2, P3), nil
	// for none: attached to its own state after the policy cache, which
	// holds only what its rule sets resolve to.
	Gate *ShedGate
}

// ShedGate is what one shed's state carries besides its rule sets (plan
// 045 G9, P2, P3): its gate credentials (the policy's credentials member:
// names, placeholders and rules, never a value), their values ("keep" or a
// list) and its CA. Built per shed, never cached across sheds.
type ShedGate struct {
	Credentials []policy.Credential
	Values      *gate.CredentialSet
	CA          *gate.CAMaterial
	// Seq is the server's own bookkeeping, never sent: the sequence number
	// of the request whose answer Values carries, which the server takes
	// back once the gate acknowledged them (lifecycle.Manager.Pushed).
	Seq uint64
	// Withheld is the server's own bookkeeping, never sent: this state
	// withholds the shed's gate credentials (none carried), which counts
	// only once the gate acknowledged it (lifecycle.Manager.Pushed).
	Withheld bool
	// Removal is the server's own bookkeeping, never sent: the source
	// change whose removal of the values this state carries
	// (gatecred.Gate.Removal), done once the gate acknowledged it
	// (lifecycle.Manager.Pushed).
	Removal uint64
}

// BuiltState is a set_state BuildSetState assembled.
type BuiltState struct {
	// Message is the encoded request, ready to send.
	Message []byte
	// Params is what Message carries.
	Params *SetStateParams
	// Missing are, per shed, the rule-set names that gave it nothing (plan
	// 043 R7): the caller logs them.
	Missing map[netip.Addr][]string
	// Unresolved are the sheds whose policy could not be resolved (too many
	// entries, say). They are left out of the state, so the gate closes
	// them; the caller reports why.
	Unresolved map[netip.Addr]error
}

// policyOverhead bounds the bytes of a policy's fixed members; entryOverhead
// and setOverhead bound what one allow entry and one set name add besides
// their host or name and ports; listOverhead what an entry's paths or
// methods member adds besides its items, and itemOverhead what one item
// adds besides its text; indexOverhead what an entry's sets member adds
// besides its indices, each at most two digits and a comma (MaxSets).
const (
	policyOverhead = 96
	entryOverhead  = 32
	setOverhead    = 4
	listOverhead   = 16
	itemOverhead   = 4
	indexOverhead  = 10
)

// policyBound bounds the encoded size of p without encoding it. Host names
// and set names are validated ASCII with nothing JSON escapes; a port is at
// most five digits and a comma; the only character of a path pattern or a
// method that JSON escapes is '&' (six bytes).
func policyBound(p *policy.Policy) int {
	n := policyOverhead
	for _, s := range p.Sets {
		n += setOverhead + len(s)
	}
	for _, e := range p.Allow {
		n += entryOverhead + len(e.Host) + 6*len(e.Ports) + indexOverhead + 3*len(e.Sets)
		if len(e.Paths) > 0 {
			n += listOverhead
		}
		for _, path := range e.Paths {
			n += itemOverhead + len(path) + 5*strings.Count(path, "&")
		}
		if len(e.Methods) > 0 {
			n += listOverhead
		}
		for _, m := range e.Methods {
			n += itemOverhead + len(m) + 5*strings.Count(m, "&")
		}
	}
	return n
}

// BuildSetState assembles the set_state request id with the given
// generation for the running gated sheds: it resolves each shed's policy
// from snap (the one snapshot of the rule-set catalog this push reads),
// budgets it against what is left of MaxMessageBytes before it encodes it,
// and encodes the whole request. Sheds with the same rule-set names from
// the same origins share one resolution and one encoded policy; a shed's own gate
// credentials, values and CA (StateShed.Gate) are attached after it, to
// that shed's state alone, and count against the limit. As soon as the state
// would pass the limit it stops, resolving and encoding nothing more, with a
// *StateTooLargeError: a state is sent whole or not at all, and the caller
// must then close the gated sheds' traffic (see StateTooLargeError).
//
// A shed whose policy cannot be resolved is left out (closed) and reported
// in Unresolved. Two sheds at one address are an error.
func BuildSetState(snap *netrules.Snapshot, id, generation uint64, sheds []StateShed) (*BuiltState, error) {
	auditOff := func(sh *config.Shed) bool { return netrules.AuditOff(snap, sh) }
	return buildSetState(snap.ResolveShed, auditOff, id, generation, sheds, MaxMessageBytes)
}

// resolved is one resolution, shared by the sheds with the same key
// (resolutionKey).
type resolved struct {
	pol     policy.Policy
	raw     json.RawMessage
	missing []string
	err     error
}

// auditOff reports whether the operator's audit is off for a shed's policy
// (netrules.AuditOff; nil: never), which its resolution key must hold.
func buildSetState(resolve func(*config.Shed) (policy.Policy, []string, error), auditOff func(*config.Shed) bool, id, generation uint64, sheds []StateShed, limit int) (*BuiltState, error) {
	order := slices.Clone(sheds)
	slices.SortFunc(order, func(a, b StateShed) int { return a.Addr.Compare(b.Addr) })
	out := &BuiltState{
		Params:     &SetStateParams{Generation: generation, Sheds: make(map[netip.Addr]gate.ShedState, len(order))},
		Missing:    map[netip.Addr][]string{},
		Unresolved: map[netip.Addr]error{},
	}
	cache := map[string]*resolved{}
	used := setStateOverhead
	for i, s := range order {
		if i > 0 && order[i-1].Addr == s.Addr {
			return nil, fmt.Errorf("control: set_state: two sheds at %s", s.Addr)
		}
		if s.Shed == nil {
			return nil, fmt.Errorf("control: set_state: no record for the shed at %s", s.Addr)
		}
		ident := gate.ShedIdentity{Name: s.Shed.Name, CreatedAt: s.Shed.CreatedAt, ID: s.Shed.ID}
		identJSON, err := json.Marshal(ident)
		if err != nil {
			return nil, fmt.Errorf("control: set_state: %s: %w", s.Addr, err)
		}
		key := resolutionKey(s.Shed, auditOff != nil && auditOff(s.Shed))
		r := cache[key]
		if r == nil {
			r = &resolved{}
			pol, missing, err := resolve(s.Shed)
			r.missing, r.err = missing, err
			if err == nil {
				// The budget is checked before the policy is encoded, so a
				// state over the limit never holds more than one policy
				// past what fits.
				if bound := used + shedOverhead + len(s.Addr.String()) + len(identJSON) + policyBound(&pol); bound > limit {
					return nil, &StateTooLargeError{Bytes: bound, Limit: limit, Sheds: len(order), Assembled: len(out.Params.Sheds)}
				}
				if r.raw, err = json.Marshal(pol); err != nil {
					return nil, fmt.Errorf("control: set_state: %s: %w", s.Addr, err)
				}
				r.pol = pol
			}
			cache[key] = r
		}
		if len(r.missing) > 0 {
			out.Missing[s.Addr] = slices.Clone(r.missing)
		}
		if r.err != nil {
			out.Unresolved[s.Addr] = r.err
			continue
		}
		st := gate.ShedState{Identity: ident, Policy: r.raw}
		if g := s.Gate; g != nil {
			// This shed's own members (P3): its credentials go into a copy
			// of the cached policy, encoded for it alone, and its values
			// and CA beside the policy.
			if len(g.Credentials) > 0 {
				pol := r.pol
				pol.Credentials = g.Credentials
				raw, err := json.Marshal(pol)
				if err != nil {
					return nil, fmt.Errorf("control: set_state: %s: the policy does not encode", s.Addr)
				}
				st.Policy = raw
			}
			st.Credentials, st.CA = g.Values, g.CA
		}
		secrets, err := secretsBytes(st)
		if err != nil {
			return nil, fmt.Errorf("control: set_state: %s: %w", s.Addr, err)
		}
		used += shedOverhead + len(s.Addr.String()) + len(identJSON) + len(st.Policy) + secrets
		if used > limit {
			return nil, &StateTooLargeError{Bytes: used, Limit: limit, Sheds: len(order), Assembled: len(out.Params.Sheds)}
		}
		out.Params.Sheds[s.Addr] = st
	}
	msg, err := encodeSetState(id, out.Params, limit)
	if err != nil {
		return nil, err
	}
	out.Message = msg
	return out, nil
}

// The origins a resolution key gives a stored name: one the shed recorded
// as the operator's own set (network_rules_server), which never resolves to
// a set of another origin; one it did not, which resolves to the
// operator's set or else the built-in one; and one it stored as the
// organization's (network_rules_organization), which resolves to the
// published set alone.
const (
	keyOperator          = "operator"
	keyOperatorOrBuiltIn = "operator_or_built_in"
	keyOrganization      = "organization"
)

// resolutionKey is what a shed's resolution reads of its record (the
// snapshot is the same for every shed of one build): its mode, each of
// its rule-set names with the origin it was stored with, from all three
// stored lists, and whether the operator's audit is off for it (a bound
// shed on a server that has received published rules, plan 047 §3.3.7).
// Two sheds with a name of one spelling from different origins, or with
// the same names and different audit, never share a resolution. Stored names are not checked on this
// path (a malformed one gives nothing), so each is quoted whole
// (strconv.Quote, which keeps every byte apart), never joined with a
// separator a name could hold.
func resolutionKey(sh *config.Shed, auditOff bool) string {
	var b strings.Builder
	b.WriteString(strconv.Quote(sh.NetworkProfile))
	if auditOff {
		b.WriteString(" audit:off")
	}
	for _, n := range config.NormalizeRuleNames(sh.NetworkRules) {
		origin := keyOperatorOrBuiltIn
		if slices.Contains(sh.NetworkRulesServer, n) {
			origin = keyOperator
		}
		b.WriteString(" " + strconv.Quote(n) + ":" + origin)
	}
	for _, n := range config.NormalizeRuleNames(sh.NetworkRulesOrganization) {
		b.WriteString(" " + strconv.Quote(n) + ":" + keyOrganization)
	}
	return b.String()
}
