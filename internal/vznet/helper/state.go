package helper

import (
	"encoding/json"
	"errors"
	"fmt"
	"net/netip"

	"github.com/charliek/shed/internal/gate"
	"github.com/charliek/shed/internal/gate/policy"
	"github.com/charliek/shed/internal/gate/strictjson"
)

// The restricted modes a helper serves (an open shed has none).
const (
	ModeIsolated = "isolated"
	ModeGated    = "gated"
	ModeNone     = "none"
)

// MaxUpstreams bounds the resolvers a state carries (the gate's bound on its
// opt-in failover path).
const MaxUpstreams = 8

// ShedState is set_shed_state's parameters (plan 044 P3): everything the
// stack enforces for its shed. The holder stores it whole, before it passes
// it to the child, and generations strictly increase: an equal or older one
// is refused and changes nothing.
type ShedState struct {
	// Generation is 1 or more, and newer than the last the holder stored.
	Generation uint64 `json:"generation"`
	// Mode is isolated, gated or none.
	Mode string `json:"mode"`
	// Identity is the shed's incarnation (name and created_at), on every
	// audit line (043 R17). Required for isolated and gated.
	Identity gate.ShedIdentity `json:"identity"`
	// Policy is a gated shed's resolved policy (policy.Parse reads it).
	// Required for gated, refused otherwise.
	Policy json.RawMessage `json:"policy,omitempty"`
	// Audit is the audit switch (network.gate.audit); for gated it
	// overrides the policy's own.
	Audit bool `json:"audit"`
	// AllowCIDRs are network.allow_cidrs (IPv4 prefixes), for isolated
	// only.
	AllowCIDRs []string `json:"allow_cidrs,omitempty"`
	// Upstreams are the resolvers ("ip:port", IPv4); empty answers every
	// lookup SERVFAIL (V11).
	Upstreams []string `json:"upstreams,omitempty"`
	// Credentials are a gated shed's gate credential values (plan 045 G9):
	// "keep" or a list, as the Firecracker gate's. The holder stores no
	// "keep": it merges the values of its stored state for the same
	// incarnation (P2), so a child is only ever given a list. Absent: none.
	Credentials *gate.CredentialSet `json:"credentials,omitempty"`
	// CA is a gated shed's CA (absent: none).
	CA *gate.CAMaterial `json:"ca,omitempty"`
}

// ParsedState is a validated ShedState in Go types.
type ParsedState struct {
	Generation uint64
	Mode       string
	Identity   gate.ShedIdentity
	Gated      *policy.Policy
	Audit      bool
	AllowCIDRs []netip.Prefix
	Upstreams  []string
	// Credentials and CA are a gated state's, as given (Keep only before
	// the holder merged it).
	Credentials *gate.CredentialSet
	CA          *gate.CAMaterial
}

// Parse validates s and returns it in Go types.
func (s *ShedState) Parse() (*ParsedState, error) {
	if s.Generation == 0 {
		return nil, errors.New("shed state: generation 0 (generations start at 1)")
	}
	p := &ParsedState{Generation: s.Generation, Mode: s.Mode, Identity: s.Identity, Audit: s.Audit}
	switch s.Mode {
	case ModeIsolated, ModeGated:
		if s.Identity.Name == "" || s.Identity.CreatedAt.IsZero() {
			return nil, fmt.Errorf("shed state: a %s state needs the shed's name and created_at", s.Mode)
		}
	case ModeNone:
	default:
		return nil, fmt.Errorf("shed state: unknown mode %q", s.Mode)
	}
	hasPolicy := len(s.Policy) > 0 && string(s.Policy) != "null"
	if (s.Mode == ModeGated) != hasPolicy {
		return nil, errors.New("shed state: a gated state carries a policy, and only a gated one")
	}
	if hasPolicy {
		pol, err := policy.Parse(s.Policy)
		if err != nil {
			return nil, fmt.Errorf("shed state: %w", err)
		}
		p.Gated = pol
	}
	if s.Mode != ModeGated && (s.Credentials != nil || s.CA != nil) {
		return nil, errors.New("shed state: credentials and a CA apply to gated only")
	}
	// The gate's own checks (shared, secret-free reasons): an explicit list
	// is filtered to the policy's names and its values checked, so what the
	// holder stores is what the child's gate would hold; a CA that the gate
	// would refuse is refused here.
	if s.Credentials != nil {
		if s.Credentials.Keep {
			p.Credentials = &gate.CredentialSet{Keep: true}
		} else {
			kept, why := gate.CheckValues(p.Gated, s.Credentials.Values)
			if why != "" {
				return nil, fmt.Errorf("shed state: %s", why)
			}
			p.Credentials = &gate.CredentialSet{Values: kept}
		}
	}
	if s.CA != nil {
		if why := gate.CheckCA(s.CA); why != "" {
			return nil, fmt.Errorf("shed state: %s", why)
		}
		ca := *s.CA
		p.CA = &ca
	}
	if s.Mode != ModeIsolated && len(s.AllowCIDRs) > 0 {
		return nil, errors.New("shed state: allow_cidrs apply to isolated only")
	}
	// The errors name an entry by its index, never its text (P18d).
	for i, c := range s.AllowCIDRs {
		pfx, err := netip.ParsePrefix(c)
		if err != nil || !pfx.Addr().Is4() {
			return nil, fmt.Errorf("shed state: allow_cidrs[%d] is not an IPv4 prefix", i)
		}
		p.AllowCIDRs = append(p.AllowCIDRs, pfx.Masked())
	}
	if len(s.Upstreams) > MaxUpstreams {
		return nil, fmt.Errorf("shed state: %d upstream resolvers (at most %d)", len(s.Upstreams), MaxUpstreams)
	}
	for i, u := range s.Upstreams {
		ap, err := netip.ParseAddrPort(u)
		if err != nil || !ap.Addr().Unmap().Is4() || ap.Port() == 0 {
			return nil, fmt.Errorf("shed state: upstreams[%d] is not an IPv4 address and port", i)
		}
	}
	p.Upstreams = append([]string(nil), s.Upstreams...)
	return p, nil
}

// mergeKeep returns st as the holder stores it (plan 045 P2): an explicit
// list is the one Parse kept (filtered to the policy's names, checked); a
// "keep" credentials member is replaced by the values of prev, the stored
// state, when prev is the same incarnation, each only while st's policy
// binds its credential exactly as prev's did (gate.KeepsValue: the same
// placeholder and rules; a credential rebound under its name loses its
// value); by none otherwise. The word "keep" is never stored. ps is st
// parsed.
func mergeKeep(st *ShedState, prev *ShedState, ps *ParsedState) ShedState {
	out := *st
	pol := ps.Gated
	if st.Credentials == nil || !st.Credentials.Keep {
		out.Credentials = ps.Credentials
		return out
	}
	kept := []gate.CredentialValue{}
	if prev != nil && pol != nil && prev.Credentials != nil && !prev.Credentials.Keep &&
		prev.Identity.SameIncarnation(st.Identity) && len(prev.Policy) > 0 {
		// The stored state was validated when it was stored; one whose
		// policy does not parse now keeps nothing.
		if prevPol, err := policy.Parse(prev.Policy); err == nil {
			for _, v := range prev.Credentials.Values {
				if gate.KeepsValue(prevPol, pol, v.Name) {
					kept = append(kept, v)
				}
			}
		}
	}
	out.Credentials = &gate.CredentialSet{Values: kept}
	return out
}

// shedStateMembers are ShedState's members: the wire is read exactly
// (strictjson), so a repeated or case-variant member (a "credentials" given
// twice, say) is refused rather than read as one of its copies.
var shedStateMembers = []string{"generation", "mode", "identity", "policy", "audit", "allow_cidrs", "upstreams", "credentials", "ca"}

// UnmarshalJSON reads a shed state exactly: each member once and spelled
// exactly, the identity's too. No error quotes an unknown name or a value.
func (s *ShedState) UnmarshalJSON(data []byte) error {
	return strictjson.Fixed(s.unmarshal(data))
}

func (s *ShedState) unmarshal(data []byte) error {
	m, err := strictjson.Members(data, shedStateMembers...)
	if err != nil {
		return fmt.Errorf("shed state: %w", err)
	}
	if id, ok := m["identity"]; ok && !strictjson.IsNull(id) {
		if _, err := strictjson.Members(id, "name", "created_at", "id"); err != nil {
			return fmt.Errorf("shed state: identity: %w", err)
		}
	}
	type plain ShedState
	var p plain
	if err := decodeStrict(data, &p); err != nil {
		return fmt.Errorf("shed state: %w", err)
	}
	*s = ShedState(p)
	return nil
}
