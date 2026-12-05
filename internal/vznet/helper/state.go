package helper

import (
	"encoding/json"
	"errors"
	"fmt"
	"net/netip"

	"github.com/charliek/shed/internal/gate"
	"github.com/charliek/shed/internal/gate/policy"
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
	if s.Mode != ModeIsolated && len(s.AllowCIDRs) > 0 {
		return nil, errors.New("shed state: allow_cidrs apply to isolated only")
	}
	for _, c := range s.AllowCIDRs {
		pfx, err := netip.ParsePrefix(c)
		if err != nil || !pfx.Addr().Is4() {
			return nil, fmt.Errorf("shed state: allow range %q is not an IPv4 prefix", c)
		}
		p.AllowCIDRs = append(p.AllowCIDRs, pfx.Masked())
	}
	if len(s.Upstreams) > MaxUpstreams {
		return nil, fmt.Errorf("shed state: %d upstream resolvers (at most %d)", len(s.Upstreams), MaxUpstreams)
	}
	for _, u := range s.Upstreams {
		ap, err := netip.ParseAddrPort(u)
		if err != nil || !ap.Addr().Unmap().Is4() || ap.Port() == 0 {
			return nil, fmt.Errorf("shed state: upstream resolver %q is not an IPv4 address and port", u)
		}
	}
	p.Upstreams = append([]string(nil), s.Upstreams...)
	return p, nil
}
