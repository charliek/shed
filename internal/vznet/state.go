package vznet

import (
	"errors"
	"fmt"
	"net"
	"net/netip"
	"time"

	"github.com/charliek/shed/internal/gate"
	"github.com/charliek/shed/internal/gate/policy"
)

// The helper's link (plan 044 §3.2): one private /24, the same for every
// shed and routed nowhere.
var (
	// Subnet is the link's network.
	Subnet = netip.MustParsePrefix("192.168.127.0/24")
	// GatewayIP is the stack's own address: the guest's router, DNS server
	// and NTP server.
	GatewayIP = netip.MustParseAddr("192.168.127.1")
	// GuestIP is the one address DHCP leases.
	GuestIP = netip.MustParseAddr("192.168.127.2")
	// GatewayMAC is the stack's link address, one fixed value for every
	// helper (P5): a replaced child keeps the guest's ARP entry valid.
	GatewayMAC = net.HardwareAddr{0x02, 0x73, 0x68, 0x65, 0x64, 0x01}
)

const (
	// MTU is the link's MTU (DHCP option 26).
	MTU = 1500
	// LeaseTime is DHCP's lease.
	LeaseTime = 24 * time.Hour
	// TimeWait is the stack's TCP TIME_WAIT (the spike: 60 s exhausts the
	// guest's ports under load).
	TimeWait = time.Second
	// MaxDatagram is macOS's net.local.dgram.maxdgram: no frame on the
	// link is larger (S0).
	MaxDatagram = 2048

	ethHeaderLen = 14
	// maxFrame is the largest frame the MTU allows.
	maxFrame = MTU + ethHeaderLen
)

// Mode is a restricted shed's network mode.
type Mode string

// The restricted modes (an open shed has no helper).
const (
	ModeIsolated Mode = "isolated"
	ModeGated    Mode = "gated"
	ModeNone     Mode = "none"
)

// State is everything the stack enforces for its shed: the helper's
// set_shed_state (plan 044 P3). Generations strictly increase.
type State struct {
	Generation uint64
	Mode       Mode
	// Identity is the shed's incarnation (name and created_at), on every
	// audit line (R17). Required for isolated and gated.
	Identity gate.ShedIdentity
	// Gated is a gated shed's resolved policy (its rule sets). Required for
	// gated, refused otherwise.
	Gated *policy.Policy
	// Audit is the audit switch (network.gate.audit): for gated it is the
	// policy's Audit, whatever the policy says.
	Audit bool
	// AllowCIDRs are network.allow_cidrs, for isolated only.
	AllowCIDRs []netip.Prefix
	// Upstreams are the resolvers the gate asks ("ip:port"); empty answers
	// every lookup SERVFAIL (V11).
	Upstreams []string
	// Credentials and CA are a gated shed's gate credential values and CA
	// (plan 045 G9), for gated only.
	Credentials *gate.CredentialSet
	CA          *gate.CAMaterial
}

// ErrStaleGeneration is wrapped by Apply's refusal of a generation that is
// not newer than the last one applied.
var ErrStaleGeneration = errors.New("vznet: stale generation")

// maxUpstreams is the gate's bound on the opt-in failover path.
const maxUpstreams = 8

// validate checks st on its own.
func (st *State) validate() error {
	if st.Generation == 0 {
		return errors.New("vznet: a state needs a generation from 1")
	}
	switch st.Mode {
	case ModeIsolated, ModeGated:
		if st.Identity.Name == "" || st.Identity.CreatedAt.IsZero() {
			return fmt.Errorf("vznet: a %s state needs the shed's name and created_at", st.Mode)
		}
	case ModeNone:
	default:
		return fmt.Errorf("vznet: unknown mode %q", st.Mode)
	}
	if (st.Mode == ModeGated) != (st.Gated != nil) {
		return errors.New("vznet: a gated policy is carried by a gated state, and only by one")
	}
	if st.Mode != ModeIsolated && len(st.AllowCIDRs) > 0 {
		return errors.New("vznet: allow_cidrs apply to isolated only")
	}
	if st.Mode != ModeGated && (st.Credentials != nil || st.CA != nil) {
		return errors.New("vznet: credentials and a CA apply to gated only")
	}
	for _, p := range st.AllowCIDRs {
		if !p.IsValid() || !p.Addr().Is4() {
			return fmt.Errorf("vznet: allow range %s is not an IPv4 prefix", p)
		}
	}
	if len(st.Upstreams) > maxUpstreams {
		return fmt.Errorf("vznet: %d upstream resolvers (at most %d)", len(st.Upstreams), maxUpstreams)
	}
	for _, u := range st.Upstreams {
		ap, err := netip.ParseAddrPort(u)
		if err != nil || !ap.Addr().Unmap().Is4() || ap.Port() == 0 {
			return fmt.Errorf("vznet: upstream resolver %q is not an IPv4 address and port", u)
		}
	}
	return nil
}

// gateSheds is st as the gate's state: one shed at GuestIP for isolated and
// gated, none for none (the gate then refuses everything).
func (st *State) gateSheds() map[netip.Addr]gate.ShedSpec {
	switch st.Mode {
	case ModeGated:
		pol := *st.Gated
		pol.Audit = st.Audit
		return map[netip.Addr]gate.ShedSpec{GuestIP: {Identity: st.Identity, Gated: &pol, Credentials: st.Credentials, CA: st.CA}}
	case ModeIsolated:
		return map[netip.Addr]gate.ShedSpec{GuestIP: {Identity: st.Identity, Isolated: &gate.IsolatedPolicy{AllowCIDRs: st.AllowCIDRs}}}
	}
	return map[netip.Addr]gate.ShedSpec{}
}
