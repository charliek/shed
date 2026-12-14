package netpolicy

import (
	"fmt"
	"net"
	"net/netip"
	"regexp"
	"slices"
	"sort"
	"strings"

	"github.com/charliek/shed/internal/gate/gatetest"
	"github.com/charliek/shed/internal/netpolicy/blocklist"
)

// Shed is one shed's entry in the rule set. A guarded shed (a non-open
// Profile) is in the guarded sets; a closed shed (none) is a guarded shed
// whose address is also in closed4, a gated one, in gated4. An open shed is
// in the open sets only: its address is bound to its TAP at layer 2 (the
// bridge table's from_open), and nothing else is rendered for it.
type Shed struct {
	// Name is the shed name (bookkeeping only; never rendered).
	Name string
	// TAP is the host-side interface the guest's NIC is attached to.
	TAP string
	// MAC is the guest NIC's MAC address.
	MAC string
	// IP is the guest's IPv4 address on the bridge.
	IP string
	// Profile is the shed's network profile.
	Profile Profile
	// P9Ports are the shed's own 9P server ports on the gateway (its server
	// mounts and project mounts, while they are open).
	P9Ports []uint16
}

// HostPorts is the set of gateway TCP ports the shed may reach: its 9P
// ports, sorted and without duplicates.
func (s Shed) HostPorts() []uint16 {
	seen := map[uint16]bool{}
	var out []uint16
	add := func(p uint16) {
		if p != 0 && !seen[p] {
			seen[p] = true
			out = append(out, p)
		}
	}
	for _, p := range s.P9Ports {
		add(p)
	}
	sort.Slice(out, func(i, j int) bool { return out[i] < out[j] })
	return out
}

// Config is the server-level input to the rule set.
type Config struct {
	// ServerName is the server's `name:`; it names the tables.
	ServerName string
	// Owner is the server's identity on this host (OwnerIdentity of its
	// state directory), written beside the tables' claim: a server that
	// finds another's there while the tables exist touches no table. ""
	// checks nothing (tests).
	Owner string
	// Bridge is the Linux bridge the TAPs are attached to.
	Bridge string
	// Gateway is the bridge's own IPv4 address (the guests' gateway).
	Gateway string
	// AllowCIDRs are IPv4 ranges a guarded shed may reach although they are
	// in the blocked ranges (network.allow_cidrs). Forwarded traffic only.
	AllowCIDRs []string
	// Gate are the gate's ports on the gateway (network.gate.ports), where a
	// gated shed's traffic is redirected. Needed only when a gated shed is
	// rendered.
	Gate GatePorts
	// GateUID is the gate's user (network.gate.user), whose own traffic
	// is held to the blocked ranges after the host's NAT (gate_egress).
	// 0 when that user does not exist: then no gate can run (the server
	// refuses to start one), and the chain is not rendered. Never root's.
	GateUID uint32
	// GateUpstreams are the resolvers the gate asks: its only exceptions
	// to gate_egress (their address and port, TCP and UDP).
	GateUpstreams []netip.AddrPort
	// GateTestUpstreams are a gatetest build's fake upstreams (plan 045
	// G16, C5: the address and port network.gate.test.hosts maps a name
	// to, on the server's own host), excepted from gate_egress after the
	// resolvers and ahead of its refusal of the host's own addresses and
	// the blocked ranges: TCP only, and only as the destination the gate
	// dialled and the one its packets carry after the host's NAT (address
	// and port, both). Rendered only by a binary built with the gatetest
	// tag (gatetest.Built): every other build, every release included,
	// leaves them out, whatever the field holds.
	GateTestUpstreams []netip.AddrPort
}

// gateTestEgress are a gatetest build's fake upstreams that gate_egress
// lets the gate dial (none in any other build): each once, and none that
// is also a resolver (whose exception already covers it).
func (cfg Config) gateTestEgress() []netip.AddrPort {
	if !gatetest.Built() {
		return nil
	}
	var out []netip.AddrPort
	for _, u := range cfg.GateTestUpstreams {
		if !slices.Contains(cfg.GateUpstreams, u) && !slices.Contains(out, u) {
			out = append(out, u)
		}
	}
	return out
}

// addrFamily is an address's nft family keyword (ip or ip6) and the
// address unmapped.
func addrFamily(u netip.AddrPort) (string, netip.Addr) {
	a := u.Addr().Unmap()
	if a.Is4() {
		return "ip", a
	}
	return "ip6", a
}

// GatePorts are the gate's listening ports on the bridge's gateway address
// (plan 043 R5): TCP to port 80 goes to HTTP, to 443 to TLS, to any other
// port to TCP, and every port-53 packet (UDP and TCP) to DNS.
type GatePorts struct {
	HTTP, TLS, TCP, DNS uint16
}

// valid checks that every port is set and no two are the same.
func (p GatePorts) valid() error {
	ports := []uint16{p.HTTP, p.TLS, p.TCP, p.DNS}
	for i, a := range ports {
		if a == 0 {
			return fmt.Errorf("netpolicy: a gated shed needs the gate's ports (http %d, tls %d, tcp %d, dns %d)", p.HTTP, p.TLS, p.TCP, p.DNS)
		}
		for _, b := range ports[i+1:] {
			if a == b {
				return fmt.Errorf("netpolicy: the gate's ports must differ (http %d, tls %d, tcp %d, dns %d)", p.HTTP, p.TLS, p.TCP, p.DNS)
			}
		}
	}
	return nil
}

// The fence's own redirects carry a connection mark naming the gate's
// listener they chose, in a bit range of their own (gateMarkMask): set in
// to_gate with every other bit of the mark kept (other tools use the
// connection mark too), and required, for that listener's port alone, by
// gated_in and gated_out. A connection another table redirected to one of
// the gate's ports (no mark, or another listener's) is refused, also once
// this server's tables come back after it was made without them: its
// original port may not be the one that listener is for (a TLS connection
// put on the generic TCP listener carries any server name).
//
// The bits of gateMarkMask are reserved for shed's fence on a Firecracker
// host (docs/reference/network.md). A host tool that writes, clears or
// restores them (a save and restore of the whole mark, an unmasked `ct mark
// set`) makes gated sheds' connections to the gate fail: they are closed,
// never let through. A guest cannot set a connection mark; only another
// table on the host (root) can.
const (
	gateMarkMask uint32 = 0x0f000000
	gateMarkDNS  uint32 = 0x01000000
	gateMarkHTTP uint32 = 0x02000000
	gateMarkTLS  uint32 = 0x03000000
	gateMarkTCP  uint32 = 0x04000000
)

// markSet sets the listener's value in the gate's bits of the connection
// mark and keeps the others, as nft lists it (it folds the value's bits
// into the and-mask).
func markSet(v uint32) string {
	return fmt.Sprintf("ct mark set ct mark & 0x%08x | 0x%08x", ^gateMarkMask|v, v)
}

// markIs matches a connection whose gate bits name the listener.
func markIs(v uint32) string {
	return fmt.Sprintf("ct mark & 0x%08x == 0x%08x", gateMarkMask, v)
}

// gateListener is one of the gate's TCP stream listeners: its port and its
// mark.
type gateListener struct {
	port uint16
	mark uint32
}

// streamListeners are the gate's HTTP, TLS and generic TCP listeners.
func (p GatePorts) streamListeners() []gateListener {
	return []gateListener{{p.HTTP, gateMarkHTTP}, {p.TLS, gateMarkTLS}, {p.TCP, gateMarkTCP}}
}

// BlockedCIDRs are the IPv4 ranges a guarded shed may not reach through the
// host (blocklist.CIDRs, which the gate's dial guard refuses too).
var BlockedCIDRs = blocklist.CIDRs

var nonTableByte = regexp.MustCompile(`[^A-Za-z0-9_]`)

// TableName is the name of both of a server's tables: "shed_" plus the
// server name with every byte outside [A-Za-z0-9_] replaced by "_"
// ("mini3-dev" gives "shed_mini3_dev").
func TableName(serverName string) string {
	return "shed_" + nonTableByte.ReplaceAllString(serverName, "_")
}

// ifnamePattern is what an interface name rendered into the rule set may look
// like (Linux allows at most 15 bytes; the rest keeps the script well-formed).
var ifnamePattern = regexp.MustCompile(`^[A-Za-z0-9_.-]{1,15}$`)

// macPattern is a colon-separated 48-bit MAC address.
var macPattern = regexp.MustCompile(`^[0-9A-Fa-f]{2}(:[0-9A-Fa-f]{2}){5}$`)

func ipv4(s, what string) (string, error) {
	ip := net.ParseIP(strings.TrimSpace(s))
	if ip == nil || ip.To4() == nil {
		return "", fmt.Errorf("netpolicy: %s %q is not an IPv4 address", what, s)
	}
	return ip.To4().String(), nil
}

// uncoveredNets returns nets, in order, without each entry another one covers
// (a duplicate keeps its first occurrence). Two CIDRs are either nested or
// disjoint, so what is left has no overlap: nft refuses overlapping elements
// in an interval set without auto-merge ("conflicting intervals"), and
// allow_cidrs may list 10.0.0.0/8 beside 10.20.0.0/16.
func uncoveredNets(nets []*net.IPNet) []*net.IPNet {
	var out []*net.IPNet
	for i, n := range nets {
		nOnes, _ := n.Mask.Size()
		covered := false
		for j, o := range nets {
			if i == j || !o.Contains(n.IP) {
				continue
			}
			if oOnes, _ := o.Mask.Size(); oOnes < nOnes || (oOnes == nOnes && j < i) {
				covered = true
				break
			}
		}
		if !covered {
			out = append(out, n)
		}
	}
	return out
}

// guardedSheds validates and returns the guarded sheds, sorted by name.
func guardedSheds(sheds []Shed) ([]Shed, error) {
	return selectSheds(sheds, Profile.Guarded)
}

// openSheds validates and returns the open sheds, sorted by name.
func openSheds(sheds []Shed) ([]Shed, error) {
	return selectSheds(sheds, func(p Profile) bool { return !p.Guarded() })
}

// selectSheds validates and returns the sheds whose mode keep accepts,
// sorted by name, each with its address and MAC in canonical form.
func selectSheds(sheds []Shed, keep func(Profile) bool) ([]Shed, error) {
	var out []Shed
	for _, s := range sheds {
		if !keep(s.Profile) {
			continue
		}
		v, err := checkShed(s)
		if err != nil {
			return nil, err
		}
		out = append(out, v)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Name < out[j].Name })
	return out, nil
}

// checkShed validates a shed's TAP, MAC and address (what is rendered into
// the rule set) and returns it with the address and MAC in canonical form.
func checkShed(s Shed) (Shed, error) {
	if !ifnamePattern.MatchString(s.TAP) {
		return s, fmt.Errorf("netpolicy: shed %q: invalid TAP name %q", s.Name, s.TAP)
	}
	if !macPattern.MatchString(s.MAC) {
		return s, fmt.Errorf("netpolicy: shed %q: invalid MAC %q", s.Name, s.MAC)
	}
	ip, err := ipv4(s.IP, "shed "+s.Name+" IP")
	if err != nil {
		return s, err
	}
	s.IP = ip
	s.MAC = strings.ToLower(s.MAC)
	return s, nil
}

// elements renders a set's elements clause, or nothing for an empty set (nft
// refuses `elements = { }`).
func elements(b *strings.Builder, indent string, elems []string) {
	if len(elems) == 0 {
		return
	}
	fmt.Fprintf(b, "%selements = { %s }\n", indent, strings.Join(elems, ", "))
}

// Render returns one `nft -f -` script that atomically replaces both of the
// server's tables with the rule set for sheds (each table is added, then
// deleted, then defined: the add makes the delete safe when the table is
// absent, and the whole script is one transaction). An open shed gets its
// address binding only (the bridge table's open sets).
func Render(cfg Config, sheds []Shed) (string, error) {
	return render(cfg, sheds, ruleKinds{})
}

// ruleKinds are the optional parts of a rule set that render emits even
// when sheds has no shed that needs them (a held Manager compares a kept
// table's chains with them, see Manager.Hold).
type ruleKinds struct {
	// closed: closed4 and the closed sheds' rules.
	closed bool
	// gated: gated4, the redirect to the gate and the gated sheds' rules.
	gated bool
	// open: the open sets and the open sheds' address binding.
	open bool
}

// render is Render, with the parts in force rendered whatever sheds holds.
func render(cfg Config, sheds []Shed, force ruleKinds) (string, error) {
	if !ifnamePattern.MatchString(cfg.Bridge) {
		return "", fmt.Errorf("netpolicy: invalid bridge name %q", cfg.Bridge)
	}
	gw, err := ipv4(cfg.Gateway, "gateway")
	if err != nil {
		return "", err
	}
	var allowNets []*net.IPNet
	for _, c := range cfg.AllowCIDRs {
		ip, n, err := net.ParseCIDR(strings.TrimSpace(c))
		if err != nil || ip.To4() == nil {
			return "", fmt.Errorf("netpolicy: allow_cidrs entry %q is not an IPv4 CIDR", c)
		}
		allowNets = append(allowNets, n)
	}
	var allow []string
	for _, n := range uncoveredNets(allowNets) {
		allow = append(allow, n.String())
	}
	guarded, err := guardedSheds(sheds)
	if err != nil {
		return "", err
	}
	open, err := openSheds(sheds)
	if err != nil {
		return "", err
	}

	var ports, ips, macs, addr4, hostAllow, closed, closedPorts, closedHostAllow, gated, gatedPorts []string
	for _, s := range guarded {
		ports = append(ports, fmt.Sprintf("%q", s.TAP))
		ips = append(ips, s.IP)
		macs = append(macs, s.MAC)
		addr4 = append(addr4, fmt.Sprintf("%q . %s . %s", s.TAP, s.MAC, s.IP))
		var allowed []string
		for _, p := range s.HostPorts() {
			allowed = append(allowed, fmt.Sprintf("%s . %d", s.IP, p))
		}
		hostAllow = append(hostAllow, allowed...)
		if s.Profile.Closed() {
			closed = append(closed, s.IP)
			closedPorts = append(closedPorts, fmt.Sprintf("%q", s.TAP))
			closedHostAllow = append(closedHostAllow, allowed...)
		}
		if s.Profile == Gated {
			gated = append(gated, s.IP)
			gatedPorts = append(gatedPorts, fmt.Sprintf("%q", s.TAP))
		}
	}
	var openPorts, openIPs, openMACs, openPortMAC, openAddr4 []string
	for _, s := range open {
		openPorts = append(openPorts, fmt.Sprintf("%q", s.TAP))
		openIPs = append(openIPs, s.IP)
		openMACs = append(openMACs, s.MAC)
		openPortMAC = append(openPortMAC, fmt.Sprintf("%q . %s", s.TAP, s.MAC))
		openAddr4 = append(openAddr4, fmt.Sprintf("%q . %s . %s", s.TAP, s.MAC, s.IP))
	}
	anyClosed := force.closed || len(closed) > 0
	anyGated := force.gated || len(gated) > 0
	anyOpen := force.open || len(open) > 0
	if anyGated {
		if err := cfg.Gate.valid(); err != nil {
			return "", err
		}
	}

	table := TableName(cfg.ServerName)
	br := fmt.Sprintf("%q", cfg.Bridge)
	var b strings.Builder
	fmt.Fprintf(&b, "# shed-server network policy for server %q (generated; do not edit)\n", cfg.ServerName)
	fmt.Fprintf(&b, "add table bridge %s\ndelete table bridge %s\n", table, table)
	fmt.Fprintf(&b, "add table inet %s\ndelete table inet %s\n\n", table, table)

	// L2: anti-spoofing keyed on the claimed address (IP and MAC), and
	// guest-to-guest. A frame from an unguarded port with a guarded shed's
	// source MAC is dropped whatever it carries: the bridge learns source
	// MACs after prerouting, so letting it through would move that MAC's FDB
	// entry to the other port, and traffic for the guarded shed (the host's
	// replies included) would be delivered there.
	//
	// A VLAN-tagged frame (802.1Q or 802.1ad, a priority tag with VLAN ID 0
	// included) is dropped first, from every port of the bridge: the
	// receive path takes the outer tag off before the bridge sees the frame
	// (Linux v6.12 net/core/dev.c, __netif_receive_skb_core calls
	// skb_vlan_untag for either ethertype), and nft's `ether type` reads it
	// back from the frame's metadata (net/netfilter/nft_payload.c,
	// nft_payload_copy_vlan), so the frame shows the tag's ethertype, not
	// ARP or IPv4, and passes every check keyed on `ether type arp` or
	// `ether type ip`. With VLAN ID 0 the host's stack then takes it as
	// untagged ARP or IPv4 (dev.c: with no VLAN device for ID 0 the tag is
	// cleared and the frame delivered as it is), so the address checks
	// would not hold. No shed and no other server's port on a shed bridge sends
	// tagged frames. The drop applies to every shed, guarded ones included:
	// before it, a tagged frame from an open shed or another server's port
	// passed the guarded sheds' address checks the same way.
	fmt.Fprintf(&b, "table bridge %s {\n", table)
	b.WriteString("\tset guarded_ports {\n\t\ttype ifname\n")
	elements(&b, "\t\t", ports)
	b.WriteString("\t}\n\tset guarded_ip4 {\n\t\ttype ipv4_addr\n")
	elements(&b, "\t\t", ips)
	b.WriteString("\t}\n\tset guarded_macs {\n\t\ttype ether_addr\n")
	elements(&b, "\t\t", macs)
	b.WriteString("\t}\n\tset addr4 {\n\t\ttype ifname . ether_addr . ipv4_addr\n")
	elements(&b, "\t\t", addr4)
	b.WriteString("\t}\n")
	if anyClosed {
		b.WriteString("\tset closed_ip4 {\n\t\ttype ipv4_addr\n")
		elements(&b, "\t\t", closed)
		b.WriteString("\t}\n\tset closed_ports {\n\t\ttype ifname\n")
		elements(&b, "\t\t", closedPorts)
		b.WriteString("\t}\n\tset closed_host_allow {\n\t\ttype ipv4_addr . inet_service\n")
		elements(&b, "\t\t", closedHostAllow)
		b.WriteString("\t}\n")
	}
	if anyGated {
		b.WriteString("\tset gated_ports {\n\t\ttype ifname\n")
		elements(&b, "\t\t", gatedPorts)
		b.WriteString("\t}\n")
	}
	if anyOpen {
		b.WriteString("\tset open_ports {\n\t\ttype ifname\n")
		elements(&b, "\t\t", openPorts)
		b.WriteString("\t}\n\tset open_ip4 {\n\t\ttype ipv4_addr\n")
		elements(&b, "\t\t", openIPs)
		b.WriteString("\t}\n\tset open_macs {\n\t\ttype ether_addr\n")
		elements(&b, "\t\t", openMACs)
		b.WriteString("\t}\n\tset open_port_mac {\n\t\ttype ifname . ether_addr\n")
		elements(&b, "\t\t", openPortMAC)
		b.WriteString("\t}\n\tset open_addr4 {\n\t\ttype ifname . ether_addr . ipv4_addr\n")
		elements(&b, "\t\t", openAddr4)
		b.WriteString("\t}\n")
	}
	b.WriteString("\tchain pre {\n\t\ttype filter hook prerouting priority filter; policy accept;\n")
	fmt.Fprintf(&b, "\t\tmeta ibrname != %s accept\n", br)
	b.WriteString("\t\t" + vlanDrop + "\n")
	b.WriteString("\t\tiifname @guarded_ports jump from_guarded\n")
	b.WriteString("\t\tether saddr @guarded_macs drop\n")
	b.WriteString("\t\tether type arp arp saddr ip @guarded_ip4 jump verify_arp\n")
	b.WriteString("\t\tether type ip ip saddr @guarded_ip4 jump verify_ip\n")
	if anyOpen {
		// An open shed's address binding, after the guarded sheds' rules
		// (which it leaves as they are): what its own TAP sends goes through
		// from_open; any other port's frame carrying an open shed's MAC (as
		// its source) or claiming its address (as an ARP sender or an IPv4
		// source) is dropped before the bridge learns from it.
		b.WriteString("\t\tiifname @open_ports jump from_open\n")
		b.WriteString("\t\tether saddr @open_macs drop\n")
		b.WriteString("\t\tether type arp arp saddr ip @open_ip4 drop\n")
		b.WriteString("\t\tether type ip ip saddr @open_ip4 drop\n")
	}
	b.WriteString("\t}\n")
	b.WriteString("\tchain from_guarded {\n")
	b.WriteString("\t\tether type arp jump verify_arp\n")
	b.WriteString("\t\tether type ip jump verify_ip\n")
	b.WriteString("\t\tdrop\n")
	b.WriteString("\t}\n")
	if anyOpen {
		// What an open shed's TAP sends: ARP whose frame and sender carry
		// the shed's own MAC and whose sender address is its own; IPv4 from
		// its own MAC and address; IPv6 from its own MAC. Nothing else: a
		// frame from that TAP with another source MAC, or of any other
		// ethertype, is dropped whatever it carries, so a guest that bridges
		// a nested VM or a macvlan onto its interface loses those frames
		// (docs/reference/security.md).
		b.WriteString("\tchain from_open {\n")
		b.WriteString("\t\tether type arp jump verify_open_arp\n")
		b.WriteString("\t\tether type ip jump verify_open_ip\n")
		b.WriteString("\t\tether type ip6 iifname . ether saddr @open_port_mac accept\n")
		b.WriteString("\t\tdrop\n")
		b.WriteString("\t}\n")
		b.WriteString("\tchain verify_open_arp {\n\t\tiifname . ether saddr . arp saddr ip @open_addr4 iifname . arp saddr ether . arp saddr ip @open_addr4 accept\n\t\tdrop\n\t}\n")
		b.WriteString("\tchain verify_open_ip {\n\t\tiifname . ether saddr . ip saddr @open_addr4 accept\n\t\tdrop\n\t}\n")
	}
	b.WriteString("\tchain verify_arp {\n\t\tiifname . ether saddr . arp saddr ip @addr4 accept\n\t\tdrop\n\t}\n")
	b.WriteString("\tchain verify_ip {\n")
	if anyClosed {
		// A closed shed's UDP, once its source is verified, is refused here
		// rather than at L3: the bridge sends its ICMP error itself, past
		// the kernel's ICMP rate limit, which would otherwise leave a burst
		// of lookups waiting out the resolver's timeout (see Render's L3
		// comment; the inet rules stay as the backstop).
		b.WriteString("\t\tiifname . ether saddr . ip saddr @addr4 ip saddr @closed_ip4 " + closedRefuseUDPBridge + "\n")
	}
	b.WriteString("\t\tiifname . ether saddr . ip saddr @addr4 accept\n\t\tdrop\n\t}\n")
	b.WriteString("\tchain bridged {\n\t\ttype filter hook forward priority filter; policy accept;\n")
	fmt.Fprintf(&b, "\t\tmeta ibrname != %s accept\n", br)
	b.WriteString("\t\tiifname @guarded_ports drop\n")
	b.WriteString("\t\toifname @guarded_ports drop\n")
	b.WriteString("\t}\n")
	if anyClosed || anyGated || anyOpen {
		b.WriteString("\tchain post {\n\t\ttype filter hook postrouting priority filter; policy accept;\n")
		if anyOpen {
			fmt.Fprintf(&b, "\t\tmeta obrname %s jump to_open\n", br)
		}
		if anyClosed {
			b.WriteString("\t\toifname @closed_ports jump to_closed\n")
		}
		if anyGated {
			b.WriteString("\t\toifname @gated_ports jump to_gated\n")
		}
		b.WriteString("\t}\n")
	}
	if anyOpen {
		// Where the bridge may send what is addressed to an open shed: a
		// frame to its MAC only out of its own TAP, and IPv4 to its address
		// only out of its own TAP to its own MAC (the destination half of
		// its binding, as to_gated is a gated shed's). Postrouting sees the
		// host's frames and forwarded ones alike (see to_closed below), on
		// this server's bridge only (obrname): another bridge's ports never
		// come here. A bridge FDB entry or a host neighbour entry that a
		// guest moved to its own port while the binding was not in force
		// (a table deleted until the watch put it back) would otherwise
		// keep sending the open shed's traffic, the host's 9P replies
		// included, to that port after the repair: with these rules it is
		// dropped instead, and the server deletes such entries when it
		// applies the binding again (RepairForwarding).
		b.WriteString("\tchain to_open {\n")
		b.WriteString("\t\t" + openDeliverMAC + "\n")
		b.WriteString("\t\t" + openDeliverIP + "\n")
		b.WriteString("\t}\n")
	}
	if anyClosed {
		// What the bridge sends out of a closed shed's TAP. Postrouting sees
		// every frame the bridge transmits on a port, the host's own and
		// forwarded ones alike (Linux v6.12 net/bridge/br_forward.c:
		// __br_forward runs the NF_BR_LOCAL_OUT hook for a frame the bridge
		// device itself sends, from br_dev_xmit in br_device.c, unicast or
		// flooded, and NF_BR_FORWARD for one from another port, and both go
		// on through br_forward_finish, which runs NF_BR_POST_ROUTING before
		// the frame is queued on the port). Keyed on the TAPs a closed
		// shed's VM is attached to, so no other port, interface or server
		// is touched. A closed shed gets ARP (which its host directories
		// need), its own 9P replies from the gateway, and the fence's
		// refusals: a TCP reset and an ICMP "administratively prohibited".
		// Those two are matched by their fields, not by who sent them (an
		// L3 reject is the host's own packet, from nf_send_reset and
		// icmp_send, and the bridge table's reject goes out through
		// br_forward as a frame of the bridge itself, in
		// net/bridge/netfilter/nft_reject_bridge.c): a packet of either kind
		// carries nothing for the guest beyond its own header (an ICMP error
		// quotes the guest's own packet; a reset carries no data from a
		// stack that refuses), so letting one through whoever sent it
		// tells the guest no more than that something refused it.
		// Everything else is dropped: the host's replies (so a reply to a
		// request sent while the inet table was missing does not arrive
		// after the repair), IPv4 broadcast and multicast, and all of IPv6.
		b.WriteString("\tchain to_closed {\n")
		b.WriteString("\t\tether type arp accept\n")
		b.WriteString("\t\tether type != ip drop\n")
		fmt.Fprintf(&b, "\t\tip saddr %s ip daddr . tcp sport @closed_host_allow accept\n", gw)
		b.WriteString("\t\t" + closedAllowReset + "\n")
		b.WriteString("\t\t" + closedAllowUnreach + "\n")
		b.WriteString("\t\tdrop\n")
		b.WriteString("\t}\n")
	}
	if anyGated {
		// What the bridge sends out of a gated shed's TAP: ARP, and IPv4
		// unicast to the shed's own MAC and address on its own port (what
		// the host sends it, which the inet table's gated_out has already
		// filtered: the gate's replies, its 9P replies and the fence's
		// refusals). The gate's replies cannot be told apart here: the IP
		// layer has already rewritten their source to the address the
		// guest asked for (the reverse of the redirect), so the inet output
		// chain, which sees them before that, is where they are matched.
		// Everything else is dropped: IPv4 broadcast and multicast, all of
		// IPv6, and anything addressed to another MAC or address.
		b.WriteString("\tchain to_gated {\n")
		b.WriteString("\t\tether type arp accept\n")
		b.WriteString("\t\t" + gatedDeliverUnicast + "\n")
		b.WriteString("\t\tdrop\n")
		b.WriteString("\t}\n")
	}
	b.WriteString("}\n\n")

	// L3: host input and forwarding from guarded addresses.
	//
	// The first rule of input and of forward drops whatever reaches the IP
	// layer on a guarded shed's TAP (guarded_ports, the TAPs those sheds'
	// VMs are attached to, from the same records as the bridge table's
	// set). A shed's traffic reaches the host's IP layer only through the
	// bridge (iif is the bridge), past the bridge table's checks; but the
	// bridge hands some frames up on the port itself (Linux v6.12
	// net/bridge/br_input.c, br_handle_frame): a frame to a reserved
	// link-local group address (01:80:C2:00:00:0x) that the bridge does not
	// forward is passed up with skb->dev the TAP, either directly (0x0E,
	// LLDP, and 0x00 with STP on: no bridge hook at all) or after the bridge
	// family's NF_BR_LOCAL_IN hook, which this server's bridge table does not
	// use (the other values but 0x01, which is dropped). The IP layer then
	// sees iif = TAP, so the bridge-keyed rules below (and the bridge table's
	// anti-spoofing) never see it. A TAP has no address, so strict or loose
	// reverse-path filtering refuses such a packet (net/ipv4/fib_frontend.c,
	// __fib_validate_source: no_addr leads to last_resort, which fails
	// whenever rp_filter is set), but with rp_filter 0 (the kernel's
	// default) a guest's datagram to a host listener is delivered. A frame
	// to a group address is never PACKET_HOST, so ip_forward drops it
	// (net/ipv4/ip_forward.c) before forward; the forward rule is defense in
	// depth. No shed loses anything by these rules, because legitimate
	// traffic always arrives with iif the bridge; no interface of the host
	// or of another server is in the set.
	//
	// An open shed's TAP gets the same drop (open_ports, rendered only when
	// an open shed exists, so a server with none has the rule set it had
	// before): the bridge table binds its address in prerouting, which such
	// a frame passes by, so without the drop it could send IPv4 (or IPv6)
	// from any address, another shed's included, to a host listener. IPv4
	// and IPv6 are what the host's stack would take from it; its ARP, which
	// the inet family does not see, can at most make a neighbour entry on
	// the TAP itself, which no route uses (the routes to the sheds are on
	// the bridge), so the host's entries for the sheds' addresses stay.
	//
	// Next, IPv4 from any of this server's sheds' addresses that arrives on
	// an interface other than the bridge is dropped (foreignSourceDrop):
	// the TAP drops cover this server's TAPs only, and another server's TAP
	// on the same bridge (or another bridge or interface) is in none of its
	// sets, so a link-local frame handed up there could otherwise reach a
	// host listener as one of this server's sheds.
	//
	// A closed shed (closed4) gets no accept because its connection is
	// established: its input jumps to closed_in before guarded_in (whose
	// first rule accepts established connections), and the forward chain
	// stops its traffic, both ways, before the established accept. So a
	// connection a closed guest opened while a table was missing is dead
	// once the table is back, and the bridge table's to_closed (above)
	// drops what the host would still send it. closed4 and its rules are
	// rendered only when a closed shed exists, so every other rule set is
	// what it was before closed sheds existed. On a server that has one, an
	// open shed's IPv4 also passes the closed4 lookups of input and forward,
	// as it passed guarded4's before. An open shed is in no set of this
	// table but open_ports and open4: its other rules are its address
	// binding in the bridge table.
	//
	// What a closed shed sends is refused, not silently dropped: TCP gets a
	// reset and everything else an ICMP "administratively prohibited". A
	// guest's resolver (the hostname lookup sudo makes, for one) then fails
	// at once instead of waiting out its timeout for every query: the ICMP
	// error is a hard error on a connected UDP socket (EHOSTUNREACH), which
	// glibc's resolver treats as this server failing now. Its UDP is
	// refused in the bridge table (verify_ip), whose reject builds the reply
	// and sends it out of the port itself; an L3 reject goes through
	// icmp_send and its per-address rate limit (a burst of six, then one a
	// second by default), so a quick run of lookups would still wait. The
	// rules here are the backstop: the TCP reset, and the refusal of
	// anything else. The refusal goes to the shed only; nothing more leaves
	// it. Traffic to a closed shed is otherwise dropped.
	//
	// A gated shed (gated4) reaches nothing but the gate. A NAT chain at
	// dstnat - 10 (before Docker's own rules, so a published container port
	// is never reached; the first NAT binding sticks) redirects its TCP to
	// the gate on the gateway (port 80 to the HTTP port, 443 to the TLS
	// port, any other to the TCP port) and every port-53 packet, UDP or TCP,
	// whatever address it was sent to (the image's resolver is a public
	// address), to the DNS port; only its own 9P ports on the gateway are
	// left alone. Each redirect marks its connection with the listener it
	// chose (gateMarkMask). The host input chain then accepts from it only
	// what this fence redirected (ct status dnat, and the mark of the
	// listener whose port it reaches) and its own 9P ports (gated_in,
	// before guarded_in's established accept); the rest to the host is
	// refused, a connection another table redirected to the gate included. Nothing is forwarded from or to it: what it
	// sends that reaches forward (UDP other than DNS, ICMP, anything sent
	// while the redirect was missing) is refused there, TCP with a reset and
	// the rest with an ICMP "administratively prohibited" (so a client that
	// tries QUIC first, say, falls back at once), and what would be
	// forwarded to it is dropped, both before the established accept. So,
	// as for a closed shed, no rule accepts a gated shed's packet because
	// its connection is established: a connection opened while a table was
	// missing carries no redirect and is dead once the table is back.
	// What the host sends a gated shed is filtered in output (gated_out),
	// where the gate's replies still come from the gate's own ports (the
	// redirect is reversed after output): those replies (ct status dnat, in
	// the reply direction, with the mark of the listener whose port they
	// come from), its own 9P replies and the fence's refusals,
	// nothing else. gated4 and these chains are rendered only when a gated
	// shed exists.
	fmt.Fprintf(&b, "table inet %s {\n", table)
	b.WriteString("\tset guarded4 {\n\t\ttype ipv4_addr\n")
	elements(&b, "\t\t", ips)
	b.WriteString("\t}\n\tset host_allow {\n\t\ttype ipv4_addr . inet_service\n")
	elements(&b, "\t\t", hostAllow)
	b.WriteString("\t}\n\tset allow4 {\n\t\ttype ipv4_addr\n\t\tflags interval\n")
	elements(&b, "\t\t", allow)
	b.WriteString("\t}\n\tset blocked4 {\n\t\ttype ipv4_addr\n\t\tflags interval\n")
	elements(&b, "\t\t", BlockedCIDRs)
	b.WriteString("\t}\n\tset guarded_ports {\n\t\ttype ifname\n")
	elements(&b, "\t\t", ports)
	b.WriteString("\t}\n")
	if anyOpen {
		b.WriteString("\tset open_ports {\n\t\ttype ifname\n")
		elements(&b, "\t\t", openPorts)
		b.WriteString("\t}\n\tset open4 {\n\t\ttype ipv4_addr\n")
		elements(&b, "\t\t", openIPs)
		b.WriteString("\t}\n")
	}
	if anyClosed {
		b.WriteString("\tset closed4 {\n\t\ttype ipv4_addr\n")
		elements(&b, "\t\t", closed)
		b.WriteString("\t}\n")
	}
	if anyGated {
		b.WriteString("\tset gated4 {\n\t\ttype ipv4_addr\n")
		elements(&b, "\t\t", gated)
		b.WriteString("\t}\n")
	}
	b.WriteString("\tchain input {\n\t\ttype filter hook input priority filter; policy accept;\n")
	b.WriteString("\t\t" + tapIngressDrop + "\n")
	if anyOpen {
		b.WriteString("\t\t" + openTapIngressDrop + "\n")
	}
	fmt.Fprintf(&b, "\t\t"+foreignSourceDrop+"\n", br, "guarded4")
	if anyOpen {
		fmt.Fprintf(&b, "\t\t"+foreignSourceDrop+"\n", br, "open4")
	}
	if anyClosed {
		fmt.Fprintf(&b, "\t\tiifname %s ip saddr @closed4 jump closed_in\n", br)
	}
	if anyGated {
		fmt.Fprintf(&b, "\t\tiifname %s ip saddr @gated4 jump gated_in\n", br)
	}
	fmt.Fprintf(&b, "\t\tiifname %s ip saddr @guarded4 jump guarded_in\n", br)
	b.WriteString("\t}\n")
	if anyClosed {
		b.WriteString("\tchain closed_in {\n")
		fmt.Fprintf(&b, "\t\tip daddr %s ip saddr . tcp dport @host_allow accept\n", gw)
		b.WriteString("\t\t" + closedRefuseTCP + "\n")
		b.WriteString("\t\t" + closedRefuse + "\n")
		b.WriteString("\t}\n")
	}
	if anyGated {
		g := cfg.Gate
		b.WriteString("\tchain gated_in {\n")
		fmt.Fprintf(&b, "\t\tip daddr %s ip saddr . tcp dport @host_allow accept\n", gw)
		for _, l := range g.streamListeners() {
			fmt.Fprintf(&b, "\t\tip daddr %s ct status dnat %s tcp dport %d accept\n", gw, markIs(l.mark), l.port)
		}
		fmt.Fprintf(&b, "\t\tip daddr %s ct status dnat %s meta l4proto { tcp, udp } th dport %d accept\n", gw, markIs(gateMarkDNS), g.DNS)
		b.WriteString("\t\t" + closedRefuseTCP + "\n")
		b.WriteString("\t\t" + closedRefuse + "\n")
		b.WriteString("\t}\n")
	}
	b.WriteString("\tchain guarded_in {\n")
	b.WriteString("\t\tct state established,related accept\n")
	fmt.Fprintf(&b, "\t\tip daddr %s ip saddr . tcp dport @host_allow accept\n", gw)
	b.WriteString("\t\tdrop\n")
	b.WriteString("\t}\n")
	b.WriteString("\tchain forward {\n\t\ttype filter hook forward priority filter; policy accept;\n")
	b.WriteString("\t\t" + tapIngressDrop + "\n")
	if anyOpen {
		b.WriteString("\t\t" + openTapIngressDrop + "\n")
	}
	fmt.Fprintf(&b, "\t\t"+foreignSourceDrop+"\n", br, "guarded4")
	if anyOpen {
		fmt.Fprintf(&b, "\t\t"+foreignSourceDrop+"\n", br, "open4")
	}
	if anyClosed {
		b.WriteString("\t\tip saddr @closed4 " + closedRefuseTCP + "\n")
		b.WriteString("\t\tip saddr @closed4 " + closedRefuse + "\n")
		b.WriteString("\t\tip daddr @closed4 drop\n")
	}
	if anyGated {
		b.WriteString("\t\tip saddr @gated4 " + closedRefuseTCP + "\n")
		b.WriteString("\t\tip saddr @gated4 " + closedRefuse + "\n")
		b.WriteString("\t\tip daddr @gated4 drop\n")
	}
	b.WriteString("\t\tip daddr @guarded4 ct state established,related accept\n")
	b.WriteString("\t\tip daddr @guarded4 drop\n")
	fmt.Fprintf(&b, "\t\tip saddr @guarded4 oifname %s drop\n", br)
	b.WriteString("\t\tip saddr @guarded4 ip daddr @allow4 accept\n")
	b.WriteString("\t\tip saddr @guarded4 ip daddr @blocked4 drop\n")
	b.WriteString("\t}\n")
	if anyGated {
		g := cfg.Gate
		b.WriteString("\tchain gated_pre {\n\t\ttype nat hook prerouting priority dstnat - 10; policy accept;\n")
		fmt.Fprintf(&b, "\t\tiifname %s ip saddr @gated4 jump to_gate\n", br)
		b.WriteString("\t}\n")
		b.WriteString("\tchain to_gate {\n")
		fmt.Fprintf(&b, "\t\tip daddr %s ip saddr . tcp dport @host_allow return\n", gw)
		fmt.Fprintf(&b, "\t\tudp dport 53 %s dnat ip to %s:%d\n", markSet(gateMarkDNS), gw, g.DNS)
		fmt.Fprintf(&b, "\t\ttcp dport 53 %s dnat ip to %s:%d\n", markSet(gateMarkDNS), gw, g.DNS)
		fmt.Fprintf(&b, "\t\ttcp dport 80 %s dnat ip to %s:%d\n", markSet(gateMarkHTTP), gw, g.HTTP)
		fmt.Fprintf(&b, "\t\ttcp dport 443 %s dnat ip to %s:%d\n", markSet(gateMarkTLS), gw, g.TLS)
		fmt.Fprintf(&b, "\t\tmeta l4proto tcp %s dnat ip to %s:%d\n", markSet(gateMarkTCP), gw, g.TCP)
		b.WriteString("\t}\n")
		b.WriteString("\tchain output {\n\t\ttype filter hook output priority filter; policy accept;\n")
		fmt.Fprintf(&b, "\t\toifname %s ip daddr @gated4 jump gated_out\n", br)
		if cfg.GateUID != 0 {
			fmt.Fprintf(&b, "\t\tmeta skuid %d jump gate_egress\n", cfg.GateUID)
		}
		b.WriteString("\t}\n")
		if cfg.GateUID != 0 {
			// What the gate itself sends, after the host's NAT (output at
			// priority filter runs after nat output at dstnat): its
			// resolvers, and nothing in the blocked ranges, the host's own
			// addresses or IPv6, whatever address it dialled (an OUTPUT DNAT
			// on the host can rewrite a public one).
			//
			// Only connections the gate opens are judged: a packet in the
			// reply direction answers a connection a guest opened to the
			// gate (redirected here by a fence). Its own server's gated
			// sheds' were decided in gated_out, ahead of this; another
			// server's gate on this host runs as the same user (the default
			// gate user is shared), and its replies to its own sheds (in
			// private addresses this table does not know) pass here.
			//
			// A resolver is an exception only as the destination the gate
			// dialled (the connection's original destination), never as one
			// a host NAT rewrote a dial to.
			b.WriteString("\tchain gate_egress {\n")
			b.WriteString("\t\tct direction reply accept\n")
			for _, u := range cfg.GateUpstreams {
				fam, a := addrFamily(u)
				fmt.Fprintf(&b, "\t\tct original %s daddr %s %s daddr %s meta l4proto { tcp, udp } th dport %d accept\n", fam, a, fam, a, u.Port())
			}
			// A gatetest build's fake upstreams: TCP, the original and the
			// translated destination both the upstream's address and port.
			for _, u := range cfg.gateTestEgress() {
				fam, a := addrFamily(u)
				fmt.Fprintf(&b, "\t\tct original %s daddr %s ct original proto-dst %d %s daddr %s tcp dport %d accept\n", fam, a, u.Port(), fam, a, u.Port())
			}
			b.WriteString("\t\tfib daddr type local " + closedRefuseTCP + "\n")
			b.WriteString("\t\tfib daddr type local " + closedRefuse + "\n")
			b.WriteString("\t\tip daddr @blocked4 " + closedRefuseTCP + "\n")
			b.WriteString("\t\tip daddr @blocked4 " + closedRefuse + "\n")
			b.WriteString("\t\tmeta nfproto ipv6 drop\n")
			b.WriteString("\t}\n")
		}
		b.WriteString("\tchain gated_out {\n")
		fmt.Fprintf(&b, "\t\tip saddr %s ip daddr . tcp sport @host_allow accept\n", gw)
		for _, l := range g.streamListeners() {
			fmt.Fprintf(&b, "\t\tip saddr %s ct status dnat ct direction reply %s tcp sport %d accept\n", gw, markIs(l.mark), l.port)
		}
		fmt.Fprintf(&b, "\t\tip saddr %s ct status dnat ct direction reply %s meta l4proto { tcp, udp } th sport %d accept\n", gw, markIs(gateMarkDNS), g.DNS)
		b.WriteString("\t\t" + closedAllowReset + "\n")
		b.WriteString("\t\t" + closedAllowUnreach + "\n")
		b.WriteString("\t\tdrop\n")
		b.WriteString("\t}\n")
	}
	b.WriteString("}\n")
	return b.String(), nil
}

// tapIngressDrop is the first rule of the inet input and forward chains:
// whatever reaches the IP layer on a guarded shed's TAP (see Render).
// openTapIngressDrop, the second when an open shed exists, is the same for
// an open shed's TAP.
//
// foreignSourceDrop (a format: the bridge, then the set), next, drops IPv4
// from one of this server's sheds' addresses (guarded4, and open4 when an
// open shed exists) that reaches the IP layer on any interface but the
// bridge: a shed's own traffic always arrives with iif the bridge, so such
// a packet claims a shed's address from somewhere else. The TAP drops above
// cover this server's own TAPs; this covers every other interface, another
// server's TAP on the same bridge included (a frame to a link-local group
// address is handed up on that port, past this server's bridge rules, and
// with rp_filter 0 a host listener would take its datagram as the shed's).
const (
	tapIngressDrop     = "iifname @guarded_ports drop"
	openTapIngressDrop = "iifname @open_ports drop"
	foreignSourceDrop  = "iifname != %s ip saddr @%s drop"
)

// openDeliverMAC and openDeliverIP are the bridge table's to_open (see
// Render): what is addressed to an open shed's MAC, or carries IPv4 to its
// address, leaves the bridge only through its own TAP (and, for the IPv4,
// to its own MAC).
const (
	openDeliverMAC = "ether daddr @open_macs oifname . ether daddr != @open_port_mac drop"
	openDeliverIP  = "ether type ip ip daddr @open_ip4 oifname . ether daddr . ip daddr != @open_addr4 drop"
)

// vlanDrop is the bridge table's drop of VLAN-tagged frames, from every port
// of the bridge, before any address check (see Render).
const vlanDrop = "ether type { 8021q, 8021ad } drop"

// closedRefuseTCP and closedRefuse are the inet table's verdicts for what a
// closed shed sends that is not allowed: a TCP reset, and an ICMP
// "administratively prohibited" for everything else (see Render).
//
// closedRefuseUDPBridge is the bridge table's refusal of a closed shed's UDP.
//
// closedAllowReset and closedAllowUnreach are what the bridge table's
// to_closed lets out of a closed shed's TAP besides ARP and its 9P replies:
// the fence's two refusals (a TCP reset, and an ICMP "administratively
// prohibited", which is what closedRefuse and closedRefuseUDPBridge send
// over IPv4). Neither carries anything but the guest's own header.
const (
	closedRefuseTCP       = "meta l4proto tcp reject with tcp reset"
	closedRefuse          = "reject with icmpx admin-prohibited"
	closedRefuseUDPBridge = "meta l4proto udp reject with icmpx admin-prohibited"
	closedAllowReset      = "tcp flags & rst == rst accept"
	closedAllowUnreach    = "icmp type destination-unreachable icmp code admin-prohibited accept"
)

// gatedDeliverUnicast is the bridge table's to_gated accept: IPv4 unicast
// to the gated shed's own MAC and address, on its own port.
const gatedDeliverUnicast = "oifname . ether daddr . ip daddr @addr4 accept"

// RenderTeardown returns one `nft -f -` script that deletes both of the
// server's tables, and succeeds whether or not they exist. It names no other
// table.
func RenderTeardown(serverName string) string {
	table := TableName(serverName)
	return fmt.Sprintf("add table bridge %s\ndelete table bridge %s\nadd table inet %s\ndelete table inet %s\n", table, table, table, table)
}
