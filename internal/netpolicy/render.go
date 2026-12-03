package netpolicy

import (
	"fmt"
	"net"
	"regexp"
	"sort"
	"strings"
)

// Shed is one shed's entry in the rule set. Only guarded sheds (a non-open
// Profile) are rendered; an open shed is in no set. A closed shed (none, and
// gated until the gate is rendered) is a guarded shed whose address is also
// in closed4.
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
	// Bridge is the Linux bridge the TAPs are attached to.
	Bridge string
	// Gateway is the bridge's own IPv4 address (the guests' gateway).
	Gateway string
	// AllowCIDRs are IPv4 ranges a guarded shed may reach although they are
	// in the blocked ranges (network.allow_cidrs). Forwarded traffic only.
	AllowCIDRs []string
}

// BlockedCIDRs are the IPv4 ranges a guarded shed may not reach through the
// host: "this network", RFC 1918, CGNAT (and so the tailnet), loopback,
// link-local (cloud metadata included), IETF protocol assignments,
// benchmarking, and multicast plus the reserved 240/4 (with broadcast).
var BlockedCIDRs = []string{
	"0.0.0.0/8",
	"10.0.0.0/8",
	"100.64.0.0/10",
	"127.0.0.0/8",
	"169.254.0.0/16",
	"172.16.0.0/12",
	"192.0.0.0/24",
	"192.168.0.0/16",
	"198.18.0.0/15",
	"224.0.0.0/3",
}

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
	var out []Shed
	for _, s := range sheds {
		if !s.Profile.Guarded() {
			continue
		}
		if !ifnamePattern.MatchString(s.TAP) {
			return nil, fmt.Errorf("netpolicy: shed %q: invalid TAP name %q", s.Name, s.TAP)
		}
		if !macPattern.MatchString(s.MAC) {
			return nil, fmt.Errorf("netpolicy: shed %q: invalid MAC %q", s.Name, s.MAC)
		}
		ip, err := ipv4(s.IP, "shed "+s.Name+" IP")
		if err != nil {
			return nil, err
		}
		s.IP = ip
		s.MAC = strings.ToLower(s.MAC)
		out = append(out, s)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Name < out[j].Name })
	return out, nil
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
// absent, and the whole script is one transaction). Open sheds are ignored.
func Render(cfg Config, sheds []Shed) (string, error) {
	return render(cfg, sheds, false)
}

// render is Render; closedRules renders the closed sheds' sets and rules
// even when sheds has no closed shed (a held Manager compares a kept table's
// chains with them, see Manager.Hold).
func render(cfg Config, sheds []Shed, closedRules bool) (string, error) {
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

	var ports, ips, macs, addr4, hostAllow, closed, closedPorts, closedHostAllow []string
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
	}
	anyClosed := closedRules || len(closed) > 0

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
	b.WriteString("\tchain pre {\n\t\ttype filter hook prerouting priority filter; policy accept;\n")
	fmt.Fprintf(&b, "\t\tmeta ibrname != %s accept\n", br)
	b.WriteString("\t\tiifname @guarded_ports jump from_guarded\n")
	b.WriteString("\t\tether saddr @guarded_macs drop\n")
	b.WriteString("\t\tether type arp arp saddr ip @guarded_ip4 jump verify_arp\n")
	b.WriteString("\t\tether type ip ip saddr @guarded_ip4 jump verify_ip\n")
	b.WriteString("\t}\n")
	b.WriteString("\tchain from_guarded {\n")
	b.WriteString("\t\tether type arp jump verify_arp\n")
	b.WriteString("\t\tether type ip jump verify_ip\n")
	b.WriteString("\t\tdrop\n")
	b.WriteString("\t}\n")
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
		b.WriteString("\tchain post {\n\t\ttype filter hook postrouting priority filter; policy accept;\n")
		b.WriteString("\t\toifname @closed_ports jump to_closed\n")
		b.WriteString("\t}\n")
		b.WriteString("\tchain to_closed {\n")
		b.WriteString("\t\tether type arp accept\n")
		b.WriteString("\t\tether type != ip drop\n")
		fmt.Fprintf(&b, "\t\tip saddr %s ip daddr . tcp sport @closed_host_allow accept\n", gw)
		b.WriteString("\t\t" + closedAllowReset + "\n")
		b.WriteString("\t\t" + closedAllowUnreach + "\n")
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
	// traffic always arrives with iif the bridge; an open shed's TAP is not
	// in the set, and neither is any interface of the host or of another
	// server.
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
	// as it passed guarded4's before; the promise that open sheds pay
	// nothing is about a server with no guarded shed, which has no tables at
	// all.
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
	if anyClosed {
		b.WriteString("\tset closed4 {\n\t\ttype ipv4_addr\n")
		elements(&b, "\t\t", closed)
		b.WriteString("\t}\n")
	}
	b.WriteString("\tchain input {\n\t\ttype filter hook input priority filter; policy accept;\n")
	b.WriteString("\t\t" + tapIngressDrop + "\n")
	if anyClosed {
		fmt.Fprintf(&b, "\t\tiifname %s ip saddr @closed4 jump closed_in\n", br)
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
	b.WriteString("\tchain guarded_in {\n")
	b.WriteString("\t\tct state established,related accept\n")
	fmt.Fprintf(&b, "\t\tip daddr %s ip saddr . tcp dport @host_allow accept\n", gw)
	b.WriteString("\t\tdrop\n")
	b.WriteString("\t}\n")
	b.WriteString("\tchain forward {\n\t\ttype filter hook forward priority filter; policy accept;\n")
	b.WriteString("\t\t" + tapIngressDrop + "\n")
	if anyClosed {
		b.WriteString("\t\tip saddr @closed4 " + closedRefuseTCP + "\n")
		b.WriteString("\t\tip saddr @closed4 " + closedRefuse + "\n")
		b.WriteString("\t\tip daddr @closed4 drop\n")
	}
	b.WriteString("\t\tip daddr @guarded4 ct state established,related accept\n")
	b.WriteString("\t\tip daddr @guarded4 drop\n")
	fmt.Fprintf(&b, "\t\tip saddr @guarded4 oifname %s drop\n", br)
	b.WriteString("\t\tip saddr @guarded4 ip daddr @allow4 accept\n")
	b.WriteString("\t\tip saddr @guarded4 ip daddr @blocked4 drop\n")
	b.WriteString("\t}\n")
	b.WriteString("}\n")
	return b.String(), nil
}

// tapIngressDrop is the first rule of the inet input and forward chains:
// whatever reaches the IP layer on a guarded shed's TAP (see Render).
const tapIngressDrop = "iifname @guarded_ports drop"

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

// RenderTeardown returns one `nft -f -` script that deletes both of the
// server's tables, and succeeds whether or not they exist. It names no other
// table.
func RenderTeardown(serverName string) string {
	table := TableName(serverName)
	return fmt.Sprintf("add table bridge %s\ndelete table bridge %s\nadd table inet %s\ndelete table inet %s\n", table, table, table, table)
}
