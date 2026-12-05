package vznet

import (
	"bytes"
	"encoding/binary"
	"net"
	"net/netip"
)

// DHCPv4 (RFC 2131): one lease, the guest's address, to the guest's MAC
// alone. The server keeps no state: every request is answered from the
// lease, so renewal (unicast, ciaddr set), rebinding (broadcast, ciaddr
// set), a request after expiry (a new DISCOVER) and one after a child's
// restart all get the same answer. A request for another address is NAKed;
// a request naming another server, from another MAC, through a relay, or
// that does not parse is ignored.

const (
	dhcpServerPort = 67
	dhcpClientPort = 68

	dhcpFixedLen = 236
	dhcpCookie   = 0x63825363
	// dhcpMinReply is BOOTP's minimum message (some clients drop shorter).
	dhcpMinReply = 300

	dhcpDiscover = 1
	dhcpOffer    = 2
	dhcpRequest  = 3
	dhcpDecline  = 4
	dhcpAck      = 5
	dhcpNak      = 6
	dhcpRelease  = 7
	dhcpInform   = 8

	optPad        = 0
	optSubnetMask = 1
	optRouter     = 3
	optDNS        = 6
	optMTU        = 26
	optNTP        = 42
	optRequested  = 50
	optLease      = 51
	optOverload   = 52
	optMsgType    = 53
	optServerID   = 54
	optRenewal    = 58
	optRebinding  = 59
	optEnd        = 255
)

// dhcpReply is a reply to send: its payload, and whether it goes to the
// broadcast address or unicast to dst.
type dhcpReply struct {
	payload   []byte
	broadcast bool
	dst       netip.Addr
}

// dhcpServer answers one guest.
type dhcpServer struct {
	guestMAC net.HardwareAddr
}

// dhcpOptions parses the options after the cookie. Malformed options end
// the parse; a repeated option keeps its first value.
func dhcpOptions(b []byte) map[byte][]byte {
	opts := map[byte][]byte{}
	for i := 0; i < len(b); {
		code := b[i]
		switch code {
		case optPad:
			i++
			continue
		case optEnd:
			return opts
		}
		if i+1 >= len(b) {
			return opts
		}
		l := int(b[i+1])
		if i+2+l > len(b) {
			return opts
		}
		if _, dup := opts[code]; !dup {
			opts[code] = b[i+2 : i+2+l]
		}
		i += 2 + l
	}
	return opts
}

// reply answers one request (the UDP payload a client sent to port 67);
// ok false when there is nothing to send.
func (d *dhcpServer) reply(p []byte) (r dhcpReply, ok bool) {
	if len(p) < dhcpFixedLen+4 || p[0] != 1 || p[1] != 1 || p[2] != 6 {
		return r, false // not a BOOTREQUEST for Ethernet
	}
	if binary.BigEndian.Uint32(p[dhcpFixedLen:dhcpFixedLen+4]) != dhcpCookie {
		return r, false
	}
	if !bytes.Equal(p[28:34], d.guestMAC) {
		return r, false // another MAC: there is one guest
	}
	if !bytes.Equal(p[24:28], []byte{0, 0, 0, 0}) {
		return r, false // through a relay (giaddr): none exists here
	}
	opts := dhcpOptions(p[dhcpFixedLen+4:])
	if _, ok := opts[optOverload]; ok {
		return r, false // options in sname/file: not supported, ignored
	}
	mt, ok := oneByte(opts[optMsgType])
	if !ok {
		return r, false
	}
	ciaddr := netip.AddrFrom4([4]byte(p[12:16]))
	requested, hasRequested := addrOpt(opts[optRequested])
	serverID, hasServerID := addrOpt(opts[optServerID])

	var reply byte
	switch mt {
	case dhcpDiscover:
		reply = dhcpOffer
	case dhcpRequest:
		want := ciaddr // renewing or rebinding
		if hasRequested {
			want = requested // selecting or init-reboot
		}
		switch {
		case hasServerID && serverID != GatewayIP:
			return r, false // the client chose another server
		case want == GuestIP:
			reply = dhcpAck
		default:
			reply = dhcpNak
		}
	case dhcpInform:
		reply = dhcpAck
	default:
		return r, false // DECLINE, RELEASE, or a server's message
	}

	out := make([]byte, dhcpFixedLen+4, 576)
	out[0], out[1], out[2] = 2, 1, 6 // BOOTREPLY, Ethernet
	copy(out[4:8], p[4:8])           // xid
	copy(out[10:12], p[10:12])       // flags
	if mt == dhcpInform || reply == dhcpAck && !ciaddr.IsUnspecified() {
		copy(out[12:16], p[12:16]) // ciaddr
	}
	if reply != dhcpNak && mt != dhcpInform {
		g := GuestIP.As4()
		copy(out[16:20], g[:]) // yiaddr
	}
	copy(out[28:44], p[28:44]) // chaddr
	binary.BigEndian.PutUint32(out[dhcpFixedLen:], dhcpCookie)
	gw := GatewayIP.As4()
	add := func(code byte, v []byte) { out = append(append(out, code, byte(len(v))), v...) }
	u32 := func(v uint32) []byte { return binary.BigEndian.AppendUint32(nil, v) }
	add(optMsgType, []byte{reply})
	add(optServerID, gw[:])
	if reply != dhcpNak {
		if mt != dhcpInform {
			lease := uint32(LeaseTime.Seconds())
			add(optLease, u32(lease))
			add(optRenewal, u32(lease/2))
			add(optRebinding, u32(lease/8*7))
		}
		mask := net.CIDRMask(Subnet.Bits(), 32)
		add(optSubnetMask, mask)
		add(optRouter, gw[:])
		add(optDNS, gw[:])
		add(optNTP, gw[:])
		add(optMTU, binary.BigEndian.AppendUint16(nil, MTU))
	}
	out = append(out, optEnd)
	for len(out) < dhcpMinReply {
		out = append(out, optPad)
	}
	r.payload = out
	// A NAK, and anything to a client without an address, is broadcast;
	// a client with an address (renewing, rebinding, informing) is
	// answered at it.
	if reply == dhcpNak || ciaddr.IsUnspecified() {
		r.broadcast = true
	} else {
		r.dst = ciaddr
	}
	if !r.broadcast && r.dst != GuestIP {
		r.broadcast = true // never unicast to an address it does not hold
	}
	return r, true
}

func oneByte(v []byte) (byte, bool) {
	if len(v) != 1 {
		return 0, false
	}
	return v[0], true
}

func addrOpt(v []byte) (netip.Addr, bool) {
	if len(v) != 4 {
		return netip.Addr{}, false
	}
	return netip.AddrFrom4([4]byte(v)), true
}
