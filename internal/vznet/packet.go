package vznet

import (
	"encoding/binary"
	"net/netip"
)

// The few wire formats the stack reads and writes itself (everything not
// handed to gVisor): Ethernet, IPv4, UDP and ICMPv4. Parsers never trust a
// length field beyond the bytes they hold.

const (
	etherTypeIPv4 = 0x0800
	etherTypeARP  = 0x0806

	protoICMP = 1
	protoTCP  = 6
	protoUDP  = 17

	ipv4MinHeader = 20
	udpHeaderLen  = 8
	icmpHeaderLen = 8

	icmpEchoReply   = 0
	icmpUnreachable = 3
	icmpEcho        = 8

	codePortUnreachable = 3
	codeAdminProhibited = 13

	defaultTTL = 64
)

// broadcastMAC is the Ethernet broadcast address.
var broadcastMAC = [6]byte{0xff, 0xff, 0xff, 0xff, 0xff, 0xff}

// ipv4Packet is a parsed IPv4 header and its payload (trimmed to the total
// length).
type ipv4Packet struct {
	header   []byte
	payload  []byte
	proto    uint8
	src, dst netip.Addr
	// fragment: more fragments follow or this is not the first.
	fragment bool
}

// parseIPv4 parses b as an IPv4 packet; ok false when it is not a whole,
// well-formed one (the header checksum included).
func parseIPv4(b []byte) (p ipv4Packet, ok bool) {
	if len(b) < ipv4MinHeader || b[0]>>4 != 4 {
		return p, false
	}
	ihl := int(b[0]&0x0f) * 4
	total := int(binary.BigEndian.Uint16(b[2:4]))
	if ihl < ipv4MinHeader || total < ihl || total > len(b) {
		return p, false
	}
	if checksum(b[:ihl], 0) != 0 {
		return p, false
	}
	flags := binary.BigEndian.Uint16(b[6:8])
	p.header = b[:ihl]
	p.payload = b[ihl:total]
	p.proto = b[9]
	p.src = netip.AddrFrom4([4]byte(b[12:16]))
	p.dst = netip.AddrFrom4([4]byte(b[16:20]))
	p.fragment = flags&0x2000 != 0 || flags&0x1fff != 0
	return p, true
}

// checksum is the Internet checksum of b, continuing from initial (a
// partial sum); it is 0 over data that carries a correct checksum.
func checksum(b []byte, initial uint32) uint16 {
	sum := initial
	for len(b) >= 2 {
		sum += uint32(binary.BigEndian.Uint16(b))
		b = b[2:]
	}
	if len(b) == 1 {
		sum += uint32(b[0]) << 8
	}
	for sum>>16 != 0 {
		sum = sum&0xffff + sum>>16
	}
	return ^uint16(sum)
}

// pseudoSum is the partial sum of an IPv4 pseudo-header.
func pseudoSum(src, dst netip.Addr, proto uint8, length int) uint32 {
	s, d := src.As4(), dst.As4()
	var sum uint32
	sum += uint32(binary.BigEndian.Uint16(s[0:2])) + uint32(binary.BigEndian.Uint16(s[2:4]))
	sum += uint32(binary.BigEndian.Uint16(d[0:2])) + uint32(binary.BigEndian.Uint16(d[2:4]))
	sum += uint32(proto) + uint32(length)
	return sum
}

// udpChecksumOK reports whether a UDP datagram (header and payload) from
// src to dst carries a valid checksum (zero: none, valid).
func udpChecksumOK(src, dst netip.Addr, dgram []byte) bool {
	if len(dgram) < udpHeaderLen {
		return false
	}
	if binary.BigEndian.Uint16(dgram[6:8]) == 0 {
		return true
	}
	return checksum(dgram, pseudoSum(src, dst, protoUDP, len(dgram))) == 0
}

// buildUDP is a UDP datagram, its checksum computed.
func buildUDP(src, dst netip.AddrPort, payload []byte) []byte {
	b := make([]byte, udpHeaderLen+len(payload))
	binary.BigEndian.PutUint16(b[0:2], src.Port())
	binary.BigEndian.PutUint16(b[2:4], dst.Port())
	binary.BigEndian.PutUint16(b[4:6], uint16(len(b)))
	copy(b[udpHeaderLen:], payload)
	cs := checksum(b, pseudoSum(src.Addr(), dst.Addr(), protoUDP, len(b)))
	if cs == 0 {
		cs = 0xffff
	}
	binary.BigEndian.PutUint16(b[6:8], cs)
	return b
}

// buildICMP is an ICMP message of type and code whose remaining header
// word is rest, followed by body, its checksum computed.
func buildICMP(typ, code uint8, rest uint32, body []byte) []byte {
	b := make([]byte, icmpHeaderLen+len(body))
	b[0], b[1] = typ, code
	binary.BigEndian.PutUint32(b[4:8], rest)
	copy(b[icmpHeaderLen:], body)
	binary.BigEndian.PutUint16(b[2:4], checksum(b, 0))
	return b
}

// buildEcho is an echo request or reply.
func buildEcho(typ uint8, id, seq uint16, payload []byte) []byte {
	return buildICMP(typ, 0, uint32(id)<<16|uint32(seq), payload)
}

// echoMsg is a parsed echo request or reply.
type echoMsg struct {
	typ, code uint8
	id, seq   uint16
	payload   []byte
}

// parseEcho parses an ICMP message as an echo request or reply, its
// checksum checked; ok false for anything else.
func parseEcho(b []byte) (m echoMsg, ok bool) {
	if len(b) < icmpHeaderLen || checksum(b, 0) != 0 {
		return m, false
	}
	m.typ, m.code = b[0], b[1]
	if (m.typ != icmpEcho && m.typ != icmpEchoReply) || m.code != 0 {
		return m, false
	}
	m.id = binary.BigEndian.Uint16(b[4:6])
	m.seq = binary.BigEndian.Uint16(b[6:8])
	m.payload = b[icmpHeaderLen:]
	return m, true
}

// ipv4Fragments wraps payload in IPv4 packets from src to dst, fragmented
// to the MTU when it does not fit one; id is the packets' identification.
func ipv4Fragments(src, dst netip.Addr, proto uint8, id uint16, payload []byte) [][]byte {
	const maxData = (MTU - ipv4MinHeader) &^ 7
	if ipv4MinHeader+len(payload) <= MTU {
		return [][]byte{ipv4Header(src, dst, proto, id, 0, false, payload)}
	}
	var out [][]byte
	for off := 0; off < len(payload); off += maxData {
		end := min(off+maxData, len(payload))
		out = append(out, ipv4Header(src, dst, proto, id, off, end < len(payload), payload[off:end]))
	}
	return out
}

// ipv4Header is one IPv4 packet carrying data at fragment offset off.
func ipv4Header(src, dst netip.Addr, proto uint8, id uint16, off int, more bool, data []byte) []byte {
	b := make([]byte, ipv4MinHeader+len(data))
	b[0] = 0x45
	binary.BigEndian.PutUint16(b[2:4], uint16(len(b)))
	binary.BigEndian.PutUint16(b[4:6], id)
	frag := uint16(off / 8)
	if more {
		frag |= 0x2000
	}
	binary.BigEndian.PutUint16(b[6:8], frag)
	b[8] = defaultTTL
	b[9] = proto
	s, d := src.As4(), dst.As4()
	copy(b[12:16], s[:])
	copy(b[16:20], d[:])
	binary.BigEndian.PutUint16(b[10:12], checksum(b[:ipv4MinHeader], 0))
	copy(b[ipv4MinHeader:], data)
	return b
}
