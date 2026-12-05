package vznet

import (
	"bytes"
	"encoding/binary"
	"net"
	"net/netip"
	"testing"
	"time"
)

// dhcpMsg is a client message of type mt with xid; opts are extra options
// (code, value...) and fields set ciaddr when given.
func dhcpMsg(mt byte, xid uint32, ciaddr []byte, opts ...[]byte) []byte {
	return dhcpMsgFrom(guestMAC, mt, xid, ciaddr, opts...)
}

func dhcpMsgFrom(mac []byte, mt byte, xid uint32, ciaddr []byte, opts ...[]byte) []byte {
	p := make([]byte, dhcpFixedLen+4)
	p[0], p[1], p[2] = 1, 1, 6
	binary.BigEndian.PutUint32(p[4:8], xid)
	if ciaddr != nil {
		copy(p[12:16], ciaddr)
	}
	copy(p[28:34], mac)
	binary.BigEndian.PutUint32(p[dhcpFixedLen:], dhcpCookie)
	p = append(p, optMsgType, 1, mt)
	for _, o := range opts {
		p = append(p, o...)
	}
	return append(p, optEnd)
}

func opt(code byte, v ...byte) []byte { return append([]byte{code, byte(len(v))}, v...) }

func optAddr(code byte, a netip.Addr) []byte { b := a.As4(); return opt(code, b[:]...) }

// parsedReply is a reply's fields.
type parsedReply struct {
	mt     byte
	xid    uint32
	yiaddr netip.Addr
	opts   map[byte][]byte
}

func parseReply(t *testing.T, b []byte) parsedReply {
	t.Helper()
	if len(b) < dhcpMinReply || b[0] != 2 || binary.BigEndian.Uint32(b[dhcpFixedLen:]) != dhcpCookie {
		t.Fatalf("not a reply: % x", b)
	}
	opts := dhcpOptions(b[dhcpFixedLen+4:])
	return parsedReply{mt: opts[optMsgType][0], xid: binary.BigEndian.Uint32(b[4:8]), yiaddr: netip.AddrFrom4([4]byte(b[16:20])), opts: opts}
}

func srv() *dhcpServer { return &dhcpServer{guestMAC: guestMAC} }

func TestDHCPLease(t *testing.T) {
	d := srv()
	r, ok := d.reply(dhcpMsg(dhcpDiscover, 1, nil))
	if !ok || !r.broadcast {
		t.Fatal("no broadcast OFFER")
	}
	offer := parseReply(t, r.payload)
	if offer.mt != dhcpOffer || offer.xid != 1 || offer.yiaddr != GuestIP {
		t.Fatalf("offer %+v", offer)
	}
	gw := GatewayIP.As4()
	for code, want := range map[byte][]byte{
		optServerID: gw[:], optRouter: gw[:], optDNS: gw[:], optNTP: gw[:],
		optSubnetMask: {255, 255, 255, 0}, optMTU: {0x05, 0xdc},
		optLease: binary.BigEndian.AppendUint32(nil, 86400),
	} {
		if !bytes.Equal(offer.opts[code], want) {
			t.Errorf("option %d: % x, want % x", code, offer.opts[code], want)
		}
	}
	// SELECTING.
	r, ok = d.reply(dhcpMsg(dhcpRequest, 1, nil, optAddr(optRequested, GuestIP), optAddr(optServerID, GatewayIP)))
	if !ok || !r.broadcast || parseReply(t, r.payload).mt != dhcpAck {
		t.Fatal("no ACK")
	}
}

// Renewal (unicast, ciaddr), rebinding (broadcast, ciaddr, no server id),
// init-reboot and the DISCOVER after expiry all get the same lease.
func TestDHCPRenewRebindExpiry(t *testing.T) {
	d := srv()
	g := GuestIP.As4()
	// Renewing and rebinding are the same message (ciaddr set, no server
	// id); they differ on the wire (unicast or broadcast to the server),
	// which TestDHCPThroughTheStack covers.
	for _, c := range []struct {
		name string
		msg  []byte
	}{
		{"renewing or rebinding", dhcpMsg(dhcpRequest, 2, g[:])},
		{"init-reboot", dhcpMsg(dhcpRequest, 4, nil, optAddr(optRequested, GuestIP))},
	} {
		t.Run(c.name, func(t *testing.T) {
			r, ok := d.reply(c.msg)
			if !ok {
				t.Fatal("no answer")
			}
			rep := parseReply(t, r.payload)
			if rep.mt != dhcpAck || rep.yiaddr != GuestIP {
				t.Fatalf("%+v", rep)
			}
			if c.name != "init-reboot" && (r.broadcast || r.dst != GuestIP) {
				t.Fatalf("answered broadcast %v to %s, want unicast to the guest", r.broadcast, r.dst)
			}
		})
	}
	// After expiry the client starts again: same offer.
	r, ok := d.reply(dhcpMsg(dhcpDiscover, 5, nil))
	if !ok || parseReply(t, r.payload).yiaddr != GuestIP {
		t.Fatal("no offer after expiry")
	}
	// INFORM: no lease time, no yiaddr.
	r, ok = d.reply(dhcpMsg(dhcpInform, 6, g[:]))
	if !ok {
		t.Fatal("no answer to INFORM")
	}
	inf := parseReply(t, r.payload)
	if inf.mt != dhcpAck || inf.yiaddr.IsValid() && !inf.yiaddr.IsUnspecified() || inf.opts[optLease] != nil {
		t.Fatalf("INFORM answer %+v", inf)
	}
}

// Malformed and hostile requests: ignored or NAKed, never a panic.
func TestDHCPMalformedAndHostile(t *testing.T) {
	d := srv()
	other := netip.MustParseAddr("192.168.127.50")
	ignored := map[string][]byte{
		"empty":             {},
		"truncated":         dhcpMsg(dhcpDiscover, 1, nil)[:100],
		"no cookie":         append(make([]byte, dhcpFixedLen), 1, 2, 3, 4),
		"a reply":           func() []byte { m := dhcpMsg(dhcpDiscover, 1, nil); m[0] = 2; return m }(),
		"wrong MAC":         dhcpMsgFrom([]byte{2, 0, 0, 0, 0, 9}, dhcpDiscover, 1, nil),
		"another server":    dhcpMsg(dhcpRequest, 1, nil, optAddr(optRequested, GuestIP), optAddr(optServerID, other)),
		"through a relay":   func() []byte { m := dhcpMsg(dhcpDiscover, 1, nil); m[24] = 10; return m }(),
		"no message type":   append(dhcpMsg(dhcpDiscover, 1, nil)[:dhcpFixedLen+4], optEnd),
		"release":           dhcpMsg(dhcpRelease, 1, nil),
		"decline":           dhcpMsg(dhcpDecline, 1, nil),
		"overload":          dhcpMsg(dhcpDiscover, 1, nil, opt(optOverload, 3)),
		"option past end":   append(dhcpMsg(dhcpDiscover, 1, nil)[:dhcpFixedLen+4], optMsgType, 200, 1),
		"bad message type":  dhcpMsg(42, 1, nil),
		"long message type": append(dhcpMsg(dhcpDiscover, 1, nil)[:dhcpFixedLen+4], optMsgType, 2, 1, 1, optEnd),
	}
	for name, msg := range ignored {
		t.Run(name, func(t *testing.T) {
			if _, ok := d.reply(msg); ok {
				t.Error("answered")
			}
		})
	}
	// Another address requested: NAK (broadcast). Another xid: answered
	// with that xid (the server keeps no per-xid state).
	r, ok := d.reply(dhcpMsg(dhcpRequest, 7, nil, optAddr(optRequested, other)))
	if !ok || !r.broadcast || parseReply(t, r.payload).mt != dhcpNak {
		t.Fatal("no NAK for another address")
	}
	r, ok = d.reply(dhcpMsg(dhcpRequest, 0xdeadbeef, nil, optAddr(optRequested, GuestIP)))
	if !ok || parseReply(t, r.payload).xid != 0xdeadbeef {
		t.Fatal("the xid was not echoed")
	}
	// Oversized options (many, and a padded tail): parsed within bounds.
	big := dhcpMsg(dhcpDiscover, 8, nil)
	big = big[:len(big)-1]
	for i := 0; i < 400; i++ {
		big = append(big, 250, 2, 0xaa, 0xbb)
	}
	big = append(big, bytes.Repeat([]byte{optPad}, 1000)...)
	if _, ok := d.reply(append(big, optEnd)); !ok {
		t.Fatal("a DISCOVER with oversized options went unanswered")
	}
	// A renewal from an address it does not hold is NAKed, never unicast
	// to it.
	o := other.As4()
	r, ok = d.reply(dhcpMsg(dhcpRequest, 9, o[:]))
	if !ok || !r.broadcast || parseReply(t, r.payload).mt != dhcpNak {
		t.Fatal("a renewal for another address was not NAKed")
	}
}

// --- through the stack ---

func dhcpFrame(msg []byte) []byte {
	ip := ipv4Header(netip.IPv4Unspecified(), bcast, protoUDP, 1, 0, false,
		buildUDP(ap(netip.IPv4Unspecified(), dhcpClientPort), ap(bcast, dhcpServerPort), msg))
	return ethFrame(broadcastMAC[:], ip)
}

func (w *world) recvDHCP(timeout time.Duration) (parsedReply, bool) {
	r, _, ok := w.recvDHCPTo(timeout)
	return r, ok
}

// recvDHCPTo is recvDHCP that also reports whether the reply was a
// broadcast, at the IP and Ethernet layers both.
func (w *world) recvDHCPTo(timeout time.Duration) (parsedReply, bool, bool) {
	p, f, ok := w.recvIP(timeout, func(p ipv4Packet) bool {
		return p.proto == protoUDP && len(p.payload) > udpHeaderLen && binary.BigEndian.Uint16(p.payload[2:4]) == dhcpClientPort
	})
	if !ok {
		return parsedReply{}, false, false
	}
	ethBcast := bytes.Equal(f[0:6], broadcastMAC[:])
	if p.dst == bcast && !ethBcast {
		w.t.Fatalf("a broadcast reply to %x", f[0:6])
	}
	return parseReply(w.t, p.payload[udpHeaderLen:]), p.dst == bcast && ethBcast, true
}

// DISCOVER/OFFER and REQUEST/ACK (broadcast, the guest has no address
// yet), and a renewal (unicast to the server) and a rebinding (broadcast
// to any server) answered unicast, through the stack.
func TestDHCPThroughTheStack(t *testing.T) {
	w := newWorld(t)
	w.up(w.state(ModeIsolated))
	w.send(dhcpFrame(dhcpMsg(dhcpDiscover, 0x21, nil)))
	if r, b, ok := w.recvDHCPTo(2 * time.Second); !ok || r.mt != dhcpOffer || r.xid != 0x21 || !b {
		t.Fatalf("offer %+v (broadcast %v)", r, b)
	}
	w.send(dhcpFrame(dhcpMsg(dhcpRequest, 0x21, nil, optAddr(optRequested, GuestIP), optAddr(optServerID, GatewayIP))))
	if r, b, ok := w.recvDHCPTo(2 * time.Second); !ok || r.mt != dhcpAck || !b {
		t.Fatalf("ack %+v (broadcast %v)", r, b)
	}
	g := GuestIP.As4()
	for _, c := range []struct {
		name string
		dst  netip.Addr
		mac  net.HardwareAddr
		xid  uint32
	}{
		{"renewing", GatewayIP, GatewayMAC, 0x22},
		{"rebinding", bcast, broadcastMAC[:], 0x23},
	} {
		t.Run(c.name, func(t *testing.T) {
			ip := ipv4Header(GuestIP, c.dst, protoUDP, 1, 0, false,
				buildUDP(ap(GuestIP, dhcpClientPort), ap(c.dst, dhcpServerPort), dhcpMsg(dhcpRequest, c.xid, g[:])))
			w.send(ethFrame(c.mac, ip))
			p, _, ok := w.recvIP(2*time.Second, func(p ipv4Packet) bool { return p.proto == protoUDP && p.dst == GuestIP })
			if !ok {
				t.Fatal("no unicast ACK")
			}
			if r := parseReply(t, p.payload[udpHeaderLen:]); r.mt != dhcpAck || r.xid != c.xid {
				t.Fatalf("answer %+v", r)
			}
		})
	}
}

// Nothing is read before a state is applied and Start is called; what
// queued meanwhile is served after.
func TestNothingReadBeforeAState(t *testing.T) {
	w := newWorld(t)
	if err := w.st.Start(); err == nil {
		t.Fatal("Start without a state")
	}
	w.send(dhcpFrame(dhcpMsg(dhcpDiscover, 0x31, nil)))
	if _, ok := w.recvDHCP(300 * time.Millisecond); ok {
		t.Fatal("answered before a state")
	}
	if active, _ := w.st.PolicyActive(); active {
		t.Fatal("policy active before a state")
	}
	w.up(w.state(ModeNone))
	if r, ok := w.recvDHCP(2 * time.Second); !ok || r.xid != 0x31 {
		t.Fatal("the queued DISCOVER was not served after the state")
	}
}
