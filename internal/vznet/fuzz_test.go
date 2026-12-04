package vznet

import (
	"bytes"
	"net/netip"
	"testing"
	"time"

	"github.com/miekg/dns"
)

// Fuzz targets for every parser of guest bytes the stack owns (plan 044
// P8): the link's frame filter, DHCP, SNTP, the DNS entry point and the
// ICMP rebuild. go test runs their seeds; go test -fuzz explores.

// FuzzInbound feeds frames to the link's filter of a running isolated
// stack (it diverts echo requests to the relay).
func FuzzInbound(f *testing.F) {
	for _, s := range [][]byte{
		tcpSYN(ap(GuestIP, 1), ap(pubA, 80)),
		udpFrame(ap(GuestIP, 1), ap(pubA, 53), []byte("q")),
		echoFrame(GuestIP, pubA, 1, 1, []byte("p")),
		echoFrame(GuestIP, GatewayIP, 1, 1, []byte("p")),
		dhcpFrame(dhcpMsg(dhcpDiscover, 1, nil)),
		ethFrame(GatewayMAC, []byte{0x46, 0, 0, 20}),
		make([]byte, ethHeaderLen),
	} {
		f.Add(s)
	}
	w := newWorldF(f)
	w.apply(w.state(ModeIsolated))
	f.Fuzz(func(t *testing.T, frame []byte) {
		if len(frame) < ethHeaderLen || len(frame) > maxFrame {
			return
		}
		w.st.inbound(append([]byte(nil), frame...))
		_, _ = parseIPv4(frame[ethHeaderLen:])
	})
}

func FuzzDHCP(f *testing.F) {
	g := GuestIP.As4()
	for _, s := range [][]byte{
		dhcpMsg(dhcpDiscover, 1, nil),
		dhcpMsg(dhcpRequest, 2, nil, optAddr(optRequested, GuestIP), optAddr(optServerID, GatewayIP)),
		dhcpMsg(dhcpRequest, 3, g[:]),
		dhcpMsg(dhcpInform, 4, g[:]),
		dhcpMsg(dhcpDiscover, 5, nil, opt(optOverload, 3)),
		{},
	} {
		f.Add(s)
	}
	d := srv()
	f.Fuzz(func(t *testing.T, p []byte) {
		r, ok := d.reply(p)
		if !ok {
			return
		}
		if len(r.payload) < dhcpMinReply || r.payload[0] != 2 {
			t.Fatalf("a malformed reply % x", r.payload)
		}
		if !r.broadcast && r.dst != GuestIP {
			t.Fatalf("unicast to %s", r.dst)
		}
		if !bytes.Equal(r.payload[28:34], guestMAC) {
			t.Fatal("a reply to another MAC")
		}
	})
}

func FuzzSNTP(f *testing.F) {
	req := make([]byte, ntpPacketLen)
	req[0] = 4<<3 | ntpModeClient
	f.Add(req)
	f.Add([]byte{0x1b})
	now := time.Now()
	f.Fuzz(func(t *testing.T, p []byte) {
		out, ok := sntpReply(p, now, now)
		if ok && (len(out) != ntpPacketLen || out[0]&7 != ntpModeServer) {
			t.Fatalf("reply % x", out)
		}
	})
}

// FuzzDNSEntry feeds queries to both answers of the stack's port 53: none's
// REFUSED and the gate's (gated, no upstream: SERVFAIL or nothing).
func FuzzDNSEntry(f *testing.F) {
	q := new(dns.Msg)
	q.SetQuestion("api.example.test.", dns.TypeA)
	raw, _ := q.Pack()
	f.Add(raw)
	q.SetQuestion("example.test.", dns.TypeAXFR)
	raw, _ = q.Pack()
	f.Add(raw)
	f.Add([]byte{0, 1, 0x81, 0x80, 0, 0, 0, 0, 0, 0, 0, 0})
	f.Add([]byte{})
	w := newWorldF(f)
	s := w.state(ModeGated)
	s.Upstreams = nil
	w.apply(s)
	f.Fuzz(func(t *testing.T, p []byte) {
		if out := refusedAnswer(p); out != nil {
			m := new(dns.Msg)
			if err := m.Unpack(out); err != nil || m.Rcode != dns.RcodeRefused || !m.Response {
				t.Fatalf("REFUSED answer %v, %v", m, err)
			}
		}
		_ = w.st.gate.AnswerDNS(GuestIP, p)
	})
}

func FuzzICMPRebuild(f *testing.F) {
	f.Add(buildEcho(icmpEcho, 1, 2, []byte("payload")))
	f.Add(buildEcho(icmpEchoReply, 1, 2, nil))
	f.Add(buildEcho(icmpEcho, 1, 2, make([]byte, icmpMaxPayload+1)))
	f.Add([]byte{8, 0})
	f.Fuzz(func(t *testing.T, msg []byte) {
		m, ok := rebuildRequest(msg)
		if !ok {
			return
		}
		if m.typ != icmpEcho || m.code != 0 || len(m.payload) > icmpMaxPayload {
			t.Fatalf("relayed %+v", m)
		}
		out := buildEcho(icmpEcho, 7, 9, m.payload)
		back, ok := parseEcho(out)
		if !ok || back.id != 7 || back.seq != 9 || !bytes.Equal(back.payload, m.payload) {
			t.Fatal("the rebuilt request does not parse back")
		}
		if len(out)+ipv4MinHeader > MTU {
			t.Fatalf("a rebuilt request of %d bytes would fragment", len(out))
		}
		_ = netip.Addr{}
	})
}
