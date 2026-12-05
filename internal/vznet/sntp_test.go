package vznet

import (
	"encoding/binary"
	"testing"
	"time"
)

func TestSNTPReply(t *testing.T) {
	req := make([]byte, ntpPacketLen)
	req[0] = 4<<3 | ntpModeClient
	req[2] = 6
	binary.BigEndian.PutUint64(req[40:48], 0x1122334455667788)
	recv := time.Date(2026, 12, 4, 10, 0, 0, 500_000_000, time.UTC)
	out, ok := sntpReply(req, recv, recv.Add(time.Millisecond))
	if !ok || len(out) != ntpPacketLen {
		t.Fatal("no reply")
	}
	if out[0] != 4<<3|ntpModeServer || out[1] != 2 || out[2] != 6 {
		t.Fatalf("header % x", out[:4])
	}
	if binary.BigEndian.Uint64(out[24:32]) != 0x1122334455667788 {
		t.Fatal("originate is not the client's transmit time")
	}
	rx := binary.BigEndian.Uint64(out[32:40])
	if secs := int64(rx>>32) - ntpEpochOffset; secs != recv.Unix() {
		t.Fatalf("receive time %d, want %d", secs, recv.Unix())
	}
	if frac := rx & 0xffffffff; frac < 1<<31-1000 || frac > 1<<31+1000 {
		t.Fatalf("receive fraction %#x, want about half a second", frac)
	}
	if binary.BigEndian.Uint64(out[40:48]) <= rx {
		t.Fatal("transmit time not after receive time")
	}
	for name, bad := range map[string][]byte{
		"short":     req[:47],
		"server":    append([]byte{4<<3 | ntpModeServer}, req[1:]...),
		"broadcast": append([]byte{4<<3 | 5}, req[1:]...),
		"version 0": append([]byte{ntpModeClient}, req[1:]...),
		"version 7": append([]byte{7<<3 | ntpModeClient}, req[1:]...),
	} {
		t.Run(name, func(t *testing.T) {
			if _, ok := sntpReply(bad, recv, recv); ok {
				t.Error("answered")
			}
		})
	}
}

// The gateway answers from the host's clock, through the stack.
func TestSNTPThroughTheStack(t *testing.T) {
	w := newWorld(t)
	w.up(w.state(ModeGated))
	req := make([]byte, ntpPacketLen)
	req[0] = 3<<3 | ntpModeClient
	before := time.Now()
	w.send(udpFrame(ap(GuestIP, 40123), ap(GatewayIP, ntpPort), req))
	p, _, ok := w.recvIP(2*time.Second, func(p ipv4Packet) bool {
		return p.proto == protoUDP && p.src == GatewayIP && len(p.payload) >= udpHeaderLen &&
			binary.BigEndian.Uint16(p.payload[0:2]) == ntpPort && binary.BigEndian.Uint16(p.payload[2:4]) == 40123
	})
	if !ok {
		t.Fatal("no answer")
	}
	out := p.payload[udpHeaderLen:]
	if len(out) != ntpPacketLen {
		t.Fatalf("a %d-byte reply, want %d: % x", len(out), ntpPacketLen, out)
	}
	secs := int64(binary.BigEndian.Uint64(out[40:48])>>32) - ntpEpochOffset
	if secs < before.Unix()-1 || secs > time.Now().Unix()+1 {
		t.Fatalf("transmit time %d is not the host's clock (%d)", secs, before.Unix())
	}
	// SNTP to another address is not the gateway's: gated refuses it.
	w.send(udpFrame(ap(GuestIP, 40124), ap(pubA, ntpPort), req))
	q, _, ok := w.recvIP(2*time.Second, nil)
	if !ok || q.proto != protoICMP {
		t.Fatalf("NTP to a public address in gated: %+v", q)
	}
}
