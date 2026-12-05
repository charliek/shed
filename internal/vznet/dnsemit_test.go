package vznet

import (
	"encoding/binary"
	"testing"
	"time"

	"github.com/charliek/shed/internal/gate/policy"
	"github.com/miekg/dns"
)

// The gate's DNS answer is written under the state it was asked in: an
// answer resolved just before a newer state (a change to none, or the same
// mode at a later generation) and paused before its write is never sent
// after it; with no change it is, with the record asked for.
func TestPausedDNSAnswerDroppedAfterApply(t *testing.T) {
	const xid = 0x5a5a
	query := func(t *testing.T, name string) []byte {
		t.Helper()
		m := new(dns.Msg)
		m.SetQuestion(dns.Fqdn(name), dns.TypeA)
		m.Id = xid
		q, err := m.Pack()
		if err != nil {
			t.Fatal(err)
		}
		return udpFrame(ap(GuestIP, 40053), ap(GatewayIP, 53), q)
	}
	// answer matches the reply to the query: the ports and the
	// transaction ID.
	answer := func(p ipv4Packet) bool {
		if p.proto != protoUDP || p.src != GatewayIP || len(p.payload) < udpHeaderLen+2 {
			return false
		}
		u := p.payload
		return binary.BigEndian.Uint16(u[0:2]) == 53 && binary.BigEndian.Uint16(u[2:4]) == 40053 &&
			binary.BigEndian.Uint16(u[udpHeaderLen:udpHeaderLen+2]) == xid
	}
	for _, mode := range []Mode{ModeIsolated, ModeGated} {
		t.Run(string(mode), func(t *testing.T) {
			for _, change := range []string{"no change", "to none", "same mode, newer generation"} {
				t.Run(change, func(t *testing.T) {
					w := newWorld(t)
					w.dns.setA("api.example.test", pubA.String())
					w.up(w.state(mode, policy.Entry{Host: "api.example.test"}))
					reached, release := pauseEmit(t)
					w.send(query(t, "api.example.test"))
					select {
					case <-reached:
					case <-time.After(3 * time.Second):
						t.Fatal("no DNS answer reached its emission")
					}
					switch change {
					case "to none":
						w.apply(w.state(ModeNone))
					case "same mode, newer generation":
						w.apply(w.state(mode, policy.Entry{Host: "api.example.test"}))
					}
					release()
					p, _, got := w.recvIP(500*time.Millisecond, answer)
					if change != "no change" {
						if got {
							t.Fatal("the paused answer was written after the newer state")
						}
						return
					}
					if !got {
						t.Fatal("no answer with no state change")
					}
					m := new(dns.Msg)
					if err := m.Unpack(p.payload[udpHeaderLen:]); err != nil {
						t.Fatal(err)
					}
					if m.Rcode != dns.RcodeSuccess || len(m.Answer) != 1 {
						t.Fatalf("answer %v", m)
					}
					if a, ok := m.Answer[0].(*dns.A); !ok || a.A.String() != pubA.String() {
						t.Fatalf("answer record %v, want an A record %s", m.Answer[0], pubA)
					}
				})
			}
		})
	}
}
