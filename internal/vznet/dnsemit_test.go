package vznet

import (
	"testing"
	"time"

	"github.com/charliek/shed/internal/gate/policy"
	"github.com/miekg/dns"
)

// The gate's DNS answer is written under the state it was asked in: an
// answer resolved just before a change to none and paused before its write
// is never sent after the change; with no change it is.
func TestPausedDNSAnswerDroppedAfterApply(t *testing.T) {
	query := func(t *testing.T, name string) []byte {
		t.Helper()
		m := new(dns.Msg)
		m.SetQuestion(dns.Fqdn(name), dns.TypeA)
		q, err := m.Pack()
		if err != nil {
			t.Fatal(err)
		}
		return udpFrame(ap(GuestIP, 40053), ap(GatewayIP, 53), q)
	}
	answer := func(p ipv4Packet) bool { return p.proto == protoUDP && p.src == GatewayIP }
	for _, mode := range []Mode{ModeIsolated, ModeGated} {
		t.Run(string(mode), func(t *testing.T) {
			for _, change := range []bool{true, false} {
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
				if change {
					w.apply(w.state(ModeNone))
				}
				release()
				_, _, got := w.recvIP(500*time.Millisecond, answer)
				if got == change {
					t.Fatalf("change %v: answer written %v", change, got)
				}
			}
		})
	}
}
