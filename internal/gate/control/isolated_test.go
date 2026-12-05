package control

import (
	"net/netip"
	"strings"
	"testing"

	"github.com/charliek/shed/internal/gate"
)

// The isolated mode the VZ helper holds (plan 044 P3) has no wire form:
// Firecracker's set_state refuses an isolated shed exactly as before. A
// policy that says mode isolated is opaque to the channel and refused by
// the gate for that shed alone (closed), and a shed entry that carries
// anything but identity and policy is refused by the channel.
func TestSetStateRefusesIsolated(t *testing.T) {
	msg := []byte(`{"generation":3,"sheds":{"172.30.0.5":{"identity":{"name":"a","created_at":"2026-12-03T10:04:05Z"},"policy":{"version":1,"mode":"isolated"}},"172.30.0.6":{"identity":{"name":"b","created_at":"2026-12-03T10:04:05Z"},"policy":{"version":1,"mode":"gated","allow":[]}}}}`)
	p, err := DecodeSetStateParams(msg)
	if err != nil {
		t.Fatal(err)
	}
	g, err := gate.New(gate.Config{ListenIP: netip.MustParseAddr("127.0.0.1"), Upstreams: []string{"127.0.0.1:53"}})
	if err != nil {
		t.Fatal(err)
	}
	defer g.Close()
	res, err := g.SetState(p.Generation, p.Sheds)
	if err != nil {
		t.Fatal(err)
	}
	iso := res.Sheds[netip.MustParseAddr("172.30.0.5")]
	if iso.State != gate.ShedRefused || iso.Reason != `policy: mode "isolated", want "gated"` {
		t.Fatalf("isolated shed: %+v", iso)
	}
	if st := res.Sheds[netip.MustParseAddr("172.30.0.6")]; st.State != gate.ShedLoaded {
		t.Fatalf("gated shed beside it: %+v", st)
	}
	if st := g.Status()[netip.MustParseAddr("172.30.0.5")]; st.State != gate.ShedRefused {
		t.Fatalf("status: %+v", st)
	}
	// The refusal is the one the wire has always carried.
	out := encodeResult(t, 9, res)
	if !strings.Contains(string(out), `"172.30.0.5":{"state":"refused","reason":"policy: mode \"isolated\", want \"gated\""}`) {
		t.Fatalf("result on the wire: %s", out)
	}

	for _, c := range []struct{ name, bad string }{
		{"lowercase isolated", `{"generation":3,"sheds":{"172.30.0.5":{"identity":{"name":"a","created_at":"2026-12-03T10:04:05Z"},"isolated":{}}}}`},
		{"Go field name beside a policy", `{"generation":3,"sheds":{"172.30.0.5":{"identity":{"name":"a","created_at":"2026-12-03T10:04:05Z"},"policy":{"version":1,"mode":"gated"},"Isolated":{"AllowCIDRs":["10.0.0.0/8"]}}}}`},
	} {
		t.Run(c.name, func(t *testing.T) {
			if _, err := DecodeSetStateParams([]byte(c.bad)); err == nil || !strings.Contains(err.Error(), "unknown member") {
				t.Errorf("%s: %v, want an unknown member refused", c.bad, err)
			}
		})
	}
}
