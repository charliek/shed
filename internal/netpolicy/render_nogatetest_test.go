//go:build !gatetest

package netpolicy

import (
	"net/netip"
	"strings"
	"testing"
)

// Plan 045 G16, A8: a build without the gatetest tag (every release) never
// renders a fake upstream's exception into gate_egress, whatever the
// config holds: the fence is the one without the field.
func TestRenderNoGateTestUpstreamsWithoutTheTag(t *testing.T) {
	cfg := labConfig()
	without, err := Render(cfg, gatedOnly())
	if err != nil {
		t.Fatal(err)
	}
	cfg.GateTestUpstreams = []netip.AddrPort{netip.MustParseAddrPort("192.0.2.20:47443")}
	with, err := Render(cfg, gatedOnly())
	if err != nil {
		t.Fatal(err)
	}
	if with != without || strings.Contains(with, "192.0.2.20") {
		t.Fatalf("a build without the gatetest tag rendered a fake upstream:\n%s", with)
	}
}
