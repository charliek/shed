//go:build gatetest

package netpolicy

import (
	"fmt"
	"net/netip"
	"slices"
	"strings"
	"testing"
)

// Plan 045 C5: a gatetest build lets its gate reach the fake upstreams
// network.gate.test.hosts maps names to (on the server's own host, a high
// port), after the resolvers and ahead of the refusal of the host's own
// addresses and the blocked ranges: TCP only, and only when the destination
// the gate dialled and the one after the host's NAT are both the
// upstream's address and port. One that is also a resolver is the
// resolver's exception alone. The script verifies against itself, counted
// and rule by rule.
func TestRenderGateEgressTestUpstreams(t *testing.T) {
	cfg := labConfig()
	cfg.GateUpstreams = []netip.AddrPort{netip.MustParseAddrPort("198.51.100.53:5353")}
	cfg.GateTestUpstreams = []netip.AddrPort{
		netip.MustParseAddrPort("192.0.2.20:47443"),
		netip.MustParseAddrPort("198.51.100.53:5353"),
		netip.MustParseAddrPort("192.0.2.20:47443"),
	}
	script, err := Render(cfg, gatedOnly())
	if err != nil {
		t.Fatal(err)
	}
	g := parseChains(t, script)["inet shed_lab_dev/gate_egress"]
	if g == nil || len(g.rules) != 8 {
		t.Fatalf("gate_egress = %v", g)
	}
	want := []string{
		"ct direction reply accept",
		"ct original ip daddr 198.51.100.53 ip daddr 198.51.100.53 meta l4proto { tcp, udp } th dport 5353 accept",
		"ct original ip daddr 192.0.2.20 ct original proto-dst 47443 ip daddr 192.0.2.20 tcp dport 47443 accept",
	}
	for i, w := range want {
		if g.rules[i] != w {
			t.Errorf("gate_egress rule %d = %q, want %q", i+1, g.rules[i], w)
		}
	}
	if !strings.HasPrefix(g.rules[3], "fib daddr type local") {
		t.Errorf("the fake upstream's exception is not ahead of the refusal of local addresses: %v", g.rules)
	}
	for _, r := range g.rules {
		if strings.Contains(r, "192.0.2.20") && (strings.Contains(r, "udp") || strings.Contains(r, "th dport")) {
			t.Errorf("the fake upstream's exception is not TCP only: %q", r)
		}
	}
	// Only the gate's own traffic reaches the chain.
	out := parseChains(t, script)["inet shed_lab_dev/output"]
	if out == nil || !slices.Contains(out.rules, fmt.Sprintf("meta skuid %d jump gate_egress", testGateUID)) {
		t.Errorf("gate_egress is not jumped to for the gate's user alone: %v", out)
	}
	ref := reference{bridge: tableText(script, "bridge"), inet: tableText(script, "inet")}
	for _, mode := range []verifyMode{countRules, sameRules} {
		if what := verifyListing(script, ref, TableName(cfg.ServerName), mode); what != "" {
			t.Errorf("the script does not verify against itself (mode %d): %s", mode, what)
		}
	}
	// nft 1.0.9 lists the rule exactly as rendered (checked with that
	// nft): the anchored comparison of gate_egress holds after an apply.
	listed := "ct original ip daddr 192.0.2.20 ct original proto-dst 47443 ip daddr 192.0.2.20 tcp dport 47443 accept"
	if normRule(listed) != normRule(g.rules[2]) {
		t.Errorf("nft's listing %q does not compare equal to the rendered %q", listed, g.rules[2])
	}
}

// A test upstream on IPv6 is rendered in the ip6 family, TCP only.
func TestRenderGateEgressTestUpstreamIPv6(t *testing.T) {
	cfg := labConfig()
	cfg.GateTestUpstreams = []netip.AddrPort{netip.MustParseAddrPort("[2001:db8::20]:47443")}
	script, err := Render(cfg, gatedOnly())
	if err != nil {
		t.Fatal(err)
	}
	w := "ct original ip6 daddr 2001:db8::20 ct original proto-dst 47443 ip6 daddr 2001:db8::20 tcp dport 47443 accept"
	if !strings.Contains(script, "\t\t"+w+"\n") {
		t.Errorf("no %q in gate_egress:\n%s", w, script)
	}
}
