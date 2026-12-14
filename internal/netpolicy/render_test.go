package netpolicy

import (
	"flag"
	"fmt"
	"net/netip"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
)

var update = flag.Bool("update", false, "rewrite the golden files")

// otherServerConfig is testConfig under another server name.
func otherServerConfig() Config {
	c := testConfig()
	c.ServerName = "srv-a"
	return c
}

// testTable is the tables' name for testConfig's server.
var testTable = TableName(testConfig().ServerName)

func testConfig() Config {
	return Config{ServerName: "mini3-dev", Bridge: "shed-br0", Gateway: "172.30.0.1"}
}

// labConfig is the config of the tests added with the gate (plan 043): a
// server "lab-dev" with the gate's ports, user and resolver.
func labConfig() Config {
	c := withGate(testConfig())
	c.ServerName = "lab-dev"
	return c
}

// withGate is c with the gate's ports, user and resolver.
func withGate(c Config) Config {
	c.Gate, c.GateUID, c.GateUpstreams = testGatePorts, testGateUID, testGateUpstreams
	return c
}

// testGateUID is the gate's user in the tests, and testGateUpstreams its
// resolver (a systemd-resolved host's, in a blocked range).
const testGateUID = 997

var testGateUpstreams = []netip.AddrPort{netip.MustParseAddrPort("127.0.0.53:53")}

// testGatePorts are the gate's default ports (plan 043 R5).
var testGatePorts = GatePorts{HTTP: 15080, TLS: 15443, TCP: 15000, DNS: 15353}

func mixedSheds() []Shed {
	return []Shed{
		{Name: "web", TAP: "shed-tap-2", MAC: "02:FC:00:00:02:5A", IP: "172.30.0.4", Profile: Isolated},
		{Name: "dev", TAP: "shed-tap-1", MAC: "02:FC:00:00:02:59", IP: "172.30.0.3", Profile: Open},
		{Name: "agent", TAP: "shed-tap-0", MAC: "02:FC:00:00:02:58", IP: "172.30.0.2", Profile: Isolated, P9Ports: []uint16{41007, 41003, 41003}},
	}
}

func checkGolden(t *testing.T, name, got string) {
	t.Helper()
	path := filepath.Join("testdata", name)
	if *update {
		if err := os.WriteFile(path, []byte(got), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	want, err := os.ReadFile(path)
	if err != nil {
		t.Fatalf("read golden (run with -update to create): %v", err)
	}
	if got != string(want) {
		t.Errorf("render differs from %s (run with -update after checking):\n%s", path, got)
	}
}

// closedSheds is a mix of every mode: two none sheds (one with 9P ports),
// an isolated one and an open one.
func closedSheds() []Shed {
	return []Shed{
		{Name: "web", TAP: "shed-tap-2", MAC: "02:FC:00:00:02:5A", IP: "172.30.0.4", Profile: Isolated},
		{Name: "dev", TAP: "shed-tap-1", MAC: "02:FC:00:00:02:59", IP: "172.30.0.3", Profile: Open},
		{Name: "vault", TAP: "shed-tap-3", MAC: "02:FC:00:00:02:5B", IP: "172.30.0.5", Profile: None, P9Ports: []uint16{41011}},
		{Name: "agent", TAP: "shed-tap-0", MAC: "02:FC:00:00:02:58", IP: "172.30.0.2", Profile: None},
	}
}

// openOnly is two open sheds, one with 9P ports (never rendered for an open
// shed) and an upper-case MAC.
func openOnly() []Shed {
	return []Shed{
		{Name: "dev", TAP: "shed-tap-1", MAC: "02:fc:00:00:02:59", IP: "172.30.0.3", Profile: Open, P9Ports: []uint16{41003}},
		{Name: "app", TAP: "shed-tap-4", MAC: "02:FC:00:00:02:5C", IP: "172.30.0.6", Profile: Open},
	}
}

// gatedOnly is one gated shed with a 9P port.
func gatedOnly() []Shed {
	return []Shed{{Name: "agent", TAP: "shed-tap-0", MAC: "02:fc:00:00:02:58", IP: "172.30.0.2", Profile: Gated, P9Ports: []uint16{41003}}}
}

// gatedSheds is a mix of every mode: two gated sheds (one with 9P ports), a
// none, an isolated and an open one.
func gatedSheds() []Shed {
	return []Shed{
		{Name: "web", TAP: "shed-tap-2", MAC: "02:FC:00:00:02:5A", IP: "172.30.0.4", Profile: Isolated},
		{Name: "dev", TAP: "shed-tap-1", MAC: "02:FC:00:00:02:59", IP: "172.30.0.3", Profile: Open},
		{Name: "vault", TAP: "shed-tap-3", MAC: "02:FC:00:00:02:5B", IP: "172.30.0.5", Profile: None, P9Ports: []uint16{41011}},
		{Name: "agent", TAP: "shed-tap-0", MAC: "02:FC:00:00:02:58", IP: "172.30.0.2", Profile: Gated, P9Ports: []uint16{41007, 41003}},
		{Name: "crawler", TAP: "shed-tap-4", MAC: "02:FC:00:00:02:5C", IP: "172.30.0.6", Profile: Gated},
	}
}

func TestRenderGoldens(t *testing.T) {
	withAllow := testConfig()
	withAllow.AllowCIDRs = []string{"192.168.77.5/24", "10.20.0.0/16"}
	labAllow := labConfig()
	labAllow.AllowCIDRs = withAllow.AllowCIDRs
	cases := []struct {
		golden string
		cfg    Config
		sheds  []Shed
	}{
		{"mixed_allow.nft", withAllow, mixedSheds()},
		{"mixed_noallow.nft", testConfig(), mixedSheds()},
		{"no_guarded.nft", testConfig(), nil},
		{"open_only.nft", otherServerConfig(), openOnly()},
		{"none_only.nft", testConfig(), []Shed{{Name: "vault", TAP: "shed-tap-0", MAC: "02:fc:00:00:02:58", IP: "172.30.0.2", Profile: None, P9Ports: []uint16{41003}}}},
		{"mixed_closed.nft", withAllow, closedSheds()},
		{"gated_only.nft", labConfig(), gatedOnly()},
		{"mixed_gated.nft", labAllow, gatedSheds()},
	}
	for _, tc := range cases {
		t.Run(tc.golden, func(t *testing.T) {
			got, err := Render(tc.cfg, tc.sheds)
			if err != nil {
				t.Fatal(err)
			}
			checkGolden(t, tc.golden, got)
		})
	}
}

// Nested and duplicate allow_cidrs render as the outermost ranges only, so
// the interval set has no overlapping elements (nft refuses those without
// auto-merge), and the script equals the one for the non-overlapping list.
func TestRenderDropsCoveredAllowCIDRs(t *testing.T) {
	overlapping := testConfig()
	overlapping.AllowCIDRs = []string{"10.20.0.0/16", "192.168.77.5/24", "10.0.0.0/8", "10.20.30.0/24", "192.168.77.0/24", "10.0.0.0/8"}
	got, err := Render(overlapping, mixedSheds())
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(got, "elements = { 192.168.77.0/24, 10.0.0.0/8 }") {
		t.Errorf("allow4 should hold only 192.168.77.0/24 and 10.0.0.0/8:\n%s", got)
	}
	plain := testConfig()
	plain.AllowCIDRs = []string{"192.168.77.0/24", "10.0.0.0/8"}
	want, err := Render(plain, mixedSheds())
	if err != nil {
		t.Fatal(err)
	}
	if got != want {
		t.Error("overlapping allow_cidrs render differently from their outermost ranges")
	}
}

// The order of the input never changes the script, so an unchanged state
// renders the same bytes.
func TestRenderDeterministic(t *testing.T) {
	a, err := Render(testConfig(), mixedSheds())
	if err != nil {
		t.Fatal(err)
	}
	rev := mixedSheds()
	for i, j := 0, len(rev)-1; i < j; i, j = i+1, j-1 {
		rev[i], rev[j] = rev[j], rev[i]
	}
	b, err := Render(testConfig(), rev)
	if err != nil {
		t.Fatal(err)
	}
	if a != b {
		t.Error("render depends on input order")
	}
}

func TestRenderShape(t *testing.T) {
	got, err := Render(testConfig(), mixedSheds())
	if err != nil {
		t.Fatal(err)
	}
	// The open shed is in the open sets of the bridge table and nowhere
	// else (openShedOnlyBound checks every set).
	openShedOnlyBound(t, got, "shed-tap-1", "02:fc:00:00:02:59", "172.30.0.3")
	// The script replaces only this server's two tables, atomically.
	for _, want := range []string{
		"add table bridge shed_mini3_dev\ndelete table bridge shed_mini3_dev\n",
		"add table inet shed_mini3_dev\ndelete table inet shed_mini3_dev\n",
	} {
		if !strings.Contains(got, want) {
			t.Errorf("missing %q", want)
		}
	}
	for _, line := range strings.Split(got, "\n") {
		if strings.Contains(line, "table ") && !strings.Contains(line, "shed_mini3_dev") && !strings.HasPrefix(line, "#") {
			t.Errorf("names another table: %q", line)
		}
		// Only drops are added: an accept is only ever a chain's own verdict.
		if strings.Contains(line, "flush") || strings.Contains(line, "ruleset") {
			t.Errorf("touches more than its tables: %q", line)
		}
	}
	// MACs are lowercased; host ports are deduplicated.
	if !strings.Contains(got, `"shed-tap-0" . 02:fc:00:00:02:58 . 172.30.0.2`) {
		t.Error("addr4 element missing or not lowercased")
	}
	// A guarded shed's MAC is bound to its port whatever the frame carries:
	// after the guarded ports have jumped to their own verification, any
	// other port sending with a guarded MAC is dropped before the bridge can
	// learn it, ahead of the claimed-IP checks.
	if !strings.Contains(got, "elements = { 02:fc:00:00:02:58, 02:fc:00:00:02:5a }") {
		t.Error("guarded_macs set missing or wrong")
	}
	jump := strings.Index(got, "iifname @guarded_ports jump from_guarded")
	macDrop := strings.Index(got, "ether saddr @guarded_macs drop")
	arp := strings.Index(got, "ether type arp arp saddr ip @guarded_ip4 jump verify_arp")
	if jump < 0 || macDrop < jump || arp < macDrop {
		t.Errorf("prerouting order: jump %d, MAC drop %d, ARP check %d", jump, macDrop, arp)
	}
	if strings.Count(got, "172.30.0.2 . 41003") != 1 {
		t.Error("host port not deduplicated")
	}
	if strings.Contains(got, "elements = {  }") || strings.Contains(got, "elements = { }") {
		t.Error("empty elements clause")
	}
}

func TestRenderRefusesBadInput(t *testing.T) {
	ok := Shed{Name: "a", TAP: "shed-tap-0", MAC: "02:fc:00:00:00:02", IP: "172.30.0.2", Profile: Isolated}
	cases := map[string]func(*Config, *Shed){
		"bridge with quote": func(c *Config, _ *Shed) { c.Bridge = `br"0` },
		"bridge too long":   func(c *Config, _ *Shed) { c.Bridge = "a-very-long-bridge-name" },
		"gateway v6":        func(c *Config, _ *Shed) { c.Gateway = "fd00::1" },
		"allow not cidr":    func(c *Config, _ *Shed) { c.AllowCIDRs = []string{"192.168.1.1"} },
		"tap injection":     func(_ *Config, s *Shed) { s.TAP = `x" accept;` },
		"bad mac":           func(_ *Config, s *Shed) { s.MAC = "02:fc:00:00:00" },
		"bad ip":            func(_ *Config, s *Shed) { s.IP = "172.30.0.300" },
	}
	for name, mut := range cases {
		cfg, s := testConfig(), ok
		mut(&cfg, &s)
		if _, err := Render(cfg, []Shed{s}); err == nil {
			t.Errorf("%s: rendered", name)
		}
	}
	// An open shed's binding is rendered, so it is validated as a guarded
	// shed is (the Manager leaves an invalid one out of its state).
	for name, mut := range cases {
		cfg, s := testConfig(), ok
		s.Profile = Open
		mut(&cfg, &s)
		if _, err := Render(cfg, []Shed{s}); err == nil {
			t.Errorf("open shed, %s: rendered", name)
		}
	}
}

func TestTableName(t *testing.T) {
	for in, want := range map[string]string{
		"mini3-dev":    "shed_mini3_dev",
		"mini3":        "shed_mini3",
		"my.server 1!": "shed_my_server_1_",
		"A_b":          "shed_A_b",
	} {
		if got := TableName(in); got != want {
			t.Errorf("TableName(%q) = %q, want %q", in, got, want)
		}
	}
	got := RenderTeardown("mini3-dev")
	want := "add table bridge shed_mini3_dev\ndelete table bridge shed_mini3_dev\nadd table inet shed_mini3_dev\ndelete table inet shed_mini3_dev\n"
	if got != want {
		t.Errorf("teardown = %q", got)
	}
}

func TestParse(t *testing.T) {
	for in, want := range map[string]Profile{"": Open, "open": Open, "isolated": Isolated, "gated": Gated, "none": None} {
		got, err := Parse(in)
		if err != nil || got != want {
			t.Errorf("Parse(%q) = %q, %v", in, got, err)
		}
	}
	for _, in := range []string{"proxy-only", "Isolated", "None", "closed"} {
		if _, err := Parse(in); err == nil {
			t.Errorf("Parse(%q) accepted", in)
		}
	}
	if Open.Guarded() || !Isolated.Guarded() || !None.Guarded() || !Gated.Guarded() {
		t.Error("Guarded")
	}
	if Open.Closed() || Isolated.Closed() || !None.Closed() || Gated.Closed() {
		t.Error("Closed")
	}
	if Open.Strict() || Isolated.Strict() || !None.Strict() || !Gated.Strict() {
		t.Error("Strict")
	}
}

// A rule set with no closed shed has no closed4 and no closed rule, so it is
// byte for byte what this build rendered before none existed (the three
// older goldens hold the bytes).
func TestRenderNoClosedShedRendersNoClosedRules(t *testing.T) {
	for _, sheds := range [][]Shed{mixedSheds(), nil} {
		got, err := Render(testConfig(), sheds)
		if err != nil {
			t.Fatal(err)
		}
		if strings.Contains(got, "closed") {
			t.Errorf("closed rules without a closed shed:\n%s", got)
		}
	}
}

// A rule set with no gated shed has no gated set, no redirect and no output
// chain, so every rule set without one is byte for byte what this build
// rendered before gated sheds were (the older goldens hold the bytes), and
// needs no gate ports.
func TestRenderNoGatedShedRendersNoGatedRules(t *testing.T) {
	noGate := labConfig()
	noGate.Gate = GatePorts{}
	for name, sheds := range map[string][]Shed{"isolated": mixedSheds(), "closed": closedSheds(), "none at all": nil} {
		got, err := Render(noGate, sheds)
		if err != nil {
			t.Fatalf("%s: %v", name, err)
		}
		for _, unwanted := range []string{"gated", "gate", "type nat", "dnat", "redirect", "chain output", "15080", "15443", "15000", "15353"} {
			if strings.Contains(got, unwanted) {
				t.Errorf("%s: rendered %q with no gated shed", name, unwanted)
			}
		}
	}
}

// A gated shed is not closed: it is in gated4 (and in every guarded set),
// never in closed4, and its TCP and DNS are redirected to the gate's ports
// on the gateway: 9P to its own ports is left alone, port 53 (UDP and TCP)
// goes to DNS, 80 to HTTP, 443 to TLS and any other TCP to TCP, in that
// order, at dstnat - 10, keyed on the bridge and the gated sources only.
func TestRenderGatedRedirectsToTheGate(t *testing.T) {
	cfg := labConfig()
	cfg.Gate = GatePorts{HTTP: 25080, TLS: 25443, TCP: 25000, DNS: 25353}
	script, err := Render(cfg, gatedSheds())
	if err != nil {
		t.Fatal(err)
	}
	chains := parseChains(t, script)
	bridgeT, _ := parseTable(script, "bridge", "shed_lab_dev")
	inetT, _ := parseTable(script, "inet", "shed_lab_dev")
	if g := inetT.sets["gated4"]; g == nil || !sameElems(g.elems, []string{"172.30.0.2", "172.30.0.6"}) {
		t.Errorf("gated4 = %v", g)
	}
	if g := bridgeT.sets["gated_ports"]; g == nil || !sameElems(g.elems, []string{`"shed-tap-0"`, `"shed-tap-4"`}) {
		t.Errorf("gated_ports = %v", g)
	}
	if c := inetT.sets["closed4"]; c == nil || !sameElems(c.elems, []string{"172.30.0.5"}) {
		t.Errorf("closed4 = %v; want the none shed only", c)
	}
	if g := inetT.sets["guarded4"]; g == nil || !sameElems(g.elems, []string{"172.30.0.2", "172.30.0.4", "172.30.0.5", "172.30.0.6"}) {
		t.Errorf("guarded4 = %v", g)
	}
	if !strings.Contains(script, "type nat hook prerouting priority dstnat - 10; policy accept;") {
		t.Error("the redirect does not run at dstnat - 10")
	}
	if pre := chains["inet shed_lab_dev/gated_pre"]; pre == nil || strings.Join(pre.rules, "|") != `iifname "shed-br0" ip saddr @gated4 jump to_gate` {
		t.Errorf("gated_pre = %v", pre)
	}
	want := []string{
		"ip daddr 172.30.0.1 ip saddr . tcp dport @host_allow return",
		"udp dport 53 ct mark set ct mark & 0xf1ffffff | 0x01000000 dnat ip to 172.30.0.1:25353",
		"tcp dport 53 ct mark set ct mark & 0xf1ffffff | 0x01000000 dnat ip to 172.30.0.1:25353",
		"tcp dport 80 ct mark set ct mark & 0xf2ffffff | 0x02000000 dnat ip to 172.30.0.1:25080",
		"tcp dport 443 ct mark set ct mark & 0xf3ffffff | 0x03000000 dnat ip to 172.30.0.1:25443",
		"meta l4proto tcp ct mark set ct mark & 0xf4ffffff | 0x04000000 dnat ip to 172.30.0.1:25000",
	}
	if tg := chains["inet shed_lab_dev/to_gate"]; tg == nil || strings.Join(tg.rules, "|") != strings.Join(want, "|") {
		t.Errorf("to_gate = %v, want %v", tg, want)
	}
	if gi := chains["inet shed_lab_dev/gated_in"]; gi == nil || strings.Join(gi.rules, "|") != strings.Join([]string{
		"ip daddr 172.30.0.1 ip saddr . tcp dport @host_allow accept",
		"ip daddr 172.30.0.1 ct status dnat ct mark & 0x0f000000 == 0x02000000 tcp dport 25080 accept",
		"ip daddr 172.30.0.1 ct status dnat ct mark & 0x0f000000 == 0x03000000 tcp dport 25443 accept",
		"ip daddr 172.30.0.1 ct status dnat ct mark & 0x0f000000 == 0x04000000 tcp dport 25000 accept",
		"ip daddr 172.30.0.1 ct status dnat ct mark & 0x0f000000 == 0x01000000 meta l4proto { tcp, udp } th dport 25353 accept",
		closedRefuseTCP,
		closedRefuse,
	}, "|") {
		t.Errorf("gated_in is not its 9P, the redirected gate ports, then refusals: %v", gi)
	}
	if out := chains["inet shed_lab_dev/output"]; out == nil || strings.Join(out.rules, "|") != `oifname "shed-br0" ip daddr @gated4 jump gated_out|meta skuid 997 jump gate_egress` {
		t.Errorf("output = %v; want the gated shed's delivery, then the gate's own traffic", out)
	}
	if g := chains["inet shed_lab_dev/gate_egress"]; g == nil || strings.Join(g.rules, "|") != strings.Join([]string{
		"ct direction reply accept",
		"ct original ip daddr 127.0.0.53 ip daddr 127.0.0.53 meta l4proto { tcp, udp } th dport 53 accept",
		"fib daddr type local " + closedRefuseTCP,
		"fib daddr type local " + closedRefuse,
		"ip daddr @blocked4 " + closedRefuseTCP,
		"ip daddr @blocked4 " + closedRefuse,
		"meta nfproto ipv6 drop",
	}, "|") {
		t.Errorf("gate_egress is not the replies, its resolver as dialled, then the host's own addresses, the blocked ranges and IPv6 refused: %v", g)
	}
	if !strings.Contains(script, "type filter hook output priority filter; policy accept;") {
		t.Error("output is not a filter chain on the output hook")
	}
	if g := chains["inet shed_lab_dev/gated_out"]; g == nil || strings.Join(g.rules, "|") != strings.Join([]string{
		"ip saddr 172.30.0.1 ip daddr . tcp sport @host_allow accept",
		"ip saddr 172.30.0.1 ct status dnat ct direction reply ct mark & 0x0f000000 == 0x02000000 tcp sport 25080 accept",
		"ip saddr 172.30.0.1 ct status dnat ct direction reply ct mark & 0x0f000000 == 0x03000000 tcp sport 25443 accept",
		"ip saddr 172.30.0.1 ct status dnat ct direction reply ct mark & 0x0f000000 == 0x04000000 tcp sport 25000 accept",
		"ip saddr 172.30.0.1 ct status dnat ct direction reply ct mark & 0x0f000000 == 0x01000000 meta l4proto { tcp, udp } th sport 25353 accept",
		closedAllowReset,
		closedAllowUnreach,
		"drop",
	}, "|") {
		t.Errorf("gated_out is not its 9P replies, the gate's replies, the refusals, then a drop: %v", g)
	}
	if post := chains["bridge shed_lab_dev/post"]; post == nil || strings.Join(post.rules, "|") != "meta obrname \"shed-br0\" jump to_open|oifname @closed_ports jump to_closed|oifname @gated_ports jump to_gated" {
		t.Errorf("post = %v", post)
	}
	if tg := chains["bridge shed_lab_dev/to_gated"]; tg == nil || strings.Join(tg.rules, "|") != "ether type arp accept|"+gatedDeliverUnicast+"|drop" {
		t.Errorf("to_gated is not ARP, unicast to the shed itself, then a drop: %v", tg)
	}
	// A gated shed's UDP is not refused by the bridge (its DNS is
	// redirected): the bridge's UDP refusal is the closed sheds' alone.
	if vi := chains["bridge shed_lab_dev/verify_ip"]; vi == nil || strings.Contains(strings.Join(vi.rules, "|"), "gated") {
		t.Errorf("verify_ip = %v", vi)
	}
}

// The gate's own traffic (gate_egress): rendered only with a gated shed
// and a gate user; the replies to connections opened to the gate pass
// first (another server's gate, as the same user, answering its own sheds);
// each resolver is an exception as the destination dialled only (an IPv6
// one in ip6); no gate user renders no chain and no jump (no gate can run
// then).
func TestRenderGateEgress(t *testing.T) {
	if script, err := Render(labConfig(), mixedSheds()); err != nil || strings.Contains(script, "gate_egress") || strings.Contains(script, "skuid") {
		t.Errorf("no gated shed: gate_egress rendered (%v):\n%s", err, script)
	}
	cfg := labConfig()
	cfg.GateUpstreams = []netip.AddrPort{netip.MustParseAddrPort("10.0.0.2:5353"), netip.MustParseAddrPort("[::1]:53")}
	script, err := Render(cfg, gatedOnly())
	if err != nil {
		t.Fatal(err)
	}
	chains := parseChains(t, script)
	g := chains["inet shed_lab_dev/gate_egress"]
	if g == nil || len(g.rules) != 8 || g.rules[0] != "ct direction reply accept" ||
		g.rules[1] != "ct original ip daddr 10.0.0.2 ip daddr 10.0.0.2 meta l4proto { tcp, udp } th dport 5353 accept" ||
		g.rules[2] != "ct original ip6 daddr ::1 ip6 daddr ::1 meta l4proto { tcp, udp } th dport 53 accept" {
		t.Errorf("gate_egress = %v", g)
	}
	cfg.GateUID = 0
	script, err = Render(cfg, gatedOnly())
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(script, "gate_egress") || strings.Contains(script, "skuid") {
		t.Errorf("no gate user: gate_egress rendered:\n%s", script)
	}
}

// The gate's ports must all be set, and differ, when a gated shed is
// rendered.
func TestRenderGatedNeedsTheGatePorts(t *testing.T) {
	for name, p := range map[string]GatePorts{
		"none":       {},
		"no dns":     {HTTP: 15080, TLS: 15443, TCP: 15000},
		"same ports": {HTTP: 15080, TLS: 15080, TCP: 15000, DNS: 15353},
	} {
		cfg := labConfig()
		cfg.Gate = p
		if _, err := Render(cfg, gatedOnly()); err == nil {
			t.Errorf("%s: rendered", name)
		}
	}
}

// Each redirect marks its connection with the listener it chose, keeping
// every other bit of the mark; gated_in and gated_out accept a gate port
// only with the mark of the listener on that port. So the four listeners
// have four distinct marks, all in the gate's bits.
func TestRenderGatedMarksNameTheListener(t *testing.T) {
	script, err := Render(labConfig(), gatedOnly())
	if err != nil {
		t.Fatal(err)
	}
	chains := parseChains(t, script)
	set := map[string]string{} // gate port -> mark the redirect sets
	for _, r := range chains["inet shed_lab_dev/to_gate"].rules {
		var mask, val uint32
		var port string
		i := strings.Index(r, "ct mark set ")
		if i < 0 {
			continue
		}
		if _, err := fmt.Sscanf(r[i:], "ct mark set ct mark & 0x%x | 0x%x dnat ip to 172.30.0.1:%s", &mask, &val, &port); err != nil {
			t.Fatalf("to_gate rule %q: %v", r, err)
		}
		if val&^gateMarkMask != 0 || val == 0 || mask != ^gateMarkMask|val {
			t.Errorf("to_gate rule %q does not set only the gate's bits", r)
		}
		mark := fmt.Sprintf("0x%08x", val)
		if prev, ok := set[port]; ok && prev != mark {
			t.Errorf("port %s is marked %s and %s", port, prev, mark)
		}
		set[port] = mark
	}
	want := map[string]string{"15353": "0x01000000", "15080": "0x02000000", "15443": "0x03000000", "15000": "0x04000000"}
	if fmt.Sprint(set) != fmt.Sprint(want) {
		t.Fatalf("to_gate marks = %v, want %v", set, want)
	}
	for chain, dir := range map[string]string{"gated_in": "dport", "gated_out": "sport"} {
		got := map[string]string{}
		for _, r := range chains["inet shed_lab_dev/"+chain].rules {
			if !strings.Contains(r, "ct status dnat") {
				continue
			}
			_, after, _ := strings.Cut(r, "ct mark & 0x0f000000 == ")
			mark, rest, _ := strings.Cut(after, " ")
			_, port, _ := strings.Cut(rest, dir+" ")
			port, _, _ = strings.Cut(port, " ")
			got[port] = mark
		}
		if fmt.Sprint(got) != fmt.Sprint(want) {
			t.Errorf("%s accepts %v, want %v", chain, got, want)
		}
	}
}

// nftChain is one chain of a rendered script: its rule lines in order.
type nftChain struct {
	table string
	name  string
	rules []string
}

// parseChains reads every chain of a rendered script (both tables), keyed
// "family name/chain".
func parseChains(t *testing.T, script string) map[string]*nftChain {
	t.Helper()
	chains := map[string]*nftChain{}
	var table string
	var cur *nftChain
	depth := 0
	for _, raw := range strings.Split(script, "\n") {
		line := strings.TrimSpace(raw)
		switch {
		case line == "" || strings.HasPrefix(line, "#"):
			continue
		case depth == 0 && strings.HasPrefix(line, "table ") && strings.HasSuffix(line, "{"):
			table = strings.TrimSuffix(strings.TrimPrefix(line, "table "), " {")
			depth = 1
		case depth == 1 && strings.HasPrefix(line, "chain ") && strings.HasSuffix(line, "{"):
			name := strings.TrimSuffix(strings.TrimPrefix(line, "chain "), " {")
			cur = &nftChain{table: table, name: name}
			chains[table+"/"+name] = cur
			depth = 2
		case depth == 1 && strings.HasPrefix(line, "set ") && strings.HasSuffix(line, "{"):
			depth = 2
		case line == "}":
			depth--
			if depth < 2 {
				cur = nil
			}
		case cur != nil && depth == 2:
			if strings.HasPrefix(line, "type ") && strings.Contains(line, " hook ") {
				continue // the base chain's header, not a rule
			}
			cur.rules = append(cur.rules, line)
		}
	}
	if depth != 0 {
		t.Fatalf("unbalanced braces in the script:\n%s", script)
	}
	return chains
}

// acceptsEstablished reports whether rule accepts a packet because its
// connection is established: the rule itself, or a jump to a chain of the
// same table that does (followed through jumps).
func acceptsEstablished(chains map[string]*nftChain, table, rule string, seen map[string]bool) bool {
	if strings.Contains(rule, "ct state established") && strings.HasSuffix(rule, "accept") {
		return true
	}
	fields := strings.Fields(rule)
	for i, f := range fields {
		if (f == "jump" || f == "goto") && i+1 < len(fields) {
			key := table + "/" + fields[i+1]
			if seen[key] {
				return false
			}
			seen[key] = true
			if c, ok := chains[key]; ok {
				for _, r := range c.rules {
					if acceptsEstablished(chains, table, r, seen) {
						return true
					}
				}
			}
		}
	}
	return false
}

// R13: for a closed address no rule accepts a packet because its connection
// is established. In every chain, every rule matching @closed4 comes before
// any rule that accepts established connections (itself or through a jump),
// and every chain a @closed4 rule jumps to accepts nothing established and
// ends in a verdict that stops everything (a drop, or a refusal: a closed
// shed's own traffic is refused, so its resolver fails at once instead of
// timing out). Traffic to a closed shed is dropped.
func TestRenderClosedRulesPrecedeEstablishedAccepts(t *testing.T) {
	withAllow := testConfig()
	withAllow.AllowCIDRs = []string{"192.168.77.0/24"}
	for name, sheds := range map[string][]Shed{
		"none only": {{Name: "vault", TAP: "shed-tap-0", MAC: "02:fc:00:00:02:58", IP: "172.30.0.2", Profile: None}},
		"mixed":     closedSheds(),
	} {
		t.Run(name, func(t *testing.T) {
			script, err := Render(withAllow, sheds)
			if err != nil {
				t.Fatal(err)
			}
			chains := parseChains(t, script)
			matched := 0
			for key, c := range chains {
				firstEstablished := -1
				for i, r := range c.rules {
					if acceptsEstablished(chains, c.table, r, map[string]bool{}) {
						firstEstablished = i
						break
					}
				}
				for i, r := range c.rules {
					if !strings.Contains(r, "@closed4") {
						continue
					}
					matched++
					if firstEstablished >= 0 && i > firstEstablished {
						t.Errorf("%s: rule %d %q comes after the established accept %q", key, i, r, c.rules[firstEstablished])
					}
					fields := strings.Fields(r)
					switch last := fields[len(fields)-1]; {
					case last == "drop":
					case strings.HasSuffix(r, " "+closedRefuseTCP), strings.HasSuffix(r, " "+closedRefuse):
						if !strings.HasPrefix(r, "ip saddr @closed4 ") {
							t.Errorf("%s: %q refuses traffic that is not the closed shed's own", key, r)
						}
					case len(fields) >= 2 && fields[len(fields)-2] == "jump":
						target, ok := chains[c.table+"/"+last]
						if !ok {
							t.Fatalf("%s: %q jumps to a chain that does not exist", key, r)
						}
						for _, tr := range target.rules {
							if acceptsEstablished(chains, c.table, tr, map[string]bool{}) {
								t.Errorf("%s: %q jumps to %s, which accepts established connections (%q)", key, r, last, tr)
							}
						}
						if n := len(target.rules); n == 0 || (target.rules[n-1] != "drop" && target.rules[n-1] != closedRefuse) {
							t.Errorf("%s: %q jumps to %s, which does not end in a verdict that stops everything", key, r, last)
						}
					default:
						t.Errorf("%s: %q is neither a drop, a refusal nor a jump", key, r)
					}
				}
			}
			// Both directions of forwarding and the host input path.
			if matched < 3 {
				t.Errorf("only %d rules match @closed4:\n%s", matched, script)
			}
			// The TAP drops come first: the guarded TAPs', then (when an open
			// shed is in the set) the open TAPs'.
			// The TAP drops come first, then the drops of the sheds'
			// addresses from another interface.
			drops := []string{tapDrop}
			anyOpen := false
			for _, s := range sheds {
				anyOpen = anyOpen || !s.Profile.Guarded()
			}
			if anyOpen {
				drops = append(drops, openTapIngressDrop)
			}
			drops = append(drops, `iifname != "shed-br0" ip saddr @guarded4 drop`)
			if anyOpen {
				drops = append(drops, `iifname != "shed-br0" ip saddr @open4 drop`)
			}
			k := len(drops)
			fwd := chains["inet shed_mini3_dev/forward"]
			if fwd == nil || len(fwd.rules) < k+3 || !slices.Equal(fwd.rules[:k], drops) || fwd.rules[k] != "ip saddr @closed4 "+closedRefuseTCP || fwd.rules[k+1] != "ip saddr @closed4 "+closedRefuse || fwd.rules[k+2] != "ip daddr @closed4 drop" {
				t.Errorf("forward does not open with the TAP drops, then the closed refusals and drop: %v", fwd)
			}
			// The bridge table refuses a closed shed's UDP once its source
			// is verified (past the kernel's ICMP rate limit), from a set
			// that holds exactly closed4's addresses.
			if vi := chains["bridge shed_mini3_dev/verify_ip"]; vi == nil || len(vi.rules) != 3 || vi.rules[0] != "iifname . ether saddr . ip saddr @addr4 ip saddr @closed_ip4 "+closedRefuseUDPBridge || vi.rules[1] != "iifname . ether saddr . ip saddr @addr4 accept" || vi.rules[2] != "drop" {
				t.Errorf("verify_ip does not refuse the closed shed's verified UDP before its accept: %v", vi)
			}
			bridgeSet, _ := parseTable(script, "bridge", "shed_mini3_dev")
			inetSet, _ := parseTable(script, "inet", "shed_mini3_dev")
			if b, i := bridgeSet.sets["closed_ip4"], inetSet.sets["closed4"]; b == nil || i == nil || strings.Join(b.elems, ",") != strings.Join(i.elems, ",") {
				t.Errorf("bridge closed_ip4 %v differs from inet closed4 %v", b, i)
			}
			if ci := chains["inet shed_mini3_dev/closed_in"]; ci == nil || len(ci.rules) != 3 || !strings.HasSuffix(ci.rules[0], "@host_allow accept") || ci.rules[1] != closedRefuseTCP || ci.rules[2] != closedRefuse {
				t.Errorf("closed_in is not host_allow, then a TCP reset, then a refusal of the rest: %v", ci)
			}
			in := chains["inet shed_mini3_dev/input"]
			if in == nil || len(in.rules) != k+2 || !slices.Equal(in.rules[:k], drops) || !strings.Contains(in.rules[k], "@closed4 jump closed_in") || !strings.Contains(in.rules[k+1], "@guarded4 jump guarded_in") {
				t.Errorf("input does not drop the TAPs, then reach closed_in before guarded_in: %v", in)
			}
			// What the bridge sends out of a closed shed's TAP (the host's
			// frames and forwarded ones alike): ARP, its 9P replies and the
			// two refusals, nothing else; no inet output chain.
			post := chains["bridge shed_mini3_dev/post"]
			if anyOpen && post != nil && len(post.rules) > 0 && post.rules[0] == `meta obrname "shed-br0" jump to_open` {
				post = &nftChain{table: post.table, name: post.name, rules: post.rules[1:]}
			}
			if post == nil || len(post.rules) != 1 || post.rules[0] != "oifname @closed_ports jump to_closed" {
				t.Errorf("post does not send what goes out of a closed TAP to to_closed: %v", post)
			}
			tc := chains["bridge shed_mini3_dev/to_closed"]
			if tc == nil || strings.Join(tc.rules, "|") != strings.Join([]string{
				"ether type arp accept",
				"ether type != ip drop",
				"ip saddr 172.30.0.1 ip daddr . tcp sport @closed_host_allow accept",
				closedAllowReset,
				closedAllowUnreach,
				"drop",
			}, "|") {
				t.Errorf("to_closed is not ARP, the 9P replies, the reset, the ICMP refusal, then a drop: %v", tc)
			}
			for _, gone := range []string{"inet shed_mini3_dev/output", "inet shed_mini3_dev/closed_out"} {
				if _, ok := chains[gone]; ok {
					t.Errorf("%s is still rendered", gone)
				}
			}
			// closed_ports and closed_host_allow are exactly the closed
			// sheds' TAPs and host ports.
			var wantPorts, wantAllow []string
			for _, s := range sheds {
				if s.Profile.Closed() {
					wantPorts = append(wantPorts, fmt.Sprintf("%q", s.TAP))
					for _, p := range s.HostPorts() {
						wantAllow = append(wantAllow, fmt.Sprintf("%s . %d", s.IP, p))
					}
				}
			}
			if got := bridgeSet.sets["closed_ports"]; got == nil || !sameElems(got.elems, wantPorts) {
				t.Errorf("closed_ports = %v, want %v", got, wantPorts)
			}
			if got := bridgeSet.sets["closed_host_allow"]; got == nil || !sameElems(got.elems, wantAllow) {
				t.Errorf("closed_host_allow = %v, want %v", got, wantAllow)
			}
		})
	}
}

// R13 for gated sheds: no rule accepts a gated shed's packet because its
// connection is established. In every chain, every rule matching @gated4 (or
// @gated_ports) comes before any rule that accepts established connections
// (itself or through a jump), the chains they jump to accept nothing
// established and end in a verdict that stops everything, and forward
// refuses what a gated shed sends and drops what would reach it before the
// established accept. gated_in admits only its own 9P ports and what was
// redirected to the gate.
func TestRenderGatedRulesPrecedeEstablishedAccepts(t *testing.T) {
	for name, sheds := range map[string][]Shed{"gated only": gatedOnly(), "mixed": gatedSheds()} {
		t.Run(name, func(t *testing.T) {
			script, err := Render(labConfig(), sheds)
			if err != nil {
				t.Fatal(err)
			}
			chains := parseChains(t, script)
			matched := 0
			for key, c := range chains {
				firstEstablished := -1
				for i, r := range c.rules {
					if acceptsEstablished(chains, c.table, r, map[string]bool{}) {
						firstEstablished = i
						break
					}
				}
				for i, r := range c.rules {
					if !strings.Contains(r, "@gated4") && !strings.Contains(r, "@gated_ports") {
						continue
					}
					matched++
					if firstEstablished >= 0 && i > firstEstablished {
						t.Errorf("%s: rule %d %q comes after the established accept %q", key, i, r, c.rules[firstEstablished])
					}
					fields := strings.Fields(r)
					if len(fields) >= 2 && fields[len(fields)-2] == "jump" {
						target, ok := chains[c.table+"/"+fields[len(fields)-1]]
						if !ok {
							t.Fatalf("%s: %q jumps to a chain that does not exist", key, r)
						}
						for _, tr := range target.rules {
							if acceptsEstablished(chains, c.table, tr, map[string]bool{}) || strings.Contains(tr, "ct state") {
								t.Errorf("%s: %q jumps to a chain with %q", key, r, tr)
							}
						}
						last := target.rules[len(target.rules)-1]
						if target.name != "to_gate" && last != "drop" && last != closedRefuse {
							t.Errorf("%s: %q jumps to %s, which does not end in a verdict that stops everything", key, r, target.name)
						}
					}
				}
			}
			if matched < 7 {
				t.Errorf("only %d rules match the gated sets:\n%s", matched, script)
			}
			fwd := chains["inet shed_lab_dev/forward"]
			var gatedFwd []string
			for _, r := range fwd.rules {
				if strings.Contains(r, "@gated4") {
					gatedFwd = append(gatedFwd, r)
				}
			}
			if strings.Join(gatedFwd, "|") != strings.Join([]string{"ip saddr @gated4 " + closedRefuseTCP, "ip saddr @gated4 " + closedRefuse, "ip daddr @gated4 drop"}, "|") {
				t.Errorf("forward's gated rules = %v", gatedFwd)
			}
			if fwd.rules[0] != tapDrop {
				t.Errorf("forward does not open with the TAP drop: %v", fwd.rules)
			}
			in := chains["inet shed_lab_dev/input"]
			gi, gu := -1, -1
			for i, r := range in.rules {
				if strings.Contains(r, "@gated4 jump gated_in") {
					gi = i
				}
				if strings.Contains(r, "@guarded4 jump guarded_in") {
					gu = i
				}
			}
			if in.rules[0] != tapDrop || gi < 1 || gu != gi+1 {
				t.Errorf("input does not drop the TAPs, then reach gated_in just before guarded_in: %v", in.rules)
			}
			// Every accept of gated_in and gated_out is its own 9P port, or
			// a connection this fence redirected to the gate (ct status dnat,
			// and the gate's bits of the mark) on one of its ports.
			for _, chain := range []string{"gated_in", "gated_out"} {
				for _, r := range chains["inet shed_lab_dev/"+chain].rules {
					if strings.HasSuffix(r, "accept") && !strings.Contains(r, "@host_allow") && !strings.Contains(r, "tcp flags") && !strings.Contains(r, "icmp type") &&
						(!strings.Contains(r, "ct status dnat") || !strings.Contains(r, "ct mark & 0x0f000000 == ")) {
						t.Errorf("%s accepts %q", chain, r)
					}
				}
			}
		})
	}
}

// The parser itself sees the established accepts the check relies on.
func TestParseChainsSeesTheEstablishedAccepts(t *testing.T) {
	script, err := Render(testConfig(), mixedSheds())
	if err != nil {
		t.Fatal(err)
	}
	chains := parseChains(t, script)
	// mixedSheds has an open shed: the TAP drops and the foreign-source
	// drops are the first four rules.
	in := chains["inet shed_mini3_dev/input"]
	if in == nil || len(in.rules) < 5 || !acceptsEstablished(chains, in.table, in.rules[4], map[string]bool{}) {
		t.Error("the jump to guarded_in is not seen as accepting established connections")
	}
	fwd := chains["inet shed_mini3_dev/forward"]
	if fwd == nil || len(fwd.rules) < 5 || !acceptsEstablished(chains, fwd.table, fwd.rules[4], map[string]bool{}) {
		t.Error("the forward chain's established accept is not seen")
	}
	if pre := chains["bridge "+testTable+"/pre"]; pre == nil || len(pre.rules) != 10 {
		t.Errorf("bridge pre = %v", pre)
	}
}

// tapDrop is the first rule of the inet input and forward chains: whatever
// reaches the IP layer on a guarded shed's TAP.
const tapDrop = `iifname @guarded_ports drop`

// Every rule set, with a closed shed or without, opens the inet input and
// forward chains with the drop of what reaches the IP layer on a guarded
// shed's TAP (a frame to a reserved link-local group address the bridge
// hands up on the port itself), before any accept. The inet table's
// guarded_ports holds exactly the guarded sheds' TAPs, as the bridge
// table's does: no wildcard, so an open shed's TAP, another interface of
// the host and another server's TAPs are not in it. The bridge table's
// post chain exists only with a closed or a gated shed.
func TestRenderDropsTAPIngressFirst(t *testing.T) {
	withOpen := append(mixedSheds(), Shed{Name: "pub", TAP: "shed-tap-9", MAC: "02:fc:00:00:02:61", IP: "172.30.0.11", Profile: Open})
	for name, sheds := range map[string][]Shed{
		"isolated only": withOpen,
		"none only":     {{Name: "vault", TAP: "shed-tap-0", MAC: "02:fc:00:00:02:58", IP: "172.30.0.2", Profile: None}},
		"mixed":         closedSheds(),
		"gated only":    gatedOnly(),
		"mixed gated":   gatedSheds(),
		"no guarded":    nil,
	} {
		t.Run(name, func(t *testing.T) {
			script, err := Render(withGate(testConfig()), sheds)
			if err != nil {
				t.Fatal(err)
			}
			chains := parseChains(t, script)
			for _, c := range []string{"input", "forward"} {
				ch := chains["inet shed_mini3_dev/"+c]
				if ch == nil || len(ch.rules) == 0 || ch.rules[0] != tapDrop {
					t.Errorf("%s does not open with %q: %v", c, tapDrop, ch)
				}
			}
			if n := strings.Count(tableText(script, "inet"), tapDrop); n != 2 {
				t.Errorf("the TAP drop appears %d times, want 2", n)
			}
			if strings.Contains(script, "*\"") {
				t.Errorf("a wildcard interface match is rendered:\n%s", script)
			}
			var want []string
			closed := false
			for _, s := range sheds {
				if s.Profile.Guarded() {
					want = append(want, fmt.Sprintf("%q", s.TAP))
				}
				closed = closed || s.Profile.Closed() || s.Profile == Gated || !s.Profile.Guarded()
			}
			bridgeT, _ := parseTable(script, "bridge", "shed_mini3_dev")
			inetT, _ := parseTable(script, "inet", "shed_mini3_dev")
			for _, tt := range []struct {
				family string
				tc     tableContents
			}{{"bridge", bridgeT}, {"inet", inetT}} {
				got := tt.tc.sets["guarded_ports"]
				if got == nil || !sameElems(got.elems, want) {
					t.Errorf("%s guarded_ports = %v, want %v", tt.family, got, want)
				}
			}
			if _, ok := chains["bridge shed_mini3_dev/post"]; ok != closed {
				t.Errorf("post chain rendered = %v, want %v (a closed, gated or open shed exists)", ok, closed)
			}
		})
	}
}

// sameElems reports whether two element lists hold the same elements, in
// any order.
func sameElems(a, b []string) bool {
	a, b = slices.Clone(a), slices.Clone(b)
	slices.Sort(a)
	slices.Sort(b)
	return slices.Equal(a, b)
}

// openShedOnlyBound checks that an open shed (its TAP, MAC and address) is
// in each of the bridge table's open sets and the inet table's open_ports
// (its TAP) and open4 (its address) and in no other set of either table,
// and that no 9P port of it is rendered.
func openShedOnlyBound(t *testing.T, script, tap, mac, ip string) {
	t.Helper()
	want := map[string]string{
		"open_ports":    fmt.Sprintf("%q", tap),
		"open_ip4":      ip,
		"open_macs":     mac,
		"open_port_mac": fmt.Sprintf("%q . %s", tap, mac),
		"open_addr4":    fmt.Sprintf("%q . %s . %s", tap, mac, ip),
		"open4":         ip,
	}
	for _, family := range []string{"bridge", "inet"} {
		tc, ok := parseTable(script, family, testTable)
		if !ok {
			t.Fatalf("no %s table", family)
		}
		for name, set := range tc.sets {
			w, isOpen := want[name]
			if isOpen && (family == "bridge" && name != "open4" || family == "inet" && (name == "open_ports" || name == "open4")) {
				if !slices.Contains(set.elems, w) {
					t.Errorf("%s set %s lacks the open shed's %s: %v", family, name, w, set.elems)
				}
				continue
			}
			for _, e := range set.elems {
				if strings.Contains(e, ip) || strings.Contains(e, tap) || strings.Contains(e, mac) {
					t.Errorf("%s set %s holds the open shed: %s", family, name, e)
				}
			}
		}
	}
	for name := range want {
		if tc, _ := parseTable(script, "bridge", testTable); tc.sets[name] == nil && name != "open4" {
			t.Errorf("bridge set %s is missing", name)
		}
	}
	if tc, _ := parseTable(script, "inet", testTable); tc.sets["open_ports"] == nil || tc.sets["open4"] == nil {
		t.Error("inet set open_ports or open4 is missing")
	}
}

// An open shed's binding: a VLAN-tagged frame is dropped from every port
// first; its own TAP jumps to from_open (after every guarded rule of pre,
// which stay as they were); from it, ARP must carry its MAC in the frame
// and as the sender and its address as the sender, IPv4 its MAC and
// address, IPv6 its MAC, and nothing else passes; from any other port, its
// MAC, an ARP claiming its address and an IPv4 packet from its address are
// dropped. What is addressed to it leaves the bridge only through its own
// TAP (post jumps to to_open first, on this server's bridge only). In the
// inet table its TAP is dropped right after the guarded TAPs, in input and
// forward, then the guarded and the open addresses from any interface but
// the bridge; its sets are named nowhere else; the bridge's forward chain
// has nothing for it (open to open stays as it was).
func TestRenderOpenShedsAddressBinding(t *testing.T) {
	for name, sheds := range map[string][]Shed{"open only": openOnly(), "mixed": mixedSheds(), "gated": gatedSheds(), "closed": closedSheds()} {
		t.Run(name, func(t *testing.T) {
			cfg := testConfig()
			if name == "gated" {
				cfg = withGate(cfg)
			}
			got, err := Render(cfg, sheds)
			if err != nil {
				t.Fatal(err)
			}
			openShedOnlyBound(t, got, "shed-tap-1", "02:fc:00:00:02:59", "172.30.0.3")
			chains := parseChains(t, got)
			pre := chains["bridge "+testTable+"/pre"]
			wantPre := []string{
				`meta ibrname != "shed-br0" accept`,
				"ether type { 8021q, 8021ad } drop",
				"iifname @guarded_ports jump from_guarded",
				"ether saddr @guarded_macs drop",
				"ether type arp arp saddr ip @guarded_ip4 jump verify_arp",
				"ether type ip ip saddr @guarded_ip4 jump verify_ip",
				"iifname @open_ports jump from_open",
				"ether saddr @open_macs drop",
				"ether type arp arp saddr ip @open_ip4 drop",
				"ether type ip ip saddr @open_ip4 drop",
			}
			if pre == nil || !slices.Equal(pre.rules, wantPre) {
				t.Errorf("bridge pre = %v, want %v", pre, wantPre)
			}
			for chain, want := range map[string][]string{
				"from_open": {
					"ether type arp jump verify_open_arp",
					"ether type ip jump verify_open_ip",
					"ether type ip6 iifname . ether saddr @open_port_mac accept",
					"drop",
				},
				"verify_open_arp": {
					"iifname . ether saddr . arp saddr ip @open_addr4 iifname . arp saddr ether . arp saddr ip @open_addr4 accept",
					"drop",
				},
				"verify_open_ip": {
					"iifname . ether saddr . ip saddr @open_addr4 accept",
					"drop",
				},
			} {
				c := chains["bridge "+testTable+"/"+chain]
				if c == nil || !slices.Equal(c.rules, want) {
					t.Errorf("bridge %s = %v, want %v", chain, c, want)
				}
			}
			if post := chains["bridge "+testTable+"/post"]; post == nil || len(post.rules) == 0 || post.rules[0] != `meta obrname "shed-br0" jump to_open` {
				t.Errorf("bridge post does not send this bridge's frames to to_open first: %v", post)
			}
			if to := chains["bridge "+testTable+"/to_open"]; to == nil || !slices.Equal(to.rules, []string{openDeliverMAC, openDeliverIP}) {
				t.Errorf("bridge to_open = %v", to)
			}
			wantDrops := []string{tapDrop, openTapIngressDrop, `iifname != "shed-br0" ip saddr @guarded4 drop`, `iifname != "shed-br0" ip saddr @open4 drop`}
			for _, c := range []string{"input", "forward"} {
				ch := chains["inet "+testTable+"/"+c]
				if ch == nil || len(ch.rules) < len(wantDrops) || !slices.Equal(ch.rules[:len(wantDrops)], wantDrops) {
					t.Errorf("inet %s does not open with the TAP drops, then the foreign-source drops: %v", c, ch)
				}
			}
			for key, c := range chains {
				for _, r := range c.rules {
					if (strings.Contains(r, "@open_") || strings.Contains(r, "@open4")) && !strings.HasPrefix(key, "bridge "+testTable+"/") && r != openTapIngressDrop && r != wantDrops[3] {
						t.Errorf("%s names an open set: %s", key, r)
					}
				}
				if strings.HasSuffix(key, "/bridged") {
					for _, r := range c.rules {
						if strings.Contains(r, "open") {
							t.Errorf("%s holds a rule for open sheds: %s", key, r)
						}
					}
				}
			}
		})
	}
}

// A rule set with no open shed has no open set and no open rule, so a
// server with guarded sheds only renders byte for byte what it rendered
// before open sheds were bound, but for the bridge's drop of VLAN-tagged
// frames, which every rule set has (gated_only.nft and none_only.nft hold
// the bytes); removing the open shed from a mixed set gives exactly the
// rule set without the open additions.
func TestRenderNoOpenShedRendersNoOpenRules(t *testing.T) {
	for name, sheds := range map[string][]Shed{"isolated": mixedSheds(), "closed": closedSheds(), "gated": gatedSheds(), "none at all": nil} {
		var guardedOnly []Shed
		for _, s := range sheds {
			if s.Profile.Guarded() {
				guardedOnly = append(guardedOnly, s)
			}
		}
		got, err := Render(withGate(testConfig()), guardedOnly)
		if err != nil {
			t.Fatalf("%s: %v", name, err)
		}
		if strings.Contains(got, "open") {
			t.Errorf("%s: open rules without an open shed:\n%s", name, got)
		}
		if len(guardedOnly) == len(sheds) {
			continue
		}
		withOpen, err := Render(withGate(testConfig()), sheds)
		if err != nil {
			t.Fatalf("%s: %v", name, err)
		}
		var kept []string
		skip := false
		for _, line := range strings.Split(withOpen, "\n") {
			trimmed := strings.TrimSpace(line)
			switch {
			case skip:
				if line == "\t}" {
					skip = false
				}
				continue
			case strings.HasPrefix(trimmed, "set open_") || trimmed == "set open4 {" || strings.HasPrefix(trimmed, "chain from_open") || strings.HasPrefix(trimmed, "chain verify_open_") || trimmed == "chain to_open {":
				skip = true
				continue
			case strings.Contains(line, "@open_") || strings.Contains(line, "@open4") || strings.Contains(line, "jump to_open"):
				continue
			}
			kept = append(kept, line)
		}
		// A post chain that held only the jump to to_open (no closed or
		// gated shed) is the open shed's too.
		stripped := strings.Replace(strings.Join(kept, "\n"), "\tchain post {\n\t\ttype filter hook postrouting priority filter; policy accept;\n\t}\n", "", 1)
		if stripped != got {
			t.Errorf("%s: the rule set with an open shed is not the guarded one plus the open additions", name)
		}
	}
}
