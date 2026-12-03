package netpolicy

import (
	"flag"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
)

var update = flag.Bool("update", false, "rewrite the golden files")

func testConfig() Config {
	return Config{ServerName: "mini3-dev", Bridge: "shed-br0", Gateway: "172.30.0.1"}
}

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

func TestRenderGoldens(t *testing.T) {
	withAllow := testConfig()
	withAllow.AllowCIDRs = []string{"192.168.77.5/24", "10.20.0.0/16"}
	cases := []struct {
		golden string
		cfg    Config
		sheds  []Shed
	}{
		{"mixed_allow.nft", withAllow, mixedSheds()},
		{"mixed_noallow.nft", testConfig(), mixedSheds()},
		{"no_guarded.nft", testConfig(), []Shed{{Name: "dev", TAP: "shed-tap-1", MAC: "02:fc:00:00:02:59", IP: "172.30.0.3", Profile: Open}}},
		{"none_only.nft", testConfig(), []Shed{{Name: "vault", TAP: "shed-tap-0", MAC: "02:fc:00:00:02:58", IP: "172.30.0.2", Profile: None, P9Ports: []uint16{41003}}}},
		{"mixed_closed.nft", withAllow, closedSheds()},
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
	// The open shed is in no set.
	if strings.Contains(got, "172.30.0.3") || strings.Contains(got, "shed-tap-1") || strings.Contains(got, "40002") {
		t.Error("an open shed was rendered into a set")
	}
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
	// An open shed is never validated or rendered.
	bad := Shed{Name: "o", TAP: `"`, Profile: Open}
	if _, err := Render(testConfig(), []Shed{bad}); err != nil {
		t.Errorf("open shed validated: %v", err)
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
	if Open.Closed() || Isolated.Closed() || !None.Closed() || !Gated.Closed() {
		t.Error("Closed")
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

// A stored gated shed is fenced as none by this build: it is in closed4 (and
// in every guarded set) and nothing redirects it anywhere.
func TestRenderGatedIsFencedAsNone(t *testing.T) {
	gated := Shed{Name: "g", TAP: "shed-tap-0", MAC: "02:fc:00:00:02:58", IP: "172.30.0.2", Profile: Gated}
	none := gated
	none.Profile = None
	a, err := Render(testConfig(), []Shed{gated})
	if err != nil {
		t.Fatal(err)
	}
	b, err := Render(testConfig(), []Shed{none})
	if err != nil {
		t.Fatal(err)
	}
	if a != b {
		t.Errorf("gated renders differently from none:\n%s", a)
	}
	for _, unwanted := range []string{"type nat", "redirect", "dnat"} {
		if strings.Contains(a, unwanted) {
			t.Errorf("rendered %q for a gated shed", unwanted)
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
			fwd := chains["inet shed_mini3_dev/forward"]
			if fwd == nil || len(fwd.rules) < 4 || fwd.rules[0] != tapDrop || fwd.rules[1] != "ip saddr @closed4 "+closedRefuseTCP || fwd.rules[2] != "ip saddr @closed4 "+closedRefuse || fwd.rules[3] != "ip daddr @closed4 drop" {
				t.Errorf("forward does not open with the TAP drop, then the closed refusals and drop: %v", fwd)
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
			if in == nil || len(in.rules) != 3 || in.rules[0] != tapDrop || !strings.Contains(in.rules[1], "@closed4 jump closed_in") || !strings.Contains(in.rules[2], "@guarded4 jump guarded_in") {
				t.Errorf("input does not drop the TAPs, then reach closed_in before guarded_in: %v", in)
			}
			// What the bridge sends out of a closed shed's TAP (the host's
			// frames and forwarded ones alike): ARP, its 9P replies and the
			// two refusals, nothing else; no inet output chain.
			post := chains["bridge shed_mini3_dev/post"]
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

// The parser itself sees the established accepts the check relies on.
func TestParseChainsSeesTheEstablishedAccepts(t *testing.T) {
	script, err := Render(testConfig(), mixedSheds())
	if err != nil {
		t.Fatal(err)
	}
	chains := parseChains(t, script)
	in := chains["inet shed_mini3_dev/input"]
	if in == nil || len(in.rules) < 2 || !acceptsEstablished(chains, in.table, in.rules[1], map[string]bool{}) {
		t.Error("the jump to guarded_in is not seen as accepting established connections")
	}
	fwd := chains["inet shed_mini3_dev/forward"]
	if fwd == nil || len(fwd.rules) < 2 || !acceptsEstablished(chains, fwd.table, fwd.rules[1], map[string]bool{}) {
		t.Error("the forward chain's established accept is not seen")
	}
	if pre := chains["bridge shed_mini3_dev/pre"]; pre == nil || len(pre.rules) != 5 {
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
// post chain exists only with a closed shed.
func TestRenderDropsTAPIngressFirst(t *testing.T) {
	withOpen := append(mixedSheds(), Shed{Name: "pub", TAP: "shed-tap-9", MAC: "02:fc:00:00:02:61", IP: "172.30.0.11", Profile: Open})
	for name, sheds := range map[string][]Shed{
		"isolated only": withOpen,
		"none only":     {{Name: "vault", TAP: "shed-tap-0", MAC: "02:fc:00:00:02:58", IP: "172.30.0.2", Profile: None}},
		"mixed":         closedSheds(),
		"no guarded":    nil,
	} {
		t.Run(name, func(t *testing.T) {
			script, err := Render(testConfig(), sheds)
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
				closed = closed || s.Profile.Closed()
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
				t.Errorf("post chain rendered = %v, want %v (a closed shed exists)", ok, closed)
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
