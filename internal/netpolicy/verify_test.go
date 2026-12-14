package netpolicy

import (
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// nftListing is how nft lists the tables of verifySheds with allow_cidrs
// 10.20.0.0/16 and 192.168.5.7/32: implied matches dropped (`ether type
// ip` before `ip saddr`), long element lists wrapped, a /32 printed as an
// address, and the interval set's elements in nft's own order.
const nftListing = `table bridge shed_mini3_dev {
	set guarded_ports {
		type ifname
		elements = { "shed-tap-0",
			     "shed-tap-1" }
	}
	set guarded_ip4 {
		type ipv4_addr
		elements = { 172.30.0.2, 172.30.0.3 }
	}
	set guarded_macs {
		type ether_addr
		elements = { 02:fc:00:00:02:58, 02:fc:00:00:02:59 }
	}
	set addr4 {
		type ifname . ether_addr . ipv4_addr
		elements = { "shed-tap-0" . 02:fc:00:00:02:58 . 172.30.0.2,
			     "shed-tap-1" . 02:fc:00:00:02:59 . 172.30.0.3 }
	}

	set closed_ip4 {
		type ipv4_addr
		elements = { 172.30.0.2 }
	}

	set closed_ports {
		type ifname
		elements = { "shed-tap-0" }
	}

	set closed_host_allow {
		type ipv4_addr . inet_service
		elements = { 172.30.0.2 . 7002 }
	}

	chain pre {
		type filter hook prerouting priority filter; policy accept;
		meta ibrname != "shed-br0" accept
		ether type { 8021q, 8021ad } drop
		iifname @guarded_ports jump from_guarded
		ether saddr @guarded_macs drop
		arp saddr ip @guarded_ip4 jump verify_arp
		ip saddr @guarded_ip4 jump verify_ip
	}

	chain from_guarded {
		ether type arp jump verify_arp
		ether type ip jump verify_ip
		drop
	}

	chain verify_arp {
		iifname . ether saddr . arp saddr ip @addr4 accept
		drop
	}

	chain verify_ip {
		iifname . ether saddr . ip saddr @addr4 ip saddr @closed_ip4 meta l4proto udp reject with icmpx admin-prohibited
		iifname . ether saddr . ip saddr @addr4 accept
		drop
	}

	chain bridged {
		type filter hook forward priority filter; policy accept;
		meta ibrname != "shed-br0" accept
		iifname @guarded_ports drop
		oifname @guarded_ports drop
	}

	chain post {
		type filter hook postrouting priority filter; policy accept;
		oifname @closed_ports jump to_closed
	}

	chain to_closed {
		ether type arp accept
		ether type != ip drop
		ip saddr 172.30.0.1 ip daddr . tcp sport @closed_host_allow accept
		tcp flags rst / rst accept
		icmp type destination-unreachable icmp code admin-prohibited accept
		drop
	}
}
table inet shed_mini3_dev {
	set guarded4 {
		type ipv4_addr
		elements = { 172.30.0.2, 172.30.0.3 }
	}

	set host_allow {
		type ipv4_addr . inet_service
		elements = { 172.30.0.2 . 7002 }
	}

	set allow4 {
		type ipv4_addr
		flags interval
		elements = { 10.20.0.0/16, 192.168.5.7 }
	}

	set blocked4 {
		type ipv4_addr
		flags interval
		elements = { 0.0.0.0/8, 10.0.0.0/8,
			     100.64.0.0/10, 127.0.0.0/8,
			     169.254.0.0/16, 172.16.0.0/12,
			     192.0.0.0/24, 192.168.0.0/16,
			     198.18.0.0/15, 224.0.0.0-255.255.255.255 }
	}

	set guarded_ports {
		type ifname
		elements = { "shed-tap-0",
			     "shed-tap-1" }
	}

	set closed4 {
		type ipv4_addr
		elements = { 172.30.0.2 }
	}

	chain input {
		type filter hook input priority filter; policy accept;
		iifname @guarded_ports drop
		iifname != "shed-br0" ip saddr @guarded4 drop
		iifname "shed-br0" ip saddr @closed4 jump closed_in
		iifname "shed-br0" ip saddr @guarded4 jump guarded_in
	}

	chain closed_in {
		ip daddr 172.30.0.1 ip saddr . tcp dport @host_allow accept
		meta l4proto tcp reject with tcp reset
		reject with icmpx admin-prohibited
	}

	chain guarded_in {
		ct state established,related accept
		ip daddr 172.30.0.1 ip saddr . tcp dport @host_allow accept
		drop
	}

	chain forward {
		type filter hook forward priority filter; policy accept;
		iifname @guarded_ports drop
		iifname != "shed-br0" ip saddr @guarded4 drop
		ip saddr @closed4 meta l4proto tcp reject with tcp reset
		ip saddr @closed4 reject with icmpx admin-prohibited
		ip daddr @closed4 drop
		ip daddr @guarded4 ct state established,related accept
		ip daddr @guarded4 drop
		ip saddr @guarded4 oifname "shed-br0" drop
		ip saddr @guarded4 ip daddr @allow4 accept
		ip saddr @guarded4 ip daddr @blocked4 drop
	}
}
`

func verifySheds() []Shed {
	return []Shed{
		{Name: "none", TAP: "shed-tap-0", MAC: "02:FC:00:00:02:58", IP: "172.30.0.2", Profile: None, P9Ports: []uint16{7002}},
		{Name: "iso", TAP: "shed-tap-1", MAC: "02:fc:00:00:02:59", IP: "172.30.0.3", Profile: Isolated},
	}
}

func listingRef(text string) reference {
	i := strings.Index(text, "table inet ")
	return reference{bridge: text[:i], inet: text[i:]}
}

// The verifier reads nft's listing as values, not text: the listing of what
// was applied passes, and each kind of loss is named.
func TestVerifyListing(t *testing.T) {
	cfg := testConfig()
	cfg.AllowCIDRs = []string{"10.20.0.0/16", "192.168.5.7/32"}
	script, err := Render(cfg, verifySheds())
	if err != nil {
		t.Fatal(err)
	}
	table := TableName(cfg.ServerName)
	if what := verifyListing(script, listingRef(nftListing), table, countRules); what != "" {
		t.Fatalf("the listing of what was applied fails: %s", what)
	}
	// The script verifies against itself (the unit fakes list the script).
	if what := verifyListing(script, reference{bridge: tableText(script, "bridge"), inet: tableText(script, "inet")}, table, countRules); what != "" {
		t.Fatalf("the script fails against itself: %s", what)
	}
	for _, tc := range []struct{ name, from, to, want string }{
		{"wrapped element removed", "\"shed-tap-0\",\n\t\t\t     \"shed-tap-1\"", "\"shed-tap-1\"", "table bridge shed_mini3_dev: set guarded_ports lacks \"shed-tap-0\""},
		{"inet TAP set element removed", "\tset guarded_ports {\n\t\ttype ifname\n\t\telements = { \"shed-tap-0\",\n\t\t\t     \"shed-tap-1\" }\n\t}\n\n\tset closed4", "\tset guarded_ports {\n\t\ttype ifname\n\t\telements = { \"shed-tap-1\" }\n\t}\n\n\tset closed4", "table inet shed_mini3_dev: set guarded_ports lacks \"shed-tap-0\""},
		{"closed TAP set emptied", "\t\ttype ifname\n\t\telements = { \"shed-tap-0\" }\n", "\t\ttype ifname\n", "set closed_ports lacks \"shed-tap-0\""},
		{"closed 9P port removed", "\t\ttype ipv4_addr . inet_service\n\t\telements = { 172.30.0.2 . 7002 }\n\t}\n\n\tchain pre", "\t\ttype ipv4_addr . inet_service\n\t}\n\n\tchain pre", "set closed_host_allow lacks"},
		{"concatenation removed", "\"shed-tap-0\" . 02:fc:00:00:02:58 . 172.30.0.2,\n\t\t\t     ", "", "set addr4 lacks"},
		{"port removed", "\tset host_allow {\n\t\ttype ipv4_addr . inet_service\n\t\telements = { 172.30.0.2 . 7002 }", "\tset host_allow {\n\t\ttype ipv4_addr . inet_service\n", "set host_allow lacks"},
		{"interval narrowed", "10.0.0.0/8,", "10.0.0.0/9,", "set blocked4 lacks 10.0.0.0/8"},
		{"bridge closed set emptied", "\tset closed_ip4 {\n\t\ttype ipv4_addr\n\t\telements = { 172.30.0.2 }\n", "\tset closed_ip4 {\n\t\ttype ipv4_addr\n", "set closed_ip4 lacks 172.30.0.2"},
		{"bridge refusal removed", "\t\tiifname . ether saddr . ip saddr @addr4 ip saddr @closed_ip4 meta l4proto udp reject with icmpx admin-prohibited\n", "", "chain verify_ip has 2 rules, want 3"},
		{"set gone", "\tset closed4 {\n\t\ttype ipv4_addr\n\t\telements = { 172.30.0.2 }\n\t}\n", "", "set closed4 is missing"},
		{"rule removed", "\t\tip daddr @closed4 drop\n", "", "chain forward has 9 rules, want 10"},
		{"TAP drop removed from input", "\t\tiifname @guarded_ports drop\n\t\tiifname != \"shed-br0\" ip saddr @guarded4 drop\n\t\tiifname \"shed-br0\" ip saddr @closed4", "\t\tiifname != \"shed-br0\" ip saddr @guarded4 drop\n\t\tiifname \"shed-br0\" ip saddr @closed4", "chain input has 3 rules, want 4"},
		{"TAP drop removed from forward", "\t\tiifname @guarded_ports drop\n\t\tiifname != \"shed-br0\" ip saddr @guarded4 drop\n\t\tip saddr @closed4", "\t\tiifname != \"shed-br0\" ip saddr @guarded4 drop\n\t\tip saddr @closed4", "chain forward has 9 rules, want 10"},
		// The TAP drop moved down (same count): its position is checked.
		{"TAP drop moved in input", "\t\tiifname @guarded_ports drop\n\t\tiifname != \"shed-br0\" ip saddr @guarded4 drop\n\t\tiifname \"shed-br0\" ip saddr @closed4 jump closed_in\n", "\t\tiifname != \"shed-br0\" ip saddr @guarded4 drop\n\t\tiifname \"shed-br0\" ip saddr @closed4 jump closed_in\n\t\tiifname @guarded_ports drop\n", "chain input rule 1 is"},
		// Its verdict changed (same count): checked too.
		{"TAP drop made an accept", "\t\tiifname @guarded_ports drop\n\t\tiifname != \"shed-br0\" ip saddr @guarded4 drop\n\t\tip saddr @closed4", "\t\tiifname @guarded_ports accept\n\t\tiifname != \"shed-br0\" ip saddr @guarded4 drop\n\t\tip saddr @closed4", "chain forward rule 1 is"},
		// Its match changed to another set.
		{"TAP drop on another set", "\t\tiifname @guarded_ports drop\n\t\tiifname != \"shed-br0\" ip saddr @guarded4 drop\n\t\tiifname \"shed-br0\" ip saddr @closed4", "\t\tiifname @other drop\n\t\tiifname != \"shed-br0\" ip saddr @guarded4 drop\n\t\tiifname \"shed-br0\" ip saddr @closed4", "chain input rule 1 is"},
		// The drop of a guarded address from another interface: anchored, as is its bridge.
		{"foreign source drop removed from input", "\t\tiifname @guarded_ports drop\n\t\tiifname != \"shed-br0\" ip saddr @guarded4 drop\n\t\tiifname \"shed-br0\" ip saddr @closed4", "\t\tiifname @guarded_ports drop\n\t\tiifname \"shed-br0\" ip saddr @closed4", "chain input has 3 rules, want 4"},
		{"foreign source drop on another bridge", "\t\tiifname != \"shed-br0\" ip saddr @guarded4 drop\n\t\tip saddr @closed4", "\t\tiifname != \"other-br0\" ip saddr @guarded4 drop\n\t\tip saddr @closed4", "chain forward rule 2 is"},
		{"foreign source drop made an accept", "\t\tiifname != \"shed-br0\" ip saddr @guarded4 drop\n\t\tiifname \"shed-br0\" ip saddr @closed4", "\t\tiifname != \"shed-br0\" ip saddr @guarded4 accept\n\t\tiifname \"shed-br0\" ip saddr @closed4", "chain input rule 2 is"},
		{"to_closed flushed", "\t\tether type arp accept\n\t\tether type != ip drop\n\t\tip saddr 172.30.0.1 ip daddr . tcp sport @closed_host_allow accept\n\t\ttcp flags rst / rst accept\n\t\ticmp type destination-unreachable icmp code admin-prohibited accept\n\t\tdrop\n", "", "chain to_closed has 0 rules"},
		// A rule of to_closed replaced by an accept of everything (same
		// count): every rule of the chain is compared.
		{"to_closed drop made an accept", "admin-prohibited accept\n\t\tdrop\n", "admin-prohibited accept\n\t\taccept\n", "chain to_closed rule 6 is"},
		{"to_closed IPv6 drop removed", "\t\tether type != ip drop\n", "\t\tether type ip6 drop\n", "chain to_closed rule 2 is"},
		{"post jump removed", "\t\toifname @closed_ports jump to_closed\n", "", "chain post has 0 rules"},
		{"post chain gone", "\tchain post {\n\t\ttype filter hook postrouting priority filter; policy accept;\n\t\toifname @closed_ports jump to_closed\n\t}\n", "", "chain post is missing"},
		{"chain flushed", "\t\tct state established,related accept\n\t\tip daddr 172.30.0.1 ip saddr . tcp dport @host_allow accept\n\t\tdrop\n", "", "chain guarded_in has 0 rules"},
		{"table gone", "table inet shed_mini3_dev {", "table inet other {", "table inet shed_mini3_dev is missing"},
		// CodeRabbit (PR 544): the bridge table's choice of bridge (same
		// count): on another bridge's name the checks never run here.
		{"prerouting on another bridge", "\t\tmeta ibrname != \"shed-br0\" accept\n\t\tether type { 8021q", "\t\tmeta ibrname != \"other-br0\" accept\n\t\tether type { 8021q", "chain pre rule 1 is"},
		{"forward on another bridge", "\t\tmeta ibrname != \"shed-br0\" accept\n\t\tiifname @guarded_ports drop\n\t\toifname", "\t\tmeta ibrname != \"other-br0\" accept\n\t\tiifname @guarded_ports drop\n\t\toifname", "chain bridged rule 1 is"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			tampered := strings.Replace(nftListing, tc.from, tc.to, 1)
			if tampered == nftListing {
				t.Fatal("fixture does not match")
			}
			what := verifyListing(script, listingRef(tampered), table, countRules)
			if !strings.Contains(what, tc.want) {
				t.Errorf("%q, want it to say %q", what, tc.want)
			}
		})
	}
	// A rule added: both modes fail (a kept table's chains must be the
	// current ones, not a superset).
	extra := strings.Replace(nftListing, "\t\treject with icmpx admin-prohibited\n\t}\n\n\tchain guarded_in", "\t\treject with icmpx admin-prohibited\n\t\taccept\n\t}\n\n\tchain guarded_in", 1)
	if extra == nftListing {
		t.Fatal("extra rule: fixture does not match")
	}
	for _, mode := range []verifyMode{countRules, sameRules} {
		if what := verifyListing(script, listingRef(extra), table, mode); !strings.Contains(what, "chain closed_in has 4 rules") {
			t.Errorf("mode %d with an extra rule: %q", mode, what)
		}
	}
	// sameRules reads nft's listing of every rule (implied matches left
	// out, the TCP flags bitmask) as the script's.
	if what := verifyListing(script, listingRef(nftListing), table, sameRules); what != "" {
		t.Errorf("sameRules against the listing: %s", what)
	}
	// sameRules catches a rule changed in place (count kept) that
	// countRules lets through when it is not an anchored rule.
	swapped := strings.Replace(nftListing, "\t\tip saddr @guarded4 ip daddr @blocked4 drop\n", "\t\tip saddr @guarded4 ip daddr @blocked4 accept\n", 1)
	if what := verifyListing(script, listingRef(swapped), table, countRules); what != "" {
		t.Errorf("countRules with an unanchored rule changed: %q", what)
	}
	if what := verifyListing(script, listingRef(swapped), table, sameRules); !strings.Contains(what, "chain forward rule 10 is") {
		t.Errorf("sameRules with a rule changed: %q", what)
	}
}

func TestNormRule(t *testing.T) {
	for _, tc := range []struct{ a, b string }{
		{"ether type ip ip saddr @x jump y", "ip saddr @x jump y"},
		{"ether type arp arp saddr ip @x jump y", "arp saddr ip @x jump y"},
		{"tcp flags & rst == rst accept", "tcp flags rst / rst accept"},
		{"tcp flags rst accept", "tcp flags rst / rst accept"},
		{"meta l4proto tcp tcp dport 22 accept", "tcp dport 22 accept"},
		{"iifname   @guarded_ports    drop", "iifname @guarded_ports drop"},
	} {
		if normRule(tc.a) != normRule(tc.b) {
			t.Errorf("%q and %q differ: %q, %q", tc.a, tc.b, normRule(tc.a), normRule(tc.b))
		}
	}
	for _, tc := range []struct{ a, b string }{
		{"ether type arp accept", "accept"},
		{"ether type != ip drop", "drop"},
		{"meta l4proto tcp reject with tcp reset", "reject with tcp reset"},
		{"iifname @guarded_ports drop", "iifname @guarded_ports accept"},
		{"tcp flags & rst == rst accept", "tcp flags & syn == syn accept"},
	} {
		if normRule(tc.a) == normRule(tc.b) {
			t.Errorf("%q and %q are the same: %q", tc.a, tc.b, normRule(tc.a))
		}
	}
}

// A kept table vouches for a shed only when it holds that shed's entries and
// the current rules: each readable shed of a table that holds more sheds
// passes.
func TestVerifyKeptShedAgainstAFullerTable(t *testing.T) {
	cfg := testConfig()
	cfg.AllowCIDRs = []string{"10.20.0.0/16", "192.168.5.7/32"}
	for _, s := range verifySheds() {
		if what := verifyKeptShed(cfg, s, listingRef(nftListing)); what != "" {
			t.Errorf("%s: %s", s.Name, what)
		}
	}
	// A shed the table does not hold fails.
	other := Shed{Name: "x", TAP: "shed-tap-5", MAC: "02:fc:00:00:02:5d", IP: "172.30.0.7", Profile: Isolated}
	if what := verifyKeptShed(cfg, other, listingRef(nftListing)); what == "" {
		t.Error("a shed the table does not hold verified")
	}
}

// Re-review finding 5: a table kept from before the TAP ingress drop (and the
// bridge port's closed chains) cannot vouch for a readable isolated shed,
// although its chains have as many rules as a current rule set for that
// shed would (the unreadable none shed's rules make up the count).
func TestVerifyKeptShedRefusesAPreFixTable(t *testing.T) {
	data, err := os.ReadFile(filepath.Join("testdata", "prefix_mixed_closed.nft"))
	if err != nil {
		t.Fatal(err)
	}
	prefix := string(data)
	if strings.Contains(prefix, "guarded_ports drop\n\t\tiifname \"shed-br0\" ip saddr @closed4") || strings.Contains(prefix, "chain post") {
		t.Fatal("fixture: not a table from before the fix")
	}
	cfg := testConfig()
	cfg.AllowCIDRs = []string{"192.168.77.5/24", "10.20.0.0/16"}
	ref := reference{bridge: tableText(prefix, "bridge"), inet: tableText(prefix, "inet")}
	for _, s := range closedSheds() {
		if !s.Profile.Guarded() {
			continue
		}
		if what := verifyKeptShed(cfg, s, ref); what == "" {
			t.Errorf("%s (%s): a table from before the fix vouches for it", s.Name, s.Profile)
		}
	}
	// A current table of the same sheds vouches for each of them.
	cur, err := Render(cfg, closedSheds())
	if err != nil {
		t.Fatal(err)
	}
	curRef := reference{bridge: tableText(cur, "bridge"), inet: tableText(cur, "inet")}
	for _, s := range closedSheds() {
		if !s.Profile.Guarded() {
			continue
		}
		if what := verifyKeptShed(cfg, s, curRef); what != "" {
			t.Errorf("%s: a current table does not vouch for it: %s", s.Name, what)
		}
	}
}

// gatedListing is how nft (1.0.9) lists the tables of gatedVerifySheds: a
// gated shed with a 9P port and an isolated one.
const gatedListing = `table bridge shed_lab_dev {
	set guarded_ports {
		type ifname
		elements = { "shed-tap-0",
			     "shed-tap-1" }
	}

	set guarded_ip4 {
		type ipv4_addr
		elements = { 172.30.0.2, 172.30.0.3 }
	}

	set guarded_macs {
		type ether_addr
		elements = { 02:fc:00:00:02:58,
			     02:fc:00:00:02:59 }
	}

	set addr4 {
		type ifname . ether_addr . ipv4_addr
		elements = { "shed-tap-0" . 02:fc:00:00:02:58 . 172.30.0.2,
			     "shed-tap-1" . 02:fc:00:00:02:59 . 172.30.0.3 }
	}

	set gated_ports {
		type ifname
		elements = { "shed-tap-0" }
	}

	chain pre {
		type filter hook prerouting priority filter; policy accept;
		meta ibrname != "shed-br0" accept
		ether type { 8021q, 8021ad } drop
		iifname @guarded_ports jump from_guarded
		ether saddr @guarded_macs drop
		arp saddr ip @guarded_ip4 jump verify_arp
		ip saddr @guarded_ip4 jump verify_ip
	}

	chain from_guarded {
		ether type arp jump verify_arp
		ether type ip jump verify_ip
		drop
	}

	chain verify_arp {
		iifname . ether saddr . arp saddr ip @addr4 accept
		drop
	}

	chain verify_ip {
		iifname . ether saddr . ip saddr @addr4 accept
		drop
	}

	chain bridged {
		type filter hook forward priority filter; policy accept;
		meta ibrname != "shed-br0" accept
		iifname @guarded_ports drop
		oifname @guarded_ports drop
	}

	chain post {
		type filter hook postrouting priority filter; policy accept;
		oifname @gated_ports jump to_gated
	}

	chain to_gated {
		ether type arp accept
		oifname . ether daddr . ip daddr @addr4 accept
		drop
	}
}
table inet shed_lab_dev {
	set guarded4 {
		type ipv4_addr
		elements = { 172.30.0.2, 172.30.0.3 }
	}

	set host_allow {
		type ipv4_addr . inet_service
		elements = { 172.30.0.2 . 7002 }
	}

	set allow4 {
		type ipv4_addr
		flags interval
	}

	set blocked4 {
		type ipv4_addr
		flags interval
		elements = { 0.0.0.0/8, 10.0.0.0/8,
			     100.64.0.0/10, 127.0.0.0/8,
			     169.254.0.0/16, 172.16.0.0/12,
			     192.0.0.0/24, 192.168.0.0/16,
			     198.18.0.0/15, 224.0.0.0/3 }
	}

	set guarded_ports {
		type ifname
		elements = { "shed-tap-0",
			     "shed-tap-1" }
	}

	set gated4 {
		type ipv4_addr
		elements = { 172.30.0.2 }
	}

	chain input {
		type filter hook input priority filter; policy accept;
		iifname @guarded_ports drop
		iifname != "shed-br0" ip saddr @guarded4 drop
		iifname "shed-br0" ip saddr @gated4 jump gated_in
		iifname "shed-br0" ip saddr @guarded4 jump guarded_in
	}

	chain gated_in {
		ip daddr 172.30.0.1 ip saddr . tcp dport @host_allow accept
		ip daddr 172.30.0.1 ct status dnat ct mark & 0x0f000000 == 0x02000000 tcp dport 15080 accept
		ip daddr 172.30.0.1 ct status dnat ct mark & 0x0f000000 == 0x03000000 tcp dport 15443 accept
		ip daddr 172.30.0.1 ct status dnat ct mark & 0x0f000000 == 0x04000000 tcp dport 15000 accept
		ip daddr 172.30.0.1 ct status dnat ct mark & 0x0f000000 == 0x01000000 meta l4proto { tcp, udp } th dport 15353 accept
		meta l4proto tcp reject with tcp reset
		reject with icmpx admin-prohibited
	}

	chain guarded_in {
		ct state established,related accept
		ip daddr 172.30.0.1 ip saddr . tcp dport @host_allow accept
		drop
	}

	chain forward {
		type filter hook forward priority filter; policy accept;
		iifname @guarded_ports drop
		iifname != "shed-br0" ip saddr @guarded4 drop
		ip saddr @gated4 meta l4proto tcp reject with tcp reset
		ip saddr @gated4 reject with icmpx admin-prohibited
		ip daddr @gated4 drop
		ip daddr @guarded4 ct state established,related accept
		ip daddr @guarded4 drop
		ip saddr @guarded4 oifname "shed-br0" drop
		ip saddr @guarded4 ip daddr @allow4 accept
		ip saddr @guarded4 ip daddr @blocked4 drop
	}

	chain gated_pre {
		type nat hook prerouting priority dstnat - 10; policy accept;
		iifname "shed-br0" ip saddr @gated4 jump to_gate
	}

	chain to_gate {
		ip daddr 172.30.0.1 ip saddr . tcp dport @host_allow return
		udp dport 53 ct mark set ct mark & 0xf1ffffff | 0x01000000 dnat ip to 172.30.0.1:15353
		tcp dport 53 ct mark set ct mark & 0xf1ffffff | 0x01000000 dnat ip to 172.30.0.1:15353
		tcp dport 80 ct mark set ct mark & 0xf2ffffff | 0x02000000 dnat ip to 172.30.0.1:15080
		tcp dport 443 ct mark set ct mark & 0xf3ffffff | 0x03000000 dnat ip to 172.30.0.1:15443
		meta l4proto tcp ct mark set ct mark & 0xf4ffffff | 0x04000000 dnat ip to 172.30.0.1:15000
	}

	chain output {
		type filter hook output priority filter; policy accept;
		oifname "shed-br0" ip daddr @gated4 jump gated_out
		meta skuid 997 jump gate_egress
	}

	chain gate_egress {
		ct direction reply accept
		ct original ip daddr 127.0.0.53 ip daddr 127.0.0.53 meta l4proto { tcp, udp } th dport 53 accept
		fib daddr type local meta l4proto tcp reject with tcp reset
		fib daddr type local reject with icmpx admin-prohibited
		ip daddr @blocked4 meta l4proto tcp reject with tcp reset
		ip daddr @blocked4 reject with icmpx admin-prohibited
		meta nfproto ipv6 drop
	}

	chain gated_out {
		ip saddr 172.30.0.1 ip daddr . tcp sport @host_allow accept
		ip saddr 172.30.0.1 ct status dnat ct direction reply ct mark & 0x0f000000 == 0x02000000 tcp sport 15080 accept
		ip saddr 172.30.0.1 ct status dnat ct direction reply ct mark & 0x0f000000 == 0x03000000 tcp sport 15443 accept
		ip saddr 172.30.0.1 ct status dnat ct direction reply ct mark & 0x0f000000 == 0x04000000 tcp sport 15000 accept
		ip saddr 172.30.0.1 ct status dnat ct direction reply ct mark & 0x0f000000 == 0x01000000 meta l4proto { tcp, udp } th sport 15353 accept
		tcp flags & rst == rst accept
		icmp type destination-unreachable icmp code admin-prohibited accept
		drop
	}
}
`

func gatedVerifySheds() []Shed {
	return []Shed{
		{Name: "gated", TAP: "shed-tap-0", MAC: "02:FC:00:00:02:58", IP: "172.30.0.2", Profile: Gated, P9Ports: []uint16{7002}},
		{Name: "iso", TAP: "shed-tap-1", MAC: "02:fc:00:00:02:59", IP: "172.30.0.3", Profile: Isolated},
	}
}

// Every set and rule a gated shed adds is verified by value, each rule at
// its position, in the listing of what was applied (countRules): a removed,
// moved or changed one is caught, and so is a changed hook or priority of
// the redirect and of the output chain.
func TestVerifyGatedListing(t *testing.T) {
	cfg := labConfig()
	script, err := Render(cfg, gatedVerifySheds())
	if err != nil {
		t.Fatal(err)
	}
	table := TableName(cfg.ServerName)
	for _, mode := range []verifyMode{countRules, sameRules} {
		if what := verifyListing(script, listingRef(gatedListing), table, mode); what != "" {
			t.Fatalf("mode %d: the listing of what was applied fails: %s", mode, what)
		}
	}
	const (
		to80     = "\t\ttcp dport 80 ct mark set ct mark & 0xf2ffffff | 0x02000000 dnat ip to 172.30.0.1:15080\n"
		to443    = "\t\ttcp dport 443 ct mark set ct mark & 0xf3ffffff | 0x03000000 dnat ip to 172.30.0.1:15443\n"
		toGate   = to80 + to443
		toGateSw = to443 + to80
		fwdGated = "\t\tip saddr @gated4 meta l4proto tcp reject with tcp reset\n\t\tip saddr @gated4 reject with icmpx admin-prohibited\n\t\tip daddr @gated4 drop\n\t\tip daddr @guarded4 ct state established,related accept\n"
		fwdSw    = "\t\tip daddr @guarded4 ct state established,related accept\n\t\tip saddr @gated4 meta l4proto tcp reject with tcp reset\n\t\tip saddr @gated4 reject with icmpx admin-prohibited\n\t\tip daddr @gated4 drop\n"
	)
	for _, tc := range []struct{ name, from, to, want string }{
		{"bridge gated_ports emptied", "\tset gated_ports {\n\t\ttype ifname\n\t\telements = { \"shed-tap-0\" }\n", "\tset gated_ports {\n\t\ttype ifname\n", "set gated_ports lacks \"shed-tap-0\""},
		{"gated4 emptied", "\tset gated4 {\n\t\ttype ipv4_addr\n\t\telements = { 172.30.0.2 }\n", "\tset gated4 {\n\t\ttype ipv4_addr\n", "set gated4 lacks 172.30.0.2"},
		{"gated4 gone", "\tset gated4 {\n\t\ttype ipv4_addr\n\t\telements = { 172.30.0.2 }\n\t}\n", "", "set gated4 is missing"},
		{"post jump made an accept", "\t\toifname @gated_ports jump to_gated\n", "\t\toifname @gated_ports accept\n", "chain post rule 1 is"},
		{"to_gated delivers everything", "\t\toifname . ether daddr . ip daddr @addr4 accept\n", "\t\taccept\n", "chain to_gated rule 2 is"},
		{"to_gated drop removed", "@addr4 accept\n\t\tdrop\n\t}\n}", "@addr4 accept\n\t}\n}", "chain to_gated has 2 rules, want 3"},
		{"input gated jump moved after guarded_in", "\t\tiifname \"shed-br0\" ip saddr @gated4 jump gated_in\n\t\tiifname \"shed-br0\" ip saddr @guarded4 jump guarded_in\n", "\t\tiifname \"shed-br0\" ip saddr @guarded4 jump guarded_in\n\t\tiifname \"shed-br0\" ip saddr @gated4 jump gated_in\n", "chain input rule 3 is"},
		{"input gated jump removed", "\t\tiifname \"shed-br0\" ip saddr @gated4 jump gated_in\n", "", "chain input has 3 rules, want 4"},
		{"gated_in accepts without the redirect", "ip daddr 172.30.0.1 ct status dnat ct mark & 0x0f000000 == 0x02000000 tcp dport 15080 accept", "ip daddr 172.30.0.1 ct mark & 0x0f000000 == 0x02000000 tcp dport 15080 accept", "chain gated_in rule 2 is"},
		{"gated_in accepts a redirect without the mark", "ip daddr 172.30.0.1 ct status dnat ct mark & 0x0f000000 == 0x03000000 tcp dport 15443 accept", "ip daddr 172.30.0.1 ct status dnat tcp dport 15443 accept", "chain gated_in rule 3 is"},
		{"gated_in takes the TLS redirect on the TCP port", "ct status dnat ct mark & 0x0f000000 == 0x04000000 tcp dport 15000 accept", "ct status dnat ct mark & 0x0f000000 == 0x03000000 tcp dport 15000 accept", "chain gated_in rule 4 is"},
		{"gated_in mark mask widened", "ct status dnat ct mark & 0x0f000000 == 0x04000000 tcp dport 15000", "ct status dnat ct mark & 0x0c000000 == 0x04000000 tcp dport 15000", "chain gated_in rule 4 is"},
		{"gated_in DNS port changed", "th dport 15353 accept", "th dport 53 accept", "chain gated_in rule 5 is"},
		{"gated_in DNS mark changed", "== 0x01000000 meta l4proto { tcp, udp } th dport 15353 accept", "== 0x04000000 meta l4proto { tcp, udp } th dport 15353 accept", "chain gated_in rule 5 is"},
		{"gated_in reset made an accept", "\t\tmeta l4proto tcp reject with tcp reset\n\t\treject with icmpx admin-prohibited\n\t}\n\n\tchain guarded_in", "\t\taccept\n\t\treject with icmpx admin-prohibited\n\t}\n\n\tchain guarded_in", "chain gated_in rule 6 is"},
		{"forward gated rules moved after the established accept", fwdGated, fwdSw, "chain forward rule 3 is"},
		{"forward drop to gated made an accept", "\t\tip daddr @gated4 drop\n", "\t\tip daddr @gated4 accept\n", "chain forward rule 5 is"},
		{"forward gated refusal removed", "\t\tip saddr @gated4 reject with icmpx admin-prohibited\n", "", "chain forward has 9 rules, want 10"},
		{"redirect port changed", "| 0x03000000 dnat ip to 172.30.0.1:15443", "| 0x03000000 dnat ip to 172.30.0.1:15444", "chain to_gate rule 5 is"},
		{"redirect marks nothing", "tcp dport 443 ct mark set ct mark & 0xf3ffffff | 0x03000000 dnat", "tcp dport 443 dnat", "chain to_gate rule 5 is"},
		{"redirect marks the wrong listener", "tcp dport 443 ct mark set ct mark & 0xf3ffffff | 0x03000000 dnat", "tcp dport 443 ct mark set ct mark & 0xf4ffffff | 0x04000000 dnat", "chain to_gate rule 5 is"},
		{"redirect clears the other bits of the mark", "udp dport 53 ct mark set ct mark & 0xf1ffffff | 0x01000000", "udp dport 53 ct mark set 0x01000000", "chain to_gate rule 2 is"},
		{"redirect rules swapped", toGate, toGateSw, "chain to_gate rule 4 is"},
		{"9P exception removed from the redirect", "\t\tip daddr 172.30.0.1 ip saddr . tcp dport @host_allow return\n", "", "chain to_gate has 5 rules, want 6"},
		{"redirect after Docker's", "type nat hook prerouting priority dstnat - 10;", "type nat hook prerouting priority dstnat + 10;", "chain gated_pre is hooked as"},
		{"redirect jump removed", "\t\tiifname \"shed-br0\" ip saddr @gated4 jump to_gate\n", "", "chain gated_pre has 0 rules"},
		{"output hook moved", "type filter hook output priority filter;", "type filter hook postrouting priority filter;", "chain output is hooked as"},
		{"output jump to another chain", "ip daddr @gated4 jump gated_out", "ip daddr @gated4 jump guarded_in", "chain output rule 1 is"},
		{"gated_out takes any redirected packet", "ct status dnat ct direction reply ct mark", "ct status dnat ct mark", "chain gated_out rule 2 is"},
		{"gated_out takes replies without the mark", "ct direction reply ct mark & 0x0f000000 == 0x04000000 tcp sport 15000", "ct direction reply tcp sport 15000", "chain gated_out rule 4 is"},
		{"gated_out takes TCP-listener replies on the TLS port", "== 0x03000000 tcp sport 15443", "== 0x04000000 tcp sport 15443", "chain gated_out rule 3 is"},
		{"gate egress jump removed", "\t\tmeta skuid 997 jump gate_egress\n", "", "chain output has 1 rules, want 2"},
		{"gate egress jump for another user", "meta skuid 997 jump gate_egress", "meta skuid 998 jump gate_egress", "chain output rule 2 is"},
		{"gate egress before the delivery to gated sheds", "\t\toifname \"shed-br0\" ip daddr @gated4 jump gated_out\n\t\tmeta skuid 997 jump gate_egress\n", "\t\tmeta skuid 997 jump gate_egress\n\t\toifname \"shed-br0\" ip daddr @gated4 jump gated_out\n", "chain output rule 1 is"},
		{"gate egress resolver widened", "ct original ip daddr 127.0.0.53 ip daddr 127.0.0.53 meta l4proto { tcp, udp } th dport 53 accept", "ct original ip daddr 127.0.0.53 ip daddr 127.0.0.0/8 meta l4proto { tcp, udp } th dport 53 accept", "chain gate_egress rule 2 is"},
		{"gate egress resolver as a rewritten destination", "ct original ip daddr 127.0.0.53 ip daddr 127.0.0.53 meta l4proto", "ip daddr 127.0.0.53 meta l4proto", "chain gate_egress rule 2 is"},
		{"gate egress takes every direction", "\t\tct direction reply accept\n", "\t\taccept\n", "chain gate_egress rule 1 is"},
		{"gate egress judges replies", "\t\tct direction reply accept\n", "", "chain gate_egress has 6 rules, want 7"},
		{"gate egress blocked refusal made an accept", "\t\tip daddr @blocked4 meta l4proto tcp reject with tcp reset\n\t\tip daddr @blocked4 reject with icmpx admin-prohibited\n\t\tmeta nfproto ipv6 drop\n\t}\n\n\tchain gated_out", "\t\tip daddr @blocked4 meta l4proto tcp reject with tcp reset\n\t\tip daddr @blocked4 accept\n\t\tmeta nfproto ipv6 drop\n\t}\n\n\tchain gated_out", "chain gate_egress rule 6 is"},
		{"gate egress host refusal removed", "\t\tfib daddr type local meta l4proto tcp reject with tcp reset\n\t\tfib daddr type local reject with icmpx admin-prohibited\n\t\tip daddr @blocked4 meta l4proto tcp", "\t\tfib daddr type local meta l4proto tcp reject with tcp reset\n\t\tip daddr @blocked4 meta l4proto tcp", "chain gate_egress has 6 rules, want 7"},
		{"gated_out drop made an accept", "admin-prohibited accept\n\t\tdrop\n\t}\n}", "admin-prohibited accept\n\t\taccept\n\t}\n}", "chain gated_out rule 8 is"},
		{"gated_out gone", "\tchain gated_out {", "\tchain other_out {", "chain gated_out is missing"},
	} {
		tampered := strings.Replace(gatedListing, tc.from, tc.to, 1)
		if tampered == gatedListing {
			t.Fatalf("%s: fixture does not match", tc.name)
		}
		for _, mode := range []verifyMode{countRules, sameRules} {
			what := verifyListing(script, listingRef(tampered), table, mode)
			if !strings.Contains(what, tc.want) {
				t.Errorf("%s (mode %d): %q, want it to say %q", tc.name, mode, what, tc.want)
			}
		}
	}
}

// Every base chain the fence renders (bridge pre, bridged and post; inet
// input, forward, gated_pre and output) is verified by its type, hook,
// priority and policy in both modes: a chain with all its rules does
// nothing unhooked or on the wrong hook. A regular chain made a base chain
// fails too; a priority listed as its number in the table's family passes.
func TestVerifyEveryBaseChainsHook(t *testing.T) {
	cfg := labConfig()
	script, err := Render(cfg, gatedVerifySheds())
	if err != nil {
		t.Fatal(err)
	}
	table := TableName(cfg.ServerName)
	otherHook := map[string]string{"prerouting": "postrouting", "postrouting": "prerouting", "forward": "input", "input": "forward", "output": "postrouting"}
	// chainHeader is the listing's header of chain in family's table.
	chainHeader := func(family, chain string) (string, string) {
		tbl := gatedListing[strings.Index(gatedListing, "table "+family+" "):]
		if family == "bridge" {
			tbl = tbl[:strings.Index(tbl, "table inet ")]
		}
		i := strings.Index(tbl, "\tchain "+chain+" {\n")
		if i < 0 {
			t.Fatalf("%s %s not in the listing", family, chain)
		}
		rest := tbl[i:]
		end := strings.Index(rest, ";\n") + 2
		return rest[:end], strings.TrimSpace(strings.SplitN(rest[:end], "\n", 2)[1])
	}
	type base struct{ family, chain string }
	bases := []base{{"bridge", "pre"}, {"bridge", "bridged"}, {"bridge", "post"}, {"inet", "input"}, {"inet", "forward"}, {"inet", "gated_pre"}, {"inet", "output"}}
	for _, b := range bases {
		head, typeLine := chainHeader(b.family, b.chain)
		fields := strings.Fields(typeLine)
		hook := fields[3]
		var prio string
		switch {
		case strings.Contains(typeLine, "priority filter;"):
			prio = strings.Replace(typeLine, "priority filter;", "priority filter + 1;", 1)
		case strings.Contains(typeLine, "priority dstnat - 10;"):
			prio = strings.Replace(typeLine, "priority dstnat - 10;", "priority dstnat;", 1)
		default:
			t.Fatalf("%s %s: unexpected priority in %q", b.family, b.chain, typeLine)
		}
		natType := "nat"
		if fields[1] == "nat" {
			natType = "filter"
		}
		for _, tc := range []struct{ name, to, want string }{
			{"not hooked", "", "is not hooked"},
			{"on another hook", strings.Replace(typeLine, "hook "+hook+" ", "hook "+otherHook[hook]+" ", 1), "is hooked as"},
			{"at another priority", prio, "is hooked as"},
			{"of another type", strings.Replace(typeLine, "type "+fields[1]+" ", "type "+natType+" ", 1), "is hooked as"},
			{"with policy drop", strings.Replace(typeLine, "policy accept;", "policy drop;", 1), "is hooked as"},
		} {
			newHead := strings.SplitN(head, "\n", 2)[0] + "\n"
			if tc.to != "" {
				newHead += "\t\t" + tc.to + "\n"
			}
			if newHead == head || (tc.to != "" && tc.to == typeLine) {
				t.Fatalf("%s %s %s: the tamper changes nothing", b.family, b.chain, tc.name)
			}
			tampered := strings.Replace(gatedListing, head, newHead, 1)
			for _, mode := range []verifyMode{countRules, sameRules} {
				what := verifyListing(script, listingRef(tampered), table, mode)
				want := fmt.Sprintf("table %s %s: chain %s %s", b.family, table, b.chain, tc.want)
				if !strings.HasPrefix(what, want) {
					t.Errorf("%s %s %s (mode %d): %q, want %q", b.family, b.chain, tc.name, mode, what, want)
				}
			}
		}
	}
	// A regular chain hooked.
	tampered := strings.Replace(gatedListing, "\tchain to_gate {\n", "\tchain to_gate {\n\t\ttype nat hook prerouting priority dstnat; policy accept;\n", 1)
	for _, mode := range []verifyMode{countRules, sameRules} {
		if what := verifyListing(script, listingRef(tampered), table, mode); !strings.Contains(what, "chain to_gate is hooked as") {
			t.Errorf("to_gate made a base chain (mode %d): %q", mode, what)
		}
	}
	// A priority listed as its number in the table's family is the same.
	numeric := strings.Replace(gatedListing, "type filter hook postrouting priority filter;", "type filter hook postrouting priority -200;", 1)
	numeric = strings.Replace(numeric, "type filter hook output priority filter;", "type filter hook output priority 0;", 1)
	numeric = strings.Replace(numeric, "priority dstnat - 10;", "priority -110;", 1)
	for _, mode := range []verifyMode{countRules, sameRules} {
		if what := verifyListing(script, listingRef(numeric), table, mode); what != "" {
			t.Errorf("numeric priorities (mode %d): %s", mode, what)
		}
	}
	wrongFamily := strings.Replace(gatedListing, "type filter hook postrouting priority filter;", "type filter hook postrouting priority 0;", 1)
	if what := verifyListing(script, listingRef(wrongFamily), table, countRules); !strings.Contains(what, "chain post is hooked as") {
		t.Errorf("bridge post at priority 0 (not filter, -200): %q", what)
	}
}

// A kept table with a gated shed vouches for each shed it holds (held
// mode); one from a build that fenced gated as none (the gated shed in
// closed4, no redirect) does not vouch for the gated shed.
func TestVerifyKeptGatedShed(t *testing.T) {
	cfg := labConfig()
	for _, s := range gatedVerifySheds() {
		if what := verifyKeptShed(cfg, s, listingRef(gatedListing)); what != "" {
			t.Errorf("%s: %s", s.Name, what)
		}
	}
	asNone := gatedVerifySheds()
	asNone[0].Profile = None
	old, err := Render(cfg, asNone)
	if err != nil {
		t.Fatal(err)
	}
	oldRef := reference{bridge: tableText(old, "bridge"), inet: tableText(old, "inet")}
	if what := verifyKeptShed(cfg, gatedVerifySheds()[0], oldRef); what == "" {
		t.Error("a table that fenced the gated shed as none vouches for it")
	}
}
