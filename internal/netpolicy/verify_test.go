package netpolicy

import (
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

	chain pre {
		type filter hook prerouting priority filter; policy accept;
		meta ibrname != "shed-br0" accept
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

	set closed4 {
		type ipv4_addr
		elements = { 172.30.0.2 }
	}

	chain input {
		type filter hook input priority filter; policy accept;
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
	if what := verifyListing(script, listingRef(nftListing), table, true); what != "" {
		t.Fatalf("the listing of what was applied fails: %s", what)
	}
	// The script verifies against itself (the unit fakes list the script).
	if what := verifyListing(script, reference{bridge: tableText(script, "bridge"), inet: tableText(script, "inet")}, table, true); what != "" {
		t.Fatalf("the script fails against itself: %s", what)
	}
	for _, tc := range []struct{ name, from, to, want string }{
		{"wrapped element removed", "\"shed-tap-0\",\n\t\t\t     \"shed-tap-1\"", "\"shed-tap-1\"", "set guarded_ports lacks \"shed-tap-0\""},
		{"concatenation removed", "\"shed-tap-0\" . 02:fc:00:00:02:58 . 172.30.0.2,\n\t\t\t     ", "", "set addr4 lacks"},
		{"port removed", "elements = { 172.30.0.2 . 7002 }", "", "set host_allow lacks"},
		{"interval narrowed", "10.0.0.0/8,", "10.0.0.0/9,", "set blocked4 lacks 10.0.0.0/8"},
		{"bridge closed set emptied", "\tset closed_ip4 {\n\t\ttype ipv4_addr\n\t\telements = { 172.30.0.2 }\n", "\tset closed_ip4 {\n\t\ttype ipv4_addr\n", "set closed_ip4 lacks 172.30.0.2"},
		{"bridge refusal removed", "\t\tiifname . ether saddr . ip saddr @addr4 ip saddr @closed_ip4 meta l4proto udp reject with icmpx admin-prohibited\n", "", "chain verify_ip has 2 rules, want 3"},
		{"set gone", "\tset closed4 {\n\t\ttype ipv4_addr\n\t\telements = { 172.30.0.2 }\n\t}\n", "", "set closed4 is missing"},
		{"rule removed", "\t\tip daddr @closed4 drop\n", "", "chain forward has 7 rules, want 8"},
		{"chain flushed", "\t\tct state established,related accept\n\t\tip daddr 172.30.0.1 ip saddr . tcp dport @host_allow accept\n\t\tdrop\n", "", "chain guarded_in has 0 rules"},
		{"table gone", "table inet shed_mini3_dev {", "table inet other {", "table inet shed_mini3_dev is missing"},
	} {
		tampered := strings.Replace(nftListing, tc.from, tc.to, 1)
		if tampered == nftListing {
			t.Fatalf("%s: fixture does not match", tc.name)
		}
		what := verifyListing(script, listingRef(tampered), table, true)
		if !strings.Contains(what, tc.want) {
			t.Errorf("%s: %q, want it to say %q", tc.name, what, tc.want)
		}
	}
	// A rule added: exact fails, at-least (a kept table) passes.
	extra := strings.Replace(nftListing, "\t\treject with icmpx admin-prohibited\n\t}\n\n\tchain guarded_in", "\t\treject with icmpx admin-prohibited\n\t\tdrop\n\t}\n\n\tchain guarded_in", 1)
	if extra == nftListing {
		t.Fatal("extra rule: fixture does not match")
	}
	if what := verifyListing(script, listingRef(extra), table, true); !strings.Contains(what, "chain closed_in has 4 rules") {
		t.Errorf("exact with an extra rule: %q", what)
	}
	if what := verifyListing(script, listingRef(extra), table, false); what != "" {
		t.Errorf("at least with an extra rule: %q", what)
	}
}

// One shed's own rule set is what a kept table must hold for that shed: a
// table that holds more sheds passes for each of them.
func TestVerifyOneShedAgainstAFullerTable(t *testing.T) {
	cfg := testConfig()
	cfg.AllowCIDRs = []string{"10.20.0.0/16", "192.168.5.7/32"}
	for _, s := range verifySheds() {
		script, err := Render(cfg, []Shed{s})
		if err != nil {
			t.Fatal(err)
		}
		if what := verifyListing(script, listingRef(nftListing), TableName(cfg.ServerName), false); what != "" {
			t.Errorf("%s: %s", s.Name, what)
		}
	}
}
