//go:build linux && netns

// The open sheds' address binding, applied with the real nft and probed
// with real traffic in network namespaces (see netns_linux_test.go: root,
// nft and ip; nothing outside the namespaces it creates).

package netpolicy

import (
	"context"
	"os/exec"
	"strings"
	"testing"
	"time"
)

// neighMAC is the host's neighbour entry for ip on the bridge ("" when none).
func (tp *topo) neighMAC(ip string) string {
	tp.t.Helper()
	out, err := exec.Command("ip", "-n", tp.ns("host"), "neigh", "show", ip, "dev", "shed-br0").CombinedOutput()
	if err != nil {
		tp.t.Fatalf("neigh show: %v %s", err, out)
	}
	return strings.ToLower(string(out))
}

// TestNetnsOpenBinding: g1 and g2 are this server's open sheds, g3 a shed of
// another server on the same bridge (in none of this server's sets). Each
// open shed's MAC and address are bound to its own port: from another port
// (an open shed's, or another server's) a frame with its MAC, an ARP
// claiming its address and an IPv4 packet from its address are dropped, so
// the host's neighbour entry and the bridge's FDB stay with it and nothing
// reaches the host as it; from its own port a frame with another MAC (a
// nested VM, a macvlan) is dropped too. Everything else is as before: open
// to open, IPv6, the internet, the host, and another server's shed with its
// own address.
func TestNetnsOpenBinding(t *testing.T) {
	tp := buildTopo(t)

	// Controls with no rules: an open guest that takes g1's address reaches
	// the host from it and takes the host's neighbour entry; one that sends
	// with g1's MAC moves the FDB entry to its own port. Each is what the
	// binding then refuses.
	tp.expect("host", at(g1IP), "", true)
	tp.ipn("g2", "addr", "add", g1IP+"/32", "dev", "eth0")
	tp.ipn("g2", "neigh", "flush", "dev", "eth0")
	tp.expect("g2", hostPort(7001), g1IP, true)
	if got := tp.neighMAC(g1IP); !strings.Contains(got, g2MAC) {
		t.Errorf("control: host neighbour entry for %s is %q, want the spoofer's MAC %s", g1IP, got, g2MAC)
	}
	tp.ipn("g2", "addr", "del", g1IP+"/32", "dev", "eth0")
	tp.ipn("host", "neigh", "flush", "dev", "shed-br0")
	tp.expect("host", at(g1IP), "", true)
	tp.setMAC("g2", g1MAC)
	tp.expect("g2", hostPort(7001), "", true)
	if got := tp.fdbPort(g1MAC); got != "shed-tap-1" {
		t.Errorf("control: FDB has %s on %q after the steal, want the spoofer's shed-tap-1", g1MAC, got)
	}
	tp.setMAC("g2", g2MAC)
	tp.ipn("host", "neigh", "flush", "dev", "shed-br0")
	tp.expect("host", at(g1IP), "", true)
	if t.Failed() {
		t.Fatal("the spoofing controls did not behave as expected")
	}

	runner := nsTableRunner(t, tp)
	cfg := Config{ServerName: "shedtest", Bridge: "shed-br0", Gateway: gw}
	sheds := []Shed{
		{Name: "g1", TAP: "shed-tap-0", MAC: g1MAC, IP: g1IP, Profile: Open},
		{Name: "g2", TAP: "shed-tap-1", MAC: g2MAC, IP: g2IP, Profile: Open},
	}
	ctx := context.Background()
	m := NewManager(cfg, runner, Open)
	if err := m.Rebuild(ctx, sheds); err != nil {
		t.Fatalf("apply: %v", err)
	}
	for _, s := range sheds {
		if err := m.OpenBinding(s.Name); err != nil {
			t.Fatalf("binding of %s = %v", s.Name, err)
		}
	}

	t.Run("own address and MAC: as before", func(t *testing.T) {
		tp.t = t
		tp.expect("g1", hostPort(7001), "", true)
		tp.expect("g1", at(wanIP), "", true)
		tp.expect("g1", at(lanIP), "", true)
		tp.expect("g1", at(g2IP), "", true) // open to open
		tp.expect("g2", at(g1IP), "", true)
		tp.expect("g1", ll, "", true) // IPv6 from its own MAC
		tp.expect("wan", at(g1IP), "", true)
		tp.expect("g3", hostPort(7001), "", true) // another server's shed
		tp.expect("g3", at(g1IP), "", true)
		tp.expect("g1", at(g3IP), "", true)
	})
	t.Run("an open shed cannot take another's address", func(t *testing.T) {
		tp.t = t
		tp.expect("host", at(g1IP), "", true)
		tp.ipn("g2", "addr", "add", g1IP+"/32", "dev", "eth0")
		tp.ipn("g2", "neigh", "flush", "dev", "eth0") // so g2 ARPs claiming g1's IP
		tp.expect("g2", hostPort(7001), g1IP, false)
		tp.expect("g2", hostPort(7002), g1IP, false)
		tp.expect("g2", at(wanIP), g1IP, false)
		tp.ipn("g2", "addr", "del", g1IP+"/32", "dev", "eth0")
		if got := tp.neighMAC(g1IP); !strings.Contains(got, g1MAC) {
			t.Errorf("host neighbour entry for %s is %q, want g1's MAC %s", g1IP, got, g1MAC)
		}
		tp.expect("host", at(g1IP), "", true)
		tp.expect("g2", hostPort(7001), "", true) // its own address still works
	})
	t.Run("an open shed cannot take another's MAC", func(t *testing.T) {
		tp.t = t
		tp.expect("host", at(g1IP), "", true)
		if got := tp.fdbPort(g1MAC); got != "shed-tap-0" {
			t.Fatalf("FDB has %s on %q before the steal, want shed-tap-0", g1MAC, got)
		}
		tp.setMAC("g2", g1MAC)
		tp.expect("g2", hostPort(7001), "", false)
		tp.expect("g2", at(wanIP), "", false)
		if got := tp.fdbPort(g1MAC); got != "shed-tap-0" {
			t.Errorf("FDB has %s on %q after the steal, want g1's shed-tap-0", g1MAC, got)
		}
		tp.expect("host", at(g1IP), "", true)
		tp.expect("g1", at(wanIP), "", true)
		tp.setMAC("g2", g2MAC)
		tp.expect("g2", at(wanIP), "", true)
	})
	t.Run("a MAC no shed has (a nested VM or a macvlan) is dropped", func(t *testing.T) {
		tp.t = t
		// setMAC takes the link down, which drops its IPv6 addresses: g2's
		// link-local address is put back each time.
		tp.setMAC("g2", "02:fc:00:00:00:99")
		tp.ipn("g2", "addr", "replace", "fe80::3/64", "dev", "eth0", "nodad")
		tp.expect("g2", hostPort(7001), "", false)
		tp.expect("g2", at(g1IP), "", false)
		tp.expect("g2", ll, "", false) // IPv6 too: every frame carries its own MAC
		tp.setMAC("g2", g2MAC)
		tp.ipn("g2", "addr", "replace", "fe80::3/64", "dev", "eth0", "nodad")
		tp.expect("g2", hostPort(7001), "", true)
		tp.expect("g2", ll, "", true)
	})
	t.Run("another server's shed cannot take an open shed's address or MAC", func(t *testing.T) {
		tp.t = t
		tp.ipn("g3", "addr", "add", g1IP+"/32", "dev", "eth0")
		tp.ipn("g3", "neigh", "flush", "dev", "eth0")
		tp.expect("g3", hostPort(7001), g1IP, false)
		tp.ipn("g3", "addr", "del", g1IP+"/32", "dev", "eth0")
		if got := tp.neighMAC(g1IP); !strings.Contains(got, g1MAC) {
			t.Errorf("host neighbour entry for %s is %q, want g1's MAC %s", g1IP, got, g1MAC)
		}
		tp.setMAC("g3", g1MAC)
		tp.expect("g3", hostPort(7001), "", false)
		if got := tp.fdbPort(g1MAC); got != "shed-tap-0" {
			t.Errorf("FDB has %s on %q after another server's shed sent with it, want shed-tap-0", g1MAC, got)
		}
		tp.setMAC("g3", g3MAC)
		tp.expect("g3", hostPort(7001), "", true)
	})
	t.Run("a link-local frame moves no MAC once the bridge learns none from them", func(t *testing.T) {
		tp.t = t
		// The bridge learns a link-local frame's source MAC before any hook
		// (or with none); the server sets no_linklocal_learn so the binding
		// cannot be passed that way (internal/firecracker/bridge_learning.go).
		steal := func(group string) string {
			tp.setMAC("g2", g1MAC)
			tp.rawUDP("g2", group, g2IP, gw, 7301, 3)
			time.Sleep(200 * time.Millisecond)
			got := tp.fdbPort(g1MAC)
			tp.setMAC("g2", g2MAC)
			tp.expect("g1", hostPort(7001), "", true) // g1's own frames move its MAC back
			tp.expect("host", at(g1IP), "", true)
			return got
		}
		groups := []string{"01:80:c2:00:00:03", "01:80:c2:00:00:0e"}
		// Control: with the bridge's default, the frame moves g1's MAC.
		tp.ipn("host", "link", "set", "shed-br0", "type", "bridge", "no_linklocal_learn", "0")
		if got := steal(groups[0]); got != "shed-tap-1" {
			t.Errorf("control: FDB has %s on %q after a link-local frame from g2, want shed-tap-1", g1MAC, got)
		}
		tp.ipn("host", "link", "set", "shed-br0", "type", "bridge", "no_linklocal_learn", "1")
		for _, group := range groups {
			if got := steal(group); got != "shed-tap-0" {
				t.Errorf("FDB has %s on %q after a frame to %s from g2, want g1's shed-tap-0", g1MAC, got, group)
			}
		}
	})
	t.Run("removal unbinds the address", func(t *testing.T) {
		tp.t = t
		if err := m.Remove(ctx, "g1"); err != nil {
			t.Fatal(err)
		}
		// g1's address is no longer bound: from an unbound port it is taken
		// again (control). g2, still bound, may still claim only its own.
		tp.ipn("g3", "addr", "add", g1IP+"/32", "dev", "eth0")
		tp.ipn("g3", "neigh", "flush", "dev", "eth0")
		tp.expect("g3", hostPort(7001), g1IP, true)
		tp.ipn("g3", "addr", "del", g1IP+"/32", "dev", "eth0")
		tp.ipn("host", "neigh", "flush", "dev", "shed-br0")
		tp.ipn("g2", "addr", "add", g1IP+"/32", "dev", "eth0")
		tp.ipn("g2", "neigh", "flush", "dev", "eth0")
		tp.expect("g2", hostPort(7001), g1IP, false)
		tp.ipn("g2", "addr", "del", g1IP+"/32", "dev", "eth0")
		tp.expect("g2", hostPort(7001), "", true)
	})
	t.Run("the last removal deletes the tables", func(t *testing.T) {
		tp.t = t
		// On its own (-run) too: g1 is removed here when the subtest
		// before did not run (a removal of a shed already gone is a
		// no-op), and one binding left keeps the tables.
		if err := m.Remove(ctx, "g1"); err != nil {
			t.Fatal(err)
		}
		if ok, err := m.Present(ctx); err != nil || !ok {
			t.Errorf("Present with one open shed left = %v, %v", ok, err)
		}
		if err := m.Remove(ctx, "g2"); err != nil {
			t.Fatal(err)
		}
		if ok, err := m.Present(ctx); err != nil || ok {
			t.Errorf("Present after the last open shed's removal = %v, %v", ok, err)
		}
	})
	tp.t = t
}
