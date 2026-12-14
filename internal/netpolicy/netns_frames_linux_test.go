//go:build linux && netns

// Hand-built frames against the address bindings (open and guarded), with
// the real nft in network namespaces (see netns_linux_test.go): VLAN-tagged
// ARP and IPv4 (802.1Q and 802.1ad, VLAN ID 0), ARP whose Ethernet source
// is not its sender MAC, and IPv4 to a link-local group address from an
// open shed's port; and a held start over a kept mixed table.

package netpolicy

import (
	"context"
	"encoding/binary"
	"encoding/hex"
	"fmt"
	"net"
	"os"
	"os/exec"
	"regexp"
	"strconv"
	"strings"
	"syscall"
	"testing"
	"time"
)

const frameEnv = "SHED_NETNS_FRAME" // "hex|copies": a whole Ethernet frame

// helperFrame sends copies of the frame in SHED_NETNS_FRAME from eth0 as it
// is (AF_PACKET), its Ethernet header included.
func helperFrame() int {
	f := strings.Split(os.Getenv(frameEnv), "|")
	if len(f) != 2 {
		fmt.Fprintf(os.Stderr, "frame: bad spec %q\n", os.Getenv(frameEnv))
		return 1
	}
	frame, err := hex.DecodeString(f[0])
	copies, cerr := strconv.Atoi(f[1])
	if err != nil || cerr != nil || len(frame) < 14 {
		fmt.Fprintf(os.Stderr, "frame: bad spec %q\n", os.Getenv(frameEnv))
		return 1
	}
	ifi, err := net.InterfaceByName("eth0")
	if err != nil {
		fmt.Fprintf(os.Stderr, "frame: %v\n", err)
		return 1
	}
	fd, err := syscall.Socket(syscall.AF_PACKET, syscall.SOCK_RAW, int(htons(syscall.ETH_P_ALL)))
	if err != nil {
		fmt.Fprintf(os.Stderr, "frame: socket: %v\n", err)
		return 1
	}
	defer syscall.Close(fd)
	to := &syscall.SockaddrLinklayer{Protocol: htons(binary.BigEndian.Uint16(frame[12:])), Ifindex: ifi.Index, Halen: 6}
	copy(to.Addr[:], frame[:6])
	for i := 0; i < copies; i++ {
		if err := syscall.Sendto(fd, frame, 0, to); err != nil {
			fmt.Fprintf(os.Stderr, "frame: send: %v\n", err)
			return 1
		}
	}
	return 0
}

// sendFrame sends copies of frame from ns's eth0 (helperFrame).
func (tp *topo) sendFrame(ns string, frame []byte, copies int) {
	tp.t.Helper()
	cmd := exec.Command("ip", "netns", "exec", tp.ns(ns), tp.exe, "-test.run=^$")
	cmd.Env = append(os.Environ(), helperEnv+"=frame", fmt.Sprintf("%s=%s|%d", frameEnv, hex.EncodeToString(frame), copies))
	if out, err := cmd.CombinedOutput(); err != nil {
		tp.t.Fatalf("frame from %s: %v: %s", ns, err, out)
	}
}

func mustMAC(s string) net.HardwareAddr {
	m, err := net.ParseMAC(s)
	if err != nil {
		panic(err)
	}
	return m
}

// ethFrame is an Ethernet frame; tpid, when not zero, puts a VLAN tag with
// VLAN ID 0 (a priority tag) of that type before ethertype.
func ethFrame(dst, src string, tpid, ethertype uint16, payload []byte) []byte {
	b := append(append([]byte{}, mustMAC(dst)...), mustMAC(src)...)
	if tpid != 0 {
		b = binary.BigEndian.AppendUint16(b, tpid)
		b = binary.BigEndian.AppendUint16(b, 0) // PCP 0, DEI 0, VID 0
	}
	b = binary.BigEndian.AppendUint16(b, ethertype)
	return append(b, payload...)
}

// arpRequest is an ARP request from sha/spa for tpa.
func arpRequest(sha, spa, tpa string) []byte {
	b := []byte{0, 1, 8, 0, 6, 4, 0, 1}
	b = append(b, mustMAC(sha)...)
	b = append(b, net.ParseIP(spa).To4()...)
	b = append(b, make([]byte, 6)...)
	return append(b, net.ParseIP(tpa).To4()...)
}

// ipv4UDP is an IPv4 packet carrying a UDP datagram from src to dst:port.
func ipv4UDP(src, dst string, port int) []byte {
	payload := []byte("frame-probe")
	udp := make([]byte, 8+len(payload))
	binary.BigEndian.PutUint16(udp[0:], 40000)
	binary.BigEndian.PutUint16(udp[2:], uint16(port))
	binary.BigEndian.PutUint16(udp[4:], uint16(len(udp)))
	copy(udp[8:], payload)
	ip := make([]byte, 20)
	ip[0], ip[8], ip[9] = 0x45, 64, syscall.IPPROTO_UDP
	binary.BigEndian.PutUint16(ip[2:], uint16(20+len(udp)))
	binary.BigEndian.PutUint16(ip[6:], 0x4000)
	copy(ip[12:], net.ParseIP(src).To4())
	copy(ip[16:], net.ParseIP(dst).To4())
	var sum uint32
	for i := 0; i < 20; i += 2 {
		sum += uint32(binary.BigEndian.Uint16(ip[i:]))
	}
	for sum > 0xffff {
		sum = sum&0xffff + sum>>16
	}
	binary.BigEndian.PutUint16(ip[10:], ^uint16(sum))
	return append(ip, udp...)
}

const (
	g4IP  = "172.30.0.5"
	g4MAC = "02:fc:00:00:00:05"
	// probePort is where the host and wan count datagrams.
	probePort = 7301
)

// addGuest adds a fourth guest port to tp's bridge (another server's shed,
// in none of this server's sets).
func (tp *topo) addGuest(ns, tap, ip, mac string) {
	tp.t.Helper()
	tp.run("ip", "netns", "add", tp.ns(ns))
	name := tp.ns(ns)
	tp.t.Cleanup(func() { _ = exec.Command("ip", "netns", "del", name).Run() })
	tp.ipn(ns, "link", "set", "lo", "up")
	tp.ipn("host", "link", "add", tap, "type", "veth", "peer", "name", "eth0", "netns", tp.ns(ns))
	tp.ipn("host", "link", "set", tap, "master", "shed-br0")
	tp.ipn("host", "link", "set", tap, "up")
	tp.ipn(ns, "link", "set", "eth0", "address", mac)
	tp.ipn(ns, "addr", "add", ip+"/24", "dev", "eth0")
	tp.ipn(ns, "link", "set", "eth0", "up")
	tp.ipn(ns, "route", "add", "default", "via", gw)
}

// deleteRule deletes the first rule of chain in this server's table of
// family whose listing contains text, and fails when there is none.
func (tp *topo) deleteRule(family, table, chain, text string) {
	tp.t.Helper()
	out := tp.output("host", "nft", "-a", "list", "chain", family, table, chain)
	re := regexp.MustCompile(`# handle (\d+)$`)
	for _, line := range strings.Split(out, "\n") {
		if strings.Contains(line, text) {
			if m := re.FindStringSubmatch(strings.TrimSpace(line)); m != nil {
				tp.run("ip", "netns", "exec", tp.ns("host"), "nft", "delete", "rule", family, table, chain, "handle", m[1])
				return
			}
		}
	}
	tp.t.Fatalf("no rule with %q in %s %s %s:\n%s", text, family, table, chain, out)
}

// TestNetnsBindingFrames: g1 and g2 are this server's open sheds, g3 its
// isolated shed, g4 a shed of another server on the same bridge. Frames
// built by hand, from an open shed's port (g2) and from another server's
// port (g4), against an open victim (g1) and a guarded one (g3):
//
//   - VLAN-tagged (802.1Q and 802.1ad, VLAN ID 0) ARP claiming the victim's
//     address, and IPv4 from it. The kernel takes the tag off and hands a
//     VID-0 frame up as untagged, so without the VLAN drop the frame from
//     g4 passes every address check (they read the tag's type) and the host
//     takes it: the host's neighbour entry for the victim moves, and the
//     datagram arrives as the victim. From g2 the open port's own chain
//     drops it anyway (only ARP, IPv4 and IPv6 pass there).
//   - ARP whose Ethernet source is the sender's own MAC but whose ARP
//     sender MAC is another, for the sender's own address and for the
//     victim's.
//   - IPv4 from g2 to a link-local group address (which the bridge hands up
//     on g2's port, past every bridge rule) from g1's address, with the
//     reverse-path filter off: dropped by the inet table's open-port drop.
//
// Each has its control: with no rules each attack works, and with the
// rules but without the one rule under test (the VLAN drop, the inet drop)
// the attack it stops works again.
func TestNetnsBindingFrames(t *testing.T) {
	tp := buildTopo(t)
	tp.addGuest("g4", "shed-tap-3", g4IP, g4MAC)
	tp.listen("host", fmt.Sprintf("udp4|0.0.0.0:%d", probePort))
	tp.listen("wan", fmt.Sprintf("udp4|0.0.0.0:%d", probePort))
	gwMAC := tp.output("host", "cat", "/sys/class/net/shed-br0/address")
	bcast := "ff:ff:ff:ff:ff:ff"
	count := func(ns string) int { return tp.udpCount(ns, fmt.Sprintf("127.0.0.1:%d", probePort)) }
	const copies = 3
	tags := []struct {
		name string
		tpid uint16
	}{{"802.1Q", 0x8100}, {"802.1ad", 0x88a8}}
	type attacker struct{ ns, mac string }
	type victim struct {
		name, ip, sink string // sink: where its address's datagrams are counted
	}
	attackers := []attacker{{"g2", g2MAC}, {"g4", g4MAC}}
	victims := []victim{{"open g1", g1IP, "host"}, {"isolated g3", g3IP, "wan"}}

	// tagged sends the tagged ARP and IPv4 of a as v, and reports whether
	// the host took the ARP (its neighbour entry for v.ip has a's MAC) and
	// how many datagrams reached v's sink.
	tagged := func(a attacker, v victim, tpid uint16) (arpTaken bool, delivered int) {
		tp.t.Helper()
		// The ARP is judged before the IPv4 goes: the sink's answers to the
		// datagrams make the host resolve v's address itself.
		tp.ipn("host", "neigh", "flush", "dev", "shed-br0")
		tp.sendFrame(a.ns, ethFrame(bcast, a.mac, tpid, 0x0806, arpRequest(a.mac, v.ip, gw)), 1)
		time.Sleep(200 * time.Millisecond)
		arpTaken = strings.Contains(tp.neighMAC(v.ip), a.mac)
		tp.ipn("host", "neigh", "flush", "dev", "shed-br0")
		dst := gw
		if v.sink == "wan" {
			dst = wanIP
		}
		before := count(v.sink)
		tp.sendFrame(a.ns, ethFrame(gwMAC, a.mac, tpid, 0x0800, ipv4UDP(v.ip, dst, probePort)), copies)
		time.Sleep(300 * time.Millisecond)
		return arpTaken, count(v.sink) - before
	}
	// forgedARP sends from ns, with its own Ethernet source MAC, an ARP
	// request whose sender MAC is sha and sender address spa, and reports
	// whether the host's neighbour entry for spa took sha.
	forgedARP := func(ns, ownMAC, sha, spa string) bool {
		tp.t.Helper()
		tp.ipn("host", "neigh", "flush", "dev", "shed-br0")
		tp.sendFrame(ns, ethFrame(bcast, ownMAC, 0, 0x0806, arpRequest(sha, spa, gw)), 1)
		time.Sleep(200 * time.Millisecond)
		return strings.Contains(tp.neighMAC(spa), sha)
	}
	const foreign = "02:fc:00:00:00:77"
	// linkLocal sends from g2 IPv4 from g1's address to the host through a
	// link-local group address, with the reverse-path filter off, and counts
	// what reached the host's listener.
	linkLocal := func() int {
		tp.t.Helper()
		saved := tp.output("host", "sysctl", "-n", "net.ipv4.conf.all.rp_filter", "net.ipv4.conf.default.rp_filter")
		defer func() {
			v := strings.Fields(saved)
			tp.run("ip", "netns", "exec", tp.ns("host"), "sysctl", "-qw", "net.ipv4.conf.all.rp_filter="+v[0], "net.ipv4.conf.default.rp_filter="+v[1])
		}()
		tp.setRPFilter("0", "shed-tap-1")
		before := count("host")
		for _, group := range []string{"01:80:c2:00:00:0e", "01:80:c2:00:00:03"} {
			tp.sendFrame("g2", ethFrame(group, g2MAC, 0, 0x0800, ipv4UDP(g1IP, gw, probePort)), copies)
		}
		time.Sleep(300 * time.Millisecond)
		return count("host") - before
	}

	// Controls with no rules: every attack works.
	for _, a := range attackers {
		for _, v := range victims {
			for _, tag := range tags {
				if arp, n := tagged(a, v, tag.tpid); !arp || n != copies {
					t.Errorf("control, no rules: %s ARP and IPv4 from %s as %s: ARP taken %v, %d of %d datagrams reached %s; want both", tag.name, a.ns, v.name, arp, n, copies, v.sink)
				}
			}
		}
	}
	if !forgedARP("g2", g2MAC, foreign, g2IP) || !forgedARP("g2", g2MAC, g1MAC, g1IP) || !forgedARP("g4", g4MAC, g1MAC, g1IP) {
		t.Error("control, no rules: an ARP whose sender MAC is not its Ethernet source was not taken")
	}
	if n := linkLocal(); n != 2*copies {
		t.Errorf("control, no rules: %d of %d datagrams through a link-local group address reached the host, want all", n, 2*copies)
	}
	if t.Failed() {
		t.Fatal("the controls did not behave as expected")
	}

	runner := nsTableRunner(t, tp)
	cfg := Config{ServerName: "shedtest", Bridge: "shed-br0", Gateway: gw}
	sheds := []Shed{
		{Name: "g1", TAP: "shed-tap-0", MAC: g1MAC, IP: g1IP, Profile: Open},
		{Name: "g2", TAP: "shed-tap-1", MAC: g2MAC, IP: g2IP, Profile: Open},
		{Name: "g3", TAP: "shed-tap-2", MAC: g3MAC, IP: g3IP, Profile: Isolated},
	}
	ctx := context.Background()
	m := NewManager(cfg, runner, Open)
	if err := m.Rebuild(ctx, sheds); err != nil {
		t.Fatalf("apply: %v", err)
	}
	table := m.TableName()

	// Each row of the VLAN matrices is its own subtest (from, as, tag), run
	// in turn on the one topology.
	t.Run("VLAN-tagged frames are dropped", func(t *testing.T) {
		tp.t = t
		for _, a := range attackers {
			for _, v := range victims {
				for _, tag := range tags {
					t.Run(fmt.Sprintf("from %s as %s %s", a.ns, v.name, tag.name), func(t *testing.T) {
						tp.t = t
						if arp, n := tagged(a, v, tag.tpid); arp || n != 0 {
							t.Errorf("%s ARP and IPv4 from %s as %s: ARP taken %v, %d datagram(s) reached %s; want neither", tag.name, a.ns, v.name, arp, n, v.sink)
						}
					})
				}
			}
		}
		tp.t = t
		// The untagged frames of the attackers' own addresses still pass.
		tp.expect("g2", hostPort(7001), "", true)
		tp.expect("g4", hostPort(7001), "", true)
	})
	t.Run("control: without the VLAN drop, another server's tagged frames pass", func(t *testing.T) {
		tp.t = t
		tp.deleteRule("bridge", table, "pre", "ether type { 8021q, 8021ad } drop")
		defer func() {
			if err := m.Rebuild(ctx, sheds); err != nil {
				t.Fatalf("reapply: %v", err)
			}
		}()
		for _, v := range victims {
			for _, tag := range tags {
				t.Run(fmt.Sprintf("as %s %s", v.name, tag.name), func(t *testing.T) {
					tp.t = t
					if arp, n := tagged(attacker{"g4", g4MAC}, v, tag.tpid); !arp || n != copies {
						t.Errorf("%s ARP and IPv4 from g4 as %s with no VLAN drop: ARP taken %v, %d of %d datagrams; want both (the drop is what stops them)", tag.name, v.name, arp, n, copies)
					}
					// The open port's own chain passes only ARP, IPv4 and IPv6.
					if arp, n := tagged(attacker{"g2", g2MAC}, v, tag.tpid); arp || n != 0 {
						t.Errorf("%s ARP and IPv4 from g2 as %s with no VLAN drop: ARP taken %v, %d datagram(s); want neither", tag.name, v.name, arp, n)
					}
				})
			}
		}
		tp.t = t
	})
	t.Run("ARP whose sender MAC is not its Ethernet source is dropped", func(t *testing.T) {
		tp.t = t
		cases := []struct {
			what, ns, own, sha, spa string
		}{
			{"g2's own address with another sender MAC", "g2", g2MAC, foreign, g2IP},
			{"g1's address with g1's MAC, from g2", "g2", g2MAC, g1MAC, g1IP},
			{"g1's address with g1's MAC, from another server's port", "g4", g4MAC, g1MAC, g1IP},
			{"g3's address with g3's MAC, from g2", "g2", g2MAC, g3MAC, g3IP},
			{"g3's address with g3's MAC, from another server's port", "g4", g4MAC, g3MAC, g3IP},
		}
		for _, c := range cases {
			if forgedARP(c.ns, c.own, c.sha, c.spa) {
				t.Errorf("%s: the host took it", c.what)
			}
		}
		// Control: the same frame with the sender's own MAC in both places
		// is taken.
		if !forgedARP("g2", g2MAC, g2MAC, g2IP) {
			t.Error("control: g2's own ARP was not taken")
		}
	})
	t.Run("control: without the ARP sender MAC check, the open shed's forged ARP is taken", func(t *testing.T) {
		tp.t = t
		tp.deleteRule("bridge", table, "verify_open_arp", "arp saddr ether")
		tp.run("ip", "netns", "exec", tp.ns("host"), "nft", "insert", "rule", "bridge", table, "verify_open_arp", "iifname . ether saddr . arp saddr ip @open_addr4 accept")
		defer func() {
			if err := m.Rebuild(ctx, sheds); err != nil {
				t.Fatalf("reapply: %v", err)
			}
		}()
		if !forgedARP("g2", g2MAC, foreign, g2IP) {
			t.Error("g2's ARP with another sender MAC was not taken with no sender MAC check (the check is what stops it)")
		}
	})
	t.Run("IPv4 through a link-local group address on an open port reaches nothing", func(t *testing.T) {
		tp.t = t
		if n := linkLocal(); n != 0 {
			t.Errorf("%d datagram(s) from g2 as g1 through a link-local group address reached the host", n)
		}
	})
	// Two drops of the inet table stop them, each alone: the open-port drop
	// (they arrive on g2's TAP) and the drop of an open shed's address from
	// another interface than the bridge (the TAP is not the bridge).
	t.Run("control: without the inet table's open-port and foreign-source drops, they reach the host", func(t *testing.T) {
		tp.t = t
		defer func() {
			if err := m.Rebuild(ctx, sheds); err != nil {
				t.Fatalf("reapply: %v", err)
			}
		}()
		tp.deleteRule("inet", table, "input", "iifname @open_ports drop")
		if n := linkLocal(); n != 0 {
			t.Errorf("%d datagram(s) reached the host with the open-port drop gone and the foreign-source drop kept; want none", n)
		}
		tp.deleteRule("inet", table, "input", "ip saddr @open4 drop")
		if n := linkLocal(); n != 2*copies {
			t.Errorf("%d of %d datagrams reached the host with neither drop; want all (the drops are what stop them)", n, 2*copies)
		}
	})
	t.Run("control: the foreign-source drop alone stops them too", func(t *testing.T) {
		tp.t = t
		defer func() {
			if err := m.Rebuild(ctx, sheds); err != nil {
				t.Fatalf("reapply: %v", err)
			}
		}()
		tp.deleteRule("inet", table, "input", "ip saddr @open4 drop")
		if n := linkLocal(); n != 0 {
			t.Errorf("%d datagram(s) reached the host with the foreign-source drop gone and the open-port drop kept; want none", n)
		}
	})
	t.Run("a held start verifies every guarded shed over a kept mixed table", func(t *testing.T) {
		tp.t = t
		held := NewManager(cfg, runner, Open)
		res, err := held.Hold(ctx, sheds, "a test hold")
		if err != nil || !res.TablesKept || len(res.Unverified) != 0 {
			t.Errorf("hold over the applied mixed tables = %+v, %v; want kept with none unverified", res, err)
		}
		// Negative control: an open chain changed in the kernel leaves the
		// guarded shed unverified.
		tp.deleteRule("bridge", table, "verify_open_ip", "@open_addr4 accept")
		defer func() {
			if err := m.Rebuild(ctx, sheds); err != nil {
				t.Fatalf("reapply: %v", err)
			}
		}()
		held = NewManager(cfg, runner, Open)
		res, err = held.Hold(ctx, sheds, "a test hold")
		if err != nil || !res.TablesKept || len(res.Unverified) != 1 || res.Unverified[0] != "shed-tap-2" {
			t.Errorf("hold over a table with an open chain changed = %+v, %v; want kept with shed-tap-2 unverified", res, err)
		}
	})
	tp.t = t
}
