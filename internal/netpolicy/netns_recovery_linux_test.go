//go:build linux && netns

// What the open sheds' address binding leaves behind once it is back in
// force, and IPv4 from this server's sheds' addresses arriving on another
// interface than the bridge, with the real nft in network namespaces (see
// netns_linux_test.go).

package netpolicy

import (
	"bufio"
	"context"
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"os/exec"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"testing"
	"time"
)

const (
	sniffEnv  = "SHED_NETNS_SNIFF"  // "dstip|dport"
	repairEnv = "SHED_NETNS_REPAIR" // the sheds, as JSON
)

// helperSniff counts the IPv4 UDP frames to SHED_NETNS_SNIFF's dstip:dport
// that reach eth0 whatever their destination MAC (AF_PACKET: what a guest
// sees on its NIC, which its IP layer would drop when the address is not
// its own). It prints "ready" once listening, counts until its standard
// input closes (so the window ends only when the parent says, after its
// send), then prints the count. A receive error other than the timeout it
// polls with fails it.
func helperSniff() int {
	f := strings.Split(os.Getenv(sniffEnv), "|")
	if len(f) != 2 {
		fmt.Fprintf(os.Stderr, "sniff: bad spec %q\n", os.Getenv(sniffEnv))
		return 1
	}
	dst := net.ParseIP(f[0]).To4()
	port, perr := strconv.Atoi(f[1])
	if dst == nil || perr != nil {
		fmt.Fprintf(os.Stderr, "sniff: bad spec %q\n", os.Getenv(sniffEnv))
		return 1
	}
	ifi, err := net.InterfaceByName("eth0")
	if err != nil {
		fmt.Fprintf(os.Stderr, "sniff: %v\n", err)
		return 1
	}
	fd, err := syscall.Socket(syscall.AF_PACKET, syscall.SOCK_RAW, int(htons(syscall.ETH_P_ALL)))
	if err != nil {
		fmt.Fprintf(os.Stderr, "sniff: socket: %v\n", err)
		return 1
	}
	defer syscall.Close(fd)
	if err := syscall.Bind(fd, &syscall.SockaddrLinklayer{Protocol: htons(syscall.ETH_P_ALL), Ifindex: ifi.Index}); err != nil {
		fmt.Fprintf(os.Stderr, "sniff: bind: %v\n", err)
		return 1
	}
	tv := syscall.NsecToTimeval((50 * time.Millisecond).Nanoseconds())
	if err := syscall.SetsockoptTimeval(fd, syscall.SOL_SOCKET, syscall.SO_RCVTIMEO, &tv); err != nil {
		fmt.Fprintf(os.Stderr, "sniff: receive timeout: %v\n", err)
		return 1
	}
	stop := make(chan struct{})
	go func() {
		_, _ = io.Copy(io.Discard, os.Stdin)
		close(stop)
	}()
	fmt.Println("ready")
	n := 0
	buf := make([]byte, 2048)
	for {
		select {
		case <-stop:
			fmt.Println(n)
			return 0
		default:
		}
		got, from, err := syscall.Recvfrom(fd, buf, 0)
		if err != nil {
			if errors.Is(err, syscall.EAGAIN) || errors.Is(err, syscall.EWOULDBLOCK) || errors.Is(err, syscall.EINTR) {
				continue
			}
			fmt.Fprintf(os.Stderr, "sniff: receive: %v\n", err)
			return 1
		}
		if ll, ok := from.(*syscall.SockaddrLinklayer); ok && ll.Pkttype == syscall.PACKET_OUTGOING {
			continue
		}
		b := buf[:got]
		if len(b) < 14+20+8 || binary.BigEndian.Uint16(b[12:]) != 0x0800 || b[14+9] != syscall.IPPROTO_UDP {
			continue
		}
		ihl := int(b[14]&0x0f) * 4
		if len(b) < 14+ihl+4 || !net.IP(b[14+16:14+20]).Equal(dst) || int(binary.BigEndian.Uint16(b[14+ihl+2:])) != port {
			continue
		}
		n++
	}
}

// helperRepair runs RepairForwarding on shed-br0 for SHED_NETNS_REPAIR's
// sheds and prints what it deleted, one per line.
func helperRepair() int {
	var sheds []Shed
	if err := json.Unmarshal([]byte(os.Getenv(repairEnv)), &sheds); err != nil {
		fmt.Fprintf(os.Stderr, "repair: %v\n", err)
		return 1
	}
	fixed, err := RepairForwarding("shed-br0", sheds)
	for _, f := range fixed {
		fmt.Println(f)
	}
	if err != nil {
		fmt.Fprintf(os.Stderr, "repair: %v\n", err)
		return 1
	}
	return 0
}

// sniffer is a running helperSniff.
type sniffer struct {
	cmd   *exec.Cmd
	out   *bufio.Reader
	stdin io.WriteCloser
	wait  func() error // the one Wait, whoever calls it first
}

// sniff starts counting in ns the UDP frames to dst:port; count ends the
// window. A test that fails before count kills and reaps it.
func (tp *topo) sniff(ns, dst string, port int) *sniffer {
	tp.t.Helper()
	cmd := exec.Command("ip", "netns", "exec", tp.ns(ns), tp.exe, "-test.run=^$")
	cmd.Env = append(os.Environ(), helperEnv+"=sniff", fmt.Sprintf("%s=%s|%d", sniffEnv, dst, port))
	cmd.Stderr = os.Stderr
	stdin, err := cmd.StdinPipe()
	if err != nil {
		tp.t.Fatal(err)
	}
	stdout, err := cmd.StdoutPipe()
	if err != nil {
		tp.t.Fatal(err)
	}
	if err := cmd.Start(); err != nil {
		tp.t.Fatal(err)
	}
	s := &sniffer{cmd: cmd, out: bufio.NewReader(stdout), stdin: stdin, wait: sync.OnceValue(cmd.Wait)}
	tp.t.Cleanup(func() {
		_ = stdin.Close()
		_ = cmd.Process.Kill()
		_ = s.wait()
	})
	if line, err := s.out.ReadString('\n'); err != nil || strings.TrimSpace(line) != "ready" {
		tp.t.Fatalf("sniffer in %s: %q, %v", ns, line, err)
	}
	return s
}

// count ends the sniffer's window grace after the caller's send returned
// (so the window covers the send and what is still in flight after it),
// and returns its count.
func (s *sniffer) count(t *testing.T, grace time.Duration) int {
	t.Helper()
	time.Sleep(grace)
	_ = s.stdin.Close()
	line, err := s.out.ReadString('\n')
	werr := s.wait()
	n, cerr := strconv.Atoi(strings.TrimSpace(line))
	if err != nil || cerr != nil || werr != nil {
		t.Fatalf("sniffer printed %q (%v), exited %v", line, err, werr)
	}
	return n
}

// repair runs RepairForwarding in the host namespace and returns what it
// deleted.
func (tp *topo) repair(sheds []Shed) []string {
	tp.t.Helper()
	js, _ := json.Marshal(sheds)
	cmd := exec.Command("ip", "netns", "exec", tp.ns("host"), tp.exe, "-test.run=^$")
	cmd.Env = append(os.Environ(), helperEnv+"=repair", repairEnv+"="+string(js))
	out, err := cmd.CombinedOutput()
	if err != nil {
		tp.t.Fatalf("repair: %v: %s", err, out)
	}
	return strings.Fields(strings.TrimSpace(string(out)))
}

// TestNetnsOpenRecoveryLeavesNoPoison (ruling 4): g1 and g2 are this
// server's open sheds. While the tables are gone (deleted until the watch
// puts them back) g2 points the host's neighbour entry for g1's address at
// its own MAC (an ARP claiming it), or the bridge's forwarding entry for
// g1's MAC at its own port (a frame from it). The tables are applied again:
//
//   - with the destination binding (to_open), what the host sends g1 never
//     reaches g2's port; the control: without to_open's rules it does;
//   - RepairForwarding deletes the stale entry, and the host's traffic to g1
//     then reaches g1 (and still not g2); the control: before the repair it
//     does not reach g1.
func TestNetnsOpenRecoveryLeavesNoPoison(t *testing.T) {
	tp := buildTopo(t)
	tp.listen("g1", fmt.Sprintf("udp4|0.0.0.0:%d", probePort))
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
	table := m.TableName()
	bcast := "ff:ff:ff:ff:ff:ff"
	g1Count := func() int { return tp.udpCount("g1", fmt.Sprintf("127.0.0.1:%d", probePort)) }
	// toG1 sends three datagrams from the host to g1 and reports how many
	// reached g1's listener and how many g2's NIC saw.
	toG1 := func() (atG1, atG2 int) {
		tp.t.Helper()
		before := g1Count()
		s := tp.sniff("g2", g1IP, probePort)
		tp.send("host", fmt.Sprintf("%s:%d", g1IP, probePort))
		atG2 = s.count(tp.t, 300*time.Millisecond)
		return g1Count() - before, atG2
	}
	// Control with the binding in force: the host's traffic reaches g1.
	if a1, a2 := toG1(); a1 != 3 || a2 != 0 {
		t.Fatalf("control, bound: %d at g1, %d at g2; want 3 and 0", a1, a2)
	}
	unbind := func() {
		tp.t.Helper()
		tp.run("ip", "netns", "exec", tp.ns("host"), "nft", "delete", "table", "bridge", table)
		tp.run("ip", "netns", "exec", tp.ns("host"), "nft", "delete", "table", "inet", table)
	}
	putBack := func() {
		tp.t.Helper()
		if repaired, err := m.Check(ctx, FastCheckLimit); err != nil || repaired == "" {
			tp.t.Fatalf("check = %q, %v; want the tables put back", repaired, err)
		}
	}
	poisonNeigh := func() {
		tp.t.Helper()
		tp.ipn("host", "neigh", "flush", "dev", "shed-br0")
		tp.sendFrame("g2", ethFrame(bcast, g2MAC, 0, 0x0806, arpRequest(g2MAC, g1IP, gw)), 1)
		time.Sleep(200 * time.Millisecond)
		if got := tp.neighMAC(g1IP); !strings.Contains(got, g2MAC) {
			tp.t.Fatalf("setup: the host's neighbour entry for %s is %q after g2's ARP with the tables gone, want g2's MAC", g1IP, got)
		}
	}
	poisonFDB := func() {
		tp.t.Helper()
		// The host knows g1's MAC (so it sends without asking, and g1's
		// answer does not move the entry back).
		tp.expect("host", at(g1IP), "", true)
		tp.sendFrame("g2", ethFrame(bcast, g1MAC, 0, 0x88b5, []byte("move-the-mac")), 1)
		time.Sleep(200 * time.Millisecond)
		if got := tp.fdbPort(g1MAC); got != "shed-tap-1" {
			tp.t.Fatalf("setup: the bridge has %s on %q after g2's frame with the tables gone, want shed-tap-1", g1MAC, got)
		}
	}
	for _, p := range []struct {
		name   string
		poison func()
		want   string // what the repair deletes
	}{
		{"neighbour entry", poisonNeigh, "neighbour"},
		{"forwarding entry", poisonFDB, "forwarding"},
	} {
		t.Run(p.name+": control, without to_open, g2 gets g1's traffic", func(t *testing.T) {
			tp.t = t
			unbind()
			p.poison()
			putBack()
			tp.deleteRule("bridge", table, "to_open", "@open_addr4")
			tp.deleteRule("bridge", table, "to_open", "@open_port_mac")
			if a1, a2 := toG1(); a2 == 0 {
				t.Errorf("without to_open: %d at g1, %d at g2; want g2 to see it (to_open is what stops it)", a1, a2)
			}
			if err := m.Rebuild(ctx, sheds); err != nil {
				t.Fatal(err)
			}
			tp.repair(sheds)
			tp.ipn("host", "neigh", "flush", "dev", "shed-br0")
		})
		t.Run(p.name+": with to_open, g2 gets none; repaired, g1 gets it", func(t *testing.T) {
			tp.t = t
			unbind()
			p.poison()
			putBack()
			// Control for the repair: before it, g1 does not get it.
			if a1, a2 := toG1(); a1 != 0 || a2 != 0 {
				t.Errorf("poisoned, before the repair: %d at g1, %d at g2; want 0 and 0", a1, a2)
			}
			fixed := strings.Join(tp.repair(sheds), " ")
			if !strings.Contains(fixed, p.want) {
				t.Errorf("the repair deleted %q, want a %s entry", fixed, p.want)
			}
			if a1, a2 := toG1(); a1 != 3 || a2 != 0 {
				t.Errorf("after the repair: %d at g1, %d at g2; want 3 and 0", a1, a2)
			}
			if got := tp.neighMAC(g1IP); !strings.Contains(got, g1MAC) {
				t.Errorf("the host's neighbour entry for %s after the repair is %q, want g1's MAC", g1IP, got)
			}
		})
	}
	tp.t = t
}

// TestNetnsForeignPortSources (ruling 5): an interface that is not this
// server's bridge (another server's bridge or TAP, here a veth to the
// namespace oth) sends, with the host's reverse-path filter off, IPv4 from
// an open shed's address (g1) and from a guarded one's (g3), to the host
// and through it to the internet. The inet table drops it all, on input and
// forward. The controls: with no rules, and with the rules but without the
// foreign-source drops, every datagram arrives.
func TestNetnsForeignPortSources(t *testing.T) {
	tp := buildTopo(t)
	tp.run("ip", "netns", "add", tp.ns("oth"))
	othNS := tp.ns("oth")
	t.Cleanup(func() { _ = exec.Command("ip", "netns", "del", othNS).Run() })
	tp.ipn("oth", "link", "set", "lo", "up")
	tp.ipn("host", "link", "add", "oth-port", "type", "veth", "peer", "name", "eth0", "netns", othNS)
	tp.ipn("host", "addr", "add", "10.99.0.1/24", "dev", "oth-port")
	tp.ipn("host", "link", "set", "oth-port", "up")
	tp.ipn("oth", "link", "set", "eth0", "address", "02:fc:00:00:09:02")
	tp.ipn("oth", "addr", "add", "10.99.0.2/24", "dev", "eth0")
	tp.ipn("oth", "link", "set", "eth0", "up")
	tp.listen("host", fmt.Sprintf("udp4|0.0.0.0:%d", probePort))
	tp.listen("wan", fmt.Sprintf("udp4|0.0.0.0:%d", probePort))
	tp.setRPFilter("0", "oth-port")
	portMAC := tp.output("host", "cat", "/sys/class/net/oth-port/address")
	count := func(ns string) int { return tp.udpCount(ns, fmt.Sprintf("127.0.0.1:%d", probePort)) }
	const copies = 3
	type probe struct{ what, src, dst, sink string }
	probes := []probe{
		{"open g1 to the host (input)", g1IP, gw, "host"},
		{"guarded g3 to the host (input)", g3IP, gw, "host"},
		{"open g1 to the internet (forward)", g1IP, wanIP, "wan"},
		{"guarded g3 to the internet (forward)", g3IP, wanIP, "wan"},
	}
	deliver := func(p probe) int {
		tp.t.Helper()
		before := count(p.sink)
		tp.sendFrame("oth", ethFrame(portMAC, "02:fc:00:00:09:02", 0, 0x0800, ipv4UDP(p.src, p.dst, probePort)), copies)
		time.Sleep(300 * time.Millisecond)
		return count(p.sink) - before
	}
	for _, p := range probes {
		if n := deliver(p); n != copies {
			t.Errorf("control, no rules: %s: %d of %d arrived", p.what, n, copies)
		}
	}
	if t.Failed() {
		t.Fatal("the controls did not behave as expected")
	}
	runner := nsTableRunner(t, tp)
	cfg := Config{ServerName: "shedtest", Bridge: "shed-br0", Gateway: gw}
	sheds := []Shed{
		{Name: "g1", TAP: "shed-tap-0", MAC: g1MAC, IP: g1IP, Profile: Open},
		{Name: "g3", TAP: "shed-tap-2", MAC: g3MAC, IP: g3IP, Profile: Isolated},
	}
	ctx := context.Background()
	m := NewManager(cfg, runner, Open)
	if err := m.Rebuild(ctx, sheds); err != nil {
		t.Fatalf("apply: %v", err)
	}
	table := m.TableName()
	t.Run("dropped on input and forward", func(t *testing.T) {
		tp.t = t
		for _, p := range probes {
			if n := deliver(p); n != 0 {
				t.Errorf("%s: %d arrived", p.what, n)
			}
		}
		// The shed's own traffic over the bridge is as before.
		tp.expect("g1", hostPort(7001), "", true)
		tp.expect("g1", at(wanIP), "", true)
	})
	t.Run("control: without the foreign-source drops, they arrive", func(t *testing.T) {
		tp.t = t
		for _, chain := range []string{"input", "forward"} {
			tp.deleteRule("inet", table, chain, "ip saddr @open4 drop")
			tp.deleteRule("inet", table, chain, "ip saddr @guarded4 drop")
		}
		defer func() {
			if err := m.Rebuild(ctx, sheds); err != nil {
				t.Fatalf("reapply: %v", err)
			}
		}()
		for _, p := range probes {
			if n := deliver(p); n != copies {
				t.Errorf("%s with no foreign-source drop: %d of %d arrived; want all (the drop is what stops them)", p.what, n, copies)
			}
		}
	})
	tp.t = t
}
