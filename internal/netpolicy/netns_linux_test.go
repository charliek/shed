//go:build linux && netns

// The network-namespace test applies the real rule set with the real nft and
// probes it with real TCP. It needs root, nft and ip, and runs ENTIRELY inside
// network namespaces it creates and deletes: every link is created with
// `ip -n <ns>` (veth peers placed with `netns <ns>`) and nft only ever runs
// through a Runner that prefixes `ip netns exec <host ns>` (asserted on every
// call). The only root-namespace actions are `ip netns add` and `ip netns del`.
//
// Run it with `make test-netns-remote` (on the FC host), or by hand:
//
//	go test -c -tags netns -o netpolicy-netns.test ./internal/netpolicy
//	sudo ./netpolicy-netns.test -test.v
package netpolicy

import (
	"bufio"
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"testing"
	"time"
)

const (
	helperEnv  = "SHED_NETNS_HELPER"
	listenEnv  = "SHED_NETNS_LISTEN"
	dialEnv    = "SHED_NETNS_DIAL"
	dialSrcEnv = "SHED_NETNS_SRC"
	dialNetEnv = "SHED_NETNS_NET" // "udp" for a UDP probe; TCP otherwise
	queriesEnv = "SHED_NETNS_QUERIES"
	rawEnv     = "SHED_NETNS_RAW" // "dstmac|srcip|dstip|dport|copies" for a raw frame

	// noReply is the dial helper's exit status when the probe ran and got
	// no answer (blocked). Any other failure (ip netns exec failing, the
	// helper crashing) is an error of the test, never "blocked".
	noReply = 7
)

// TestMain doubles as the probe helper: re-executed inside a namespace with
// SHED_NETNS_HELPER set, the binary listens or dials instead of testing, so
// nothing depends on nc or ping being installed.
func TestMain(m *testing.M) {
	switch os.Getenv(helperEnv) {
	case "listen":
		helperListen()
		return
	case "dial":
		os.Exit(helperDial())
	case "hold":
		os.Exit(helperHold())
	case "dns":
		os.Exit(helperDNS())
	case "count":
		os.Exit(helperCount())
	case "raw":
		os.Exit(helperRaw())
	case "frame":
		os.Exit(helperFrame())
	case "sniff":
		os.Exit(helperSniff())
	case "repair":
		os.Exit(helperRepair())
	case "await":
		os.Exit(helperAwait())
	case "send":
		os.Exit(helperSend())
	case "gate":
		os.Exit(helperGate())
	case "resolver":
		os.Exit(helperResolver())
	case "talk":
		os.Exit(helperTalk())
	case "dnsq":
		os.Exit(helperDNSQuery())
	case "upstream":
		os.Exit(helperUpstream())
	case "guest":
		os.Exit(helperGuest())
	case "guesthold":
		os.Exit(helperGuestHold())
	}
	os.Exit(m.Run())
}

// countQuery is the datagram a UDP listener answers with the number of
// other datagrams it has received.
const countQuery = "count?"

// helperListen listens on every address in SHED_NETNS_LISTEN ("tcp4|addr",
// "tcp6|addr", "echo4|addr", "udp4|addr", "udp6|addr", "late4|addr|file",
// "banner4|addr", "reply4|addr" or "http4|addr", comma-separated), prints
// "ready", and until killed accepts (and closes) TCP connections, echoes
// what an echo4 connection sends, answers every UDP datagram with itself
// (countQuery with the number of other datagrams it has received), answers
// a late4 connection's first request only once the file exists, sends
// "banner <port>" on a banner4 connection at once, "reached <port>" on a
// reply4 connection once it has sent anything, and an HTTP 200 on an http4
// connection once a request's headers came.
func helperListen() {
	for _, spec := range strings.Split(os.Getenv(listenEnv), ",") {
		network, addr, _ := strings.Cut(spec, "|")
		switch network {
		case "banner4", "reply4", "http4":
			listenData(network, addr)
			continue
		case "late4":
			addr, trigger, _ := strings.Cut(addr, "|")
			ln, err := net.Listen("tcp4", addr)
			if err != nil {
				fmt.Printf("listen %s %s: %v\n", network, addr, err)
				os.Exit(2)
			}
			go func() {
				for {
					c, err := ln.Accept()
					if err != nil {
						return
					}
					go func() {
						defer c.Close()
						buf := make([]byte, 512)
						if _, err := c.Read(buf); err != nil {
							return
						}
						for deadline := time.Now().Add(20 * time.Second); time.Now().Before(deadline); time.Sleep(20 * time.Millisecond) {
							if _, err := os.Stat(trigger); err == nil {
								break
							}
						}
						_, _ = c.Write([]byte("late-reply"))
						time.Sleep(5 * time.Second) // keep it open while the guest waits
					}()
				}
			}()
			continue
		case "udp4", "udp6":
			pc, err := net.ListenPacket(network, addr)
			if err != nil {
				fmt.Printf("listen %s %s: %v\n", network, addr, err)
				os.Exit(2)
			}
			go func() {
				buf := make([]byte, 512)
				received := 0
				for {
					n, from, err := pc.ReadFrom(buf)
					if err != nil {
						return
					}
					if string(buf[:n]) == countQuery {
						_, _ = pc.WriteTo([]byte(strconv.Itoa(received)), from)
						continue
					}
					received++
					_, _ = pc.WriteTo(buf[:n], from)
				}
			}()
			continue
		case "echo4":
			ln, err := net.Listen("tcp4", addr)
			if err != nil {
				fmt.Printf("listen %s %s: %v\n", network, addr, err)
				os.Exit(2)
			}
			go func() {
				for {
					c, err := ln.Accept()
					if err != nil {
						return
					}
					go func() {
						defer c.Close()
						buf := make([]byte, 512)
						for {
							n, err := c.Read(buf)
							if err != nil {
								return
							}
							if _, err := c.Write(buf[:n]); err != nil {
								return
							}
						}
					}()
				}
			}()
			continue
		}
		ln, err := net.Listen(network, addr)
		if err != nil {
			fmt.Printf("listen %s %s: %v\n", network, addr, err)
			os.Exit(2)
		}
		go func() {
			for {
				c, err := ln.Accept()
				if err != nil {
					return
				}
				_ = c.Close()
			}
		}()
	}
	fmt.Println("ready")
	select {}
}

// helperDial dials SHED_NETNS_DIAL (from SHED_NETNS_SRC when set) and exits 0
// when the TCP handshake completes, noReply otherwise. With SHED_NETNS_NET=udp
// it sends one datagram and exits 0 when the answer comes back, noReply when
// it does not.
func helperDial() int {
	d := net.Dialer{Timeout: 1500 * time.Millisecond}
	src := os.Getenv(dialSrcEnv)
	if os.Getenv(dialNetEnv) == "udp" {
		if src != "" {
			d.LocalAddr = &net.UDPAddr{IP: net.ParseIP(src)}
		}
		c, err := d.Dial("udp4", os.Getenv(dialEnv))
		if err != nil {
			return dialFailure(err)
		}
		defer c.Close()
		_ = c.SetDeadline(time.Now().Add(1500 * time.Millisecond))
		if _, err := c.Write([]byte("probe")); err != nil {
			return dialFailure(err)
		}
		buf := make([]byte, 16)
		n, err := c.Read(buf)
		if err != nil {
			return dialFailure(err)
		}
		if string(buf[:n]) != "probe" {
			fmt.Fprintf(os.Stderr, "probe answered %q, not its own datagram\n", buf[:n])
			return 1
		}
		return 0
	}
	if src != "" {
		d.LocalAddr = &net.TCPAddr{IP: net.ParseIP(src)}
	}
	c, err := d.Dial("tcp", os.Getenv(dialEnv))
	if err != nil {
		return dialFailure(err)
	}
	_ = c.Close()
	return 0
}

// dialFailure is the exit status for a probe step that failed: noReply for
// what blocked traffic looks like (no answer in time, a refusal, an
// unreachable host or network, a reset), 1 (with the reason on standard
// error) for anything else, such as a socket that could not be made or a
// source address the namespace does not have: such a probe proves nothing.
func dialFailure(err error) int {
	var ne net.Error
	if errors.As(err, &ne) && ne.Timeout() {
		return noReply
	}
	for _, errno := range []syscall.Errno{syscall.ECONNREFUSED, syscall.EHOSTUNREACH, syscall.ENETUNREACH, syscall.ECONNRESET} {
		if errors.Is(err, errno) {
			return noReply
		}
	}
	fmt.Fprintf(os.Stderr, "probe not made: %v\n", err)
	return 1
}

// dnsQuery is a DNS query for record type qtype of "a-none", as a resolver
// sends it (recursion desired).
func dnsQuery(qtype byte) []byte {
	return []byte{
		0x12, 0x34, 0x01, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
		6, 'a', '-', 'n', 'o', 'n', 'e', 0,
		0x00, qtype, 0x00, 0x01,
	}
}

// helperDNS makes SHED_NETNS_QUERIES (default 1) lookups of SHED_NETNS_DIAL
// one after another. Each sends an A and an AAAA query at once, each from
// its own connected UDP socket (glibc sends both together and reads the
// errors a connected socket reports), and prints one line per query:
// "answered", "timeout" (no answer in 3 s) or "refused <error>" (an ICMP
// error the kernel reported on the socket), then the microseconds it took.
func helperDNS() int {
	n, _ := strconv.Atoi(os.Getenv(queriesEnv))
	if n < 1 {
		n = 1
	}
	for i := 0; i < n; i++ {
		start := time.Now()
		var conns []net.Conn
		for _, qtype := range []byte{1, 28} { // A, AAAA
			c, err := net.Dial("udp4", os.Getenv(dialEnv))
			if err != nil {
				fmt.Fprintf(os.Stderr, "probe not made: %v\n", err)
				return 1
			}
			conns = append(conns, c)
			_ = c.SetDeadline(start.Add(3 * time.Second))
			if _, err := c.Write(dnsQuery(qtype)); err != nil {
				fmt.Fprintf(os.Stderr, "probe not made: %v\n", err)
				return 1
			}
		}
		for _, c := range conns {
			buf := make([]byte, 512)
			_, err := c.Read(buf)
			result := "answered"
			var ne net.Error
			switch {
			case err == nil:
			case errors.As(err, &ne) && ne.Timeout():
				result = "timeout"
			case errors.Is(err, syscall.ECONNREFUSED), errors.Is(err, syscall.EHOSTUNREACH), errors.Is(err, syscall.ENETUNREACH):
				result = "refused " + err.Error()
			default:
				fmt.Fprintf(os.Stderr, "probe not made: %v\n", err)
				return 1
			}
			fmt.Printf("%s %d\n", result, time.Since(start).Microseconds())
		}
		for _, c := range conns {
			_ = c.Close()
		}
	}
	return 0
}

// helperCount asks the UDP listener at SHED_NETNS_DIAL how many datagrams
// it has received and prints the number.
func helperCount() int {
	c, err := net.Dial("udp", os.Getenv(dialEnv))
	if err != nil {
		fmt.Fprintf(os.Stderr, "count: %v\n", err)
		return 1
	}
	defer c.Close()
	_ = c.SetDeadline(time.Now().Add(2 * time.Second))
	if _, err := c.Write([]byte(countQuery)); err != nil {
		fmt.Fprintf(os.Stderr, "count: %v\n", err)
		return 1
	}
	buf := make([]byte, 32)
	n, err := c.Read(buf)
	if err != nil {
		fmt.Fprintf(os.Stderr, "count: %v\n", err)
		return 1
	}
	fmt.Println(string(buf[:n]))
	return 0
}

// helperRaw sends SHED_NETNS_RAW's frame ("dstmac|srcip|dstip|dport|copies")
// that many times out of eth0, from its own MAC: an Ethernet frame to dstmac
// carrying an IPv4 UDP datagram from srcip to dstip:dport. It goes through
// an AF_PACKET socket, so no route or neighbour entry is involved: the frame
// is exactly what a guest with raw access to its NIC can send.
func helperRaw() int {
	f := strings.Split(os.Getenv(rawEnv), "|")
	if len(f) != 5 {
		fmt.Fprintf(os.Stderr, "raw: bad spec %q\n", os.Getenv(rawEnv))
		return 1
	}
	dst, err := net.ParseMAC(f[0])
	src, dstIP := net.ParseIP(f[1]).To4(), net.ParseIP(f[2]).To4()
	port, perr := strconv.Atoi(f[3])
	copies, cerr := strconv.Atoi(f[4])
	if err != nil || src == nil || dstIP == nil || perr != nil || cerr != nil {
		fmt.Fprintf(os.Stderr, "raw: bad spec %q\n", os.Getenv(rawEnv))
		return 1
	}
	ifi, err := net.InterfaceByName("eth0")
	if err != nil {
		fmt.Fprintf(os.Stderr, "raw: %v\n", err)
		return 1
	}
	payload := []byte("raw-probe")
	udp := make([]byte, 8+len(payload))
	binary.BigEndian.PutUint16(udp[0:], 40000)
	binary.BigEndian.PutUint16(udp[2:], uint16(port))
	binary.BigEndian.PutUint16(udp[4:], uint16(len(udp)))
	copy(udp[8:], payload) // checksum 0: none, which IPv4 allows
	ip := make([]byte, 20)
	ip[0], ip[8], ip[9] = 0x45, 64, syscall.IPPROTO_UDP
	binary.BigEndian.PutUint16(ip[2:], uint16(20+len(udp)))
	binary.BigEndian.PutUint16(ip[6:], 0x4000) // don't fragment
	copy(ip[12:], src)
	copy(ip[16:], dstIP)
	var sum uint32
	for i := 0; i < 20; i += 2 {
		sum += uint32(binary.BigEndian.Uint16(ip[i:]))
	}
	for sum > 0xffff {
		sum = sum&0xffff + sum>>16
	}
	binary.BigEndian.PutUint16(ip[10:], ^uint16(sum))
	frame := append(append(append(append([]byte{}, dst...), ifi.HardwareAddr...), 0x08, 0x00), append(ip, udp...)...)

	fd, err := syscall.Socket(syscall.AF_PACKET, syscall.SOCK_RAW, int(htons(syscall.ETH_P_ALL)))
	if err != nil {
		fmt.Fprintf(os.Stderr, "raw: socket: %v\n", err)
		return 1
	}
	defer syscall.Close(fd)
	to := &syscall.SockaddrLinklayer{Protocol: htons(syscall.ETH_P_IP), Ifindex: ifi.Index, Halen: 6}
	copy(to.Addr[:], dst)
	for i := 0; i < copies; i++ {
		if err := syscall.Sendto(fd, frame, 0, to); err != nil {
			fmt.Fprintf(os.Stderr, "raw: send: %v\n", err)
			return 1
		}
	}
	return 0
}

func htons(v uint16) uint16 { return v<<8 | v>>8 }

// helperSend sends three UDP datagrams to SHED_NETNS_DIAL (a broadcast
// address, which Go's UDP sockets may send to, or an IPv6 address with its
// zone) and exits 0 once they are sent, or once the host's own output rules
// refused one (EPERM: the datagram never left); nothing is awaited.
func helperSend() int {
	c, err := net.Dial("udp", os.Getenv(dialEnv))
	if err != nil {
		fmt.Fprintf(os.Stderr, "send: %v\n", err)
		return 1
	}
	defer c.Close()
	for i := 0; i < 3; i++ {
		if _, err := c.Write([]byte("host-probe")); err != nil {
			if errors.Is(err, syscall.EPERM) {
				return 0
			}
			fmt.Fprintf(os.Stderr, "send: %v\n", err)
			return 1
		}
	}
	return 0
}

// helperAwait dials SHED_NETNS_DIAL, sends a request and prints "sent" (or
// "refused" and exits 1); then, on a line from stdin, waits up to two
// seconds for any reply byte and prints "reply <bytes>" or "noreply
// <reason>".
func helperAwait() int {
	c, err := net.DialTimeout("tcp", os.Getenv(dialEnv), 1500*time.Millisecond)
	if err != nil {
		fmt.Println("refused")
		return 1
	}
	defer c.Close()
	if _, err := c.Write([]byte("request\n")); err != nil {
		fmt.Println("refused")
		return 1
	}
	fmt.Println("sent")
	in := bufio.NewScanner(os.Stdin)
	if !in.Scan() {
		return 1
	}
	_ = c.SetReadDeadline(time.Now().Add(2 * time.Second))
	buf := make([]byte, 64)
	n, err := c.Read(buf)
	if n > 0 {
		fmt.Printf("reply %q\n", buf[:n])
		return 0
	}
	fmt.Printf("noreply %v\n", err)
	return 0
}

// helperHold dials SHED_NETNS_DIAL (an echo listener; from SHED_NETNS_SRC
// when set) and keeps the connection: it prints "connected" (or exits 1),
// then on each line read from stdin sends a byte and prints "alive" when the
// echo comes back within 1.5 s and "dead <why>" when it does not ("dead
// reset": refused at once; "dead timeout": nothing came back).
func helperHold() int {
	d := net.Dialer{Timeout: 1500 * time.Millisecond}
	if src := os.Getenv(dialSrcEnv); src != "" {
		d.LocalAddr = &net.TCPAddr{IP: net.ParseIP(src)}
	}
	c, err := d.Dial("tcp", os.Getenv(dialEnv))
	if err != nil {
		fmt.Println("refused")
		return 1
	}
	defer c.Close()
	fmt.Println("connected")
	in := bufio.NewScanner(os.Stdin)
	buf := make([]byte, 1)
	for in.Scan() {
		_ = c.SetDeadline(time.Now().Add(1500 * time.Millisecond))
		if _, err := c.Write([]byte("x")); err != nil {
			fmt.Println("dead " + whyClosed(err))
			continue
		}
		if _, err := c.Read(buf); err != nil {
			fmt.Println("dead " + whyClosed(err))
			continue
		}
		fmt.Println("alive")
	}
	return 0
}

// topo is the namespaces of one run.
type topo struct {
	t      *testing.T
	prefix string
	exe    string
}

func (tp *topo) ns(name string) string { return tp.prefix + name }

// run runs a command and fails the test on error.
func (tp *topo) run(args ...string) {
	tp.t.Helper()
	out, err := exec.Command(args[0], args[1:]...).CombinedOutput()
	if err != nil {
		tp.t.Fatalf("%s: %v\n%s", strings.Join(args, " "), err, out)
	}
}

// ipn runs `ip -n <ns> ...`.
func (tp *topo) ipn(ns string, args ...string) {
	tp.t.Helper()
	tp.run(append([]string{"ip", "-n", tp.ns(ns)}, args...)...)
}

// listen starts a listener helper in ns and waits for it.
func (tp *topo) listen(ns string, specs ...string) {
	tp.t.Helper()
	cmd := exec.Command("ip", "netns", "exec", tp.ns(ns), tp.exe, "-test.run=^$")
	cmd.Env = append(os.Environ(), helperEnv+"=listen", listenEnv+"="+strings.Join(specs, ","))
	stdout, err := cmd.StdoutPipe()
	if err != nil {
		tp.t.Fatal(err)
	}
	cmd.Stderr = os.Stderr
	if err := cmd.Start(); err != nil {
		tp.t.Fatal(err)
	}
	tp.t.Cleanup(func() {
		_ = cmd.Process.Kill()
		_ = cmd.Wait()
	})
	line, err := bufio.NewReader(stdout).ReadString('\n')
	if err != nil || strings.TrimSpace(line) != "ready" {
		tp.t.Fatalf("listener in %s: %q %v", ns, line, err)
	}
}

// canDial reports whether a TCP connection from ns (optionally from src)
// to addr completes.
func (tp *topo) canDial(ns, addr, src string) bool {
	tp.t.Helper()
	cmd := exec.Command("ip", "netns", "exec", tp.ns(ns), tp.exe, "-test.run=^$")
	cmd.Env = append(os.Environ(), helperEnv+"=dial", dialEnv+"="+addr, dialSrcEnv+"="+src)
	return tp.probeResult(cmd, "dial helper in "+ns)
}

// probeResult runs a dial helper: true when it got its answer, false when it
// reported no reply; anything else fails the test (a probe that never ran
// proves nothing either way).
func (tp *topo) probeResult(cmd *exec.Cmd, what string) bool {
	tp.t.Helper()
	var stderr strings.Builder
	cmd.Stderr = &stderr
	err := cmd.Run()
	if err == nil {
		return true
	}
	var exit *exec.ExitError
	if errors.As(err, &exit) && exit.ExitCode() == noReply {
		return false
	}
	tp.t.Fatalf("%s: %v: %s", what, err, strings.TrimSpace(stderr.String()))
	return false
}

// canDialUDP reports whether a UDP datagram from ns to addr is answered.
func (tp *topo) canDialUDP(ns, addr string) bool {
	tp.t.Helper()
	cmd := exec.Command("ip", "netns", "exec", tp.ns(ns), tp.exe, "-test.run=^$")
	cmd.Env = append(os.Environ(), helperEnv+"=dial", dialEnv+"="+addr, dialNetEnv+"=udp")
	return tp.probeResult(cmd, "UDP dial helper in "+ns)
}

// dnsResult is one query of a DNS helper: what came back and how long it
// took.
type dnsResult struct {
	result string // "answered", "timeout" or "refused <error>"
	took   time.Duration
}

// dnsQueries makes n lookups from ns to addr, one after another, and
// returns the result of each of their 2n queries (helperDNS).
func (tp *topo) dnsQueries(ns, addr string, n int) []dnsResult {
	tp.t.Helper()
	cmd := exec.Command("ip", "netns", "exec", tp.ns(ns), tp.exe, "-test.run=^$")
	cmd.Env = append(os.Environ(), helperEnv+"=dns", dialEnv+"="+addr, queriesEnv+"="+strconv.Itoa(n))
	var stderr strings.Builder
	cmd.Stderr = &stderr
	out, err := cmd.Output()
	if err != nil {
		tp.t.Fatalf("DNS helper in %s: %v: %s", ns, err, strings.TrimSpace(stderr.String()))
	}
	var res []dnsResult
	for _, line := range strings.Split(strings.TrimSpace(string(out)), "\n") {
		i := strings.LastIndex(line, " ")
		if i < 0 {
			tp.t.Fatalf("DNS helper in %s printed %q", ns, line)
		}
		us, err := strconv.Atoi(line[i+1:])
		if err != nil {
			tp.t.Fatalf("DNS helper in %s printed %q", ns, line)
		}
		res = append(res, dnsResult{result: line[:i], took: time.Duration(us) * time.Microsecond})
	}
	if len(res) != 2*n {
		tp.t.Fatalf("DNS helper in %s reported %d queries, want %d", ns, len(res), 2*n)
	}
	return res
}

// udpCount is the number of datagrams the UDP listener at addr has
// received, asked from ns.
func (tp *topo) udpCount(ns, addr string) int {
	tp.t.Helper()
	cmd := exec.Command("ip", "netns", "exec", tp.ns(ns), tp.exe, "-test.run=^$")
	cmd.Env = append(os.Environ(), helperEnv+"=count", dialEnv+"="+addr)
	var stderr strings.Builder
	cmd.Stderr = &stderr
	out, err := cmd.Output()
	if err != nil {
		tp.t.Fatalf("count helper in %s: %v: %s", ns, err, strings.TrimSpace(stderr.String()))
	}
	n, err := strconv.Atoi(strings.TrimSpace(string(out)))
	if err != nil {
		tp.t.Fatalf("count helper in %s printed %q", ns, out)
	}
	return n
}

// held is one connection kept open by a hold helper.
type held struct {
	cmd   *exec.Cmd
	stdin io.WriteCloser
	out   *bufio.Reader
}

// hold opens a connection from ns (optionally from src) to an echo listener
// at addr and keeps it; nil when it does not open.
func (tp *topo) hold(ns, addr, src string) *held {
	tp.t.Helper()
	cmd := exec.Command("ip", "netns", "exec", tp.ns(ns), tp.exe, "-test.run=^$")
	cmd.Env = append(os.Environ(), helperEnv+"=hold", dialEnv+"="+addr, dialSrcEnv+"="+src)
	stdin, err := cmd.StdinPipe()
	if err != nil {
		tp.t.Fatal(err)
	}
	stdout, err := cmd.StdoutPipe()
	if err != nil {
		tp.t.Fatal(err)
	}
	cmd.Stderr = os.Stderr
	if err := cmd.Start(); err != nil {
		tp.t.Fatal(err)
	}
	h := &held{cmd: cmd, stdin: stdin, out: bufio.NewReader(stdout)}
	tp.t.Cleanup(h.close)
	line, _ := h.out.ReadString('\n')
	if strings.TrimSpace(line) != "connected" {
		h.close()
		return nil
	}
	return h
}

// alive sends a byte on the held connection and reports whether the echo
// came back.
func (h *held) alive(t *testing.T) bool {
	t.Helper()
	return h.state(t) == "alive"
}

// state sends a byte on the held connection and returns "alive", or "dead"
// and why (helperHold).
func (h *held) state(t *testing.T) string {
	t.Helper()
	if _, err := io.WriteString(h.stdin, "probe\n"); err != nil {
		t.Fatalf("hold helper: %v", err)
	}
	line, err := h.out.ReadString('\n')
	if err != nil {
		t.Fatalf("hold helper: %v", err)
	}
	return strings.TrimSpace(line)
}

// request asks the held request's helper for one more request on its
// transport (helperGuestHold's events hold: holdRequest) and returns its
// line.
func (h *held) request(t *testing.T, path string) string {
	t.Helper()
	if _, err := io.WriteString(h.stdin, "request "+path+"\n"); err != nil {
		t.Fatalf("hold helper: %v", err)
	}
	line, err := h.out.ReadString('\n')
	if err != nil {
		t.Fatalf("hold helper: %v", err)
	}
	return strings.TrimSpace(line)
}

func (h *held) close() {
	_ = h.stdin.Close()
	_ = h.cmd.Process.Kill()
	_ = h.cmd.Wait()
}

func (tp *topo) expectUDP(ns, addr string, want bool) {
	tp.t.Helper()
	if got := tp.canDialUDP(ns, addr); got != want {
		verdict := map[bool]string{true: "reachable", false: "blocked"}
		tp.t.Errorf("%s -> udp %s: got %s, want %s", ns, addr, verdict[got], verdict[want])
	}
}

// expectEventually waits, for up to within, for a TCP connection from ns to
// addr to complete. A link set up again may pass nothing for a moment: the
// kernel brings its carrier, and the bridge port, back asynchronously, and
// a probe in that moment fails without proving anything about the rules.
func (tp *topo) expectEventually(ns, addr string, within time.Duration) {
	tp.t.Helper()
	start := time.Now()
	for {
		if tp.canDial(ns, addr, "") {
			tp.t.Logf("%s -> %s reachable after %s", ns, addr, time.Since(start).Round(time.Millisecond))
			return
		}
		if time.Since(start) > within {
			tp.t.Errorf("%s -> %s: still blocked after %s, want reachable", ns, addr, within)
			return
		}
	}
}

func (tp *topo) expect(ns, addr, src string, want bool) {
	tp.t.Helper()
	if got := tp.canDial(ns, addr, src); got != want {
		from := ns
		if src != "" {
			from += " (from " + src + ")"
		}
		verdict := map[bool]string{true: "reachable", false: "blocked"}
		tp.t.Errorf("%s -> %s: got %s, want %s", from, addr, verdict[got], verdict[want])
	}
}

// rawUDP sends copies of a raw frame from ns's eth0 (helperRaw).
func (tp *topo) rawUDP(ns, dstMAC, src, dst string, port, copies int) {
	tp.t.Helper()
	cmd := exec.Command("ip", "netns", "exec", tp.ns(ns), tp.exe, "-test.run=^$")
	cmd.Env = append(os.Environ(), helperEnv+"=raw", fmt.Sprintf("%s=%s|%s|%s|%d|%d", rawEnv, dstMAC, src, dst, port, copies))
	if out, err := cmd.CombinedOutput(); err != nil {
		tp.t.Fatalf("raw frame from %s: %v: %s", ns, err, out)
	}
}

// send sends three datagrams from ns to addr (helperSend).
func (tp *topo) send(ns, addr string) {
	tp.t.Helper()
	cmd := exec.Command("ip", "netns", "exec", tp.ns(ns), tp.exe, "-test.run=^$")
	cmd.Env = append(os.Environ(), helperEnv+"=send", dialEnv+"="+addr)
	if out, err := cmd.CombinedOutput(); err != nil {
		tp.t.Fatalf("send from %s to %s: %v: %s", ns, addr, err, out)
	}
}

// hostOutput reads a command's output in ns.
func (tp *topo) output(ns string, args ...string) string {
	tp.t.Helper()
	out, err := exec.Command("ip", append([]string{"netns", "exec", tp.ns(ns)}, args...)...).CombinedOutput()
	if err != nil {
		tp.t.Fatalf("%s in %s: %v: %s", strings.Join(args, " "), ns, err, out)
	}
	return strings.TrimSpace(string(out))
}

// setRPFilter sets the host namespace's reverse-path filter (all, default,
// and each TAP: the kernel uses the larger of all and the interface's).
func (tp *topo) setRPFilter(value string, taps ...string) {
	tp.t.Helper()
	keys := []string{"all", "default", "shed-br0"}
	keys = append(keys, taps...)
	for _, k := range keys {
		tp.run("ip", "netns", "exec", tp.ns("host"), "sysctl", "-qw", "net.ipv4.conf."+k+".rp_filter="+value)
	}
}

// linkLocalFrames is the case of a guarded guest that sends raw Ethernet
// frames to a reserved link-local group address (01:80:C2:00:00:0E, LLDP,
// which the bridge hands up on the port with no bridge hook at all, and
// :03, 802.1X, which passes only the bridge family's input hook): the IP
// layer sees them arrive on the TAP, not on the bridge, past every rule
// keyed on the bridge (see Render). Each frame carries a UDP datagram to the
// gateway, to an internet address and to a blocked LAN address, and no
// listener may receive one, with the reverse-path filter off (the kernel's
// default, which lets such a packet through) and loose. The same frames to
// the gateway's own MAC take the normal path, which the rules refuse too
// (the gateway and the LAN); that the internet listener receives them when
// internet is allowed (isolated) shows the frames are well formed.
func linkLocalFrames(t *testing.T, tp *topo, guest, src, tap string, internet bool) {
	tp.t = t
	const port, copies = 7301, 3
	for _, ns := range []string{"host", "wan", "lan"} {
		tp.listen(ns, fmt.Sprintf("udp4|0.0.0.0:%d", port))
	}
	counts := func() map[string]int {
		local := fmt.Sprintf("127.0.0.1:%d", port)
		return map[string]int{"host": tp.udpCount("host", local), "wan": tp.udpCount("wan", local), "lan": tp.udpCount("lan", local)}
	}
	gwMAC := tp.output("host", "cat", "/sys/class/net/shed-br0/address")
	saved := tp.output("host", "sysctl", "-n", "net.ipv4.conf.all.rp_filter", "net.ipv4.conf.default.rp_filter")
	defer func() {
		v := strings.Fields(saved)
		tp.run("ip", "netns", "exec", tp.ns("host"), "sysctl", "-qw", "net.ipv4.conf.all.rp_filter="+v[0], "net.ipv4.conf.default.rp_filter="+v[1])
	}()
	targets := map[string]string{"host": gw, "wan": wanIP, "lan": lanIP}
	for _, rp := range []string{"0", "2"} {
		tp.setRPFilter(rp, tap)
		for _, mac := range []string{"01:80:c2:00:00:0e", "01:80:c2:00:00:03"} {
			before := counts()
			for _, dst := range targets {
				tp.rawUDP(guest, mac, src, dst, port, copies)
			}
			time.Sleep(300 * time.Millisecond)
			after := counts()
			for ns := range targets {
				if n := after[ns] - before[ns]; n != 0 {
					t.Errorf("rp_filter %s: %d datagram(s) sent by %s to %s through %s (a link-local group address) reached %s's listener, want none", rp, n, guest, targets[ns], mac, ns)
				}
			}
		}
		// The normal path: the gateway's own MAC.
		before := counts()
		for _, dst := range targets {
			tp.rawUDP(guest, gwMAC, src, dst, port, copies)
		}
		time.Sleep(300 * time.Millisecond)
		after := counts()
		for ns := range targets {
			want := 0
			if ns == "wan" && internet {
				want = copies
			}
			if n := after[ns] - before[ns]; n != want {
				t.Errorf("rp_filter %s: %d datagram(s) sent by %s to %s through the gateway's MAC reached %s's listener, want %d", rp, n, guest, targets[ns], ns, want)
			}
		}
	}
}

// awaiting is a connection an await helper has made and sent a request on.
type awaiting struct {
	cmd   *exec.Cmd
	stdin io.WriteCloser
	out   *bufio.Reader
}

// await opens a connection from ns to addr and sends a request on it (nil
// when it does not open).
func (tp *topo) await(ns, addr string) *awaiting {
	tp.t.Helper()
	cmd := exec.Command("ip", "netns", "exec", tp.ns(ns), tp.exe, "-test.run=^$")
	cmd.Env = append(os.Environ(), helperEnv+"=await", dialEnv+"="+addr)
	stdin, err := cmd.StdinPipe()
	if err != nil {
		tp.t.Fatal(err)
	}
	stdout, err := cmd.StdoutPipe()
	if err != nil {
		tp.t.Fatal(err)
	}
	cmd.Stderr = os.Stderr
	if err := cmd.Start(); err != nil {
		tp.t.Fatal(err)
	}
	a := &awaiting{cmd: cmd, stdin: stdin, out: bufio.NewReader(stdout)}
	tp.t.Cleanup(func() {
		_ = a.stdin.Close()
		_ = a.cmd.Process.Kill()
		_ = a.cmd.Wait()
	})
	if line, _ := a.out.ReadString('\n'); strings.TrimSpace(line) != "sent" {
		return nil
	}
	return a
}

// result waits for the reply (helperAwait) and returns what came back.
func (a *awaiting) result(t *testing.T) string {
	t.Helper()
	if _, err := io.WriteString(a.stdin, "go\n"); err != nil {
		t.Fatalf("await helper: %v", err)
	}
	line, err := a.out.ReadString('\n')
	if err != nil {
		t.Fatalf("await helper: %v", err)
	}
	return strings.TrimSpace(line)
}

// nsRunner is the only way this test runs nft: always inside the host
// namespace. Every call is recorded and checked for the prefix.
type nsRunner struct {
	t     *testing.T
	inner ExecRunner
	mu    sync.Mutex
	calls [][]string
}

func (r *nsRunner) Available() bool { return r.inner.Available() }

func (r *nsRunner) Run(ctx context.Context, stdin string, args ...string) ([]byte, error) {
	full := append(append([]string{r.inner.Bin}, r.inner.Prefix...), args...)
	if len(full) < 5 || full[0] != "ip" || full[1] != "netns" || full[2] != "exec" || !strings.HasPrefix(full[3], "shedtest-") || full[4] != "nft" {
		r.t.Fatalf("nft call outside the test namespace: %v", full)
	}
	r.mu.Lock()
	r.calls = append(r.calls, full)
	r.mu.Unlock()
	return r.inner.Run(ctx, stdin, args...)
}

// setMAC changes a guest's MAC (the link goes down and up, which drops its
// default route, so that is put back).
func (tp *topo) setMAC(ns, mac string) {
	tp.t.Helper()
	tp.ipn(ns, "link", "set", "eth0", "down")
	tp.ipn(ns, "link", "set", "eth0", "address", mac)
	tp.ipn(ns, "link", "set", "eth0", "up")
	tp.ipn(ns, "route", "replace", "default", "via", gw)
	tp.ipn(ns, "neigh", "flush", "dev", "eth0")
}

// fdbPort returns the bridge port the host's bridge has learned mac on ("" when
// it has no entry).
func (tp *topo) fdbPort(mac string) string {
	tp.t.Helper()
	out, err := exec.Command("ip", "netns", "exec", tp.ns("host"), "bridge", "fdb", "show", "br", "shed-br0").CombinedOutput()
	if err != nil {
		tp.t.Fatalf("bridge fdb show: %v %s", err, out)
	}
	for _, line := range strings.Split(string(out), "\n") {
		f := strings.Fields(line)
		if len(f) >= 3 && strings.EqualFold(f[0], mac) && f[1] == "dev" {
			return f[2]
		}
	}
	return ""
}

const (
	g1IP  = "172.30.0.2"
	g1MAC = "02:fc:00:00:00:02"
	g2IP  = "172.30.0.3"
	g2MAC = "02:fc:00:00:00:03"
	g3IP  = "172.30.0.4"
	g3MAC = "02:fc:00:00:00:04"
	gw    = "172.30.0.1"
	wanIP = "203.0.113.10"
	lanIP = "192.168.77.10"
	tsIP  = "100.64.1.1" // a tailnet stand-in behind the LAN
)

// buildTopo makes the namespaces of one run: a host with a bridge whose
// veth ports stand in for three guests' TAPs, "the internet" (wan) and a LAN
// with a tailnet address behind it, all routed through the host; every
// namespace is deleted at cleanup. Listeners: the host on 7001 (never
// allowed), 7002 (g1's "9P port"), 7003 over IPv6, 53 over TCP and UDP (its
// resolver) and an echo on 7201; each guest, wan and lan on 7100; wan also
// an echo on 7200 and a resolver on 53 over TCP and UDP. It checks that the
// topology works with no rules.
func buildTopo(t *testing.T) *topo {
	t.Helper()
	if os.Geteuid() != 0 {
		t.Skip("needs root")
	}
	for _, bin := range []string{"nft", "ip"} {
		if _, err := exec.LookPath(bin); err != nil {
			t.Skipf("needs %s", bin)
		}
	}
	exe, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	tp := &topo{t: t, prefix: fmt.Sprintf("shedtest-%d-%d-", os.Getpid(), topoSeq.Add(1)), exe: exe}

	names := []string{"host", "g1", "g2", "g3", "wan", "lan"}
	for _, n := range names {
		tp.run("ip", "netns", "add", tp.ns(n))
		ns := tp.ns(n)
		t.Cleanup(func() { _ = exec.Command("ip", "netns", "del", ns).Run() })
		tp.ipn(n, "link", "set", "lo", "up")
	}

	// host: the bridge, with veth ports standing in for TAPs.
	tp.ipn("host", "link", "add", "shed-br0", "type", "bridge")
	tp.ipn("host", "addr", "add", gw+"/24", "dev", "shed-br0")
	tp.ipn("host", "addr", "add", "fe80::1/64", "dev", "shed-br0", "nodad")
	tp.ipn("host", "link", "set", "shed-br0", "up")
	guests := []struct{ ns, ip, mac, ll string }{
		{"g1", g1IP, g1MAC, "fe80::2"},
		{"g2", g2IP, g2MAC, "fe80::3"},
		{"g3", g3IP, g3MAC, "fe80::4"},
	}
	for i, g := range guests {
		tap := fmt.Sprintf("shed-tap-%d", i)
		tp.ipn("host", "link", "add", tap, "type", "veth", "peer", "name", "eth0", "netns", tp.ns(g.ns))
		tp.ipn("host", "link", "set", tap, "master", "shed-br0")
		tp.ipn("host", "link", "set", tap, "up")
		tp.ipn(g.ns, "link", "set", "eth0", "address", g.mac)
		tp.ipn(g.ns, "addr", "add", g.ip+"/24", "dev", "eth0")
		tp.ipn(g.ns, "addr", "add", g.ll+"/64", "dev", "eth0", "nodad")
		tp.ipn(g.ns, "link", "set", "eth0", "up")
		tp.ipn(g.ns, "route", "add", "default", "via", gw)
	}
	// wan: "the internet", routed through host (no NAT needed).
	tp.ipn("host", "link", "add", "host-wan", "type", "veth", "peer", "name", "eth0", "netns", tp.ns("wan"))
	tp.ipn("host", "addr", "add", "203.0.113.1/24", "dev", "host-wan")
	tp.ipn("host", "link", "set", "host-wan", "up")
	tp.ipn("wan", "addr", "add", wanIP+"/24", "dev", "eth0")
	tp.ipn("wan", "link", "set", "eth0", "up")
	tp.ipn("wan", "route", "add", "172.30.0.0/24", "via", "203.0.113.1")
	// lan: an RFC 1918 network and a CGNAT (tailnet) address behind it.
	tp.ipn("host", "link", "add", "host-lan", "type", "veth", "peer", "name", "eth0", "netns", tp.ns("lan"))
	tp.ipn("host", "addr", "add", "192.168.77.1/24", "dev", "host-lan")
	tp.ipn("host", "link", "set", "host-lan", "up")
	tp.ipn("host", "route", "add", tsIP+"/32", "via", lanIP)
	tp.ipn("lan", "addr", "add", lanIP+"/24", "dev", "eth0")
	tp.ipn("lan", "addr", "add", tsIP+"/32", "dev", "lo")
	tp.ipn("lan", "link", "set", "eth0", "up")
	tp.ipn("lan", "route", "add", "172.30.0.0/24", "via", "192.168.77.1")
	tp.run("ip", "netns", "exec", tp.ns("host"), "sysctl", "-qw", "net.ipv4.ip_forward=1")

	tp.listen("host", "tcp4|0.0.0.0:7001", "tcp4|0.0.0.0:7002", "tcp6|[::]:7003", "tcp4|0.0.0.0:53", "udp4|0.0.0.0:53", "echo4|0.0.0.0:7201")
	for _, n := range []string{"g1", "g2", "g3", "lan"} {
		tp.listen(n, "tcp4|0.0.0.0:7100")
	}
	tp.listen("wan", "tcp4|0.0.0.0:7100", "echo4|0.0.0.0:7200", "tcp4|0.0.0.0:53", "udp4|0.0.0.0:53")

	// Controls with no rules: the topology works.
	tp.expect("g1", at(wanIP), "", true)
	tp.expect("g1", at(lanIP), "", true)
	tp.expect("g1", at(tsIP), "", true)
	tp.expect("g1", hostPort(7001), "", true)
	tp.expect("g1", at(g2IP), "", true)
	tp.expect("g1", ll, "", true)
	tp.expect("g1", wanIP+":53", "", true)
	tp.expectUDP("g1", wanIP+":53", true)
	tp.expectUDP("g1", gw+":53", true)
	if t.Failed() {
		t.Fatal("the test topology is broken before any rule is applied")
	}
	return tp
}

// topoSeq tells the topologies of one binary's tests apart.
var topoSeq atomic.Int64

func hostPort(port int) string { return fmt.Sprintf("%s:%d", gw, port) }
func at(ip string) string      { return ip + ":7100" }

// ll is the host's link-local IPv6 listener as a guest dials it.
const ll = "[fe80::1%eth0]:7003"

// nsTableRunner returns the runner that runs nft in tp's host namespace.
func nsTableRunner(t *testing.T, tp *topo) *nsRunner {
	return &nsRunner{t: t, inner: ExecRunner{Bin: "ip", Prefix: []string{"netns", "exec", tp.ns("host"), "nft"}}}
}

func TestNetnsIsolatedProfile(t *testing.T) {
	tp := buildTopo(t)
	// Control for the spoofing case: with no rules, an open guest that takes
	// g1's address does reach the host from it, and moves the host's
	// neighbour entry for that address to itself.
	tp.expect("host", at(g1IP), "", true)
	tp.ipn("g2", "addr", "add", g1IP+"/32", "dev", "eth0")
	tp.ipn("g2", "neigh", "flush", "dev", "eth0")
	tp.expect("g2", hostPort(7001), g1IP, true)
	if out, _ := exec.Command("ip", "-n", tp.ns("host"), "neigh", "show", g1IP, "dev", "shed-br0").CombinedOutput(); !strings.Contains(strings.ToLower(string(out)), g2MAC) {
		t.Errorf("control: host neighbour entry for %s is %q, want the spoofer's MAC %s", g1IP, strings.TrimSpace(string(out)), g2MAC)
	}
	tp.ipn("g2", "addr", "del", g1IP+"/32", "dev", "eth0")
	tp.ipn("host", "neigh", "flush", "dev", "shed-br0")
	// Control for the MAC case: with no rules, an open guest that sends with
	// g1's MAC (and its own IP) moves the bridge's FDB entry for that MAC to
	// its own port.
	tp.expect("host", at(g1IP), "", true)
	if got := tp.fdbPort(g1MAC); got != "shed-tap-0" {
		t.Errorf("control: FDB has %s on %q before the steal, want shed-tap-0", g1MAC, got)
	}
	tp.setMAC("g2", g1MAC)
	tp.expect("g2", hostPort(7001), "", true)
	if got := tp.fdbPort(g1MAC); got != "shed-tap-1" {
		t.Errorf("control: FDB has %s on %q after the steal, want the spoofer's shed-tap-1", g1MAC, got)
	}
	tp.setMAC("g2", g2MAC)
	tp.ipn("host", "neigh", "flush", "dev", "shed-br0")
	tp.expect("host", at(g1IP), "", true) // g1 answers, and its port relearns its MAC
	if t.Failed() {
		t.Fatal("the spoofing control did not behave as expected")
	}

	runner := nsTableRunner(t, tp)
	cfg := Config{ServerName: "shedtest", Bridge: "shed-br0", Gateway: gw}
	sheds := []Shed{
		{Name: "g1", TAP: "shed-tap-0", MAC: g1MAC, IP: g1IP, Profile: Isolated, P9Ports: []uint16{7002}},
		{Name: "g2", TAP: "shed-tap-1", MAC: g2MAC, IP: g2IP, Profile: Open},
		{Name: "g3", TAP: "shed-tap-2", MAC: g3MAC, IP: g3IP, Profile: Isolated},
	}
	ctx := context.Background()
	m := NewManager(cfg, runner, Open)
	if err := m.Rebuild(ctx, sheds); err != nil {
		t.Fatalf("apply: %v", err)
	}
	if ok, err := m.Present(ctx); err != nil || !ok {
		t.Fatalf("Present after apply = %v, %v", ok, err)
	}

	t.Run("internet yes, private and tailnet no", func(t *testing.T) {
		tp.t = t
		tp.expect("g1", at(wanIP), "", true)
		tp.expect("g1", at(lanIP), "", false)
		tp.expect("g1", at(tsIP), "", false)
	})
	t.Run("host only on its own ports", func(t *testing.T) {
		tp.t = t
		tp.expect("g1", hostPort(7001), "", false)
		tp.expect("g1", hostPort(7002), "", true)
		tp.expect("g1", "203.0.113.1:7001", "", false)  // the host's other address
		tp.expect("g1", "192.168.77.1:7001", "", false) // and its LAN address
		tp.expect("g3", hostPort(7002), "", false)      // 7002 is g1's, not g3's
	})
	t.Run("guest to guest", func(t *testing.T) {
		tp.t = t
		tp.expect("g1", at(g2IP), "", false)
		tp.expect("g1", at(g3IP), "", false)
		tp.expect("g2", at(g1IP), "", false)
		tp.expect("g2", at(g3IP), "", false)
		tp.expect("g3", at(g1IP), "", false)
	})
	t.Run("open guest unchanged", func(t *testing.T) {
		tp.t = t
		tp.expect("g2", hostPort(7001), "", true)
		tp.expect("g2", at(wanIP), "", true)
		tp.expect("g2", at(lanIP), "", true)
		tp.expect("g2", ll, "", true)
		tp.expect("wan", at(g2IP), "", true)
	})
	t.Run("no new inbound", func(t *testing.T) {
		tp.t = t
		tp.expect("wan", at(g1IP), "", false)
		tp.expect("lan", at(g1IP), "", false)
	})
	t.Run("guarded guest cannot use another source address", func(t *testing.T) {
		tp.t = t
		tp.ipn("g1", "addr", "add", "172.30.0.9/24", "dev", "eth0")
		tp.expect("g1", at(wanIP), "172.30.0.9", false)
		tp.expect("g1", at(wanIP), g1IP, true)
		tp.ipn("g1", "addr", "del", "172.30.0.9/24", "dev", "eth0")
	})
	t.Run("open guest cannot take a guarded address", func(t *testing.T) {
		tp.t = t
		// The host reaches g1 itself (vsock stands in for this on a real
		// host, but it fills the host's neighbour entry for g1's IP).
		tp.expect("host", at(g1IP), "", true)
		tp.ipn("g2", "addr", "add", g1IP+"/32", "dev", "eth0")
		tp.ipn("g2", "neigh", "flush", "dev", "eth0") // so g2 ARPs claiming g1's IP
		tp.expect("g2", hostPort(7001), g1IP, false)
		tp.expect("g2", at(wanIP), g1IP, false)
		tp.ipn("g2", "addr", "del", g1IP+"/32", "dev", "eth0")
		out, err := exec.Command("ip", "-n", tp.ns("host"), "neigh", "show", g1IP, "dev", "shed-br0").CombinedOutput()
		if err != nil {
			t.Fatalf("neigh show: %v %s", err, out)
		}
		if !strings.Contains(strings.ToLower(string(out)), g1MAC) {
			t.Errorf("host neighbour entry for %s is %q, want g1's MAC %s", g1IP, strings.TrimSpace(string(out)), g1MAC)
		}
		tp.expect("host", at(g1IP), "", true)
	})
	t.Run("open guest cannot take a guarded MAC", func(t *testing.T) {
		tp.t = t
		tp.expect("host", at(g1IP), "", true)
		if got := tp.fdbPort(g1MAC); got != "shed-tap-0" {
			t.Fatalf("FDB has %s on %q before the steal, want shed-tap-0", g1MAC, got)
		}
		// g2 keeps its own IP and sends with g1's MAC: everything it sends is
		// dropped before the bridge learns from it.
		tp.setMAC("g2", g1MAC)
		tp.expect("g2", hostPort(7001), "", false)
		tp.expect("g2", at(wanIP), "", false)
		if got := tp.fdbPort(g1MAC); got != "shed-tap-0" {
			t.Errorf("FDB has %s on %q after the steal, want g1's shed-tap-0", g1MAC, got)
		}
		// Traffic for g1 still reaches g1: the host's own, and replies to
		// g1's internet connection (sent while g2 still holds the MAC).
		tp.expect("host", at(g1IP), "", true)
		tp.expect("g1", at(wanIP), "", true)
		tp.setMAC("g2", g2MAC)
		tp.expect("g2", at(wanIP), "", true)
	})
	t.Run("no IPv6", func(t *testing.T) {
		tp.t = t
		tp.expect("g1", ll, "", false)
	})
	t.Run("frames to link-local group addresses reach nothing", func(t *testing.T) {
		linkLocalFrames(t, tp, "g1", g1IP, "shed-tap-0", true)
	})
	t.Run("allow_cidrs is forward-only", func(t *testing.T) {
		tp.t = t
		withAllow := cfg
		withAllow.AllowCIDRs = []string{"192.168.77.0/24"}
		m = NewManager(withAllow, runner, Open)
		if err := m.Rebuild(ctx, sheds); err != nil {
			t.Fatalf("apply: %v", err)
		}
		tp.expect("g1", at(lanIP), "", true)
		tp.expect("g1", at(tsIP), "", false)
		tp.expect("g1", "192.168.77.1:7001", "", false) // the host itself stays closed
		tp.expect("g1", at(wanIP), "", true)
	})
	t.Run("kept tables vouch for every shed when held", func(t *testing.T) {
		// The real listing of a rule set with no closed shed holds each
		// guarded shed's rules, rule by rule (sameRules).
		withAllow := cfg
		withAllow.AllowCIDRs = []string{"192.168.77.0/24"}
		held := NewManager(withAllow, runner, Open)
		res, err := held.Hold(ctx, sheds, "a test hold")
		if err != nil || !res.TablesKept || len(res.Unverified) != 0 {
			t.Errorf("hold over the applied tables = %+v, %v; want kept with every shed verified", res, err)
		}
		if _, err := held.Check(ctx, FastCheckLimit); err != nil {
			t.Errorf("quiet held check = %v", err)
		}
	})
	t.Run("removal makes the guest open", func(t *testing.T) {
		tp.t = t
		if err := m.Remove(ctx, "g1"); err != nil {
			t.Fatal(err)
		}
		tp.expect("g1", hostPort(7001), "", true)
		tp.expect("g1", at(tsIP), "", true)
		tp.expect("g1", at(g2IP), "", true)
		tp.expect("g1", ll, "", true)
		tp.expect("g1", at(g3IP), "", false) // g3 is still guarded
		tp.expect("wan", at(g1IP), "", true)
	})
	t.Run("teardown removes only this server's tables", func(t *testing.T) {
		tp.t = t
		if _, err := runner.Run(ctx, "", "add", "table", "inet", "keepme"); err != nil {
			t.Fatal(err)
		}
		if err := m.Teardown(ctx); err != nil {
			t.Fatal(err)
		}
		if ok, err := m.Present(ctx); err != nil || ok {
			t.Errorf("Present after teardown = %v, %v", ok, err)
		}
		for _, family := range []string{"bridge", "inet"} {
			if _, err := runner.Run(ctx, "", "list", "table", family, "shed_shedtest"); err == nil {
				t.Errorf("table %s shed_shedtest survived teardown", family)
			}
		}
		if out, err := runner.Run(ctx, "", "list", "table", "inet", "keepme"); err != nil {
			t.Errorf("decoy table gone: %v %s", err, out)
		}
		// A second teardown, with nothing left, is still success.
		if err := m.Teardown(ctx); err != nil {
			t.Errorf("idempotent teardown: %v", err)
		}
		tp.expect("g3", hostPort(7001), "", true)
	})
	tp.t = t

	runner.mu.Lock()
	n := len(runner.calls)
	runner.mu.Unlock()
	if n == 0 {
		t.Error("no nft call went through the namespace runner")
	}
}

// delayRunner delays (or fails) every apply of the runner it wraps.
type delayRunner struct {
	*nsRunner
	delay time.Duration
	fail  bool
}

func (r *delayRunner) Run(ctx context.Context, stdin string, args ...string) ([]byte, error) {
	if len(args) > 0 && args[0] == "-f" {
		if r.fail {
			return []byte("Error: refused by the test"), errors.New("exit status 1")
		}
		select {
		case <-time.After(r.delay):
		case <-ctx.Done():
			return nil, ctx.Err()
		}
	}
	return r.nsRunner.Run(ctx, stdin, args...)
}

// The none mode: g1 is none (with a 9P port), g2 open, g3 isolated. None
// reaches nothing (the internet, the host's other ports and addresses, the
// LAN and tailnet, other guests, DNS over TCP and UDP anywhere, IPv6) but its
// own host_allow port, and what it sends is refused (a reset, an ICMP
// error), so its resolver fails at once instead of timing out; nothing
// reaches it; an open guest is untouched. With
// either table deleted on its own, a connection g1 opens in the gap is dead
// once the watch has repaired the table (R13); a repair that fails or hangs
// is reported within the fast limit, and the guest's TAP set down cuts it off.
func TestNetnsNoneMode(t *testing.T) {
	tp := buildTopo(t)
	runner := nsTableRunner(t, tp)
	cfg := Config{ServerName: "shedtest", Bridge: "shed-br0", Gateway: gw}
	sheds := []Shed{
		{Name: "g1", TAP: "shed-tap-0", MAC: g1MAC, IP: g1IP, Profile: None, P9Ports: []uint16{7002}},
		{Name: "g2", TAP: "shed-tap-1", MAC: g2MAC, IP: g2IP, Profile: Open},
		{Name: "g3", TAP: "shed-tap-2", MAC: g3MAC, IP: g3IP, Profile: Isolated},
	}
	ctx := context.Background()
	m := NewManager(cfg, runner, Open)
	if err := m.Rebuild(ctx, sheds); err != nil {
		t.Fatalf("apply: %v", err)
	}
	if !m.FastWatch() {
		t.Error("a none shed should make the watch fast")
	}
	table := TableName(cfg.ServerName)

	t.Run("DNS queries fail at once and nothing reaches the resolver", func(t *testing.T) {
		tp.t = t
		resolvers := []struct{ name, addr, countAt string }{
			{"an outside resolver (forwarded)", wanIP + ":53", wanIP + ":53"},
			{"the gateway (host input)", gw + ":53", "127.0.0.1:53"},
		}
		for _, r := range resolvers {
			// Control: an open guest's A and AAAA queries are answered,
			// and counted.
			before := tp.udpCount("host", r.countAt)
			for _, got := range tp.dnsQueries("g2", r.addr, 1) {
				if got.result != "answered" {
					t.Fatalf("control: g2's query to %s: %s, want answered", r.name, got.result)
				}
			}
			before += 2
			if got := tp.udpCount("host", r.countAt); got != before {
				t.Fatalf("control: %s counted %d datagrams, want %d", r.name, got, before)
			}
			// A burst well past the kernel's ICMP rate limit for one
			// address (a burst of six, then one a second): the bridge
			// table's refusal is sent without it, so every query of
			// every lookup fails at once.
			const lookups = 20
			burst := tp.dnsQueries("g1", r.addr, lookups)
			var slowest time.Duration
			failed := 0
			for i, q := range burst {
				slowest = max(slowest, q.took)
				if !strings.HasPrefix(q.result, "refused ") || q.took >= 500*time.Millisecond {
					failed++
					t.Errorf("g1's query %d to %s: %s after %s, want refused in well under a second", i, r.name, q.result, q.took)
				}
			}
			t.Logf("g1: %d lookups (%d queries, A and AAAA) to %s: %d refused at once, the slowest in %s (first: %s)", lookups, len(burst), r.name, len(burst)-failed, slowest, burst[0].result)
			if n := tp.udpCount("host", r.countAt); n != before {
				t.Errorf("%s received %d datagrams from g1, want none", r.name, n-before)
			}
		}
	})

	t.Run("reaches nothing", func(t *testing.T) {
		tp.t = t
		for _, addr := range []string{
			at(wanIP), wanIP + ":7200", wanIP + ":53", at(lanIP), at(tsIP),
			hostPort(7001), hostPort(53), "203.0.113.1:7001", "192.168.77.1:7001",
			at(g2IP), at(g3IP), ll,
		} {
			tp.expect("g1", addr, "", false)
		}
		tp.expectUDP("g1", wanIP+":53", false)
		tp.expectUDP("g1", gw+":53", false)
	})
	t.Run("host_allow still works", func(t *testing.T) {
		tp.t = t
		tp.expect("g1", hostPort(7002), "", true)
		tp.expect("g3", hostPort(7002), "", false) // 7002 is g1's
	})
	t.Run("nothing reaches it", func(t *testing.T) {
		tp.t = t
		tp.expect("wan", at(g1IP), "", false)
		tp.expect("lan", at(g1IP), "", false)
		tp.expect("g2", at(g1IP), "", false)
		// Not even the host: its reply would need an accept of an
		// established connection (nothing on a real host dials a guest).
		tp.expect("host", at(g1IP), "", false)
	})
	t.Run("open guest untouched", func(t *testing.T) {
		tp.t = t
		tp.expect("g2", at(wanIP), "", true)
		tp.expect("g2", at(lanIP), "", true)
		tp.expect("g2", hostPort(7001), "", true)
		tp.expect("g2", ll, "", true)
		tp.expectUDP("g2", wanIP+":53", true)
		tp.expect("wan", at(g2IP), "", true)
	})
	t.Run("isolated guest unchanged beside it", func(t *testing.T) {
		tp.t = t
		tp.expect("g3", at(wanIP), "", true)
		tp.expect("g3", at(lanIP), "", false)
		tp.expect("g3", hostPort(7001), "", false)
	})
	t.Run("frames to link-local group addresses reach nothing", func(t *testing.T) {
		linkLocalFrames(t, tp, "g1", g1IP, "shed-tap-0", false)
	})
	t.Run("the host's broadcast and IPv6 reach nothing", func(t *testing.T) {
		// What the host itself sends on the bridge that is not a reply
		// to the guest: an IPv4 broadcast to the bridge's subnet, IPv6 to
		// all nodes on the link, and IPv6 to the guest's own link-local
		// address. None of it may reach the none guest; the open guest
		// beside it receives each (the control: they were sent).
		tp.t = t
		const v4, v6 = 7310, 7311
		for _, ns := range []string{"g1", "g2"} {
			tp.listen(ns, fmt.Sprintf("udp4|0.0.0.0:%d", v4), fmt.Sprintf("udp6|[::]:%d", v6))
		}
		count := func(ns string) (int, int) {
			return tp.udpCount(ns, fmt.Sprintf("127.0.0.1:%d", v4)), tp.udpCount(ns, fmt.Sprintf("[::1]:%d", v6))
		}
		g1v4, g1v6 := count("g1")
		g2v4, g2v6 := count("g2")
		tp.send("host", fmt.Sprintf("172.30.0.255:%d", v4))
		tp.send("host", fmt.Sprintf("[ff02::1%%shed-br0]:%d", v6))
		tp.send("host", fmt.Sprintf("[fe80::2%%shed-br0]:%d", v6)) // g1's own
		tp.send("host", fmt.Sprintf("[fe80::3%%shed-br0]:%d", v6)) // g2's own
		time.Sleep(1500 * time.Millisecond)                        // neighbour discovery for the unicasts
		n1v4, n1v6 := count("g1")
		n2v4, n2v6 := count("g2")
		if n2v4-g2v4 != 3 || n2v6-g2v6 != 6 {
			t.Fatalf("control: the open guest received %d broadcast and %d IPv6 datagram(s), want 3 and 6", n2v4-g2v4, n2v6-g2v6)
		}
		if n1v4 != g1v4 {
			t.Errorf("the none guest received %d of the host's broadcast datagrams, want none", n1v4-g1v4)
		}
		if n1v6 != g1v6 {
			t.Errorf("the none guest received %d of the host's IPv6 datagrams, want none", n1v6-g1v6)
		}
	})

	// repairedBoth runs the watch, which must repair (it names the first
	// difference it found, a missing table), and checks every table of
	// families is back.
	repairedBoth := func(t *testing.T, families []string) {
		t.Helper()
		repaired, err := m.Check(ctx, FastCheckLimit)
		if err != nil || !strings.Contains(repaired, families[0]) {
			t.Fatalf("watch = %q, %v; want the %v tables repaired", repaired, err, families)
		}
		for _, family := range families {
			if _, err := runner.Run(ctx, "", "list", "table", family, table); err != nil {
				t.Fatalf("table %s %s not back after the repair: %v", family, table, err)
			}
		}
	}
	// The gap cases: delete tables, open a connection from g1 while they are
	// gone, let the watch repair them, and the connection must be dead.
	gap := func(t *testing.T, families []string, target, src string) {
		tp.t = t
		for _, family := range families {
			if _, err := runner.Run(ctx, "", "delete", "table", family, table); err != nil {
				t.Fatalf("delete table %s: %v", family, err)
			}
		}
		h := tp.hold("g1", target, src)
		if h == nil {
			t.Fatalf("g1 could not open %s (from %q) while tables %v were gone: the gap case proves nothing", target, src, families)
		}
		if !h.alive(t) {
			t.Fatal("the gap connection is dead before the repair")
		}
		repairedBoth(t, families)
		if h.alive(t) {
			t.Errorf("a connection g1 opened while tables %v were gone still works after the repair", families)
		}
		tp.expect("g1", at(wanIP), "", false)
		tp.expect("g1", hostPort(7002), "", true)
	}
	both := []string{"bridge", "inet"}
	t.Run("inet table deleted alone: the bridge port still keeps it closed", func(t *testing.T) {
		// What the bridge sends out of g1's TAP is filtered by the bridge
		// table, so with only the inet table gone no reply reaches g1:
		// it opens nothing (the host's 9P replies still pass).
		tp.t = t
		if _, err := runner.Run(ctx, "", "delete", "table", "inet", table); err != nil {
			t.Fatal(err)
		}
		tp.expect("g1", wanIP+":7200", "", false)
		tp.expect("g1", hostPort(7201), "", false)
		tp.expect("g1", hostPort(7002), "", true)
		repaired, err := m.Check(ctx, FastCheckLimit)
		if err != nil || !strings.Contains(repaired, "inet") {
			t.Fatalf("watch = %q, %v; want the inet table repaired", repaired, err)
		}
	})
	t.Run("both tables deleted: internet connection from the gap dies", func(t *testing.T) {
		gap(t, both, wanIP+":7200", "")
	})
	t.Run("both tables deleted: host connection from the gap dies", func(t *testing.T) {
		gap(t, both, hostPort(7201), "")
	})
	t.Run("both tables deleted: a host reply held until after the repair never arrives", func(t *testing.T) {
		// g1 opens a connection to a host listener while both tables are
		// gone and sends a request; the listener answers only once the
		// tables are back. The reply is the host's own packet (output),
		// not the guest's (input), so no input rule can stop it: the
		// bridge table's post chain does, on g1's port.
		tp.t = t
		trigger := filepath.Join(t.TempDir(), "answer")
		tp.listen("host", "late4|0.0.0.0:7202|"+trigger)
		// Control: an open guest gets the late reply.
		ctl := tp.await("g2", hostPort(7202))
		if ctl == nil {
			t.Fatal("control: g2 could not reach the late listener")
		}
		if err := os.WriteFile(trigger, nil, 0o600); err != nil {
			t.Fatal(err)
		}
		if got := ctl.result(t); !strings.HasPrefix(got, "reply ") {
			t.Fatalf("control: g2 got %q, want the late reply", got)
		}
		if err := os.Remove(trigger); err != nil {
			t.Fatal(err)
		}
		for _, family := range both {
			if _, err := runner.Run(ctx, "", "delete", "table", family, table); err != nil {
				t.Fatalf("delete table %s: %v", family, err)
			}
		}
		a := tp.await("g1", hostPort(7202))
		if a == nil {
			t.Fatal("g1 could not open a connection while the tables were gone: the case proves nothing")
		}
		repairedBoth(t, both)
		if err := os.WriteFile(trigger, nil, 0o600); err != nil {
			t.Fatal(err)
		}
		if got := a.result(t); !strings.HasPrefix(got, "noreply") {
			t.Errorf("g1 got %q after the repair, want no reply bytes", got)
		}
		tp.expect("g1", hostPort(7002), "", true)
	})
	t.Run("bridge table deleted: a spoofed connection from the gap dies", func(t *testing.T) {
		// With only the bridge table gone, closed4 still holds g1's own
		// address; what the gap opens is another source address.
		tp.t = t
		tp.ipn("g1", "addr", "add", "172.30.0.9/24", "dev", "eth0")
		defer tp.ipn("g1", "addr", "del", "172.30.0.9/24", "dev", "eth0")
		gap(t, []string{"bridge"}, wanIP+":7200", "172.30.0.9")
	})

	t.Run("a repair that fails or hangs is reported within the limit", func(t *testing.T) {
		tp.t = t
		for _, slow := range []*delayRunner{{nsRunner: runner, delay: time.Hour}, {nsRunner: runner, fail: true}} {
			m.runner = slow
			if _, err := runner.Run(ctx, "", "delete", "table", "inet", table); err != nil {
				t.Fatal(err)
			}
			start := time.Now()
			_, err := m.Check(ctx, FastCheckLimit)
			took := time.Since(start)
			if err == nil {
				t.Fatalf("a repair through %+v succeeded", slow)
			}
			// The check (listing) and the reapply each have the limit.
			if took > 2*FastCheckLimit+time.Second {
				t.Errorf("the failed repair took %s", took)
			}
			// What the caller does on the error: the guarded TAPs down.
			tp.ipn("host", "link", "set", "shed-tap-0", "down")
			tp.expect("g1", at(wanIP), "", false)
			tp.expect("g1", hostPort(7001), "", false)
			m.runner = runner
			if _, err := m.Check(ctx, FastCheckLimit); err != nil {
				t.Fatalf("repair with a working nft: %v", err)
			}
			tp.ipn("host", "link", "set", "shed-tap-0", "up")
			// The probes made while the TAP was down left g1's entry for
			// the gateway resolving with no answer; when it gives up (about
			// three seconds after the first probe) it fails whatever
			// waits on it at once, a new connection included. Clear it,
			// and allow the link a moment to pass traffic again.
			tp.ipn("g1", "neigh", "flush", "dev", "eth0")
			tp.expectEventually("g1", hostPort(7002), 10*time.Second)
			tp.expect("g1", at(wanIP), "", false)
		}
	})
	t.Run("kept tables vouch for every shed when held", func(t *testing.T) {
		// What a server that cannot read every shed at start does with
		// the tables it finds: the real listing holds each shed's rules.
		held := NewManager(cfg, runner, Open)
		res, err := held.Hold(ctx, sheds, "a test hold")
		if err != nil || !res.TablesKept || len(res.Unverified) != 0 {
			t.Errorf("hold over the applied tables = %+v, %v; want kept with every shed verified", res, err)
		}
		if _, err := held.Check(ctx, FastCheckLimit); err != nil {
			t.Errorf("quiet held check = %v", err)
		}
	})
	tp.t = t
	if err := m.Teardown(ctx); err != nil {
		t.Fatal(err)
	}
}
