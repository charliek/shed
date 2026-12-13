package vznet

import (
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"os"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/charliek/shed/internal/gate"
	"github.com/charliek/shed/internal/gate/policy"
	"github.com/miekg/dns"
	"golang.org/x/sys/unix"
	"gvisor.dev/gvisor/pkg/tcpip"
	"gvisor.dev/gvisor/pkg/tcpip/adapters/gonet"
	"gvisor.dev/gvisor/pkg/tcpip/header"
	"gvisor.dev/gvisor/pkg/tcpip/network/arp"
	"gvisor.dev/gvisor/pkg/tcpip/network/ipv4"
	"gvisor.dev/gvisor/pkg/tcpip/stack"
	"gvisor.dev/gvisor/pkg/tcpip/transport/icmp"
	"gvisor.dev/gvisor/pkg/tcpip/transport/tcp"
	"gvisor.dev/gvisor/pkg/tcpip/transport/udp"
)

// The test world: a socketpair stands in for vfkit's socket. Its far end
// is either driven raw (frames written and read by the test) or carries a
// second gVisor stack as the guest. The gate's dials go through a table
// that maps public test addresses to loopback sinks, and the host's
// addresses, the resolver and the ICMP socket are fakes.

var (
	guestMAC = net.HardwareAddr{0x52, 0x54, 0x00, 0x12, 0x34, 0x56}
	t0       = time.Date(2026, 12, 4, 10, 0, 0, 0, time.UTC)
	alpha    = gate.ShedIdentity{Name: "alpha", CreatedAt: t0}

	pubA    = netip.MustParseAddr("203.0.113.10")
	pubB    = netip.MustParseAddr("203.0.113.20")
	pubDNS  = netip.MustParseAddr("203.0.113.53")
	hostPub = netip.MustParseAddr("203.0.113.77") // one of "the host's" addresses
	private = netip.MustParseAddr("10.0.0.5")
	allowed = netip.MustParseAddr("10.1.2.3") // inside the test's allow_cidrs
	bcast   = netip.AddrFrom4([4]byte{255, 255, 255, 255})
)

func socketpair(t testing.TB) (*net.UnixConn, *net.UnixConn) {
	t.Helper()
	fds, err := unix.Socketpair(unix.AF_UNIX, unix.SOCK_DGRAM, 0)
	if err != nil {
		t.Fatal(err)
	}
	conn := func(fd int) *net.UnixConn {
		_ = unix.SetsockoptInt(fd, unix.SOL_SOCKET, unix.SO_SNDBUF, 1<<20)
		_ = unix.SetsockoptInt(fd, unix.SOL_SOCKET, unix.SO_RCVBUF, 4<<20)
		f := os.NewFile(uintptr(fd), "nic")
		defer f.Close()
		c, err := net.FileConn(f)
		if err != nil {
			t.Fatal(err)
		}
		return c.(*net.UnixConn)
	}
	return conn(fds[0]), conn(fds[1])
}

// hostAddrs is the fake list of the host's addresses.
type hostAddrs struct {
	mu    sync.Mutex
	addrs []netip.Addr
	fail  bool
	reads int
}

func (h *hostAddrs) read() ([]netip.Addr, error) {
	h.mu.Lock()
	defer h.mu.Unlock()
	h.reads++
	if h.fail {
		return nil, errors.New("no interfaces")
	}
	return append([]netip.Addr(nil), h.addrs...), nil
}

func (h *hostAddrs) set(a ...netip.Addr) {
	h.mu.Lock()
	h.addrs = a
	h.mu.Unlock()
}

func (h *hostAddrs) count() int {
	h.mu.Lock()
	defer h.mu.Unlock()
	return h.reads
}

// memSink collects audit records.
type memSink struct {
	mu   sync.Mutex
	recs []gate.Record
	// discard keeps nothing (a fuzz target's world, which would otherwise
	// grow without bound).
	discard bool
}

func (m *memSink) Record(v any) error {
	if r, ok := v.(gate.Record); ok {
		m.mu.Lock()
		if !m.discard {
			m.recs = append(m.recs, r)
		}
		m.mu.Unlock()
	}
	return nil
}

func (m *memSink) all() []gate.Record {
	m.mu.Lock()
	defer m.mu.Unlock()
	return append([]gate.Record(nil), m.recs...)
}

func (m *memSink) wait(t *testing.T, what string, pred func(gate.Record) bool) gate.Record {
	t.Helper()
	deadline := time.Now().Add(5 * time.Second)
	for time.Now().Before(deadline) {
		for _, r := range m.all() {
			if pred(r) {
				return r
			}
		}
		time.Sleep(10 * time.Millisecond)
	}
	t.Fatalf("no audit line: %s; have %+v", what, m.all())
	return gate.Record{}
}

// fakeDNS is the upstream resolver.
type fakeDNS struct {
	addr string
	mu   sync.Mutex
	a    map[string][]string
	txt  map[string]string
	// qclass is the class a reply's question names, by fqdn (unset: the
	// query's).
	qclass map[string]uint16
}

func newFakeDNS(t testing.TB) *fakeDNS {
	pc, err := net.ListenPacket("udp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	d := &fakeDNS{addr: pc.LocalAddr().String(), a: map[string][]string{}, txt: map[string]string{}, qclass: map[string]uint16{}}
	srv := &dns.Server{PacketConn: pc, Handler: dns.HandlerFunc(d.serve)}
	go func() { _ = srv.ActivateAndServe() }()
	t.Cleanup(func() { _ = srv.Shutdown() })
	return d
}

func (d *fakeDNS) setA(name string, addrs ...string) {
	d.mu.Lock()
	d.a[dns.Fqdn(name)] = addrs
	d.mu.Unlock()
}

func (d *fakeDNS) serve(w dns.ResponseWriter, req *dns.Msg) {
	resp := new(dns.Msg)
	resp.SetReply(req)
	q := req.Question[0]
	d.mu.Lock()
	addrs, okA := d.a[q.Name]
	txt, okT := d.txt[q.Name]
	class, okC := d.qclass[q.Name]
	d.mu.Unlock()
	if okC {
		resp.Question[0].Qclass = class
	}
	switch {
	case q.Qtype == dns.TypeA && okA:
		for _, a := range addrs {
			resp.Answer = append(resp.Answer, &dns.A{Hdr: dns.RR_Header{Name: q.Name, Rrtype: dns.TypeA, Class: dns.ClassINET, Ttl: 300}, A: net.ParseIP(a)})
		}
	case q.Qtype == dns.TypeTXT && okT:
		resp.Answer = append(resp.Answer, &dns.TXT{Hdr: dns.RR_Header{Name: q.Name, Rrtype: dns.TypeTXT, Class: dns.ClassINET, Ttl: 300}, Txt: []string{txt}})
	case !okA && !okT:
		resp.Rcode = dns.RcodeNameError
	}
	_ = w.WriteMsg(resp)
}

// world is one stack under test.
type world struct {
	t     *testing.T
	tb    testing.TB
	st    *Stack
	peer  *net.UnixConn // vfkit's end
	dns   *fakeDNS
	hosts *hostAddrs
	icmp  *icmpNet
	sink  *memSink

	mu      sync.Mutex
	targets map[netip.AddrPort]string
	hold    map[netip.AddrPort]chan struct{} // dials that wait to be released
	conns   map[netip.AddrPort]net.Conn      // dials answered with a fake socket
	gen     uint64
}

func newWorld(t *testing.T, tweak ...func(*gate.Config)) *world {
	return newWorldTB(t, t, tweak...)
}

// newWorldF is newWorld for a fuzz target: its audit sink and its ICMP
// sockets keep nothing, so a long run does not grow them.
func newWorldF(f *testing.F, tweak ...func(*gate.Config)) *world {
	w := newWorldTB(f, nil, tweak...)
	w.sink.mu.Lock()
	w.sink.discard = true
	w.sink.mu.Unlock()
	w.icmp.mu.Lock()
	w.icmp.discard = true
	w.icmp.mu.Unlock()
	return w
}

func newWorldTB(tb testing.TB, t *testing.T, tweak ...func(*gate.Config)) *world {
	tb.Helper()
	a, b := socketpair(tb)
	w := &world{t: t, tb: tb, peer: b, dns: newFakeDNS(tb), hosts: &hostAddrs{}, icmp: newICMPNet(), sink: &memSink{},
		targets: map[netip.AddrPort]string{}, hold: map[netip.AddrPort]chan struct{}{}}
	w.hosts.set(hostPub)
	st, err := New(Config{
		Conn:     a,
		GuestMAC: guestMAC,
		Audit:    w.sink,
		ICMP:     w.icmp.open,
		gateConfig: func(c *gate.Config) {
			c.HostAddrs = w.hosts.read
			c.DialContext = w.dial
			c.Limits.DialTimeout = 2 * time.Second
			for _, f := range tweak {
				f(c)
			}
		},
	})
	if err != nil {
		tb.Fatal(err)
	}
	w.st = st
	tb.Cleanup(func() {
		st.Stop()
		_ = b.Close()
	})
	return w
}

func (w *world) dial(ctx context.Context, network, address string) (net.Conn, error) {
	ap, err := netip.ParseAddrPort(address)
	if err != nil {
		return nil, err
	}
	w.mu.Lock()
	target := w.targets[ap]
	hold := w.hold[ap]
	fake := w.conns[ap]
	w.mu.Unlock()
	if fake != nil {
		return fake, nil
	}
	if target == "" {
		return nil, fmt.Errorf("no fake destination %s", address)
	}
	if hold != nil {
		select {
		case <-hold:
		case <-ctx.Done():
			return nil, ctx.Err()
		}
	}
	var d net.Dialer
	return d.DialContext(ctx, network, target)
}

// route maps the public dst to a loopback target.
func (w *world) route(dst netip.AddrPort, target string) {
	w.mu.Lock()
	w.targets[dst] = target
	w.mu.Unlock()
}

// tcpEcho listens on loopback, echoes, and is reached at dst.
func (w *world) tcpEcho(dst netip.AddrPort) {
	l, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		w.t.Fatal(err)
	}
	w.t.Cleanup(func() { _ = l.Close() })
	go func() {
		for {
			c, err := l.Accept()
			if err != nil {
				return
			}
			go func() { buf := make([]byte, 32<<10); _, _ = copyBuf(c, c, buf); _ = c.Close() }()
		}
	}()
	w.route(dst, l.Addr().String())
}

func copyBuf(dst net.Conn, src net.Conn, buf []byte) (int64, error) {
	var n int64
	for {
		k, err := src.Read(buf)
		if k > 0 {
			if _, werr := dst.Write(buf[:k]); werr != nil {
				return n, werr
			}
			n += int64(k)
		}
		if err != nil {
			return n, err
		}
	}
}

// udpEcho listens on loopback, echoes with a prefix, and is reached at
// dst; it returns the socket.
func (w *world) udpEcho(dst netip.AddrPort) *net.UDPConn {
	c, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		w.t.Fatal(err)
	}
	w.t.Cleanup(func() { _ = c.Close() })
	go func() {
		buf := make([]byte, 64<<10)
		for {
			n, from, err := c.ReadFromUDP(buf)
			if err != nil {
				return
			}
			_, _ = c.WriteToUDP(append([]byte("echo:"), buf[:n]...), from)
		}
	}()
	w.route(dst, c.LocalAddr().String())
	return c
}

// state is a state of mode for alpha, at the next generation.
func (w *world) state(mode Mode, entries ...policy.Entry) State {
	w.gen++
	s := State{Generation: w.gen, Mode: mode, Upstreams: []string{w.dns.addr}}
	if mode != ModeNone {
		s.Identity = alpha
	}
	if mode == ModeGated {
		allow := slices.Clone(entries)
		for i := range allow {
			if len(allow[i].Sets) == 0 {
				allow[i].Sets = []int{0}
			}
		}
		s.Gated = &policy.Policy{Version: policy.Version, Mode: "gated", Sets: []string{"test"}, Allow: allow}
	}
	return s
}

func (w *world) apply(s State) {
	if err := w.st.Apply(s); err != nil {
		tb := w.tb
		if tb == nil {
			tb = w.t
		}
		tb.Fatalf("Apply: %v", err)
	}
}

// up applies a state and starts the stack.
func (w *world) up(s State) {
	w.t.Helper()
	w.apply(s)
	if err := w.st.Start(); err != nil {
		w.t.Fatal(err)
	}
}

// --- the raw side ---

// send writes one frame as vfkit would.
func (w *world) send(frame []byte) {
	w.t.Helper()
	if _, err := w.peer.Write(frame); err != nil {
		w.t.Fatalf("send: %v", err)
	}
}

// recvIP reads frames until one carries an IPv4 packet pred accepts, or
// the timeout.
func (w *world) recvIP(timeout time.Duration, pred func(ipv4Packet) bool) (ipv4Packet, []byte, bool) {
	deadline := time.Now().Add(timeout)
	buf := make([]byte, MaxDatagram)
	for {
		_ = w.peer.SetReadDeadline(deadline)
		n, err := w.peer.Read(buf)
		if err != nil {
			return ipv4Packet{}, nil, false
		}
		f := append([]byte(nil), buf[:n]...)
		if n < ethHeaderLen || binary.BigEndian.Uint16(f[12:14]) != etherTypeIPv4 {
			continue
		}
		p, ok := parseIPv4(f[ethHeaderLen:])
		if ok && (pred == nil || pred(p)) {
			return p, f, true
		}
	}
}

// ethFrame wraps an IPv4 packet in a frame from the guest to the gateway.
func ethFrame(dstMAC net.HardwareAddr, ip []byte) []byte {
	f := make([]byte, ethHeaderLen, ethHeaderLen+len(ip))
	copy(f[0:6], dstMAC)
	copy(f[6:12], guestMAC)
	binary.BigEndian.PutUint16(f[12:14], etherTypeIPv4)
	return append(f, ip...)
}

func ipFrame(src, dst netip.Addr, proto uint8, payload []byte) []byte {
	return ethFrame(GatewayMAC, ipv4Header(src, dst, proto, 1, 0, false, payload))
}

func udpFrame(src, dst netip.AddrPort, payload []byte) []byte {
	return ipFrame(src.Addr(), dst.Addr(), protoUDP, buildUDP(src, dst, payload))
}

func echoFrame(src, dst netip.Addr, id, seq uint16, payload []byte) []byte {
	return ipFrame(src, dst, protoICMP, buildEcho(icmpEcho, id, seq, payload))
}

// tcpSYN is a SYN segment from src to dst.
func tcpSYN(src, dst netip.AddrPort) []byte {
	b := make([]byte, 20)
	binary.BigEndian.PutUint16(b[0:2], src.Port())
	binary.BigEndian.PutUint16(b[2:4], dst.Port())
	binary.BigEndian.PutUint32(b[4:8], 1000)
	b[12] = 5 << 4
	b[13] = 0x02 // SYN
	binary.BigEndian.PutUint16(b[14:16], 65535)
	binary.BigEndian.PutUint16(b[16:18], checksum(b, pseudoSum(src.Addr(), dst.Addr(), protoTCP, len(b))))
	return ipFrame(src.Addr(), dst.Addr(), protoTCP, b)
}

// tcpFlags is a TCP segment's flags (SYN 0x02, RST 0x04, ACK 0x10).
func tcpFlags(p ipv4Packet) byte {
	if p.proto != protoTCP || len(p.payload) < 20 {
		return 0
	}
	return p.payload[13]
}

// answerToSYN sends a SYN and reports what came back: "rst", "synack" or
// "" (nothing).
func (w *world) answerToSYN(src, dst netip.AddrPort) string {
	w.t.Helper()
	w.send(tcpSYN(src, dst))
	p, _, ok := w.recvIP(2*time.Second, func(p ipv4Packet) bool {
		return p.proto == protoTCP && p.src == dst.Addr() && binary.BigEndian.Uint16(p.payload[2:4]) == src.Port()
	})
	switch {
	case !ok:
		return ""
	case tcpFlags(p)&0x04 != 0:
		return "rst"
	case tcpFlags(p)&0x12 == 0x12:
		return "synack"
	}
	return fmt.Sprintf("flags %#x", tcpFlags(p))
}

// --- the guest side ---

// guest is a gVisor stack at GuestIP on vfkit's end.
type guest struct {
	s    *stack.Stack
	link *Link
}

func (w *world) startGuest(s State) *guest {
	w.t.Helper()
	w.up(s)
	return newGuest(w.t, w.peer)
}

func newGuest(t testing.TB, conn *net.UnixConn) *guest {
	t.Helper()
	link, err := newLink(conn, guestMAC, "", nil, nil)
	if err != nil {
		t.Fatal(err)
	}
	s := stack.New(stack.Options{
		NetworkProtocols:   []stack.NetworkProtocolFactory{ipv4.NewProtocol, arp.NewProtocol},
		TransportProtocols: []stack.TransportProtocolFactory{tcp.NewProtocol, udp.NewProtocol, icmp.NewProtocol4},
	})
	if terr := s.CreateNIC(1, link); terr != nil {
		t.Fatal(terr)
	}
	if terr := s.AddProtocolAddress(1, tcpip.ProtocolAddress{
		Protocol:          ipv4.ProtocolNumber,
		AddressWithPrefix: tcpip.AddressWithPrefix{Address: tcpAddr(GuestIP), PrefixLen: 24},
	}, stack.AddressProperties{}); terr != nil {
		t.Fatal(terr)
	}
	s.SetRouteTable([]tcpip.Route{{Destination: header.IPv4EmptySubnet, Gateway: tcpAddr(GatewayIP), NIC: 1}})
	link.start()
	t.Cleanup(func() { s.Close() })
	return &guest{s: s, link: link}
}

func (g *guest) dial(ctx context.Context, dst netip.AddrPort) (*gonet.TCPConn, error) {
	return gonet.DialContextTCP(ctx, g.s, tcpip.FullAddress{NIC: 1, Addr: tcpAddr(dst.Addr()), Port: dst.Port()}, ipv4.ProtocolNumber)
}

func (g *guest) mustDial(t *testing.T, dst netip.AddrPort) *gonet.TCPConn {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	c, err := g.dial(ctx, dst)
	if err != nil {
		t.Fatalf("dial %s: %v", dst, err)
	}
	t.Cleanup(func() { _ = c.Close() })
	return c
}

func (g *guest) udp(t *testing.T, dst netip.AddrPort) *gonet.UDPConn {
	t.Helper()
	c, err := gonet.DialUDP(g.s, nil, &tcpip.FullAddress{NIC: 1, Addr: tcpAddr(dst.Addr()), Port: dst.Port()}, ipv4.ProtocolNumber)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = c.Close() })
	return c
}

// exchange sends one datagram and waits for one.
func exchange(c net.Conn, msg []byte, timeout time.Duration) ([]byte, error) {
	if _, err := c.Write(msg); err != nil {
		return nil, err
	}
	_ = c.SetReadDeadline(time.Now().Add(timeout))
	buf := make([]byte, 64<<10)
	n, err := c.Read(buf)
	if err != nil {
		return nil, err
	}
	return buf[:n], nil
}

// lookup asks the guest's view of dst:53 (UDP) for name.
func lookup(t *testing.T, g *guest, dst netip.Addr, name string, qtype uint16) (*dns.Msg, error) {
	t.Helper()
	q := new(dns.Msg)
	q.SetQuestion(dns.Fqdn(name), qtype)
	raw, _ := q.Pack()
	c := g.udp(t, netip.AddrPortFrom(dst, 53))
	resp, err := exchange(c, raw, 3*time.Second)
	if err != nil {
		return nil, err
	}
	m := new(dns.Msg)
	if err := m.Unpack(resp); err != nil {
		return nil, err
	}
	return m, nil
}

// isReset reports whether err is the stack resetting the guest's
// connection.
// isReset reports an error from a reset: gonet says "connection reset by
// peer" for an established connection and "connection was refused" for a
// SYN answered with a reset.
func isReset(err error) bool {
	if err == nil {
		return false
	}
	e := err.Error()
	return strings.Contains(e, "connection reset") || strings.Contains(e, "connection refused") || strings.Contains(e, "connection was refused")
}

// --- the fake ICMP network ---

// icmpNet is the host's ICMP: every socket sees every echo reply (S0).
type icmpNet struct {
	mu     sync.Mutex
	socks  []*fakeICMP
	answer bool
	delay  time.Duration
	sent   []icmpSent
	// block makes every send block until a past write deadline or Close
	// (a socket under backpressure); blocked counts the sends that did.
	block   bool
	blocked atomic.Int32
	// discard records no send (a fuzz target's world).
	discard bool
}

type icmpSent struct {
	dst netip.Addr
	msg []byte
}

func newICMPNet() *icmpNet { return &icmpNet{answer: true} }

func (n *icmpNet) open() (ICMPConn, error) {
	c := &fakeICMP{net: n, in: make(chan icmpSent, 256), done: make(chan struct{}), cut: make(chan struct{})}
	n.mu.Lock()
	n.socks = append(n.socks, c)
	n.mu.Unlock()
	return c, nil
}

func (n *icmpNet) writes() []icmpSent {
	n.mu.Lock()
	defer n.mu.Unlock()
	return append([]icmpSent(nil), n.sent...)
}

// inject delivers msg from src to every socket.
func (n *icmpNet) inject(src netip.Addr, msg []byte) {
	n.mu.Lock()
	socks := append([]*fakeICMP(nil), n.socks...)
	n.mu.Unlock()
	for _, s := range socks {
		select {
		case s.in <- icmpSent{dst: src, msg: msg}:
		default:
		}
	}
}

type fakeICMP struct {
	net  *icmpNet
	in   chan icmpSent
	done chan struct{}
	once sync.Once

	mu  sync.Mutex
	cut chan struct{} // closed by a past write deadline
}

func (c *fakeICMP) SetWriteDeadline(t time.Time) error {
	c.mu.Lock()
	defer c.mu.Unlock()
	past := !t.After(time.Now())
	select {
	case <-c.cut:
		if !past {
			c.cut = make(chan struct{})
		}
	default:
		if past {
			close(c.cut)
		}
	}
	return nil
}

func (c *fakeICMP) WriteTo(msg []byte, dst netip.Addr) error {
	n := c.net
	n.mu.Lock()
	block := n.block
	n.mu.Unlock()
	if block {
		c.mu.Lock()
		cut := c.cut
		c.mu.Unlock()
		n.blocked.Add(1)
		select {
		case <-cut:
			return os.ErrDeadlineExceeded
		case <-c.done:
			return net.ErrClosed
		}
	}
	n.mu.Lock()
	if !n.discard {
		n.sent = append(n.sent, icmpSent{dst: dst, msg: append([]byte(nil), msg...)})
	}
	answer, delay := n.answer, n.delay
	n.mu.Unlock()
	if !answer {
		return nil
	}
	m, ok := parseEcho(msg)
	if !ok {
		return nil
	}
	reply := buildEcho(icmpEchoReply, m.id, m.seq, m.payload)
	go func() {
		time.Sleep(delay)
		n.inject(dst, reply)
	}()
	return nil
}

func (c *fakeICMP) ReadFrom(buf []byte) (int, netip.Addr, error) {
	select {
	case m := <-c.in:
		return copy(buf, m.msg), m.dst, nil
	case <-c.done:
		return 0, netip.Addr{}, net.ErrClosed
	}
}

func (c *fakeICMP) KernelID() (uint16, bool) { return 0, false }

func (c *fakeICMP) Close() error {
	c.once.Do(func() { close(c.done) })
	return nil
}

// pingRaw sends an echo request from the guest and reports whether a
// reply with the guest's id, seq and payload came back from dst.
func (w *world) pingRaw(dst netip.Addr, id, seq uint16, payload []byte, timeout time.Duration) bool {
	w.t.Helper()
	w.send(echoFrame(GuestIP, dst, id, seq, payload))
	p, _, ok := w.recvIP(timeout, func(p ipv4Packet) bool {
		m, ok := parseEcho(p.payload)
		return p.proto == protoICMP && ok && m.typ == icmpEchoReply && m.id == id && m.seq == seq
	})
	if !ok {
		return false
	}
	m, _ := parseEcho(p.payload)
	if p.src != dst || p.dst != GuestIP || string(m.payload) != string(payload) {
		w.t.Fatalf("echo reply from %s to %s with payload %q", p.src, p.dst, m.payload)
	}
	return true
}

// eventually polls cond for up to d.
func eventually(d time.Duration, cond func() bool) bool {
	deadline := time.Now().Add(d)
	for time.Now().Before(deadline) {
		if cond() {
			return true
		}
		time.Sleep(10 * time.Millisecond)
	}
	return cond()
}

// timeWaits counts the stack's TCP endpoints in TIME_WAIT.
func (w *world) timeWaits() int {
	n := 0
	for _, ep := range w.st.S.RegisteredEndpoints() {
		if te, ok := ep.(*tcp.Endpoint); ok && tcp.EndpointState(te.State()) == tcp.StateTimeWait {
			n++
		}
	}
	return n
}
