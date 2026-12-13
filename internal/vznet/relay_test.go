package vznet

import (
	"encoding/binary"
	"fmt"
	"net"
	"net/netip"
	"runtime"
	"testing"
	"time"

	"github.com/charliek/shed/internal/gate/policy"
	"gvisor.dev/gvisor/pkg/tcpip"
	"gvisor.dev/gvisor/pkg/tcpip/transport/tcp"
)

// The UDP relay's security cases and caps, the ICMP relay's, and what a
// state change revokes.

// A live UDP flow whose peer becomes one of the host's addresses is closed
// within the once-a-second check (V21).
func TestUDPFlowClosedWhenItsPeerBecomesAHostAddress(t *testing.T) {
	w := newWorld(t)
	echo := w.udpEcho(ap(pubA, 9999))
	g := w.startGuest(w.state(ModeIsolated))
	c := g.udp(t, ap(pubA, 9999))
	if got, err := exchange(c, []byte("a"), 3*time.Second); err != nil || string(got) != "echo:a" {
		t.Fatalf("%q, %v", got, err)
	}
	relay := w.st.udp.flowConn(c.LocalAddr().(*net.UDPAddr).AddrPort().Port(), ap(pubA, 9999))
	if relay == nil {
		t.Fatal("no flow")
	}
	w.hosts.set(hostPub, pubA)
	if !eventually(3*time.Second, func() bool { return w.st.udp.count() == 0 }) {
		t.Fatal("the flow outlived its peer becoming a host address")
	}
	// The peer's datagrams no longer reach the guest, and a new flow to it
	// is refused.
	_, _ = echo.WriteToUDP([]byte("late"), relay.LocalAddr().(*net.UDPAddr))
	if got, err := exchange(c, []byte("b"), 500*time.Millisecond); err == nil {
		t.Fatalf("answered %q after the peer became a host address", got)
	}
	if w.st.udp.count() != 0 {
		t.Fatal("a new flow to a host address")
	}
}

// Replies are accepted only from the connected peer.
func TestUDPRelayRepliesOnlyFromThePeer(t *testing.T) {
	w := newWorld(t)
	w.udpEcho(ap(pubA, 9999))
	g := w.startGuest(w.state(ModeIsolated))
	c := g.udp(t, ap(pubA, 9999))
	if _, err := exchange(c, []byte("a"), 3*time.Second); err != nil {
		t.Fatal(err)
	}
	relay := w.st.udp.flowConn(c.LocalAddr().(*net.UDPAddr).AddrPort().Port(), ap(pubA, 9999))
	stranger, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatal(err)
	}
	defer stranger.Close()
	_, _ = stranger.WriteToUDP([]byte("spoofed"), relay.LocalAddr().(*net.UDPAddr))
	_ = c.SetReadDeadline(time.Now().Add(500 * time.Millisecond))
	buf := make([]byte, 100)
	if n, err := c.Read(buf); err == nil {
		t.Fatalf("the guest got %q from a stranger", buf[:n])
	}
}

// At most 256 flows; a 64-datagram queue per flow; idle flows close.
func TestUDPRelayCaps(t *testing.T) {
	w := newWorld(t)
	w.udpEcho(ap(pubA, 9999))
	w.up(w.state(ModeIsolated))
	for i := 0; i < udpMaxFlows+40; i++ {
		w.send(udpFrame(ap(GuestIP, uint16(20000+i)), ap(pubA, 9999), []byte("x")))
	}
	if !eventually(3*time.Second, func() bool { return w.st.Counters.UDPFlows.Load() >= udpMaxFlows }) {
		t.Fatalf("%d flows", w.st.Counters.UDPFlows.Load())
	}
	time.Sleep(200 * time.Millisecond)
	if n := w.st.udp.count(); n != udpMaxFlows {
		t.Fatalf("%d flows, want the cap %d", n, udpMaxFlows)
	}
	if w.st.Counters.UDPFlows.Load() != udpMaxFlows {
		t.Fatalf("%d flows opened", w.st.Counters.UDPFlows.Load())
	}
}

func TestUDPRelayQueue(t *testing.T) {
	w := newWorld(t)
	sink, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatal(err)
	}
	defer sink.Close()
	dst := ap(pubA, 7777)
	w.route(dst, sink.LocalAddr().String())
	release := make(chan struct{})
	w.mu.Lock()
	w.hold[dst] = release
	w.mu.Unlock()
	w.up(w.state(ModeIsolated))
	for i := 0; i < udpQueueLen+30; i++ {
		w.send(udpFrame(ap(GuestIP, 30000), dst, binary.BigEndian.AppendUint16(nil, uint16(i))))
	}
	// The dial is held until the stack has taken the whole burst: the
	// queue's datagrams, and the 30 past it dropped.
	if !eventually(5*time.Second, func() bool { return w.st.Counters.UDPDropped.Load() == 30 }) {
		close(release)
		t.Fatalf("%d datagrams dropped while the dial was held, want 30", w.st.Counters.UDPDropped.Load())
	}
	close(release)
	got := 0
	buf := make([]byte, 100)
	for {
		_ = sink.SetReadDeadline(time.Now().Add(500 * time.Millisecond))
		if _, _, err := sink.ReadFromUDP(buf); err != nil {
			break
		}
		got++
	}
	if got != udpQueueLen {
		t.Fatalf("%d datagrams reached the peer, want the queue's %d", got, udpQueueLen)
	}
}

// A datagram checked under a state that a change has since replaced opens
// no flow: it would hold its key against the new state's datagrams until
// its dial failed.
func TestStaleDatagramOpensNoFlow(t *testing.T) {
	w := newWorld(t)
	dst := ap(pubA, 7777)
	w.route(dst, "127.0.0.1:9")
	release := make(chan struct{})
	t.Cleanup(func() { close(release) })
	w.mu.Lock()
	w.hold[dst] = release // every dial stays pending
	w.mu.Unlock()
	old := w.state(ModeIsolated)
	w.up(old)
	w.apply(w.state(ModeIsolated))
	w.st.udp.send(old.Generation, 30001, dst, []byte("stale"))
	if n := w.st.udp.count(); n != 0 {
		t.Fatalf("%d flows after a datagram of generation %d", n, old.Generation)
	}
	w.st.udp.send(w.gen, 30001, dst, []byte("current"))
	if n := w.st.udp.count(); n != 1 {
		t.Fatalf("%d flows for the current generation's datagram, want 1", n)
	}
}

func TestUDPRelayIdle(t *testing.T) {
	w := newWorld(t)
	w.st.udp.idle, w.st.udp.recheck = 300*time.Millisecond, 50*time.Millisecond
	w.udpEcho(ap(pubA, 9999))
	g := w.startGuest(w.state(ModeIsolated))
	if _, err := exchange(g.udp(t, ap(pubA, 9999)), []byte("a"), 3*time.Second); err != nil {
		t.Fatal(err)
	}
	if !eventually(2*time.Second, func() bool { return w.st.udp.count() == 0 }) {
		t.Fatal("the idle flow stayed")
	}
}

// The guard runs at every dial: a TCP dial and a new UDP flow read the
// host's addresses each time, and refuse while they cannot be read.
func TestGuardAtEveryDial(t *testing.T) {
	w := newWorld(t)
	w.tcpEcho(ap(pubA, 7))
	w.udpEcho(ap(pubB, 9999))
	g := w.startGuest(w.state(ModeIsolated))
	echoOnce(t, g.mustDial(t, ap(pubA, 7)), "first")
	w.hosts.set(pubA)
	refusedDial(t, g, ap(pubA, 7))
	w.hosts.set()
	echoOnce(t, g.mustDial(t, ap(pubA, 7)), "again")
	w.hosts.mu.Lock()
	w.hosts.fail = true
	w.hosts.mu.Unlock()
	refusedDial(t, g, ap(pubA, 7))
	if _, err := exchange(g.udp(t, ap(pubB, 9999)), []byte("x"), 500*time.Millisecond); err == nil {
		t.Fatal("a UDP flow while the host's addresses cannot be read")
	}
	// (Not pingRaw: the guest stack reads vfkit's socket here.)
	dropped := w.st.Counters.ICMPDropped.Load()
	w.send(echoFrame(GuestIP, pubA, 0x99, 1, []byte("g")))
	if !eventually(2*time.Second, func() bool { return w.st.Counters.ICMPDropped.Load() > dropped }) || len(w.icmp.writes()) != 0 {
		t.Fatal("an echo relayed while the host's addresses cannot be read")
	}
	w.hosts.mu.Lock()
	w.hosts.fail = false
	w.hosts.mu.Unlock()
	before := w.hosts.count()
	if _, err := exchange(g.udp(t, ap(pubB, 9999)), []byte("y"), 3*time.Second); err != nil {
		t.Fatalf("%v; flows %d opened %d dropped %d relayed %d hostreads %d", err, w.st.udp.count(), w.st.Counters.UDPFlows.Load(), w.st.Counters.UDPDropped.Load(), w.st.Counters.UDPRelayed.Load(), w.hosts.count()-before)
	}
	if w.hosts.count() == before {
		t.Fatal("the new flow did not read the host's addresses")
	}
}

// A state change revokes an open TCP connection that relied on what it
// removes (R14), closes every UDP flow and expires every ICMP match.
func TestStateChangeRevokes(t *testing.T) {
	t.Run("isolated", func(t *testing.T) {
		w := newWorld(t)
		w.tcpEcho(ap(allowed, 7))
		w.tcpEcho(ap(pubA, 7))
		w.udpEcho(ap(pubA, 9999))
		s := w.state(ModeIsolated)
		s.AllowCIDRs = []netip.Prefix{netip.MustParsePrefix("10.1.0.0/16")}
		g := w.startGuest(s)
		gone := g.mustDial(t, ap(allowed, 7))
		kept := g.mustDial(t, ap(pubA, 7))
		echoOnce(t, gone, "a")
		echoOnce(t, kept, "b")
		u := g.udp(t, ap(pubA, 9999))
		if _, err := exchange(u, []byte("x"), 3*time.Second); err != nil {
			t.Fatal(err)
		}
		w.icmp.mu.Lock()
		w.icmp.delay = 400 * time.Millisecond
		w.icmp.mu.Unlock()
		w.send(echoFrame(GuestIP, pubA, 0x42, 1, []byte("late")))
		if !eventually(time.Second, func() bool { return w.st.icmp.outstanding() == 1 }) {
			t.Fatal("no ICMP match")
		}

		w.apply(w.state(ModeIsolated)) // allow_cidrs removed
		_ = gone.SetReadDeadline(time.Now().Add(3 * time.Second))
		if _, err := gone.Read(make([]byte, 1)); !isReset(err) {
			t.Fatalf("the connection to the removed range: %v, want a reset", err)
		}
		echoOnce(t, kept, "still")
		if w.st.udp.count() != 0 || w.st.icmp.outstanding() != 0 {
			t.Fatalf("%d flows, %d matches after the state change", w.st.udp.count(), w.st.icmp.outstanding())
		}
		// The fake answers 400 ms after the request: after the change.
		time.Sleep(time.Second)
		if n := w.st.Counters.ICMPReplies.Load(); n != 0 {
			t.Fatalf("%d replies to an expired match reached the guest", n)
		}
		if len(w.icmp.writes()) != 1 {
			t.Fatal("the echo was not relayed before the change")
		}
	})
	t.Run("gated", func(t *testing.T) {
		w := newWorld(t)
		w.dns.setA("db.example.test", "203.0.113.20")
		w.tcpEcho(ap(pubB, 5432))
		g := w.startGuest(w.state(ModeGated, policy.Entry{Host: "db.example.test", Ports: []int{5432}}))
		if _, err := lookup(t, g, GatewayIP, "db.example.test", 1); err != nil {
			t.Fatal(err)
		}
		c := g.mustDial(t, ap(pubB, 5432))
		echoOnce(t, c, "a")
		w.apply(w.state(ModeGated, policy.Entry{Host: "api.example.test"}))
		_ = c.SetReadDeadline(time.Now().Add(3 * time.Second))
		if _, err := c.Read(make([]byte, 1)); !isReset(err) {
			t.Fatalf("after the rule's removal: %v, want a reset", err)
		}
	})
	t.Run("to none", func(t *testing.T) {
		w := newWorld(t)
		w.tcpEcho(ap(pubA, 7))
		g := w.startGuest(w.state(ModeIsolated))
		c := g.mustDial(t, ap(pubA, 7))
		echoOnce(t, c, "a")
		w.apply(w.state(ModeNone))
		_ = c.SetReadDeadline(time.Now().Add(3 * time.Second))
		if _, err := c.Read(make([]byte, 1)); !isReset(err) {
			t.Fatalf("%v, want a reset", err)
		}
		refusedDial(t, g, ap(pubA, 7))
	})
}

// pingRawReplyArrives waits for an echo reply with id and seq.
func (w *world) pingRawReplyArrives(id, seq uint16, d time.Duration) bool {
	_, ok := w.pingRawReply(id, seq, d)
	return ok
}

// pingRawReply waits for an echo reply with id and seq and returns its
// payload.
func (w *world) pingRawReply(id, seq uint16, d time.Duration) ([]byte, bool) {
	p, _, ok := w.recvIP(d, func(p ipv4Packet) bool {
		m, ok := parseEcho(p.payload)
		return p.proto == protoICMP && ok && m.typ == icmpEchoReply && m.id == id && m.seq == seq
	})
	if !ok {
		return nil, false
	}
	m, _ := parseEcho(p.payload)
	return m.payload, true
}

func TestApplyGenerationsAndRefusals(t *testing.T) {
	w := newWorld(t)
	w.up(w.state(ModeIsolated))
	stale := w.state(ModeIsolated)
	stale.Generation = 1
	if err := w.st.Apply(stale); err == nil {
		t.Fatal("a stale generation applied")
	}
	if _, gen := w.st.PolicyActive(); gen != 1 {
		t.Fatalf("generation %d", gen)
	}
	for name, s := range map[string]State{
		"unknown mode":           {Generation: 9, Mode: "open"},
		"gated without a policy": {Generation: 9, Mode: ModeGated, Identity: alpha},
		"isolated with a policy": {Generation: 9, Mode: ModeIsolated, Identity: alpha, Gated: &policy.Policy{Version: policy.Version, Mode: "gated"}},
		"no identity":            {Generation: 9, Mode: ModeIsolated},
		"allow_cidrs on gated":   {Generation: 9, Mode: ModeGated, Identity: alpha, Gated: &policy.Policy{Version: policy.Version, Mode: "gated"}, AllowCIDRs: []netip.Prefix{netip.MustParsePrefix("10.0.0.0/8")}},
		"a bad upstream":         {Generation: 9, Mode: ModeNone, Upstreams: []string{"resolver.example.test:53"}},
		"no generation":          {Mode: ModeNone},
		"nine upstreams":         {Generation: 9, Mode: ModeNone, Upstreams: []string{"1.1.1.1:53", "1.1.1.1:53", "1.1.1.1:53", "1.1.1.1:53", "1.1.1.1:53", "1.1.1.1:53", "1.1.1.1:53", "1.1.1.1:53", "1.1.1.1:53"}},
		"an IPv6 allow range":    {Generation: 9, Mode: ModeIsolated, Identity: alpha, AllowCIDRs: []netip.Prefix{netip.MustParsePrefix("fd00::/8")}},
	} {
		t.Run(name, func(t *testing.T) {
			if err := w.st.Apply(s); err == nil {
				t.Error("applied")
			}
		})
	}
	if active, gen := w.st.PolicyActive(); !active || gen != 1 {
		t.Fatalf("active %v generation %d after refusals", active, gen)
	}
	// A policy the gate refuses (version 1, which it no longer reads)
	// leaves the shed closed, not active.
	bad := w.state(ModeGated)
	bad.Gated = &policy.Policy{Version: 1, Mode: "gated"}
	if err := w.st.Apply(bad); err == nil {
		t.Fatal("a refused policy applied cleanly")
	}
	if active, gen := w.st.PolicyActive(); active || gen != bad.Generation {
		t.Fatalf("active %v generation %d after a refused policy", active, gen)
	}
	w.tcpEcho(ap(pubA, 7))
	if got := w.answerToSYN(ap(GuestIP, 40005), ap(pubA, 7)); got != "rst" {
		t.Fatalf("SYN under a refused policy: %s", got)
	}
}

// Stop resets every guest connection before it returns (A5) and closes
// the relays.
func TestStopResetsGuestConnections(t *testing.T) {
	w := newWorld(t)
	w.tcpEcho(ap(pubA, 7))
	w.udpEcho(ap(pubA, 9999))
	g := w.startGuest(w.state(ModeIsolated))
	var conns []net.Conn
	for i := 0; i < 5; i++ {
		c := g.mustDial(t, ap(pubA, 7))
		echoOnce(t, c, "x")
		conns = append(conns, c)
	}
	if _, err := exchange(g.udp(t, ap(pubA, 9999)), []byte("x"), 3*time.Second); err != nil {
		t.Fatal(err)
	}
	w.st.Stop()
	for i, c := range conns {
		_ = c.SetReadDeadline(time.Now().Add(2 * time.Second))
		if _, err := c.Read(make([]byte, 1)); !isReset(err) {
			t.Fatalf("connection %d after Stop: %v, want a reset", i, err)
		}
	}
	if w.st.udp.count() != 0 {
		t.Fatal("a flow survived Stop")
	}
	if err := w.st.Apply(w.state(ModeIsolated)); err == nil {
		t.Fatal("Apply after Stop")
	}
}

// TIME_WAIT is one second on the stack's side.
func TestTimeWait(t *testing.T) {
	w := newWorld(t)
	var tw tcpip.TCPTimeWaitTimeoutOption
	if terr := w.st.S.TransportProtocolOption(tcp.ProtocolNumber, &tw); terr != nil || tw != tcpip.TCPTimeWaitTimeoutOption(TimeWait) {
		t.Fatalf("TIME_WAIT option %v, %v", tw, terr)
	}
	l, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer l.Close()
	// The upstream closes first, so the stack's side of the guest's
	// connection closes first and holds TIME_WAIT.
	go func() {
		for {
			c, err := l.Accept()
			if err != nil {
				return
			}
			_ = c.Close()
		}
	}()
	w.route(ap(pubA, 8), l.Addr().String())
	g := w.startGuest(w.state(ModeIsolated))
	c := g.mustDial(t, ap(pubA, 8))
	_ = c.SetReadDeadline(time.Now().Add(3 * time.Second))
	_, _ = c.Read(make([]byte, 1))
	_ = c.Close()
	if !eventually(time.Second, func() bool { return w.timeWaits() > 0 }) {
		t.Skip("no TIME_WAIT endpoint seen on the stack's side")
	}
	start := time.Now()
	if !eventually(5*time.Second, func() bool { return w.timeWaits() == 0 }) {
		t.Fatal("TIME_WAIT outlived 5 s")
	}
	if el := time.Since(start); el > 3*time.Second {
		t.Fatalf("TIME_WAIT lasted %v", el)
	}
}

// No buffer growth over 100k dropped UDP datagrams (P4: the custom
// handler keeps no packet reference).
func TestNoBufferGrowthOnDroppedUDP(t *testing.T) {
	w := newWorld(t)
	w.up(w.state(ModeGated))
	f := udpFrame(ap(GuestIP, 40000), ap(pubA, 443), make([]byte, 1200))
	heap := func() uint64 {
		runtime.GC()
		var m runtime.MemStats
		runtime.ReadMemStats(&m)
		return m.HeapInuse
	}
	for i := 0; i < 1000; i++ {
		w.st.Link.deliver(f)
	}
	before := heap()
	for i := 0; i < 100000; i++ {
		w.st.Link.deliver(f)
	}
	after := heap()
	if after > before+16<<20 {
		t.Fatalf("heap grew from %d to %d over 100k dropped datagrams", before, after)
	}
	t.Logf("heap %d → %d bytes over 100k dropped datagrams", before, after)
}

// --- the ICMP relay ---

// Two relays' pings with the same identifier and sequence never cross:
// every socket sees every reply, and each relay keeps only its own (the
// payloads tell whose reply each guest got).
func TestICMPRelaysNeverCross(t *testing.T) {
	shared := newICMPNet()
	w1, w2 := newWorldICMP(t, shared), newWorldICMP(t, shared)
	w1.up(w1.state(ModeIsolated))
	w2.up(w2.state(ModeIsolated))
	payload := func(n, i int) []byte { return []byte(fmt.Sprintf("relay %d round %d", n, i)) }
	for i := 0; i < 10; i++ {
		for n, w := range []*world{w1, w2} {
			w.send(echoFrame(GuestIP, pubA, 0x77, uint16(i), payload(n, i)))
		}
		for n, w := range []*world{w1, w2} {
			got, ok := w.pingRawReply(0x77, uint16(i), 2*time.Second)
			if !ok {
				t.Fatalf("round %d: relay %d got no reply", i, n)
			}
			if want := payload(n, i); string(got) != string(want) {
				t.Fatalf("round %d: relay %d's guest got %q, want %q", i, n, got, want)
			}
			if w.pingRawReplyArrives(0x77, uint16(i), 200*time.Millisecond) {
				t.Fatalf("round %d: relay %d got its reply twice (the other's crossed)", i, n)
			}
		}
	}
	ws := shared.writes()
	seen := map[[2]uint16]bool{}
	for _, s := range ws {
		m, _ := parseEcho(s.msg)
		if m.id == 0x77 && m.seq < 10 {
			t.Errorf("a relay sent the guest's own identifier and sequence")
		}
		seen[[2]uint16{m.id, m.seq}] = true
	}
	if len(seen) != len(ws) {
		t.Fatalf("%d requests with %d distinct identifier and sequence pairs", len(ws), len(seen))
	}
}

func newWorldICMP(t *testing.T, n *icmpNet) *world {
	w := newWorld(t)
	w.st.icmp.open = n.open
	w.icmp = n
	return w
}

// A reply from another address, of another type, or after the deadline is
// dropped.
func TestICMPRelayDropsWhatDoesNotMatch(t *testing.T) {
	w := newWorld(t)
	w.st.icmp.deadline = 200 * time.Millisecond
	w.icmp.answer = false
	w.up(w.state(ModeIsolated))
	w.send(echoFrame(GuestIP, pubA, 0x55, 1, []byte("p")))
	if !eventually(time.Second, func() bool { return len(w.icmp.writes()) == 1 }) {
		t.Fatal("not relayed")
	}
	m, _ := parseEcho(w.icmp.writes()[0].msg)
	w.icmp.inject(pubB, buildEcho(icmpEchoReply, m.id, m.seq, m.payload))            // another address
	w.icmp.inject(pubA, buildEcho(icmpEcho, m.id, m.seq, m.payload))                 // a request
	w.icmp.inject(pubA, buildEcho(icmpEchoReply, m.id+1, m.seq, m.payload))          // another id
	w.icmp.inject(pubA, buildICMP(icmpUnreachable, 1, 0, []byte("not an echo...."))) // an error
	if w.pingRawReplyArrives(0x55, 1, 300*time.Millisecond) {
		t.Fatal("a non-matching reply reached the guest")
	}
	time.Sleep(200 * time.Millisecond) // past the deadline
	w.icmp.inject(pubA, buildEcho(icmpEchoReply, m.id, m.seq, m.payload))
	if w.pingRawReplyArrives(0x55, 1, 300*time.Millisecond) {
		t.Fatal("a late reply reached the guest")
	}
}

// At most 16 requests outstanding and 20 a second.
func TestICMPRelayCaps(t *testing.T) {
	t.Run("outstanding", func(t *testing.T) {
		w := newWorld(t)
		w.icmp.answer = false
		w.up(w.state(ModeIsolated))
		for i := 0; i < 30; i++ {
			w.send(echoFrame(GuestIP, pubA, 1, uint16(i), []byte("p")))
		}
		time.Sleep(500 * time.Millisecond)
		if n := len(w.icmp.writes()); n != icmpMaxPending {
			t.Fatalf("%d sent, want %d outstanding at most", n, icmpMaxPending)
		}
	})
	t.Run("per second", func(t *testing.T) {
		w := newWorld(t)
		// The relay's clock stands still: every request falls in one
		// window until the test moves it.
		clock := &fakeClock{t: time.Now()}
		w.st.icmp.now = clock.now
		w.up(w.state(ModeIsolated))
		handled := func() uint64 { return w.st.Counters.ICMPRelayed.Load() + w.st.Counters.ICMPDropped.Load() }
		burst := func(from, n int) {
			t.Helper()
			before := handled()
			for i := from; i < from+n; i++ {
				w.send(echoFrame(GuestIP, pubA, 1, uint16(i), []byte("p")))
				// Each request is handled and its answer has freed its
				// slot before the next, so only the per-second cap (never
				// the outstanding one) can drop a request.
				if !eventually(5*time.Second, func() bool {
					return handled()-before == uint64(i-from+1) && w.st.icmp.outstanding() == 0
				}) {
					t.Fatalf("request %d: %d of %d handled, %d outstanding", i, handled()-before, i-from+1, w.st.icmp.outstanding())
				}
			}
		}
		burst(0, 40)
		if n := len(w.icmp.writes()); n != icmpPerSecond {
			t.Fatalf("%d sent within one second, want %d", n, icmpPerSecond)
		}
		clock.add(time.Second)
		burst(40, 5)
		if n := len(w.icmp.writes()); n != icmpPerSecond+5 {
			t.Fatalf("%d sent once the next second began, want %d", n, icmpPerSecond+5)
		}
	})
}

// The real unprivileged socket (skipped where the kernel refuses it: on
// Linux only a group in ping_group_range may open one). It pings loopback
// directly (the relay's guard refuses loopback; the live [vz] suite pings
// out through the relay) and checks what the relay relies on: the reply
// comes back to the socket with the identifier the socket reports.
func TestICMPRealSocket(t *testing.T) {
	c, err := ListenICMP()
	if err != nil {
		t.Skipf("unprivileged ICMP is not available here: %v", err)
	}
	defer c.Close()
	id, seq := randomU16(), randomU16()
	if kid, ok := c.KernelID(); ok {
		id = kid
	}
	lo := netip.MustParseAddr("127.0.0.1")
	if err := c.WriteTo(buildEcho(icmpEcho, id, seq, []byte("real")), lo); err != nil {
		t.Skipf("send: %v", err)
	}
	done := make(chan struct{})
	defer close(done)
	go func() {
		select {
		case <-done:
		case <-time.After(3 * time.Second):
			_ = c.Close()
		}
	}()
	buf := make([]byte, 1500)
	for {
		n, from, err := c.ReadFrom(buf)
		if err != nil {
			t.Fatalf("no reply: %v", err)
		}
		m, ok := parseEcho(buf[:n])
		if ok && m.typ == icmpEchoReply && m.seq == seq {
			if m.id != id || from != lo || string(m.payload) != "real" {
				t.Fatalf("reply id %#x from %s payload %q, want id %#x from %s", m.id, from, m.payload, id, lo)
			}
			return
		}
	}
}
