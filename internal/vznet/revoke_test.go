package vznet

import (
	"encoding/binary"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"os"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"golang.org/x/sys/unix"
)

// What a state change and Stop revoke while I/O is in progress (the C2
// review's five findings).

// tcpSeg is a guest TCP segment with seq, ack and flags.
func tcpSeg(src, dst netip.AddrPort, seq, ack uint32, flags byte) []byte {
	b := make([]byte, 20)
	binary.BigEndian.PutUint16(b[0:2], src.Port())
	binary.BigEndian.PutUint16(b[2:4], dst.Port())
	binary.BigEndian.PutUint32(b[4:8], seq)
	binary.BigEndian.PutUint32(b[8:12], ack)
	b[12] = 5 << 4
	b[13] = flags
	binary.BigEndian.PutUint16(b[14:16], 65535)
	binary.BigEndian.PutUint16(b[16:18], checksum(b, pseudoSum(src.Addr(), dst.Addr(), protoTCP, len(b))))
	return ipFrame(src.Addr(), dst.Addr(), protoTCP, b)
}

// resetFor waits for an RST to the guest's port.
func (w *world) resetFor(port uint16, d time.Duration) bool {
	_, _, ok := w.recvIP(d, func(p ipv4Packet) bool {
		return p.proto == protoTCP && binary.BigEndian.Uint16(p.payload[2:4]) == port && tcpFlags(p)&0x04 != 0
	})
	return ok
}

// 1. Admitted handshakes whose final ACK the guest withholds end at the
// state change that revokes them, before Apply returns, and free the
// forwarder: a SYN after the change gets its reset at once, though the
// forwarder was full.
func TestRevocationEndsPendingHandshakes(t *testing.T) {
	w := newWorld(t)
	w.tcpEcho(ap(pubA, 7))
	w.up(w.state(ModeIsolated))
	// The first handshake's SYN-ACK is kept: its final ACK, sent after the
	// change, is the one that would have completed it.
	isn := w.synAckISN(ap(GuestIP, 10000), ap(pubA, 7))
	for i := 1; i < tcpMaxInFlight; i++ {
		w.send(tcpSYN(ap(GuestIP, uint16(10000+i)), ap(pubA, 7)))
	}
	if !eventually(20*time.Second, func() bool { return w.st.pendingHandshakes() == tcpMaxInFlight }) {
		t.Fatalf("%d handshakes pending, want %d", w.st.pendingHandshakes(), tcpMaxInFlight)
	}
	// Saturated: one more SYN is dropped by the forwarder.
	drops := w.st.S.Stats().TCP.ForwardMaxInFlightDrop.Value()
	w.send(tcpSYN(ap(GuestIP, 20000), ap(pubA, 7)))
	if !eventually(2*time.Second, func() bool { return w.st.S.Stats().TCP.ForwardMaxInFlightDrop.Value() > drops }) {
		t.Fatal("the forwarder was not full")
	}
	drain(w)

	start := time.Now()
	w.apply(w.state(ModeNone))
	if el := time.Since(start); el > time.Second {
		t.Fatalf("Apply took %v", el)
	}
	if n := w.st.pendingHandshakes(); n != 0 {
		t.Fatalf("%d handshakes outlived the state change", n)
	}
	drain(w)
	if got := w.answerToSYN(ap(GuestIP, 20001), ap(pubA, 7)); got != "rst" {
		t.Fatalf("a SYN after the change: %q, want an immediate reset", got)
	}
	// An old handshake's final ACK, sent now, is reset.
	w.send(tcpSeg(ap(GuestIP, 10000), ap(pubA, 7), 1001, isn+1, 0x10))
	if !w.resetFor(10000, 2*time.Second) {
		t.Fatal("the withheld ACK, sent after the change, was not reset")
	}
}

func TestStopEndsPendingHandshakes(t *testing.T) {
	w := newWorld(t)
	w.tcpEcho(ap(pubA, 7))
	w.up(w.state(ModeIsolated))
	for i := 0; i < 50; i++ {
		w.send(tcpSYN(ap(GuestIP, uint16(10000+i)), ap(pubA, 7)))
	}
	if !eventually(5*time.Second, func() bool { return w.st.pendingHandshakes() == 50 }) {
		t.Fatalf("%d pending", w.st.pendingHandshakes())
	}
	start := time.Now()
	w.st.Stop()
	if el := time.Since(start); el > time.Second {
		t.Fatalf("Stop took %v", el)
	}
	if n := w.st.pendingHandshakes(); n != 0 {
		t.Fatalf("%d handshakes outlived Stop", n)
	}
}

// A handshake the guest never completes ends at handshakeWait.
func TestHandshakeTimeIsBounded(t *testing.T) {
	const wait, slack = 200 * time.Millisecond, 400 * time.Millisecond
	w := newWorld(t)
	w.st.handshakeWait = wait
	w.tcpEcho(ap(pubA, 7))
	w.up(w.state(ModeIsolated))
	start := time.Now()
	isn := w.synAckISN(ap(GuestIP, 40100), ap(pubA, 7))
	if !eventually(2*time.Second, func() bool { return w.st.pendingHandshakes() == 0 }) {
		t.Fatal("the handshake outlived handshakeWait")
	}
	if el := time.Since(start); el > wait+slack {
		t.Fatalf("the handshake ended after %v, want about the configured %v", el, wait)
	}
	drain(w)
	w.send(tcpSeg(ap(GuestIP, 40100), ap(pubA, 7), 1001, isn+1, 0x10))
	if !w.resetFor(40100, 2*time.Second) {
		t.Fatal("the late ACK was not reset")
	}
}

// 2. An ICMP send blocked on the host's socket blocks neither Apply nor
// Stop, and the blocked echo is never sent.
func TestBlockedICMPSendDoesNotBlockApplyOrStop(t *testing.T) {
	w := newWorld(t)
	w.icmp.mu.Lock()
	w.icmp.block = true
	w.icmp.mu.Unlock()
	w.up(w.state(ModeIsolated))
	w.send(echoFrame(GuestIP, pubA, 1, 1, []byte("p")))
	if !eventually(2*time.Second, func() bool { return w.icmp.blocked.Load() == 1 }) {
		t.Fatal("the send did not block")
	}
	done := make(chan struct{})
	go func() { w.apply(w.state(ModeIsolated)); close(done) }()
	select {
	case <-done:
	case <-time.After(time.Second):
		t.Fatal("Apply blocked behind an ICMP send")
	}
	if w.st.icmp.outstanding() != 0 || len(w.icmp.writes()) != 0 || w.st.Counters.ICMPRelayed.Load() != 0 {
		t.Fatal("the blocked echo was relayed")
	}
	w.send(echoFrame(GuestIP, pubA, 1, 2, []byte("p")))
	if !eventually(2*time.Second, func() bool { return w.icmp.blocked.Load() == 2 }) {
		t.Fatal("the second send did not block")
	}
	stopped := make(chan struct{})
	go func() { w.st.Stop(); close(stopped) }()
	select {
	case <-stopped:
	case <-time.After(time.Second):
		t.Fatal("Stop blocked behind an ICMP send")
	}
	// The second echo's send is cut short too (it ends, dropped), and
	// nothing reaches the socket after Stop.
	if !eventually(2*time.Second, func() bool { return w.st.Counters.ICMPDropped.Load() == 2 }) {
		t.Fatalf("%d echoes dropped, want both blocked sends cut short", w.st.Counters.ICMPDropped.Load())
	}
	if len(w.icmp.writes()) != 0 || w.st.Counters.ICMPRelayed.Load() != 0 {
		t.Fatal("the echo blocked at Stop was relayed")
	}
}

// blockConn is a flow's socket whose sends block (a socket under
// backpressure). With deadlines, a send returns at its write deadline;
// without, only Close ends it.
type blockConn struct {
	deadlines bool
	release   chan struct{} // a send completes once per value, when set
	entered   atomic.Int32
	sent      atomic.Int32
	once      sync.Once
	done      chan struct{}

	mu sync.Mutex
	dl time.Time
	// firstAt and firstDL are when the first send began and the write
	// deadline it was given.
	firstAt, firstDL time.Time
}

func newBlockConn(deadlines bool) *blockConn {
	return &blockConn{deadlines: deadlines, done: make(chan struct{})}
}

func (c *blockConn) Write(b []byte) (int, error) {
	first := c.entered.Add(1) == 1
	c.mu.Lock()
	dl := c.dl
	if first {
		c.firstAt, c.firstDL = time.Now(), dl
	}
	c.mu.Unlock()
	var timeout <-chan time.Time
	if c.deadlines && !dl.IsZero() {
		t := time.NewTimer(time.Until(dl))
		defer t.Stop()
		timeout = t.C
	}
	select {
	case <-c.done:
		return 0, net.ErrClosed
	case <-timeout:
		return 0, os.ErrDeadlineExceeded
	case <-c.release:
		c.sent.Add(1)
		return len(b), nil
	}
}

func (c *blockConn) Read([]byte) (int, error) { <-c.done; return 0, net.ErrClosed }
func (c *blockConn) Close() error             { c.once.Do(func() { close(c.done) }); return nil }
func (c *blockConn) isClosed() bool           { return closed(c.done) }
func (c *blockConn) LocalAddr() net.Addr      { return &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)} }
func (c *blockConn) RemoteAddr() net.Addr     { return &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)} }
func (c *blockConn) SetDeadline(t time.Time) error {
	return c.SetWriteDeadline(t)
}
func (c *blockConn) SetReadDeadline(time.Time) error { return nil }
func (c *blockConn) SetWriteDeadline(t time.Time) error {
	c.mu.Lock()
	c.dl = t
	c.mu.Unlock()
	return nil
}

func (w *world) fakeConn(dst netip.AddrPort, c net.Conn) {
	w.mu.Lock()
	if w.conns == nil {
		w.conns = map[netip.AddrPort]net.Conn{}
	}
	w.conns[dst] = c
	w.mu.Unlock()
	w.route(dst, "fake")
}

// 3. A flow whose send is blocked is still checked once a second: when
// its peer becomes a host address the socket is closed within the bound,
// and the pending datagrams are never sent.
func TestBlockedUDPSendStillChecked(t *testing.T) {
	w := newWorld(t)
	dst := ap(pubA, 9999)
	bc := newBlockConn(false)
	w.fakeConn(dst, bc)
	w.up(w.state(ModeIsolated))
	w.send(udpFrame(ap(GuestIP, 30000), dst, []byte("one")))
	w.send(udpFrame(ap(GuestIP, 30000), dst, []byte("two")))
	if !eventually(2*time.Second, func() bool { return bc.entered.Load() == 1 }) {
		t.Fatal("the send did not block")
	}
	w.hosts.set(pubA)
	start := time.Now()
	if !eventually(3*time.Second, func() bool { return bc.isClosed() && w.st.udp.count() == 0 }) {
		t.Fatal("the flow outlived its peer becoming a host address")
	}
	if el := time.Since(start); el > udpRecheck+500*time.Millisecond {
		t.Fatalf("closed after %v, past the one-second bound", el)
	}
	if bc.sent.Load() != 0 || w.st.Counters.UDPRelayed.Load() != 0 {
		t.Fatal("a pending datagram was sent")
	}
}

// A send is bounded by the next check: it times out, its datagram is
// dropped and the flow goes on.
func TestUDPSendBoundedByTheNextCheck(t *testing.T) {
	w := newWorld(t)
	w.st.udp.recheck = 200 * time.Millisecond
	dst := ap(pubA, 9999)
	bc := newBlockConn(true)
	w.fakeConn(dst, bc)
	w.up(w.state(ModeIsolated))
	w.send(udpFrame(ap(GuestIP, 30000), dst, []byte("one")))
	w.send(udpFrame(ap(GuestIP, 30000), dst, []byte("two")))
	if !eventually(2*time.Second, func() bool { return bc.entered.Load() == 2 }) {
		t.Fatal("the first send did not time out")
	}
	bc.mu.Lock()
	given := bc.firstDL.Sub(bc.firstAt)
	bc.mu.Unlock()
	if given <= 0 || given > w.st.udp.recheck {
		t.Fatalf("the first send's deadline was %v away, want at most the configured check interval %v", given, w.st.udp.recheck)
	}
	if w.st.Counters.UDPDropped.Load() < 1 || w.st.udp.count() != 1 {
		t.Fatalf("dropped %d, flows %d", w.st.Counters.UDPDropped.Load(), w.st.udp.count())
	}
}

// fakeClock is a settable clock.
type fakeClock struct {
	mu sync.Mutex
	t  time.Time
}

func (c *fakeClock) now() time.Time { c.mu.Lock(); defer c.mu.Unlock(); return c.t }
func (c *fakeClock) add(d time.Duration) {
	c.mu.Lock()
	c.t = c.t.Add(d)
	c.mu.Unlock()
}

// 4. A flow idle past its timeout (a sleep) is not revived by traffic that
// beats the overdue check: a guest datagram opens a new flow, and a reply
// is dropped and ends the flow.
func TestIdleFlowNotRevivedByTraffic(t *testing.T) {
	w := newWorld(t)
	clock := &fakeClock{t: time.Now()}
	w.st.udp.now = clock.now
	w.st.udp.recheck = time.Hour // the check is overdue: traffic comes first
	dst := ap(pubA, 9999)
	echo := w.udpEcho(dst)
	w.up(w.state(ModeIsolated))
	src := ap(GuestIP, 30000)
	fromPeer := func(p ipv4Packet) bool { return p.proto == protoUDP && p.src == pubA }

	w.send(udpFrame(src, dst, []byte("a")))
	if _, _, ok := w.recvIP(2*time.Second, fromPeer); !ok {
		t.Fatal("no reply")
	}
	old := w.st.udp.flowConn(30000, dst)
	clock.add(udpIdle + time.Second)
	w.send(udpFrame(src, dst, []byte("b")))
	if _, _, ok := w.recvIP(2*time.Second, fromPeer); !ok {
		t.Fatal("no reply on the new flow")
	}
	if n := w.st.Counters.UDPFlows.Load(); n != 2 {
		t.Fatalf("%d flows opened, want 2 (the idle one ended, a new one opened)", n)
	}
	if cur := w.st.udp.flowConn(30000, dst); cur == nil || cur == old {
		t.Fatal("the idle flow's socket was kept")
	}
	if _, err := old.Write([]byte("x")); err == nil {
		t.Fatal("the idle flow's socket is still open")
	}

	cur := w.st.udp.flowConn(30000, dst)
	clock.add(udpIdle + time.Second)
	_, _ = echo.WriteToUDP([]byte("late"), cur.LocalAddr().(*net.UDPAddr))
	if _, _, ok := w.recvIP(500*time.Millisecond, fromPeer); ok {
		t.Fatal("a reply revived a flow idle past its timeout")
	}
	if !eventually(time.Second, func() bool { return w.st.udp.count() == 0 }) {
		t.Fatal("the idle flow stayed")
	}
}

// pauseEmit holds the next relay reply between its check and its
// emission; it returns a channel closed when one is held and the release.
func pauseEmit(t *testing.T) (<-chan struct{}, func()) {
	reached := make(chan struct{})
	release := make(chan struct{})
	var once, rel sync.Once
	h := func() {
		once.Do(func() { close(reached) })
		<-release
	}
	beforeRelayEmit.Store(&h)
	free := func() { rel.Do(func() { close(release) }) }
	t.Cleanup(func() { free(); beforeRelayEmit.Store(nil) })
	return reached, free
}

// 5. A reply checked under generation N and paused is never emitted once
// N+1 is applied.
func TestPausedReplyDroppedAfterApply(t *testing.T) {
	t.Run("icmp", func(t *testing.T) {
		w := newWorld(t)
		w.up(w.state(ModeIsolated))
		reached, release := pauseEmit(t)
		w.send(echoFrame(GuestIP, pubA, 0x31, 1, []byte("p")))
		select {
		case <-reached:
		case <-time.After(2 * time.Second):
			t.Fatal("no reply reached emission")
		}
		w.apply(w.state(ModeNone))
		release()
		if w.pingRawReplyArrives(0x31, 1, 500*time.Millisecond) {
			t.Fatal("the paused reply was emitted after the state change")
		}
		if n := w.st.Counters.ICMPReplies.Load(); n != 0 {
			t.Fatalf("%d replies", n)
		}
	})
	t.Run("udp", func(t *testing.T) {
		w := newWorld(t)
		dst := ap(pubA, 9999)
		w.udpEcho(dst)
		w.up(w.state(ModeIsolated))
		reached, release := pauseEmit(t)
		w.send(udpFrame(ap(GuestIP, 30000), dst, []byte("a")))
		select {
		case <-reached:
		case <-time.After(2 * time.Second):
			t.Fatal("no reply reached emission")
		}
		w.apply(w.state(ModeIsolated)) // any later generation
		release()
		if _, _, ok := w.recvIP(500*time.Millisecond, func(p ipv4Packet) bool { return p.proto == protoUDP && p.src == pubA }); ok {
			t.Fatal("the paused reply was emitted after the state change")
		}
	})
}

// fillNIC fills vfkit's receive queue: every later write to the guest
// would block (a guest that stopped reading).
func fillNIC(t *testing.T, l *Link) {
	t.Helper()
	f := make([]byte, 60)
	copy(f[0:6], broadcastMAC[:])
	copy(f[6:12], GatewayMAC)
	binary.BigEndian.PutUint16(f[12:14], 0x88b5) // filler, not IPv4
	for i := 0; i < 100000; i++ {
		var werr error
		if err := l.rc.Control(func(fd uintptr) { _, werr = unix.Write(int(fd), f) }); err != nil {
			t.Fatal(err)
		}
		if errors.Is(werr, unix.EAGAIN) || errors.Is(werr, unix.ENOBUFS) {
			return
		}
		if werr != nil {
			t.Fatal(werr)
		}
	}
	t.Fatal("the queue did not fill")
}

// bigUDPPeer answers every datagram with a 65,000-byte one (45 fragments
// to the guest).
func bigUDPPeer(t *testing.T) string {
	pc, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = pc.Close() })
	// macOS refuses a UDP send larger than the socket's send buffer, which
	// defaults to net.inet.udp.maxdgram (9,216 bytes): without this the
	// reply is never sent there (EMSGSIZE) and nothing is fragmented.
	if err := pc.SetWriteBuffer(256 << 10); err != nil {
		t.Fatal(err)
	}
	go func() {
		buf := make([]byte, 2048)
		big := make([]byte, 65000)
		for {
			_, from, err := pc.ReadFromUDP(buf)
			if err != nil {
				return
			}
			_, _ = pc.WriteToUDP(big, from)
		}
	}()
	return pc.LocalAddr().String()
}

// strayFrom reads what is queued for the guest and reports whether any of
// it is IPv4 from src (a fragment of a stale reply).
func strayFrom(w *world, src netip.Addr, d time.Duration) bool {
	end := time.Now().Add(d)
	buf := make([]byte, MaxDatagram)
	for time.Now().Before(end) {
		_ = w.peer.SetReadDeadline(time.Now().Add(50 * time.Millisecond))
		n, err := w.peer.Read(buf)
		if err != nil {
			continue
		}
		if n >= ethHeaderLen+ipv4MinHeader && binary.BigEndian.Uint16(buf[12:14]) == 0x0800 {
			if p, ok := parseIPv4(buf[ethHeaderLen:n]); ok && p.src == src {
				return true
			}
		}
	}
	return false
}

// Re-review 1: a fragmented reply being written against a blocked NIC
// holds neither Apply nor Stop, and none of it reaches the guest after.
func TestBlockedFragmentedReplyDoesNotHoldTheChange(t *testing.T) {
	for _, how := range []string{"apply", "stop"} {
		t.Run(how, func(t *testing.T) {
			w := newWorld(t)
			dst := ap(pubA, 9999)
			w.route(dst, bigUDPPeer(t))
			w.up(w.state(ModeIsolated))
			fillNIC(t, w.st.Link)
			retries := w.st.Link.Stats.Retries.Load()
			w.send(udpFrame(ap(GuestIP, 30000), dst, []byte("big")))
			if !eventually(3*time.Second, func() bool { return w.st.Link.Stats.Retries.Load() > retries+100 }) {
				t.Fatal("the reply is not being written")
			}
			w.boundedBehindNIC(t, how+" behind a blocked reply", 500*time.Millisecond, func() error {
				if how == "apply" {
					return w.st.Apply(w.state(ModeNone))
				}
				w.st.Stop()
				return nil
			})
			if strayFrom(w, pubA, time.Second) {
				t.Fatal("a fragment of the stale reply reached the guest")
			}
		})
	}
}

// establish completes a raw handshake from the guest and returns once the
// stack holds the connection.
func (w *world) establish(src, dst netip.AddrPort) {
	w.t.Helper()
	isn := w.synAckISN(src, dst)
	w.send(tcpSeg(src, dst, 1001, isn+1, 0x10))
}

// synAckISN sends the guest's SYN and returns the stack's initial sequence
// number from its SYN-ACK.
func (w *world) synAckISN(src, dst netip.AddrPort) uint32 {
	w.t.Helper()
	w.send(tcpSYN(src, dst))
	p, _, ok := w.recvIP(2*time.Second, func(p ipv4Packet) bool {
		return p.proto == protoTCP && binary.BigEndian.Uint16(p.payload[2:4]) == src.Port() && tcpFlags(p)&0x12 == 0x12
	})
	if !ok {
		w.t.Fatalf("no SYN-ACK for %s", src)
	}
	return binary.BigEndian.Uint32(p.payload[4:8])
}

// boundedBehindNIC runs op (Apply or Stop against a blocked NIC) and
// fails unless it returns within limit. One that does not return at all is
// reported after a few seconds, and the NIC is then drained so that op,
// and the fixture's cleanup, can end.
func (w *world) boundedBehindNIC(t *testing.T, what string, limit time.Duration, op func() error) {
	t.Helper()
	done := make(chan error, 1)
	start := time.Now()
	go func() { done <- op() }()
	select {
	case err := <-done:
		if err != nil {
			t.Fatalf("%s: %v", what, err)
		}
		if el := time.Since(start); el > limit {
			t.Fatalf("%s took %v", what, el)
		}
	case <-time.After(5 * time.Second):
		stop := make(chan struct{})
		go func() {
			buf := make([]byte, MaxDatagram)
			for !closed(stop) {
				_ = w.peer.SetReadDeadline(time.Now().Add(50 * time.Millisecond))
				_, _ = w.peer.Read(buf)
			}
		}()
		select {
		case <-done:
		case <-time.After(10 * time.Second):
		}
		close(stop)
		t.Fatalf("%s did not return within 5s", what)
	}
}

// Revoking established connections against a blocked NIC (their resets
// cannot be written) holds neither Apply nor Stop. Each has its own
// fixture, with every connection established when the NIC fills.
func TestRevokingConnectionsAgainstABlockedNIC(t *testing.T) {
	for _, how := range []string{"apply", "stop"} {
		t.Run(how, func(t *testing.T) {
			w := newWorld(t)
			w.tcpEcho(ap(pubA, 7))
			w.up(w.state(ModeIsolated))
			const n = 20
			for i := 0; i < n; i++ {
				w.establish(ap(GuestIP, uint16(12000+i)), ap(pubA, 7))
			}
			if !eventually(3*time.Second, func() bool {
				return w.st.pendingHandshakes() == 0 && w.st.S.Stats().TCP.CurrentEstablished.Value() == n
			}) {
				t.Fatalf("%d established, want %d", w.st.S.Stats().TCP.CurrentEstablished.Value(), n)
			}
			fillNIC(t, w.st.Link)
			w.boundedBehindNIC(t, fmt.Sprintf("%s revoking %d connections against a blocked NIC", how, n), 500*time.Millisecond, func() error {
				if how == "apply" {
					return w.st.Apply(w.state(ModeNone))
				}
				w.st.Stop()
				return nil
			})
		})
	}
}

// Re-review 2: datagrams queued before a sleep are not sent through the
// expired flow when the writer runs before the checker.
func TestQueuedDatagramsNotSentAfterExpiry(t *testing.T) {
	w := newWorld(t)
	clock := &fakeClock{t: time.Now()}
	w.st.udp.now = clock.now
	w.st.udp.recheck = time.Hour // the checker never runs first
	dst := ap(pubA, 9999)
	bc := newBlockConn(false)
	bc.release = make(chan struct{})
	w.fakeConn(dst, bc)
	w.up(w.state(ModeIsolated))
	for _, m := range []string{"one", "two", "three"} {
		w.send(udpFrame(ap(GuestIP, 30000), dst, []byte(m)))
	}
	if !eventually(2*time.Second, func() bool { return bc.entered.Load() == 1 }) {
		t.Fatal("the writer did not start")
	}
	// The writer is paused in its first send with two queued; the clock
	// passes the idle timeout; the writer resumes.
	queued := func() int {
		w.st.udp.mu.Lock()
		defer w.st.udp.mu.Unlock()
		f := w.st.udp.flows[flowKey{guestPort: 30000, dst: dst}]
		if f == nil {
			return 0
		}
		return len(f.q)
	}
	if !eventually(2*time.Second, func() bool { return queued() == 2 }) {
		t.Fatalf("%d datagrams queued behind the paused send, want 2", queued())
	}
	clock.add(udpIdle + time.Second)
	select {
	case bc.release <- struct{}{}:
	case <-bc.done:
		t.Fatal("the flow's socket closed before the paused send was released")
	case <-time.After(2 * time.Second):
		t.Fatal("the paused send did not take its release")
	}
	if !eventually(2*time.Second, func() bool { return bc.isClosed() && w.st.udp.count() == 0 }) {
		t.Fatal("the expired flow stayed")
	}
	if n := bc.sent.Load(); n != 1 || bc.entered.Load() != 1 {
		t.Fatalf("%d sent, %d attempted after expiry: want only the first", n, bc.entered.Load())
	}
}

// Re-review 3: a handler paused between its dial and its registration
// never answers with a SYN-ACK once the state change that revoked it has
// returned.
func TestHandshakeRegistrationAfterRevocation(t *testing.T) {
	w := newWorld(t)
	w.tcpEcho(ap(pubA, 7))
	w.up(w.state(ModeIsolated))
	reached := make(chan struct{})
	release := make(chan struct{})
	var once, rel sync.Once
	h := func() { once.Do(func() { close(reached) }); <-release }
	afterConnect.Store(&h)
	free := func() { rel.Do(func() { close(release) }) }
	t.Cleanup(func() { free(); afterConnect.Store(nil) })

	src := ap(GuestIP, 40200)
	w.send(tcpSYN(src, ap(pubA, 7)))
	select {
	case <-reached:
	case <-time.After(2 * time.Second):
		t.Fatal("the handler did not reach registration")
	}
	w.apply(w.state(ModeNone))
	free()
	p, _, ok := w.recvIP(time.Second, func(p ipv4Packet) bool {
		return p.proto == protoTCP && binary.BigEndian.Uint16(p.payload[2:4]) == src.Port()
	})
	if !ok || tcpFlags(p)&0x04 == 0 {
		t.Fatalf("answer flags %#x (ok %v), want a reset", tcpFlags(p), ok)
	}
	if _, _, ok := w.recvIP(500*time.Millisecond, func(p ipv4Packet) bool {
		return p.proto == protoTCP && binary.BigEndian.Uint16(p.payload[2:4]) == src.Port() && tcpFlags(p)&0x12 == 0x12
	}); ok {
		t.Fatal("a SYN-ACK for a revoked reservation")
	}
	if w.st.pendingHandshakes() != 0 {
		t.Fatal("the handshake registered")
	}
}

// slowCloseConn is a blockConn whose Close waits for the test: a flow's
// socket caught being closed.
type slowCloseConn struct {
	*blockConn
	closing chan struct{} // closed when Close is entered
	release chan struct{}
	enter   sync.Once
	free    sync.Once
}

func newSlowCloseConn() *slowCloseConn {
	return &slowCloseConn{blockConn: newBlockConn(false), closing: make(chan struct{}), release: make(chan struct{})}
}

// unblock lets Close finish (idempotent: the test's path and its cleanup
// both call it).
func (c *slowCloseConn) unblock() { c.free.Do(func() { close(c.release) }) }

func (c *slowCloseConn) Close() error {
	c.enter.Do(func() { close(c.closing) })
	<-c.release
	return c.blockConn.Close()
}

// A flow being retired (its peer no longer allowed, or idle past its
// timeout) stays visible to a state change until its socket is closed:
// closeAll does not return while a retiring flow's socket is still open,
// so no queued datagram leaves after the change.
func TestRetiringUDPFlowVisibleToRevocation(t *testing.T) {
	closeAllWaits := func(t *testing.T, w *world, sc *slowCloseConn) {
		t.Helper()
		select {
		case <-sc.closing:
		case <-time.After(5 * time.Second):
			t.Fatal("the flow was not retired")
		}
		done := make(chan struct{})
		go func() {
			w.st.udp.closeAll()
			close(done)
		}()
		select {
		case <-done:
			t.Fatal("closeAll returned with a retiring flow's socket still open")
		case <-time.After(200 * time.Millisecond):
		}
		sc.unblock()
		select {
		case <-done:
		case <-time.After(5 * time.Second):
			t.Fatal("closeAll did not return once the socket closed")
		}
		if !sc.isClosed() {
			t.Fatal("the retired flow's socket is open")
		}
	}
	t.Run("peer no longer allowed", func(t *testing.T) {
		w := newWorld(t)
		w.st.udp.recheck = 50 * time.Millisecond
		dst := ap(pubA, 9999)
		sc := newSlowCloseConn()
		t.Cleanup(sc.unblock) // a failed assertion never leaves the reader blocked in Close
		w.fakeConn(dst, sc)
		w.up(w.state(ModeIsolated))
		w.send(udpFrame(ap(GuestIP, 30000), dst, []byte("one")))
		if !eventually(2*time.Second, func() bool { return sc.entered.Load() == 1 }) {
			t.Fatal("the send did not start")
		}
		w.hosts.set(pubA) // the checker retires the flow
		closeAllWaits(t, w, sc)
	})
	t.Run("idle past its timeout", func(t *testing.T) {
		w := newWorld(t)
		clock := &fakeClock{t: time.Now()}
		w.st.udp.now = clock.now
		w.st.udp.recheck = time.Hour
		dst := ap(pubA, 9999)
		sc := newSlowCloseConn()
		t.Cleanup(sc.unblock) // a failed assertion never leaves the reader blocked in Close
		w.fakeConn(dst, sc)
		w.up(w.state(ModeIsolated))
		src := ap(GuestIP, 30000)
		w.send(udpFrame(src, dst, []byte("one")))
		if !eventually(2*time.Second, func() bool { return sc.entered.Load() == 1 }) {
			t.Fatal("the send did not start")
		}
		w.fakeConn(dst, newBlockConn(false)) // the replacement flow's socket
		clock.add(udpIdle + time.Second)
		w.send(udpFrame(src, dst, []byte("two"))) // retires the idle flow
		closeAllWaits(t, w, sc)
	})
}
