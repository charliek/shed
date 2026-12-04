package vznet

import (
	"crypto/rand"
	"encoding/binary"
	"errors"
	"net"
	"net/netip"
	"runtime"
	"sync"
	"time"

	"golang.org/x/net/icmp"
)

// The ICMP relay (isolated only, plan 044 V22 and A7). An echo request
// from the guest to an address other than the gateway's is checked by the
// gate's guard and, if allowed, rebuilt as a new echo request with a
// relay-chosen identifier and sequence (fresh and unpredictable for each
// request) and the guest's payload, sent from an unprivileged datagram ICMP
// socket. Only an echo reply from the request's destination carrying the
// relay's identifier and sequence is passed back, with the guest's own
// identifier, sequence and payload restored. Every ICMP socket on the host
// sees every echo reply (S0), so a reply meant for another relay is
// dropped silently. A match expires at its deadline and at every state
// change.

const (
	// icmpMaxPayload is the largest echo payload relayed: one unfragmented
	// packet at the MTU.
	icmpMaxPayload = MTU - ipv4MinHeader - icmpHeaderLen
	icmpDeadline   = 5 * time.Second
	icmpMaxPending = 16
	icmpPerSecond  = 20
	// icmpWriteWait bounds one send on the host's socket.
	icmpWriteWait = time.Second
)

// ICMPConn is the host's datagram ICMP socket.
type ICMPConn interface {
	// WriteTo sends one ICMP message to dst.
	WriteTo(msg []byte, dst netip.Addr) error
	// ReadFrom reads one ICMP message (no IP header) and its sender.
	ReadFrom(buf []byte) (int, netip.Addr, error)
	// KernelID is the identifier the kernel writes on every echo request
	// the socket sends, when it rewrites it (Linux ping sockets use the
	// socket's port); false when the request's own is kept (macOS).
	KernelID() (uint16, bool)
	// SetWriteDeadline bounds WriteTo; a past deadline makes a blocked
	// WriteTo return.
	SetWriteDeadline(t time.Time) error
	Close() error
}

// ListenICMP opens an unprivileged datagram ICMP socket ("udp4"): no
// privilege on macOS; on Linux only for a group in ping_group_range.
func ListenICMP() (ICMPConn, error) {
	c, err := icmp.ListenPacket("udp4", "0.0.0.0")
	if err != nil {
		return nil, err
	}
	return &hostICMP{c: c}, nil
}

type hostICMP struct{ c *icmp.PacketConn }

func (h *hostICMP) WriteTo(msg []byte, dst netip.Addr) error {
	_, err := h.c.WriteTo(msg, &net.UDPAddr{IP: dst.AsSlice()})
	return err
}

func (h *hostICMP) ReadFrom(buf []byte) (int, netip.Addr, error) {
	n, from, err := h.c.ReadFrom(buf)
	if err != nil {
		return 0, netip.Addr{}, err
	}
	var a netip.Addr
	switch v := from.(type) {
	case *net.UDPAddr:
		a, _ = netip.AddrFromSlice(v.IP)
	case *net.IPAddr:
		a, _ = netip.AddrFromSlice(v.IP)
	}
	return n, a.Unmap(), nil
}

func (h *hostICMP) KernelID() (uint16, bool) {
	if runtime.GOOS != "linux" {
		return 0, false
	}
	if ua, ok := h.c.LocalAddr().(*net.UDPAddr); ok {
		return uint16(ua.Port), true
	}
	return 0, false
}

func (h *hostICMP) SetWriteDeadline(t time.Time) error { return h.c.SetWriteDeadline(t) }

func (h *hostICMP) Close() error { return h.c.Close() }

// echoKey is what a reply must carry to match: the request's destination
// and the relay's identifier and sequence.
type echoKey struct {
	dst     netip.Addr
	id, seq uint16
}

// echoReq is the guest's request a match restores.
type echoReq struct {
	gen      uint64 // the state the request was relayed under
	id, seq  uint16
	payload  []byte
	deadline time.Time
}

// icmpRelay is one stack's relay.
type icmpRelay struct {
	st       *Stack
	open     func() (ICMPConn, error)
	deadline time.Duration
	now      func() time.Time

	mu      sync.Mutex
	conn    ICMPConn
	pending map[echoKey]echoReq
	window  time.Time // start of the current second
	sent    int       // requests sent in it
	closed  bool
	// writing counts the sends in progress, made outside both locks;
	// a state change cuts them short (a past write deadline) and waits.
	writing sync.WaitGroup
}

func newICMPRelay(st *Stack, open func() (ICMPConn, error)) *icmpRelay {
	if open == nil {
		open = ListenICMP
	}
	return &icmpRelay{st: st, open: open, deadline: icmpDeadline, now: time.Now, pending: map[echoKey]echoReq{}}
}

// randomU16 is an unpredictable 16-bit value.
func randomU16() uint16 {
	var b [2]byte
	_, _ = rand.Read(b[:])
	return binary.BigEndian.Uint16(b[:])
}

// rebuildRequest is the guest's echo request (an ICMP message) checked for
// relaying: type 8 code 0, a valid checksum, a payload that fits one
// packet.
func rebuildRequest(msg []byte) (echoMsg, bool) {
	m, ok := parseEcho(msg)
	if !ok || m.typ != icmpEcho || len(m.payload) > icmpMaxPayload {
		return echoMsg{}, false
	}
	return m, true
}

// request relays the guest's echo request to dst, if the state that was
// current at gen still holds, the guard allows dst and the caps leave room.
// It runs off the link's read loop. The match is registered under the
// stack's state lock and the relay's; the send is made after both are
// released, bounded by icmpWriteWait, and a state change cuts it short.
func (r *icmpRelay) request(gen uint64, dst netip.Addr, req echoMsg) {
	st := r.st
	if err := st.gate.CheckDestination(GuestIP, dst); err != nil {
		st.Counters.ICMPDropped.Add(1)
		return
	}
	payload := append([]byte(nil), req.payload...)
	c, key, ok := r.register(gen, dst, req, payload)
	if !ok {
		st.Counters.ICMPDropped.Add(1)
		return
	}
	err := c.WriteTo(buildEcho(icmpEcho, key.id, key.seq, payload), dst)
	r.writing.Done()
	if err != nil {
		r.mu.Lock()
		delete(r.pending, key)
		r.mu.Unlock()
		st.Counters.ICMPDropped.Add(1)
		return
	}
	st.Counters.ICMPRelayed.Add(1)
}

// register checks the state and the caps and registers the match; it
// returns the socket to send on, with a send counted in writing.
func (r *icmpRelay) register(gen uint64, dst netip.Addr, req echoMsg, payload []byte) (ICMPConn, echoKey, bool) {
	st := r.st
	// A state applied meanwhile (applying is set under the state lock
	// before anything is revoked) wins.
	st.mu.RLock()
	defer st.mu.RUnlock()
	if st.gen != gen || st.applying || st.mode != ModeIsolated {
		return nil, echoKey{}, false
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.closed {
		return nil, echoKey{}, false
	}
	now := r.now()
	r.expireLocked(now)
	if now.Sub(r.window) >= time.Second {
		r.window, r.sent = now, 0
	}
	if len(r.pending) >= icmpMaxPending || r.sent >= icmpPerSecond {
		return nil, echoKey{}, false
	}
	if r.conn == nil {
		c, err := r.open()
		if err != nil {
			st.logf("vznet: icmp relay: open the host's ICMP socket: %v", err)
			return nil, echoKey{}, false
		}
		r.conn = c
		go r.readLoop(c)
	}
	id, seq := randomU16(), randomU16()
	if kid, ok := r.conn.KernelID(); ok {
		id = kid
	}
	key := echoKey{dst: dst, id: id, seq: seq}
	if _, dup := r.pending[key]; dup {
		return nil, echoKey{}, false
	}
	r.sent++
	r.pending[key] = echoReq{gen: gen, id: req.id, seq: req.seq, payload: payload, deadline: now.Add(r.deadline)}
	// The deadline is set under r.mu, so a reset's past deadline (also
	// under r.mu) always comes after it.
	_ = r.conn.SetWriteDeadline(now.Add(icmpWriteWait))
	r.writing.Add(1)
	return r.conn, key, true
}

func (r *icmpRelay) expireLocked(now time.Time) {
	for k, v := range r.pending {
		if !now.Before(v.deadline) {
			delete(r.pending, k)
		}
	}
}

// readLoop passes matching replies back to the guest until c is closed.
func (r *icmpRelay) readLoop(c ICMPConn) {
	buf := make([]byte, 64<<10)
	for {
		n, from, err := c.ReadFrom(buf)
		if err != nil {
			if errors.Is(err, net.ErrClosed) {
				return
			}
			r.mu.Lock()
			gone := r.closed || r.conn != c
			r.mu.Unlock()
			if gone {
				return
			}
			time.Sleep(10 * time.Millisecond)
			continue
		}
		r.reply(buf[:n], from)
	}
}

// reply handles one message the host's socket received.
func (r *icmpRelay) reply(msg []byte, from netip.Addr) {
	m, ok := parseEcho(msg)
	if !ok || m.typ != icmpEchoReply {
		return
	}
	key := echoKey{dst: from, id: m.id, seq: m.seq}
	r.mu.Lock()
	req, ok := r.pending[key]
	if ok {
		delete(r.pending, key)
	}
	live := ok && r.now().Before(req.deadline)
	r.mu.Unlock()
	if !live {
		return // another relay's, a late one, or a stranger's
	}
	if r.st.emitFor(req.gen, from, GuestIP, protoICMP, buildEcho(icmpEchoReply, req.id, req.seq, req.payload)) {
		r.st.Counters.ICMPReplies.Add(1)
	}
}

// pastDeadline makes a blocked send return.
var pastDeadline = time.Unix(1, 0)

// reset expires every match and cuts short every send in progress (a
// state change, with applying set: nothing new registers meanwhile).
func (r *icmpRelay) reset() {
	r.mu.Lock()
	r.pending = map[echoKey]echoReq{}
	if r.conn != nil {
		_ = r.conn.SetWriteDeadline(pastDeadline)
	}
	r.mu.Unlock()
	r.writing.Wait()
}

// close expires every match and closes the socket.
func (r *icmpRelay) close() {
	r.mu.Lock()
	r.closed = true
	r.pending = map[echoKey]echoReq{}
	c := r.conn
	r.conn = nil
	if c != nil {
		_ = c.SetWriteDeadline(pastDeadline)
	}
	r.mu.Unlock()
	if c != nil {
		_ = c.Close()
	}
	r.writing.Wait()
}

// outstanding is the number of matches waiting (tests).
func (r *icmpRelay) outstanding() int {
	r.mu.Lock()
	defer r.mu.Unlock()
	return len(r.pending)
}
