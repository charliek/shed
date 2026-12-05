package vznet

import (
	"errors"
	"fmt"
	"net"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"time"

	"golang.org/x/sys/unix"
	"gvisor.dev/gvisor/pkg/buffer"
	"gvisor.dev/gvisor/pkg/tcpip"
	"gvisor.dev/gvisor/pkg/tcpip/header"
	"gvisor.dev/gvisor/pkg/tcpip/stack"
)

// vfkitHello is the datagram vfkit sends first on its NIC socket.
const vfkitHello = "VFKT"

// maxPending bounds the VFKT senders remembered before vfkit's pid is
// known.
const maxPending = 8

// writeRetry bounds how long a frame waits for room in the peer's receive
// buffer (macOS answers ENOBUFS instead of blocking; Linux EAGAIN on the
// non-blocking socket) before it is dropped, as a NIC drops.
const writeRetry = time.Second

// LinkStats counts the link's frames.
type LinkStats struct {
	RxFrames, TxFrames atomic.Uint64
	// RxDropped: frames refused before the stack (size, the inbound
	// filter); PeerDropped: datagrams from a sender other than the peer, or
	// before it is known (P7); TxDropped: frames not sent.
	RxDropped, PeerDropped, TxDropped atomic.Uint64
	Retries                           atomic.Uint64
}

// Link is a gVisor link endpoint over a datagram socket that speaks
// vfkit's protocol (one Ethernet frame per datagram) and is bound to one
// peer (P7).
//
// A socket that is already connected (a restarted child inherits the
// holder's) keeps its peer. Otherwise the peer is learned from the first
// datagram, which must be exactly "VFKT" from a socket in the shed's
// socket directory named for the registered vfkit (vfkit-<pid hex>-<rand
// hex>.sock); anything else is dropped and the peer stays unset. Every
// datagram after is accepted only from the peer: one a stranger queued
// before the socket was connected is dropped too.
type Link struct {
	conn    *net.UnixConn
	rc      syscall.RawConn
	mac     tcpip.LinkAddress
	inbound func([]byte) bool
	logf    func(string, ...any)
	Stats   LinkStats

	dispatcher atomic.Pointer[stack.NetworkDispatcher]
	started    atomic.Bool
	closed     atomic.Bool
	// hurry: a state change is in progress; a write that would block is
	// dropped at once instead of retried (the guest is not reading, and
	// the change must not wait on it).
	hurry atomic.Bool
	done  chan struct{}

	peerMu   sync.Mutex
	dir      string
	vfkitPID int
	pending  map[int]string
	peer     string // set once, before havePeer
	havePeer atomic.Bool
}

// newLink wraps conn. dir is the shed's socket directory, inbound (nil:
// none) the filter every frame passes before the stack sees it.
func newLink(conn *net.UnixConn, mac net.HardwareAddr, dir string, inbound func([]byte) bool, logf func(string, ...any)) (*Link, error) {
	rc, err := conn.SyscallConn()
	if err != nil {
		return nil, err
	}
	if logf == nil {
		logf = func(string, ...any) {}
	}
	l := &Link{conn: conn, rc: rc, mac: tcpip.LinkAddress(mac), inbound: inbound, logf: logf,
		done: make(chan struct{}), dir: filepath.Clean(dir), pending: map[int]string{}}
	var peer unix.Sockaddr
	var perr error
	if err := rc.Control(func(fd uintptr) { peer, perr = unix.Getpeername(int(fd)) }); err != nil {
		return nil, err
	}
	switch {
	case perr == nil:
		// Connected: a socketpair's peer is unnamed (""), as are the
		// datagrams it sends.
		if u, ok := peer.(*unix.SockaddrUnix); ok {
			l.peer = sockName(u.Name)
		}
		l.havePeer.Store(true)
	case errors.Is(perr, unix.ENOTCONN):
	default:
		return nil, fmt.Errorf("vznet: the NIC socket's peer: %w", perr)
	}
	return l, nil
}

// Peer is the peer's socket path, and whether it is known.
func (l *Link) Peer() (string, bool) {
	if !l.havePeer.Load() {
		return "", false
	}
	return l.peer, true
}

// SetVfkitPID registers vfkit's pid (P7): a VFKT already received from its
// socket connects the link now, and a later one is checked against it.
func (l *Link) SetVfkitPID(pid int) {
	l.peerMu.Lock()
	defer l.peerMu.Unlock()
	if l.havePeer.Load() || pid <= 0 {
		return
	}
	l.vfkitPID = pid
	if path, ok := l.pending[pid]; ok {
		l.connectLocked(path)
	}
	l.pending = map[int]string{}
}

// offer handles a datagram that arrived before the peer was known.
func (l *Link) offer(data []byte, from string) {
	l.Stats.PeerDropped.Add(1)
	if string(data) != vfkitHello {
		l.logf("vznet: P7: dropped a %d-byte datagram from %q before vfkit's hello; the peer stays unset", len(data), from)
		return
	}
	pid, ok := vfkitPIDFromPath(l.dir, from)
	if !ok {
		l.logf("vznet: P7: dropped a hello from %q: not a vfkit socket in %s", from, l.dir)
		return
	}
	l.peerMu.Lock()
	defer l.peerMu.Unlock()
	switch {
	case l.havePeer.Load():
	case l.vfkitPID == 0:
		if _, ok := l.pending[pid]; ok || len(l.pending) < maxPending {
			l.pending[pid] = from
		}
	case pid != l.vfkitPID:
		l.logf("vznet: P7: dropped a hello from %q: vfkit's pid is %d", from, l.vfkitPID)
	default:
		l.connectLocked(from)
	}
}

// connectLocked connects the socket to path and makes it the peer (peerMu
// held).
func (l *Link) connectLocked(path string) {
	var cerr error
	if err := l.rc.Control(func(fd uintptr) { cerr = unix.Connect(int(fd), &unix.SockaddrUnix{Name: path}) }); err != nil {
		cerr = err
	}
	if cerr != nil {
		l.logf("vznet: P7: connect to %q: %v; the peer stays unset", path, cerr)
		return
	}
	l.peer = path
	l.havePeer.Store(true)
	l.logf("vznet: P7: the NIC's peer is %q", path)
}

// sockName is a socket's name as received: "" for an unnamed one (Linux
// reports an unnamed peer as the empty abstract name "@").
func sockName(n string) string {
	if n == "@" {
		return ""
	}
	return n
}

// vfkitPIDFromPath is the pid a vfkit socket path in dir names
// (vfkit-<pid hex>-<rand hex>.sock).
func vfkitPIDFromPath(dir, path string) (int, bool) {
	if path == "" || filepath.Dir(filepath.Clean(path)) != dir {
		return 0, false
	}
	name, ok := strings.CutSuffix(filepath.Base(path), ".sock")
	if !ok {
		return 0, false
	}
	name, ok = strings.CutPrefix(name, "vfkit-")
	if !ok {
		return 0, false
	}
	pidHex, randHex, ok := strings.Cut(name, "-")
	if !ok || !isHex(pidHex) || !isHex(randHex) {
		return 0, false
	}
	pid, err := strconv.ParseUint(pidHex, 16, 31)
	if err != nil || pid == 0 {
		return 0, false
	}
	return int(pid), true
}

func isHex(s string) bool {
	if s == "" || len(s) > 16 {
		return false
	}
	for _, c := range s {
		if !strings.ContainsRune("0123456789abcdefABCDEF", c) {
			return false
		}
	}
	return true
}

// start begins reading the socket. The caller decides when: the stack
// reads nothing before it holds a state.
func (l *Link) start() {
	if l.started.CompareAndSwap(false, true) {
		go l.readLoop()
	}
}

func (l *Link) readLoop() {
	defer close(l.done)
	buf := make([]byte, MaxDatagram+1)
	for {
		n, from, err := l.conn.ReadFromUnix(buf)
		if err != nil {
			if l.closed.Load() || errors.Is(err, net.ErrClosed) {
				return
			}
			l.logf("vznet: link read: %v", err)
			time.Sleep(10 * time.Millisecond)
			continue
		}
		name := ""
		if from != nil {
			name = sockName(from.Name)
		}
		if !l.havePeer.Load() {
			l.offer(buf[:n], name)
			continue
		}
		if name != l.peer {
			l.Stats.PeerDropped.Add(1)
			continue
		}
		l.deliver(buf[:n])
	}
}

// deliver passes one received frame to the stack, through the inbound
// filter.
func (l *Link) deliver(b []byte) {
	if len(b) < ethHeaderLen || len(b) > maxFrame {
		l.Stats.RxDropped.Add(1)
		return
	}
	frame := make([]byte, len(b))
	copy(frame, b)
	if l.inbound != nil && !l.inbound(frame) {
		l.Stats.RxDropped.Add(1)
		return
	}
	d := l.dispatcher.Load()
	if d == nil || *d == nil {
		l.Stats.RxDropped.Add(1)
		return
	}
	l.Stats.RxFrames.Add(1)
	proto := header.Ethernet(frame).Type()
	pkt := stack.NewPacketBuffer(stack.PacketBufferOptions{Payload: buffer.MakeWithData(frame)})
	if l.ParseHeader(pkt) {
		(*d).DeliverNetworkPacket(proto, pkt)
	}
	pkt.DecRef()
}

// write sends one frame, waiting a bounded time for room.
// errOutputCancelled is a write given up because its output was revoked.
var errOutputCancelled = errors.New("vznet: output revoked")

func (l *Link) write(b []byte, cancel <-chan struct{}) error {
	var deadline time.Time
	for spins := 0; ; spins++ {
		if cancel != nil && closed(cancel) {
			return errOutputCancelled
		}
		var werr error
		if err := l.rc.Control(func(fd uintptr) { _, werr = unix.Write(int(fd), b) }); err != nil {
			return err
		}
		switch {
		case werr == nil:
			return nil
		case errors.Is(werr, unix.ENOBUFS), errors.Is(werr, unix.EAGAIN), errors.Is(werr, unix.EINTR):
		default:
			return werr
		}
		if l.hurry.Load() {
			return werr // a state change: one attempt, no retries
		}
		l.Stats.Retries.Add(1)
		if l.closed.Load() {
			return net.ErrClosed
		}
		if spins < 64 {
			continue
		}
		if deadline.IsZero() {
			deadline = time.Now().Add(writeRetry)
		} else if time.Now().After(deadline) {
			return werr
		}
		time.Sleep(20 * time.Microsecond)
	}
}

// The stack.LinkEndpoint methods.

// MTU is the link's MTU.
func (l *Link) MTU() uint32 { return MTU }

// SetMTU does nothing: the MTU is fixed.
func (l *Link) SetMTU(uint32) {}

// MaxHeaderLength is the Ethernet header's.
func (l *Link) MaxHeaderLength() uint16 { return header.EthernetMinimumSize }

// LinkAddress is the stack's MAC.
func (l *Link) LinkAddress() tcpip.LinkAddress { return l.mac }

// SetLinkAddress does nothing: the MAC is fixed (P5).
func (l *Link) SetLinkAddress(tcpip.LinkAddress) {}

// Wait is the stack's wait for the link's goroutines.
//
// It does not wait for the read loop: the stack calls it under its own
// lock, which a frame being delivered may need. Stack.Stop closes the link
// and waits for the read loop (waitReader) before the stack's Wait.
func (l *Link) Wait() {}

// waitReader waits for the read loop to end (after Close).
func (l *Link) waitReader() {
	if l.started.Load() {
		<-l.done
	}
}

// ARPHardwareType is Ethernet's.
func (l *Link) ARPHardwareType() header.ARPHardwareType { return header.ARPHardwareEther }

// SetOnCloseAction is not used.
func (l *Link) SetOnCloseAction(func()) {}

// Capabilities: the link needs neighbour resolution (ARP).
func (l *Link) Capabilities() stack.LinkEndpointCapabilities {
	return stack.CapabilityResolutionRequired
}

// IsAttached reports whether a dispatcher is attached.
func (l *Link) IsAttached() bool {
	d := l.dispatcher.Load()
	return d != nil && *d != nil
}

// Attach attaches the stack (reading starts at start).
func (l *Link) Attach(d stack.NetworkDispatcher) { l.dispatcher.Store(&d) }

// Close closes the socket (this process's copy of it).
func (l *Link) Close() {
	if l.closed.CompareAndSwap(false, true) {
		_ = l.conn.Close()
	}
}

// AddHeader writes the Ethernet header.
func (l *Link) AddHeader(pkt *stack.PacketBuffer) {
	eth := header.Ethernet(pkt.LinkHeader().Push(header.EthernetMinimumSize))
	eth.Encode(&header.EthernetFields{
		SrcAddr: pkt.EgressRoute.LocalLinkAddress,
		DstAddr: pkt.EgressRoute.RemoteLinkAddress,
		Type:    pkt.NetworkProtocolNumber,
	})
}

// ParseHeader consumes the Ethernet header.
func (l *Link) ParseHeader(pkt *stack.PacketBuffer) bool {
	_, ok := pkt.LinkHeader().Consume(header.EthernetMinimumSize)
	return ok
}

var framePool = sync.Pool{New: func() any { b := make([]byte, 0, MaxDatagram); return &b }}

// WritePackets sends each packet as one datagram. A frame that cannot be
// sent is dropped (counted), as a NIC drops it; TCP retransmits.
func (l *Link) WritePackets(pkts stack.PacketBufferList) (int, tcpip.Error) {
	if l.closed.Load() {
		return 0, &tcpip.ErrClosedForSend{}
	}
	bp := framePool.Get().(*[]byte)
	defer framePool.Put(bp)
	n := 0
	for _, pkt := range pkts.AsSlice() {
		b := (*bp)[:0]
		for _, v := range pkt.AsSlices() {
			b = append(b, v...)
		}
		*bp = b
		if err := l.write(b, nil); err != nil {
			l.Stats.TxDropped.Add(1)
		} else {
			l.Stats.TxFrames.Add(1)
		}
		n++
	}
	return n, nil
}

// writeFrame writes one whole frame the stack built itself (not through
// gVisor), retrying as write does until cancel is closed.
func (l *Link) writeFrame(b []byte, cancel <-chan struct{}) error {
	if l.closed.Load() {
		return net.ErrClosed
	}
	if err := l.write(b, cancel); err != nil {
		l.Stats.TxDropped.Add(1)
		return err
	}
	l.Stats.TxFrames.Add(1)
	return nil
}

var _ stack.LinkEndpoint = (*Link)(nil)
