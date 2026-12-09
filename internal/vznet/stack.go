package vznet

import (
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"sync"
	"sync/atomic"
	"time"

	"github.com/charliek/shed/internal/gate"
	"github.com/charliek/shed/internal/gate/gatetest"
	"github.com/miekg/dns"
	"gvisor.dev/gvisor/pkg/tcpip"
	"gvisor.dev/gvisor/pkg/tcpip/header"
	"gvisor.dev/gvisor/pkg/tcpip/network/arp"
	"gvisor.dev/gvisor/pkg/tcpip/network/ipv4"
	"gvisor.dev/gvisor/pkg/tcpip/stack"
	"gvisor.dev/gvisor/pkg/tcpip/transport/icmp"
	"gvisor.dev/gvisor/pkg/tcpip/transport/tcp"
	"gvisor.dev/gvisor/pkg/tcpip/transport/udp"
	"gvisor.dev/gvisor/pkg/waiter"
)

// Per mode (plan 044 §3.3), in one place:
//
//	          TCP                         UDP 53                 other UDP            ICMP echo
//	isolated  the gate: an opaque guarded  to the gateway: the     the relay            the gateway; others
//	          dial, every port; 53 to the  gate's resolver; else                        through the ICMP relay
//	          gateway the gate's resolver  the relay
//	gated     the gate: 80 HTTP, 443 TLS,  the gate's resolver,    ICMP administratively the gateway only
//	          other ports its TCP rule,    whatever the address    prohibited
//	          53 its resolver
//	none      reset before the handshake   REFUSED                 ICMP port unreachable the gateway only
//
// DHCP and SNTP at the gateway are served in every mode. TCP is decided
// before the guest's handshake completes: a refusal is a reset in answer to
// the SYN. The gate holds the state for isolated and gated and nothing for
// none, so its refusals back the table up whatever the stack's mode reads.

const (
	nicID = 1
	// tcpMaxInFlight bounds the SYNs waiting for a decision (and a dial).
	tcpMaxInFlight = 1024
	// connectWait bounds a TCP admission's dial before the handshake (the
	// gate's own dial timeout is shorter).
	connectWait = 15 * time.Second
	// handshakeWait bounds the guest's side of an admitted handshake: a
	// guest that never sends the final ACK holds a forwarder slot no
	// longer than this.
	handshakeWait = 10 * time.Second
	// revokeWait bounds how long Apply and Stop wait for the handshakes
	// they cancelled to end.
	revokeWait = 2 * time.Second
	// dnsInFlight bounds the DNS queries being answered at once.
	dnsInFlight = 64
	// icmpErrPerSecond and icmpErrBurst rate-limit the ICMP errors the
	// stack sends (P4).
	icmpErrPerSecond = 100
	icmpErrBurst     = 100
)

// ErrStopped is returned by a stopped stack.
var ErrStopped = errors.New("vznet: stopped")

// Config configures a stack.
type Config struct {
	// Conn is the NIC socket the holder bound (the child's fd 3): bound,
	// and connected to vfkit when a child before this one learned it.
	Conn *net.UnixConn
	// SocketDir is the shed's socket directory, where vfkit's socket must
	// be (P7).
	SocketDir string
	// VfkitPID is vfkit's pid when it is known already (see SetVfkitPID).
	VfkitPID int
	// GuestMAC is the guest's MAC (P5): the only client DHCP answers, and
	// the address every frame to the guest is sent to.
	GuestMAC net.HardwareAddr
	// Audit takes a gated shed's audit lines (nil: discarded).
	Audit gate.AuditSink
	// Logf logs the stack's own trouble (default: nothing).
	Logf func(format string, args ...any)
	// ICMP opens the ICMP relay's host socket (default ListenICMP).
	ICMP func() (ICMPConn, error)
	// Now is the clock SNTP answers from (default time.Now, the host's).
	Now func() time.Time

	// gateConfig adjusts the gate's configuration (tests).
	gateConfig func(*gate.Config)
}

// Counters count what the stack did with the guest's packets.
type Counters struct {
	// SpoofDropped: guest packets whose source was not the leased address.
	SpoofDropped atomic.Uint64
	// Dropped: other guest frames the link filter refused.
	Dropped     atomic.Uint64
	UDPFlows    atomic.Uint64
	UDPRelayed  atomic.Uint64
	UDPDropped  atomic.Uint64
	ICMPRelayed atomic.Uint64 // echo requests sent out
	ICMPReplies atomic.Uint64 // matching replies passed back to the guest
	ICMPDropped atomic.Uint64
	ICMPErrors  atomic.Uint64
	DHCP        atomic.Uint64
	SNTP        atomic.Uint64
	DNSDropped  atomic.Uint64
}

// Stack is one shed's user-mode stack.
type Stack struct {
	S        *stack.Stack
	Link     *Link
	Counters Counters

	gate     *gate.Gate
	guestMAC tcpip.LinkAddress
	logf     func(string, ...any)
	now      func() time.Time
	dhcp     dhcpServer
	udp      *udpRelay
	icmp     *icmpRelay
	icmpSem  chan struct{}
	dnsSem   chan struct{}
	errBkt   bucket
	ipID     atomic.Uint32
	ctx      context.Context
	cancel   context.CancelFunc

	// emitMu orders the relays' replies against a state change: a reply
	// is checked and written under its read lock, and Apply and Stop take
	// the write lock once they are applying (a barrier).
	emitMu sync.RWMutex
	// outCancel is closed when a state change starts: relay output being
	// written stops between fragments and in the link's retries. Replaced
	// under emitMu's write lock.
	outCancel chan struct{}

	// handshakes are the admitted TCP handshakes still waiting for the
	// guest's final ACK; hsClosed refuses new ones at Stop.
	hsMu          sync.Mutex
	handshakes    map[*pendingHandshake]struct{}
	hsClosed      bool
	handshakeWait time.Duration

	applyMu sync.Mutex // serializes Apply and Stop
	mu      sync.RWMutex
	gen     uint64
	mode    Mode
	// active: the state at gen was applied and admits forwarding
	// (policy_active). applying: a state is being applied; nothing new is
	// relayed meanwhile.
	active   bool
	applying bool
	stopped  bool
}

// New builds a stack on cfg.Conn. It reads nothing until Start.
func New(cfg Config) (*Stack, error) {
	if cfg.Conn == nil {
		return nil, errors.New("vznet: no NIC socket")
	}
	if len(cfg.GuestMAC) != 6 || cfg.GuestMAC[0]&1 != 0 {
		return nil, fmt.Errorf("vznet: guest MAC %v is not a unicast Ethernet address", cfg.GuestMAC)
	}
	logf := cfg.Logf
	if logf == nil {
		logf = func(string, ...any) {}
	}
	now := cfg.Now
	if now == nil {
		now = time.Now
	}
	st := &Stack{
		guestMAC: tcpip.LinkAddress(cfg.GuestMAC),
		logf:     logf,
		now:      now,
		dhcp:     dhcpServer{guestMAC: append(net.HardwareAddr(nil), cfg.GuestMAC...)},
		icmpSem:  make(chan struct{}, icmpMaxPending),
		dnsSem:   make(chan struct{}, dnsInFlight),
		errBkt:   bucket{rate: icmpErrPerSecond, burst: icmpErrBurst},

		handshakes:    map[*pendingHandshake]struct{}{},
		handshakeWait: handshakeWait,
		outCancel:     make(chan struct{}),
	}
	st.ctx, st.cancel = context.WithCancel(context.Background())
	st.udp = newUDPRelay(st)
	st.icmp = newICMPRelay(st, cfg.ICMP)

	gcfg := gate.Config{
		ListenIP:               GatewayIP,
		NoResolvConf:           true,
		NextUpstreamOnServfail: true,
		HostAddrsUncached:      true,
		Unreachable:            []netip.Prefix{Subnet},
		Audit:                  cfg.Audit,
		Logf:                   logf,
		// Only a gatetest build has any (plan 045 G16).
		UpstreamExtraRoots: gatetest.Roots(),
	}
	if cfg.gateConfig != nil {
		cfg.gateConfig(&gcfg)
	}
	g, err := gate.New(gcfg)
	if err != nil {
		return nil, err
	}
	st.gate = g

	link, err := newLink(cfg.Conn, GatewayMAC, cfg.SocketDir, st.inbound, logf)
	if err != nil {
		_ = g.Close()
		return nil, err
	}
	if cfg.VfkitPID > 0 {
		link.SetVfkitPID(cfg.VfkitPID)
	}
	st.Link = link

	s := stack.New(stack.Options{
		NetworkProtocols:   []stack.NetworkProtocolFactory{ipv4.NewProtocol, arp.NewProtocol},
		TransportProtocols: []stack.TransportProtocolFactory{tcp.NewProtocol, udp.NewProtocol, icmp.NewProtocol4},
	})
	st.S = s
	fail := func(what string, terr tcpip.Error) (*Stack, error) {
		s.Destroy()
		_ = g.Close()
		return nil, fmt.Errorf("vznet: %s: %v", what, terr)
	}
	sack := tcpip.TCPSACKEnabled(true)
	snd := tcpip.TCPSendBufferSizeRangeOption{Min: tcp.MinBufferSize, Default: tcp.DefaultSendBufferSize, Max: 8 << 20}
	rcv := tcpip.TCPReceiveBufferSizeRangeOption{Min: tcp.MinBufferSize, Default: tcp.DefaultReceiveBufferSize, Max: 8 << 20}
	mod := tcpip.TCPModerateReceiveBufferOption(true)
	tw := tcpip.TCPTimeWaitTimeoutOption(TimeWait)
	for _, opt := range []tcpip.SettableTransportProtocolOption{&sack, &snd, &rcv, &mod, &tw} {
		if terr := s.SetTransportProtocolOption(tcp.ProtocolNumber, opt); terr != nil {
			return fail("tcp option", terr)
		}
	}
	if terr := s.CreateNIC(nicID, link); terr != nil {
		return fail("create the NIC", terr)
	}
	if terr := s.AddProtocolAddress(nicID, tcpip.ProtocolAddress{
		Protocol:          ipv4.ProtocolNumber,
		AddressWithPrefix: tcpip.AddressWithPrefix{Address: tcpAddr(GatewayIP), PrefixLen: Subnet.Bits()},
	}, stack.AddressProperties{}); terr != nil {
		return fail("the gateway's address", terr)
	}
	s.SetRouteTable([]tcpip.Route{{Destination: header.IPv4EmptySubnet, NIC: nicID}})
	// Promiscuous and spoofing: the stack answers for every address the
	// guest connects to (the gate decides which it reaches).
	if terr := s.SetPromiscuousMode(nicID, true); terr != nil {
		return fail("promiscuous mode", terr)
	}
	if terr := s.SetSpoofing(nicID, true); terr != nil {
		return fail("spoofing", terr)
	}
	if terr := s.AddStaticNeighbor(nicID, ipv4.ProtocolNumber, tcpAddr(GuestIP), st.guestMAC); terr != nil {
		return fail("the guest's neighbour entry", terr)
	}
	fwd := tcp.NewForwarder(s, 0, tcpMaxInFlight, st.handleTCP)
	s.SetTransportProtocolHandler(tcp.ProtocolNumber, fwd.HandlePacket)
	// No UDP endpoint is ever bound: every datagram reaches handleUDP,
	// which keeps no reference to the packet (P4).
	s.SetTransportProtocolHandler(udp.ProtocolNumber, st.handleUDP)
	return st, nil
}

// Apply applies a state: the gate's, and the stack's mode. Generations
// strictly increase; an older or equal one is refused (ErrStaleGeneration)
// and changes nothing. Every UDP flow and ICMP match is closed, and the
// gate revokes what the new state no longer admits (R14), before Apply
// returns. A gated policy the gate refuses leaves the shed closed (the
// state is applied, forwarding is not active) and is returned as an error.
func (st *Stack) Apply(s State) error {
	if err := s.validate(); err != nil {
		return err
	}
	st.applyMu.Lock()
	defer st.applyMu.Unlock()
	st.mu.Lock()
	switch {
	case st.stopped:
		st.mu.Unlock()
		return ErrStopped
	case s.Generation <= st.gen:
		last := st.gen
		st.mu.Unlock()
		return fmt.Errorf("%w: %d is not newer than %d", ErrStaleGeneration, s.Generation, last)
	}
	st.applying = true
	st.mu.Unlock()
	st.Link.hurry.Store(true)
	defer st.Link.hurry.Store(false)
	st.revokeOutput()

	res, err := st.gate.SetShedStates(s.Generation, s.gateSheds())
	if err == nil {
		err = st.gate.SetUpstreams(s.Upstreams)
	}
	// The handshakes the new state revoked are waited for (an RST), at
	// most revokeWait, so their forwarder slots are normally free for the
	// next SYN when Apply returns; past the bound it is logged, not an
	// error (a revoked handshake forwards nothing either way).
	st.waitHandshakes(false)
	refused := ""
	if err == nil {
		if r, ok := res.Sheds[GuestIP]; ok && r.State != gate.ShedLoaded {
			refused = r.Reason
		}
	}
	st.mu.Lock()
	defer st.mu.Unlock()
	st.applying = false
	if err != nil && res.Generation == 0 {
		return err // nothing applied: the previous state holds
	}
	st.gen, st.mode = s.Generation, s.Mode
	st.active = err == nil && refused == ""
	if err != nil {
		return err
	}
	if refused != "" {
		return fmt.Errorf("vznet: the gate refused the shed's policy: %s", refused)
	}
	return nil
}

// Start begins reading the NIC socket. It needs an applied state: the
// stack forwards nothing before one (policy_active).
func (st *Stack) Start() error {
	st.mu.RLock()
	defer st.mu.RUnlock()
	switch {
	case st.stopped:
		return ErrStopped
	case !st.active:
		return errors.New("vznet: no active state: nothing is read before one")
	}
	st.Link.start()
	return nil
}

// SetVfkitPID registers vfkit's pid for the NIC peer check (P7).
func (st *Stack) SetVfkitPID(pid int) { st.Link.SetVfkitPID(pid) }

// PolicyActive reports whether forwarding is enabled, and the generation
// applied.
func (st *Stack) PolicyActive() (bool, uint64) {
	st.mu.RLock()
	defer st.mu.RUnlock()
	return st.active && !st.stopped, st.gen
}

// Stop ends the stack: every guest TCP connection is reset (A5: the guest
// sees an RST, not a hang), every relay is closed, and the stack is torn
// down before it returns. The stack closes its copy of the NIC socket; the
// holder's own stays open.
func (st *Stack) Stop() {
	st.applyMu.Lock()
	defer st.applyMu.Unlock()
	st.mu.Lock()
	if st.stopped {
		st.mu.Unlock()
		return
	}
	st.stopped, st.active, st.applying = true, false, true
	st.mu.Unlock()
	st.hsMu.Lock()
	st.hsClosed = true
	st.hsMu.Unlock()
	st.Link.hurry.Store(true)
	st.cancel()
	st.revokeOutput()
	st.icmp.close()
	st.waitHandshakes(true)
	// The gate resets the connections it carries, then the stack every
	// endpoint left (handshakes in progress, connections not yet served).
	_ = st.gate.Close()
	st.S.Close()
	// The RSTs above are written synchronously. Then the link's socket is
	// closed and its read loop waited for here, outside the stack's lock:
	// the stack's Wait holds that lock while it calls the link's Wait, and
	// a frame being delivered needs it (a deadlock the race run found).
	st.Link.Close()
	st.Link.waitReader()
	st.S.Wait()
}

// revokeOutput is the first step of a state change (applying is set, so
// no new reply passes its check). It cancels the relay output being
// written, closes every UDP flow and expires every ICMP match (cutting
// short any send in progress), and only then waits on the barrier
// (emitMu): a reply still being written stops at its next fragment or
// retry, so the wait is short, and none is written after it.
// Apply and Stop (serialized by applyMu) are its only callers.
func (st *Stack) revokeOutput() {
	close(st.outCancel)
	st.udp.closeAll()
	st.icmp.reset()
	st.emitMu.Lock()
	st.outCancel = make(chan struct{})
	st.emitMu.Unlock()
}

// emitFor writes a relay's reply to the guest only while the state it was
// checked under (gen, isolated) still holds: a reply checked under
// generation N is never written once N+1 is applied. It reports whether
// it was written.
func (st *Stack) emitFor(gen uint64, src, dst netip.Addr, proto uint8, payload []byte) bool {
	return st.emitUnder(gen, ModeIsolated, src, dst, proto, payload)
}

// emitUnder writes a reply to the guest only while the state it was
// checked under (gen, mode) still holds, under the state-change barrier:
// the relays' replies (isolated) and the gate's DNS answers (isolated and
// gated). It reports whether it was written.
func (st *Stack) emitUnder(gen uint64, mode Mode, src, dst netip.Addr, proto uint8, payload []byte) bool {
	if hook := beforeRelayEmit.Load(); hook != nil {
		(*hook)()
	}
	st.emitMu.RLock()
	defer st.emitMu.RUnlock()
	m, g, ok := st.snapshot()
	if !ok || g != gen || m != mode {
		return false
	}
	return st.emit(st.guestMAC, src, dst, proto, payload, st.outCancel)
}

// afterConnect, when set, runs between a TCP admission's dial and its
// handshake's registration (tests: a handler paused there).
var afterConnect atomic.Pointer[func()]

// beforeRelayEmit, when set, runs between a relay's check of a reply and
// its emission (tests: a reply paused there).
var beforeRelayEmit atomic.Pointer[func()]

// pendingHandshake is one admitted TCP handshake.
type pendingHandshake struct {
	res  *gate.Reservation
	done chan struct{} // closed once the request is completed
}

// addHandshake tracks a handshake before its endpoint is created; false
// when it may not start: the stack is stopping, a state change is in
// progress, or the reservation was revoked. The check and the insertion
// are one step under hsMu, as is waitHandshakes' scan, and the gate
// closes a revoked reservation's Done within SetShedStates: a handshake
// either is registered before the scan (and waited for) or sees its
// revocation here.
func (st *Stack) addHandshake(res *gate.Reservation) (*pendingHandshake, bool) {
	st.hsMu.Lock()
	defer st.hsMu.Unlock()
	if st.hsClosed || closed(res.Done()) {
		return nil, false
	}
	st.mu.RLock()
	changing := st.applying || st.stopped
	st.mu.RUnlock()
	if changing {
		return nil, false
	}
	hs := &pendingHandshake{res: res, done: make(chan struct{})}
	st.handshakes[hs] = struct{}{}
	return hs, true
}

func (st *Stack) endHandshake(hs *pendingHandshake) {
	st.hsMu.Lock()
	delete(st.handshakes, hs)
	st.hsMu.Unlock()
	close(hs.done)
}

// pendingHandshakes is the number of handshakes in progress.
func (st *Stack) pendingHandshakes() int {
	st.hsMu.Lock()
	defer st.hsMu.Unlock()
	return len(st.handshakes)
}

// waitHandshakes waits (at most revokeWait) for the handshakes whose
// reservation the gate revoked to end, or for every one (Stop).
func (st *Stack) waitHandshakes(all bool) {
	st.hsMu.Lock()
	var wait []*pendingHandshake
	for hs := range st.handshakes {
		if all || closed(hs.res.Done()) {
			wait = append(wait, hs)
		}
	}
	st.hsMu.Unlock()
	limit := time.NewTimer(revokeWait)
	defer limit.Stop()
	for _, hs := range wait {
		select {
		case <-hs.done:
		case <-limit.C:
			st.logf("vznet: %d handshakes outlived their revocation", len(wait))
			return
		}
	}
}

func closed(c <-chan struct{}) bool {
	select {
	case <-c:
		return true
	default:
		return false
	}
}

// snapshot is the stack's mode, generation and whether it forwards.
func (st *Stack) snapshot() (Mode, uint64, bool) {
	st.mu.RLock()
	defer st.mu.RUnlock()
	return st.mode, st.gen, st.active && !st.applying && !st.stopped
}

func tcpAddr(a netip.Addr) tcpip.Address { return tcpip.AddrFrom4(a.As4()) }

func netAddr(a tcpip.Address) netip.Addr {
	if a.Len() != 4 {
		return netip.Addr{}
	}
	return netip.AddrFrom4(a.As4())
}

// inbound is the link's filter, run on every guest frame before gVisor
// sees it: the frame must be for the gateway (or broadcast) and carry ARP
// or IPv4 (no IPv6, V19); an IPv4 packet's source must be the leased
// address (V9; DHCP's 0.0.0.0 excepted); only TCP, UDP and ICMP pass; and
// ICMP reaches gVisor only for the gateway's address, so the stack answers
// echo for the gateway alone (an echo to another address goes to the ICMP
// relay in isolated, and nowhere otherwise).
func (st *Stack) inbound(f []byte) bool {
	dstMAC := [6]byte(f[0:6])
	if dstMAC != [6]byte(GatewayMAC) && dstMAC != broadcastMAC {
		st.Counters.Dropped.Add(1)
		return false
	}
	switch binary.BigEndian.Uint16(f[12:14]) {
	case etherTypeARP:
		return true
	case etherTypeIPv4:
	default:
		st.Counters.Dropped.Add(1)
		return false
	}
	p, ok := parseIPv4(f[ethHeaderLen:])
	if !ok {
		st.Counters.Dropped.Add(1)
		return false
	}
	if p.src != GuestIP && !dhcpClientPacket(p) {
		st.Counters.SpoofDropped.Add(1)
		return false
	}
	switch p.proto {
	case protoTCP, protoUDP:
		return true
	case protoICMP:
		if p.dst == GatewayIP {
			return true
		}
		if !p.fragment {
			st.echoOut(p)
		}
		return false
	}
	st.Counters.Dropped.Add(1)
	return false
}

// dhcpClientPacket reports whether p is a DHCP client's datagram from
// 0.0.0.0 (it has no address yet), whole, to the server's port.
func dhcpClientPacket(p ipv4Packet) bool {
	if !p.src.IsUnspecified() || p.proto != protoUDP || p.fragment || len(p.payload) < udpHeaderLen {
		return false
	}
	return binary.BigEndian.Uint16(p.payload[0:2]) == dhcpClientPort &&
		binary.BigEndian.Uint16(p.payload[2:4]) == dhcpServerPort
}

// echoOut relays the guest's echo request to an address other than the
// gateway's, in isolated; anything else is dropped.
func (st *Stack) echoOut(p ipv4Packet) {
	mode, gen, ok := st.snapshot()
	if !ok || mode != ModeIsolated || !p.dst.Is4() {
		st.Counters.ICMPDropped.Add(1)
		return
	}
	req, ok := rebuildRequest(p.payload)
	if !ok {
		st.Counters.ICMPDropped.Add(1)
		return
	}
	select {
	case st.icmpSem <- struct{}{}:
	default:
		st.Counters.ICMPDropped.Add(1)
		return
	}
	req.payload = append([]byte(nil), req.payload...)
	go func() {
		defer func() { <-st.icmpSem }()
		st.icmp.request(gen, p.dst, req)
	}()
}

// handleTCP decides a guest's SYN before its handshake completes.
func (st *Stack) handleTCP(r *tcp.ForwarderRequest) {
	id := r.ID()
	src := netAddr(id.RemoteAddress)
	dst := netip.AddrPortFrom(netAddr(id.LocalAddress), id.LocalPort)
	mode, _, ok := st.snapshot()
	if negctl != nil && ok && src == GuestIP && negctl.tcp(st, r, dst) {
		return
	}
	if !ok || mode == ModeNone || src != GuestIP {
		r.Complete(true)
		return
	}
	res, err := st.gate.Admit(src, dst)
	if err != nil {
		r.Complete(true)
		return
	}
	ctx, cancel := context.WithTimeout(st.ctx, connectWait)
	err = res.Connect(ctx)
	cancel()
	if err != nil {
		r.Complete(true)
		return
	}
	if hook := afterConnect.Load(); hook != nil {
		(*hook)()
	}
	hs, ok := st.addHandshake(res)
	if !ok {
		res.Cancel()
		r.Complete(true)
		return
	}
	// CreateEndpoint blocks until the guest completes the handshake or it
	// fails. It ends early, with the pending endpoint closed, at the
	// reservation's revocation, at Stop, and at handshakeWait.
	var wq waiter.Queue
	var cancelled atomic.Bool
	stopWake := make(chan struct{})
	go func() {
		t := time.NewTimer(st.handshakeWait)
		defer t.Stop()
		select {
		case <-stopWake:
			return
		case <-res.Done():
		case <-st.ctx.Done():
		case <-t.C:
		}
		cancelled.Store(true)
		// The handshake ends when its queue is notified and the endpoint
		// is not connected. The waiter may not be registered yet: notify
		// until CreateEndpoint returns.
		tick := time.NewTicker(20 * time.Millisecond)
		defer tick.Stop()
		for {
			wq.Notify(waiter.WritableEvents)
			select {
			case <-stopWake:
				return
			case <-tick.C:
			}
		}
	}()
	ep, terr := r.CreateEndpoint(&wq)
	close(stopWake)
	if terr == nil && cancelled.Load() {
		ep.Abort() // completed as it was cancelled: reset it
		terr = &tcpip.ErrAborted{}
	}
	if terr != nil {
		res.Cancel()
		r.Complete(true)
		st.endHandshake(hs)
		return
	}
	r.Complete(false)
	st.endHandshake(hs)
	res.Serve(newGuestConn(ep, &wq, dst))
}

// handleUDP takes every datagram (no endpoint is ever bound). It copies
// what it needs and keeps no reference to pkt, and it always handles it,
// so gVisor sends nothing of its own.
func (st *Stack) handleUDP(id stack.TransportEndpointID, pkt *stack.PacketBuffer) bool {
	src := netip.AddrPortFrom(netAddr(id.RemoteAddress), id.RemotePort)
	dst := netip.AddrPortFrom(netAddr(id.LocalAddress), id.LocalPort)
	hdr := pkt.TransportHeader().Slice()
	if len(hdr) < udpHeaderLen || !src.Addr().IsValid() || !dst.Addr().IsValid() {
		return true
	}
	dgram := append(append([]byte(nil), hdr...), pkt.Data().AsRange().ToSlice()...)
	if !udpChecksumOK(src.Addr(), dst.Addr(), dgram) {
		st.Counters.Dropped.Add(1)
		return true
	}
	quote := append(append([]byte(nil), pkt.NetworkHeader().Slice()...), hdr[:udpHeaderLen]...)
	st.udpIn(src, dst, dgram[udpHeaderLen:], quote)
	return true
}

// udpIn is the per-mode table for one guest datagram.
func (st *Stack) udpIn(src, dst netip.AddrPort, payload, quote []byte) {
	if dst.Port() == dhcpServerPort && src.Port() == dhcpClientPort &&
		(dst.Addr() == netip.AddrFrom4([4]byte{255, 255, 255, 255}) || dst.Addr() == GatewayIP) {
		st.serveDHCP(payload)
		return
	}
	if src.Addr() != GuestIP {
		st.Counters.SpoofDropped.Add(1)
		return
	}
	if dst.Addr() == GatewayIP && dst.Port() == ntpPort {
		st.serveSNTP(src, payload)
		return
	}
	if !unicast(dst.Addr()) {
		st.Counters.UDPDropped.Add(1)
		return
	}
	mode, gen, ok := st.snapshot()
	if !ok {
		st.Counters.UDPDropped.Add(1)
		return
	}
	if negctl != nil && negctl.udp(st, src, dst, payload) {
		return
	}
	switch mode {
	case ModeNone:
		if dst.Port() == 53 {
			st.refuseDNS(src, dst, payload)
			return
		}
		st.icmpError(codePortUnreachable, quote)
	case ModeGated:
		if dst.Port() == 53 {
			st.answerDNS(gen, mode, src, dst, payload)
			return
		}
		st.icmpError(codeAdminProhibited, quote)
	case ModeIsolated:
		if dst.Port() == 53 && dst.Addr() == GatewayIP {
			st.answerDNS(gen, mode, src, dst, payload)
			return
		}
		st.udp.send(gen, src.Port(), dst, payload)
	}
}

// unicast reports whether a is a destination a datagram may be answered
// for or relayed to: not broadcast (the link's or the limited), multicast
// or unspecified.
func unicast(a netip.Addr) bool {
	if !a.Is4() || a.IsUnspecified() || a.IsMulticast() || a == netip.AddrFrom4([4]byte{255, 255, 255, 255}) {
		return false
	}
	b := a.As4()
	return !Subnet.Contains(a) || b[3] != 255
}

func (st *Stack) serveDHCP(payload []byte) {
	st.Counters.DHCP.Add(1)
	r, ok := st.dhcp.reply(payload)
	if !ok {
		return
	}
	src := netip.AddrPortFrom(GatewayIP, dhcpServerPort)
	if r.broadcast {
		bc := netip.AddrFrom4([4]byte{255, 255, 255, 255})
		st.emit(tcpip.LinkAddress(broadcastMAC[:]), GatewayIP, bc, protoUDP,
			buildUDP(src, netip.AddrPortFrom(bc, dhcpClientPort), r.payload), nil)
		return
	}
	st.emitUDP(src, netip.AddrPortFrom(r.dst, dhcpClientPort), r.payload)
}

func (st *Stack) serveSNTP(src netip.AddrPort, payload []byte) {
	recv := st.now()
	out, ok := sntpReply(payload, recv, st.now())
	if !ok {
		return
	}
	st.Counters.SNTP.Add(1)
	st.emitUDP(netip.AddrPortFrom(GatewayIP, ntpPort), src, out)
}

// answerDNS answers a guest's query through the gate's resolver, off the
// link's read loop; the answer comes from the address the guest asked, and
// is written only while the state it was asked under (gen, mode) holds:
// none after a change (to none, say) has been applied.
func (st *Stack) answerDNS(gen uint64, mode Mode, src, dst netip.AddrPort, q []byte) {
	select {
	case st.dnsSem <- struct{}{}:
	default:
		st.Counters.DNSDropped.Add(1)
		return
	}
	q = append([]byte(nil), q...)
	go func() {
		defer func() { <-st.dnsSem }()
		if resp := st.gate.AnswerDNS(src.Addr(), q); resp != nil {
			st.emitUnder(gen, mode, dst.Addr(), src.Addr(), protoUDP, buildUDP(dst, src, resp))
		}
	}()
}

// refuseDNS answers a query REFUSED (none: lookups fail at once).
func (st *Stack) refuseDNS(src, dst netip.AddrPort, q []byte) {
	if resp := refusedAnswer(q); resp != nil {
		st.emitUDP(dst, src, resp)
	}
}

// refusedAnswer is q answered REFUSED, or nil when q is not a query.
func refusedAnswer(q []byte) []byte {
	req := new(dns.Msg)
	if err := req.Unpack(q); err != nil || req.Response {
		return nil
	}
	resp := new(dns.Msg)
	resp.SetRcode(req, dns.RcodeRefused)
	resp.Answer, resp.Ns, resp.Extra = nil, nil, nil
	out, err := resp.Pack()
	if err != nil {
		return nil
	}
	return out
}

// icmpError sends the guest a destination-unreachable error of code about
// the datagram quote begins, rate-limited (P4). It comes from the gateway,
// as a router's refusal does.
func (st *Stack) icmpError(code uint8, quote []byte) {
	if !st.errBkt.take(st.now()) {
		return
	}
	st.Counters.ICMPErrors.Add(1)
	st.emitIP(GatewayIP, GuestIP, protoICMP, buildICMP(icmpUnreachable, code, 0, quote))
}

// emitUDP sends a datagram to the guest.
func (st *Stack) emitUDP(src, dst netip.AddrPort, payload []byte) {
	st.emitIP(src.Addr(), dst.Addr(), protoUDP, buildUDP(src, dst, payload))
}

// emitIP sends an IPv4 payload to the guest (fragmented if it must be).
func (st *Stack) emitIP(src, dst netip.Addr, proto uint8, payload []byte) {
	st.emit(st.guestMAC, src, dst, proto, payload, nil)
}

// emit writes payload as IPv4 fragments in Ethernet frames to mac,
// straight to the link (the stack's own packets: not through gVisor). It
// stops at the first fragment that cannot be written, or when cancel is
// closed, and reports whether every fragment was written.
func (st *Stack) emit(mac tcpip.LinkAddress, src, dst netip.Addr, proto uint8, payload []byte, cancel <-chan struct{}) bool {
	id := uint16(st.ipID.Add(1))
	for _, pkt := range ipv4Fragments(src, dst, proto, id, payload) {
		frame := make([]byte, 0, ethHeaderLen+len(pkt))
		frame = append(frame, mac...)
		frame = append(frame, GatewayMAC...)
		frame = append(frame, 0x08, 0x00)
		frame = append(frame, pkt...)
		if err := st.Link.writeFrame(frame, cancel); err != nil {
			return false
		}
	}
	return true
}

// bucket is a token bucket.
type bucket struct {
	rate, burst float64
	mu          sync.Mutex
	tokens      float64
	last        time.Time
}

func (b *bucket) take(now time.Time) bool {
	b.mu.Lock()
	defer b.mu.Unlock()
	if b.last.IsZero() {
		b.tokens = b.burst
	} else {
		b.tokens = min(b.burst, b.tokens+now.Sub(b.last).Seconds()*b.rate)
	}
	b.last = now
	if b.tokens < 1 {
		return false
	}
	b.tokens--
	return true
}

// CredentialNames are the names of the gate credentials the shed's gate
// holds a value for, sorted (plan 045); never a value.
func (st *Stack) CredentialNames() []string {
	return st.gate.Status()[GuestIP].Credentials
}
