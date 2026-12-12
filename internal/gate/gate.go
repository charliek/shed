// Package gate is shed's egress gate for gated sheds (plan 043 §3.4): the
// proxy the Firecracker fence redirects a gated shed's traffic to. It
// decides by host name, per shed, from the shed's resolved policy
// (internal/gate/policy):
//
//   - TLS (redirected port 443): reads the server name from the ClientHello,
//     resolves it itself, dials, and passes the bytes through untouched;
//     except for a host one of the shed's gate credentials binds (plan
//     045), which it terminates with a leaf of the shed's own CA, checks
//     request by request, swaps the credential's placeholder for its value
//     in, and sends on over TLS of its own (terminate.go).
//   - HTTP (redirected port 80): checks every request on a connection, and
//     dials exactly the name and port it checked.
//   - TCP (every other redirected port): admits an address and port only
//     when the port is in an exact-host rule and the gate itself resolved
//     that host to that address for this shed, recently.
//   - DNS (every port-53 packet): answers A for the names the rules cover.
//
// Refusals are resets. Every decision is one audit line naming the shed's
// incarnation. The server drives the gate with SetState (state.go); a gate
// with no state for a source refuses it.
package gate

import (
	"context"
	"crypto/x509"
	"errors"
	"fmt"
	"io"
	"net"
	"net/netip"
	"slices"
	"strconv"
	"sync"
	"sync/atomic"
	"time"

	"github.com/miekg/dns"

	"github.com/charliek/shed/internal/gate/gatetest"
)

// DefaultPorts are the gate's ports (plan 043 R5), on the bridge's gateway
// address.
var DefaultPorts = Ports{HTTP: 15080, TLS: 15443, TCP: 15000, DNS: 15353}

// AnyPort as a port takes any free one (tests; Addrs reports what was
// bound).
const AnyPort = -1

// Ports are the gate's listening ports. A zero port takes its default in
// DefaultPorts.
type Ports struct {
	HTTP int `json:"http"`
	TLS  int `json:"tls"`
	TCP  int `json:"tcp"`
	DNS  int `json:"dns"`
}

// Limits bound what one shed can make the gate do. Zero fields take the
// defaults in DefaultLimits.
type Limits struct {
	// MaxConnsPerShed caps a shed's open connections (TLS, TCP, HTTP
	// sessions and DNS over TCP together); past it new ones are reset.
	MaxConnsPerShed int
	// HeadTimeout is how long a connection has to produce its server name
	// or request head.
	HeadTimeout time.Duration
	// StreamIdleTimeout ends a carried connection when neither side has
	// moved a byte for this long. An active stream is never cut.
	StreamIdleTimeout time.Duration
	// KeepAliveIdle is how long an HTTP connection may wait between
	// requests.
	KeepAliveIdle time.Duration
	// DialTimeout bounds one dial to a destination.
	DialTimeout time.Duration
	// UpstreamDNSTimeout bounds one query to an upstream resolver.
	UpstreamDNSTimeout time.Duration
	// DNSQueriesPerSecond and DNSBurst are a shed's query rate limit.
	DNSQueriesPerSecond float64
	DNSBurst            int
	// MemoryMinTTL and MemoryMaxTTL bound how long a resolved address
	// stays valid for the TCP listener.
	MemoryMinTTL time.Duration
	MemoryMaxTTL time.Duration
}

// DefaultLimits are the limits a zero field takes.
var DefaultLimits = Limits{
	MaxConnsPerShed:     512,
	HeadTimeout:         10 * time.Second,
	StreamIdleTimeout:   30 * time.Minute,
	KeepAliveIdle:       2 * time.Minute,
	DialTimeout:         10 * time.Second,
	UpstreamDNSTimeout:  3 * time.Second,
	DNSQueriesPerSecond: 100,
	DNSBurst:            200,
	MemoryMinTTL:        DefaultMemoryMinTTL,
	MemoryMaxTTL:        DefaultMemoryMaxTTL,
}

func (l Limits) withDefaults() Limits {
	d := DefaultLimits
	if l.MaxConnsPerShed > 0 {
		d.MaxConnsPerShed = l.MaxConnsPerShed
	}
	if l.HeadTimeout > 0 {
		d.HeadTimeout = l.HeadTimeout
	}
	if l.StreamIdleTimeout > 0 {
		d.StreamIdleTimeout = l.StreamIdleTimeout
	}
	if l.KeepAliveIdle > 0 {
		d.KeepAliveIdle = l.KeepAliveIdle
	}
	if l.DialTimeout > 0 {
		d.DialTimeout = l.DialTimeout
	}
	if l.UpstreamDNSTimeout > 0 {
		d.UpstreamDNSTimeout = l.UpstreamDNSTimeout
	}
	if l.DNSQueriesPerSecond > 0 {
		d.DNSQueriesPerSecond = l.DNSQueriesPerSecond
	}
	if l.DNSBurst > 0 {
		d.DNSBurst = l.DNSBurst
	}
	if l.MemoryMinTTL > 0 {
		d.MemoryMinTTL = l.MemoryMinTTL
	}
	if l.MemoryMaxTTL > 0 {
		d.MemoryMaxTTL = l.MemoryMaxTTL
	}
	if d.MemoryMaxTTL < d.MemoryMinTTL {
		d.MemoryMaxTTL = d.MemoryMinTTL
	}
	return d
}

// ResolvConfUpstreams are the resolvers a resolv.conf names, as
// "host:port" (path "" is /etc/resolv.conf). The server reads them at start
// and again on every table watch, and gives them to the gate (--upstream):
// the fence lets the gate's own traffic reach these, and nothing else in
// the blocked ranges.
func ResolvConfUpstreams(path string) ([]string, error) {
	if path == "" {
		path = "/etc/resolv.conf"
	}
	cc, err := dns.ClientConfigFromFile(path)
	if err != nil {
		return nil, fmt.Errorf("gate: upstream resolvers: %w", err)
	}
	var out []string
	for _, s := range cc.Servers {
		out = append(out, net.JoinHostPort(s, cc.Port))
	}
	if len(out) == 0 {
		return nil, fmt.Errorf("gate: no nameserver in %s", path)
	}
	return out, nil
}

// Config configures a gate.
type Config struct {
	// ListenIP is the address every listener binds (the bridge's gateway
	// address). Required, IPv4.
	ListenIP netip.Addr
	// Ports are the listening ports; a zero field takes its default.
	Ports Ports
	// Upstreams are the resolvers the gate asks ("host:port"). Empty reads
	// ResolvConf (unless NoResolvConf).
	Upstreams []string
	// ResolvConf is the file Upstreams come from when empty (default
	// /etc/resolv.conf).
	ResolvConf string
	// NoResolvConf leaves an empty Upstreams empty instead of reading
	// ResolvConf: every lookup then fails and every query is answered
	// SERVFAIL until SetUpstreams gives some (the VZ helper, plan 044 V11:
	// it never falls back to the host's file). Default false: read it.
	NoResolvConf bool
	// NextUpstreamOnServfail makes a SERVFAIL answer try the next upstream,
	// as a failure to reach one does (VZ, V11). Default false: a SERVFAIL
	// is the answer.
	NextUpstreamOnServfail bool
	// Audit takes the audit lines (nil: discarded). OpenAuditLog gives the
	// gate's size-rotated file.
	Audit AuditSink
	// Limits; zero fields take DefaultLimits.
	Limits Limits
	// GuardAllow are exceptions to the blocked ranges (never to the host's
	// own addresses or the gate's own ports). Tests use it to reach a fake
	// upstream on loopback.
	GuardAllow []netip.Prefix
	// HostAddrs lists the host's own addresses (default: every interface
	// address). HostAddrsRefresh is how often it is read again (default
	// DefaultHostAddrsRefresh).
	HostAddrs        func() ([]netip.Addr, error)
	HostAddrsRefresh time.Duration
	// HostAddrsUncached reads HostAddrs at every check instead (every dial,
	// every datagram flow, every echo request, every answer's address) and
	// refuses every address while the read fails, rather than keep the last
	// good set (VZ, plan 044 V21). Default false: the cached guard.
	HostAddrsUncached bool
	// Unreachable are ranges no shed is ever connected to, whatever
	// GuardAllow or an isolated shed's AllowCIDRs say: a front end's own
	// link (VZ's helper subnet). Default none.
	Unreachable []netip.Prefix
	// Now is the clock (default time.Now). Socket deadlines use the real
	// clock whatever it is.
	Now func() time.Time
	// NoDedicatedPortGuard turns off the generic TCP listener's refusal of
	// an original port of 53, 80 or 443 (dedicatedPort). Tests only: the
	// netns suite shows that a connection another table redirected there
	// passes without it. shed-gate never sets it.
	NoDedicatedPortGuard bool
	// OriginalDst reads a redirected connection's original destination,
	// for the listener front end (default SO_ORIGINAL_DST, Linux only). A
	// reservation's connection carries its own (GuestConn).
	OriginalDst func(*net.TCPConn) (netip.AddrPort, error)
	// DialContext, when set, makes the gate's connections to destinations
	// (tests). The guard has approved the address before it is called; the
	// default dialer also checks it again in its Control hook.
	DialContext func(ctx context.Context, network, address string) (net.Conn, error)
	// Logf logs the gate's own trouble (default: nothing).
	Logf func(format string, args ...any)
	// UpstreamExtraRoots are trusted, besides the host's system roots, for
	// the upstream of a terminated connection (plan 045): tests, and the
	// gatetest build's network.gate.test.roots. Release builds set none.
	UpstreamExtraRoots []*x509.Certificate

	// beforeRead, when set (tests), runs in each listener's loop before it
	// waits for a connection or datagram.
	beforeRead func(proto string)
}

// Addrs are the addresses the gate's listeners are bound to.
type Addrs struct {
	HTTP, TLS, TCP, DNSUDP, DNSTCP netip.AddrPort
}

// Gate is a running gate. Its methods are safe for concurrent use.
type Gate struct {
	cfg   Config
	lim   Limits
	now   func() time.Time
	logf  func(string, ...any)
	guard *guard
	res   *resolver
	mem   *memory
	// seen holds the addresses answered for the shed's other allowed
	// names (those mem does not hold): it admits nothing, and only lets
	// the TCP listener's refusal say not_in_rules for an allowed name on
	// a port its rule does not list, instead of not_resolved.
	seen *memory
	aud  *auditor

	ctx    context.Context
	cancel context.CancelFunc

	setMu      sync.Mutex // serializes SetState
	mu         sync.Mutex // guards the fields below
	gen        uint64
	sheds      map[netip.Addr]*shed
	conns      map[*tracked]struct{}
	perSrc     map[netip.Addr]int
	unknownLog map[netip.Addr]time.Time

	lnMu      sync.Mutex
	listening bool
	serving   bool
	addrs     Addrs
	tcpLns    []net.Listener
	dnsUDP    net.PacketConn
	dnsTCP    net.Listener
	// loops are the running loops of tcpLns, dnsTCP and dnsUDP, in that
	// order (empty before Serve).
	loops []*loop

	// dispatchHook, when set (tests), runs between a connection's
	// admission at accept and its handler.
	dispatchHook atomic.Pointer[func(proto string)]

	wg sync.WaitGroup
	// feMu orders a front end's calls (enter) with Close: a call that
	// registers in wg does so before Close sets closed and waits.
	feMu      sync.Mutex
	closed    atomic.Bool
	closeOnce sync.Once
	errc      chan error

	// hooks are the reservations' test hooks (nil in production).
	hooks resHooks

	// rootsOnce and roots: the upstream roots of terminated connections,
	// read at the first one (upstreamRoots).
	rootsOnce sync.Once
	roots     *x509.CertPool
	// certNow is the clock leaves are signed by: the real one (the guest
	// checks them by it), whatever Config.Now is; tests change it.
	certNow func() time.Time
}

// New checks cfg and returns a gate that has bound nothing yet.
func New(cfg Config) (*Gate, error) {
	if !cfg.ListenIP.IsValid() || !cfg.ListenIP.Unmap().Is4() {
		return nil, errors.New("gate: ListenIP must be an IPv4 address")
	}
	cfg.ListenIP = cfg.ListenIP.Unmap()
	for _, f := range []struct{ p, def *int }{
		{&cfg.Ports.HTTP, &DefaultPorts.HTTP}, {&cfg.Ports.TLS, &DefaultPorts.TLS},
		{&cfg.Ports.TCP, &DefaultPorts.TCP}, {&cfg.Ports.DNS, &DefaultPorts.DNS},
	} {
		switch {
		case *f.p == 0:
			*f.p = *f.def
		case *f.p == AnyPort:
			*f.p = 0
		case *f.p < 0 || *f.p > 65535:
			return nil, fmt.Errorf("gate: port %d is outside 1 to 65535", *f.p)
		}
	}
	if len(cfg.Upstreams) == 0 && !cfg.NoResolvConf {
		ups, err := ResolvConfUpstreams(cfg.ResolvConf)
		if err != nil {
			return nil, err
		}
		cfg.Upstreams = ups
	}
	if err := checkUpstreams(cfg.Upstreams); err != nil {
		return nil, err
	}
	if cfg.NextUpstreamOnServfail && len(cfg.Upstreams) > maxUpstreams {
		return nil, fmt.Errorf("gate: %d upstream resolvers (at most %d)", len(cfg.Upstreams), maxUpstreams)
	}
	for _, p := range cfg.Unreachable {
		if !p.IsValid() {
			return nil, errors.New("gate: an Unreachable range is not a valid prefix")
		}
		// The guard checks unmapped IPv4 addresses, which an IPv6 (or
		// IPv4-mapped) prefix never contains: such a range would refuse
		// nothing.
		if !p.Addr().Is4() {
			return nil, fmt.Errorf("gate: Unreachable range %s is not an IPv4 prefix", p)
		}
	}
	now := cfg.Now
	if now == nil {
		now = time.Now
	}
	logf := cfg.Logf
	if logf == nil {
		logf = func(string, ...any) {}
	}
	sink := cfg.Audit
	if sink == nil {
		sink = discardSink{}
	}
	if cfg.OriginalDst == nil {
		cfg.OriginalDst = originalDst
	}
	lim := cfg.Limits.withDefaults()
	g := &Gate{
		cfg:        cfg,
		lim:        lim,
		now:        now,
		logf:       logf,
		guard:      newGuard(&cfg, now),
		mem:        newMemory(),
		seen:       newMemory(),
		aud:        &auditor{sink: sink, logf: logf, now: now},
		sheds:      map[netip.Addr]*shed{},
		conns:      map[*tracked]struct{}{},
		perSrc:     map[netip.Addr]int{},
		unknownLog: map[netip.Addr]time.Time{},
		errc:       make(chan error, 8),
		certNow:    time.Now,
	}
	g.res = &resolver{upstreams: slices.Clone(cfg.Upstreams), timeout: lim.UpstreamDNSTimeout, guard: g.guard, nextOnServfail: cfg.NextUpstreamOnServfail}
	g.ctx, g.cancel = context.WithCancel(context.Background())
	return g, nil
}

// Listen binds every listener. Serve calls it when it has not been called.
func (g *Gate) Listen() error {
	g.lnMu.Lock()
	defer g.lnMu.Unlock()
	if g.closed.Load() {
		return ErrClosed
	}
	if g.listening {
		return nil
	}
	if err := barrierHolds(); err != nil {
		return err
	}
	ip := g.cfg.ListenIP.String()
	bind := func(port int) (net.Listener, error) {
		return reuseLC.Listen(context.Background(), "tcp4", net.JoinHostPort(ip, strconv.Itoa(port)))
	}
	var lns []net.Listener
	fail := func(err error) error {
		for _, l := range lns {
			_ = l.Close()
		}
		return fmt.Errorf("gate: listen: %w", err)
	}
	for _, p := range []int{g.cfg.Ports.HTTP, g.cfg.Ports.TLS, g.cfg.Ports.TCP} {
		l, err := bind(p)
		if err != nil {
			return fail(err)
		}
		lns = append(lns, l)
	}
	// DNS listens on one port over TCP and UDP. With any free port, the
	// UDP side of the port TCP got may be taken: try again.
	var dnsTCP net.Listener
	var dnsUDP net.PacketConn
	for attempt := 0; ; attempt++ {
		l, err := bind(g.cfg.Ports.DNS)
		if err != nil {
			return fail(err)
		}
		dnsPort := l.Addr().(*net.TCPAddr).Port
		pc, err := reuseLC.ListenPacket(context.Background(), "udp4", net.JoinHostPort(ip, strconv.Itoa(dnsPort)))
		if err == nil {
			dnsTCP, dnsUDP = l, pc
			break
		}
		_ = l.Close()
		if g.cfg.Ports.DNS != 0 || attempt >= 20 {
			return fail(err)
		}
	}
	lns = append(lns, dnsTCP)
	g.tcpLns = lns[:3]
	g.dnsTCP = dnsTCP
	g.dnsUDP = dnsUDP
	tcpAP := func(l net.Listener) netip.AddrPort { return l.Addr().(*net.TCPAddr).AddrPort() }
	g.addrs = Addrs{
		HTTP: tcpAP(lns[0]), TLS: tcpAP(lns[1]), TCP: tcpAP(lns[2]), DNSTCP: tcpAP(dnsTCP),
		DNSUDP: dnsUDP.LocalAddr().(*net.UDPAddr).AddrPort(),
	}
	// The listeners take SO_REUSEPORT for the barrier: no other socket
	// may share their ports.
	tcpPorts := []uint16{g.addrs.HTTP.Port(), g.addrs.TLS.Port(), g.addrs.TCP.Port(), g.addrs.DNSTCP.Port()}
	if err := soleBinder(g.cfg.ListenIP, tcpPorts, g.addrs.DNSUDP.Port()); err != nil {
		for _, l := range lns {
			_ = l.Close()
		}
		_ = dnsUDP.Close()
		g.tcpLns, g.dnsTCP, g.dnsUDP = nil, nil, nil
		return err
	}
	g.guard.setOwnPorts(tcpPorts)
	g.listening = true
	return nil
}

// reuseLC binds with SO_REUSEPORT.
var reuseLC = net.ListenConfig{Control: reusePort}

// loop is one listener's accept or read loop.
type loop struct {
	// retired: its listener was replaced by the barrier; its close ends
	// the loop quietly.
	retired atomic.Bool
	done    chan struct{}
}

func newLoop() *loop { return &loop{done: make(chan struct{})} }

// startLoopsLocked starts a loop for each listener (lnMu held).
func (g *Gate) startLoopsLocked() {
	handlers := []func(*accepted){g.handleHTTP, g.handleTLS, g.handleTCP}
	protos := []string{ProtoHTTP, ProtoTLS, ProtoTCP}
	g.loops = g.loops[:0]
	for i, l := range g.tcpLns {
		lp := newLoop()
		g.loops = append(g.loops, lp)
		g.wg.Add(1)
		go g.acceptLoop(lp, l, protos[i], handlers[i])
	}
	lt, lu := newLoop(), newLoop()
	g.loops = append(g.loops, lt, lu)
	g.wg.Add(2)
	go g.acceptLoop(lt, g.dnsTCP, ProtoDNS, g.handleDNSTCP)
	go g.serveUDP(lu, g.dnsUDP)
}

// recycle is the barrier SetState puts before acknowledging a state that
// removes a shed: each listener's successor is bound on its port
// (SO_REUSEPORT) and served, then the listener is closed and its loop
// waited for. What a removed shed sent and the gate had not read yet (a
// connection in a listener's accept queue, a datagram in the DNS socket's
// receive queue) goes with the old socket: the kernel resets the queued
// connections and drops the queued datagrams. What an old loop read before
// its socket closed was given its identity under the state before the
// removal (the removed shed's own), and the removal then revokes it. So
// nothing the removed shed sent is ever judged as a later holder of its
// address.
func (g *Gate) recycle() error {
	if err := barrierHolds(); err != nil {
		return err
	}
	g.lnMu.Lock()
	if g.closed.Load() {
		g.lnMu.Unlock()
		return ErrClosed
	}
	if !g.listening {
		g.lnMu.Unlock()
		return nil
	}
	var newTCP []net.Listener
	var newUDP net.PacketConn
	abort := func(err error) error {
		for _, l := range newTCP {
			_ = l.Close()
		}
		if newUDP != nil {
			_ = newUDP.Close()
		}
		g.lnMu.Unlock()
		return fmt.Errorf("gate: barrier: %w", err)
	}
	for _, l := range append(append([]net.Listener(nil), g.tcpLns...), g.dnsTCP) {
		nl, err := reuseLC.Listen(context.Background(), "tcp4", l.Addr().String())
		if err != nil {
			return abort(err)
		}
		newTCP = append(newTCP, nl)
	}
	nu, err := reuseLC.ListenPacket(context.Background(), "udp4", g.dnsUDP.LocalAddr().String())
	if err != nil {
		return abort(err)
	}
	newUDP = nu
	oldTCP := append(append([]net.Listener(nil), g.tcpLns...), g.dnsTCP)
	oldUDP := g.dnsUDP
	oldLoops := g.loops
	g.tcpLns, g.dnsTCP, g.dnsUDP = newTCP[:3], newTCP[3], newUDP
	g.loops = nil
	if g.serving {
		g.startLoopsLocked()
	}
	for _, lp := range oldLoops {
		lp.retired.Store(true)
	}
	for _, l := range oldTCP {
		_ = l.Close()
	}
	_ = oldUDP.Close()
	g.lnMu.Unlock()
	for _, lp := range oldLoops {
		<-lp.done
	}
	return nil
}

// Addrs reports the bound addresses (zero before Listen).
func (g *Gate) Addrs() Addrs {
	g.lnMu.Lock()
	defer g.lnMu.Unlock()
	return g.addrs
}

// Serve binds (if Listen was not called) and serves until ctx is done or a
// listener fails, then closes the gate. It returns nil when ctx ended it.
func (g *Gate) Serve(ctx context.Context) error {
	if err := g.Listen(); err != nil {
		return err
	}
	g.lnMu.Lock()
	if g.serving || g.closed.Load() {
		g.lnMu.Unlock()
		return errors.New("gate: already served")
	}
	g.serving = true
	g.startLoopsLocked()
	g.lnMu.Unlock()

	var err error
	select {
	case <-ctx.Done():
	case err = <-g.errc:
	case <-g.ctx.Done():
	}
	_ = g.Close()
	return err
}

// fail reports a listener's failure to Serve (the first few; Serve ends at
// the first).
func (g *Gate) fail(err error) {
	if g.closed.Load() {
		return
	}
	select {
	case g.errc <- err:
	default:
	}
}

// acceptLoop accepts on l and, before it starts a connection's handler,
// binds and registers the connection to the incarnation at its source
// (admitAccepted): a handler that runs late never sees a later
// incarnation, because SetState has already revoked its connection.
func (g *Gate) acceptLoop(lp *loop, l net.Listener, proto string, handle func(*accepted)) {
	defer g.wg.Done()
	defer close(lp.done)
	for {
		if g.cfg.beforeRead != nil {
			g.cfg.beforeRead(proto)
		}
		c, err := l.Accept()
		if err != nil {
			if g.closed.Load() || lp.retired.Load() {
				return
			}
			var ne net.Error
			if errors.As(err, &ne) && ne.Timeout() {
				continue
			}
			g.fail(fmt.Errorf("gate: accept: %w", err))
			return
		}
		tc, ok := c.(*net.TCPConn)
		if !ok {
			_ = c.Close()
			continue
		}
		a := g.admitAccepted(g.tcpGuest(tc), proto)
		if a == nil {
			continue
		}
		g.wg.Add(1)
		go func() {
			defer g.wg.Done()
			if hook := g.dispatchHook.Load(); hook != nil {
				(*hook)(proto)
			}
			if g.current(a.t) == nil { // revoked before its handler ran
				a.p.kill()
				g.release(a.t)
				return
			}
			handle(a)
		}()
	}
}

// Close stops the listeners, resets every connection the gate carries (DNS
// over TCP included), cancels its lookups and dials, and waits for its
// goroutines. Nothing it waits for can block on a guest: every write to a
// guest ends when the guest's connection is reset.
func (g *Gate) Close() error {
	g.closeOnce.Do(func() {
		g.feMu.Lock()
		g.closed.Store(true)
		g.feMu.Unlock()
		g.cancel()
		g.lnMu.Lock()
		for _, l := range g.tcpLns {
			_ = l.Close()
		}
		if g.dnsUDP != nil {
			_ = g.dnsUDP.Close()
		}
		if g.dnsTCP != nil {
			_ = g.dnsTCP.Close()
		}
		g.lnMu.Unlock()
		g.mu.Lock()
		var kills []*tracked
		for t := range g.conns {
			kills = append(kills, t)
		}
		var ups []*upstream
		for _, s := range g.sheds {
			if s.up != nil {
				ups = append(ups, s.up)
			}
		}
		g.mu.Unlock()
		for _, t := range kills {
			t.kill()
		}
		for _, u := range ups {
			u.close()
		}
	})
	g.wg.Wait()
	return nil
}

// srcOf is the guest's address of a connection.
func srcOf(c net.Conn) netip.Addr { return addrOf(c.RemoteAddr()) }

// dial connects to ap on a shed's behalf, through the guard.
func (g *Gate) dial(ctx context.Context, ap netip.AddrPort) (net.Conn, error) {
	if err := g.guard.check(ap); err != nil {
		return nil, err
	}
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	ctx, cancel := context.WithTimeout(ctx, g.lim.DialTimeout)
	defer cancel()
	if g.cfg.DialContext != nil {
		return g.cfg.DialContext(ctx, "tcp4", ap.String())
	}
	d := net.Dialer{Control: g.guard.control}
	return d.DialContext(ctx, "tcp4", ap.String())
}

// dialExempt connects to ap without the guard: only for a gatetest
// build's fixed name (dialName), never otherwise.
func (g *Gate) dialExempt(ctx context.Context, ap netip.AddrPort) (net.Conn, error) {
	if !gatetest.Built() {
		return nil, &guardError{addr: ap, detail: "no test seam in this build"}
	}
	ctx, cancel := context.WithTimeout(ctx, g.lim.DialTimeout)
	defer cancel()
	if g.cfg.DialContext != nil {
		return g.cfg.DialContext(ctx, "tcp4", ap.String())
	}
	var d net.Dialer
	return d.DialContext(ctx, "tcp4", ap.String())
}

// dialName resolves name with the gate's own resolver and connects to the
// first address that the guard allows and that answers. The address the
// guest asked for is never used. On failure it returns an audit reason.
// ctx is the connection's: its revocation cancels the lookup and the dial.
func (g *Gate) dialName(ctx context.Context, name string, port int) (net.Conn, netip.AddrPort, string) {
	if ctx.Err() != nil {
		return nil, netip.AddrPort{}, ReasonRevoked
	}
	ups := g.res.current()
	lctx, cancel := context.WithTimeout(ctx, g.lookupBudget(ups))
	res, err := g.res.lookupA(lctx, ups, name)
	cancel()
	if ctx.Err() != nil {
		return nil, netip.AddrPort{}, ReasonRevoked
	}
	if err != nil {
		return nil, netip.AddrPort{}, ReasonUpstreamUnreachable
	}
	if len(res.addrs) == 0 {
		if len(res.dropped) > 0 {
			return nil, netip.AddrPortFrom(res.dropped[0], uint16(port)), ReasonBlockedAddress
		}
		return nil, netip.AddrPort{}, ReasonNoAddress
	}
	reason := ReasonUpstreamUnreachable
	var last netip.AddrPort
	if a, ok := gatetest.Host(name); ok {
		// The gatetest build's fixed name (plan 045 G16; never in a
		// release): its address is exempt from the guard for this name
		// only, and a mapped port replaces the one asked for (a fake
		// upstream on a high port of the server's host).
		p := uint16(port)
		if mp := gatetest.Port(name); mp != 0 {
			p = mp
		}
		ap := netip.AddrPortFrom(a, p)
		c, err := g.dialExempt(ctx, ap)
		if err != nil {
			if ctx.Err() != nil {
				return nil, ap, ReasonRevoked
			}
			return nil, ap, ReasonUpstreamUnreachable
		}
		return c, ap, ""
	}
	for _, a := range res.addrs {
		ap := netip.AddrPortFrom(a, uint16(port))
		last = ap
		c, err := g.dial(ctx, ap)
		if err == nil {
			return c, ap, ""
		}
		if ctx.Err() != nil {
			return nil, ap, ReasonRevoked
		}
		var ge *guardError
		if errors.As(err, &ge) {
			reason = ReasonBlockedAddress
		}
	}
	return nil, last, reason
}

// auditConn writes a decision line for a connection that names no rule
// set (a refusal, or one no entry decided).
func (g *Gate) auditConn(s *shed, src netip.Addr, proto, verdict, reason, host string, port int, addr netip.AddrPort) {
	g.auditDecision(s, src, proto, verdict, reason, host, port, addr, "")
}

// auditAdmitted writes the decision line of a carried connection: an allow
// line names ruleSet (ruleSets'), a would_deny line none.
func (g *Gate) auditAdmitted(s *shed, src netip.Addr, proto, verdict, host string, port int, addr netip.AddrPort, ruleSet string) {
	g.auditDecision(s, src, proto, verdict, admitReason(verdict), host, port, addr, ruleSet)
}

func (g *Gate) auditDecision(s *shed, src netip.Addr, proto, verdict, reason, host string, port int, addr netip.AddrPort, ruleSet string) {
	if s.quiet() {
		return
	}
	r := Record{
		Event: EventDecision, Source: src.String(), Protocol: proto,
		Verdict: verdict, Reason: reason, Host: host, Port: port,
	}
	if verdict == VerdictAllow {
		r.RuleSet = ruleSet
	}
	if addr.IsValid() {
		r.Address = addr.String()
	}
	if s != nil {
		stamp(&r, &s.ident)
	}
	g.aud.write(r)
}

// abandoned reports whether a connection ended before the guest sent a
// byte: it closed or reset it with nothing read (read is the count). Such a
// connection asked for nothing, so nothing was decided. The reset is the
// front end's (ErrGuestReset, GuestConn).
func abandoned(err error, read int64) bool {
	return read == 0 && (errors.Is(err, io.EOF) || errors.Is(err, ErrGuestReset))
}

// auditAbandoned records a connection the guest closed before sending a
// byte (a client racing several connections closes the losers so) as a
// close line with nothing carried, not as a decision: the refusal views,
// which read decision lines only, do not count it as a refusal.
func (g *Gate) auditAbandoned(s *shed, src netip.Addr, proto string, port int, start time.Time) {
	g.auditClose(s, src, proto, VerdictDeny, "", port, netip.AddrPort{}, 0, 0, start, false)
}

// auditClose writes a close line for a carried connection.
func (g *Gate) auditClose(s *shed, src netip.Addr, proto, verdict, host string, port int, addr netip.AddrPort, up, down int64, start time.Time, revoked bool) {
	if s.quiet() {
		return
	}
	reason := ReasonClosed
	if revoked {
		reason = ReasonRevoked
	}
	r := Record{
		Event: EventClose, Source: src.String(), Protocol: proto,
		Verdict: verdict, Reason: reason, Host: host, Port: port,
		BytesUp: i64(up), BytesDown: i64(down), DurationMS: i64(g.now().Sub(start).Milliseconds()),
	}
	if addr.IsValid() {
		r.Address = addr.String()
	}
	stamp(&r, &s.ident)
	g.aud.write(r)
}
