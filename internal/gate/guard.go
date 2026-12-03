package gate

import (
	"fmt"
	"net"
	"net/netip"
	"sync"
	"syscall"
	"time"

	"github.com/charliek/shed/internal/netpolicy"
)

// blockedPrefixes is the fence's blocklist (netpolicy.BlockedCIDRs): the
// gate refuses to connect a shed to any of it, as the fence refuses to
// forward to it.
var blockedPrefixes = func() []netip.Prefix {
	out := make([]netip.Prefix, 0, len(netpolicy.BlockedCIDRs))
	for _, s := range netpolicy.BlockedCIDRs {
		out = append(out, netip.MustParsePrefix(s))
	}
	return out
}()

// DefaultHostAddrsRefresh is how often the guard re-reads the host's own
// addresses, so one added after the gate started is refused within it.
const DefaultHostAddrsRefresh = 2 * time.Second

// guardError is a dial the guard refused.
type guardError struct {
	addr   netip.AddrPort
	detail string
}

func (e *guardError) Error() string {
	return fmt.Sprintf("gate: %s refused: %s", e.addr, e.detail)
}

// guard decides which addresses the gate may connect a shed to. It runs in
// the dialer's Control hook, so it sees the address actually connected to,
// and the gate also calls it before dialling. The gate's own queries to its
// upstream resolvers do not pass through it (on a systemd-resolved host the
// upstream is 127.0.0.53).
type guard struct {
	allow    []netip.Prefix
	listenIP netip.Addr
	source   func() ([]netip.Addr, error)
	refresh  time.Duration
	now      func() time.Time

	mu       sync.Mutex
	ownPorts map[uint16]bool
	host     map[netip.Addr]bool
	readAt   time.Time
	haveHost bool
	hostErr  error
}

func newGuard(cfg *Config, now func() time.Time) *guard {
	src := cfg.HostAddrs
	if src == nil {
		src = interfaceAddrs
	}
	refresh := cfg.HostAddrsRefresh
	if refresh <= 0 {
		refresh = DefaultHostAddrsRefresh
	}
	return &guard{
		allow:    cfg.GuardAllow,
		listenIP: cfg.ListenIP.Unmap(),
		source:   src,
		refresh:  refresh,
		now:      now,
		ownPorts: map[uint16]bool{},
	}
}

func (g *guard) setOwnPorts(ports []uint16) {
	g.mu.Lock()
	defer g.mu.Unlock()
	g.ownPorts = map[uint16]bool{}
	for _, p := range ports {
		g.ownPorts[p] = true
	}
}

// hostAddrs returns the host's addresses, re-read when older than the
// refresh interval. A read that fails keeps the last good set; with none,
// the error is returned and every address is refused.
func (g *guard) hostAddrsLocked() (map[netip.Addr]bool, error) {
	now := g.now()
	if g.haveHost && now.Sub(g.readAt) < g.refresh {
		return g.host, nil
	}
	addrs, err := g.source()
	if err != nil {
		g.hostErr = err
		if g.haveHost {
			return g.host, nil
		}
		return nil, err
	}
	m := make(map[netip.Addr]bool, len(addrs))
	for _, a := range addrs {
		m[a.Unmap()] = true
	}
	g.host, g.readAt, g.haveHost, g.hostErr = m, now, true, nil
	return m, nil
}

// addrRefusal says why the gate may not connect a shed to a, or "".
func (g *guard) addrRefusal(a netip.Addr) string {
	g.mu.Lock()
	defer g.mu.Unlock()
	return g.addrRefusalLocked(a)
}

func (g *guard) addrRefusalLocked(a netip.Addr) string {
	a = a.Unmap()
	if !a.Is4() {
		return "not an IPv4 address"
	}
	host, err := g.hostAddrsLocked()
	if err != nil {
		return "the host's addresses cannot be read: " + err.Error()
	}
	if host[a] {
		return "one of the host's own addresses"
	}
	for _, p := range g.allow {
		if p.Contains(a) {
			return ""
		}
	}
	for _, p := range blockedPrefixes {
		if p.Contains(a) {
			return "in the blocked range " + p.String()
		}
	}
	return ""
}

// refusal says why the gate may not connect a shed to ap, or "".
func (g *guard) refusal(ap netip.AddrPort) string {
	g.mu.Lock()
	defer g.mu.Unlock()
	a := ap.Addr().Unmap()
	if g.ownPorts[ap.Port()] && (a == g.listenIP || a.IsLoopback() || a.IsUnspecified()) {
		return "the gate's own port"
	}
	return g.addrRefusalLocked(a)
}

func (g *guard) check(ap netip.AddrPort) error {
	if why := g.refusal(ap); why != "" {
		return &guardError{addr: ap, detail: why}
	}
	return nil
}

// control is the dialer's Control hook.
func (g *guard) control(network, address string, _ syscall.RawConn) error {
	ap, err := netip.ParseAddrPort(address)
	if err != nil {
		return &guardError{detail: fmt.Sprintf("unparseable address %q", address)}
	}
	if network != "tcp4" && network != "tcp" {
		return &guardError{addr: ap, detail: "network " + network}
	}
	return g.check(ap)
}

func interfaceAddrs() ([]netip.Addr, error) {
	addrs, err := net.InterfaceAddrs()
	if err != nil {
		return nil, err
	}
	out := make([]netip.Addr, 0, len(addrs))
	for _, a := range addrs {
		var ip net.IP
		switch v := a.(type) {
		case *net.IPNet:
			ip = v.IP
		case *net.IPAddr:
			ip = v.IP
		}
		if ad, ok := netip.AddrFromSlice(ip); ok {
			out = append(out, ad.Unmap())
		}
	}
	return out, nil
}
