package gate

import (
	"context"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"sort"
	"strings"
	"sync"
	"syscall"
	"time"

	"github.com/miekg/dns"

	"github.com/charliek/shed/internal/gate/gatetest"
)

// Bounds on how long the gate holds an address it resolved for a shed's
// exact-host port rule: the record's TTL, raised to at least
// DefaultMemoryMinTTL (so a connection made right after a short-lived answer
// still maps back) and cut to at most DefaultMemoryMaxTTL (so a long TTL
// cannot keep an address authorized for a day). The guest is told at most
// the upper bound, so its cache never outlives the gate's memory.
const (
	DefaultMemoryMinTTL = 30 * time.Second
	DefaultMemoryMaxTTL = time.Hour
	// maxMemoryPerShed bounds the (address, name) pairs held for one
	// incarnation; at it, expired pairs are swept and new ones dropped.
	maxMemoryPerShed = 8192
	// maxAliasChain bounds the CNAME chain followed in an answer.
	maxAliasChain = 8
)

// lookupResult is the gate's own resolution of a name: only A records on
// the name's own alias chain, with the guard's refusals taken out.
type lookupResult struct {
	rcode   int
	addrs   []netip.Addr
	dropped []netip.Addr // refused by the guard (blocked or the host's)
	outside int          // A records not on the name's alias chain
	ttl     uint32       // the smallest TTL on the chain and the kept records
}

// resolver asks the host's upstream resolvers. Its own queries are the
// gate's, not a shed's: the dial guard does not apply to them.
type resolver struct {
	mu        sync.RWMutex
	upstreams []string // replaced whole by set, never changed in place

	timeout time.Duration
	guard   *guard
	// nextOnServfail: a SERVFAIL answer tries the next upstream
	// (Config.NextUpstreamOnServfail), and each attempt (a transport's
	// connect and exchange together) is bounded by timeout.
	nextOnServfail bool
	// dialControl, when set (tests only), is the upstream dialer's Control
	// hook.
	dialControl func(network, address string, c syscall.RawConn) error
}

var errNoUpstream = errors.New("gate: no upstream resolver answered")

func (r *resolver) current() []string {
	r.mu.RLock()
	defer r.mu.RUnlock()
	return r.upstreams
}

func (r *resolver) set(ups []string) {
	r.mu.Lock()
	r.upstreams = ups
	r.mu.Unlock()
}

// maxUpstreams bounds the upstreams a gate that tries the next one on a
// SERVFAIL (NextUpstreamOnServfail) is given, so a lookup's budget, which
// covers each of them, stays bounded.
const maxUpstreams = 8

// lookupBudget bounds one lookup through the gate's resolver over ups (the
// list the lookup asks: one snapshot, taken before the budget, so a
// SetUpstreams meanwhile cannot leave a longer list with a shorter
// budget). By default (Firecracker) it is twice UpstreamDNSTimeout, as it
// always was. A gate that tries the next upstream on a SERVFAIL gets that
// for each upstream (a UDP query and its TCP retry), so that the last one
// is reached when the others time out.
func (g *Gate) lookupBudget(ups []string) time.Duration {
	per := 2 * g.lim.UpstreamDNSTimeout
	if !g.res.nextOnServfail {
		return per
	}
	n := min(max(len(ups), 1), maxUpstreams)
	return time.Duration(n) * per
}

// checkUpstreams checks each upstream is "host:port".
func checkUpstreams(ups []string) error {
	for _, u := range ups {
		if _, _, err := net.SplitHostPort(u); err != nil {
			return fmt.Errorf("gate: upstream resolver %q: %w", u, err)
		}
	}
	return nil
}

func (r *resolver) exchange(ctx context.Context, ups []string, name string) (*dns.Msg, error) {
	return r.query(ctx, ups, name, dns.TypeA)
}

// query asks the upstreams ups (a snapshot of current), in order, a question the gate built itself:
// name (fully qualified) and qtype, recursion desired, EDNS0 at 1232 bytes.
// A failure to reach one (a timeout included) tries the next, and so does
// a SERVFAIL with nextOnServfail (when every one fails so, the last
// SERVFAIL is the answer). A reply whose question is not the one asked
// (its name, type or class) is no answer from that upstream.
func (r *resolver) query(ctx context.Context, ups []string, name string, qtype uint16) (*dns.Msg, error) {
	m := new(dns.Msg)
	m.SetQuestion(name, qtype)
	m.RecursionDesired = true
	m.SetEdns0(1232, false)
	lastErr := errNoUpstream
	var servfail *dns.Msg
	for _, up := range ups {
		if err := ctx.Err(); err != nil {
			return nil, err // revoked or timed out: ask no one else
		}
		in, err := r.attempt(ctx, &dns.Client{Net: "udp", Timeout: r.timeout, UDPSize: 1232}, m, up)
		if err == nil && in.Truncated {
			in, err = r.attempt(ctx, &dns.Client{Net: "tcp", Timeout: r.timeout}, m, up)
		}
		if err != nil {
			if ctx.Err() != nil {
				return nil, ctx.Err()
			}
			lastErr = err
			continue
		}
		if len(in.Question) != 1 || !strings.EqualFold(in.Question[0].Name, name) || in.Question[0].Qtype != qtype || in.Question[0].Qclass != m.Question[0].Qclass {
			lastErr = fmt.Errorf("gate: upstream %s answered another question", up)
			continue
		}
		if r.nextOnServfail && in.Rcode == dns.RcodeServerFailure {
			servfail = in
			continue
		}
		return in, nil
	}
	if servfail != nil {
		return servfail, nil
	}
	return nil, lastErr
}

// attempt asks one upstream over c's transport. By default (Firecracker)
// the connect and the exchange each get the timeout, as they always did.
// With nextOnServfail one deadline bounds both, so that an upstream costs
// at most twice the timeout (UDP, then TCP) and lookupBudget reaches the
// last one.
func (r *resolver) attempt(ctx context.Context, c *dns.Client, m *dns.Msg, up string) (*dns.Msg, error) {
	if r.dialControl != nil {
		c.Dialer = &net.Dialer{Timeout: r.timeout, Control: r.dialControl}
	}
	if !r.nextOnServfail {
		return exchangeOnce(ctx, c, m, up)
	}
	actx, cancel := context.WithTimeout(ctx, r.timeout)
	defer cancel()
	return exchangeOnce(actx, c, m, up)
}

// exchangeOnce asks one upstream. The DNS library only takes the context's
// deadline; a cancellation (a revocation, or the gate closing) closes the
// socket so the exchange ends at once.
func exchangeOnce(ctx context.Context, c *dns.Client, m *dns.Msg, up string) (*dns.Msg, error) {
	co, err := c.DialContext(ctx, up)
	if err != nil {
		return nil, err
	}
	defer co.Close()
	stop := context.AfterFunc(ctx, func() { _ = co.Close() })
	defer stop()
	in, _, err := c.ExchangeWithConnContext(ctx, m, co)
	return in, err
}

// lookupA resolves name (canonical, without the root dot) through ups.
func (r *resolver) lookupA(ctx context.Context, ups []string, name string) (lookupResult, error) {
	// The gatetest build's fixed names (plan 045 G16; never in a
	// release): the address is the test's, and the guard is not asked for
	// it (the dial for this name skips it too, Gate.dialName).
	if a, ok := gatetest.Host(name); ok {
		return lookupResult{rcode: dns.RcodeSuccess, addrs: []netip.Addr{a}, ttl: 30}, nil
	}
	fq := dns.Fqdn(name)
	in, err := r.exchange(ctx, ups, fq)
	if err != nil {
		return lookupResult{}, err
	}
	res := lookupResult{rcode: in.Rcode}
	if in.Rcode != dns.RcodeSuccess {
		return res, nil
	}
	chain, chainTTL := aliasChain(in.Answer, fq)
	ttl := chainTTL
	seen := map[netip.Addr]bool{}
	for _, rr := range in.Answer {
		a, ok := rr.(*dns.A)
		if !ok {
			continue
		}
		if a.Hdr.Class != dns.ClassINET || !chain[strings.ToLower(a.Hdr.Name)] {
			res.outside++
			continue
		}
		addr, ok := netip.AddrFromSlice(a.A.To4())
		if !ok || seen[addr] {
			continue
		}
		seen[addr] = true
		if a.Hdr.Ttl < ttl {
			ttl = a.Hdr.Ttl
		}
		if why := r.guard.addrRefusal(addr); why != "" {
			res.dropped = append(res.dropped, addr)
			continue
		}
		res.addrs = append(res.addrs, addr)
	}
	if len(res.addrs) > 0 || len(res.dropped) > 0 {
		res.ttl = ttl
	}
	return res, nil
}

// aliasChain follows CNAME records from owner through the answer section
// and returns the names on the chain (lower case, fully qualified) and the
// smallest CNAME TTL on it.
func aliasChain(answer []dns.RR, owner string) (map[string]bool, uint32) {
	cnames := map[string]*dns.CNAME{}
	for _, rr := range answer {
		if c, ok := rr.(*dns.CNAME); ok && c.Hdr.Class == dns.ClassINET {
			k := strings.ToLower(c.Hdr.Name)
			if _, dup := cnames[k]; !dup {
				cnames[k] = c
			}
		}
	}
	cur := strings.ToLower(owner)
	chain := map[string]bool{cur: true}
	ttl := uint32(1<<32 - 1)
	for i := 0; i < maxAliasChain; i++ {
		c, ok := cnames[cur]
		if !ok {
			break
		}
		if c.Hdr.Ttl < ttl {
			ttl = c.Hdr.Ttl
		}
		next := strings.ToLower(c.Target)
		if chain[next] {
			break
		}
		chain[next] = true
		cur = next
	}
	return chain, ttl
}

// memory holds, per shed incarnation, the addresses the gate resolved for
// names it must map back from an address: what the listener for other ports
// admits. It holds at most maxMemoryPerShed (address, name) pairs per
// incarnation and sweeps out expired pairs as it goes (every
// memorySweepEvery, and whenever the cap is reached), so a shed that keeps
// resolving names, new addresses or not, cannot grow it without bound.
type memory struct {
	mu  sync.Mutex
	max int
	m   map[string]*shedMemory
}

// memorySweepEvery is how often remember sweeps an incarnation's expired
// pairs even below the cap.
const memorySweepEvery = 30 * time.Second

type shedMemory struct {
	byAddr    map[netip.Addr]map[string]time.Time // addr -> name -> expiry
	pairs     int
	nextSweep time.Time
}

func newMemory() *memory { return &memory{max: maxMemoryPerShed, m: map[string]*shedMemory{}} }

// remember records name for addrs in incarnation key until exp. A new pair
// past the cap (after a sweep) is not recorded.
func (m *memory) remember(key, name string, addrs []netip.Addr, exp, now time.Time) {
	m.mu.Lock()
	defer m.mu.Unlock()
	sm := m.m[key]
	if sm == nil {
		sm = &shedMemory{byAddr: map[netip.Addr]map[string]time.Time{}, nextSweep: now.Add(memorySweepEvery)}
		m.m[key] = sm
	}
	if !now.Before(sm.nextSweep) {
		sm.sweep(now)
	}
	for _, a := range addrs {
		if old, ok := sm.byAddr[a][name]; ok {
			if exp.After(old) {
				sm.byAddr[a][name] = exp
			}
			continue
		}
		if sm.pairs >= m.max {
			sm.sweep(now)
			if sm.pairs >= m.max {
				return
			}
		}
		// Read the address's names only now: the sweep may have removed
		// them all, and the map with them.
		names := sm.byAddr[a]
		if names == nil {
			names = map[string]time.Time{}
			sm.byAddr[a] = names
		}
		names[name] = exp
		sm.pairs++
	}
}

// sweep drops the expired pairs.
func (sm *shedMemory) sweep(now time.Time) {
	for a, names := range sm.byAddr {
		for n, exp := range names {
			if !now.Before(exp) {
				delete(names, n)
				sm.pairs--
			}
		}
		if len(names) == 0 {
			delete(sm.byAddr, a)
		}
	}
	sm.nextSweep = now.Add(memorySweepEvery)
}

// names returns the names still valid for addr in incarnation key, sorted.
func (m *memory) names(key string, addr netip.Addr, now time.Time) []string {
	m.mu.Lock()
	defer m.mu.Unlock()
	sm := m.m[key]
	if sm == nil {
		return nil
	}
	var out []string
	for n, exp := range sm.byAddr[addr] {
		if now.Before(exp) {
			out = append(out, n)
		}
	}
	sort.Strings(out)
	return out
}

// pairs is how many (address, name) pairs incarnation key holds.
func (m *memory) pairs(key string) int {
	m.mu.Lock()
	defer m.mu.Unlock()
	if sm := m.m[key]; sm != nil {
		return sm.pairs
	}
	return 0
}

// prune keeps only the (incarnation, name) pairs keep accepts.
func (m *memory) prune(keep func(key, name string) bool) {
	m.mu.Lock()
	defer m.mu.Unlock()
	for key, sm := range m.m {
		for a, names := range sm.byAddr {
			for n := range names {
				if !keep(key, n) {
					delete(names, n)
					sm.pairs--
				}
			}
			if len(names) == 0 {
				delete(sm.byAddr, a)
			}
		}
		if len(sm.byAddr) == 0 {
			delete(m.m, key)
		}
	}
}

// bucket is a token bucket: a shed's DNS query rate limit.
type bucket struct {
	mu      sync.Mutex
	rate    float64
	burst   float64
	tokens  float64
	last    time.Time
	lastLog time.Time
}

func newBucket(rate float64, burst int, now time.Time) *bucket {
	return &bucket{rate: rate, burst: float64(burst), tokens: float64(burst), last: now}
}

func (b *bucket) allow(now time.Time) bool {
	b.mu.Lock()
	defer b.mu.Unlock()
	if el := now.Sub(b.last).Seconds(); el > 0 {
		b.tokens += el * b.rate
		if b.tokens > b.burst {
			b.tokens = b.burst
		}
		b.last = now
	}
	if b.tokens < 1 {
		return false
	}
	b.tokens--
	return true
}

// shouldLog limits rate_limited audit lines to one a second per shed.
func (b *bucket) shouldLog(now time.Time) bool {
	b.mu.Lock()
	defer b.mu.Unlock()
	if now.Sub(b.lastLog) < time.Second {
		return false
	}
	b.lastLog = now
	return true
}
