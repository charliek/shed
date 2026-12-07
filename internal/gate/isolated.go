package gate

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/charliek/shed/internal/gate/policy"
	"github.com/miekg/dns"
)

// The isolated mode (plan 044 P3) is held by the gate for the VZ helper's
// shed, built in Go: it has no wire form, and policy.Parse, which the
// Firecracker control channel's set_state uses, reads gated policies only,
// so that channel refuses it as before. An isolated shed's
//
//   - TCP is an opaque guarded dial to the address the guest asked, on
//     every port (Admit, Reservation): nothing is parsed, no name is
//     redialled, nothing counts toward MaxConnsPerShed and no idle cut
//     applies (the front end's own limits do);
//   - DNS at the gateway (AnswerDNS, and TCP port 53 to ListenIP) is the
//     gate's resolver for every record type: the query is rebuilt, the
//     upstream's answer and authority records are passed on, and A records
//     whose address the guard refuses are withheld. Nothing else is
//     withheld: an AAAA answer is harmless because the guest has no IPv6
//     route (plan 044 V19), and an address in an HTTPS or SVCB hint is
//     refused at the dial like any other;
//   - decisions write no audit line.
//
// The guard applies to it as to a gated shed, with AllowCIDRs as extra
// exceptions to the blocked ranges.

// IsolatedPolicy is an isolated shed's policy.
type IsolatedPolicy struct {
	// AllowCIDRs are network.allow_cidrs: IPv4 ranges the shed may reach
	// although the blocked ranges cover them. They never open the host's
	// own addresses, Config.Unreachable, loopback, "this network",
	// multicast and the reserved range, or the gate's own address.
	AllowCIDRs []netip.Prefix
}

// validate checks p's ranges and returns a copy in canonical form.
func (p *IsolatedPolicy) validate() (*IsolatedPolicy, error) {
	out := &IsolatedPolicy{}
	for _, c := range p.AllowCIDRs {
		if !c.IsValid() || !c.Addr().Is4() {
			return nil, fmt.Errorf("isolated policy: allow range %s is not an IPv4 prefix", c)
		}
		out.AllowCIDRs = append(out.AllowCIDRs, c.Masked())
	}
	return out, nil
}

// ShedSpec is one shed's state built in Go, for SetShedStates: exactly one
// of Gated and Isolated.
type ShedSpec struct {
	Identity ShedIdentity
	// Gated is a gated shed's resolved policy; it is checked as the control
	// channel's is (policy.Parse of its encoding).
	Gated *policy.Policy
	// Credentials and CA are a gated shed's credential values and CA, as
	// ShedState's (plan 045 G9); refused with an isolated policy.
	Credentials *CredentialSet
	CA          *CAMaterial
	// Isolated is an isolated shed's policy.
	Isolated *IsolatedPolicy
}

// SetShedStates replaces the gate's whole state, as SetState does, from
// states built in Go: the front end that holds isolated sheds (the VZ
// helper) uses it. Generations, revocation (R14) and the per-shed results
// are SetState's; a revoked isolated connection is one whose shed is gone,
// is no longer isolated, or whose destination the new policy's ranges no
// longer allow.
func (g *Gate) SetShedStates(generation uint64, sheds map[netip.Addr]ShedSpec) (SetStateResult, error) {
	g.setMu.Lock()
	defer g.setMu.Unlock()
	if g.closed.Load() {
		return SetStateResult{}, ErrClosed
	}
	next := make(map[netip.Addr]*shed, len(sheds))
	origOf := make(map[netip.Addr]netip.Addr, len(sheds))
	res := SetStateResult{Generation: generation, Sheds: make(map[netip.Addr]ShedResult, len(sheds))}
	held := g.heldValues()
	for addr, sp := range sheds {
		if !addr.Unmap().Is4() {
			res.Sheds[addr] = ShedResult{State: ShedRefused, Reason: "the source address is not IPv4"}
			continue
		}
		s := &shed{ident: sp.Identity, key: sp.Identity.key()}
		switch {
		case sp.Identity.Name == "" || sp.Identity.CreatedAt.IsZero():
			s.reason = "the shed identity needs a name and created_at"
		case (sp.Gated == nil) == (sp.Isolated == nil):
			s.reason = "a shed state needs exactly one of a gated and an isolated policy"
		case sp.Isolated != nil && (sp.Credentials != nil || sp.CA != nil):
			s.reason = "credentials and a CA apply to a gated shed only"
		case sp.Gated != nil:
			raw, err := json.Marshal(sp.Gated)
			if err == nil {
				s.pol, err = policy.Parse(raw)
			}
			if err != nil {
				s.reason = err.Error()
			} else {
				g.loadSecrets(s, sp.Credentials, sp.CA, held)
			}
		default:
			iso, err := sp.Isolated.validate()
			if err != nil {
				s.reason = err.Error()
			} else {
				s.iso = iso
			}
		}
		a := addr.Unmap()
		if _, dup := next[a]; dup {
			return SetStateResult{}, fmt.Errorf("gate: source address %s given twice", a)
		}
		next[a] = s
		origOf[a] = addr
		if s.loaded() {
			res.Sheds[addr] = ShedResult{State: ShedLoaded}
		} else {
			res.Sheds[addr] = ShedResult{State: ShedRefused, Reason: s.reason}
		}
	}
	refuseSharedIdentities(next, origOf, &res)
	return g.applyLocked(generation, next, res)
}

// sameShedMode reports whether cur has s's mode (gated or isolated).
func sameShedMode(cur, s *shed) bool {
	if s.iso != nil {
		return cur.iso != nil
	}
	return cur.pol != nil
}

// SetUpstreams replaces the resolvers the gate asks ("host:port"), for the
// lookups that start after it (plan 044 V11: the VZ server pushes the
// Mac's resolvers when they change). An empty list leaves the gate with
// none: every lookup fails and is answered SERVFAIL. It does not read
// ResolvConf.
func (g *Gate) SetUpstreams(ups []string) error {
	if err := checkUpstreams(ups); err != nil {
		return err
	}
	// A port out of range would leave the gate with an upstream it can
	// never ask: refused here, so the list in use stays. (New keeps its
	// own check: Firecracker's upstreams are unchanged.)
	for _, u := range ups {
		_, port, _ := net.SplitHostPort(u)
		if n, err := strconv.ParseUint(port, 10, 16); err != nil || n == 0 {
			return fmt.Errorf("gate: upstream resolver %q: the port must be 1-65535", u)
		}
	}
	if g.res.nextOnServfail && len(ups) > maxUpstreams {
		return fmt.Errorf("gate: %d upstream resolvers (at most %d)", len(ups), maxUpstreams)
	}
	g.res.set(slices.Clone(ups))
	return nil
}

// Upstreams are the resolvers the gate asks now.
func (g *Gate) Upstreams() []string { return slices.Clone(g.res.current()) }

// IsGuardRefusal reports whether err is the address guard's refusal (from
// GuardCheck, CheckDestination, DialFor or Admit).
func IsGuardRefusal(err error) bool {
	var ge *guardError
	return errors.As(err, &ge)
}

// GuardCheck is the address guard alone, for an address a front end will
// send to on a shed's behalf: the blocked ranges with GuardAllow's
// exceptions, Unreachable, and the host's own addresses (read as
// Config.HostAddrsUncached says). Nil when allowed.
func (g *Gate) GuardCheck(a netip.Addr) error {
	ap := netip.AddrPortFrom(a.Unmap(), 0)
	if why := g.guard.addrRefusal(ap.Addr()); why != "" {
		return &guardError{addr: ap, detail: why}
	}
	return nil
}

// CheckDestination is GuardCheck for the shed at src: an isolated shed's
// AllowCIDRs are exceptions too. A source the gate holds no loaded shed
// for is refused. The VZ stack calls it for each new datagram flow, again
// while the flow lasts, and for each echo request it relays.
func (g *Gate) CheckDestination(src, dst netip.Addr) error {
	if !g.enter() {
		return ErrClosed
	}
	defer g.wg.Done()
	s, extra, err := g.exceptionsFor(src)
	if err != nil {
		return err
	}
	ap := netip.AddrPortFrom(dst.Unmap(), 0)
	if why := g.guard.addrRefusalWith(ap.Addr(), extra); why != "" {
		return &guardError{addr: ap, detail: why}
	}
	// Check again after the host's addresses were read: a state applied
	// meanwhile (an exception removed, the shed gone) wins.
	s2, extra2, err := g.exceptionsFor(src)
	switch {
	case err != nil:
		return err
	case s2.key != s.key:
		return fmt.Errorf("gate: %s: %s", src.Unmap(), ReasonRevoked)
	case !g.guard.policyAllows(ap.Addr(), extra2):
		return &guardError{addr: ap, detail: "no longer allowed for this shed"}
	}
	return nil
}

// exceptionsFor is the shed at src and its extra guard exceptions (an
// isolated shed's AllowCIDRs); an error when no loaded shed is there or
// the gate is closed.
func (g *Gate) exceptionsFor(src netip.Addr) (*shed, []netip.Prefix, error) {
	if g.closed.Load() {
		return nil, nil, ErrClosed
	}
	s, why := g.lookupAny(src)
	if why != "" {
		return nil, nil, fmt.Errorf("gate: %s: %s", src.Unmap(), why)
	}
	if s.iso != nil {
		return s, s.iso.AllowCIDRs, nil
	}
	return s, nil, nil
}

// DialFor connects to dst on behalf of the shed at src through the
// address guard: network is "tcp4" or "udp4" (a datagram flow's connected
// socket, which accepts replies from dst alone). dst is checked before the
// dial and again, as the address actually connected to, in the dialer's
// Control hook; an isolated shed's AllowCIDRs are exceptions in both. The
// dial ends at ctx or when the gate closes. A socket is returned only if,
// once it is connected, the gate is still open and the shed at src (the
// same incarnation) still admits dst; otherwise it is closed and an error
// returned. A closed gate refuses with ErrClosed.
func (g *Gate) DialFor(ctx context.Context, src netip.Addr, network string, dst netip.AddrPort) (net.Conn, error) {
	if network != "tcp4" && network != "udp4" {
		return nil, fmt.Errorf("gate: DialFor: network %q (want tcp4 or udp4)", network)
	}
	if !g.enter() {
		return nil, ErrClosed
	}
	defer g.wg.Done()
	s, extra, err := g.exceptionsFor(src)
	if err != nil {
		return nil, err
	}
	dctx, cancel := context.WithCancel(g.ctx)
	defer cancel()
	stop := context.AfterFunc(ctx, cancel)
	defer stop()
	ap := netip.AddrPortFrom(dst.Addr().Unmap(), dst.Port())
	c, err := g.dialWith(dctx, network, ap, extra)
	if err != nil {
		if g.closed.Load() {
			return nil, ErrClosed
		}
		return nil, err
	}
	// Check again now that the socket exists: a Close or a state change
	// during the dial wins.
	s2, extra2, err := g.exceptionsFor(src)
	switch {
	case err != nil:
	case ctx.Err() != nil:
		// The caller gave up during the dial.
		err = ctx.Err()
	case s2.key != s.key:
		err = fmt.Errorf("gate: %s: %s", src.Unmap(), ReasonRevoked)
	case !g.guard.policyAllows(ap.Addr(), extra2):
		err = &guardError{addr: ap, detail: "no longer allowed for this shed"}
	}
	if err != nil {
		_ = c.Close()
		return nil, err
	}
	return c, nil
}

// dialWith is dial for any network, with extra guard exceptions.
func (g *Gate) dialWith(ctx context.Context, network string, ap netip.AddrPort, extra []netip.Prefix) (net.Conn, error) {
	if err := g.guard.checkWith(ap, extra); err != nil {
		return nil, err
	}
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	ctx, cancel := context.WithTimeout(ctx, g.lim.DialTimeout)
	defer cancel()
	if g.cfg.DialContext != nil {
		return g.cfg.DialContext(ctx, network, ap.String())
	}
	d := net.Dialer{Control: g.guard.controlWith(extra)}
	return d.DialContext(ctx, network, ap.String())
}

// AnswerDNS answers one DNS query a front end received from the guest at
// src over UDP (the VZ stack's port 53, whatever the address: R3), as the
// gate's own DNS port does: nil is no answer (an unknown source, a closed
// shed, over the rate limit, a message that does not parse, or a lookup a
// state change revoked). A gated shed is answered by its rules, an
// isolated one by the isolated mode.
func (g *Gate) AnswerDNS(src netip.Addr, msg []byte) []byte {
	if !g.enter() {
		return nil
	}
	defer g.wg.Done()
	src = src.Unmap()
	s, why := g.lookupAny(src)
	if why != "" {
		g.auditUnknownDNS(src, s, why)
		return nil
	}
	if !g.rateOK(s, src) {
		return nil
	}
	return g.answer(g.ctx, s, src, msg, true)
}

// refusedQtype reports query types the isolated mode does not pass on:
// zone transfers (several messages over TCP) and the meta types that are
// never a question.
func refusedQtype(t uint16) bool {
	switch t {
	case dns.TypeAXFR, dns.TypeIXFR, dns.TypeOPT, dns.TypeTKEY, dns.TypeTSIG, dns.TypeMAILA, dns.TypeMAILB:
		return true
	}
	return false
}

// answerIsolated answers req, one IN question of opcode QUERY, for the
// isolated shed s (no audit line is written for it).
func (g *Gate) answerIsolated(ctx context.Context, s *shed, src netip.Addr, req, resp *dns.Msg, udp bool) []byte {
	q := req.Question[0]
	if refusedQtype(q.Qtype) {
		resp.Rcode = dns.RcodeRefused
		return packDNS(req, resp, udp)
	}
	if name, err := policy.CanonicalName(strings.TrimSuffix(q.Name, ".")); err == nil && g.ownName(s, src, name) {
		if q.Qtype == dns.TypeA {
			resp.Answer = append(resp.Answer, &dns.A{
				Hdr: dns.RR_Header{Name: q.Name, Rrtype: dns.TypeA, Class: dns.ClassINET, Ttl: ownNameTTL},
				A:   net.IP(src.AsSlice()),
			})
		}
		return packDNS(req, resp, udp)
	}
	// The lookup is registered so that a state that takes the shed away
	// (or makes it no longer isolated) cancels it, and gets no answer. It
	// stays registered until the answer is packed.
	ups := g.res.current()
	lctx, cancel := context.WithTimeout(ctx, g.lookupBudget(ups))
	defer cancel()
	t, _ := g.openIsolated(src, s, netip.AddrPort{}, true, cancel)
	if t == nil {
		return nil
	}
	defer g.release(t)
	in, err := g.res.query(lctx, ups, dns.Fqdn(q.Name), q.Qtype)
	// Filter under the current exceptions, then check they still hold: a
	// state applied while filtering (which may read the host's addresses)
	// is filtered for again, and a shed gone or no longer isolated gets no
	// answer.
	for range isolatedRefilters {
		cur := g.current(t)
		if cur == nil {
			return nil // revoked: no answer
		}
		out := resp.Copy()
		if err != nil {
			out.Rcode = dns.RcodeServerFailure
		} else {
			out.Rcode = in.Rcode
			out.Answer = g.withholdBlocked(in.Answer, cur.iso.AllowCIDRs)
			out.Ns = g.withholdBlocked(in.Ns, cur.iso.AllowCIDRs)
		}
		packed := packDNS(req, out, udp)
		if g.sameExceptions(t, cur) {
			return packed
		}
	}
	return nil
}

// isolatedRefilters bounds how often an isolated answer is filtered again
// for state changes that land while it is filtered; past it, no answer.
const isolatedRefilters = 3

// sameExceptions reports, under the lock SetState takes, whether t is
// still registered and the isolated shed there now has cur's exceptions.
func (g *Gate) sameExceptions(t *tracked, cur *shed) bool {
	g.mu.Lock()
	defer g.mu.Unlock()
	now := g.sheds[t.src]
	if t.released || now == nil || now.key != t.key || now.iso == nil {
		return false
	}
	return now == cur || slices.Equal(now.iso.AllowCIDRs, cur.iso.AllowCIDRs)
}

// withholdBlocked copies rrs without the A records whose address the guard
// refuses (with an isolated shed's exceptions) and without any OPT record.
func (g *Gate) withholdBlocked(rrs []dns.RR, extra []netip.Prefix) []dns.RR {
	var out []dns.RR
	for _, rr := range rrs {
		switch v := rr.(type) {
		case *dns.OPT:
			continue
		case *dns.A:
			a, ok := netip.AddrFromSlice(v.A.To4())
			if !ok || g.guard.addrRefusalWith(a, extra) != "" {
				continue
			}
		}
		out = append(out, rr)
	}
	return out
}

// isolatedIdle is an isolated connection's idle cut: none (the front end's
// own limits apply).
const isolatedIdle time.Duration = 0
