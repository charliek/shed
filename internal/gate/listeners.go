package gate

import (
	"context"
	"errors"
	"net"
	"net/netip"
	"strings"
	"time"

	"github.com/charliek/shed/internal/gate/policy"
)

// admitReason is the audit reason of a carried connection.
func admitReason(verdict string) string {
	if verdict == VerdictWouldDeny {
		return ReasonNotInRules
	}
	return ReasonInRules
}

// accepted is a guest connection admitted at accept: bound to the shed
// incarnation at its source then, registered (so SetState's revocation
// reaches it) and counted toward the cap, before its handler runs.
type accepted struct {
	raw GuestConn // nil until a reservation's Serve hands it over
	src netip.Addr
	s   *shed           // the incarnation at accept
	t   *tracked        // its registration
	p   *pair           // the guest and, later, the upstream
	ctx context.Context // its resolution and dial; revocation cancels it
}

// admitAccepted binds and registers raw, accepted on the listener for
// proto, to the incarnation at its source now. The accept loop calls it
// before it starts the handler, so a SetState that removes or replaces the
// incarnation afterwards reaches the connection, however late its handler
// runs: it is never served as the next incarnation at that address. On
// refusal (no shed at the source, a refused policy, the cap) it audits,
// resets the guest and returns nil.
func (g *Gate) admitAccepted(raw GuestConn, proto string) *accepted {
	port := 0
	if proto == ProtoTLS {
		port = 443
	}
	refuse := func(s *shed, src netip.Addr, why string) *accepted {
		if proto == ProtoDNS {
			if why == ReasonUnknownSource || why == ReasonNoPolicy {
				g.auditUnknownDNS(src, s, why)
			} else {
				g.auditDNS(s, src, "", "", VerdictDeny, why, "", "")
			}
		} else {
			g.auditConn(s, src, proto, VerdictDeny, why, "", port, netip.AddrPort{})
		}
		reset(raw)
		return nil
	}
	src := srcOf(raw)
	s, why := g.lookup(src)
	if why != "" {
		return refuse(s, src, why)
	}
	ctx, cancel := context.WithCancel(g.ctx)
	p := &pair{guest: raw, cancel: cancel}
	t, why := g.open(src, s, p.kill)
	if t == nil {
		cancel()
		return refuse(s, src, why)
	}
	return &accepted{raw: raw, src: src, s: s, t: t, p: p, ctx: ctx}
}

// handleTLS serves a redirected port-443 connection: it reads the server
// name from the ClientHello (nothing is written to the guest), checks it
// against the shed's current rules, resolves and dials it itself on port
// 443, and passes every byte through, the hello included. No server name, a
// name the rules do not cover, or anything that is not a ClientHello: reset.
func (g *Gate) handleTLS(a *accepted) {
	const port = 443
	raw, src, s, t, p, ctx := a.raw, a.src, a.s, a.t, a.p, a.ctx
	defer p.cancel()
	defer g.release(t)

	opened := g.now()
	act := newActivity()
	guest := newMetered(raw, g.lim.StreamIdleTimeout, act)
	guest.setFixed(time.Now().Add(g.lim.HeadTimeout))
	sni, hello, err := readClientHello(guest)
	guest.setFixed(time.Time{})
	if err != nil && abandoned(err, guest.rd.Load()) {
		g.auditAbandoned(s, src, ProtoTLS, port, opened)
		reset(raw)
		return
	}
	if err != nil {
		reason := ReasonNotTLS
		switch {
		case errors.Is(err, errNoServerName):
			reason = ReasonNoServerName
		case deadlineError(err):
			reason = ReasonTimeout
		}
		g.auditConn(s, src, ProtoTLS, VerdictDeny, reason, "", port, netip.AddrPort{})
		reset(raw)
		return
	}
	name, err := policy.CanonicalName(sni)
	if err != nil {
		g.auditConn(s, src, ProtoTLS, VerdictDeny, ReasonBadName, sanitize(sni), port, netip.AddrPort{})
		reset(raw)
		return
	}
	// Decide against the state as it is now, not as it was when the socket
	// opened: a rule removed in between must not cause a lookup or a dial.
	var sets string
	cur, _, verdict, reason := g.claim(t, ProtoTLS, port, func(cur *shed) (string, string, string) {
		v := verdictFor(cur.pol, name, port, ProtoTLS)
		if v == VerdictDeny {
			return name, v, ReasonNotInRules
		}
		if v == VerdictAllow {
			sets = ruleSets(cur.pol, name, port, ProtoTLS)
		}
		// Under the lock SetState takes: a state that turns the host
		// between passed through and terminated cuts the connection.
		t.terminated = terminates(cur, name)
		return name, v, ""
	})
	if cur != nil {
		s = cur
	}
	if verdict == VerdictDeny {
		g.auditConn(s, src, ProtoTLS, VerdictDeny, reason, name, port, netip.AddrPort{})
		reset(raw)
		return
	}
	if t.terminated {
		g.serveTerminated(a, s, name, guest, hello, act, sets)
		return
	}
	up, ap, reason := g.dialName(ctx, name, port)
	if up == nil {
		g.auditConn(s, src, ProtoTLS, VerdictDeny, reason, name, port, ap)
		reset(raw)
		return
	}
	if !g.admit(t, name, port, ProtoTLS) {
		_ = up.Close()
		g.auditConn(s, src, ProtoTLS, VerdictDeny, ReasonRevoked, name, port, ap)
		reset(raw)
		return
	}
	if !p.setUp(up) {
		return
	}
	g.auditAdmitted(s, src, ProtoTLS, verdict, name, port, ap, sets)
	start := g.now()
	upM := newMetered(up, g.lim.StreamIdleTimeout, act)
	if _, err := upM.Write(hello); err != nil {
		p.kill()
	} else {
		splice(guest, guest, upM, upM)
	}
	revoked := g.release(t)
	g.auditClose(s, src, ProtoTLS, verdict, name, port, ap, upM.wr.Load(), upM.rd.Load(), start, revoked)
}

// dedicatedPort reports whether port is one the generic TCP listener never
// serves: 53, 80 and 443 have listeners of their own (DNS, HTTP and TLS),
// which inspect the name. A connection to one of them that reaches the TCP
// listener was redirected there by another table, not by the fence, and
// would otherwise carry any name past an address rule.
func dedicatedPort(port int) bool { return port == 53 || port == 80 || port == 443 }

// handleTCP serves a redirected connection on any port but 80, 443 and 53
// (those it refuses: dedicatedPort).
// It admits the original destination only when the gate itself resolved
// one of the shed's exact-host names to that address (still within the
// record's lifetime) and a current rule for that name lists the port (R4).
// It admits an address and a port: the bytes are not inspected. A refusal
// says not_in_rules when the address was resolved for one of the shed's
// allowed names whose rule does not list the port, and not_resolved when it
// was resolved for none.
func (g *Gate) handleTCP(a *accepted) {
	defer a.p.cancel()
	defer g.release(a.t)

	dst, err := a.raw.OriginalDst()
	if err != nil || !dst.IsValid() {
		g.auditConn(a.s, a.src, ProtoTCP, VerdictDeny, ReasonNoOriginalDestination, "", 0, netip.AddrPort{})
		reset(a.raw)
		return
	}
	dst = netip.AddrPortFrom(dst.Addr().Unmap(), dst.Port())
	if dedicatedPort(int(dst.Port())) && !g.cfg.NoDedicatedPortGuard {
		g.auditConn(a.s, a.src, ProtoTCP, VerdictDeny, ReasonWrongListener, "", int(dst.Port()), dst)
		reset(a.raw)
		return
	}
	d, why := g.decideTCP(a, dst)
	if why != "" || g.connectTCP(a, &d, a.ctx) != "" {
		return
	}
	g.spliceTCP(a, &d)
}

// tcpDecision is what decideTCP admitted a connection on another port for,
// and, once connectTCP has dialled, its upstream.
type tcpDecision struct {
	s       *shed
	dst     netip.AddrPort
	host    string
	verdict string
	sets    string // the rule sets that allowed it (ruleSets)
	up      net.Conn
}

// decideTCP decides a connection to dst against the shed's current state
// (handleTCP's rule, R4), before anything is dialled. On a refusal it
// audits, resets the guest (when the front end has handed it over) and
// returns the reason.
func (g *Gate) decideTCP(a *accepted, dst netip.AddrPort) (tcpDecision, string) {
	s := a.s
	port := int(dst.Port())
	now := g.now()
	var sets string
	cur, host, verdict, reason := g.claim(a.t, ProtoTCP, port, func(cur *shed) (string, string, string) {
		names := g.mem.names(cur.key, dst.Addr(), now)
		// The first name whose entry allows dst decides it; the line names
		// the sets of every remembered name's entries that allow it.
		allowed, m := "", policy.SetMask(0)
		for _, n := range names {
			if cur.pol.PortRule(n, port) {
				if allowed == "" {
					allowed = n
				}
				m |= cur.pol.PortRuleSets(n, port)
			}
		}
		if allowed != "" {
			sets = strings.Join(cur.pol.SetNames(m), ",")
			return allowed, VerdictAllow, ReasonInRules
		}
		if len(names) == 0 {
			if seen := g.seen.names(cur.key, dst.Addr(), now); len(seen) > 0 {
				return seen[0], VerdictDeny, ReasonNotInRules
			}
			return "", VerdictDeny, ReasonNotResolved
		}
		// Audit mode lets the connection through as would_deny, but not
		// to a host an entry with paths or methods names (verdictFor:
		// such a host is reached over TLS on 443 alone, plan 045 P9), and
		// the refusal comes before anything is dialled.
		for _, n := range names {
			if verdictFor(cur.pol, n, port, ProtoTCP) == VerdictDeny {
				return n, VerdictDeny, ReasonNotInRules
			}
		}
		return names[0], VerdictWouldDeny, ReasonNotInRules
	})
	if cur != nil {
		s = cur
	}
	if verdict == VerdictDeny {
		g.auditConn(s, a.src, ProtoTCP, VerdictDeny, reason, host, port, dst)
		reset(a.raw)
		return tcpDecision{}, reason
	}
	return tcpDecision{s: s, dst: dst, host: host, verdict: verdict, sets: sets}, ""
}

// connectTCP dials what decideTCP admitted (the dial bounded by dctx, which
// is a.ctx or one it ends), checks the state still admits it, attaches the
// upstream to the pair and audits the admission. On a failure it audits
// (but not when the pair was killed meanwhile), resets the guest and
// returns the reason.
func (g *Gate) connectTCP(a *accepted, d *tcpDecision, dctx context.Context) string {
	port := int(d.dst.Port())
	up, err := g.dial(dctx, d.dst)
	if err != nil {
		reason := ReasonUpstreamUnreachable
		var ge *guardError
		switch {
		case errors.As(err, &ge):
			reason = ReasonBlockedAddress
		case a.ctx.Err() != nil:
			reason = ReasonRevoked
		}
		g.auditConn(d.s, a.src, ProtoTCP, VerdictDeny, reason, d.host, port, d.dst)
		reset(a.raw)
		return reason
	}
	if !g.admit(a.t, d.host, port, ProtoTCP) {
		_ = up.Close()
		g.auditConn(d.s, a.src, ProtoTCP, VerdictDeny, ReasonRevoked, d.host, port, d.dst)
		reset(a.raw)
		return ReasonRevoked
	}
	if !a.p.setUp(up) {
		return ReasonRevoked
	}
	g.auditAdmitted(d.s, a.src, ProtoTCP, d.verdict, d.host, port, d.dst, d.sets)
	d.up = up
	return ""
}

// spliceTCP carries a connection connectTCP connected until both sides end,
// then writes its close line.
func (g *Gate) spliceTCP(a *accepted, d *tcpDecision) {
	start := g.now()
	act := newActivity()
	guest := newMetered(a.raw, g.lim.StreamIdleTimeout, act)
	upM := newMetered(d.up, g.lim.StreamIdleTimeout, act)
	splice(guest, guest, upM, upM)
	revoked := g.release(a.t)
	g.auditClose(d.s, a.src, ProtoTCP, d.verdict, d.host, int(d.dst.Port()), d.dst, upM.wr.Load(), upM.rd.Load(), start, revoked)
}
