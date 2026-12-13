package gate

import (
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"net"
	"net/netip"
	"strings"
	"time"

	"github.com/charliek/shed/internal/gate/policy"
	"github.com/miekg/dns"
)

// The gate serves DNS itself, over UDP and TCP, rather than through the DNS
// library's server: every check that decides whether a source gets any
// answer (a known source, its rate limit) comes before a byte of the
// message is parsed, so nothing, a parse error included, is ever answered
// before them. Every port-53 packet from a gated shed is redirected here
// whatever address it was sent to (R3), so the destination the guest chose
// is never used.
//
//   - An unknown source, or a shed whose policy was refused: no answer (a
//     TCP connection is reset).
//   - Over the shed's rate limit: no answer.
//   - A message that does not parse, or a response: no answer.
//   - Not one IN question of opcode QUERY: REFUSED.
//   - A name the shed's current rules do not cover (outside audit):
//     REFUSED.
//   - A: the gate's own resolution, only records on the name's alias chain,
//     flattened onto the asked name, with blocked and host addresses
//     removed. When nothing is left the answer is NOERROR with no records.
//   - AAAA, HTTPS, SVCB and every other type of a covered name: NOERROR,
//     no records (no IPv6, no ECH configs, no alternative endpoints).
//   - The asking shed's own name (its guest's hostname): A is the shed's own
//     address, every other type NOERROR with no records; no audit line, and
//     nothing is asked upstream. Only the shed's own: another shed's name is
//     any other name.
//
// A DNS-over-TCP connection is admitted at accept like any other: it counts
// toward the shed's connection cap, is bound to the incarnation that opened
// it, and is reset when SetState removes or replaces that incarnation.

// serveUDP reads queries from pc until it is closed.
func (g *Gate) serveUDP(lp *loop, pc net.PacketConn) {
	defer g.wg.Done()
	defer close(lp.done)
	buf := make([]byte, dns.MaxMsgSize)
	for {
		if g.cfg.beforeRead != nil {
			g.cfg.beforeRead(ProtoDNS + "/udp")
		}
		n, addr, err := pc.ReadFrom(buf)
		if err != nil {
			if g.closed.Load() || lp.retired.Load() || errors.Is(err, net.ErrClosed) {
				return
			}
			var ne net.Error
			if errors.As(err, &ne) && ne.Timeout() {
				continue
			}
			g.fail(fmt.Errorf("gate: dns: %w", err))
			return
		}
		src := addrOf(addr)
		s, why := g.lookup(src)
		if why != "" {
			g.auditUnknownDNS(src, s, why)
			continue
		}
		if !g.rateOK(s, src) {
			continue
		}
		msg := append([]byte(nil), buf[:n]...)
		g.wg.Add(1)
		go func() {
			defer g.wg.Done()
			if out := g.answer(g.ctx, s, src, msg, true); out != nil {
				_, _ = pc.WriteTo(out, addr)
			}
		}()
	}
}

// handleDNSTCP serves one DNS-over-TCP connection: one query at a time,
// each read within HeadTimeout and each answer written within HeadTimeout
// (a guest that stops reading is reset, never waited on).
func (g *Gate) handleDNSTCP(a *accepted) {
	raw, src, t, ctx := a.raw, a.src, a.t, a.ctx
	defer a.p.cancel()
	defer g.release(t)
	var lenBuf [2]byte
	for {
		_ = raw.SetReadDeadline(time.Now().Add(g.lim.HeadTimeout))
		if _, err := io.ReadFull(raw, lenBuf[:]); err != nil {
			_ = raw.Close() // the guest closed or went idle
			return
		}
		msg := make([]byte, binary.BigEndian.Uint16(lenBuf[:]))
		if _, err := io.ReadFull(raw, msg); err != nil {
			reset(raw)
			return
		}
		cur := g.current(t)
		if cur == nil {
			reset(raw) // revoked meanwhile
			return
		}
		if !g.rateOK(cur, src) {
			continue
		}
		out := g.answer(ctx, cur, src, msg, false)
		if out == nil {
			continue
		}
		if len(out) > dns.MaxMsgSize { // packDNS bounds it; never wrap the length
			reset(raw)
			return
		}
		frame := make([]byte, 2+len(out))
		binary.BigEndian.PutUint16(frame, uint16(len(out)))
		copy(frame[2:], out)
		_ = raw.SetWriteDeadline(time.Now().Add(g.lim.HeadTimeout))
		if _, err := raw.Write(frame); err != nil {
			reset(raw)
			return
		}
	}
}

// rateOK takes a query from s's rate limit.
func (g *Gate) rateOK(s *shed, src netip.Addr) bool {
	now := g.now()
	if s.bucket.allow(now) {
		return true
	}
	if s.bucket.shouldLog(now) {
		g.auditDNS(s, src, "", "", VerdictDeny, ReasonRateLimited, "", "")
	}
	return false
}

// answer parses one query from s (its source and rate already checked) and
// returns the packed response, or nil for none.
func (g *Gate) answer(ctx context.Context, s *shed, src netip.Addr, msg []byte, udp bool) []byte {
	req := new(dns.Msg)
	if err := req.Unpack(msg); err != nil || req.Response {
		g.auditDNS(s, src, "", "", VerdictDeny, ReasonBadRequest, "", "")
		return nil
	}
	resp := new(dns.Msg)
	resp.SetReply(req)
	resp.RecursionAvailable = true
	if req.Opcode != dns.OpcodeQuery || len(req.Question) != 1 || req.Question[0].Qclass != dns.ClassINET {
		resp.Rcode = dns.RcodeRefused
		g.auditDNS(s, src, "", "", VerdictDeny, ReasonBadRequest, "REFUSED", "")
		return packDNS(req, resp, udp)
	}
	q := req.Question[0]
	if s.iso != nil {
		return g.answerIsolated(ctx, s, src, req, resp, udp)
	}
	qtype := dns.TypeToString[q.Qtype]
	name, err := policy.CanonicalName(strings.TrimSuffix(q.Name, "."))
	if err != nil {
		resp.Rcode = dns.RcodeRefused
		g.auditDNS(s, src, sanitize(q.Name), qtype, VerdictDeny, ReasonBadName, "REFUSED", "")
		return packDNS(req, resp, udp)
	}

	// The guest's own hostname (sudo and boot services look it up, and an
	// image's /etc/hosts does not carry it): answered here, from the shed's
	// own record, so it is neither refused in the log nor sent upstream.
	if g.ownName(s, src, name) {
		if q.Qtype == dns.TypeA {
			resp.Answer = append(resp.Answer, &dns.A{
				Hdr: dns.RR_Header{Name: q.Name, Rrtype: dns.TypeA, Class: dns.ClassINET, Ttl: ownNameTTL},
				A:   net.IP(src.AsSlice()),
			})
		}
		return packDNS(req, resp, udp)
	}

	// Decide against the current state; an A lookup is registered first so
	// that a SetState that takes the name away cancels it.
	ups := g.res.current()
	lctx, cancel := context.WithTimeout(ctx, g.lookupBudget(ups))
	defer cancel()
	cur, verdict, sets, t := g.claimQuery(s, src, name, q.Qtype == dns.TypeA, cancel)
	if cur == nil {
		return nil // the incarnation is gone: no answer
	}
	s = cur
	reason := admitReason(verdict)
	if verdict == VerdictDeny {
		resp.Rcode = dns.RcodeRefused
		g.auditDNS(s, src, name, qtype, VerdictDeny, ReasonNotInRules, "REFUSED", "")
		return packDNS(req, resp, udp)
	}
	if t == nil { // not A
		g.auditDNSDecision(s, src, name, qtype, verdict, reason, "NOERROR", "", sets)
		return packDNS(req, resp, udp)
	}

	res, err := g.res.lookupA(lctx, ups, name)
	now := g.now()
	lifetime := clampDur(time.Duration(res.ttl)*time.Second, g.lim.MemoryMinTTL, g.lim.MemoryMaxTTL)
	if err != nil {
		res.addrs = nil
	}
	if !g.commitQuery(t, name, res.addrs, now.Add(lifetime), now) {
		return nil // revoked while it was resolved: no answer
	}
	if err != nil {
		resp.Rcode = dns.RcodeServerFailure
		g.auditDNS(s, src, name, qtype, VerdictDeny, ReasonUpstreamUnreachable, "SERVFAIL", "")
		return packDNS(req, resp, udp)
	}
	resp.Rcode = res.rcode
	if len(res.addrs) == 0 && len(res.dropped) > 0 {
		verdict, reason = VerdictDeny, ReasonBlockedAddress
	}
	guestTTL := res.ttl
	if maxTTL := uint32(g.lim.MemoryMaxTTL / time.Second); guestTTL > maxTTL {
		guestTTL = maxTTL
	}
	for _, a := range res.addrs {
		resp.Answer = append(resp.Answer, &dns.A{
			Hdr: dns.RR_Header{Name: q.Name, Rrtype: dns.TypeA, Class: dns.ClassINET, Ttl: guestTTL},
			A:   net.IP(a.AsSlice()),
		})
	}
	g.auditDNSDecision(s, src, name, qtype, verdict, reason, dns.RcodeToString[res.rcode], joinAddrs(res.addrs), sets)
	return packDNS(req, resp, udp)
}

// ownNameTTL is the lifetime of the answer to a shed's own name.
const ownNameTTL = 60

// ownName reports whether name is the host name of the shed at src: its
// shed name, which the image's first boot gives the guest as its hostname
// (with no domain, and the guest's resolv.conf names no search domain, so
// the bare name is all it asks). It holds only while s is still the
// incarnation at src; the comparison ignores case (name is lower case
// already).
//
// The checks are claimQuery's: the gate not closed, s still the incarnation
// at src, and its current policy loaded (a refused policy closes the shed,
// own name included).
func (g *Gate) ownName(s *shed, src netip.Addr, name string) bool {
	g.mu.Lock()
	defer g.mu.Unlock()
	cur := g.sheds[src]
	if g.closed.Load() || cur == nil || cur.key != s.key || !sameShedMode(cur, s) {
		return false
	}
	return cur.ident.Name != "" && strings.EqualFold(cur.ident.Name, name)
}

// claimQuery decides a query for name against the shed at src now, which
// must still be s's incarnation (cur nil: it is not, and the query gets no
// answer). For an allowed A query it registers the lookup (t), admitted for
// name, whose kill cancels it. sets names the rule sets that allowed it
// (ruleSets; "" unless verdict is allow).
func (g *Gate) claimQuery(s *shed, src netip.Addr, name string, isA bool, cancel func()) (cur *shed, verdict, sets string, t *tracked) {
	g.mu.Lock()
	defer g.mu.Unlock()
	cur = g.sheds[src]
	if g.closed.Load() || cur == nil || cur.key != s.key || cur.pol == nil {
		return nil, VerdictDeny, "", nil
	}
	verdict = verdictFor(cur.pol, name, 0, ProtoDNS)
	if verdict == VerdictAllow {
		sets = ruleSets(cur.pol, name, 0, ProtoDNS)
	}
	if verdict == VerdictDeny || !isA {
		return cur, verdict, sets, nil
	}
	t = &tracked{src: src, key: cur.key, lookup: true, admitted: true, host: name, proto: ProtoDNS, kill: cancel}
	g.conns[t] = struct{}{}
	return cur, verdict, sets, t
}

// commitQuery ends a lookup claimQuery registered. It returns false when
// SetState revoked the lookup meanwhile (or the gate closed): then nothing is
// remembered and no answer is sent. Otherwise, when the shed's current
// rules want name mapped back from its addresses (an exact-host port rule,
// or audit mode), it remembers them for the shed's incarnation: the check
// is the incarnation and its current rules, not which state object it was
// claimed under, so an unrelated SetState in between changes nothing. The
// addresses of the shed's other allowed names go to seen, which admits
// nothing and only names the refusal's reason.
func (g *Gate) commitQuery(t *tracked, name string, addrs []netip.Addr, exp, now time.Time) bool {
	g.mu.Lock()
	defer g.mu.Unlock()
	if t.revoked || g.closed.Load() {
		g.dropLocked(t)
		return false
	}
	g.dropLocked(t)
	cur := g.sheds[t.src]
	if cur == nil || cur.key != t.key || cur.pol == nil {
		return false
	}
	if len(addrs) > 0 {
		switch {
		case cur.pol.Audit || cur.pol.RemembersName(name):
			g.mem.remember(t.key, name, addrs, exp, now)
		case cur.pol.NameAllowed(name):
			g.seen.remember(t.key, name, addrs, exp, now)
		}
	}
	return true
}

// packDNS packs resp, cut to the size the query allows over UDP and to the
// 65,535 bytes a TCP message's length can say (a flattened answer packed
// without compression can be larger than the upstream's compressed one).
func packDNS(req, resp *dns.Msg, udp bool) []byte {
	size := dns.MaxMsgSize
	if udp {
		size = dns.MinMsgSize
		if opt := req.IsEdns0(); opt != nil {
			if opt.UDPSize() > uint16(size) {
				size = int(opt.UDPSize())
			}
			resp.SetEdns0(uint16(size), false)
		}
	}
	resp.Truncate(size)
	out, err := resp.Pack()
	if err != nil || len(out) > size {
		return nil
	}
	return out
}

// auditDNS writes a DNS decision line that names no rule set.
func (g *Gate) auditDNS(s *shed, src netip.Addr, host, qtype, verdict, reason, rcode, addrs string) {
	g.auditDNSDecision(s, src, host, qtype, verdict, reason, rcode, addrs, "")
}

// auditDNSDecision is auditDNS for an answered query: an allow line names
// ruleSet.
func (g *Gate) auditDNSDecision(s *shed, src netip.Addr, host, qtype, verdict, reason, rcode, addrs, ruleSet string) {
	if s.quiet() {
		return
	}
	r := Record{
		Event: EventDecision, Source: src.String(), Protocol: ProtoDNS,
		Verdict: verdict, Reason: reason, Host: host, QType: qtype, RCode: rcode, Address: addrs,
	}
	if verdict == VerdictAllow {
		r.RuleSet = ruleSet
	}
	if s != nil {
		stamp(&r, &s.ident)
	}
	g.aud.write(r)
}

// auditUnknownDNS records a query from a source the gate does not serve, at
// most once a second per source.
func (g *Gate) auditUnknownDNS(src netip.Addr, s *shed, why string) {
	now := g.now()
	g.mu.Lock()
	if last, ok := g.unknownLog[src]; ok && now.Sub(last) < time.Second {
		g.mu.Unlock()
		return
	}
	if len(g.unknownLog) >= 1024 {
		g.unknownLog = map[netip.Addr]time.Time{}
	}
	g.unknownLog[src] = now
	g.mu.Unlock()
	g.auditDNS(s, src, "", "", VerdictDeny, why, "", "")
}

func clampDur(d, lo, hi time.Duration) time.Duration {
	if d < lo {
		return lo
	}
	if d > hi {
		return hi
	}
	return d
}

func joinAddrs(addrs []netip.Addr) string {
	s := make([]string, len(addrs))
	for i, a := range addrs {
		s[i] = a.String()
	}
	return strings.Join(s, ",")
}

// sanitize makes a guest-supplied string safe to record or echo: printable
// ASCII only, at most 255 characters.
func sanitize(s string) string {
	var b strings.Builder
	for i := 0; i < len(s) && b.Len() < 255; i++ {
		c := s[i]
		if c < 0x20 || c > 0x7e {
			c = '?'
		}
		b.WriteByte(c)
	}
	return b.String()
}

func addrOf(a net.Addr) netip.Addr {
	switch v := a.(type) {
	case *net.UDPAddr:
		if ad, ok := netip.AddrFromSlice(v.IP); ok {
			return ad.Unmap()
		}
	case *net.TCPAddr:
		if ad, ok := netip.AddrFromSlice(v.IP); ok {
			return ad.Unmap()
		}
	}
	if a == nil {
		return netip.Addr{}
	}
	ap, err := netip.ParseAddrPort(a.String())
	if err != nil {
		return netip.Addr{}
	}
	return ap.Addr().Unmap()
}
