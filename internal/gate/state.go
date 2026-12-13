package gate

import (
	"encoding/json"
	"errors"
	"fmt"
	"net/netip"
	"strings"
	"time"

	"github.com/charliek/shed/internal/gate/policy"
	"github.com/charliek/shed/internal/gate/strictjson"
)

// ShedIdentity names one incarnation of a shed: its name and created_at
// (plan 043 M7, the key the server uses everywhere), and its permanent id
// where it has one. A shed deleted and created again under the same name is
// another incarnation and shares nothing with the first.
type ShedIdentity struct {
	Name      string    `json:"name"`
	CreatedAt time.Time `json:"created_at"`
	ID        string    `json:"id,omitempty"`
}

// UnmarshalJSON reads {"name", "created_at", "id"} exactly (each at most
// once, spelled exactly; null is the member's zero), created_at an RFC 3339
// time. Its errors are fixed: a malformed time is never quoted.
func (i *ShedIdentity) UnmarshalJSON(data []byte) error {
	return strictjson.Fixed(i.unmarshal(data))
}

func (i *ShedIdentity) unmarshal(data []byte) error {
	m, err := strictjson.Members(data, "name", "created_at", "id")
	if err != nil {
		return fmt.Errorf("identity: %w", err)
	}
	str := func(member string) (string, error) {
		raw, ok := m[member]
		if !ok || strictjson.IsNull(raw) {
			return "", nil
		}
		v, err := strictjson.String(raw)
		if err != nil {
			return "", fmt.Errorf("identity: %s is not a string", member)
		}
		return v, nil
	}
	var out ShedIdentity
	if out.Name, err = str("name"); err != nil {
		return err
	}
	if out.ID, err = str("id"); err != nil {
		return err
	}
	at, err := str("created_at")
	if err != nil {
		return err
	}
	if at != "" {
		if out.CreatedAt, err = time.Parse(time.RFC3339Nano, at); err != nil {
			return errors.New("identity: created_at is not an RFC 3339 time")
		}
	}
	*i = out
	return nil
}

// SameIncarnation compares name and created_at (not the id, which an older
// shed gains at its first provision).
func (i ShedIdentity) SameIncarnation(o ShedIdentity) bool {
	return i.Name == o.Name && i.CreatedAt.Equal(o.CreatedAt)
}

// key is the incarnation as a map key.
func (i ShedIdentity) key() string {
	return i.Name + "\x00" + i.CreatedAt.UTC().Format(time.RFC3339Nano)
}

// ShedState is what the server tells the gate about one running gated shed,
// keyed by the shed's source IPv4 address: who it is and its resolved
// policy (policy.Parse's input, policy.Version); and, beside the policy (plan
// 045 G9), the values of the gate credentials the policy names and the
// shed's CA.
type ShedState struct {
	Identity ShedIdentity    `json:"identity"`
	Policy   json.RawMessage `json:"policy"`
	// Credentials are the values: "keep" (the values the gate holds for
	// the same incarnation, filtered to the policy's names; none for
	// another incarnation) or a list. Absent: none. A value whose name the
	// policy does not bind is dropped.
	Credentials *CredentialSet `json:"credentials,omitempty"`
	// CA is the shed's CA (absent: none; a terminated host is then reset).
	CA *CAMaterial `json:"ca,omitempty"`
}

// Per-shed outcomes of SetState and states of Status.
const (
	ShedLoaded  = "loaded"
	ShedRefused = "refused"
)

// ShedResult is SetState's answer for one shed.
type ShedResult struct {
	// State is ShedLoaded or ShedRefused. A refused shed is closed: the
	// gate resets its connections and answers none of its DNS queries.
	State  string `json:"state"`
	Reason string `json:"reason,omitempty"`
}

// SetStateResult is SetState's answer.
type SetStateResult struct {
	Generation uint64                    `json:"generation"`
	Sheds      map[netip.Addr]ShedResult `json:"sheds"`
	// Closed is how many open connections (or HTTP upstream legs) the new
	// state no longer admitted; they were closed before SetState returned.
	Closed int `json:"closed"`
}

// ShedStatus is Status's answer for one shed.
type ShedStatus struct {
	Identity    ShedIdentity `json:"identity"`
	State       string       `json:"state"`
	Reason      string       `json:"reason,omitempty"`
	Audit       bool         `json:"audit"`
	Connections int          `json:"connections"`
	// Credentials are the names of the gate credentials the gate holds a
	// value for, sorted; never a value.
	Credentials []string `json:"credentials,omitempty"`
}

// ErrStaleGeneration is wrapped by SetState's refusal of a generation that
// is not newer than the last one applied.
var ErrStaleGeneration = errors.New("gate: stale generation")

// ErrClosed is returned by SetState on a closed gate.
var ErrClosed = errors.New("gate: closed")

// shed is one entry of the applied state. It is never changed once built;
// SetState replaces it.
type shed struct {
	ident ShedIdentity
	key   string
	// pol is a gated shed's policy, iso an isolated shed's (SetShedStates);
	// both nil: refused (closed). The listeners and the gated handlers
	// serve pol alone: to them an isolated shed is closed.
	pol    *policy.Policy
	iso    *IsolatedPolicy
	reason string
	bucket *bucket
	// sec are a gated shed's credential values and CA (plan 045).
	sec shedSecrets
	// leaves are the leaves its CA signed (nil: no CA); up its upstream
	// transports for terminated connections (nil: its policy binds no
	// credential and has no paths or methods). Both are carried to the
	// next state of the same incarnation (leaves only for the same CA).
	leaves *leafCache
	up     *upstream
}

// loaded reports whether s has a policy of either mode.
func (s *shed) loaded() bool { return s.pol != nil || s.iso != nil }

// quiet reports whether s's decisions go unrecorded: an isolated shed has
// no audit lines (plan 044 P3).
func (s *shed) quiet() bool { return s != nil && s.iso != nil }

// tracked is one connection the gate holds: a guest connection (TLS, TCP,
// an HTTP session or DNS over TCP), an HTTP upstream leg, or an A lookup in
// flight for a query. SetState closes (or cancels) those the new state no
// longer admits.
type tracked struct {
	src     netip.Addr
	key     string
	counted bool // counts toward the shed's connection cap
	lookup  bool // an A lookup, not a connection
	// Set once admitted (under Gate.mu): what the gate decided to carry.
	admitted bool
	host     string
	port     int
	proto    string
	kill     func()
	revoked  bool // set under Gate.mu when SetState closed it
	released bool
	// isolated: it belongs to an isolated shed (an opaque connection, DNS
	// over TCP or a lookup) and is judged by that shed's policy; dst is
	// the destination an admitted opaque connection carries.
	isolated bool
	dst      netip.AddrPort
	// terminated: a TLS connection (or a request on one) the gate
	// terminated; binds: the credential bindings a request (a WebSocket's
	// upgrade included) was swapped by (the rule and the value). A state
	// change that turns the host from terminated to passed through (or
	// back), removes one of binds' rules, or holds no value for its
	// credential any more revokes it (R14, plan 045 P9): it is cancelled
	// before the state is acknowledged, though a write already under way
	// may finish, to the host the value was bound to. With exactValues
	// (a WebSocket), so does a changed value, while an ordinary request
	// outlives a rotation.
	terminated  bool
	binds       []boundHeader
	exactValues bool
	// request: a request on a terminated connection, with its method and
	// the escaped path it forwards; a state change whose rules no longer
	// allow them revokes it (R14, plan 045 P9).
	request bool
	method  string
	path    string
	// auth is the entry that admitted a WebSocket's upgrade: a state that
	// no longer holds it revokes the WebSocket, even when another entry
	// still covers its path (P9).
	auth *policy.Entry
}

// verdictFor is what pol says of carrying host:port over proto. A TCP
// connection on a port other than 80 and 443 needs an exact-host rule that
// names the port; TLS needs any rule that covers the name and port; HTTP
// (plaintext) needs a rule without paths or methods that covers the name
// and port, and is never carried to port 443; a DNS query needs any rule
// that covers the name (port unused).
//
// An entry with paths or methods admits TLS on 443 alone, where the gate
// checks each request (plan 045 P9): plaintext to its host, on any port,
// needs a plain entry of its own, and audit mode never loosens that (nor
// plaintext to port 443), so neither becomes a would_deny.
// ruleSets names, comma separated in pol's order, the rule sets of every
// entry that allows host:port over proto by verdictFor's rule: what an
// allow line records ("" when none does).
func ruleSets(pol *policy.Policy, host string, port int, proto string) string {
	var m policy.SetMask
	switch proto {
	case ProtoTCP:
		m = pol.PortRuleSets(host, port)
	case ProtoDNS:
		m = pol.NameAllowedSets(host)
	case ProtoHTTP:
		if port == policy.TerminatedPort {
			return "" // verdictFor refuses plaintext to 443 whatever the rules
		}
		m = pol.MatchPlainSets(host, port)
	default:
		m = pol.MatchSets(host, port)
	}
	return strings.Join(pol.SetNames(m), ",")
}

func verdictFor(pol *policy.Policy, host string, port int, proto string) string {
	ok := false
	switch proto {
	case ProtoTCP:
		ok = pol.PortRule(host, port)
	case ProtoDNS:
		ok = pol.NameAllowed(host)
	case ProtoHTTP:
		if port == policy.TerminatedPort {
			return VerdictDeny
		}
		_, ok = pol.MatchPlain(host, port)
	default:
		_, ok = pol.Match(host, port)
	}
	switch {
	case ok:
		return VerdictAllow
	case pol.Audit && (proto == ProtoHTTP || proto == ProtoTCP) && pol.RequestRulesFor(host):
		return VerdictDeny
	case pol.Audit:
		return VerdictWouldDeny
	default:
		return VerdictDeny
	}
}

// SetState replaces the gate's whole state (plan 043 §3.5 set_state):
// sheds maps each gated shed's source IPv4 address to its identity and
// resolved policy. It is atomic: every connection and query after it sees
// the new state and none sees a mix.
//
// generation must be greater than the last generation applied; an older
// or equal one is refused with ErrStaleGeneration and changes nothing. Equal
// is refused too because two states sent under one number cannot be
// ordered, so accepting either could restore access the other removed; a
// retry takes a new number. The first state may carry any generation from
// 1; Generation tells a restarted server where to continue.
//
// Each shed's policy is parsed on its own: a refused one leaves that shed
// closed (no policy) and is reported with its reason; the others load.
//
// Before it returns, SetState closes every open connection the new state no
// longer admits (R14): its source has no shed, the shed's incarnation
// changed, its policy was refused, or no rule admits what it carries any
// more. DNS-over-TCP connections are bound to their incarnation the same
// way, and an A lookup in flight for a name no longer covered is cancelled
// and gets no answer. A connection whose rule is still present is left
// alone. A connection that has not yet named its destination is decided
// against the state current when it does, before any lookup or dial. It also
// drops what the resolver remembered for incarnations that are gone and for
// names whose port rules are gone. So the server's acknowledgement of a
// SetState means that this is done (R15).
func (g *Gate) SetState(generation uint64, sheds map[netip.Addr]ShedState) (SetStateResult, error) {
	g.setMu.Lock()
	defer g.setMu.Unlock()
	if g.closed.Load() {
		return SetStateResult{}, ErrClosed
	}

	next := make(map[netip.Addr]*shed, len(sheds))
	origOf := make(map[netip.Addr]netip.Addr, len(sheds))
	res := SetStateResult{Generation: generation, Sheds: make(map[netip.Addr]ShedResult, len(sheds))}
	held := g.heldValues()
	for addr, st := range sheds {
		s := &shed{ident: st.Identity, key: st.Identity.key()}
		switch {
		case !addr.Unmap().Is4():
			res.Sheds[addr] = ShedResult{State: ShedRefused, Reason: "the source address is not IPv4"}
			continue
		case st.Identity.Name == "" || st.Identity.CreatedAt.IsZero():
			s.reason = "the shed identity needs a name and created_at"
		default:
			pol, err := policy.Parse(st.Policy)
			if err != nil {
				s.reason = err.Error()
			} else {
				s.pol = pol
				g.loadSecrets(s, st.Credentials, st.CA, held)
			}
		}
		a := addr.Unmap()
		if _, dup := next[a]; dup {
			return SetStateResult{}, fmt.Errorf("gate: source address %s given twice", a)
		}
		next[a] = s
		origOf[a] = addr
		if s.pol != nil {
			res.Sheds[addr] = ShedResult{State: ShedLoaded}
		} else {
			res.Sheds[addr] = ShedResult{State: ShedRefused, Reason: s.reason}
		}
	}
	refuseSharedIdentities(next, origOf, &res)
	return g.applyLocked(generation, next, res)
}

// reasonSharedIdentity: two addresses name one incarnation.
const reasonSharedIdentity = "the shed's identity is given for another address too"

// refuseSharedIdentities refuses every shed whose incarnation another
// address of the same state names too, whether or not either one's policy
// was valid: an incarnation is one shed at one address, and its leaves,
// its upstream pools and its held values are its own (plan 045 P8).
func refuseSharedIdentities(next map[netip.Addr]*shed, origOf map[netip.Addr]netip.Addr, res *SetStateResult) {
	count := map[string]int{}
	for _, s := range next {
		count[s.key]++
	}
	for a, s := range next {
		// One already refused keeps its own reason.
		if count[s.key] > 1 && s.loaded() {
			s.pol, s.iso, s.sec, s.reason = nil, nil, shedSecrets{}, reasonSharedIdentity
			res.Sheds[origOf[a]] = ShedResult{State: ShedRefused, Reason: s.reason}
		}
	}
}

// applyLocked applies a built state (setMu held): SetState's and
// SetShedStates's common part.
func (g *Gate) applyLocked(generation uint64, next map[netip.Addr]*shed, res SetStateResult) (SetStateResult, error) {
	g.mu.Lock()
	if generation <= g.gen {
		last := g.gen
		g.mu.Unlock()
		return SetStateResult{}, fmt.Errorf("%w: %d is not newer than %d", ErrStaleGeneration, generation, last)
	}
	removes := false
	for addr, old := range g.sheds {
		if s := next[addr]; s == nil || s.key != old.key {
			removes = true
			break
		}
	}
	if removes {
		// The barrier (recycle): what a removed shed left queued in the
		// gate's sockets is dropped before this state is acknowledged, so
		// it is never read as a later holder of its address. SetState is
		// serialized (setMu), so the generation is still older after.
		g.mu.Unlock()
		if err := g.recycle(); err != nil {
			g.fail(err)
			return SetStateResult{}, err
		}
		g.mu.Lock()
	}
	byKey := make(map[string]*shed, len(next))
	// The last state's loaded entry of each incarnation (one at most: a
	// state never loads one incarnation at two addresses); a refused
	// entry holds no pool or leaves, and never hides the loaded one's.
	oldByKey := make(map[string]*shed, len(g.sheds))
	oldSheds := g.sheds
	for _, old := range oldSheds {
		if old.pol != nil {
			oldByKey[old.key] = old
		}
	}
	for addr, s := range next {
		if old := g.sheds[addr]; old != nil && old.key == s.key && old.bucket != nil {
			s.bucket = old.bucket
		} else {
			s.bucket = newBucket(g.lim.DNSQueriesPerSecond, g.lim.DNSBurst, g.now())
		}
		if s.pol != nil {
			byKey[s.key] = s
		}
	}
	g.sheds = next
	g.gen = generation
	var kills []*tracked
	closed := 0
	for t := range g.conns {
		if g.admittedLocked(t) {
			continue
		}
		t.revoked = true
		g.dropLocked(t)
		kills = append(kills, t)
		if !t.lookup {
			closed++
		}
	}
	// The terminated path's per-incarnation parts, attached to each entry
	// of the new state (P8): the leaves follow the same CA; the upstream
	// pools follow the same incarnation, host by host, and a host the new
	// state no longer terminates loses its pool (idle connections
	// included, whether or not a guest connection to it is open). What is
	// not carried is closed once the lock is released.
	var closeUps []*upstream
	var trims []func()
	carried := map[*upstream]bool{}
	for _, s := range next {
		if s.pol == nil {
			continue
		}
		old := oldByKey[s.key]
		if s.sec.ca != nil {
			if old != nil && old.leaves != nil && old.leaves.ca.same(s.sec.ca) {
				s.leaves = old.leaves
			} else {
				s.leaves = newLeafCache(s.sec.ca, g.certNow)
			}
		}
		if old != nil && old.up != nil && !carried[old.up] {
			s.up = old.up
			carried[old.up] = true
			cur := s
			trims = append(trims, func() { cur.up.closeHosts(func(host string) bool { return terminates(cur, host) }) })
		} else if s.pol.TerminatesAny() {
			s.up = g.newUpstream()
		}
	}
	// Every pool of the last state that this one does not carry, from
	// every entry (not one per incarnation).
	for _, old := range oldSheds {
		if old.up != nil && !carried[old.up] {
			carried[old.up] = true
			closeUps = append(closeUps, old.up)
		}
	}
	g.mem.prune(func(key, host string) bool {
		s := byKey[key]
		return s != nil && (s.pol.Audit || s.pol.RemembersName(host))
	})
	g.seen.prune(func(key, host string) bool {
		s := byKey[key]
		return s != nil && s.pol.NameAllowed(host)
	})
	g.mu.Unlock()

	if h := g.hooks.revoking.Load(); h != nil && len(kills) > 0 {
		(*h)()
	}
	for _, t := range kills {
		t.kill()
	}
	for _, u := range closeUps {
		u.close()
	}
	for _, trim := range trims {
		trim()
	}
	res.Closed = closed
	return res, nil
}

// heldSecrets are the values the gate holds for one incarnation, with the
// policy they were held under (for "keep": a value follows only a
// credential whose binding is unchanged).
type heldSecrets struct {
	pol    *policy.Policy
	values map[string]Secret
}

// heldValues returns the credential values the gate holds, by incarnation
// key (for "keep").
func (g *Gate) heldValues() map[string]heldSecrets {
	g.mu.Lock()
	defer g.mu.Unlock()
	out := make(map[string]heldSecrets, len(g.sheds))
	for _, s := range g.sheds {
		if s.pol != nil && len(s.sec.values) > 0 {
			out[s.key] = heldSecrets{pol: s.pol, values: s.sec.values}
		}
	}
	return out
}

// loadSecrets checks and sets a gated shed's values and CA (s.pol set);
// on a refusal it closes the shed (pol nil) with a reason that names the
// member or the credential, never a value or the key. held are the values
// the gate holds by incarnation, which "keep" takes for the same one.
func (g *Gate) loadSecrets(s *shed, set *CredentialSet, ca *CAMaterial, held map[string]heldSecrets) {
	values, why := buildValues(s.pol, set, held[s.key])
	if why == "" {
		s.sec.ca, why = parseCA(ca)
	}
	if why != "" {
		s.pol, s.sec, s.reason = nil, shedSecrets{}, why
		return
	}
	s.sec.values = values
}

// admittedLocked reports whether the current state still admits t.
func (g *Gate) admittedLocked(t *tracked) bool {
	s := g.sheds[t.src]
	if t.isolated {
		if s == nil || s.key != t.key || s.iso == nil {
			return false
		}
		return !t.admitted || g.guard.policyAllows(t.dst.Addr(), s.iso.AllowCIDRs)
	}
	if s == nil || s.key != t.key || s.pol == nil {
		return false
	}
	if !t.admitted {
		return true
	}
	if verdictFor(s.pol, t.host, t.port, t.proto) == VerdictDeny {
		return false
	}
	if t.proto == ProtoTLS && t.terminated != terminates(s, t.host) {
		return false
	}
	for _, b := range t.binds {
		if !s.pol.HasBinding(t.host, b.b) {
			return false
		}
		v := string(s.sec.values[b.b.Credential])
		if v == "" || (t.exactValues && v != b.value) {
			return false
		}
	}
	if t.request && !s.pol.AllowRequest(t.host, t.port, t.method, t.path).Allowed {
		return false
	}
	if t.auth != nil && !s.pol.HasEntry(*t.auth) {
		return false
	}
	return true
}

// dropLocked removes t from the registry (once).
func (g *Gate) dropLocked(t *tracked) {
	if t.released {
		return
	}
	t.released = true
	delete(g.conns, t)
	if t.counted {
		if g.perSrc[t.src]--; g.perSrc[t.src] <= 0 {
			delete(g.perSrc, t.src)
		}
	}
}

// Generation is the last generation applied (0: none yet).
func (g *Gate) Generation() uint64 {
	g.mu.Lock()
	defer g.mu.Unlock()
	return g.gen
}

// Status reports each shed of the current state.
func (g *Gate) Status() map[netip.Addr]ShedStatus {
	g.mu.Lock()
	defer g.mu.Unlock()
	out := make(map[netip.Addr]ShedStatus, len(g.sheds))
	for addr, s := range g.sheds {
		st := ShedStatus{Identity: s.ident, State: ShedLoaded, Connections: g.perSrc[addr]}
		switch {
		case s.pol != nil:
			st.Audit = s.pol.Audit
			st.Credentials = s.sec.names()
		case s.iso == nil:
			st.State, st.Reason = ShedRefused, s.reason
		}
		out[addr] = st
	}
	return out
}

// lookup returns the gated shed at src now, or nil and why the gate
// refuses it. An isolated shed is closed to the gated paths (no_policy).
func (g *Gate) lookup(src netip.Addr) (*shed, string) {
	g.mu.Lock()
	s := g.sheds[src.Unmap()]
	g.mu.Unlock()
	switch {
	case s == nil:
		return nil, ReasonUnknownSource
	case s.pol == nil:
		return s, ReasonNoPolicy
	}
	return s, ""
}

// lookupAny is lookup for a front end that serves both modes (Admit,
// AnswerDNS): a gated or an isolated shed.
func (g *Gate) lookupAny(src netip.Addr) (*shed, string) {
	g.mu.Lock()
	s := g.sheds[src.Unmap()]
	g.mu.Unlock()
	switch {
	case s == nil:
		return nil, ReasonUnknownSource
	case !s.loaded():
		return s, ReasonNoPolicy
	}
	return s, ""
}

// open registers a new guest connection from src for shed s, which must
// still be the shed there, within the shed's connection cap.
func (g *Gate) open(src netip.Addr, s *shed, kill func()) (*tracked, string) {
	g.mu.Lock()
	defer g.mu.Unlock()
	cur := g.sheds[src]
	switch {
	case g.closed.Load() || cur == nil || cur.key != s.key:
		return nil, ReasonRevoked
	case cur.pol == nil:
		return nil, ReasonNoPolicy
	case g.perSrc[src] >= g.lim.MaxConnsPerShed:
		return nil, ReasonTooManyConnections
	}
	t := &tracked{src: src, key: s.key, counted: true, kill: kill}
	g.conns[t] = struct{}{}
	g.perSrc[src]++
	return t, ""
}

// openLeg registers an HTTP upstream leg of a session (not counted toward
// the cap) admitted for host:port, before it is resolved or dialled; nil
// when the current state does not admit it.
func (g *Gate) openLeg(src netip.Addr, s *shed, host string, port int, kill func()) *tracked {
	t := &tracked{src: src, key: s.key, kill: kill}
	g.mu.Lock()
	defer g.mu.Unlock()
	if g.closed.Load() {
		return nil
	}
	g.conns[t] = struct{}{}
	if !g.admitLocked(t, host, port, ProtoHTTP) {
		g.dropLocked(t)
		return nil
	}
	return t
}

// claim decides what t may carry against the shed's current state, before
// the gate resolves or dials anything for it: decide picks the host and
// verdict from the current shed. When the verdict is not deny, t is marked
// admitted for host:port over proto under the lock SetState takes, so a
// state that removes the rule from then on revokes t (and its kill cancels
// the resolution and dial in flight). cur is nil and reason ReasonRevoked
// when t's incarnation is no longer served.
func (g *Gate) claim(t *tracked, proto string, port int, decide func(cur *shed) (host, verdict, reason string)) (cur *shed, host, verdict, reason string) {
	g.mu.Lock()
	defer g.mu.Unlock()
	cur = g.sheds[t.src]
	if t.released || cur == nil || cur.key != t.key || cur.pol == nil || g.closed.Load() {
		return nil, "", VerdictDeny, ReasonRevoked
	}
	host, verdict, reason = decide(cur)
	if verdict != VerdictDeny {
		t.admitted, t.host, t.port, t.proto = true, host, port, proto
	}
	return cur, host, verdict, reason
}

// current returns t's shed when the current state still serves t's
// incarnation, else nil.
func (g *Gate) current(t *tracked) *shed {
	g.mu.Lock()
	defer g.mu.Unlock()
	cur := g.sheds[t.src]
	if t.released || cur == nil || cur.key != t.key || !sameMode(cur, t) {
		return nil
	}
	return cur
}

// sameMode reports whether cur still has the mode t was opened under: a
// gated policy for a gated connection, an isolated one for an isolated.
func sameMode(cur *shed, t *tracked) bool {
	if t.isolated {
		return cur.iso != nil
	}
	return cur.pol != nil
}

// openIsolated registers a connection or lookup of the isolated shed s at
// src (not counted toward any cap: plan 044 P3), admitted for dst when dst
// is valid; nil and the reason when s is not the isolated shed there now.
func (g *Gate) openIsolated(src netip.Addr, s *shed, dst netip.AddrPort, lookup bool, kill func()) (*tracked, string) {
	g.mu.Lock()
	defer g.mu.Unlock()
	cur := g.sheds[src]
	switch {
	case g.closed.Load() || cur == nil || cur.key != s.key:
		return nil, ReasonRevoked
	case cur.iso == nil:
		return nil, ReasonNoPolicy
	}
	t := &tracked{src: src, key: s.key, kill: kill, isolated: true, lookup: lookup, dst: dst, admitted: dst.IsValid()}
	if !g.admittedLocked(t) {
		return nil, ReasonBlockedAddress
	}
	g.conns[t] = struct{}{}
	return t, ""
}

// stillAdmitted reports, under the lock SetState takes, whether the
// current state still admits t (and t was not released).
func (g *Gate) stillAdmitted(t *tracked) bool {
	g.mu.Lock()
	defer g.mu.Unlock()
	return !t.released && g.admittedLocked(t)
}

// admit marks t as carrying host:port over proto, after checking again,
// under the lock SetState takes, that the current state admits it: a state
// applied between the gate's decision and now is never missed.
func (g *Gate) admit(t *tracked, host string, port int, proto string) bool {
	g.mu.Lock()
	defer g.mu.Unlock()
	return g.admitLocked(t, host, port, proto)
}

func (g *Gate) admitLocked(t *tracked, host string, port int, proto string) bool {
	if t.released {
		return false
	}
	t.admitted, t.host, t.port, t.proto = true, host, port, proto
	return g.admittedLocked(t)
}

// unlessRevoked runs f under the lock SetState takes, unless a state
// change already revoked t; it reports whether f ran.
func (g *Gate) unlessRevoked(t *tracked, f func()) bool {
	g.mu.Lock()
	defer g.mu.Unlock()
	if t.revoked {
		return false
	}
	f()
	return true
}

// release removes t; it reports whether SetState revoked it.
func (g *Gate) release(t *tracked) (revoked bool) {
	g.mu.Lock()
	defer g.mu.Unlock()
	g.dropLocked(t)
	return t.revoked
}
