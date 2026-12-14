package netpolicy

import (
	"fmt"
	"net/netip"
	"sort"
	"strings"
)

// A listing is verified against the script that should have produced it
// before it becomes the reference the watch compares with (and, while held,
// a kept table is checked for each readable shed's rules). Every set the
// script defines must exist and hold every element the script gives it, as
// values (addresses, MACs, interface names, ports; an interval set's
// elements as covered address ranges), which nft prints the same way in
// every version this server supports. Chains are compared in one of two
// ways (verifyMode):
//
//   - countRules, the listing of what was just applied: every chain exists
//     and holds as many rules as the script gives it. What a flush or a
//     removed rule changes is caught, without depending on how this nft
//     version prints every rule. The rules the fence most depends on are
//     compared one by one all the same (anchoredRule): the TAP ingress drop,
//     at its position, every rule of the bridge table's chains for what it
//     sends to a closed or a gated shed, and every rule of a gated shed's
//     (its redirect, its input, what the host sends it, and its rules in
//     forward), each at its position.
//   - sameRules, a kept table while held: every chain exists and holds the
//     script's rules, in order, each by its matches and verdict. A kept
//     table may come from an older rule set, and a count would let another
//     shed's rules stand in for a missing one (a table from before the TAP
//     ingress drop has as many input rules, with a closed shed in it, as a
//     current one without). nft does not list a rule exactly as it was
//     written, so each rule is compared in a normal form (normRule).

// verifyMode is how a listing's chains are compared with a script's.
type verifyMode int

const (
	// countRules: each chain has the script's number of rules.
	countRules verifyMode = iota
	// sameRules: each chain has the script's rules, in order (normRule).
	sameRules
)

// tableContents is what one table holds: each set's elements and whether it
// is an interval set, and each chain's rules.
type tableContents struct {
	sets   map[string]*setContents
	chains map[string][]string
	// hooks are the base chains' headers (`type ... hook ... priority ...;
	// policy ...;`), by chain.
	hooks map[string]string
	// family is the table's family (a named priority's number depends on
	// it).
	family string
}

type setContents struct {
	interval bool
	elems    []string
}

// parseTable reads `table <family> <name> { ... }` out of text, which is a
// rendered script or a stateless listing (`nft -s list table`); ok is false
// when the table is not in it.
func parseTable(text, family, name string) (tableContents, bool) {
	tc := tableContents{sets: map[string]*setContents{}, chains: map[string][]string{}, hooks: map[string]string{}, family: family}
	header := fmt.Sprintf("table %s %s {", family, name)
	found := false
	var (
		inTable  bool
		set      *setContents
		chain    string
		inChain  bool
		skip     int // depth of a block of another kind (map, flowtable)
		elemText *strings.Builder
	)
	for _, raw := range strings.Split(text, "\n") {
		line := strings.TrimSpace(raw)
		switch {
		case !inTable:
			if line == header {
				inTable, found = true, true
			}
		case elemText != nil:
			body, rest, closed := strings.Cut(line, "}")
			elemText.WriteString(" " + body)
			if closed {
				set.elems = append(set.elems, splitElements(elemText.String())...)
				elemText = nil
				if strings.TrimSpace(rest) != "" {
					// `elements = { ... } }` is not what nft prints; treat
					// the rest as closing the set.
					set = nil
				}
			}
		case skip > 0:
			skip += strings.Count(line, "{") - strings.Count(line, "}")
		case set != nil:
			switch {
			case line == "}":
				set = nil
			case strings.HasPrefix(line, "flags ") && strings.Contains(line, "interval"):
				set.interval = true
			case strings.HasPrefix(line, "elements = {"):
				after := strings.TrimPrefix(line, "elements = {")
				body, _, closed := strings.Cut(after, "}")
				if closed {
					set.elems = append(set.elems, splitElements(body)...)
				} else {
					elemText = &strings.Builder{}
					elemText.WriteString(body)
				}
			}
		case inChain:
			switch {
			case line == "}":
				inChain = false
			case strings.HasPrefix(line, "type "):
				tc.hooks[chain] = line
			case line == "", strings.HasPrefix(line, "policy "), strings.HasPrefix(line, "comment "):
			default:
				tc.chains[chain] = append(tc.chains[chain], line)
			}
		case line == "}":
			inTable = false
		case strings.HasPrefix(line, "set ") && strings.HasSuffix(line, "{"):
			set = &setContents{}
			tc.sets[strings.TrimSpace(strings.TrimSuffix(strings.TrimPrefix(line, "set "), "{"))] = set
		case strings.HasPrefix(line, "chain ") && strings.HasSuffix(line, "{"):
			chain = strings.TrimSpace(strings.TrimSuffix(strings.TrimPrefix(line, "chain "), "{"))
			tc.chains[chain] = []string{}
			inChain = true
		case strings.HasSuffix(line, "{"):
			skip = 1
		}
	}
	return tc, found
}

func splitElements(body string) []string {
	var out []string
	for _, e := range strings.Split(body, ",") {
		if e = strings.TrimSpace(e); e != "" {
			out = append(out, e)
		}
	}
	return out
}

// normElement is an element as a value: each part of a concatenation
// unquoted, an address or MAC in its canonical form, and the rest
// lower-cased.
func normElement(e string) string {
	parts := strings.Split(e, " . ")
	for i, p := range parts {
		p = strings.Trim(strings.TrimSpace(p), `"`)
		if a, err := netip.ParseAddr(p); err == nil {
			p = a.String()
		}
		parts[i] = strings.ToLower(p)
	}
	return strings.Join(parts, " . ")
}

// ipRange is an interval element as the inclusive range of IPv4 addresses it
// covers: a prefix (`10.0.0.0/8`), an address, or `a-b`.
func ipRange(e string) (lo, hi uint32, ok bool) {
	e = strings.TrimSpace(e)
	if a, b, isRange := strings.Cut(e, "-"); isRange {
		x, err1 := netip.ParseAddr(strings.TrimSpace(a))
		y, err2 := netip.ParseAddr(strings.TrimSpace(b))
		if err1 != nil || err2 != nil || !x.Is4() || !y.Is4() {
			return 0, 0, false
		}
		return v4(x), v4(y), true
	}
	if p, err := netip.ParsePrefix(e); err == nil && p.Addr().Is4() {
		p = p.Masked()
		lo = v4(p.Addr())
		return lo, lo | (1<<(32-p.Bits()) - 1), true
	}
	if a, err := netip.ParseAddr(e); err == nil && a.Is4() {
		return v4(a), v4(a), true
	}
	return 0, 0, false
}

func v4(a netip.Addr) uint32 {
	b := a.As4()
	return uint32(b[0])<<24 | uint32(b[1])<<16 | uint32(b[2])<<8 | uint32(b[3])
}

// lacks says what of want got does not hold ("" when it holds all of it);
// mode says how chains are compared.
func (want tableContents) lacks(got tableContents, mode verifyMode) string {
	for _, name := range sortedKeys(want.sets) {
		ws := want.sets[name]
		gs, ok := got.sets[name]
		if !ok {
			return fmt.Sprintf("set %s is missing", name)
		}
		if ws.interval {
			for _, e := range ws.elems {
				if !coveredBy(e, gs.elems) {
					return fmt.Sprintf("set %s lacks %s", name, e)
				}
			}
			continue
		}
		have := map[string]bool{}
		for _, e := range gs.elems {
			have[normElement(e)] = true
		}
		for _, e := range ws.elems {
			if !have[normElement(e)] {
				return fmt.Sprintf("set %s lacks %s", name, e)
			}
		}
	}
	for _, name := range sortedKeys(want.chains) {
		have, ok := got.chains[name]
		wantRules := want.chains[name]
		switch {
		case !ok:
			return fmt.Sprintf("chain %s is missing", name)
		case want.hooks[name] != "" && got.hooks[name] == "":
			return fmt.Sprintf("chain %s is not hooked, want %q", name, want.hooks[name])
		case normHook(want.family, got.hooks[name]) != normHook(want.family, want.hooks[name]):
			return fmt.Sprintf("chain %s is hooked as %q, want %q", name, got.hooks[name], want.hooks[name])
		case len(have) != len(wantRules):
			return fmt.Sprintf("chain %s has %d rules, want %d", name, len(have), len(wantRules))
		default:
			for i := range wantRules {
				if (mode == sameRules || anchoredRule(name, wantRules[i])) && normRule(have[i]) != normRule(wantRules[i]) {
					return fmt.Sprintf("chain %s rule %d is %q, want %q", name, i+1, have[i], wantRules[i])
				}
			}
		}
	}
	return ""
}

// anchoredRule reports whether a rule of chain is compared by its matches
// and verdict even in a countRules verification: the TAP ingress drops and
// the drops of a shed's address from another interface (the first rules of
// the inet input and forward chains), the bridge's drop of VLAN-tagged
// frames, and the bridge table's choice of bridge (the first rule of its
// prerouting and forward chains: on another bridge's name every frame of
// this one is accepted before any check); every rule of the bridge table's post, to_closed, to_gated and
// to_open chains (what the bridge sends out of a closed or a gated shed's
// TAP, and where it may send an open shed's traffic); every rule of the
// gated sheds' own chains (the redirect, their input and what the host
// sends them) and of the open sheds' (their address binding); and every
// rule of another chain that names a gated or an open set (their jumps,
// and their refusals and drops).
func anchoredRule(chain, rule string) bool {
	switch chain {
	case "post", "to_closed", "to_gated", "gated_pre", "to_gate", "gated_in", "output", "gated_out", "gate_egress",
		"from_open", "verify_open_arp", "verify_open_ip", "to_open":
		return true
	}
	return rule == tapIngressDrop || rule == openTapIngressDrop || rule == vlanDrop || isForeignSourceDrop(rule) ||
		strings.HasPrefix(rule, "meta ibrname ") ||
		strings.Contains(rule, "@gated4") || strings.Contains(rule, "@gated_ports") || strings.Contains(rule, "@open_") || strings.Contains(rule, "@open4")
}

// isForeignSourceDrop reports whether rule is a foreignSourceDrop, for any
// bridge and either set.
func isForeignSourceDrop(rule string) bool {
	f := strings.Fields(rule)
	return len(f) == 7 && f[0] == "iifname" && f[1] == "!=" && f[3] == "ip" && f[4] == "saddr" &&
		(f[5] == "@guarded4" || f[5] == "@open4") && f[6] == "drop"
}

// normHook is a chain's header in the form both a script and nft's listing
// of it reduce to ("" for a regular chain): words separated by single
// spaces, and the priorities these chains use as numbers in the table's
// family (nft prints the names, an older one may print the number; filter
// is -200 in the bridge family and 0 in inet). Every chain's header is
// compared in both verification modes: its type, hook, priority and policy
// (a chain whose rules are all there does nothing on the wrong hook, or on
// none), and that a regular chain is not hooked.
func normHook(family, h string) string {
	h = strings.Join(strings.Fields(h), " ")
	h = strings.ReplaceAll(h, "priority dstnat - 10;", "priority -110;")
	if family == "bridge" {
		return strings.ReplaceAll(h, "priority filter;", "priority -200;")
	}
	return strings.ReplaceAll(h, "priority filter;", "priority 0;")
}

// normRule is a rule in the form both a script and nft's listing of it
// reduce to: words separated by single spaces, with the matches nft leaves
// out of a listing because a later match implies them dropped (`ether type
// ip` before an `ip` match, `ether type arp` before an `arp` one, and
// `meta l4proto tcp` or `ip protocol tcp` before a `tcp` one), and a
// bitmask match on TCP flags written as nft lists it (`tcp flags & rst ==
// rst` and `tcp flags rst` are listed `tcp flags rst / rst`).
func normRule(rule string) string {
	f := strings.Fields(rule)
	var out []string
	for i := 0; i < len(f); i++ {
		if i+3 < len(f) && f[i+3] == f[i+2] &&
			((f[i] == "ether" && f[i+1] == "type") || (f[i] == "meta" && f[i+1] == "l4proto") || (f[i] == "ip" && f[i+1] == "protocol")) {
			i += 2
			continue
		}
		if i+2 < len(f) && f[i] == "tcp" && f[i+1] == "flags" {
			rest := f[i+2:]
			switch {
			case len(rest) >= 4 && rest[0] == "&" && rest[2] == "==":
				out = append(out, "tcp", "flags", rest[3], "/", rest[1])
				i += 5
				continue
			case len(rest) >= 3 && rest[1] == "/":
				out = append(out, "tcp", "flags", rest[0], "/", rest[2])
				i += 4
				continue
			case !strings.Contains(rest[0], ",") && rest[0] != "&" && rest[0] != "==" && rest[0] != "!=":
				out = append(out, "tcp", "flags", rest[0], "/", rest[0])
				i += 2
				continue
			}
		}
		out = append(out, f[i])
	}
	return strings.Join(out, " ")
}

func coveredBy(e string, elems []string) bool {
	lo, hi, ok := ipRange(e)
	if !ok {
		return false
	}
	for _, g := range elems {
		if glo, ghi, ok := ipRange(g); ok && glo <= lo && hi <= ghi {
			return true
		}
	}
	return false
}

func sortedKeys[V any](m map[string]V) []string {
	out := make([]string, 0, len(m))
	for k := range m {
		out = append(out, k)
	}
	sort.Strings(out)
	return out
}

// verifyListing says what of script's tables the listing lacks ("" when it
// holds all of it); mode says how chains are compared.
func verifyListing(script string, got reference, table string, mode verifyMode) string {
	for _, f := range []struct{ family, text string }{{"bridge", got.bridge}, {"inet", got.inet}} {
		want, ok := parseTable(script, f.family, table)
		if !ok {
			continue
		}
		have, ok := parseTable(f.text, f.family, table)
		if !ok {
			return fmt.Sprintf("table %s %s is missing", f.family, table)
		}
		if what := want.lacks(have, mode); what != "" {
			return fmt.Sprintf("table %s %s: %s", f.family, table, what)
		}
	}
	return ""
}

// verifyApplied is verifyListing in countRules for the listing of a whole
// rule set just applied, which must also hold nothing more in a set than the
// script gave it: an element beside the script's (a TAP, MAC and address
// tuple of an open shed's binding, a guarded shed's address) authorizes
// what the script does not. Interval sets are compared by coverage only
// (nft may print a range in other pieces).
func verifyApplied(script string, got reference, table string) string {
	if what := verifyListing(script, got, table, countRules); what != "" {
		return what
	}
	for _, f := range []struct{ family, text string }{{"bridge", got.bridge}, {"inet", got.inet}} {
		want, ok := parseTable(script, f.family, table)
		if !ok {
			continue
		}
		have, _ := parseTable(f.text, f.family, table)
		for _, name := range sortedKeys(want.sets) {
			ws := want.sets[name]
			if ws.interval {
				continue
			}
			wanted := map[string]bool{}
			for _, e := range ws.elems {
				wanted[normElement(e)] = true
			}
			for _, e := range have.sets[name].elems {
				if !wanted[normElement(e)] {
					return fmt.Sprintf("table %s %s: set %s holds %s, which was not applied", f.family, table, name, e)
				}
			}
		}
	}
	return ""
}

// verifyKeptShed says what of shed s's rules a kept table (ref, a listing of
// this server's tables found at start) lacks ("" when it holds them all):
// both tables; every element of s's in its sets; and every chain with the
// rules a current rule set has, in order (sameRules). Which rules a chain
// has depends only on the configuration and on whether a closed, a gated
// and an open shed are in the set, not on which sheds are, so the rules to
// compare with are those of s alone with the closed (the gated, the open)
// rules rendered when s is closed (gated, open) or the kept table has the
// closed (gated, open) sheds' sets (the unreadable sheds' entries in it are
// not s's and are not checked).
func verifyKeptShed(cfg Config, s Shed, ref reference) string {
	return verifyShed(cfg, s, ref, sameRules)
}

// verifyShed is verifyKeptShed with the chains compared in mode: sameRules
// for a kept table, countRules for one this server has just applied or
// whose listing is what its last apply left (VerifyOpenBinding), where the
// rules the fence and the binding most depend on are compared all the same
// (anchoredRule).
func verifyShed(cfg Config, s Shed, ref reference, mode verifyMode) string {
	table := TableName(cfg.ServerName)
	if what := ref.missing(table); what != "" {
		return what
	}
	force := ruleKinds{closed: s.Profile.Closed(), gated: s.Profile == Gated, open: !s.Profile.Guarded()}
	if b, ok := parseTable(ref.bridge, "bridge", table); ok {
		force.closed = force.closed || b.sets["closed_ip4"] != nil
		force.gated = force.gated || b.sets["gated_ports"] != nil
		force.open = force.open || b.sets["open_ports"] != nil
	}
	if i, ok := parseTable(ref.inet, "inet", table); ok {
		force.closed = force.closed || i.sets["closed4"] != nil
		force.gated = force.gated || i.sets["gated4"] != nil
		force.open = force.open || i.sets["open_ports"] != nil
	}
	script, err := render(cfg, []Shed{s}, force)
	if err != nil {
		return err.Error()
	}
	return verifyListing(script, ref, table, mode)
}
