package netpolicy

import (
	"fmt"
	"net/netip"
	"sort"
	"strings"
)

// A listing is verified against the script that should have produced it
// before it becomes the reference the watch compares with (and, while held,
// a kept table is checked for each readable shed's rules). nft does not list
// a rule as it was written (it drops implied matches such as `ether type ip`
// before `ip saddr`), so the text is not compared; what is compared is what
// a flush, a removed element or a removed rule changes: every set the script
// defines exists and holds every element the script gives it, and every
// chain the script defines exists and holds as many rules. Set elements are
// compared as values (addresses, MACs, interface names, ports; an interval
// set's elements as covered address ranges), which nft prints the same way
// in every version this server supports.

// tableContents is what one table holds: each set's elements and whether it
// is an interval set, and each chain's number of rules.
type tableContents struct {
	sets   map[string]*setContents
	chains map[string]int
}

type setContents struct {
	interval bool
	elems    []string
}

// parseTable reads `table <family> <name> { ... }` out of text, which is a
// rendered script or a stateless listing (`nft -s list table`); ok is false
// when the table is not in it.
func parseTable(text, family, name string) (tableContents, bool) {
	tc := tableContents{sets: map[string]*setContents{}, chains: map[string]int{}}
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
			case line == "", strings.HasPrefix(line, "type "), strings.HasPrefix(line, "policy "), strings.HasPrefix(line, "comment "):
			default:
				tc.chains[chain]++
			}
		case line == "}":
			inTable = false
		case strings.HasPrefix(line, "set ") && strings.HasSuffix(line, "{"):
			set = &setContents{}
			tc.sets[strings.TrimSpace(strings.TrimSuffix(strings.TrimPrefix(line, "set "), "{"))] = set
		case strings.HasPrefix(line, "chain ") && strings.HasSuffix(line, "{"):
			chain = strings.TrimSpace(strings.TrimSuffix(strings.TrimPrefix(line, "chain "), "{"))
			tc.chains[chain] = 0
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

// lacks says what of want got does not hold ("" when it holds all of it).
// exact: each chain has exactly want's number of rules (a listing of the
// script just applied); otherwise at least that many (a kept table, which
// may hold more sheds than the ones checked).
func (want tableContents) lacks(got tableContents, exact bool) string {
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
		n, ok := got.chains[name]
		switch {
		case !ok:
			return fmt.Sprintf("chain %s is missing", name)
		case exact && n != want.chains[name], !exact && n < want.chains[name]:
			return fmt.Sprintf("chain %s has %d rules, want %d", name, n, want.chains[name])
		}
	}
	return ""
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
// holds all of it). exact: see tableContents.lacks.
func verifyListing(script string, got reference, table string, exact bool) string {
	for _, f := range []struct{ family, text string }{{"bridge", got.bridge}, {"inet", got.inet}} {
		want, ok := parseTable(script, f.family, table)
		if !ok {
			continue
		}
		have, ok := parseTable(f.text, f.family, table)
		if !ok {
			return fmt.Sprintf("table %s %s is missing", f.family, table)
		}
		if what := want.lacks(have, exact); what != "" {
			return fmt.Sprintf("table %s %s: %s", f.family, table, what)
		}
	}
	return ""
}
