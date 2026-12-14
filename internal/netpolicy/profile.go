// Package netpolicy renders and applies shed-server's own nftables tables,
// which enforce the per-shed network profiles on the Firecracker bridge.
//
// A server owns exactly two tables, `bridge shed_<name>` and
// `inet shed_<name>` (the server's `name:` sanitized), and nothing else: the
// tables only add drops, so the host's existing iptables NAT and FORWARD rules,
// Docker's, Tailscale's and any other server's tables are left alone (a drop
// in any table is final; an accept ends only the chain it is in). Every change
// re-renders both tables in full and applies them with `nft -f -` in one
// transaction, so the kernel never holds a half-built rule set and a stale
// kernel state is corrected by the next successful apply.
//
// The rendering and the state are platform-neutral; only the Runner shells out
// to nft, so the package builds everywhere and does nothing on a host that
// needs no rules.
package netpolicy

import (
	"fmt"

	"github.com/charliek/shed/internal/config"
)

// Profile is a shed's network mode (the wire and the metadata keep the word
// "profile").
type Profile string

const (
	// Open is the unfenced network: the shed reaches what the host routes
	// to, and is in no guarded set. Its address alone is bound to its TAP
	// (the bridge table's open sets), so no other shed can send as it.
	Open Profile = config.NetworkProfileOpen
	// Isolated gives the guest the internet and nothing else, and guards its
	// address against spoofing (a "guarded" shed).
	Isolated Profile = config.NetworkProfileIsolated
	// Gated lets the guest reach only the hosts in its rule sets, through
	// the gate: a guarded shed whose address is also in gated4, so its TCP
	// and DNS are redirected to the gate, the host accepts from it only
	// what was redirected there (and its own host_allow ports), and nothing
	// is forwarded to or from it.
	Gated Profile = config.NetworkProfileGated
	// None gives the guest no network: a guarded shed whose address is also
	// in closed4, so nothing is forwarded to or from it and the host accepts
	// only its own host_allow ports (9P).
	None Profile = config.NetworkProfileNone
)

// Parse returns the mode called s; "" is Open.
func Parse(s string) (Profile, error) {
	switch s {
	case "", config.NetworkProfileOpen:
		return Open, nil
	case config.NetworkProfileIsolated:
		return Isolated, nil
	case config.NetworkProfileGated:
		return Gated, nil
	case config.NetworkProfileNone:
		return None, nil
	default:
		return "", fmt.Errorf("unknown network mode %q (must be %s)", s, config.NetworkProfileChoices())
	}
}

// Guarded reports whether a shed with mode p is fenced (any mode other
// than open). Every shed's address is bound; a guarded shed's traffic is
// filtered too.
func (p Profile) Guarded() bool { return p != Open && p != "" }

// Closed reports whether a shed with mode p is in closed4: none.
func (p Profile) Closed() bool { return p == None }

// Strict reports whether no rule accepts a packet of a shed with mode p
// because its connection is established (plan 043 R13): none and gated. The
// table watch runs every second while such a shed exists.
func (p Profile) Strict() bool { return p == None || p == Gated }
