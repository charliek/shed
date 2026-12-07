// Package gatetest is the gate's test seam (plan 045 G16): in a binary built
// with the gatetest tag, a gate trusts extra upstream roots and resolves
// some names to fixed addresses, each exempt from the guard for that name
// only, so a live suite can put a fake HTTPS upstream behind a terminated
// host. The server reads the settings from network.gate.test and hands them
// to its gate (shed-gate on Firecracker, the VZ stack child) in the
// environment (EnvVar).
//
// No release or CI archive sets the tag. In every other build the seam is
// nil: Built is false, Host finds nothing, Roots is empty, LoadEnv reads
// nothing and Env is empty, and the server refuses network.gate.test as an
// unknown key. This file is a leaf (standard library only).
package gatetest

import (
	"crypto/x509"
	"net/netip"
)

// EnvVar carries the settings from the server to its gate.
const EnvVar = "SHED_GATE_TEST"

// Settings are network.gate.test: extra upstream roots (PEM) and names the
// gate resolves to a fixed IPv4 address.
type Settings struct {
	// Roots is PEM text: one or more certificates.
	Roots string `json:"roots,omitempty"`
	// Hosts maps a canonical host name to an IPv4 address (`a.b.c.d`), or
	// to an IPv4 address and port (`a.b.c.d:port`): the gate then dials
	// that port instead of the one the guest asked for, so a fake upstream
	// can listen on a high port of the server's own host as an ordinary
	// user (plan 045 C5).
	Hosts map[string]string `json:"hosts,omitempty"`
}

// seam is the gatetest build's implementation (active.go).
type seam interface {
	host(name string) (netip.Addr, bool)
	port(name string) uint16
	upstreams(s *Settings) []netip.AddrPort
	roots() []*x509.Certificate
	loadEnv() error
	env(s *Settings) ([]string, error)
	parse(s *Settings) error
}

// active is nil in every build without the gatetest tag.
var active seam

// Built reports whether this binary carries the test seam (built with the
// gatetest tag, which no release or CI archive sets).
func Built() bool { return active != nil }

// Host is the address the gate resolves name to, and whose dial for name
// skips the guard: false in every build without the tag.
func Host(name string) (netip.Addr, bool) {
	if active == nil {
		return netip.Addr{}, false
	}
	return active.host(name)
}

// Port is the port the gate dials for name instead of the one the guest
// asked for: 0 (the one asked for) for a name mapped to an address alone,
// for a name not mapped, and always without the tag.
func Port(name string) uint16 {
	if active == nil {
		return 0
	}
	return active.port(name)
}

// Upstreams are the address and port pairs s maps names to (the entries of
// network.gate.test.hosts that name a port), each once, in order: a
// Firecracker server lets its gate reach them past the fence's refusal of
// the host's own addresses (plan 045 C5: a fake upstream on a high port of
// the server's host). None without the tag, for a nil s, and for settings
// that do not check.
func Upstreams(s *Settings) []netip.AddrPort {
	if active == nil || s == nil {
		return nil
	}
	return active.upstreams(s)
}

// Roots are the extra upstream roots (none without the tag).
func Roots() []*x509.Certificate {
	if active == nil {
		return nil
	}
	return active.roots()
}

// LoadEnv reads the settings the server put in EnvVar, in the gate's own
// process (nothing without the tag).
func LoadEnv() error {
	if active == nil {
		return nil
	}
	return active.loadEnv()
}

// Env is the environment entry that hands s to a gate (none without the
// tag, or when s is nil).
func Env(s *Settings) ([]string, error) {
	if active == nil || s == nil {
		return nil, nil
	}
	return active.env(s)
}

// Check validates s as network.gate.test (refused without the tag).
func Check(s *Settings) error {
	if active == nil {
		return errNotBuilt
	}
	return active.parse(s)
}

type notBuilt struct{}

func (notBuilt) Error() string { return "this build has no gate test seam (the gatetest tag)" }

var errNotBuilt error = notBuilt{}
