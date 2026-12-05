package vznet

import (
	"net/netip"

	"gvisor.dev/gvisor/pkg/tcpip/transport/tcp"
)

// negativeControl is the fence's negative control (plan 044 P10): a stack
// that admits everything, so the bypass suite can show its probes would
// see a bypass. It exists only in a build with the vznet_negctl tag, which
// no release or CI archive sets (negctl.go); in every other build negctl is
// nil and nothing below the hooks runs.
type negativeControl interface {
	tcp(st *Stack, r *tcp.ForwarderRequest, dst netip.AddrPort) bool
	udp(st *Stack, src, dst netip.AddrPort, payload []byte) bool
}

var negctl negativeControl

// NegativeControlBuilt reports whether this binary carries the admit-all
// negative control (built with the vznet_negctl tag, which no release or CI
// archive sets). The helper's child reports it in its build string.
func NegativeControlBuilt() bool { return negctl != nil }
