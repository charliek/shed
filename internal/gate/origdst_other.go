//go:build !linux

package gate

import (
	"errors"
	"net"
	"net/netip"
)

// originalDst needs SO_ORIGINAL_DST, which only Linux has; elsewhere the
// listener for other ports refuses everything unless Config.OriginalDst is
// set.
func originalDst(*net.TCPConn) (netip.AddrPort, error) {
	return netip.AddrPort{}, errors.New("SO_ORIGINAL_DST is Linux only")
}
