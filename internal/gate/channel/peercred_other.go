//go:build !linux

package channel

import (
	"fmt"
	"net"
)

// PeerOf reads a unix socket connection's peer. Only Linux is supported:
// the gate runs on Firecracker hosts.
func PeerOf(net.Conn) (Peer, error) {
	return Peer{}, fmt.Errorf("%w: not supported on this platform", ErrPeerCredentials)
}
