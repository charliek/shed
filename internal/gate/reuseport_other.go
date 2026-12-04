//go:build !linux

package gate

import (
	"net/netip"
	"syscall"

	"golang.org/x/sys/unix"
)

func reusePort(_, _ string, rc syscall.RawConn) error {
	var serr error
	if err := rc.Control(func(fd uintptr) {
		serr = unix.SetsockoptInt(int(fd), unix.SOL_SOCKET, unix.SO_REUSEPORT, 1)
	}); err != nil {
		return err
	}
	return serr
}

// barrierHolds: the gate runs on Linux; elsewhere (tests) nothing moves a
// closed listener's queue.
func barrierHolds() error { return nil }

func soleBinder(netip.Addr, []uint16, uint16) error { return nil }
