//go:build linux

package gate

import (
	"bufio"
	"encoding/binary"
	"fmt"
	"net/netip"
	"os"
	"strconv"
	"strings"
	"syscall"

	"golang.org/x/sys/unix"
)

// reusePort sets SO_REUSEPORT on a socket before it binds: the barrier
// (recycle) binds each listener's successor on its port before it closes
// the listener.
func reusePort(_, _ string, rc syscall.RawConn) error {
	var serr error
	if err := rc.Control(func(fd uintptr) {
		serr = unix.SetsockoptInt(int(fd), unix.SOL_SOCKET, unix.SO_REUSEPORT, 1)
	}); err != nil {
		return err
	}
	return serr
}

// migrateReqPath is the sysctl that, when on, moves a closed listener's
// queued connections to another listener of its port: the barrier's close
// would then not drop them.
var migrateReqPath = "/proc/sys/net/ipv4/tcp_migrate_req"

// barrierHolds reports why the barrier cannot drop a closed listener's
// queue (nil when it can).
func barrierHolds() error {
	b, err := os.ReadFile(migrateReqPath)
	if err != nil {
		if os.IsNotExist(err) {
			return nil // a kernel without it never moves them
		}
		return fmt.Errorf("gate: read %s: %w", migrateReqPath, err)
	}
	if v := strings.TrimSpace(string(b)); v != "0" {
		return fmt.Errorf("gate: %s is %s: a closed listener's queued connections would move to its successor, so the gate cannot drop what a removed shed left queued; set it to 0", migrateReqPath, v)
	}
	return nil
}

// soleBinder reports an error when another socket than the gate's own is
// bound to one of its ports at its address (or the wildcard): with
// SO_REUSEPORT it would share the gate's traffic.
func soleBinder(ip netip.Addr, tcpPorts []uint16, udpPort uint16) error {
	count := func(path string, port uint16, listenOnly bool) (int, error) {
		f, err := os.Open(path)
		if err != nil {
			return 0, err
		}
		defer f.Close()
		n := 0
		sc := bufio.NewScanner(f)
		sc.Scan() // the header
		for sc.Scan() {
			fs := strings.Fields(sc.Text())
			if len(fs) < 4 {
				continue
			}
			if listenOnly && fs[3] != "0A" {
				continue
			}
			addr, p, ok := strings.Cut(fs[1], ":")
			if !ok {
				continue
			}
			pv, err := strconv.ParseUint(p, 16, 16)
			if err != nil || uint16(pv) != port {
				continue
			}
			if addr == "00000000" || addr == procAddr(ip) {
				n++
			}
		}
		return n, sc.Err()
	}
	for _, p := range tcpPorts {
		n, err := count("/proc/net/tcp", p, true)
		if err != nil {
			return fmt.Errorf("gate: read the host's TCP sockets: %w", err)
		}
		if n != 1 {
			return fmt.Errorf("gate: %d listening sockets share the gate's TCP port %s:%d; another process holds it", n, ip, p)
		}
	}
	n, err := count("/proc/net/udp", udpPort, false)
	if err != nil {
		return fmt.Errorf("gate: read the host's UDP sockets: %w", err)
	}
	if n != 1 {
		return fmt.Errorf("gate: %d sockets share the gate's UDP port %s:%d; another process holds it", n, ip, udpPort)
	}
	return nil
}

// procAddr is an IPv4 address as /proc/net/tcp writes it: the
// network-order word read in the host's byte order.
func procAddr(ip netip.Addr) string {
	b := ip.As4()
	return fmt.Sprintf("%08X", binary.NativeEndian.Uint32(b[:]))
}
