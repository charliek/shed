//go:build linux

package netpolicy

import (
	"bytes"
	"errors"
	"fmt"
	"net"
	"strings"

	"github.com/vishvananda/netlink"
	"golang.org/x/sys/unix"
)

// RepairForwarding deletes what would still send an open shed's traffic to
// another port once its binding is back in force: the host's neighbour
// entries on bridge for a shed's address that name another MAC than its
// own, and the bridge's forwarding entries for a shed's MAC on another port
// than its own TAP. While the binding was not in force (the tables deleted
// until the watch put them back) a guest could have made either, with an
// ARP claiming the shed's address or a frame from its MAC; the binding's
// rules stop new ones, and to_open drops what the old ones would misdeliver,
// but neither cache forgets them by itself. Deleting them lets the host and
// the bridge learn the shed's own again (from its next ARP reply or frame).
// fixed says what was deleted; an error says what could not be read or
// deleted (the rest is still done). Sheds whose MAC or address cannot be
// parsed are skipped.
func RepairForwarding(bridge string, sheds []Shed) (fixed []string, err error) {
	if len(sheds) == 0 {
		return nil, nil
	}
	br, err := netlink.LinkByName(bridge)
	if err != nil {
		return nil, fmt.Errorf("bridge %s: %w", bridge, err)
	}
	brIndex := br.Attrs().Index
	type want struct {
		name, tap string
		mac       net.HardwareAddr
		ip        net.IP
	}
	byIP, byMAC := map[string]want{}, map[string]want{}
	for _, s := range sheds {
		mac, merr := net.ParseMAC(s.MAC)
		ip := net.ParseIP(s.IP).To4()
		if merr != nil || ip == nil {
			continue
		}
		w := want{name: s.Name, tap: s.TAP, mac: mac, ip: ip}
		byIP[ip.String()] = w
		byMAC[strings.ToLower(mac.String())] = w
	}
	var errs []error
	neighs, nerr := netlink.NeighList(brIndex, unix.AF_INET)
	if nerr != nil {
		errs = append(errs, fmt.Errorf("neighbour entries on %s: %w", bridge, nerr))
	}
	for _, n := range neighs {
		if n.IP == nil || len(n.HardwareAddr) == 0 {
			continue // no MAC yet: nothing points away from the shed
		}
		w, ok := byIP[n.IP.To4().String()]
		if !ok || bytes.Equal(n.HardwareAddr, w.mac) {
			continue
		}
		n := n
		if derr := netlink.NeighDel(&n); derr != nil && !errors.Is(derr, unix.ENOENT) {
			errs = append(errs, fmt.Errorf("delete the neighbour entry %s lladdr %s: %w", n.IP, n.HardwareAddr, derr))
			continue
		}
		fixed = append(fixed, fmt.Sprintf("neighbour entry %s lladdr %s (shed %s is %s)", n.IP, n.HardwareAddr, w.name, w.mac))
	}
	fdb, ferr := netlink.NeighList(0, unix.AF_BRIDGE)
	if ferr != nil {
		errs = append(errs, fmt.Errorf("forwarding entries of %s: %w", bridge, ferr))
	}
	names := map[int]string{}
	for _, n := range fdb {
		if n.MasterIndex != brIndex || n.HardwareAddr == nil {
			continue
		}
		w, ok := byMAC[strings.ToLower(n.HardwareAddr.String())]
		if !ok {
			continue
		}
		port, seen := names[n.LinkIndex]
		if !seen {
			if l, lerr := netlink.LinkByIndex(n.LinkIndex); lerr == nil {
				port = l.Attrs().Name
			}
			names[n.LinkIndex] = port
		}
		if port == w.tap {
			continue
		}
		del := netlink.Neigh{LinkIndex: n.LinkIndex, Family: unix.AF_BRIDGE, HardwareAddr: n.HardwareAddr, Flags: netlink.NTF_MASTER, MasterIndex: n.MasterIndex, Vlan: n.Vlan}
		if derr := netlink.NeighDel(&del); derr != nil && !errors.Is(derr, unix.ENOENT) {
			errs = append(errs, fmt.Errorf("delete the forwarding entry %s on %s: %w", n.HardwareAddr, port, derr))
			continue
		}
		fixed = append(fixed, fmt.Sprintf("forwarding entry %s on port %s (shed %s's TAP is %s)", n.HardwareAddr, port, w.name, w.tap))
	}
	return fixed, errors.Join(errs...)
}
