//go:build linux

package firecracker

import (
	"errors"
	"fmt"
	"io/fs"
	"log"
	"os"
	"path/filepath"
	"regexp"
	"strings"

	"github.com/charliek/shed/internal/netpolicy"
	"github.com/vishvananda/netlink"
	"golang.org/x/sys/unix"
)

// A bridge learns a frame's source MAC on the port it came in on. For a frame
// to a reserved link-local group address (01:80:C2:00:00:0x: LLDP, 802.1X,
// STP and the rest) the bridge learns before any bridge netfilter hook runs,
// or with none at all (Linux v6.12 net/bridge/br_input.c, br_handle_frame
// and __br_handle_local_finish): the server's address binding in bridge
// prerouting never sees it. So a guest could send one such frame with
// another shed's MAC as its source and move that MAC's FDB entry to its own
// port, and the bridge would deliver that shed's traffic (the host's 9P
// replies included) to it. The bridge option no_linklocal_learn (Linux 5.0)
// turns that learning off; it is the same for every port of the bridge, and
// nothing a shed does needs it (normal frames are still learned, after the
// binding's checks).

// sysClassNet is where a bridge's options are read and set (tests point it
// elsewhere).
var sysClassNet = "/sys/class/net"

// ErrNoLinkLocalLearnUnsupported is BridgeLinkLocalLearning's error for a
// bridge that exists but has no no_linklocal_learn option: a kernel older
// than Linux 5.0.
var ErrNoLinkLocalLearnUnsupported = errors.New("the bridge has no no_linklocal_learn option (Linux 5.0 or newer is needed)")

var bridgeNamePattern = regexp.MustCompile(`^[A-Za-z0-9_.-]{1,15}$`)

// noLinkLocalLearnPath is the sysfs file of the bridge's option.
func noLinkLocalLearnPath(bridge string) (string, error) {
	if !bridgeNamePattern.MatchString(bridge) || bridge == "." || bridge == ".." {
		return "", fmt.Errorf("invalid bridge name %q", bridge)
	}
	return filepath.Join(sysClassNet, bridge, "bridge", "no_linklocal_learn"), nil
}

// BridgeLinkLocalLearning reports whether bridge learns source MACs from
// link-local frames (learns true: its no_linklocal_learn is 0). An error says
// the option could not be read: no such bridge, or a kernel without it
// (before Linux 5.0). It changes nothing (shed-server doctor).
func BridgeLinkLocalLearning(bridge string) (learns bool, err error) {
	p, err := noLinkLocalLearnPath(bridge)
	if err != nil {
		return false, err
	}
	b, err := os.ReadFile(p)
	if err != nil {
		if errors.Is(err, fs.ErrNotExist) {
			if _, serr := os.Stat(filepath.Join(sysClassNet, bridge, "bridge")); serr != nil {
				return false, fmt.Errorf("bridge %s does not exist", bridge)
			}
			return false, fmt.Errorf("bridge %s: %w", bridge, ErrNoLinkLocalLearnUnsupported)
		}
		return false, fmt.Errorf("bridge %s: %w", bridge, err)
	}
	return strings.TrimSpace(string(b)) != "1", nil
}

// ensureNoLinkLocalLearn turns off bridge's learning from link-local frames
// (no_linklocal_learn 1) when it is on, and checks that it is off. set
// reports that it was on and has been turned off.
func ensureNoLinkLocalLearn(bridge string) (set bool, err error) {
	learns, err := BridgeLinkLocalLearning(bridge)
	if err != nil || !learns {
		return false, err
	}
	p, _ := noLinkLocalLearnPath(bridge)
	if err := os.WriteFile(p, []byte("1\n"), 0); err != nil {
		return false, fmt.Errorf("bridge %s: set no_linklocal_learn: %w", bridge, err)
	}
	if learns, err := BridgeLinkLocalLearning(bridge); err != nil || learns {
		return false, fmt.Errorf("bridge %s: no_linklocal_learn did not stay set (%v)", bridge, err)
	}
	return true, nil
}

// bridgeNoLinkLocalLearn makes sure this server's bridge learns no MAC from
// a link-local frame (ensureNoLinkLocalLearn; tests replace it). set reports
// that the option was off and has just been set.
func (c *Client) bridgeNoLinkLocalLearn() (set bool, err error) {
	if c.noLinkLocalLearn != nil {
		return c.noLinkLocalLearn()
	}
	if c.cfg == nil {
		return false, errors.New("no bridge is configured")
	}
	return ensureNoLinkLocalLearn(c.cfg.BridgeName)
}

// fdbEntry is one entry of the bridge's forwarding database: a MAC address
// (lower case) and the port the bridge delivers it to.
type fdbEntry struct {
	mac, port string
}

// bridgeFDB lists the bridge's forwarding database (netlink; tests replace
// it).
func (c *Client) bridgeFDB() ([]fdbEntry, error) {
	if c.fdbEntries != nil {
		return c.fdbEntries()
	}
	if c.cfg == nil {
		return nil, errors.New("no bridge is configured")
	}
	br, err := netlink.LinkByName(c.cfg.BridgeName)
	if err != nil {
		return nil, err
	}
	neighs, err := netlink.NeighList(0, unix.AF_BRIDGE)
	if err != nil {
		return nil, err
	}
	names := map[int]string{}
	var out []fdbEntry
	for _, n := range neighs {
		if n.MasterIndex != br.Attrs().Index || n.HardwareAddr == nil {
			continue
		}
		name, ok := names[n.LinkIndex]
		if !ok {
			if l, err := netlink.LinkByIndex(n.LinkIndex); err == nil {
				name = l.Attrs().Name
			}
			names[n.LinkIndex] = name
		}
		out = append(out, fdbEntry{mac: strings.ToLower(n.HardwareAddr.String()), port: name})
	}
	return out, nil
}

// warnForeignMACs warns, at the server's start and at each create and
// start of a shed, of each of sheds whose MAC the bridge's forwarding
// database has on another port than the shed's own TAP. A shed's MAC is derived from its vsock CID, so two servers that
// share a bridge and allocate CIDs from overlapping ranges (vsock_base_cid)
// give sheds the same MAC: each server's binding then drops the other's
// frames that carry it (docs/reference/configuration.md). It is a hint only:
// an entry ages out, and nothing is reserved across servers.
func (c *Client) warnForeignMACs(sheds []netpolicy.Shed) {
	if len(sheds) == 0 {
		return
	}
	entries, err := c.bridgeFDB()
	if err != nil {
		return
	}
	own := map[string]netpolicy.Shed{}
	for _, s := range sheds {
		own[strings.ToLower(s.MAC)] = s
	}
	for _, e := range entries {
		s, ok := own[e.mac]
		if !ok || e.port == "" || e.port == s.TAP {
			// An entry whose port could not be named (gone meanwhile)
			// says nothing about another server.
			continue
		}
		log.Printf("Warning: network policy: shed %s's MAC %s is in the bridge's forwarding table on port %s, not on its TAP %s: another server sharing this bridge may give its sheds the same MACs (they are derived from vsock CIDs). Give each server on a shared bridge a vsock_base_cid range of its own: while two sheds share a MAC, each server's address binding drops the other's frames", s.Name, e.mac, e.port, s.TAP)
	}
}
