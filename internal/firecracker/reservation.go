//go:build linux

package firecracker

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"time"

	"github.com/vishvananda/netlink"

	"github.com/charliek/shed/internal/config"
	"github.com/charliek/shed/internal/netpolicy"
)

// addrReservation is a failed gated create's address, TAP and fence entry,
// kept while the gate may still hold its policy (plan 043 R15): its
// removal was neither acknowledged nor followed by a verified stop. It is
// written to disk, so a restart keeps it.
//
// Pending: the gate has not acknowledged forgetting it. Once it has, the
// record is written again with Pending false before anything is released:
// then the fence entry goes, the TAP (only while it is still the one the
// create made: TAPIndex), and the record with the address.
//
// After a gate's acknowledgement an address is free at once: the gate drops
// what a removed shed left queued in its sockets before it acknowledges
// (its barrier), so nothing the shed sent is read as the next holder's.
type addrReservation struct {
	Name      string    `json:"name"`
	CreatedAt time.Time `json:"created_at"`
	IP        string    `json:"ip"`
	TAP       string    `json:"tap"`
	// TAPIndex is the TAP's interface index when it was reserved (0: it
	// could not be read, and the TAP is then never deleted by the retry).
	TAPIndex int    `json:"tap_ifindex,omitempty"`
	MAC      string `json:"mac,omitempty"`
	Profile  string `json:"network_profile"`
	Pending  bool   `json:"pending"`
}

// createTAP creates a TAP device, up or down.
func (c *Client) createTAP(name string, up bool) error {
	if c.tapCreate != nil {
		return c.tapCreate(name, up)
	}
	if up {
		return c.netMgr.CreateTAPDevice(name)
	}
	return c.netMgr.CreateTAPDeviceDown(name)
}

// deleteTAP deletes a TAP device (one that does not exist is success).
func (c *Client) deleteTAP(name string) error {
	if c.tapDelete != nil {
		return c.tapDelete(name)
	}
	return c.netMgr.DeleteTAPDevice(name)
}

// tapIndex is a TAP's interface index (0 with a not-found error when it
// does not exist).
func (c *Client) tapIndex(name string) (int, error) {
	if c.tapIndexOf != nil {
		return c.tapIndexOf(name)
	}
	link, err := netlink.LinkByName(name)
	if err != nil {
		return 0, err
	}
	return link.Attrs().Index, nil
}

// reservedTAPIs reports whether r's TAP is still the one the create made:
// it exists with the index recorded. gone: it does not exist.
func (c *Client) reservedTAPIs(r addrReservation) (same, gone bool) {
	idx, err := c.tapIndex(r.TAP)
	var notFound netlink.LinkNotFoundError
	switch {
	case errors.As(err, &notFound):
		return false, true
	case err != nil:
		return false, false
	}
	return r.TAPIndex != 0 && idx == r.TAPIndex, false
}

// reservedOwner is the owner the address maps give a reserved address: no
// shed name has a NUL.
func reservedOwner(name string) string { return "\x00reserved:" + name }

// reservationDir holds the reservations, beside the instance directory.
func (c *Client) reservationDir() string {
	return filepath.Join(filepath.Dir(c.cfg.InstanceDir), "gate-reserved")
}

func (c *Client) reservationPath(ip string) string {
	return filepath.Join(c.reservationDir(), strings.ReplaceAll(ip, ":", "_")+".json")
}

// saveReservation writes r (atomically) and marks its address used. When
// the write fails, r is kept in memory (unsaved) and the write is retried
// on every retry tick until it is on disk: the in-memory copy is never the
// only record for longer than that.
func (c *Client) saveReservation(r addrReservation) error {
	c.mu.Lock()
	c.usedIPs[r.IP] = reservedOwner(r.Name)
	c.mu.Unlock()
	err := c.writeReservation(r)
	c.netpolSt.mu.Lock()
	if err != nil {
		if c.netpolSt.unsaved == nil {
			c.netpolSt.unsaved = map[string]addrReservation{}
		}
		c.netpolSt.unsaved[r.IP] = r
	} else if u, ok := c.netpolSt.unsaved[r.IP]; ok && u == r {
		delete(c.netpolSt.unsaved, r.IP)
	}
	c.netpolSt.mu.Unlock()
	return err
}

// writeReservation writes r to disk (atomically).
func (c *Client) writeReservation(r addrReservation) error {
	if c.writeReservationHook != nil {
		if err := c.writeReservationHook(r); err != nil {
			return err
		}
	}
	if err := os.MkdirAll(c.reservationDir(), 0o700); err != nil {
		return err
	}
	data, err := json.Marshal(r)
	if err != nil {
		return err
	}
	tmp := c.reservationPath(r.IP) + ".tmp"
	if err := os.WriteFile(tmp, data, 0o600); err != nil {
		return err
	}
	return os.Rename(tmp, c.reservationPath(r.IP))
}

// loadReservations marks every reserved address used (at server start).
func (c *Client) loadReservations() {
	for _, r := range c.reservations() {
		c.usedIPs[r.IP] = reservedOwner(r.Name)
	}
}

// reservations reads every reservation; an unreadable one is logged and
// skipped (its address is not reserved: its file is kept for the operator).
func (c *Client) reservations() []addrReservation {
	entries, err := os.ReadDir(c.reservationDir())
	if err != nil {
		if !errors.Is(err, os.ErrNotExist) {
			log.Printf("ERROR: gate: cannot read the address reservations in %s: %v", c.reservationDir(), err)
		}
		return nil
	}
	var out []addrReservation
	for _, e := range entries {
		if e.IsDir() || !strings.HasSuffix(e.Name(), ".json") {
			continue
		}
		data, err := os.ReadFile(filepath.Join(c.reservationDir(), e.Name()))
		if err != nil {
			log.Printf("ERROR: gate: address reservation %s: %v", e.Name(), err)
			continue
		}
		var r addrReservation
		if err := json.Unmarshal(data, &r); err != nil || r.IP == "" {
			log.Printf("ERROR: gate: address reservation %s cannot be read (%v)", e.Name(), err)
			continue
		}
		out = append(out, r)
	}
	return out
}

// endReservation removes a reservation's record and then releases its
// address (the allocator's skip goes with the record, never before it).
func (c *Client) endReservation(r addrReservation) bool {
	if err := os.Remove(c.reservationPath(r.IP)); err != nil && !errors.Is(err, os.ErrNotExist) {
		log.Printf("Warning: gate: remove the reservation of %s: %v; the address stays reserved, retrying", r.IP, err)
		return false
	}
	c.netpolSt.mu.Lock()
	delete(c.netpolSt.unsaved, r.IP)
	c.netpolSt.mu.Unlock()
	c.mu.Lock()
	if c.usedIPs[r.IP] == reservedOwner(r.Name) {
		delete(c.usedIPs, r.IP)
	}
	c.mu.Unlock()
	return true
}

// currentReservations are the reservations on disk, each replaced by its
// in-memory copy when that one is not written yet (unsaved), and the
// in-memory ones with no file. unsaved marks those not on disk as they are.
func (c *Client) currentReservations() (out []addrReservation, unsaved map[string]bool) {
	byIP := map[string]addrReservation{}
	for _, r := range c.reservations() {
		byIP[r.IP] = r
	}
	unsaved = map[string]bool{}
	c.netpolSt.mu.Lock()
	for ip, r := range c.netpolSt.unsaved {
		byIP[ip] = r
		unsaved[ip] = true
	}
	c.netpolSt.mu.Unlock()
	for _, r := range byIP {
		out = append(out, r)
	}
	slices.SortFunc(out, func(a, b addrReservation) int { return strings.Compare(a.IP, b.IP) })
	return out, unsaved
}

// reserveForGate keeps a gated shed's address, TAP and fence entry while
// the gate may still hold its policy: a failed create's rollback whose gate
// removal was neither acknowledged nor followed by a verified stop. The
// retry loop retries the removal (retryReservations).
func (c *Client) reserveForGate(meta *Metadata, cause error) {
	r := addrReservation{Name: meta.Name, CreatedAt: meta.CreatedAt, IP: meta.IPAddress, TAP: meta.TAPDevice, Profile: meta.NetworkProfile, Pending: true}
	if meta.CID != 0 {
		r.MAC = generateMACAddress(meta.CID)
	}
	if idx, err := c.tapIndex(meta.TAPDevice); err == nil {
		r.TAPIndex = idx
	} else {
		log.Printf("Warning: gate: read TAP %s's index: %v; the retry will not delete it", meta.TAPDevice, err)
	}
	if err := c.saveReservation(r); err != nil {
		log.Printf("ERROR: gate: record the reservation of %s: %v; kept in memory and written again on every retry", r.IP, err)
	}
	log.Printf("ERROR: gate: gated shed %s's create failed and the gate did not acknowledge forgetting it (%v); its address %s, TAP %s and fence entry are kept, and the removal is retried", meta.Name, cause, meta.IPAddress, meta.TAPDevice)
}

// retryReservations writes each reservation not on disk yet, retries each
// pending one's gate removal and, once the gate acknowledged it (recorded
// first), releases its fence entry, its TAP (still the one the create
// made) and its address. It never waits on a shed's lock: one held by a
// lifecycle change is skipped until the next tick.
func (c *Client) retryReservations(ctx context.Context) {
	if c.cfg == nil || !c.netpolSt.reserveMu.TryLock() {
		return
	}
	defer c.netpolSt.reserveMu.Unlock()
	list, unsaved := c.currentReservations()
	for _, r := range list {
		if unsaved[r.IP] {
			if err := c.saveReservation(r); err != nil {
				log.Printf("ERROR: gate: record the reservation of %s: %v; retrying", r.IP, err)
				continue
			}
		}
		unlock, ok := c.shedLocks.TryAcquire(r.Name)
		if !ok {
			continue
		}
		c.retryReservation(ctx, r)
		unlock()
	}
}

// retryReservation is one reservation's retry, under its name's lock.
func (c *Client) retryReservation(ctx context.Context, r addrReservation) {
	if r.Pending {
		meta := &Metadata{Name: r.Name, CreatedAt: r.CreatedAt, IPAddress: r.IP, TAPDevice: r.TAP, NetworkProfile: r.Profile}
		if err := c.gateRemove(ctx, meta); err != nil {
			return
		}
		// The acknowledgement is recorded before anything is released: a
		// crash or a failed write never replays a removal whose TAP may
		// be another's by then.
		r.Pending = false
		if err := c.saveReservation(r); err != nil {
			log.Printf("ERROR: gate: record that the gate forgot %s: %v; its TAP and address are released once it is written", r.IP, err)
			return
		}
		log.Printf("Gate: the gate forgot the failed create of %s; releasing its address %s", r.Name, r.IP)
	}
	c.dropReservedEntry(ctx, r)
	switch same, gone := c.reservedTAPIs(r); {
	case gone:
	case same:
		if err := c.deleteTAP(r.TAP); err != nil {
			log.Printf("Warning: gate: delete TAP %s of the failed create of %s: %v; retrying", r.TAP, r.Name, err)
			return
		}
	default:
		log.Printf("Warning: gate: TAP %s is no longer the one the failed create of %s made (or its index cannot be read); it is left as it is", r.TAP, r.Name)
	}
	c.endReservation(r)
}

// dropReservedEntry removes a reserved shed's fence entry, unless the name
// is another shed's by now (a create of the same name since), whose entry
// it then is. The caller holds the name's lock.
func (c *Client) dropReservedEntry(ctx context.Context, r addrReservation) {
	if c.netpol == nil {
		return
	}
	if meta, err := LoadMetadata(c.cfg.InstanceDir, r.Name); err == nil && !meta.CreatedAt.Equal(r.CreatedAt) {
		return
	}
	for _, s := range c.netpol.Guarded() {
		if s.Name == r.Name && s.IP == r.IP {
			c.removeNetworkPolicy(ctx, r.Name)
			return
		}
	}
}

// reservedSheds are the pending reservations' fence entries for a rebuild
// (fenced as none: the VM of a failed create is gone, and the gate may
// still hold its policy), each whose name no readable record holds and
// whose TAP is not another's by now. lower sets each such TAP down.
func (c *Client) reservedSheds(records map[string]tapOwner, lower bool) []netpolicy.Shed {
	list, _ := c.currentReservations()
	taps := map[string]bool{}
	for _, o := range records {
		taps[o.tap] = true
	}
	var out []netpolicy.Shed
	for _, r := range list {
		if _, ok := records[r.Name]; ok || taps[r.TAP] || r.TAP == "" {
			continue
		}
		same, gone := c.reservedTAPIs(r)
		if !same && !gone {
			continue
		}
		if same && lower {
			if err := c.linkState(r.TAP, false); err != nil {
				log.Printf("ERROR: gate: set TAP %s of the failed create of %s down: %v", r.TAP, r.Name, err)
			}
		}
		if r.MAC == "" {
			continue
		}
		out = append(out, netpolicy.Shed{Name: r.Name, TAP: r.TAP, MAC: r.MAC, IP: r.IP, Profile: netpolicy.None})
	}
	return out
}

// retryLoop runs the gate's retry passes (the reservations and the gated
// sheds whose VM exited) on their own timer, apart from the table watch: a
// pass that waits on the gate never delays a repair of the tables.
func (c *Client) retryLoop(ctx context.Context, every time.Duration) {
	t := time.NewTicker(every)
	defer t.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-t.C:
			c.retryGateStale(ctx)
			c.retryReservations(ctx)
		}
	}
}

// gatedRollbackFor is the rollback state of the gated shed name's create
// (nil when none is under way).
func (c *Client) gatedRollbackFor(name string) *gatedRollback {
	c.netpolSt.mu.Lock()
	defer c.netpolSt.mu.Unlock()
	return c.netpolSt.rollbacks[name]
}

// gatedRollback is a gated shed's create rollback: once the gate removal
// may be needed (its Add may have been sent), the fence entry, the TAP and
// the address go only after the gate acknowledged the removal (or was
// verified stopped); otherwise they are kept and reserved.
type gatedRollback struct {
	// sent: the gate removal was registered (the Add may have been sent).
	sent bool
	// kept: the removal failed; nothing of the address is released.
	kept bool
}

// errAddressKept is the rollback step's result for what a kept gated
// address keeps.
var errAddressKept = fmt.Errorf("%w: kept until the gate forgets the shed", config.ErrNetworkEnforcementUnavailableSentinel)
