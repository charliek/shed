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
	"strings"
	"time"

	"github.com/charliek/shed/internal/config"
)

// addressQuarantine is how long a gated shed's address stays reserved
// after the gate acknowledged forgetting it, before another shed may have
// it (plan 043 R15). The gate gives a shed's traffic its identity when it
// reads it (a DNS datagram, an accepted connection), by the address it came
// from: what the old shed sent and was still queued in the gate's sockets
// when it went would otherwise be read under the next holder's policy and
// logged as the next holder's. The VM is stopped before the removal, so
// nothing new arrives; a queued datagram or connection is read within the
// gate's own read and accept loop, well under a second, and the gate drops
// a pending connection it has not accepted after its handshake deadline.
// Ten seconds bounds both with a wide margin.
const addressQuarantine = 10 * time.Second

// addrReservation is a gated shed's address that is not to be given to
// another shed yet: the gate may still hold its policy (Pending: its
// removal was not acknowledged, and the gate could not be verified
// stopped), or the quarantine after an acknowledged removal runs until
// Until. It is written to disk, so a restart keeps it.
type addrReservation struct {
	Name      string    `json:"name"`
	CreatedAt time.Time `json:"created_at"`
	IP        string    `json:"ip"`
	TAP       string    `json:"tap"`
	Profile   string    `json:"network_profile"`
	Pending   bool      `json:"pending"`
	Until     time.Time `json:"until,omitzero"`
}

// now is the clock of the reservations (tests set clock).
func (c *Client) now() time.Time {
	if c.clock != nil {
		return c.clock()
	}
	return time.Now()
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

// saveReservation writes r (atomically) and marks its address used.
func (c *Client) saveReservation(r addrReservation) error {
	c.mu.Lock()
	c.usedIPs[r.IP] = reservedOwner(r.Name)
	c.mu.Unlock()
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

// endReservation releases a reserved address and removes its record.
func (c *Client) endReservation(r addrReservation) {
	if err := os.Remove(c.reservationPath(r.IP)); err != nil && !errors.Is(err, os.ErrNotExist) {
		log.Printf("Warning: gate: remove the reservation of %s: %v; the address stays reserved", r.IP, err)
		return
	}
	c.mu.Lock()
	if c.usedIPs[r.IP] == reservedOwner(r.Name) {
		delete(c.usedIPs, r.IP)
	}
	c.mu.Unlock()
}

// quarantineAddress keeps a gated shed's address reserved for
// addressQuarantine after the gate acknowledged forgetting it.
func (c *Client) quarantineAddress(meta *Metadata) {
	r := addrReservation{Name: meta.Name, CreatedAt: meta.CreatedAt, IP: meta.IPAddress, TAP: meta.TAPDevice, Profile: meta.NetworkProfile, Until: c.now().Add(addressQuarantine)}
	if err := c.saveReservation(r); err != nil {
		// Kept in memory for this process's life at least.
		log.Printf("Warning: gate: record the quarantine of %s: %v; it is kept until this server restarts", r.IP, err)
		return
	}
	time.AfterFunc(addressQuarantine, func() { c.retryReservations(context.Background()) })
}

// reserveForGate keeps a gated shed's address, TAP and fence entry while
// the gate may still hold its policy: a failed create's rollback whose gate
// removal was neither acknowledged nor followed by a verified stop. The
// watch retries the removal (retryReservations).
func (c *Client) reserveForGate(meta *Metadata, cause error) {
	r := addrReservation{Name: meta.Name, CreatedAt: meta.CreatedAt, IP: meta.IPAddress, TAP: meta.TAPDevice, Profile: meta.NetworkProfile, Pending: true}
	if err := c.saveReservation(r); err != nil {
		log.Printf("ERROR: gate: record the reservation of %s: %v; it is kept until this server restarts", r.IP, err)
	}
	log.Printf("ERROR: gate: gated shed %s's create failed and the gate did not acknowledge forgetting it (%v); its address %s, TAP %s and fence entry are kept, and the removal is retried", meta.Name, cause, meta.IPAddress, meta.TAPDevice)
}

// retryReservations retries each pending reservation's gate removal and
// releases each address whose quarantine is over. A pending one whose
// removal is acknowledged now takes its fence entry (when it is still that
// address's), its TAP, and then a quarantine.
func (c *Client) retryReservations(ctx context.Context) {
	if c.cfg == nil || !c.netpolSt.reserveMu.TryLock() {
		return
	}
	defer c.netpolSt.reserveMu.Unlock()
	for _, r := range c.reservations() {
		if !r.Pending {
			if !c.now().Before(r.Until) {
				c.endReservation(r)
			}
			continue
		}
		meta := &Metadata{Name: r.Name, CreatedAt: r.CreatedAt, IPAddress: r.IP, TAPDevice: r.TAP, NetworkProfile: r.Profile}
		if err := c.gateRemove(ctx, meta); err != nil {
			continue
		}
		c.dropReservedEntry(ctx, r)
		if err := c.deleteTAP(r.TAP); err != nil {
			log.Printf("Warning: failed to delete TAP device %s: %v", r.TAP, err)
		}
		r.Pending, r.Until = false, c.now().Add(addressQuarantine)
		if err := c.saveReservation(r); err != nil {
			log.Printf("Warning: gate: record the quarantine of %s: %v", r.IP, err)
		}
		log.Printf("Gate: the gate forgot the failed create of %s; its address %s is released after %s", r.Name, r.IP, addressQuarantine)
	}
}

// dropReservedEntry removes a reserved shed's fence entry, unless the name
// is another shed's by now (a create of the same name since), whose entry
// it then is.
func (c *Client) dropReservedEntry(ctx context.Context, r addrReservation) {
	if c.netpol == nil {
		return
	}
	unlock := c.shedLocks.Acquire(r.Name)
	defer unlock()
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
