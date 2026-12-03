//go:build linux

package firecracker

import (
	"context"
	"errors"
	"fmt"
	"log"
	"net/netip"
	"os"
	"path/filepath"

	"github.com/charliek/shed/internal/backend"
	"github.com/charliek/shed/internal/config"
	"github.com/charliek/shed/internal/gate"
	"github.com/charliek/shed/internal/gate/supervisor"
	"github.com/charliek/shed/internal/netpolicy"
	"github.com/vishvananda/netlink"
)

// gateRunner is the gate supervisor (internal/gate/supervisor) as the
// client drives it: the running gated sheds' state is pushed to the gate on
// every start, stop and delete of one (plan 043 §3.5). Tests replace it.
type gateRunner interface {
	Adopt(ctx context.Context) error
	Replace(ctx context.Context, sheds map[netip.Addr]*config.Shed) error
	Add(ctx context.Context, addr netip.Addr, sh *config.Shed) error
	Remove(ctx context.Context, addr netip.Addr) error
	Open() bool
	ShedState(addr netip.Addr) (state, reason string)
	Close()
}

// GatePaths are where a server's gate lives. The control socket is in this
// server's runtime directory (its socket_dir), in a directory given to the
// gate's user; the record, the gate's own log and its audit directory are in
// this server's state directory (the instance directory's parent). Two
// servers on one host never share either (plan 043 R16).
type GatePaths struct {
	Socket string
	Record string
	Audit  string
	Log    string
}

// gatePaths derives the gate's paths from the Firecracker config.
func gatePaths(cfg *config.FirecrackerConfig) GatePaths {
	state := filepath.Dir(cfg.InstanceDir)
	return GatePaths{
		Socket: filepath.Join(cfg.SocketDir, "gate", "control.sock"),
		Record: filepath.Join(state, "gate.json"),
		Audit:  filepath.Join(state, "gate", "audit.jsonl"),
		Log:    filepath.Join(state, "gate.log"),
	}
}

// GatePathsFor is gatePaths for a server config (the CLI's teardown).
func GatePathsFor(serverCfg *config.ServerConfig) GatePaths {
	cfg := serverCfg.Firecracker
	if cfg == nil {
		cfg = config.DefaultFirecrackerConfig()
	}
	return gatePaths(cfg)
}

// gateBinary is the shed-gate program: beside the running shed-server.
func gateBinary() string {
	exe, err := os.Executable()
	if err != nil {
		return filepath.Join("/usr/local/bin", supervisor.GateBinaryName)
	}
	if resolved, err := filepath.EvalSymlinks(exe); err == nil {
		exe = resolved
	}
	return filepath.Join(filepath.Dir(exe), supervisor.GateBinaryName)
}

// newGate builds the server's gate supervisor; nil (gated sheds then fail
// to start with 503) when it cannot be configured.
func newGate(c *Client, gateway string) gateRunner {
	ip, err := netip.ParseAddr(gateway)
	if err != nil {
		log.Printf("Warning: gate: the bridge gateway %q is not an address (%v); gated sheds cannot run", gateway, err)
		return nil
	}
	gp := c.serverCfg.GatePorts()
	paths := gatePaths(c.cfg)
	s, err := supervisor.New(supervisor.Config{
		ServerName:   c.serverCfg.Name,
		ServerConfig: c.serverCfg,
		Binary:       gateBinary(),
		User:         c.serverCfg.GateUser(),
		ListenIP:     ip,
		Ports:        gate.Ports{HTTP: gp.HTTP, TLS: gp.TLS, TCP: gp.TCP, DNS: gp.DNS},
		SocketPath:   paths.Socket,
		RecordPath:   paths.Record,
		AuditPath:    paths.Audit,
		LogPath:      paths.Log,
		OnClosed:     func(string) { c.setGatedTAPs(false) },
		OnOpen:       func() { c.setGatedTAPs(true) },
		Logf:         log.Printf,
	})
	if err != nil {
		log.Printf("Warning: gate: %v; gated sheds cannot run", err)
		return nil
	}
	return s
}

// gateOpen reports whether the gate holds this server's current state.
func (c *Client) gateOpen() bool { return c.gate != nil && c.gate.Open() }

// isGated reports whether a stored mode is gated.
func isGated(profile string) bool {
	p, err := netpolicy.Parse(profile)
	return err == nil && p == netpolicy.Gated
}

// gateAddr is a shed's source address at the gate.
func gateAddr(meta *Metadata) (netip.Addr, bool) {
	a, err := netip.ParseAddr(meta.IPAddress)
	if err != nil || !a.Is4() {
		return netip.Addr{}, false
	}
	return a, true
}

// gatedRaiseAllowed reports whether a gated shed's TAP may come up: the
// fence's rules are not held, its tables are in place (the guarded TAPs are
// not set down), and the gate holds the server's state.
func (c *Client) gatedRaiseAllowed() bool {
	if c.netpol.Held() != "" || !c.gateOpen() {
		return false
	}
	c.netpolSt.mu.Lock()
	defer c.netpolSt.mu.Unlock()
	return !c.netpolSt.tapsDown
}

// setGatedTAPs sets every gated shed's TAP down, or up (the gate's
// callbacks). Up only when gatedRaiseAllowed: a gated shed is closed
// whenever the fence or the gate does not hold. A TAP whose change fails is
// kept pending and retried by the watch (retryGatedTAPs).
func (c *Client) setGatedTAPs(up bool) {
	if c.netpol == nil {
		return
	}
	c.netpolSt.gatedMu.Lock()
	defer c.netpolSt.gatedMu.Unlock()
	c.netpolSt.mu.Lock()
	c.netpolSt.gatedUp = up
	c.netpolSt.gatedPending = nil
	c.netpolSt.mu.Unlock()
	if up && !c.gatedRaiseAllowed() {
		// The fence raises them once it allows it (setGuardedTAPs).
		return
	}
	pending := map[string]bool{}
	c.netpol.EachGuarded(func(s netpolicy.Shed) {
		if s.Profile != netpolicy.Gated {
			return
		}
		var notFound netlink.LinkNotFoundError
		if err := c.linkState(s.TAP, up); err != nil && !errors.As(err, &notFound) {
			log.Printf("Warning: gate: set %s (gated shed %s) up=%v: %v; retrying", s.TAP, s.Name, up, err)
			pending[s.TAP] = true
		}
	})
	c.setGatedPending(pending)
}

// setGatedPending records the gated TAPs still to change.
func (c *Client) setGatedPending(pending map[string]bool) {
	c.netpolSt.mu.Lock()
	defer c.netpolSt.mu.Unlock()
	if len(pending) == 0 {
		c.netpolSt.gatedPending = nil
		return
	}
	c.netpolSt.gatedPending = pending
}

// retryGatedTAPs retries the gated TAPs whose last change failed (one run
// per watch tick). A raise is retried only while gatedRaiseAllowed, checked
// again now; a TAP no gated shed has any more is dropped.
func (c *Client) retryGatedTAPs() {
	if c.netpol == nil {
		return
	}
	c.netpolSt.gatedMu.Lock()
	defer c.netpolSt.gatedMu.Unlock()
	c.netpolSt.mu.Lock()
	up := c.netpolSt.gatedUp
	pending := c.netpolSt.gatedPending
	c.netpolSt.mu.Unlock()
	if len(pending) == 0 {
		return
	}
	if up && !c.gatedRaiseAllowed() {
		return
	}
	left := map[string]bool{}
	c.netpol.EachGuarded(func(s netpolicy.Shed) {
		if s.Profile != netpolicy.Gated || !pending[s.TAP] {
			return
		}
		var notFound netlink.LinkNotFoundError
		if err := c.linkState(s.TAP, up); err != nil && !errors.As(err, &notFound) {
			log.Printf("Warning: gate: set %s (gated shed %s) up=%v: %v; retrying", s.TAP, s.Name, up, err)
			left[s.TAP] = true
		}
	})
	c.setGatedPending(left)
}

// raiseStartingGatedTAP sets a starting gated shed's TAP up once the gate
// has acknowledged it, if the fence and the gate still allow it (otherwise
// the gate's or the fence's recovery raises it). A failed raise is retried
// by the watch.
func (c *Client) raiseStartingGatedTAP(meta *Metadata) {
	c.netpolSt.gatedMu.Lock()
	defer c.netpolSt.gatedMu.Unlock()
	if !c.gatedRaiseAllowed() {
		return
	}
	if err := c.linkState(meta.TAPDevice, true); err != nil {
		log.Printf("Warning: gate: set %s (gated shed %s) up: %v; retrying", meta.TAPDevice, meta.Name, err)
		c.netpolSt.mu.Lock()
		if c.netpolSt.gatedUp {
			if c.netpolSt.gatedPending == nil {
				c.netpolSt.gatedPending = map[string]bool{}
			}
			c.netpolSt.gatedPending[meta.TAPDevice] = true
		}
		c.netpolSt.mu.Unlock()
	}
}

// gateAdd puts a starting gated shed's policy at the gate, and waits for
// the gate's acknowledgement (the gate is started for the first one). Other
// modes do nothing.
func (c *Client) gateAdd(ctx context.Context, meta *Metadata) error {
	if !isGated(meta.NetworkProfile) {
		return nil
	}
	addr, ok := gateAddr(meta)
	if !ok {
		return fmt.Errorf("%w: gated shed %s has no IPv4 address", config.ErrNetworkEnforcementUnavailableSentinel, meta.Name)
	}
	if c.gate == nil {
		return fmt.Errorf("%w: the gate cannot run on this server (see the server log)", config.ErrNetworkEnforcementUnavailableSentinel)
	}
	return c.gate.Add(ctx, addr, metadataToShed(meta))
}

// gateRemove takes a gated shed's policy from the gate. It returns nil only
// once the gate has acknowledged a state without it or is verifiably
// stopped: the shed's address may then be released (R15). Other modes do
// nothing.
func (c *Client) gateRemove(ctx context.Context, meta *Metadata) error {
	if c.gate == nil || !isGated(meta.NetworkProfile) {
		return nil
	}
	addr, ok := gateAddr(meta)
	if !ok {
		return nil
	}
	if err := c.gate.Remove(ctx, addr); err != nil {
		return fmt.Errorf("gated shed %s: %w", meta.Name, err)
	}
	return nil
}

// registerGateCleanup takes a starting gated shed's policy from the gate
// again when its start unwinds.
func (c *Client) registerGateCleanup(cleanup *backend.Cleanup, meta *Metadata) {
	if c.gate == nil || !isGated(meta.NetworkProfile) {
		return
	}
	cleanup.Register("remove the shed from the gate", func() error {
		return c.gateRemove(context.Background(), meta)
	})
}

// gateRunningSheds are the running gated sheds among records, by address.
func gateRunningSheds(records map[string]tapOwner) map[netip.Addr]*config.Shed {
	out := map[netip.Addr]*config.Shed{}
	for _, r := range records {
		if r.gate != nil && r.gateAddr.IsValid() {
			out[r.gateAddr] = r.gate
		}
	}
	return out
}

// startGate adopts this server's running gate, if any (R16), and pushes the
// running gated sheds' state; a server with none starts no gate and stops a
// gate it adopted. A failure leaves the gated sheds closed (the supervisor
// sets their TAPs down) and the gate is retried in the background.
func (c *Client) startGate(ctx context.Context, records map[string]tapOwner) {
	if c.gate == nil {
		return
	}
	if err := c.gate.Adopt(ctx); err != nil {
		log.Printf("ERROR: gate: %v", err)
	}
	c.pushGateState(ctx, records)
}

// pushGateState pushes the running gated sheds of records.
func (c *Client) pushGateState(ctx context.Context, records map[string]tapOwner) {
	if c.gate == nil {
		return
	}
	sheds := gateRunningSheds(records)
	if err := c.gate.Replace(ctx, sheds); err != nil {
		log.Printf("ERROR: gate: the state of %d running gated shed(s) is not at the gate: %v; they are closed until it is", len(sheds), err)
		return
	}
	if len(sheds) > 0 {
		log.Printf("Gate: holding the state of %d running gated shed(s)", len(sheds))
	}
}
