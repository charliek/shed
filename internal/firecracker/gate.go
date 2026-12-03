//go:build linux

package firecracker

import (
	"context"
	"errors"
	"fmt"
	"log"
	"maps"
	"net/netip"
	"os"
	"path/filepath"
	"strings"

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
	ShedState(addr netip.Addr, sh *config.Shed) (state, reason string)
	Hold(ctx context.Context) (release func(), err error)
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
		OnOpen:       c.gateAcknowledged,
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
// fence's rules are not held, its tables were applied and verified and are
// in place (the guarded TAPs are not set down), and the gate holds the
// server's state. Never called from inside the Manager's EachGuarded.
func (c *Client) gatedRaiseAllowed() bool {
	if c.netpol.Held() != "" || !c.netpol.Verified() || !c.gateOpen() {
		return false
	}
	c.netpolSt.mu.Lock()
	defer c.netpolSt.mu.Unlock()
	return !c.netpolSt.tapsDown && !c.netpolSt.gatedAwaitAck
}

// gateAcknowledged is the gate's OnOpen: it has acknowledged a state. A
// lowering that waited for an acknowledgement (lowerGatedTAPs) is over, and
// the gated TAPs come up where the fence allows it (setGatedTAPs).
func (c *Client) gateAcknowledged() {
	c.netpolSt.mu.Lock()
	c.netpolSt.gatedAwaitAck = false
	c.netpolSt.mu.Unlock()
	c.setGatedTAPs(true)
}

// lowerGatedTAPs sets the TAP of every gated shed among sheds down before
// the fence is installed or reconciled (server start, and the end of a
// hold): a TAP that survived is up, and the fence about to be applied
// redirects to the gate's ports, which until the gate acknowledges a state
// may be held by something else (the ports changed, the gate failed to
// bind). No gated TAP comes up again until the gate has acknowledged a
// state since (gatedAwaitAck) and the fence verifies.
//
// The lowering is a prerequisite of that apply: an error names the TAPs
// that could not be set down (failed), and the caller then applies no rule
// set that adds or changes their redirect. It keeps the previous
// protection (the rules held, the tables as they are) and lowers them
// again on the next watch tick before going on.
func (c *Client) lowerGatedTAPs(sheds []netpolicy.Shed, why string) (failed map[string]bool, err error) {
	if c.netpol == nil {
		return nil, nil
	}
	var taps []netpolicy.Shed
	for _, s := range sheds {
		if s.Profile == netpolicy.Gated && s.TAP != "" {
			taps = append(taps, s)
		}
	}
	if len(taps) == 0 {
		return nil, nil
	}
	c.netpolSt.gatedMu.Lock()
	defer c.netpolSt.gatedMu.Unlock()
	c.netpolSt.mu.Lock()
	c.netpolSt.gatedAwaitAck = true
	c.netpolSt.gatedUp = false
	c.netpolSt.gatedPending = nil
	c.netpolSt.mu.Unlock()
	failed = map[string]bool{}
	var msgs []string
	for _, s := range taps {
		var notFound netlink.LinkNotFoundError
		if err := c.linkState(s.TAP, false); err != nil && !errors.As(err, &notFound) {
			failed[s.TAP] = true
			msgs = append(msgs, fmt.Sprintf("%s (gated shed %s): %v", s.TAP, s.Name, err))
		}
	}
	c.setGatedPending(failed)
	if len(failed) > 0 {
		return failed, fmt.Errorf("the TAP(s) of gated shed(s) could not be set down as %s: %s", why, strings.Join(msgs, "; "))
	}
	log.Printf("Gate: %d gated shed(s) set down as %s, until the fence verifies and the gate acknowledges their state", len(taps), why)
	return nil, nil
}

// closeUnlowered is sheds with each gated shed whose TAP could not be set
// down (failed) fenced as none: a held start that finds neither table
// applies the readable sheds' rules, and it then redirects no TAP that may
// still be up (a none shed reaches nothing).
func closeUnlowered(sheds []netpolicy.Shed, failed map[string]bool) []netpolicy.Shed {
	if len(failed) == 0 {
		return sheds
	}
	out := make([]netpolicy.Shed, len(sheds))
	copy(out, sheds)
	for i := range out {
		if out[i].Profile == netpolicy.Gated && failed[out[i].TAP] {
			out[i].Profile = netpolicy.None
		}
	}
	return out
}

// setGatedTAPs sets every gated shed's TAP down, or up (the gate's
// callbacks). Up only when gatedRaiseAllowed: a gated shed is closed
// whenever the fence or the gate does not hold; a raise that is not allowed
// yet is left to the watch (retryGatedTAPs). A starting shed's TAP is
// raised by its start alone. A TAP whose change fails is kept pending and
// retried by the watch.
func (c *Client) setGatedTAPs(up bool) {
	if c.netpol == nil {
		return
	}
	c.netpolSt.gatedMu.Lock()
	defer c.netpolSt.gatedMu.Unlock()
	c.netpolSt.mu.Lock()
	c.netpolSt.gatedUp = up
	c.netpolSt.gatedPending = nil
	starting := maps.Clone(c.netpolSt.gatedStarting)
	c.netpolSt.mu.Unlock()
	allowed := !up || c.gatedRaiseAllowed()
	pending := map[string]bool{}
	c.netpol.EachGuarded(func(s netpolicy.Shed) {
		if s.Profile != netpolicy.Gated || (up && starting[s.TAP]) {
			return
		}
		if !allowed {
			// The watch raises it once the fence and the gate allow it.
			pending[s.TAP] = true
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

// addGatedPending leaves a gated TAP to the watch's retry, when the gate
// asks for the gated TAPs up (otherwise the gate's callback raises it).
func (c *Client) addGatedPending(tap string) {
	c.netpolSt.mu.Lock()
	defer c.netpolSt.mu.Unlock()
	if !c.netpolSt.gatedUp {
		return
	}
	if c.netpolSt.gatedPending == nil {
		c.netpolSt.gatedPending = map[string]bool{}
	}
	c.netpolSt.gatedPending[tap] = true
}

// retryGatedTAPs retries the gated TAPs whose last change failed or was not
// allowed yet (one run per watch tick). A raise is retried only while
// gatedRaiseAllowed, checked again now; a TAP no gated shed has any more,
// or that a start now holds, is dropped.
func (c *Client) retryGatedTAPs() {
	if c.netpol == nil {
		return
	}
	c.netpolSt.gatedMu.Lock()
	defer c.netpolSt.gatedMu.Unlock()
	c.netpolSt.mu.Lock()
	up := c.netpolSt.gatedUp
	pending := c.netpolSt.gatedPending
	starting := maps.Clone(c.netpolSt.gatedStarting)
	c.netpolSt.mu.Unlock()
	if len(pending) == 0 {
		return
	}
	if up && !c.gatedRaiseAllowed() {
		return
	}
	left := map[string]bool{}
	c.netpol.EachGuarded(func(s netpolicy.Shed) {
		if s.Profile != netpolicy.Gated || !pending[s.TAP] || (up && starting[s.TAP]) {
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

// closeStartingGatedTAP begins a gated shed's create or start: its TAP is
// held by the start (gatedStarting) and set down, so it comes up only when
// the start raises it (raiseStartingGatedTAP). A TAP that cannot be set
// down refuses the start (503). The caller ends the hold if the start
// fails before the raise (endGatedStart).
func (c *Client) closeStartingGatedTAP(meta *Metadata) error {
	c.netpolSt.gatedMu.Lock()
	defer c.netpolSt.gatedMu.Unlock()
	c.netpolSt.mu.Lock()
	if c.netpolSt.gatedStarting == nil {
		c.netpolSt.gatedStarting = map[string]bool{}
	}
	c.netpolSt.gatedStarting[meta.TAPDevice] = true
	delete(c.netpolSt.gatedPending, meta.TAPDevice)
	c.netpolSt.mu.Unlock()
	var notFound netlink.LinkNotFoundError
	if err := c.linkState(meta.TAPDevice, false); err != nil && !errors.As(err, &notFound) {
		c.endGatedStart(meta.TAPDevice)
		return fmt.Errorf("%w: gated shed %s: cannot set its TAP %s down before it starts: %v", config.ErrNetworkEnforcementUnavailableSentinel, meta.Name, meta.TAPDevice, err)
	}
	return nil
}

// endGatedStart ends a start's hold of a gated TAP (its TAP stays as it
// is: down, unless the start raised it).
func (c *Client) endGatedStart(tap string) {
	c.netpolSt.mu.Lock()
	defer c.netpolSt.mu.Unlock()
	delete(c.netpolSt.gatedStarting, tap)
}

// raiseStartingGatedTAP ends a gated shed's start: called once the fence's
// rules hold it and the gate has acknowledged its state, it sets the TAP up
// if the fence and the gate still allow it (gatedRaiseAllowed: the tables
// verified, nothing held, the gate open). Otherwise the TAP stays down and
// the watch (or the gate's callback, or the fence's recovery) raises it
// once they do; a failed raise is retried by the watch.
func (c *Client) raiseStartingGatedTAP(meta *Metadata) {
	c.netpolSt.gatedMu.Lock()
	defer c.netpolSt.gatedMu.Unlock()
	c.endGatedStart(meta.TAPDevice)
	if !c.gatedRaiseAllowed() {
		log.Printf("Gate: gated shed %s's TAP %s stays down until the fence's tables are verified and the gate holds the server's state", meta.Name, meta.TAPDevice)
		c.addGatedPending(meta.TAPDevice)
		return
	}
	if err := c.linkState(meta.TAPDevice, true); err != nil {
		log.Printf("Warning: gate: set %s (gated shed %s) up: %v; retrying", meta.TAPDevice, meta.Name, err)
		c.addGatedPending(meta.TAPDevice)
	}
}

// startGatedShed is a gated shed's create, from its VM's start: its policy
// at the gate, acknowledged, then its TAP raised (the TAP was created down
// and held, AllocateNetwork, and the fence's entry put in place there).
// Other modes do nothing.
func (c *Client) startGatedShed(ctx context.Context, meta *Metadata, cleanup *backend.Cleanup) error {
	if !isGated(meta.NetworkProfile) {
		return nil
	}
	if c.netpol == nil {
		return fmt.Errorf("%w: gated shed %s: no network policy on this server", config.ErrNetworkEnforcementUnavailableSentinel, meta.Name)
	}
	if err := c.gateAdd(ctx, meta); err != nil {
		return err
	}
	c.registerGateCleanup(cleanup, meta)
	c.raiseStartingGatedTAP(meta)
	return nil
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
	if err := c.gate.Add(ctx, addr, metadataToShed(meta)); err != nil {
		return err
	}
	if _, err := os.Stat(brNetfilterModule); err == nil {
		log.Printf("Warning: gated shed %s starts on a host with br_netfilter loaded, where the fence is not verified (bridged frames also pass the IP hooks)", meta.Name)
	}
	return nil
}

// brNetfilterModule exists while br_netfilter is loaded.
const brNetfilterModule = "/sys/module/br_netfilter"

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

// GateShedState is the gate's state for a running gated shed (the network
// route's "gate"; backend.GateReporter). A shed that is not gated or not
// running, or that the gate does not hold as this incarnation, has no
// state (ok false).
func (c *Client) GateShedState(sh *config.Shed) (state, reason string, ok bool) {
	if sh == nil || !isGated(sh.NetworkProfile) || sh.Status != config.StatusRunning {
		return "", "", false
	}
	if c.gate == nil {
		return config.GateStateDown, "the gate cannot run on this server (see the server log)", true
	}
	addr, err := netip.ParseAddr(sh.IPAddress)
	if err != nil || !addr.Is4() {
		return config.GateStateDown, "the shed has no IPv4 address", true
	}
	// "" is a shed the gate does not hold, or an address another shed now
	// has: no state is reported (never another shed's).
	state, reason = c.gate.ShedState(addr, sh)
	if state == "" {
		return "", "", false
	}
	return state, reason, true
}

// PrecheckNetwork is what a guarded shed's create needs of the server
// before any of it is made (backend.NetworkPrechecker), checked as the
// create itself checks it later: the network policy's rules not held (a
// guarded shed's entry is refused while they are), and for a gated shed the
// network policy and the gate, running and holding the server's state (the
// gate is started here when none runs; release lets it stop again when the
// create added no gated shed). Open sheds are not checked.
func (c *Client) PrecheckNetwork(ctx context.Context, mode string) (release func(), err error) {
	p, err := netpolicy.Parse(mode)
	if err != nil || !p.Guarded() {
		return func() {}, nil
	}
	if c.netpol != nil {
		if why := c.netpol.Held(); why != "" {
			return nil, fmt.Errorf("%w: the network rules are held: %s; no guarded shed is created until every shed can be read", config.ErrNetworkEnforcementUnavailableSentinel, why)
		}
	}
	if p != netpolicy.Gated {
		return func() {}, nil
	}
	if c.netpol == nil {
		return nil, fmt.Errorf("%w: no network policy on this server", config.ErrNetworkEnforcementUnavailableSentinel)
	}
	if c.gate == nil {
		return nil, fmt.Errorf("%w: the gate cannot run on this server (see the server log)", config.ErrNetworkEnforcementUnavailableSentinel)
	}
	return c.gate.Hold(ctx)
}

var _ backend.NetworkPrechecker = (*Client)(nil)

// GateAuditPath is the gate's audit log (backend.GateReporter).
func (c *Client) GateAuditPath() string { return gatePaths(c.cfg).Audit }

var _ backend.GateReporter = (*Client)(nil)
