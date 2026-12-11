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
	"os/user"
	"path/filepath"
	"strconv"
	"strings"
	"time"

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
	// Repush pushes the running gated sheds' state again from a new
	// snapshot of the catalog (plan 047 §3.3.8), and reports the
	// generation it holds (Config.Applied).
	Repush(ctx context.Context)
	// SetExtraArgs gives the gate other resolvers: a running gate started
	// with others is replaced.
	SetExtraArgs(args []string)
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

// gateEgress is what the fence holds the gate's own traffic to (plan 043
// R13): the gate user's uid and the resolvers the gate is given, both read
// once at server start. uid 0: the gate user could not be resolved, and no
// gate runs until the server restarts (its traffic would not be held).
type gateEgress struct {
	uid       uint32
	upstreams []netip.AddrPort
	// why is the reason no gate may run, or "".
	why string
}

// gateEgressLookupUser and gateEgressResolvConf are resolveGateEgress's
// sources; tests replace them.
var (
	gateEgressLookupUser = func(name string) (uint32, error) {
		u, err := user.Lookup(name)
		if err != nil {
			return 0, err
		}
		uid, err := strconv.ParseUint(u.Uid, 10, 32)
		if err != nil {
			return 0, fmt.Errorf("user %s: uid %q", name, u.Uid)
		}
		return uint32(uid), nil
	}
	gateEgressResolvConf = ""
)

// resolveGateEgress reads the gate user's uid and the host's resolvers.
func resolveGateEgress(serverCfg *config.ServerConfig) gateEgress {
	name := serverCfg.GateUser()
	uid, err := gateEgressLookupUser(name)
	switch {
	case err != nil:
		return gateEgress{why: fmt.Sprintf("the gate user %q could not be resolved at server start (%v); create it (shed-server setup) and restart the server", name, err)}
	case uid == 0:
		return gateEgress{why: fmt.Sprintf("the gate user %q is root", name)}
	}
	ups, err := readGateUpstreams(gateEgressResolvConf)
	if err != nil {
		// The gate then resolves nothing: it is given no resolver, and the
		// fence lets its traffic reach none in the blocked ranges.
		log.Printf("Warning: gate: %v; gated sheds' DNS will fail until the host has a resolver", err)
	}
	return gateEgress{uid: uid, upstreams: ups}
}

// readGateUpstreams reads the host's resolvers (path "" is
// /etc/resolv.conf) as addresses and ports.
func readGateUpstreams(path string) ([]netip.AddrPort, error) {
	ups, err := gate.ResolvConfUpstreams(path)
	if err != nil {
		return nil, err
	}
	var out []netip.AddrPort
	for _, u := range ups {
		ap, err := netip.ParseAddrPort(u)
		if err != nil {
			log.Printf("Warning: gate: resolver %q is not an address and port; not given to the gate", u)
			continue
		}
		out = append(out, netip.AddrPortFrom(ap.Addr().Unmap(), ap.Port()))
	}
	return out, nil
}

// followResolvers keeps the gate's resolvers the host's (plan 043): when
// the resolv.conf names others than the fence lets the gate reach, the
// fence is rendered again with them (not while the rules are held: the end
// of the hold renders them), and once that apply succeeds the gate is
// started again with them (SetExtraArgs; the gated sheds are closed until
// it holds the state again). The fence goes first, so the new gate never
// asks a resolver the fence refuses. A read that fails keeps the current
// ones.
func (c *Client) followResolvers(ctx context.Context) {
	if c.netpol == nil || c.gate == nil || c.resolvConf == "" {
		return
	}
	ups, err := readGateUpstreams(c.resolvConf)
	if err != nil {
		return
	}
	if c.netpol.SetGateUpstreams(ups) {
		log.Printf("Gate: the host's resolvers are now %v; the fence and the gate follow", ups)
		c.netpolSt.mu.Lock()
		c.netpolSt.resolversPending = true
		c.netpolSt.mu.Unlock()
	}
	c.netpolSt.mu.Lock()
	pending := c.netpolSt.resolversPending
	c.netpolSt.mu.Unlock()
	if !pending || c.netpol.Held() != "" {
		return
	}
	if err := c.netpol.Reapply(ctx); err != nil {
		log.Printf("ERROR: network policy: render the gate's new resolvers into tables %s: %v; retried on the next check", c.netpol.TableName(), err)
		return
	}
	c.gate.SetExtraArgs(gateEgress{upstreams: c.netpol.GateUpstreams()}.args())
	c.netpolSt.mu.Lock()
	c.netpolSt.resolversPending = false
	c.netpolSt.mu.Unlock()
}

// mayStart refuses a gate whose uid is not the one the fence holds.
func (e gateEgress) mayStart(uid uint32) error {
	if e.why != "" {
		return errors.New(e.why)
	}
	if uid != e.uid {
		return fmt.Errorf("its user is now uid %d, and the fence holds uid %d's traffic; restart the server", uid, e.uid)
	}
	return nil
}

// args are the gate's --upstream flags: the resolvers the fence allows it.
// With none, an unreachable one: the gate never reads resolv.conf itself
// (its resolvers would not be the fence's).
func (e gateEgress) args() []string {
	if len(e.upstreams) == 0 {
		return []string{"--upstream", "0.0.0.0:53"}
	}
	var out []string
	for _, u := range e.upstreams {
		out = append(out, "--upstream", u.String())
	}
	return out
}

// newGate builds the server's gate supervisor; nil (gated sheds then fail
// to start with 503) when it cannot be configured.
func newGate(c *Client, gateway string, egress gateEgress) gateRunner {
	if egress.why != "" {
		log.Printf("Warning: gate: %s; gated sheds cannot run", egress.why)
	}
	ip, err := netip.ParseAddr(gateway)
	if err != nil {
		log.Printf("Warning: gate: the bridge gateway %q is not an address (%v); gated sheds cannot run", gateway, err)
		return nil
	}
	gp := c.serverCfg.GatePorts()
	paths := gatePaths(c.cfg)
	s, err := supervisor.New(supervisor.Config{
		ServerName: c.serverCfg.Name,
		Rules:      c.rules,
		Binary:     gateBinary(),
		User:       c.serverCfg.GateUser(),
		ListenIP:   ip,
		Ports:      gate.Ports{HTTP: gp.HTTP, TLS: gp.TLS, TCP: gp.TCP, DNS: gp.DNS},
		SocketPath: paths.Socket,
		RecordPath: paths.Record,
		AuditPath:  paths.Audit,
		LogPath:    paths.Log,
		ExtraArgs:  egress.args(),
		// The fence holds the gate's traffic for the uid read at start: a
		// gate under another uid would not be held, so none is started.
		MayStart: egress.mayStart,
		OnClosed: func(string) { c.setGatedTAPs(false) },
		OnOpen:   c.gateAcknowledged,
		Logf:     log.Printf,
		// Each shed's gate credentials, values and CA (plan 045 P2, P3),
		// what the gate still holds while the values are unknown, and the
		// values it took.
		Attach:   c.gcred.Attach,
		OnHeld:   c.gcred.Held,
		OnPushed: c.gcred.Pushed,
		// The generation of the rules each acknowledged state was built
		// from (plan 047 B5).
		Applied: c.reportRules,
		Env:     gateTestEnv(c.serverCfg),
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
	// The removal is registered before the Add is sent: an Add that fails
	// after sending may have reached the gate.
	c.registerGateCleanup(cleanup, meta)
	if err := c.gateAdd(ctx, meta, true); err != nil {
		return err
	}
	c.raiseStartingGatedTAP(meta)
	return nil
}

// gateAdd puts a starting gated shed's policy at the gate, and waits for
// the gate's acknowledgement (the gate is started for the first one). Other
// modes do nothing. Before it, the shed's boot starts for its gate
// credentials (plan 045): values dropped, the owner checked, and the CA
// made or renewed when its policy terminates, so this push carries it. A
// create fails on a CA that cannot be made; a start warns (and its
// credentials report ca_not_installed). A start first records whether it
// asks for the values (StartMark, before its boot is published): one by a
// script key or a service client that cannot record that it asks for none
// fails.
func (c *Client) gateAdd(ctx context.Context, meta *Metadata, create bool) error {
	if !isGated(meta.NetworkProfile) {
		return nil
	}
	if !create {
		if err := c.gcred.StartMark(ctx, metadataToShed(meta)); err != nil {
			return err
		}
	}
	if err := c.gcred.Prepare(metadataToShed(meta), create); err != nil {
		if create {
			return err
		}
		log.Printf("Warning: start %s: %v", meta.Name, err)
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
	if !isGated(meta.NetworkProfile) {
		return nil
	}
	// The shed leaves its gate: its gate credentials' values go with it
	// (plan 045 G10), and its next boot asks for them again.
	c.gcred.Drop(incOf(meta))
	if c.gate == nil {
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

// queueGateStale records a gated shed whose VMM exited on its own: the
// gate is to forget it (retryGateStale).
func (c *Client) queueGateStale(name string, created time.Time) {
	c.netpolSt.mu.Lock()
	defer c.netpolSt.mu.Unlock()
	if c.netpolSt.gateStale == nil {
		c.netpolSt.gateStale = map[string]time.Time{}
	}
	c.netpolSt.gateStale[name] = created
}

// retryGateStale takes each gated shed whose VMM exited on its own from the
// gate's state (forgetGateStale). A removal that fails, or a shed whose
// lock is held, is kept and retried on the next tick of the retry loop.
func (c *Client) retryGateStale(ctx context.Context) {
	if !c.netpolSt.gateStaleMu.TryLock() {
		return
	}
	defer c.netpolSt.gateStaleMu.Unlock()
	c.netpolSt.mu.Lock()
	pending := maps.Clone(c.netpolSt.gateStale)
	c.netpolSt.mu.Unlock()
	for name, created := range pending {
		// The lifecycle lock for reading, as a lifecycle change holds it,
		// one shed at a time: a held rules' recovery pushes the gate a
		// scan that may have read the shed running, and a removal made
		// before that push would be undone with its entry dropped
		// (retryGateStaleOnce). Never waited for: a recovery that asks for
		// it waits for this one removal only, and the pass ends, the rest
		// left for the next tick.
		if !c.netpolSt.lifecycleMu.TryRLock() {
			return
		}
		// The shed's lock: this releases nothing (the address stays the
		// stopped shed's). Never waited for: one held by a lifecycle
		// change is retried on the next tick.
		if unlock, ok := c.shedLocks.TryAcquire(name); ok {
			c.forgetGateStale(ctx, name, created)
			unlock()
		}
		c.netpolSt.lifecycleMu.RUnlock()
	}
}

// retryGateStaleOnce is the first try of a gated shed's removal from the
// gate once recordStaleStopped found its VMM gone, which it does under the
// shed's lock (its own try of it, or the caller's): this waits for that
// lock, in its own goroutine, so the removal does not fall to the next
// tick. Whatever ran under the lock meanwhile (a start, a delete, a
// recreate) is read under it by forgetGateStale.
//
// It takes the lifecycle lock for reading first, in the order a lifecycle
// change does (acquireCreateLock): a held rules' recovery holds it for
// writing from its check of the scan to the gate's push, and that push can
// carry the shed as running from a scan taken before its VMM was found
// gone. The removal therefore comes after any such push, never before it
// (where the push would put the stopped shed back with nothing queued to
// take it out). It waits holding nothing, so it cannot close a cycle:
// every other wait for a shed's lock holds the lifecycle lock for reading
// too, and the recovery takes no shed's lock.
func (c *Client) retryGateStaleOnce(ctx context.Context, name string, created time.Time) {
	c.netpolSt.lifecycleMu.RLock()
	defer c.netpolSt.lifecycleMu.RUnlock()
	unlock := c.shedLocks.Acquire(name)
	defer unlock()
	c.forgetGateStale(ctx, name, created)
}

// forgetGateStale takes the gated shed name's incarnation created from the
// gate's state, if it is still queued (gateStale) and its record is still
// that incarnation, stopped: a shed started again since is the gate's
// again (its start added it), and one deleted since was removed by the
// delete. It drops the queued entry unless the removal failed (kept for
// the retry loop). The caller holds name's lock.
func (c *Client) forgetGateStale(ctx context.Context, name string, created time.Time) {
	c.netpolSt.mu.Lock()
	queued, ok := c.netpolSt.gateStale[name]
	c.netpolSt.mu.Unlock()
	if !ok || !queued.Equal(created) {
		return
	}
	meta, err := LoadMetadata(c.cfg.InstanceDir, name)
	switch {
	case err != nil && !errors.Is(err, ErrInstanceNotFound):
		return
	case err == nil && meta.CreatedAt.Equal(created) && meta.Status == config.StatusStopped && isGated(meta.NetworkProfile):
		if err := c.gateRemove(ctx, meta); err != nil {
			log.Printf("Warning: gate: gated shed %s's VM exited, but the gate has not forgotten it: %v; retrying", name, err)
			return
		}
		log.Printf("Gate: gated shed %s's VM exited; the gate forgot it", name)
	}
	c.netpolSt.mu.Lock()
	if c.netpolSt.gateStale[name].Equal(created) {
		delete(c.netpolSt.gateStale, name)
	}
	c.netpolSt.mu.Unlock()
}

// registerGateCleanup takes a starting gated shed's policy from the gate
// again when its start unwinds.
//
// In a create, the fence entry, TAP and address are released by the steps
// after it only when the gate acknowledged forgetting the shed (or was
// verified stopped): otherwise they are kept and reserved, and the watch
// retries the removal (reserveForGate).
func (c *Client) registerGateCleanup(cleanup *backend.Cleanup, meta *Metadata) {
	if c.gate == nil || !isGated(meta.NetworkProfile) {
		return
	}
	rb := c.gatedRollbackFor(meta.Name)
	if rb != nil {
		rb.sent = true
	}
	cleanup.Register("remove the shed from the gate", func() error {
		err := c.gateRemove(context.Background(), meta)
		if err != nil && rb != nil {
			rb.kept = true
			c.reserveForGate(meta, err)
		}
		return err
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

// GateAuditPath is the gate's audit log (backend.GateReporter): one gate
// carries every gated shed, so the shed does not choose the file.
func (c *Client) GateAuditPath(*config.Shed) string { return gatePaths(c.cfg).Audit }

var _ backend.GateReporter = (*Client)(nil)

// FenceShedState is the fence's state for a running shed that is not open
// (backend.FenceReporter), for this shed alone: closed while its own TAP is
// held down (the rules held and its entry not vouched for, the tables not
// verified, a gated shed waiting for the gate) or the server cannot hold its
// table name; open otherwise, a global hold included when its TAP stays up
// (its entry verified in the kept tables). The reason is a code
// (config.FenceReason*): details stay in the server's log. The gate's own
// state is GateShedState.
func (c *Client) FenceShedState(sh *config.Shed) (state, reason string, ok bool) {
	if sh == nil || sh.Status != config.StatusRunning || c.netpol == nil {
		return "", "", false
	}
	p, _ := storedProfile(sh.NetworkProfile)
	if !p.Guarded() {
		return "", "", false
	}
	closed := func(code string) (string, string, bool) { return config.FenceStateClosed, code, true }
	if c.netpol.Unclaimed() != "" {
		return closed(config.FenceReasonTablesClaimed)
	}
	tap := ""
	if meta, err := LoadMetadata(c.cfg.InstanceDir, sh.Name); err == nil && meta.CreatedAt.Equal(sh.CreatedAt) {
		tap = meta.TAPDevice
	}
	held := c.netpol.Held() != ""
	verified := c.netpol.Verified()
	c.netpolSt.mu.Lock()
	tapsDown := c.netpolSt.tapsDown
	lowered := tap != "" && (c.netpolSt.lowered[tap] || c.netpolSt.quarantine[tap])
	starting := tap != "" && c.netpolSt.gatedStarting[tap]
	pending := tap != "" && c.netpolSt.gatedPending[tap]
	awaitAck, gatedUp := c.netpolSt.gatedAwaitAck, c.netpolSt.gatedUp
	c.netpolSt.mu.Unlock()
	switch {
	case held && (lowered || tapsDown || tap == ""):
		// Its entry is not vouched for by the kept tables (or its TAP is
		// not known): it is down while held.
		return closed(config.FenceReasonRulesHeld)
	case !held && (!verified || tapsDown):
		return closed(config.FenceReasonFenceUnverified)
	case lowered:
		return closed(config.FenceReasonRulesHeld)
	}
	if p == netpolicy.Gated && (starting || awaitAck || !gatedUp || !c.gateOpen() || pending) {
		return closed(config.FenceReasonTAPDown)
	}
	return config.FenceStateOpen, "", true
}

var _ backend.FenceReporter = (*Client)(nil)
