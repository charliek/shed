//go:build linux

package firecracker

import (
	"context"
	"errors"
	"fmt"
	"log"
	"maps"
	"net"
	"net/netip"
	"slices"
	"sort"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/charliek/shed/internal/backend"
	"github.com/charliek/shed/internal/config"
	"github.com/charliek/shed/internal/gate/gatetest"
	"github.com/charliek/shed/internal/netpolicy"
	"github.com/charliek/shed/internal/stallwatch"
	"github.com/vishvananda/netlink"
)

// networkPolicyCheckInterval is how often the table watch runs while the
// server's tables are needed and no shed is none or gated. Something that flushes the ruleset (an `nft flush ruleset`, a
// firewall reload) leaves guarded sheds unguarded until the next check
// reapplies them.
var networkPolicyCheckInterval = 30 * time.Second

// networkPolicyFastInterval is how often the table watch runs while a closed
// shed exists or the rules are held: a missing or changed table is repaired,
// or the guarded TAPs set down, within a few seconds.
var networkPolicyFastInterval = time.Second

// netpolState is the Client's network-policy bookkeeping besides the
// Manager's own desired state.
type netpolState struct {
	mu sync.Mutex
	// tapsDown records that the guarded sheds' TAPs were set down because
	// the tables could not be installed; the next successful check sets
	// them up again.
	tapsDown bool
	// scan is the scan of a held rebuild (the metadata and the VM
	// processes) running in the background (nil when none is): it can
	// stall on the instance filesystem or on /proc, so the watch waits for
	// it only briefly, keeps checking the held tables meanwhile, and starts
	// no second one.
	scan chan heldScan
	// beforeScan, when set, runs at the start of each background metadata
	// scan (tests stall it).
	beforeScan func()
	// lowered are the TAPs set down while held, orphans' included (or
	// tried: quarantine holds those whose link change failed, retried on
	// every held tick until the link is down or gone). When the hold ends,
	// those of open sheds move to openRecover.
	lowered, quarantine map[string]bool
	// openRecover are open sheds' TAPs set down while held, to be set up
	// again; each is retried on every tick until it is up, gone, or no
	// longer that shed's.
	openRecover map[string]tapOwner
	// orphans are this server's VM processes that no readable record
	// explains (orphanVMs), by pid. They are kept here, apart from the
	// tables, until each process has exited or its record reads again: while
	// one runs, its TAP is set down on every held tick and the rules stay
	// held, whatever happens to the tables meanwhile.
	orphans map[int]vmProc
	// orphanLog is what the last held tick logged about the orphans,
	// procErrLog the last failure to read the VM processes, and endHoldErr
	// the last failure of a held rebuild (each logged again only when it
	// changes).
	orphanLog, procErrLog, endHoldErr string
	// checkErr is the last error of a check that found open sheds'
	// bindings could not be verified at all (ErrBindingsUnverifiable),
	// logged once until it changes; the revocation runs on every tick.
	checkErr string
	// learnErr is the last failure to keep the bridge from learning MACs
	// from link-local frames that the watch logged ("" after a success), so
	// it is logged once, not on every tick.
	learnErr string
	// onWake, when set, runs each time the watch's timer fires (tests count
	// the wakes); onInterval, when set, runs each time the watch sets its
	// timer to an interval (tests read the choice).
	onWake     func()
	onInterval func(time.Duration)
	// gatedMu orders every change of a gated shed's TAP (the gate's
	// callbacks, their retries, a gated start, the fence raising the
	// guarded TAPs), so a raise never lands after a lowering it raced. It
	// is taken before mu, never after.
	gatedMu sync.Mutex
	// gatedUp is what the gate last asked of the gated sheds' TAPs: up after
	// an acknowledged state, down when the gate stops holding the server's
	// state. gatedPending are the gated TAPs whose change to that failed;
	// the watch retries them on every tick (retryGatedTAPs), raising only
	// while the fence and the gate both allow it.
	gatedUp      bool
	gatedPending map[string]bool
	// gatedStarting are the TAPs of the gated sheds being created or
	// started: set down at the start's beginning, and raised by the start
	// alone (raiseStartingGatedTAP), once the fence's rules with the shed
	// are applied and verified and the gate has acknowledged its state
	// (R15). Nothing else raises them meanwhile: not the gate's callbacks
	// (an earlier state without the shed may be acknowledged first), not
	// the fence's recovery, not the watch's retries.
	gatedStarting map[string]bool
	// gatedAwaitAck is set when the surviving gated sheds' TAPs were set
	// down before the fence was installed or reconciled (server start,
	// entering or leaving the held state; the gate's ports change only at
	// a start): no gated TAP comes up again until the gate has
	// acknowledged a state since (gateAcknowledged), whatever was
	// acknowledged before, and the fence verifies.
	gatedAwaitAck bool
	// gateStale are gated sheds whose VMM exited on its own
	// (recordStaleStopped), by name and created_at: each is still in the
	// gate's state until a removal is acknowledged. Retried on every watch
	// tick; dropped when that incarnation is gone or runs again.
	gateStale map[string]time.Time
	// gateStaleMu lets one retry pass of gateStale (retryGateStale) run at
	// a time.
	gateStaleMu sync.Mutex
	// lifecycleMu is held for reading by every shed lifecycle change
	// (acquireCreateLock: create, start, stop, delete and their rollbacks,
	// address release among them) and for writing by a held rebuild's
	// recovery, from its fence apply until the gate has its push
	// (retryHeldRebuild): no change runs between the two, so the pushed
	// state is never older than the shed records. The recovery asks for it
	// with a blocking writer lock in its own goroutine (recoveryLock): new
	// lifecycle changes then wait (sync.RWMutex blocks new readers behind
	// a waiting writer), so overlapping changes cannot starve it, and the
	// watch never waits behind a long create.
	lifecycleMu sync.RWMutex
	// lockReq is the recovery's request for lifecycleMu (nil: none).
	lockReq *lifecycleLockRequest
	// lifecycleGen counts finished lifecycle changes. A held scan notes it
	// before it reads; a recovery whose scan saw another count discards it.
	lifecycleGen atomic.Uint64
	// reserveMu lets one retry of the address reservations run at a time.
	reserveMu sync.Mutex
	// resolversPending: the host's resolvers changed and the gate has not
	// been given them yet (followResolvers).
	resolversPending bool
	// unsaved are the reservations whose write failed, by address: kept
	// in memory and written again on every retry tick.
	unsaved map[string]addrReservation
	// rollbacks are the gated creates under way, by name (gatedRollback).
	rollbacks map[string]*gatedRollback
}

// tapOwner is a shed's record, as its metadata says: its incarnation, its
// TAP, and whether it is open; and, for a running gated shed, its record and
// address for the gate.
type tapOwner struct {
	name     string
	created  time.Time
	open     bool
	tap      string
	gate     *config.Shed
	gateAddr netip.Addr
}

// heldScan is one scan's result: the metadata (see networkPolicySheds) and
// this server's VM processes (or why they could not be read).
type heldScan struct {
	// gen is lifecycleGen when the scan began.
	gen     uint64
	sheds   []netpolicy.Shed
	records map[string]tapOwner
	problem string
	procs   []vmProc
	procErr error
}

// heldScanWait is how long one watch tick waits for a held rebuild's
// scan before it checks the held tables instead (the scan keeps
// running; a later tick takes its result).
var heldScanWait = 250 * time.Millisecond

// newNetworkPolicy builds the server's network-policy Manager.
func newNetworkPolicy(cfg *config.FirecrackerConfig, serverCfg *config.ServerConfig, gateway string, egress gateEgress) *netpolicy.Manager {
	def, err := netpolicy.Parse(serverCfg.NetworkDefaultProfile())
	if err != nil {
		// Validated at load; fail closed if it somehow is not.
		def = netpolicy.Isolated
	}
	return netpolicy.NewManager(networkPolicyConfig(cfg, serverCfg, gateway, egress), netpolicy.ExecRunner{Bin: "nft"}, def)
}

// NetworkPolicyConfig is the rules' configuration this server renders with
// (its name, bridge, gateway, allowed ranges and gate ports), for shed-server
// doctor: the gate's user and resolvers, which only the gate's own egress
// rules use, are left out.
func NetworkPolicyConfig(serverCfg *config.ServerConfig) (netpolicy.Config, error) {
	if serverCfg == nil || serverCfg.Firecracker == nil {
		return netpolicy.Config{}, errors.New("no firecracker backend is configured")
	}
	nm, err := NewNetworkManager(serverCfg.Firecracker.BridgeName, serverCfg.Firecracker.BridgeCIDR, serverCfg.Firecracker.TAPPrefix)
	if err != nil {
		return netpolicy.Config{}, err
	}
	return networkPolicyConfig(serverCfg.Firecracker, serverCfg, nm.Gateway(), gateEgress{}), nil
}

// networkPolicyConfig is the Manager's configuration.
func networkPolicyConfig(cfg *config.FirecrackerConfig, serverCfg *config.ServerConfig, gateway string, egress gateEgress) netpolicy.Config {
	gp := serverCfg.GatePorts()
	return netpolicy.Config{
		ServerName: serverCfg.Name,
		// Written beside the tables' claim: a server that finds another's
		// identity there while the tables exist touches none of them.
		Owner:      netpolicy.OwnerIdentity(serverCfg.ServerStateDir()),
		Bridge:     cfg.BridgeName,
		Gateway:    gateway,
		AllowCIDRs: serverCfg.NetworkAllowCIDRs(),
		// A gated shed's TCP and DNS are redirected to these.
		Gate: netpolicy.GatePorts{HTTP: uint16(gp.HTTP), TLS: uint16(gp.TLS), TCP: uint16(gp.TCP), DNS: uint16(gp.DNS)},
		// The gate's own traffic, held to the blocked ranges after NAT.
		GateUID:       egress.uid,
		GateUpstreams: egress.upstreams,
		// A gatetest build's fake upstreams (plan 045 C5): none in any
		// other build (gatetest.Upstreams is empty there, and the render
		// leaves the field out).
		GateTestUpstreams: gatetest.Upstreams(serverCfg.GateTest()),
	}
}

// resolveNetworkProfile turns a create request's network (the API always
// writes the effective profile) into a profile; "" (a non-API caller) is the
// server's network.default_profile, never silently open.
func (c *Client) resolveNetworkProfile(requested string) (netpolicy.Profile, error) {
	if requested == "" {
		requested = c.serverCfg.NetworkDefaultProfile()
	}
	p, err := netpolicy.Parse(requested)
	if err != nil {
		return "", fmt.Errorf("%w: %v", config.ErrInvalidShedRequestSentinel, err)
	}
	// The backend's own refusal, for any caller (the API refuses earlier
	// with 422); it answers as FirecrackerBackend.SupportsNetworkProfile.
	if !slices.Contains(config.FirecrackerNetworkModes, string(p)) {
		return "", fmt.Errorf("%w: %q (the firecracker backend enforces %s)", config.ErrNetworkProfileUnsupportedSentinel, p, config.JoinChoices(config.FirecrackerNetworkModes))
	}
	return p, nil
}

// storedNetworkRules are the rule-set names a shed created with profile
// stores: the request's (the API resolved them), sorted and each once, for a
// gated shed; none for any other mode.
func storedNetworkRules(profile netpolicy.Profile, names []string) []string {
	if string(profile) != config.NetworkProfileGated {
		return nil
	}
	return config.NormalizeRuleNames(names)
}

// networkPolicyShed is a shed's entry for the rule set (9P ports are added
// as its servers open; a rebuild takes them from the registered servers).
func networkPolicyShed(meta *Metadata, profile netpolicy.Profile) netpolicy.Shed {
	return netpolicy.Shed{
		Name:    meta.Name,
		TAP:     meta.TAPDevice,
		MAC:     generateMACAddress(meta.CID),
		IP:      meta.IPAddress,
		Profile: profile,
	}
}

// networkPolicySheds reads every shed's metadata and returns every shed's
// entry (running or stopped: a stopped shed keeps its TAP, so it keeps its
// entry; an open shed's is its address binding), and the record of every
// shed whose metadata was read, whatever its mode, by name. problem is "" when every shed was read, and otherwise says why
// the returned sheds are not the whole state (the listing failed, or a
// shed's metadata could not be read; each is logged when logErrors is set).
func (c *Client) networkPolicySheds(logErrors bool) (sheds []netpolicy.Shed, records map[string]tapOwner, problem string) {
	records = map[string]tapOwner{}
	stop := stallwatch.Watch("listing sheds", c.cfg.InstanceDir)
	names, unlisted, err := listInstancesCounting(c.cfg.InstanceDir)
	stop()
	if err != nil {
		if logErrors {
			log.Printf("ERROR: network policy: cannot list sheds to rebuild the rules: %v", err)
		}
		return nil, records, fmt.Sprintf("the sheds could not be listed (%v)", err)
	}
	var unreadable []string
	for _, u := range unlisted {
		// A shed directory whose metadata file cannot even be looked at.
		if logErrors {
			log.Printf("ERROR: network policy: cannot read shed %q's metadata (%v); the network rules are held until it can be read", u.name, u.err)
		}
		unreadable = append(unreadable, u.name)
	}
	for _, name := range names {
		meta, err := LoadMetadata(c.cfg.InstanceDir, name)
		if err != nil {
			// Metadata older than v2 predates network modes (open), and
			// this server refuses to run such a shed at all.
			if !errors.Is(err, ErrInstanceNotFound) && !errors.Is(err, ErrLegacyMetadata) {
				// Its TAP and mode are unknown, so no rule can be rendered
				// for it, and nothing may be rendered without it.
				if logErrors {
					log.Printf("ERROR: network policy: cannot read shed %q's metadata (%v); the network rules are held until it can be read", name, err)
				}
				unreadable = append(unreadable, name)
			}
			continue
		}
		p, invalid := storedProfile(meta.NetworkProfile)
		if invalid && logErrors {
			log.Printf("ERROR: network policy: shed %q has an invalid stored network mode %q; it is fenced as none (its TAP stays, everything it sends is refused) until its record is repaired", name, meta.NetworkProfile)
		}
		owner := tapOwner{name: meta.Name, created: meta.CreatedAt, open: !p.Guarded(), tap: meta.TAPDevice}
		if p == netpolicy.Gated && meta.Status == config.StatusRunning {
			if addr, ok := gateAddr(meta); ok {
				owner.gate, owner.gateAddr = metadataToShed(meta), addr
			}
		}
		records[meta.Name] = owner
		s := networkPolicyShed(meta, p)
		if p.Guarded() {
			// A rebuild replaces the whole state: a running shed keeps the
			// 9P servers registered before it (a hold does not close them),
			// so their ports stay allowed.
			s.P9Ports = c.p9Ports(name)
		}
		sheds = append(sheds, s)
	}
	// A failed gated create whose gate removal is not acknowledged keeps
	// its address and TAP (reserveForGate): fenced as none, and at start
	// (logErrors) its TAP set down, until the gate forgets it.
	sheds = append(sheds, c.reservedSheds(records, logErrors)...)
	if len(unreadable) > 0 {
		return sheds, records, fmt.Sprintf("the metadata of shed(s) %s could not be read", strings.Join(unreadable, ", "))
	}
	return sheds, records, ""
}

// orphanVMs returns the VM processes (this server's, listVMProcs) that no
// readable record explains: there is no record of their shed, or its record
// names another TAP than the one the process holds. Such a VM's shed may be
// guarded (its record was lost or cannot be read), so the rules cannot be
// rebuilt without it; the TAP it holds open is verifiably this server's. A
// TAP with no VM process (a create interrupted before its VM started) is
// not one: the rebuild drops its stale entries.
func orphanVMs(procs []vmProc, records map[string]tapOwner) []vmProc {
	var out []vmProc
	for _, p := range procs {
		if !explained(p, records) {
			out = append(out, p)
		}
	}
	return out
}

// explained reports whether a readable record accounts for p: its shed's,
// with the TAP p holds (a VM holds none until it is given its network).
func explained(p vmProc, records map[string]tapOwner) bool {
	r, ok := records[p.name]
	return ok && (p.tap == "" || r.tap == p.tap)
}

// noteOrphans adds VM processes to the orphans, and returns those that were
// not among them yet.
func (c *Client) noteOrphans(ps []vmProc) []vmProc {
	c.netpolSt.mu.Lock()
	defer c.netpolSt.mu.Unlock()
	if c.netpolSt.orphans == nil {
		c.netpolSt.orphans = map[int]vmProc{}
	}
	var added []vmProc
	for _, p := range ps {
		if cur, ok := c.netpolSt.orphans[p.pid]; ok && cur == p {
			continue
		}
		c.netpolSt.orphans[p.pid] = p
		added = append(added, p)
	}
	return added
}

// orphanList returns the orphans, by pid.
func (c *Client) orphanList() []vmProc {
	c.netpolSt.mu.Lock()
	defer c.netpolSt.mu.Unlock()
	out := make([]vmProc, 0, len(c.netpolSt.orphans))
	for _, p := range c.netpolSt.orphans {
		out = append(out, p)
	}
	slices.SortFunc(out, func(a, b vmProc) int { return a.pid - b.pid })
	return out
}

// dropOrphan forgets an orphan (it exited, or its record reads again).
func (c *Client) dropOrphan(p vmProc) {
	c.netpolSt.mu.Lock()
	defer c.netpolSt.mu.Unlock()
	if cur, ok := c.netpolSt.orphans[p.pid]; ok && cur == p {
		delete(c.netpolSt.orphans, p.pid)
	}
}

// lowerOrphans sets down the TAP of every orphan that still runs (its pid
// still has its start time, so the TAP it holds open is still its own), and
// forgets each one that has exited. It runs at the hold and on every held
// tick, so a TAP set up again by anything else goes down again. An orphan
// whose process cannot be read is kept, and its TAP left as it is (it was
// set down when it was found); the hold stays.
func (c *Client) lowerOrphans() {
	for _, p := range c.orphanList() {
		alive, err := c.procAlive(p)
		switch {
		case err != nil:
			log.Printf("ERROR: network policy: cannot tell whether VM %s still runs: %v; the rules stay held", p, err)
			continue
		case !alive:
			log.Printf("Network policy: VM %s, which no readable record explained, has exited", p)
			c.dropOrphan(p)
			continue
		case p.tap == "":
			continue
		}
		err = c.linkState(p.tap, false)
		var notFound netlink.LinkNotFoundError
		if err != nil && !errors.As(err, &notFound) {
			log.Printf("ERROR: network policy: set %s (VM %s) down: %v; retrying while the rules are held", p.tap, p, err)
		}
		c.netpolSt.mu.Lock()
		if c.netpolSt.lowered == nil {
			c.netpolSt.lowered = map[string]bool{}
		}
		c.netpolSt.lowered[p.tap] = true
		c.netpolSt.mu.Unlock()
	}
}

// joinProblems joins two reasons for a hold ("" stands for none).
func joinProblems(a, b string) string {
	switch {
	case a == "":
		return b
	case b == "":
		return a
	}
	return a + "; " + b
}

// procProblem is the reason for a hold that this server's VM processes give
// ("" when there is none): they could not be read (fail closed: a VM no
// record explains could be among them), or some are orphans (orphanVMs),
// which are added to the orphans and logged.
func (c *Client) procProblem(procs []vmProc, procErr error, records map[string]tapOwner) string {
	if procErr != nil {
		c.netpolSt.mu.Lock()
		repeat := c.netpolSt.procErrLog == procErr.Error()
		c.netpolSt.procErrLog = procErr.Error()
		c.netpolSt.mu.Unlock()
		if !repeat {
			log.Printf("ERROR: network policy: cannot read this server's VM processes (%v); the rules are held (fail closed) until they can be read", procErr)
		}
		return fmt.Sprintf("this server's VM processes could not be read (%v)", procErr)
	}
	c.netpolSt.mu.Lock()
	c.netpolSt.procErrLog = ""
	c.netpolSt.mu.Unlock()
	orphans := orphanVMs(procs, records)
	for _, p := range c.noteOrphans(orphans) {
		log.Printf("ERROR: network policy: VM %s is this server's but no readable record explains it (a metadata file lost or unreadable?): its TAP is set down and the rules are held until it exits or its record reads again", p)
	}
	if len(orphans) == 0 {
		return ""
	}
	var names []string
	for _, p := range orphans {
		names = append(names, p.String())
	}
	return fmt.Sprintf("VM(s) %s of this server have no readable record", strings.Join(names, ", "))
}

// StartNetworkPolicy installs this server's network-policy tables from the
// sheds' metadata, before the listeners start and before the resume walk, and
// starts the table watch, which runs until ctx ends. A server that needs no
// tables (no guarded shed and an open default) deletes stale ones of its own
// when nft is there, and makes no nft call at all when it is not. When the
// tables cannot be installed, every guarded shed's TAP is set down (it is
// cut off rather than left unguarded) and the server keeps serving; a later
// successful check sets them up again. When the tables are installed, every
// guarded shed's TAP is set up: a previous process may have set them down and
// exited before its own check restored them.
//
// When the sheds cannot all be read, or one of this server's VM processes is
// one no readable record explains (its metadata file was lost, say: a
// rebuild from the records would drop its fence), or the VM processes cannot
// be read at all, the rules are held instead (holdNetworkPolicy): nothing is
// rendered from the partial state.
func (c *Client) StartNetworkPolicy(ctx context.Context) {
	if c.netpol == nil {
		return
	}
	c.networkPolicyAtStart(ctx)
	go c.networkPolicyLoop(ctx, networkPolicyFastInterval, networkPolicyCheckInterval)
	go c.retryLoop(ctx, networkPolicyFastInterval)
}

// networkPolicyAtStart is StartNetworkPolicy's work before its watch and
// retry loops start: the claim, the rules (or their hold) and the gate.
func (c *Client) networkPolicyAtStart(ctx context.Context) {
	// This server's table name is its own on this host while it runs: one
	// whose name gives the same table name holds it, and this server then
	// touches no table and refuses guarded modes.
	if err := c.netpol.Claim(c.netpolLockDir); err != nil {
		log.Printf("ERROR: network policy: %v. This server applies, repairs and deletes no nftables table, and creates and starts no isolated, gated or none shed (503), until it is renamed or the other stops and it restarts; its guarded sheds' TAPs are set down", err)
	}
	// No shed may move another's MAC with a link-local frame, which the
	// bridge would learn before any rule sees it.
	if _, err := c.bridgeNoLinkLocalLearn(); err != nil {
		log.Printf("ERROR: network policy: %v; the bridge learns MAC addresses from link-local frames, which a shed could use to take another's traffic, so open sheds are served no host directory or server mount until this is fixed. Run shed-server doctor", err)
	}
	sheds, records, problem := c.networkPolicySheds(true)
	c.warnForeignMACs(sheds)
	procs, procErr := c.vmProcs(startCheckLimit)
	problem = joinProblems(problem, c.procProblem(procs, procErr, records))
	// A gated shed that survived the last process goes down before any
	// rule is applied or kept: the gate's ports may have changed, and
	// what listens on them is not known to be the gate until it
	// acknowledges a state. One that cannot be set down holds the rules
	// (the tables as they are; with neither table there, that shed fenced
	// as none, not redirected) until the watch can lower it.
	failed, lowerErr := c.lowerGatedTAPs(sheds, "the server starts")
	if lowerErr != nil {
		problem = joinProblems(problem, lowerErr.Error())
	}
	if problem != "" {
		c.holdNetworkPolicy(ctx, closeUnlowered(sheds, failed), problem)
		if procErr != nil {
			c.quarantineUnexplained(records)
		}
	} else if err := c.netpol.Rebuild(ctx, sheds); err != nil {
		guarded, open := countModes(sheds)
		defGuarded := netpolicyDefaultGuarded(c.serverCfg)
		if guarded > 0 || defGuarded {
			log.Printf("ERROR: network policy: could not install tables %s for %d guarded shed(s): %v; setting their TAPs down until the rules apply", c.netpol.TableName(), guarded, err)
		}
		c.setGuardedTAPs(false)
		if open > 0 || !defGuarded {
			log.Printf("ERROR: network policy: open sheds' addresses could not be bound in tables %s (%v): host directories and server mounts are not served to an open shed (%d now) until they can be, since without the binding another shed could connect to them as it. Run shed-server doctor", c.netpol.TableName(), err, open)
		}
	} else if c.netpol.Needed() {
		guarded, open := countModes(sheds)
		log.Printf("Network policy: tables bridge/inet %s installed (%d guarded shed(s), %d open shed(s) with their addresses bound, default mode %s)", c.netpol.TableName(), guarded, open, c.serverCfg.NetworkDefaultProfile())
		c.repairOpenForwarding()
		c.raiseIfVerified()
	}
	// The gate: adopt this server's running gate and give it the running
	// gated sheds' state (none: no gate runs).
	c.startGate(ctx, records)
}

// holdNetworkPolicy holds the rules at start: the Manager keeps this
// server's tables as they are when they are present, or applies the readable
// guarded sheds' rules when they are not, and refuses every change that
// would re-render them. The TAP of every orphan VM (one of this server's VM
// processes no readable record explains) is set down: it is held open by
// this server's own VM, and its shed's mode is unknown. A readable guarded
// shed whose rules the kept tables do not all hold is set down too. The
// watch retries the rebuild on every tick.
func (c *Client) holdNetworkPolicy(ctx context.Context, sheds []netpolicy.Shed, problem string) {
	// The orphans' TAPs go down first: their sheds' modes are unknown.
	c.lowerOrphans()
	res, err := c.netpol.Hold(ctx, sheds, problem)
	log.Printf("ERROR: network policy: %s; the rules of tables %s are held: no shed is deleted, no guarded shed is created or started, and no 9P change of one is made, until every shed can be read and every VM of this server is accounted for (retried every %s)", problem, c.netpol.TableName(), networkPolicyFastInterval)
	// A readable guarded shed whose rules the kept tables do not all hold
	// is cut off until a complete rebuild verifies them.
	for _, tap := range res.Unverified {
		log.Printf("ERROR: network policy: the kept tables %s do not hold every rule of the shed on %s as this server renders it; setting it down until the rules can be rebuilt", c.netpol.TableName(), tap)
		c.quarantineTAP(tap)
	}
	switch {
	case err != nil:
		log.Printf("ERROR: network policy: while held: %v; setting the readable guarded sheds' TAPs down", err)
		c.quarantineTAPs(c.netpol.HeldTAPs())
	case res.TablesKept:
		log.Printf("Network policy: the tables %s that were present are kept as they are while the rules are held", c.netpol.TableName())
	case res.Applied:
		guarded, open := countModes(sheds)
		log.Printf("ERROR: network policy: tables bridge/inet %s were absent; applied the %d readable guarded shed(s) and %d open shed(s)' address bindings", c.netpol.TableName(), guarded, open)
		c.setGuardedTAPs(true)
	}
}

// quarantineUnexplained sets down, while held and this server's VM
// processes cannot be read, every TAP the kept tables fenced that no
// readable record explains: it may be a guarded shed whose record cannot be
// read, and with no process table its VM cannot be found either (an orphan
// would otherwise be found that way). It stays down until the hold ends.
func (c *Client) quarantineUnexplained(records map[string]tapOwner) {
	known := map[string]bool{}
	for _, r := range records {
		if r.tap != "" {
			known[r.tap] = true
		}
	}
	for _, tap := range c.netpol.FenceTAPs() {
		if known[tap] {
			continue
		}
		c.netpolSt.mu.Lock()
		already := c.netpolSt.lowered[tap]
		c.netpolSt.mu.Unlock()
		if !already {
			log.Printf("ERROR: network policy: the kept tables %s fence %s, which no readable record explains, and this server's VM processes cannot be read; setting it down until the rules are no longer held", c.netpol.TableName(), tap)
		}
		c.quarantineTAP(tap)
	}
}

// quarantineTAPs sets each TAP down while held (quarantineTAP) and records
// the cut-off.
func (c *Client) quarantineTAPs(taps []string) {
	for _, tap := range taps {
		c.quarantineTAP(tap)
	}
	c.netpolSt.mu.Lock()
	c.netpolSt.tapsDown = true
	c.netpolSt.mu.Unlock()
}

// quarantineTAP sets one TAP down while held. A TAP that does not exist
// counts as down; one whose link change fails stays in quarantine, retried
// on every held tick (retryQuarantine).
func (c *Client) quarantineTAP(tap string) {
	err := c.linkState(tap, false)
	var notFound netlink.LinkNotFoundError
	failed := err != nil && !errors.As(err, &notFound)
	if failed {
		log.Printf("ERROR: network policy: set %s down: %v; retrying while the rules are held", tap, err)
	}
	c.netpolSt.mu.Lock()
	defer c.netpolSt.mu.Unlock()
	if c.netpolSt.lowered == nil {
		c.netpolSt.lowered = map[string]bool{}
	}
	if c.netpolSt.quarantine == nil {
		c.netpolSt.quarantine = map[string]bool{}
	}
	c.netpolSt.lowered[tap] = true
	if failed {
		c.netpolSt.quarantine[tap] = true
	} else {
		delete(c.netpolSt.quarantine, tap)
	}
}

// retryQuarantine retries every TAP whose quarantine failed (and only
// those: a TAP set down already is not touched again).
func (c *Client) retryQuarantine() {
	c.netpolSt.mu.Lock()
	taps := make([]string, 0, len(c.netpolSt.quarantine))
	for tap := range c.netpolSt.quarantine {
		taps = append(taps, tap)
	}
	c.netpolSt.mu.Unlock()
	slices.Sort(taps)
	for _, tap := range taps {
		c.quarantineTAP(tap)
	}
}

// retryOpenRecovery sets up again each open shed's TAP set down while held.
// Before each attempt it reads the shed's metadata: a TAP that is no longer
// that shed's (deleted, recreated, or no longer open) is dropped untouched;
// one whose metadata cannot be read now is kept for the next tick.
func (c *Client) retryOpenRecovery() {
	c.netpolSt.mu.Lock()
	pending := make(map[string]tapOwner, len(c.netpolSt.openRecover))
	for tap, o := range c.netpolSt.openRecover {
		pending[tap] = o
	}
	c.netpolSt.mu.Unlock()
	if len(pending) == 0 {
		return
	}
	done := map[string]bool{}
	for tap, o := range pending {
		meta, err := LoadMetadata(c.cfg.InstanceDir, o.name)
		if err != nil {
			if errors.Is(err, ErrInstanceNotFound) {
				done[tap] = true
			}
			continue
		}
		p, perr := netpolicy.Parse(meta.NetworkProfile)
		if meta.TAPDevice != tap || !meta.CreatedAt.Equal(o.created) || perr != nil || p.Guarded() {
			done[tap] = true
			continue
		}
		err = c.linkState(tap, true)
		var notFound netlink.LinkNotFoundError
		if err != nil && !errors.As(err, &notFound) {
			log.Printf("Warning: network policy: set %s (open shed %s) up: %v; retrying", tap, o.name, err)
			continue
		}
		done[tap] = true
	}
	c.netpolSt.mu.Lock()
	for tap := range done {
		if cur, ok := c.netpolSt.openRecover[tap]; ok && cur == pending[tap] {
			delete(c.netpolSt.openRecover, tap)
		}
	}
	c.netpolSt.mu.Unlock()
}

// heldScanResult starts a scan (the metadata and this server's VM
// processes) in the background unless one is
// running, and waits for its result for at most heldScanWait; ok is false
// when it has not finished (it keeps running, and a later call takes its
// result). Only the watch calls it.
func (c *Client) heldScanResult() (res heldScan, ok bool) {
	c.netpolSt.mu.Lock()
	ch := c.netpolSt.scan
	if ch == nil {
		ch = make(chan heldScan, 1)
		c.netpolSt.scan = ch
		before := c.netpolSt.beforeScan
		go func() {
			if before != nil {
				before()
			}
			gen := c.netpolSt.lifecycleGen.Load()
			sheds, records, problem := c.networkPolicySheds(false)
			procs, procErr := listVMProcs(c.procRootDir(), c.cfg.SocketDir)
			ch <- heldScan{gen: gen, sheds: sheds, records: records, problem: problem, procs: procs, procErr: procErr}
		}()
	}
	c.netpolSt.mu.Unlock()
	t := time.NewTimer(heldScanWait)
	defer t.Stop()
	select {
	case res = <-ch:
		c.netpolSt.mu.Lock()
		c.netpolSt.scan = nil
		c.netpolSt.mu.Unlock()
		return res, true
	case <-t.C:
		return heldScan{}, false
	}
}

// lifecycleLockRequest is a held recovery's request for the lifecycle
// lock for writing: a goroutine waits for it (blocking), and the next watch
// tick takes it. One the tick does not take within lifecycleHandoff is
// given back.
type lifecycleLockRequest struct {
	state int // lockWaiting, lockGranted, lockTaken, lockAbandoned
}

const (
	lockWaiting = iota
	lockGranted
	lockTaken
	lockAbandoned
)

// lifecycleHandoff is how long a granted lifecycle lock waits for the
// watch tick to take it before it is given back.
var lifecycleHandoff = 5 * time.Second

// recoveryLock returns true when the recovery now holds the lifecycle lock
// for writing (the caller unlocks it). Otherwise it has asked for it: a
// goroutine waits for it, and a later tick takes it.
func (c *Client) recoveryLock() bool {
	c.netpolSt.mu.Lock()
	req := c.netpolSt.lockReq
	if req != nil && req.state == lockGranted {
		req.state = lockTaken
		c.netpolSt.lockReq = nil
		c.netpolSt.mu.Unlock()
		return true
	}
	if req != nil {
		c.netpolSt.mu.Unlock()
		return false
	}
	// Taken at once when no change runs.
	if c.netpolSt.lifecycleMu.TryLock() {
		c.netpolSt.mu.Unlock()
		return true
	}
	req = &lifecycleLockRequest{}
	c.netpolSt.lockReq = req
	c.netpolSt.mu.Unlock()
	go func() {
		c.netpolSt.lifecycleMu.Lock()
		c.netpolSt.mu.Lock()
		req.state = lockGranted
		c.netpolSt.mu.Unlock()
		time.Sleep(lifecycleHandoff)
		c.netpolSt.mu.Lock()
		defer c.netpolSt.mu.Unlock()
		if req.state == lockGranted {
			req.state = lockAbandoned
			if c.netpolSt.lockReq == req {
				c.netpolSt.lockReq = nil
			}
			c.netpolSt.lifecycleMu.Unlock()
		}
	}()
	return false
}

// retryHeldRebuild ends a hold when every shed can now be read and every VM
// process of this server is explained by a readable record (no orphan is
// left: each has exited or its record reads again). The complete state is
// then applied and verified within the watch's repair limit
// (Manager.EndHold), and the guarded TAPs are set up once it verifies. When
// the recovery fails or runs out of time the rules stay held and the TAPs
// they protect go down, as after any failed repair; the next tick tries
// again. A TAP set down while held whose shed turns out to be open is set
// up again. It reports whether the hold ended; it does not wait for a scan
// that stalls (heldScanResult).
func (c *Client) retryHeldRebuild(ctx context.Context) bool {
	scan, ok := c.heldScanResult()
	if !ok {
		return false
	}
	return c.recoverFromScan(ctx, scan, false)
}

// recoverFromScan is retryHeldRebuild with a scan; locked: the caller holds
// the lifecycle lock for writing (and the scan was read under it).
func (c *Client) recoverFromScan(ctx context.Context, scan heldScan, locked bool) bool {
	// An orphan whose record reads again is no longer one; one the scan
	// finds for the first time is set down at once.
	for _, p := range c.orphanList() {
		if explained(p, scan.records) {
			log.Printf("Network policy: VM %s is explained by its record again", p)
			c.dropOrphan(p)
		}
	}
	// The orphans it finds are set down by the tick (lowerOrphans).
	c.procProblem(scan.procs, scan.procErr, scan.records)
	if scan.procErr != nil {
		c.quarantineUnexplained(scan.records)
	}
	if scan.problem != "" || scan.procErr != nil {
		return false
	}
	if orphans := c.orphanList(); len(orphans) > 0 {
		var names []string
		for _, p := range orphans {
			names = append(names, p.String())
		}
		msg := strings.Join(names, ", ")
		c.netpolSt.mu.Lock()
		changed := msg != c.netpolSt.orphanLog
		c.netpolSt.orphanLog = msg
		c.netpolSt.mu.Unlock()
		if changed {
			log.Printf("ERROR: network policy: every shed can be read, but VM(s) %s of this server have no readable record; their TAPs stay down and the rules stay held until they exit or their records read again", msg)
		}
		return false
	}
	c.netpolSt.mu.Lock()
	c.netpolSt.orphanLog = ""
	c.netpolSt.mu.Unlock()
	// No lifecycle change runs from here until the gate has the push: one
	// between the apply and the push could release an address (a delete
	// the gate acknowledged) that the push then gives back to the shed
	// that had it. The lock is asked for (recoveryLock) and taken by a
	// later tick once granted. One finished since the scan read the
	// records makes the scan stale: the records are read again under the
	// lock, where nothing changes them.
	if !locked {
		if !c.recoveryLock() {
			return false
		}
		defer c.netpolSt.lifecycleMu.Unlock()
		if gen := c.netpolSt.lifecycleGen.Load(); gen != scan.gen {
			log.Printf("Network policy: a shed changed while the held rules' scan ran; scanning again under the lifecycle lock before the hold ends")
			c.netpolSt.mu.Lock()
			c.netpolSt.scan = nil
			c.netpolSt.mu.Unlock()
			fresh, ok := c.heldScanResult()
			if !ok {
				return false
			}
			return c.recoverFromScan(ctx, fresh, true)
		}
	} else if gen := c.netpolSt.lifecycleGen.Load(); gen != scan.gen {
		return false
	}
	// The gated sheds go down before the rebuild, and come up only once it
	// verifies and the gate acknowledges the complete state. One that
	// cannot be set down keeps the rules held (no redirect is added or
	// changed); the next tick lowers it again before going on.
	if _, err := c.lowerGatedTAPs(scan.sheds, "the rules are no longer held"); err != nil {
		c.netpolSt.mu.Lock()
		repeat := c.netpolSt.endHoldErr == err.Error()
		c.netpolSt.endHoldErr = err.Error()
		c.netpolSt.mu.Unlock()
		if !repeat {
			log.Printf("ERROR: network policy: %v; the rules of tables %s stay held until it is down (retried every tick)", err, c.netpol.TableName())
		}
		return false
	}
	if err := c.netpol.EndHold(ctx, scan.sheds, netpolicy.FastCheckLimit); err != nil {
		c.netpolSt.mu.Lock()
		repeat := c.netpolSt.endHoldErr == err.Error()
		c.netpolSt.endHoldErr = err.Error()
		c.netpolSt.mu.Unlock()
		if !repeat {
			log.Printf("ERROR: network policy: every shed can be read again, but tables %s could not be rebuilt and verified within %s: %v; the rules stay held and their TAPs go down (retried every tick)", c.netpol.TableName(), netpolicy.FastCheckLimit, err)
		}
		c.quarantineTAPs(c.netpol.HeldTAPs())
		return false
	}
	c.netpolSt.mu.Lock()
	c.netpolSt.endHoldErr = ""
	c.netpolSt.mu.Unlock()
	c.repairOpenForwarding()
	// An open shed's TAP set down while held (an orphan's, whose record
	// reads again and is open) is to come back up, whatever the rebuild
	// does; the quarantine of the rest ends with the hold.
	byTAP := map[string]tapOwner{}
	for _, r := range scan.records {
		if r.tap != "" {
			byTAP[r.tap] = r
		}
	}
	c.netpolSt.mu.Lock()
	for tap := range c.netpolSt.lowered {
		if o, ok := byTAP[tap]; ok && o.open {
			if c.netpolSt.openRecover == nil {
				c.netpolSt.openRecover = map[string]tapOwner{}
			}
			c.netpolSt.openRecover[tap] = o
		}
	}
	c.netpolSt.lowered, c.netpolSt.quarantine = nil, nil
	c.netpolSt.mu.Unlock()
	log.Printf("Network policy: every shed can be read again and every VM is accounted for; the rules of tables %s are no longer held", c.netpol.TableName())
	// The gate now gets every running gated shed (a held start gave it the
	// readable ones only).
	c.pushGateState(ctx, scan.records)
	// The guarded TAPs come up only once the rebuilt tables verify.
	if c.netpol.Needed() {
		c.raiseIfVerified()
	} else {
		c.setGuardedTAPs(true)
	}
	return true
}

// raiseIfVerified sets the guarded TAPs up when the applied tables were
// listed and verified, and down otherwise (the watch reapplies, and raises
// them once it can verify the tables). It reports whether it raised them.
func (c *Client) raiseIfVerified() bool {
	if !c.netpol.Verified() {
		log.Printf("ERROR: network policy: tables %s were applied but could not be listed and verified; setting guarded sheds' TAPs down until the watch can", c.netpol.TableName())
		c.setGuardedTAPs(false)
		return false
	}
	c.setGuardedTAPs(true)
	return true
}

// networkPolicyLoop runs the table watch: every fast interval while a closed
// shed exists or the rules are held (Manager.FastWatch), and every slow
// interval otherwise. Its timer runs at the slow interval unless something
// needs the fast one (that, or an open shed's TAP still to be set up again,
// which is retried every fast interval), so a server with no closed shed
// wakes every slow interval only. Every wake of the slow timer runs the
// check; a fast wake runs it while FastWatch holds, and otherwise (it is
// fast only for an open shed's TAP) only once a slow interval has passed
// since the last check. The Manager's Changed signal makes it choose again
// at once, so a closed shed created gets the fast watch from its first
// second.
func (c *Client) networkPolicyLoop(ctx context.Context, fast, slow time.Duration) {
	interval := c.watchInterval(fast, slow)
	t := time.NewTicker(interval)
	defer t.Stop()
	chose := func() {
		if c.netpolSt.onInterval != nil {
			c.netpolSt.onInterval(interval)
		}
	}
	chose()
	last := time.Now()
	reset := func() {
		if next := c.watchInterval(fast, slow); next != interval {
			interval = next
			t.Reset(interval)
			chose()
		}
	}
	for {
		select {
		case <-ctx.Done():
			return
		case <-c.netpol.Changed():
			reset()
		case now := <-t.C:
			if c.netpolSt.onWake != nil {
				c.netpolSt.onWake()
			}
			if interval == slow || c.netpol.FastWatch() || now.Sub(last) >= slow {
				last = now
				c.checkNetworkPolicy(ctx)
			} else {
				c.retryOpenRecovery()
			}
			c.retryGatedTAPs()
			reset()
		}
	}
}

// watchInterval is the table watch's timer: fast while a closed shed exists,
// the rules are held, or an open shed's TAP is still to be set up again;
// slow otherwise.
func (c *Client) watchInterval(fast, slow time.Duration) time.Duration {
	if c.netpol.FastWatch() {
		return fast
	}
	c.netpolSt.mu.Lock()
	recovering := len(c.netpolSt.openRecover) > 0 || len(c.netpolSt.gatedPending) > 0
	c.netpolSt.mu.Unlock()
	if recovering {
		return fast
	}
	return slow
}

// watchLinkLocalLearn is the watch's check that the bridge learns no MAC
// from a link-local frame (the option can be reset by whatever recreates or
// reconfigures the bridge): it sets the option again when it is off, and
// logs that, and logs a failure once (until it changes or succeeds). It
// checks nothing while no shed exists and the default mode is open. An
// error means the option is off and could not be set.
func (c *Client) watchLinkLocalLearn() error {
	if !c.netpol.Needed() {
		return nil
	}
	set, err := c.bridgeNoLinkLocalLearn()
	msg := ""
	if err != nil {
		msg = err.Error()
	}
	c.netpolSt.mu.Lock()
	prev := c.netpolSt.learnErr
	c.netpolSt.learnErr = msg
	c.netpolSt.mu.Unlock()
	switch {
	case err != nil && msg != prev:
		log.Printf("ERROR: network policy: %v; the bridge learns MAC addresses from link-local frames, which a shed could use to take another's traffic: open sheds' host directories and server mounts are closed and refused until it can be set. Run shed-server doctor", err)
	case err == nil && set:
		log.Printf("ERROR: network policy: the bridge was learning MAC addresses from link-local frames (no_linklocal_learn was reset to 0, by whatever recreated or reconfigured it?); set it to 1 again")
	}
	return err
}

// revokeOpenExports fails closed when the watch finds the open sheds'
// address bindings not in force and cannot put them back (the tables went
// or changed and could not be applied again, nft is gone, or the bridge
// learns MACs from link-local frames): lostAt is that loss's number in the
// binding sequence (netpolicy.Manager.LostAt). Every open shed's 9P server
// admitted on a verification numbered before it (its host directories and
// server mounts) is closed, its listener and live connections, and no 9P
// server is made on such an admission again (startP9Server): the shed's
// next start verifies its binding afresh. A guarded shed's servers, and an
// open one admitted on a verification made after the loss (its binding was
// put back and checked again since), are not touched; so a shed deleted and
// created again under the same name keeps what its own admission gave it.
// The servers are taken under the lock a server is registered under, so
// none is registered past a revocation it should have been closed by. Each
// shed whose servers are closed is logged once, with why.
func (c *Client) revokeOpenExports(why string, lostAt uint64) {
	if c.netpol == nil {
		return
	}
	c.mu.Lock()
	if lostAt > c.p9LostAt {
		c.p9LostAt = lostAt
	}
	closing := map[string][]*P9Server{}
	for name, servers := range c.p9Servers {
		var keep []*P9Server
		for _, srv := range servers {
			if srv.openAt != 0 && srv.openAt < c.p9LostAt {
				// Taken: it starts and registers nothing from here,
				// before it is closed below.
				srv.revoke()
				closing[name] = append(closing[name], srv)
			} else {
				keep = append(keep, srv)
			}
		}
		switch {
		case len(closing[name]) == 0:
		case len(keep) == 0:
			delete(c.p9Servers, name)
		default:
			c.p9Servers[name] = keep
		}
	}
	c.mu.Unlock()
	if c.revokeTaken != nil {
		c.revokeTaken()
	}
	names := make([]string, 0, len(closing))
	for name := range closing {
		names = append(names, name)
	}
	sort.Strings(names)
	// One set for every shed: each Close shuts its listener before it waits
	// for its handlers, so no shed's listener waits on another's drain.
	var all []*P9Server
	for _, name := range names {
		log.Printf("ERROR: network policy: open shed %s: its address binding is not in force and could not be put back (%s); closing its %d 9P server(s) (its host directories and server mounts) until its next start verifies the binding", name, why, len(closing[name]))
		all = append(all, closing[name]...)
	}
	closeP9ServerSet(all)
}

// repairOpenForwarding deletes, for the open sheds in the desired state (or
// those named), the host's neighbour entries and the bridge's forwarding
// entries that point another way than the shed's own MAC and TAP
// (netpolicy.RepairForwarding): once the binding is in force again, what a
// guest moved while it was not must not keep sending the shed's traffic
// elsewhere. Each deletion is logged; a failure is logged too (the binding's
// to_open rules drop what such an entry would misdeliver meanwhile).
func (c *Client) repairOpenForwarding(names ...string) {
	if c.netpol == nil {
		return
	}
	sheds := c.netpol.OpenSheds(names...)
	if len(sheds) == 0 {
		return
	}
	repair := c.repairForwarding
	if repair == nil {
		if c.cfg == nil {
			return
		}
		bridge := c.cfg.BridgeName
		repair = func(sheds []netpolicy.Shed) ([]string, error) { return netpolicy.RepairForwarding(bridge, sheds) }
	}
	fixed, err := repair(sheds)
	for _, f := range fixed {
		log.Printf("ERROR: network policy: deleted the %s: it pointed away from the shed's own MAC or TAP (set while its address binding was not in force?)", f)
	}
	if err != nil {
		log.Printf("Warning: network policy: repair of the open sheds' neighbour and forwarding entries: %v", err)
	}
}

// checkNetworkPolicy is one run of the table watch. Held: first check the
// held tables (bounded by FastCheckLimit) and set every held TAP down when
// they changed or went (or cannot be verified), and retry the TAPs whose
// quarantine failed; then retry the rebuild (its scan of the metadata and
// the VM processes runs in the background, one at a time, and is waited for
// only briefly), which raises the guarded TAPs only once the rebuilt tables
// verify; while the hold lasts, set the orphans' TAPs down again
// (lowerOrphans). Every tick also retries the open sheds' TAPs to set up
// again (retryOpenRecovery). Otherwise: while an earlier apply failed (the
// kernel may still hold an older, more permissive rule set even though both
// tables exist), or a table differs from what was last applied (missing,
// flushed, an element removed), log loudly and reapply; when that fails or
// runs out of time, set the guarded TAPs down; once the desired tables are
// in place, set them back up. With a closed shed the check and the reapply
// are each limited to FastCheckLimit.
func (c *Client) checkNetworkPolicy(ctx context.Context) {
	if c.netpol == nil {
		return
	}
	defer c.retryOpenRecovery()
	c.followResolvers(ctx)
	// The bridge option is checked after the tables (and any guarded
	// shed's cut-off): closing open sheds' servers for it can take a while
	// and must not hold up a closed shed's quarantine.
	defer c.checkLinkLocalLearn()
	if c.netpol.Held() != "" {
		if _, err := c.netpol.Check(ctx, netpolicy.FastCheckLimit); err != nil {
			log.Printf("ERROR: network policy: %v; setting every TAP of tables %s down", err, c.netpol.TableName())
			c.quarantineTAPs(c.netpol.HeldTAPs())
			c.revokeOpenExports(err.Error(), c.netpol.LostAt())
		}
		c.retryQuarantine()
		if !c.retryHeldRebuild(ctx) {
			c.lowerOrphans()
		}
		return
	}
	limit := netpolicy.SlowCheckLimit
	if c.netpol.FastWatch() {
		limit = netpolicy.FastCheckLimit
	}
	repaired, err := c.netpol.Check(ctx, limit)
	if repaired != "" {
		log.Printf("ERROR: network policy: %s (flushed or changed by something else?); reapplying tables %s", repaired, c.netpol.TableName())
		if err == nil {
			log.Printf("Network policy: tables %s reapplied", c.netpol.TableName())
			c.repairOpenForwarding()
		}
	}
	if err != nil {
		c.netpolSt.mu.Lock()
		repeat := errors.Is(err, netpolicy.ErrBindingsUnverifiable) && c.netpolSt.checkErr == err.Error()
		c.netpolSt.checkErr = err.Error()
		c.netpolSt.mu.Unlock()
		if !repeat {
			log.Printf("ERROR: network policy: cannot ensure tables %s: %v; setting guarded sheds' TAPs down", c.netpol.TableName(), err)
		}
		c.setGuardedTAPs(false)
		c.revokeOpenExports(err.Error(), c.netpol.LostAt())
		return
	}
	c.netpolSt.mu.Lock()
	c.netpolSt.checkErr = ""
	down := c.netpolSt.tapsDown
	c.netpolSt.mu.Unlock()
	if down {
		log.Printf("Network policy: tables %s are in place again; setting guarded sheds' TAPs up", c.netpol.TableName())
		c.setGuardedTAPs(true)
	}
}

// checkLinkLocalLearn is the watch's check of the bridge's
// no_linklocal_learn (watchLinkLocalLearn): when it is off and cannot be
// set, the open sheds' bindings do not hold, and their 9P servers are
// closed as for any other loss.
func (c *Client) checkLinkLocalLearn() {
	if err := c.watchLinkLocalLearn(); err != nil {
		c.revokeOpenExports(fmt.Sprintf("the bridge learns MAC addresses from link-local frames: %v", err), c.netpol.MarkLost())
	}
}

// setGuardedTAPs sets every guarded shed's TAP up or down. It walks the
// Manager's entries under its lock (EachGuarded), so a shed deleted meanwhile
// cannot have its TAP name reused by another shed before the link change.
// tapsDown stays set after a raise that failed for any TAP (other than one
// that does not exist), so the next check retries it.
func (c *Client) setGuardedTAPs(up bool) {
	c.netpolSt.gatedMu.Lock()
	defer c.netpolSt.gatedMu.Unlock()
	failed := false
	// A gated shed comes up only while the gate holds the server's state
	// and the fence's tables are verified (otherwise the gate's callback or
	// the watch's retry raises it once they are), and a starting one only
	// by its start; never while the rules are held; and after a lowering
	// that waits for the gate's acknowledgement (lowerGatedTAPs), only once
	// it came.
	gatedOK := c.gateOpen() && c.netpol.Verified() && c.netpol.Held() == ""
	c.netpolSt.mu.Lock()
	starting := maps.Clone(c.netpolSt.gatedStarting)
	gatedUp := c.netpolSt.gatedUp
	gatedOK = gatedOK && !c.netpolSt.gatedAwaitAck
	c.netpolSt.mu.Unlock()
	deferred := map[string]bool{}
	c.netpol.EachGuarded(func(s netpolicy.Shed) {
		if up && s.Profile == netpolicy.Gated && (starting[s.TAP] || !gatedOK) {
			if !starting[s.TAP] && gatedUp {
				deferred[s.TAP] = true
			}
			return
		}
		var notFound netlink.LinkNotFoundError
		if err := c.linkState(s.TAP, up); err != nil && !errors.As(err, &notFound) {
			log.Printf("Warning: network policy: set %s (shed %s) up=%v: %v", s.TAP, s.Name, up, err)
			failed = true
		}
	})
	c.netpolSt.mu.Lock()
	c.netpolSt.tapsDown = !up || failed
	for tap := range deferred {
		if c.netpolSt.gatedPending == nil {
			c.netpolSt.gatedPending = map[string]bool{}
		}
		c.netpolSt.gatedPending[tap] = true
	}
	c.netpolSt.mu.Unlock()
}

// linkState sets an interface up or down (netlink; replaced in tests).
func (c *Client) linkState(name string, up bool) error {
	if c.setLinkState != nil {
		return c.setLinkState(name, up)
	}
	link, err := netlink.LinkByName(name)
	if err != nil {
		return err
	}
	if up {
		return netlink.LinkSetUp(link)
	}
	return netlink.LinkSetDown(link)
}

// guardNewShed puts a new shed's entry in place (create, right after its TAP
// exists and before its VM does) and registers its removal on the create's
// cleanup. A guarded shed's failure fails the create. An open shed's entry is
// its address binding: one that cannot be applied is logged, and the create
// goes on without it, its host directories refused (pinExports). Either way
// the bridge is made to learn no MAC from a link-local frame first, and the
// new shed's MAC is looked for on another port of the bridge.
func (c *Client) guardNewShed(ctx context.Context, name string, profile netpolicy.Profile, tap string, cid uint32, ip string, cleanup *backend.Cleanup) error {
	if c.netpol == nil {
		return nil
	}
	c.guardedLinkLocalLearn(name)
	entry := netpolicy.Shed{Name: name, TAP: tap, MAC: generateMACAddress(cid), IP: ip, Profile: profile}
	c.warnForeignMACs([]netpolicy.Shed{entry})
	if !profile.Guarded() {
		cleanup.Register("remove address binding", func() error {
			return c.netpol.Remove(context.Background(), name)
		})
		if err := c.netpol.Upsert(ctx, entry); err != nil {
			log.Printf("Warning: network policy: open shed %s: %s; it is served no host directory or server mount", name, openBindingMissing(c.netpol.TableName(), err))
			return nil
		}
		c.repairOpenForwarding(name)
		return nil
	}
	rb := c.gatedRollbackFor(name)
	cleanup.Register("remove network policy entry", func() error {
		if rb != nil && rb.kept {
			return errAddressKept
		}
		return c.netpol.Remove(context.Background(), name)
	})
	if err := c.netpol.Upsert(ctx, entry); err != nil {
		return fmt.Errorf("network profile %s for %s: %w", profile, name, err)
	}
	return nil
}

// bindOpenForStart puts an open shed's address binding in place before its
// VM starts (and before its host directories are opened, which need it: see
// pinExports), with the bridge learning no MAC from a link-local frame. One
// that cannot be applied is logged and the start goes on, without host
// directories. Guarded sheds (ensureGuardedForStart) and a Client with no
// network policy do nothing.
func (c *Client) bindOpenForStart(ctx context.Context, meta *Metadata) {
	if c.netpol == nil {
		return
	}
	if p, _ := storedProfile(meta.NetworkProfile); p.Guarded() {
		return
	}
	c.guardedLinkLocalLearn(meta.Name)
	entry := networkPolicyShed(meta, netpolicy.Open)
	c.warnForeignMACs([]netpolicy.Shed{entry})
	if err := c.netpol.Upsert(ctx, entry); err != nil {
		log.Printf("Warning: network policy: open shed %s: %s; it is served no host directory or server mount", meta.Name, openBindingMissing(c.netpol.TableName(), err))
		return
	}
	c.repairOpenForwarding(meta.Name)
}

// openHostDirsRefusal is why an open shed is served no host directory and no
// server mount: its address binding is not in force (Manager.
// VerifyOpenBinding), so another shed on the bridge could take its address
// or MAC and connect to its 9P servers as it. nil for a guarded shed (its
// rules are in force, or it does not start), and for a Client with no
// network policy (a test's). at is the verification's number (0 for a
// guarded shed): the shed's 9P servers are made on it, and a loss of the
// bindings the watch finds later closes them (revokeOpenExports). A loss
// found while it was being verified refuses it.
func (c *Client) openHostDirsRefusal(meta *Metadata) (at uint64, refusal error) {
	if c.netpol == nil {
		return 0, nil
	}
	if p, _ := storedProfile(meta.NetworkProfile); p.Guarded() {
		return 0, nil
	}
	// The kernel's tables, not a record of an earlier apply: a table
	// deleted since (between two runs of the watch) is applied again here,
	// or the host directories are refused.
	at, err := c.netpol.VerifyOpenBinding(context.Background(), meta.Name)
	if err != nil {
		return 0, openHostDirsError(meta.Name, err)
	}
	// The binding holds only while the bridge learns no MAC from a
	// link-local frame (which no bridge hook sees).
	if _, err := c.bridgeNoLinkLocalLearn(); err != nil {
		return 0, openHostDirsError(meta.Name, fmt.Errorf("the bridge learns MAC addresses from link-local frames, past the binding: %w", err))
	}
	if c.openVerified != nil {
		c.openVerified(meta.Name)
	}
	// A loss of the bindings found while this one was verified (by the
	// watch, numbered after it) outdates it.
	if lost := c.netpol.LostAt(); lost > at {
		return 0, openHostDirsError(meta.Name, errors.New("the network rules were found not in force while its binding was being verified"))
	}
	// What a guest may have moved while the binding was not in force
	// points the shed's way again.
	c.repairOpenForwarding(meta.Name)
	return at, nil
}

// guardedLinkLocalLearn makes sure the bridge learns no MAC from a link-local
// frame before a guarded shed is created or started (the bridge may have
// been created, or reset, after the server started): a guest could
// otherwise move a guarded shed's MAC to its own port past the fence. A
// failure is logged; the guarded shed's own rules are what they were.
func (c *Client) guardedLinkLocalLearn(name string) {
	if set, err := c.bridgeNoLinkLocalLearn(); err != nil {
		log.Printf("Warning: network policy: shed %s: %v; the bridge learns MAC addresses from link-local frames, which another guest could use to take this shed's traffic. Run shed-server doctor", name, err)
	} else if set {
		log.Printf("Network policy: shed %s: the bridge was learning MAC addresses from link-local frames; no_linklocal_learn set to 1", name)
	}
}

// openHostDirsError is the refusal of an open shed's host directories when
// its address cannot be bound (why).
func openHostDirsError(name string, why error) error {
	return fmt.Errorf("%w: open shed %s is not served host directories (--local-dir, --add-dir) or server mounts: its address could not be bound to its TAP on the bridge (%v), and without that binding another shed could connect to its host directories as it. Install nftables (the nft command) on the server, run shed-server doctor, and try again; or create the shed without host directories",
		config.ErrNetworkEnforcementUnavailableSentinel, name, why)
}

// openBindingMissing is the log's wording for an open shed's binding that
// could not be applied.
func openBindingMissing(table string, err error) string {
	return fmt.Sprintf("its address could not be bound in tables %s (%v)", table, err)
}

// RunningOpenSheds returns the entries (TAP, MAC, address) of the open sheds
// whose records in instanceDir say they are running: the ones the server's
// tables must bind (shed-server doctor). An error means not every running
// open shed is known: the sheds could not be listed, or a record could not
// be read (it may be a running open shed's); the entries read are returned
// with it.
func RunningOpenSheds(instanceDir string) ([]netpolicy.Shed, error) {
	names, unlisted, err := listInstancesCounting(instanceDir)
	if err != nil {
		return nil, err
	}
	var out []netpolicy.Shed
	var unread []string
	for _, u := range unlisted {
		unread = append(unread, u.name)
	}
	for _, name := range names {
		meta, err := LoadMetadata(instanceDir, name)
		if errors.Is(err, ErrInstanceNotFound) || errors.Is(err, ErrLegacyMetadata) {
			continue // deleted meanwhile; a legacy record cannot run
		}
		if err != nil {
			unread = append(unread, name)
			continue
		}
		if meta.Status != config.StatusRunning {
			continue
		}
		if p, _ := storedProfile(meta.NetworkProfile); !p.Guarded() {
			out = append(out, networkPolicyShed(meta, p))
		}
	}
	if len(unread) > 0 {
		sort.Strings(unread)
		return out, fmt.Errorf("%d shed record(s) could not be read (%s)", len(unread), strings.Join(unread, ", "))
	}
	return out, nil
}

// countModes counts sheds' guarded and open entries.
func countModes(sheds []netpolicy.Shed) (guarded, open int) {
	for _, s := range sheds {
		if s.Profile.Guarded() {
			guarded++
		} else {
			open++
		}
	}
	return guarded, open
}

// netpolicyDefaultGuarded reports whether the server's default mode is a
// guarded one.
func netpolicyDefaultGuarded(serverCfg *config.ServerConfig) bool {
	p, err := netpolicy.Parse(serverCfg.NetworkDefaultProfile())
	return err != nil || p.Guarded()
}

// checkOpenBindingRequest refuses, in PreFlight, a create of an open shed
// with host directories (--local-dir, --add-dir) on a server that cannot
// bind open sheds' addresses at all (no nft, another server's table name,
// the rules held): before any image, network or upper work. The binding
// itself is checked again before the VM boots (pinExports).
func (c *Client) checkOpenBindingRequest(req config.CreateShedRequest) error {
	if c.netpol == nil || req.Repo != "" {
		return nil
	}
	p, err := c.resolveNetworkProfile(req.Network)
	if err != nil || p.Guarded() {
		return nil // the profile's own error is AllocateNetwork's
	}
	mounts, _, err := config.ResolveCreateLayout(req)
	if err != nil || len(mounts) == 0 {
		return nil
	}
	if err := c.netpol.BindingsAvailable(); err != nil {
		return openHostDirsError(req.Name, err)
	}
	return nil
}

// ensureGuardedForStart puts a guarded shed's entry in place before its VM
// starts (refusing the start when the rules cannot be applied) and makes sure
// its TAP is up (a failed check may have set it down). Open sheds do nothing.
//
// A gated shed's TAP is set down first and raised last (R15): only once the
// fence's rules with it are applied and verified and the gate has
// acknowledged its state. When the fence is not verified yet, the start goes
// on with the TAP down and the watch raises it once it is.
func (c *Client) ensureGuardedForStart(ctx context.Context, meta *Metadata) (err error) {
	if c.netpol == nil {
		return nil
	}
	p, invalid := storedProfile(meta.NetworkProfile)
	if invalid {
		log.Printf("ERROR: network policy: shed %q has an invalid stored network mode %q; it starts fenced as none (everything it sends is refused) until its record is repaired", meta.Name, meta.NetworkProfile)
	}
	if !p.Guarded() {
		return nil
	}
	c.guardedLinkLocalLearn(meta.Name)
	if p == netpolicy.Gated {
		if err := c.closeStartingGatedTAP(meta); err != nil {
			return fmt.Errorf("start %s: %w", meta.Name, err)
		}
		defer func() {
			if err != nil {
				c.endGatedStart(meta.TAPDevice)
			}
		}()
	}
	if err := c.netpol.Upsert(ctx, networkPolicyShed(meta, p)); err != nil {
		return fmt.Errorf("start %s: %w", meta.Name, err)
	}
	if p == netpolicy.Gated {
		// Its policy is at the gate, acknowledged, before its TAP comes up
		// (the gate starts with the first gated shed).
		if err := c.gateAdd(ctx, meta, false); err != nil {
			return fmt.Errorf("start %s: %w", meta.Name, err)
		}
		c.raiseStartingGatedTAP(meta)
		return nil
	}
	if err := c.linkState(meta.TAPDevice, true); err != nil {
		log.Printf("Warning: network policy: set %s (shed %s) up: %v", meta.TAPDevice, meta.Name, err)
	}
	return nil
}

// p9Ports returns the gateway ports of a shed's registered 9P servers.
func (c *Client) p9Ports(name string) []uint16 {
	c.mu.Lock()
	defer c.mu.Unlock()
	var ports []uint16
	for _, srv := range c.p9Servers[name] {
		_, ps, err := net.SplitHostPort(srv.Addr())
		if err != nil {
			continue
		}
		if p, err := strconv.ParseUint(ps, 10, 16); err == nil {
			ports = append(ports, uint16(p))
		}
	}
	return ports
}

// syncP9Ports puts a guarded shed's current 9P ports in its host_allow entry.
// Open sheds (and a Client with no network policy) do nothing.
func (c *Client) syncP9Ports(name string) error {
	if c.netpol == nil || !c.netpol.IsGuarded(name) {
		return nil
	}
	return c.netpol.SetP9Ports(context.Background(), name, c.p9Ports(name))
}

// storedProfile is the mode a shed's stored network mode stands for. An
// absent one is a shed from before network modes: open. A non-empty one
// this server does not know (a damaged record, or one a newer server
// wrote) is fenced as none, never as a mode that reaches anything: its
// rules (for a gated shed, the gate's) cannot be told from it. invalid
// reports that case, for the log and the network route.
func storedProfile(mode string) (p netpolicy.Profile, invalid bool) {
	p, err := netpolicy.Parse(mode)
	if err != nil {
		return netpolicy.None, true
	}
	return p, false
}

// networkPolicyDeleteRefusal refuses the delete of any shed while the rules
// are held: removing a guarded shed's entry would re-render them from a
// partial state, and an open shed's binding stays in the kept tables, where
// its TAP, MAC and address (freed by the delete and given to a new shed)
// would cut that new shed off until the hold ends.
func (c *Client) networkPolicyDeleteRefusal(meta *Metadata) error {
	if c.netpol == nil {
		return nil
	}
	held := c.netpol.Held()
	if held == "" {
		return nil
	}
	return fmt.Errorf("%w: delete %s: the network rules are held: %s", config.ErrNetworkEnforcementUnavailableSentinel, meta.Name, held)
}

// removeNetworkPolicy drops a deleted shed's entry. A failure is logged and
// does not block the delete: the next successful apply drops the element.
func (c *Client) removeNetworkPolicy(ctx context.Context, name string) {
	if c.netpol == nil {
		return
	}
	if err := c.netpol.Remove(ctx, name); err != nil {
		log.Printf("Warning: network policy: remove %s: %v (the next successful apply drops it)", name, err)
	}
}

// startCheckLimit bounds the start-up scan of this server's VM processes
// (vmProcs): past it, /proc counts as unreadable and the rules are held.
const startCheckLimit = 15 * time.Second
