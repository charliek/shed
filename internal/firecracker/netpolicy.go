//go:build linux

package firecracker

import (
	"context"
	"errors"
	"fmt"
	"log"
	"net"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/charliek/shed/internal/backend"
	"github.com/charliek/shed/internal/config"
	"github.com/charliek/shed/internal/netpolicy"
	"github.com/charliek/shed/internal/stallwatch"
	"github.com/vishvananda/netlink"
)

// networkPolicyCheckInterval is how often the table watch runs while the
// server's tables are needed and no shed is closed (none, or a stored gated
// one). Something that flushes the ruleset (an `nft flush ruleset`, a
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
	// scan is the metadata scan of a held rebuild running in the
	// background (nil when none is): it can stall on the instance
	// filesystem, so the watch waits for it only briefly, keeps checking
	// the held tables meanwhile, and starts no second one.
	scan chan heldScan
	// beforeScan, when set, runs at the start of each background metadata
	// scan (tests stall it).
	beforeScan func()
	// lowered are the TAPs set down while held (or tried: quarantine holds
	// those whose link change failed, retried on every held tick until the
	// link is down or gone). When the hold ends, those of open sheds move
	// to openRecover.
	lowered, quarantine map[string]bool
	// openRecover are open sheds' TAPs set down while held, to be set up
	// again; each is retried on every tick until it is up, gone, or no
	// longer that shed's.
	openRecover map[string]tapOwner
}

// tapOwner is the shed a TAP belongs to, as its metadata says.
type tapOwner struct {
	name    string
	created time.Time
	open    bool
}

// heldScan is one metadata scan's result (see networkPolicySheds).
type heldScan struct {
	sheds     []netpolicy.Shed
	accounted map[string]tapOwner
	problem   string
}

// heldScanWait is how long one watch tick waits for a held rebuild's
// metadata scan before it checks the held tables instead (the scan keeps
// running; a later tick takes its result).
var heldScanWait = 250 * time.Millisecond

// newNetworkPolicy builds the server's network-policy Manager.
func newNetworkPolicy(cfg *config.FirecrackerConfig, serverCfg *config.ServerConfig, gateway string) *netpolicy.Manager {
	def, err := netpolicy.Parse(serverCfg.NetworkDefaultProfile())
	if err != nil {
		// Validated at load; fail closed if it somehow is not.
		def = netpolicy.Isolated
	}
	return netpolicy.NewManager(netpolicy.Config{
		ServerName: serverCfg.Name,
		Bridge:     cfg.BridgeName,
		Gateway:    gateway,
		AllowCIDRs: serverCfg.NetworkAllowCIDRs(),
	}, netpolicy.ExecRunner{Bin: "nft"}, def)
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

// networkPolicySheds reads every shed's metadata and returns the guarded ones
// (running or stopped: a stopped shed keeps its TAP, so it keeps its entry),
// and the TAP of every shed whose metadata was read, whatever its mode.
// problem is "" when every shed was read, and otherwise says why the
// returned sheds are not the whole state (the listing failed, or a shed's
// metadata could not be read; each is logged when logErrors is set).
func (c *Client) networkPolicySheds(logErrors bool) (sheds []netpolicy.Shed, accounted map[string]tapOwner, problem string) {
	accounted = map[string]tapOwner{}
	stop := stallwatch.Watch("listing sheds", c.cfg.InstanceDir)
	names, unlisted, err := listInstancesCounting(c.cfg.InstanceDir)
	stop()
	if err != nil {
		if logErrors {
			log.Printf("ERROR: network policy: cannot list sheds to rebuild the rules: %v", err)
		}
		return nil, accounted, fmt.Sprintf("the sheds could not be listed (%v)", err)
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
		p, err := netpolicy.Parse(meta.NetworkProfile)
		if err != nil {
			// An unknown stored mode fails closed: guard it.
			if logErrors {
				log.Printf("Warning: network policy: shed %q has unknown network mode %q; treating it as isolated", name, meta.NetworkProfile)
			}
			p = netpolicy.Isolated
		}
		if meta.TAPDevice != "" {
			accounted[meta.TAPDevice] = tapOwner{name: meta.Name, created: meta.CreatedAt, open: !p.Guarded()}
		}
		if p == netpolicy.Gated && logErrors {
			log.Printf("Warning: network policy: shed %q is gated, which this build does not enforce; fencing it as none", name)
		}
		if p.Guarded() {
			s := networkPolicyShed(meta, p)
			// A rebuild replaces the whole state: a running shed keeps the
			// 9P servers registered before it (a hold does not close them),
			// so their ports stay allowed.
			s.P9Ports = c.p9Ports(name)
			sheds = append(sheds, s)
		}
	}
	if len(unreadable) > 0 {
		return sheds, accounted, fmt.Sprintf("the metadata of shed(s) %s could not be read", strings.Join(unreadable, ", "))
	}
	return sheds, accounted, ""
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
// When the sheds cannot all be read, the rules are held instead
// (holdNetworkPolicy): nothing is rendered from the partial state.
func (c *Client) StartNetworkPolicy(ctx context.Context) {
	if c.netpol == nil {
		return
	}
	sheds, accounted, problem := c.networkPolicySheds(true)
	if problem != "" {
		c.holdNetworkPolicy(ctx, sheds, accounted, problem)
	} else if err := c.netpol.Rebuild(ctx, sheds); err != nil {
		log.Printf("ERROR: network policy: could not install tables %s for %d guarded shed(s): %v; setting their TAPs down until the rules apply", c.netpol.TableName(), len(sheds), err)
		c.setGuardedTAPs(false)
	} else if c.netpol.Needed() {
		log.Printf("Network policy: tables bridge/inet %s installed (%d guarded shed(s), default mode %s)", c.netpol.TableName(), len(sheds), c.serverCfg.NetworkDefaultProfile())
		c.raiseIfVerified()
	}
	go c.networkPolicyLoop(ctx, networkPolicyFastInterval, networkPolicyCheckInterval)
}

// holdNetworkPolicy holds the rules at start (the sheds could not all be
// read): the Manager keeps this server's tables as they are when both are
// present, or applies the readable guarded sheds' rules when they are not,
// and refuses every change that would re-render them. Every TAP in the
// kernel's addr4 set that no readable metadata accounts for is set down: the
// set is in this server's own table, so the TAP is this server's, and its
// shed's mode is unknown. The watch retries the rebuild on every tick.
func (c *Client) holdNetworkPolicy(ctx context.Context, sheds []netpolicy.Shed, accounted map[string]tapOwner, problem string) {
	res, err := c.netpol.Hold(ctx, sheds, problem)
	log.Printf("ERROR: network policy: %s; the rules of tables %s are held: no guarded shed is created, started or deleted, and no 9P change of one is made, until every shed can be read (retried every %s)", problem, c.netpol.TableName(), networkPolicyFastInterval)
	for _, tap := range res.KernelTAPs {
		if _, ok := accounted[tap]; ok {
			continue
		}
		log.Printf("ERROR: network policy: %s is in table bridge %s but no readable shed has it; setting it down", tap, c.netpol.TableName())
		c.quarantineTAP(tap)
	}
	// A readable guarded shed whose rules the kept tables do not all hold
	// is cut off until a complete rebuild verifies them.
	for _, tap := range res.Unverified {
		log.Printf("ERROR: network policy: the kept tables %s do not hold every rule of the shed on %s; setting it down until the rules can be rebuilt", c.netpol.TableName(), tap)
		c.quarantineTAP(tap)
	}
	switch {
	case err != nil:
		log.Printf("ERROR: network policy: while held: %v; setting the readable guarded sheds' TAPs down", err)
		c.quarantineTAPs(c.netpol.HeldTAPs())
	case res.TablesKept:
		log.Printf("Network policy: the tables %s that were present are kept as they are while the rules are held", c.netpol.TableName())
	case res.Applied:
		log.Printf("ERROR: network policy: tables bridge/inet %s were absent; applied the %d readable guarded shed(s); a running guarded shed whose metadata cannot be read is not fenced and cannot be found", c.netpol.TableName(), len(sheds))
		c.setGuardedTAPs(true)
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

// heldScanResult starts a metadata scan in the background unless one is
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
			sheds, accounted, problem := c.networkPolicySheds(false)
			ch <- heldScan{sheds: sheds, accounted: accounted, problem: problem}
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

// retryHeldRebuild ends a hold when every shed can now be read: the complete
// state is rebuilt and applied, and the guarded TAPs are set up (or down when
// it fails to apply). A TAP set down while held whose shed turns out to be
// open is set up again. It reports whether the hold ended; it does not wait
// for a metadata scan that stalls (heldScanResult).
func (c *Client) retryHeldRebuild(ctx context.Context) bool {
	scan, ok := c.heldScanResult()
	if !ok || scan.problem != "" {
		return false
	}
	// An open shed's TAP set down while held (it was in the kernel's addr4
	// set with no readable metadata) is to come back up, whatever the
	// rebuild does; the quarantine of the rest ends with the hold (every
	// shed is readable, so a TAP no shed accounts for is no shed's).
	c.netpolSt.mu.Lock()
	for tap := range c.netpolSt.lowered {
		if o, ok := scan.accounted[tap]; ok && o.open {
			if c.netpolSt.openRecover == nil {
				c.netpolSt.openRecover = map[string]tapOwner{}
			}
			c.netpolSt.openRecover[tap] = o
		}
	}
	c.netpolSt.lowered, c.netpolSt.quarantine = nil, nil
	c.netpolSt.mu.Unlock()
	err := c.netpol.Rebuild(ctx, scan.sheds)
	log.Printf("Network policy: every shed can be read again; the rules of tables %s are no longer held", c.netpol.TableName())
	if err != nil {
		log.Printf("ERROR: network policy: could not install tables %s: %v; setting guarded sheds' TAPs down", c.netpol.TableName(), err)
		c.setGuardedTAPs(false)
		return true
	}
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
// interval otherwise.
func (c *Client) networkPolicyLoop(ctx context.Context, fast, slow time.Duration) {
	t := time.NewTicker(fast)
	defer t.Stop()
	last := time.Now()
	for {
		select {
		case <-ctx.Done():
			return
		case now := <-t.C:
			if c.netpol.FastWatch() || now.Sub(last) >= slow {
				last = now
				c.checkNetworkPolicy(ctx)
			} else {
				c.retryOpenRecovery()
			}
		}
	}
}

// checkNetworkPolicy is one run of the table watch. Held: first check the
// held tables (bounded by FastCheckLimit) and set every held TAP down when
// they changed or went (or cannot be verified), and retry the TAPs whose
// quarantine failed; then retry the rebuild (its metadata scan runs in the
// background, one at a time, and is waited for only briefly), which raises
// the guarded TAPs only once the rebuilt tables verify. Every tick also
// retries the open sheds' TAPs to set up again (retryOpenRecovery). Otherwise: while an earlier apply failed (the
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
	if c.netpol.Held() != "" {
		if _, err := c.netpol.Check(ctx, netpolicy.FastCheckLimit); err != nil {
			log.Printf("ERROR: network policy: %v; setting every TAP of tables %s down", err, c.netpol.TableName())
			c.quarantineTAPs(c.netpol.HeldTAPs())
		}
		c.retryQuarantine()
		c.retryHeldRebuild(ctx)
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
		}
	}
	if err != nil {
		log.Printf("ERROR: network policy: cannot ensure tables %s: %v; setting guarded sheds' TAPs down", c.netpol.TableName(), err)
		c.setGuardedTAPs(false)
		return
	}
	c.netpolSt.mu.Lock()
	down := c.netpolSt.tapsDown
	c.netpolSt.mu.Unlock()
	if down {
		log.Printf("Network policy: tables %s are in place again; setting guarded sheds' TAPs up", c.netpol.TableName())
		c.setGuardedTAPs(true)
	}
}

// setGuardedTAPs sets every guarded shed's TAP up or down. It walks the
// Manager's entries under its lock (EachGuarded), so a shed deleted meanwhile
// cannot have its TAP name reused by another shed before the link change.
// tapsDown stays set after a raise that failed for any TAP (other than one
// that does not exist), so the next check retries it.
func (c *Client) setGuardedTAPs(up bool) {
	failed := false
	c.netpol.EachGuarded(func(s netpolicy.Shed) {
		var notFound netlink.LinkNotFoundError
		if err := c.linkState(s.TAP, up); err != nil && !errors.As(err, &notFound) {
			log.Printf("Warning: network policy: set %s (shed %s) up=%v: %v", s.TAP, s.Name, up, err)
			failed = true
		}
	})
	c.netpolSt.mu.Lock()
	c.netpolSt.tapsDown = !up || failed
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

// guardNewShed puts a new guarded shed's entry in place (create, right after
// its TAP exists and before its VM does) and registers its removal on the
// create's cleanup. A failure fails the create. Open sheds do nothing.
func (c *Client) guardNewShed(ctx context.Context, name string, profile netpolicy.Profile, tap string, cid uint32, ip string, cleanup *backend.Cleanup) error {
	if !profile.Guarded() || c.netpol == nil {
		return nil
	}
	cleanup.Register("remove network policy entry", func() error {
		return c.netpol.Remove(context.Background(), name)
	})
	entry := netpolicy.Shed{Name: name, TAP: tap, MAC: generateMACAddress(cid), IP: ip, Profile: profile}
	if err := c.netpol.Upsert(ctx, entry); err != nil {
		return fmt.Errorf("network profile %s for %s: %w", profile, name, err)
	}
	return nil
}

// ensureGuardedForStart puts a guarded shed's entry in place before its VM
// starts (refusing the start when the rules cannot be applied) and makes sure
// its TAP is up (a failed check may have set it down). Open sheds do nothing.
func (c *Client) ensureGuardedForStart(ctx context.Context, meta *Metadata) error {
	if c.netpol == nil {
		return nil
	}
	p, err := netpolicy.Parse(meta.NetworkProfile)
	if err != nil {
		p = netpolicy.Isolated // unknown stored profile: fail closed
	}
	if !p.Guarded() {
		return nil
	}
	if err := c.netpol.Upsert(ctx, networkPolicyShed(meta, p)); err != nil {
		return fmt.Errorf("start %s: %w", meta.Name, err)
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

// networkPolicyDeleteRefusal refuses the delete of a guarded shed while the
// rules are held: removing its entry would re-render them from a partial
// state. An open shed's delete is unaffected; an unknown stored mode counts
// as guarded.
func (c *Client) networkPolicyDeleteRefusal(meta *Metadata) error {
	if c.netpol == nil {
		return nil
	}
	held := c.netpol.Held()
	if held == "" {
		return nil
	}
	p, err := netpolicy.Parse(meta.NetworkProfile)
	if err == nil && !p.Guarded() {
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
