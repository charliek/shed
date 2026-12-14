//go:build linux

package firecracker

import (
	"context"
	"errors"
	"fmt"
	"log"
	"net"
	"os"
	"path/filepath"
	"slices"
	"sync"
	"syscall"
	"time"

	"github.com/charliek/shed/internal/backend"
	"github.com/charliek/shed/internal/backend/orchestrator"
	"github.com/charliek/shed/internal/config"
	"github.com/charliek/shed/internal/delivery"
	"github.com/charliek/shed/internal/gatecred"
	"github.com/charliek/shed/internal/gatecred/lifecycle"
	"github.com/charliek/shed/internal/lockmap"
	"github.com/charliek/shed/internal/netpolicy"
	"github.com/charliek/shed/internal/netrules"
	"github.com/charliek/shed/internal/plugin"
	"github.com/charliek/shed/internal/retry"
	"github.com/charliek/shed/internal/stallwatch"
	"github.com/charliek/shed/internal/vmimage"
	"github.com/charliek/shed/internal/vmutil"
)

// mountRetryBackoffs is the per-attempt wait schedule wrapping the
// in-guest 9P mount call. 3 attempts total, max ~2.5 s of added
// latency on the worst failure path — far cheaper than killing a
// 10 s create over a single transient agent RPC blip. Tighter than
// the registry-pull schedule (1s/4s) because mount errors fail fast
// and a slow retry just wastes wall-clock.
var mountRetryBackoffs = []time.Duration{500 * time.Millisecond, 2 * time.Second}

// Client manages Firecracker VM instances.
type Client struct {
	cfg       *config.FirecrackerConfig
	serverCfg *config.ServerConfig
	// rules is the rule-set catalog the sheds' policies are resolved from
	// (the gate's pushes, gate credentials, the sets a create records).
	rules  netrules.Catalog
	netMgr *NetworkManager

	mu        sync.Mutex
	vms       map[string]*VM         // name -> VM
	usedCIDs  map[uint32]string      // CID -> name
	usedIPs   map[string]string      // IP -> name
	p9Servers map[string][]*P9Server // name -> active 9P servers for this VM
	// exports are each shed's export roots, opened before its VM boots and
	// kept until the create or start that opened them ends (p9_exports.go);
	// guarded by mu. nil until the first pin (a zero-value Client in tests).
	exports map[string]*shedExports
	// p9LostAt is the binding sequence number (netpolicy.Manager.LostAt)
	// of the last loss of the open sheds' bindings the watch acted on
	// (revokeOpenExports): every open shed's 9P server admitted on a
	// verification numbered before it was closed then, and none is made
	// on such an admission after it. Guarded by mu, under which a server
	// is both checked against it and registered (startP9Server), and the
	// revocation both raises it and takes the servers it closes.
	p9LostAt uint64
	// p9BeforeRegister, p9BeforeStart, openVerified and revokeTaken are
	// test hooks: startP9Server calls the first before it checks the
	// admission and registers the server and the second between that and
	// the server's Start; openHostDirsRefusal calls the third between its
	// verification and its check that no loss outdated it;
	// revokeOpenExports calls the fourth between taking the servers it
	// closes (under mu) and closing them.
	p9BeforeRegister func(name string)
	p9BeforeStart    func(name string)
	openVerified     func(name string)
	revokeTaken      func()

	// shedLocks serializes per-shed-name lifecycle operations. Originally
	// added for CreateShed-vs-CreateShed TOCTOU but the lock has broadened
	// to cover any operation that mutates a shed's on-disk state (Create,
	// Start, Stop, Delete, and CreateSnapshot of this shed as source).
	// Value type so the zero-value Client{} works in tests.
	shedLocks lockmap.NamedMutexMap

	// tapCreate and tapDelete replace the TAP device calls in tests.
	tapCreate func(name string, up bool) error
	tapDelete func(name string) error
	// tapIndexOf replaces the TAP index lookup, and writeReservationHook
	// runs before each reservation write (an error fails it), in tests.
	tapIndexOf func(name string) (int, error)
	// resolvConf is the file the gate's resolvers follow (the watch reads
	// it again on every check); "" (tests) never reads one.
	resolvConf           string
	writeReservationHook func(r addrReservation) error

	// netpolLockDir is where the claim on the network policy's table name
	// is taken ("": netpolicy.DefaultLockDir); tests set their own.
	netpolLockDir string

	// snapshotLocks serializes CreateSnapshot/DeleteSnapshot/CreateShed-
	// from-snapshot calls by snapshot name. Distinct keyspace from
	// shedLocks (snapshot names vs shed names).
	snapshotLocks lockmap.NamedMutexMap

	// Credential sync
	credMgr *vmutil.CredentialManager

	// deliverySvc asks a shed user's source for its credentials and writes
	// them (nil: no delivery, every create's is not_applicable).
	// provisioning holds one `shed provision` per shed.
	deliverySvc  *delivery.Service
	provisioning lockmap.NamedMutexMap
	// halting is raised by a stop or a delete while it waits for the
	// shed's lifecycle lock: a provision's next step gives way to it.
	halting lockmap.Flags

	// procCmdline reads the given PID's command line. Overridden in tests so
	// the resume liveness predicate can be exercised against synthetic
	// processes (vanished PIDs, reused PIDs, wedged reads).
	procCmdline func(ctx context.Context, pid int) (string, error)

	// netpol is this server's network-policy Manager (its own nftables
	// tables for non-open profiles). nil (a zero-value Client in tests)
	// turns every network-policy hook into a no-op.
	netpol   *netpolicy.Manager
	netpolSt netpolState
	// gate runs this server's gate for its gated sheds (nil: none can run;
	// a zero-value Client in tests).
	gate gateRunner
	// gcred is its sheds' gate credentials and CAs (plan 045; nil in a
	// zero-value Client: none).
	gcred *lifecycle.Manager
	// rulesApplied reports the fan-out generations of the rules this
	// backend acknowledged (plan 047 §3.3.8; nil: none told), and repush
	// runs the re-pushes the publication hook asks for (RulesChanged).
	rulesApplied backend.RulesApplied
	repush       rulesRepush
	// setLinkState overrides netlink for setting a TAP up or down (tests).
	setLinkState func(name string, up bool) error
	// noLinkLocalLearn overrides turning off the bridge's learning from
	// link-local frames (tests; see bridge_learning.go): set reports that it
	// was on and has just been turned off.
	noLinkLocalLearn func() (set bool, err error)
	// fdbEntries overrides reading the bridge's forwarding database (tests;
	// see warnForeignMACs).
	fdbEntries func() ([]fdbEntry, error)
	// repairForwarding overrides netpolicy.RepairForwarding on the
	// configured bridge (tests).
	repairForwarding func(sheds []netpolicy.Shed) ([]string, error)
	// procRoot is where the network policy reads this server's VM processes
	// from ("" is /proc; tests give a fake process table).
	procRoot string

	// beforeStaleSave, when set, runs in GetShed between finding a shed's
	// recorded VMM gone and the save that records it stopped (tests: it
	// forces another request in between).
	beforeStaleSave func(name string)

	// mountScanStop is closed by Close, after which the start-up scan of
	// server mounts (started as NewClient's last step, at most once per
	// client) logs nothing more; mountScanDone is closed when that scan
	// returns. Both nil when no scan was started (a zero-value Client).
	mountScanStop     chan struct{}
	mountScanDone     chan struct{}
	mountScanStopOnce sync.Once

	// beforeVMDial, when set, runs in an operation that reaches into a
	// running VM (exec, sessions, a service dial) after it has checked the
	// shed's record and before it connects (tests: it replaces the shed in
	// that window). See checkedDialer.
	beforeVMDial func(name string)
}

// SetDelivery attaches the delivery service, called by shed-server at
// startup. nil leaves every delivery not applicable.
func (c *Client) SetDelivery(s *delivery.Service) { c.deliverySvc = s }

// NewClient creates a new Firecracker client whose sheds' rule sets are
// resolved through rules, and that reports to applied each fan-out
// generation of the rules its gate acknowledged (nil: none told).
func NewClient(cfg *config.FirecrackerConfig, serverCfg *config.ServerConfig, rules netrules.Catalog, applied backend.RulesApplied, bridge *plugin.Bridge) (*Client, error) {
	if rules == nil {
		return nil, errors.New("firecracker client: no rule-set catalog")
	}
	netMgr, err := NewNetworkManager(cfg.BridgeName, cfg.BridgeCIDR, cfg.TAPPrefix)
	if err != nil {
		return nil, fmt.Errorf("failed to create network manager: %w", err)
	}

	client := &Client{
		cfg:       cfg,
		serverCfg: serverCfg,
		rules:     rules,
		netMgr:    netMgr,
		vms:       make(map[string]*VM),
		usedCIDs:  make(map[uint32]string),
		usedIPs:   make(map[string]string),
		p9Servers: make(map[string][]*P9Server),
		credMgr:   vmutil.NewCredentialManager(serverCfg, bridge, string(config.BackendFirecracker), vmutil.NewHealthTracker()),

		procCmdline: readProcCmdline,
	}
	egress := resolveGateEgress(serverCfg)
	client.resolvConf = gateEgressResolvConf
	if client.resolvConf == "" {
		client.resolvConf = "/etc/resolv.conf"
	}
	client.netpol = newNetworkPolicy(cfg, serverCfg, netMgr.Gateway(), egress)
	client.gcred = newGateCredentials(client)
	// Before the gate supervisor is built: it reports to it.
	client.rulesApplied = applied
	client.gate = newGate(client, netMgr.Gateway(), egress)

	// Load existing instances to populate CID and IP maps
	if err := client.loadExistingInstances(); err != nil {
		return nil, fmt.Errorf("failed to load existing instances: %w", err)
	}
	// And the addresses still reserved for the gate (a failed create's
	// whose removal was not acknowledged).
	client.loadReservations()

	// Last, once nothing can fail: a server mount with a symbolic link in
	// its path is never served, so say so once, now (the path is looked
	// at, never resolved). Advisory only, so it runs off the start-up path:
	// a stalled filesystem under a mount cannot delay the server's start.
	// It reads a copy of the mounts and ends with the client (Close).
	// Serving is held to openExportRoot at each create or start whatever
	// this finds.
	client.startMountScan(snapshotServerMounts(serverCfg))

	return client, nil
}

// startMountScan starts the start-up scan of server mounts, at most once per
// client.
func (c *Client) startMountScan(mounts []serverMountRef) {
	if c.mountScanStop != nil {
		return
	}
	stop, done := make(chan struct{}), make(chan struct{})
	c.mountScanStop, c.mountScanDone = stop, done
	go func() {
		defer close(done)
		scanServerMounts(mounts, stop)
	}()
}

// stopMountScan tells the start-up scan (if one was started) to log nothing
// more. It does not wait: a check under way returns when its filesystem does.
func (c *Client) stopMountScan() {
	c.mountScanStopOnce.Do(func() {
		if c.mountScanStop != nil {
			close(c.mountScanStop)
		}
	})
}

// loadExistingInstances loads metadata for existing instances. It runs
// synchronously during startup, so each touch of the instance directory is
// stall-watched (#304).
func (c *Client) loadExistingInstances() error {
	stop := stallwatch.Watch("listing sheds", c.cfg.InstanceDir)
	names, err := ListInstances(c.cfg.InstanceDir)
	stop()
	if err != nil {
		return err
	}

	for _, name := range names {
		stop = stallwatch.Watch("reading shed metadata", MetadataPath(c.cfg.InstanceDir, name))
		meta, err := LoadMetadata(c.cfg.InstanceDir, name)
		stop()
		if err != nil {
			log.Printf("Warning: skipping instance %q with invalid metadata: %v", name, err)
			continue
		}

		c.usedCIDs[meta.CID] = name
		c.usedIPs[meta.IPAddress] = name
	}

	return nil
}

// resumeInspectTimeout bounds a single process inspection during the startup
// resume walk. One unreadable or wedged process must never stall the rest of
// the walk. Shortened by tests; 2 s is the production default.
var resumeInspectTimeout = 2 * time.Second

// ResumeRunningInstances re-opens the per-VM message channel for every shed
// that is still running, after a shed-server restart (#315).
//
// The host dials the guest, never the reverse, and the only callers of
// SetupCredentials are the orchestrator's create and start steps — so a
// restart used to leave every running shed silently credential-broken (no
// plugin-bridge registration, no extension health) until it was stopped and
// started by hand.
//
// The walk never rewrites metadata: a running-but-dead record is skipped and
// left to GetShed's staleness path. It only spawns NotifyConn goroutines,
// which dial with backoff, so it is safe to run in the background.
func (c *Client) ResumeRunningInstances(ctx context.Context) {
	stop := stallwatch.WatchContext(ctx, stallwatch.Resume, "listing sheds", c.cfg.InstanceDir)
	names, err := ListInstances(c.cfg.InstanceDir)
	stop()
	if err != nil {
		log.Printf("Resume: failed to list instances: %v", err)
		return
	}

	for _, name := range names {
		if ctx.Err() != nil {
			log.Printf("Resume: walk cancelled before %q", name)
			return
		}
		c.resumeInstance(ctx, name)
	}
}

// resumeInstance resumes a single shed's message channel. Split out of the
// walk so the per-shed lifecycle lock is released on every iteration.
func (c *Client) resumeInstance(ctx context.Context, name string) {
	// Serialize against a concurrent StartShed/StopShed/DeleteShed of the
	// same shed, and load the metadata fresh under that lock — a pre-walk
	// snapshot could already be stale by the time we get here.
	defer c.acquireCreateLock(name)()

	stop := stallwatch.WatchContext(ctx, stallwatch.Resume, "reading shed metadata", MetadataPath(c.cfg.InstanceDir, name))
	meta, err := LoadMetadata(c.cfg.InstanceDir, name)
	stop()
	if err != nil {
		log.Printf("Resume: skipping %q with unreadable metadata: %v", name, err)
		return
	}
	if meta.Status != config.StatusRunning || meta.PID <= 0 {
		return
	}

	inspectCtx, cancel := context.WithTimeout(ctx, resumeInspectTimeout)
	defer cancel()

	alive, err := c.vmmServesInstance(inspectCtx, meta.PID, name)
	if err != nil {
		// Timed-out or unreadable inspection: skip this one and let the walk
		// carry on. A vanished PID lands here too, which is the desired
		// "running metadata, dead VM" outcome.
		log.Printf("Resume: skipping %q: could not inspect pid %d: %v", name, meta.PID, err)
		return
	}
	if !alive {
		return
	}

	c.credMgr.ResumeMessageChannel(name, c.newAgentClient(name), vmutil.BusIdentityOf(meta.Owner, meta.User, meta.CreatedAt))
}

// vmmServesInstance reports whether pid is a live Firecracker VMM serving
// THIS instance. Family alone ("is it some firecracker?") is not enough for
// resume: a recycled PID that happens to be another shed's firecracker would
// resurrect a dead record, so the instance's own api-sock argument has to be
// there too.
//
// The predicate itself lives in vm.go (vmmCmdlineServesInstance) because
// every pid-fallback path — Stop, Kill/delete, the zombie and
// stop-incomplete guards, IsRunning — has to ask the same question; this
// wrapper only adds the resume walk's cancellable, injectable cmdline read.
func (c *Client) vmmServesInstance(ctx context.Context, pid int, name string) (bool, error) {
	cmdline, err := c.inspectCmdline(ctx, pid)
	if err != nil {
		return false, err
	}
	return vmmCmdlineServesInstance(cmdline, instanceAPISocketPath(c.cfg.SocketDir, name)), nil
}

// inspectCmdline reads a PID's command line via the injected reader,
// falling back to the real one for zero-value Clients.
func (c *Client) inspectCmdline(ctx context.Context, pid int) (string, error) {
	read := c.procCmdline
	if read == nil {
		read = readProcCmdline
	}
	return read(ctx, pid)
}

// readProcCmdline reads /proc/<pid>/cmdline. The contents are NUL-separated
// argv, which is fine for the substring checks the resume predicate makes.
// A missing or unreadable process returns an error ⇒ not alive.
//
// The read runs on its own goroutine so the context can actually cut it
// short. os.ReadFile is not cancellable, and reading this file takes the
// target task's mmap_lock — a VMM wedged in uninterruptible sleep can hold
// that, which is precisely the case the walk's per-inspection timeout exists
// to survive. Without the goroutine the timeout would be decorative here and
// the wedged-inspection test would be passing only because its fake reader is
// more interruptible than the real one.
//
// A read that never returns leaks this goroutine and its fd for the life of
// the process. That is the deliberate trade, and it is bounded: the resume
// walk runs ONCE per server start and inspects each instance at most once, so
// the worst case is one parked goroutine per running-shed record on a host
// where every /proc read wedges — not unbounded growth over time. A stalled
// resume walk, by contrast, costs every shed behind it its credentials.
func readProcCmdline(ctx context.Context, pid int) (string, error) {
	// Checked up front as well as in the select below. The select alone is a
	// race in principle — Go picks uniformly among ready cases, so an already
	// cancelled context could still lose to a completed read — even though in
	// practice it wins (200 runs with this check removed stayed green, because
	// the reader goroutine has not been scheduled yet at select time). This
	// turns "happens to win" into a guarantee.
	if err := ctx.Err(); err != nil {
		return "", err
	}

	type result struct {
		data []byte
		err  error
	}
	done := make(chan result, 1) // buffered: the goroutine never blocks on a timed-out read
	go func() {
		data, err := os.ReadFile(fmt.Sprintf("/proc/%d/cmdline", pid))
		done <- result{data, err}
	}()

	select {
	case <-ctx.Done():
		return "", ctx.Err()
	case r := <-done:
		if r.err != nil {
			return "", r.err
		}
		return string(r.data), nil
	}
}

// acquireCreateLock returns an unlock closure after taking the per-shed-name
// lifecycle mutex. Callers MUST defer the returned closure.
//
// Originally added to serialize CreateShed-vs-CreateShed for the same name,
// the lock has since broadened to cover any operation that mutates a shed's
// on-disk state (Create, Start, Stop, Delete, and CreateSnapshot of this
// shed as source). This closes TOCTOU races between, e.g., a snapshot of a
// stopped shed and a concurrent Start of the same shed.
//
// Lock-order rule: when both locks are needed (snapshot create or
// from-snapshot spawn), acquire snapshotLock BEFORE createLock to avoid
// AB-BA deadlock with other code paths.
func (c *Client) acquireCreateLock(name string) func() {
	// Every lifecycle change holds the recovery's lock for reading
	// (lifecycleMu): a held rebuild's recovery, which takes it for
	// writing (never waiting), cannot run while one is under way, and
	// none starts from the recovery's apply until the gate has its push.
	c.netpolSt.lifecycleMu.RLock()
	unlock := c.shedLocks.Acquire(name)
	return func() {
		c.netpolSt.lifecycleGen.Add(1)
		unlock()
		c.netpolSt.lifecycleMu.RUnlock()
	}
}

// Close closes the client and releases resources. It runs only at daemon exit.
//
// Every shed's 9P servers are closed here even though their VMs keep running
// (KillMode=process): that is the documented #369 exception to "close a shed's
// 9P servers only once its VMM is gone". The guest's 9P transport ends with
// the daemon process regardless, so force-closing the connections first
// changes nothing for the guest; it only keeps the daemon's own shutdown from
// waiting out a drain per mount per running shed.
//
// The servers are copied into a fresh snapshot under c.mu and closed (in
// parallel) after releasing it. A server registered after the snapshot — a
// create racing daemon exit — dies with the process.
func (c *Client) Close() error {
	c.stopMountScan()

	c.mu.Lock()
	var servers []*P9Server
	for _, set := range c.p9Servers {
		servers = append(servers, set...)
	}
	c.p9Servers = make(map[string][]*P9Server)
	c.mu.Unlock()

	closeP9ServerSet(servers)
	c.releaseAllExports()

	c.credMgr.Close()
	// No re-push starts from here on. One under way is not waited for: a
	// re-push stuck in a slow set_state (bounded by the gate's
	// acknowledgement timeout) can outlast the gate supervisor's Close,
	// which waits CloseWait at most for the supervisor's lock. That is
	// harmless: the gate keeps whatever state it then holds, as it does
	// across every stop (plan 043 Q2), and the next server adopts it and
	// pushes its own. The re-push's report comes only from an acknowledged
	// state (or a gate verifiably stopped), so it is true whenever it lands;
	// it only moves the revision in force this process keeps in memory, and
	// the process's exit ends the re-push.
	c.closeRepush()
	// The gate-credential work ends first: nothing is asked or applied
	// after it, and a fail-closed push or close under way (an owner
	// change) runs to its end before the gate is left to the next server.
	c.gcred.Close()
	// The gate keeps running (plan 043 Q2); the next server adopts it.
	if c.gate != nil {
		c.gate.Close()
	}
	return nil
}

// Config returns the Firecracker configuration.
func (c *Client) Config() *config.FirecrackerConfig {
	return c.cfg
}

// MaxVsockCID is the maximum valid CID for vsock connections.
const MaxVsockCID uint32 = 65535

// AllocateCID allocates and reserves a new CID for a VM.
func (c *Client) AllocateCID(name string) (uint32, error) {
	c.mu.Lock()
	defer c.mu.Unlock()

	cid := c.cfg.VsockBaseCID
	for cid <= MaxVsockCID {
		if _, used := c.usedCIDs[cid]; !used {
			c.usedCIDs[cid] = name
			return cid, nil
		}
		cid++
	}
	return 0, fmt.Errorf("all CIDs exhausted (checked %d to %d)", c.cfg.VsockBaseCID, MaxVsockCID)
}

// AllocateNetwork allocates a TAP device and IP address for a VM.
func (c *Client) AllocateNetwork(name string) (tapDevice, ipAddress string, err error) {
	c.mu.Lock()
	defer c.mu.Unlock()

	usedIndices := make(map[int]bool)
	gatewayIP := net.ParseIP(c.netMgr.Gateway()).To4()
	gatewayInt, err := ipToUint32(gatewayIP)
	if err != nil {
		return "", "", fmt.Errorf("invalid gateway IP: %w", err)
	}
	for ip := range c.usedIPs {
		parsed := net.ParseIP(ip).To4()
		if parsed == nil {
			continue
		}
		parsedInt, err := ipToUint32(parsed)
		if err != nil {
			continue
		}
		index := int(parsedInt - gatewayInt - 1)
		if index >= 0 {
			usedIndices[index] = true
		}
	}

	index, err := c.netMgr.FindAvailableTAPIndex(usedIndices)
	if err != nil {
		return "", "", fmt.Errorf("failed to find available TAP index: %w", err)
	}
	tapDevice = c.netMgr.TAPDeviceName(index)
	ipAddress, err = c.netMgr.AllocateIP(index)
	if err != nil {
		return "", "", err
	}

	c.usedIPs[ipAddress] = name

	return tapDevice, ipAddress, nil
}

// ReleaseCID releases a reserved CID.
func (c *Client) ReleaseCID(cid uint32) {
	c.mu.Lock()
	defer c.mu.Unlock()

	delete(c.usedCIDs, cid)
}

// ReleaseIP releases a reserved IP address.
func (c *Client) ReleaseIP(ip string) {
	c.mu.Lock()
	defer c.mu.Unlock()

	delete(c.usedIPs, ip)
}

// RegisterInstance registers a CID and IP as used by an instance.
func (c *Client) RegisterInstance(name string, cid uint32, ip string) {
	c.mu.Lock()
	defer c.mu.Unlock()

	c.usedCIDs[cid] = name
	c.usedIPs[ip] = name
}

// UnregisterInstance removes a CID and IP from the used maps.
func (c *Client) UnregisterInstance(name string, cid uint32, ip string) {
	c.mu.Lock()
	defer c.mu.Unlock()

	delete(c.usedCIDs, cid)
	delete(c.usedIPs, ip)
}

// newAgentClient creates a vmutil.AgentClient for the given instance name.
func (c *Client) newAgentClient(name string) *vmutil.AgentClient {
	vsockPath := filepath.Join(c.cfg.SocketDir, fmt.Sprintf("%s.vsock", name))
	dialer := NewFirecrackerDialer(vsockPath)
	return vmutil.NewAgentClient(dialer, c.cfg.ConsolePort, c.cfg.NotifyPort)
}

// checkedDialer returns the dialer for the VM of the shed whose record meta
// the caller has checked (checkIdentity). The vsock socket is named only by
// the shed's name, so every connection is rechecked once it is made: it is
// kept only while the record is still meta's incarnation (vmutil.
// RecheckedDialer). Exec, the session operations and DialService, which hold
// no lock while they connect (they can run for hours), reach a VM only
// through it.
func (c *Client) checkedDialer(meta *Metadata) vmutil.Dialer {
	name, createdAt := meta.Name, meta.CreatedAt
	return &vmutil.RecheckedDialer{
		Dialer: NewFirecrackerDialer(filepath.Join(c.cfg.SocketDir, fmt.Sprintf("%s.vsock", name))),
		Recheck: func() error {
			return c.stillIncarnation(name, createdAt)
		},
		BeforeDial: func() {
			if c.beforeVMDial != nil {
				c.beforeVMDial(name)
			}
		},
	}
}

// newCheckedAgentClient is newAgentClient over checkedDialer.
func (c *Client) newCheckedAgentClient(meta *Metadata) *vmutil.AgentClient {
	return vmutil.NewAgentClient(c.checkedDialer(meta), c.cfg.ConsolePort, c.cfg.NotifyPort)
}

// stillIncarnation returns nil when the named shed's stored record is still
// the incarnation created at createdAt, and a shed-not-found error when it is
// gone or was created again since. A record that cannot be read is an error
// too: the connection is refused rather than trusted.
func (c *Client) stillIncarnation(name string, createdAt time.Time) error {
	meta, err := LoadMetadata(c.cfg.InstanceDir, name)
	if err != nil {
		if errors.Is(err, ErrInstanceNotFound) {
			return fmt.Errorf("%w: %s (deleted while it was being connected to)", config.ErrShedNotFoundSentinel, name)
		}
		return fmt.Errorf("rechecking shed %s after connecting: %w", name, err)
	}
	if !meta.CreatedAt.Equal(createdAt) {
		return fmt.Errorf("%w: %s (deleted and created again while it was being connected to)", config.ErrShedNotFoundSentinel, name)
	}
	return nil
}

// startP9Server creates, starts, and registers a P9 server for a VM whose
// guest address is guestIP (the only peer the server accepts), serving root:
// a duplicate of the export's pinned root (exportRoot), which the server
// owns from here (closed on failure too). hostPath is for messages only. The
// owner new files are given comes from the root's fstat (p9RootOwner), never
// a lookup of the path.
func (c *Client) startP9Server(name, bridgeIP, guestIP string, root *os.File, hostPath, mountPath string, readOnly bool) (*P9Server, error) {
	targetUID, targetGID := p9RootOwner(root)
	srv, err := newP9ServerOnRoot(bridgeIP, guestIP, hostPath, mountPath, readOnly, root, targetUID, targetGID)
	if err != nil {
		return nil, fmt.Errorf("create P9 server for %s: %w", hostPath, err)
	}
	guarded := c.netpol != nil && c.netpol.IsGuarded(name)
	if c.p9BeforeRegister != nil {
		c.p9BeforeRegister(name)
	}
	// The admission is checked and the server registered together, before
	// it accepts anything: a revocation (revokeOpenExports, under the same
	// lock) either comes first and refuses it here, or comes after and
	// takes it with the rest: one it takes before Start never starts, even
	// while the revocation has not yet closed it (P9Server.revoke), and is
	// refused here.
	c.mu.Lock()
	at, refusal := c.p9AdmissionLocked(name, guarded)
	if refusal != nil {
		c.mu.Unlock()
		srv.Close()
		return nil, refusal
	}
	srv.openAt = at
	c.p9Servers[name] = append(c.p9Servers[name], srv)
	c.mu.Unlock()
	if c.p9BeforeStart != nil {
		c.p9BeforeStart(name)
	}
	srv.Start()
	if srv.isClosed() {
		c.removeP9Server(name, srv)
		return nil, p9Revoked(name)
	}

	// A guarded shed may reach only its own ports on the gateway: allow this
	// one before the guest is asked to mount it. Without the allowance the
	// guest could not mount, so a failure here fails the mount.
	if err := c.syncP9Ports(name); err != nil {
		c.removeP9Server(name, srv)
		srv.Close()
		return nil, fmt.Errorf("allow 9P port for %s: %w", hostPath, err)
	}

	return srv, nil
}

// p9AdmissionLocked says whether a 9P server may be made for shed name
// now, and on which admission (c.mu held): an open shed's only on the
// verification of its binding its boot pinned its exports with
// (shedExports.verifiedAt), and only while no loss of the bindings found
// since has been acted on (p9LostAt); at is that verification's number,
// which revokeOpenExports compares with later losses. A guarded shed (its
// exports pinned as guarded, or, with none pinned, a guarded entry in the
// rules) and a Client with no network policy are never refused here (at
// 0: no revocation closes its servers).
func (c *Client) p9AdmissionLocked(name string, guarded bool) (at uint64, refusal error) {
	if c.netpol == nil {
		return 0, nil
	}
	set := c.exports[name]
	switch {
	case set != nil && !set.open, set == nil && guarded:
		return 0, nil
	case set == nil || set.verifiedAt == 0:
		return 0, fmt.Errorf("%w: open shed %s: its address binding was not verified before its exports were opened, so no 9P server is made for it", config.ErrNetworkEnforcementUnavailableSentinel, name)
	case set.verifiedAt < c.p9LostAt:
		return 0, p9Revoked(name)
	}
	return set.verifiedAt, nil
}

// p9Revoked is the refusal of an open shed's 9P server after the watch
// found the bindings lost since its binding was verified.
func p9Revoked(name string) error {
	return fmt.Errorf("%w: open shed %s: its address binding was lost after it was verified; its host directories and server mounts are served again from its next start", config.ErrNetworkEnforcementUnavailableSentinel, name)
}

// guestIP returns the shed's guest address: the one reserved for it, or its
// metadata's.
func (c *Client) guestIP(name string) (string, error) {
	c.mu.Lock()
	for ip, n := range c.usedIPs {
		if n == name {
			c.mu.Unlock()
			return ip, nil
		}
	}
	c.mu.Unlock()
	meta, err := LoadMetadata(c.cfg.InstanceDir, name)
	if err != nil {
		return "", fmt.Errorf("the guest address of %s: %w", name, err)
	}
	if meta.IPAddress == "" {
		return "", fmt.Errorf("the guest address of %s is not recorded", name)
	}
	return meta.IPAddress, nil
}

// removeP9Server drops one server from a shed's registered set (the caller
// closes it) and refreshes a guarded shed's allowed ports.
func (c *Client) removeP9Server(name string, srv *P9Server) {
	c.mu.Lock()
	servers := c.p9Servers[name]
	for i, s := range servers {
		if s == srv {
			c.p9Servers[name] = append(servers[:i], servers[i+1:]...)
			break
		}
	}
	c.mu.Unlock()
	if err := c.syncP9Ports(name); err != nil {
		log.Printf("Warning: network policy: 9P ports for %s: %v", name, err)
	}
}

// stopP9Servers stops all P9 servers for a VM and removes them from the map.
// This is nil-safe: after server restart, loadExistingInstances does not
// restore P9 servers, so this may find an empty/nil slice.
//
// Callers close a shed's servers only once its VMM is verifiably gone (see
// vmmTeardown), when a failed mount is unwinding, or on DeleteShed's pid-0
// fallback (nothing to verify): Close force-closes the guest's connections,
// so closing them under a live guest kills its mounts.
//
// The shed's pinned export roots are released here too: no server is made
// for it again until its next start pins them afresh.
func (c *Client) stopP9Servers(name string) {
	c.mu.Lock()
	servers := c.p9Servers[name]
	delete(c.p9Servers, name)
	c.mu.Unlock()

	closeP9ServerSet(servers)
	c.releaseExports(name)
	if len(servers) > 0 {
		if err := c.syncP9Ports(name); err != nil {
			log.Printf("Warning: network policy: 9P ports for %s: %v", name, err)
		}
	}
}

// closeP9ServerSet closes servers concurrently and waits for all of them, so a
// shed with N mounts closes in the time of its slowest server rather than the
// sum (each Close is bounded by its drain backstop). Errors are logged per
// server and never returned: a close failure leaves nothing to retry.
func closeP9ServerSet(servers []*P9Server) {
	var wg sync.WaitGroup
	for _, srv := range servers {
		wg.Add(1)
		go func(srv *P9Server) {
			defer wg.Done()
			if err := srv.Close(); err != nil {
				log.Printf("Warning: failed to close P9 server for %s: %v", srv.hostPath, err)
			}
		}(srv)
	}
	wg.Wait()
}

// mount9PArgv builds the guest argv that mounts the 9P server at addr on
// target. It runs as root (syscall.Mount requires it) behind
// vmutil.WithMountParents, so the directories the mount needs under the shed
// user's home are created as (or repaired to) that user rather than left to
// mount-9p's root MkdirAll (#410).
func mount9PArgv(addr, target, tag string, readOnly bool) []string {
	cmd := []string{"/usr/local/bin/shed-agent", "mount-9p",
		"--addr", addr,
		"--target", target,
		"--tag", tag,
	}
	if readOnly {
		cmd = append(cmd, "--readonly")
	}
	return vmutil.WithMountParents(target, cmd)
}

// mount9PInGuest executes the mount-9p subcommand inside the guest VM via the
// agent exec channel (see mount9PArgv).
func (c *Client) mount9PInGuest(ctx context.Context, agent *vmutil.AgentClient, serverAddr, target string, readOnly bool, tag string) error {
	opts := backend.ExecOptions{
		Cmd:    mount9PArgv(serverAddr, target, tag, readOnly),
		Stdout: vmutil.NopWriteCloser(os.Stderr), // mount output goes to server stderr for debugging
		Stderr: vmutil.NopWriteCloser(os.Stderr),
		TTY:    false,
	}
	if err := agent.Exec(ctx, opts); err != nil {
		return fmt.Errorf("mount-9p exec failed for %s at %s: %w", serverAddr, target, err)
	}
	return nil
}

// mount9PInGuestWithRetry wraps mount9PInGuest in a bounded retry
// envelope. Used by the create/start paths where a transient agent
// RPC blip during the mount would otherwise kill an entire 10-second
// VM bring-up. Credential mounts (mount9PCredentialFunc) don't go
// through here because the credential manager already
// log-and-continues on failure — extra latency before that log isn't
// a useful tradeoff.
func (c *Client) mount9PInGuestWithRetry(ctx context.Context, agent *vmutil.AgentClient, serverAddr, target string, readOnly bool, tag string) error {
	return retry.Do(ctx, "mount 9p "+tag, mountRetryBackoffs, nil, func() error {
		return c.mount9PInGuest(ctx, agent, serverAddr, target, readOnly, tag)
	})
}

// metadataToShed converts Firecracker metadata to a config.Shed.
// mount9PCredentialFunc returns a DirMountFunc that binds the shed name for
// P9 server bookkeeping. The credential name from SetupCredentials is used
// for mount tags, while shedName is used for p9Servers map registration so
// that stopP9Servers(shedName) correctly finds and cleans up all servers.
func (c *Client) mount9PCredentialFunc(shedName string) vmutil.DirMountFunc {
	return func(ctx context.Context, agent *vmutil.AgentClient, credName string, mount config.MountConfig) error {
		bridgeIP := c.netMgr.Gateway()
		guestIP, err := c.guestIP(shedName)
		if err != nil {
			return fmt.Errorf("start 9P server for credential %q: %w", credName, err)
		}
		root, err := c.exportRoot(shedName, exportServerMount, credName)
		if err != nil {
			return fmt.Errorf("start 9P server for credential %q: %w", credName, err)
		}
		srv, err := c.startP9Server(shedName, bridgeIP, guestIP, root, mount.Source, mount.Target, mount.ReadOnly)
		if err != nil {
			return fmt.Errorf("start 9P server for credential %q: %w", credName, err)
		}

		tag := config.CredentialMountTag(credName)
		if err := c.mount9PInGuest(ctx, agent, srv.Addr(), mount.Target, mount.ReadOnly, tag); err != nil {
			// Clean up the P9 server to avoid leaked listeners, and drop it
			// from the p9Servers slice (and a guarded shed's allowed ports).
			srv.Close()
			c.removeP9Server(shedName, srv)
			return fmt.Errorf("mount 9P credential %q: %w", credName, err)
		}

		return nil
	}
}

func metadataToShed(meta *Metadata) *config.Shed {
	owner, user := config.ShedOwnership(meta.Owner, meta.User)
	return &config.Shed{
		Name:                     meta.Name,
		ID:                       meta.ID,
		Status:                   meta.Status,
		CreatedAt:                meta.CreatedAt,
		Repo:                     meta.Repo,
		ContainerID:              fmt.Sprintf("fc-%s", meta.Name),
		Backend:                  meta.Backend,
		IPAddress:                meta.IPAddress,
		CPUs:                     meta.CPUs,
		MemoryMB:                 meta.MemoryMB,
		PID:                      meta.PID,
		RootfsPath:               meta.RootfsPath,
		ProjectMounts:            meta.ProjectMounts,
		LandingDir:               meta.LandingDir,
		Image:                    meta.Image,
		ImageDigest:              meta.LowerDigest,
		FromSnapshot:             meta.FromSnapshot,
		Owner:                    owner,
		User:                     user,
		Mounts:                   config.EffectiveMountSelection(meta.MountSelection),
		NetworkProfile:           config.EffectiveNetworkProfile(meta.NetworkProfile),
		NetworkRules:             slices.Clone(meta.NetworkRules),
		NetworkRulesServer:       slices.Clone(meta.NetworkRulesServer),
		NetworkRulesOrganization: slices.Clone(meta.NetworkRulesOrganization),
		UserOrigin:               meta.UserOrigin,
		Delivery:                 config.NewShedDelivery(meta.Delivery, time.Now()),
	}
}

// CreateShed creates a new Firecracker-based shed.
//
// This wrapper handles the parts the orchestrator does NOT own
// (per-shed-name locking, existence-check, orphan-upper sweep, the
// --image vs --from-snapshot exclusivity check). Per-step lifecycle
// logic lives in fcCreator (see orchestrator.go) and is invoked by
// orchestrator.CreateShed.
func (c *Client) CreateShed(ctx context.Context, req config.CreateShedRequest) (*config.Shed, error) {
	if err := config.ValidateNewShedName(req.Name); err != nil {
		return nil, err
	}
	if err := config.ValidateShedOwnership(req.Owner, req.User); err != nil {
		return nil, err
	}
	// The request's network (the API always writes the effective mode); ""
	// (a non-API caller) is the server's network.default_profile, never
	// silently open, and is written back so every later step of the create
	// (the clone's env_file decision above all) sees the mode the shed gets,
	// as on VZ.
	if req.Network == "" {
		req.Network = c.serverCfg.NetworkDefaultProfile()
	}

	if req.FromSnapshot != "" {
		if req.Image != "" || req.Repo != "" {
			return nil, fmt.Errorf("%w: --from-snapshot cannot be combined with --image or --repo", config.ErrInvalidShedRequestSentinel)
		}
	}

	// One delivery run per shed: the create holds the shed's provisioning
	// slot until its delivery steps are done, so a provision meanwhile is
	// refused (409). A provision holding it means the shed exists.
	releaseBusy, ok := c.provisioning.TryAcquire(req.Name)
	if !ok {
		return nil, fmt.Errorf("%w: %s", config.ErrShedAlreadyExistsSentinel, req.Name)
	}
	defer releaseBusy()
	_, pending, err := c.createLocked(ctx, req)
	if err != nil {
		return nil, err
	}
	// The delivery steps take the lifecycle lock one at a time, never
	// across the wait for a source. A gated shed whose gate credentials
	// could not be set up fails the create (plan 045).
	return pending.Run(ctx, c)
}

// createLocked runs the create up to its delivery steps under the shed's
// lifecycle lock (and the source snapshot's lock), and returns them pending.
func (c *Client) createLocked(ctx context.Context, req config.CreateShedRequest) (*config.Shed, *orchestrator.PendingDelivery, error) {
	// Lock-order: snapshotLock(source) BEFORE createLock(new shed). This
	// blocks DeleteSnapshot of the source between loadSnapshot and the
	// reflink read, and matches CreateSnapshot's order so no AB-BA cycle.
	if req.FromSnapshot != "" {
		defer c.acquireSnapshotLock(req.FromSnapshot)()
	}

	// Serialize CreateShed calls for the same name so the existence
	// check below and CopyRootfs's os.Remove(dst) can't race two
	// concurrent creates into corrupting the first caller's rootfs.
	defer c.acquireCreateLock(req.Name)()

	if _, err := LoadMetadata(c.cfg.InstanceDir, req.Name); err == nil {
		return nil, nil, fmt.Errorf("%w: %s", config.ErrShedAlreadyExistsSentinel, req.Name)
	} else if !errors.Is(err, ErrInstanceNotFound) {
		// Same safety guard as VZ — see internal/vz/client.go for the
		// CodeRabbit-flagged regression history.
		return nil, nil, fmt.Errorf("failed to read metadata for %s: %w", req.Name, err)
	}

	// Sweep an orphan upper from a previously crashed create. We're
	// guaranteed at this point that no metadata.json claims this name
	// (the LoadMetadata check above returned NotFound) and we hold the
	// per-name create lock, so anything still sitting at
	// uppers/<name>/ is leftover state from a half-completed run.
	if _, err := os.Stat(UpperPath(c.cfg.UppersDir, req.Name)); err == nil {
		log.Printf("CreateShed %s: sweeping orphan upper from a prior crashed create", req.Name)
		if err := DeleteUpper(c.cfg.UppersDir, req.Name); err != nil {
			return nil, nil, fmt.Errorf("failed to sweep orphan upper for %s: %w", req.Name, err)
		}
	}

	return orchestrator.CreateShed(ctx, &fcCreator{c: c}, req)
}

// GetShed returns a shed by name.
func (c *Client) GetShed(ctx context.Context, name string) (*config.Shed, error) {
	return c.getShed(ctx, name, false)
}

// getShedLocked is GetShed for a caller that already holds name's per-shed
// lock (assign, provision): a stale running record is recorded stopped
// under that lock, which a try of the lock would never get.
func (c *Client) getShedLocked(ctx context.Context, name string) (*config.Shed, error) {
	return c.getShed(ctx, name, true)
}

// getShed is GetShed; held says whether the caller holds name's lock.
func (c *Client) getShed(ctx context.Context, name string, held bool) (*config.Shed, error) {
	meta, err := LoadMetadata(c.cfg.InstanceDir, name)
	if err != nil {
		if errors.Is(err, ErrInstanceNotFound) {
			return nil, fmt.Errorf("%w: %s", config.ErrShedNotFoundSentinel, name)
		}
		return nil, err
	}
	if err := checkIdentity(ctx, name, meta); err != nil {
		return nil, err
	}

	status := meta.Status
	if status == config.StatusRunning {
		vm := &VM{meta: meta, cfg: c.cfg}
		running, verifyErr := vm.IsRunning()
		switch {
		case verifyErr != nil:
			// UNKNOWN identity (see isThisVMsProcess): the pid is alive but
			// we could not read whose it is. Keep the recorded status —
			// rewriting it to Stopped here would strip a live shed's PID and
			// let the next start spawn a second firecracker over it.
			log.Printf("Warning: GetShed %q: cannot verify pid %d, keeping recorded status: %v", name, meta.PID, verifyErr)
		case !running:
			c.recordStaleStopped(name, meta, held)
			meta.Status = config.StatusStopped
			meta.PID = 0
			status = config.StatusStopped
		}
	}

	shed := metadataToShed(meta)
	shed.Status = status

	// Populate health data from in-memory tracker for running VMs.
	if status == config.StatusRunning {
		if ht := c.credMgr.HealthTracker(); ht != nil {
			if hs, ok := ht.Get(name); ok {
				shed.LastHealthy = &hs.LastSeen
				shed.StartedAt = &hs.AgentStartedAt
				if len(hs.Extensions) > 0 {
					shed.Extensions = make(map[string]config.ExtensionHealthInfo, len(hs.Extensions))
					for ns, eh := range hs.Extensions {
						shed.Extensions[ns] = config.ExtensionHealthInfo{Guest: eh.Guest, Host: eh.Host}
					}
				}
			}
		}
	}

	return shed, nil
}

// recordStaleStopped records stopped a shed that GetShed read as running
// (seen) and whose VMM is gone. An unlocked read can be overtaken: the shed
// may since have been started again, or deleted and replaced by another shed
// of the same name. The save is therefore made under the per-shed lock, and
// only to the record as it is now, when that is still the incarnation that
// was read (same creation time) in the state that was read (running, same
// pid), and when its recorded VMM, checked again under the lock, is still
// gone: a restart of the same shed can be handed the very pid the read saw
// dead, and nothing in the record tells the two apart. Only the status and
// pid change.
//
// held says the caller already holds the lock (getShedLocked), and the save
// is made under it. Otherwise the lock is tried, never waited for: a read
// must not queue behind a long lifecycle operation, and whoever holds it is
// writing this record anyway. A skipped save is made by the next read.
func (c *Client) recordStaleStopped(name string, seen *Metadata, held bool) {
	if c.beforeStaleSave != nil {
		c.beforeStaleSave(name)
	}
	if !held {
		unlock, ok := c.shedLocks.TryAcquire(name)
		if !ok {
			return
		}
		defer unlock()
	}
	cur, err := LoadMetadata(c.cfg.InstanceDir, name)
	if err != nil || !cur.CreatedAt.Equal(seen.CreatedAt) || cur.Status != config.StatusRunning || cur.PID != seen.PID {
		return
	}
	if running, err := (&VM{meta: cur, cfg: c.cfg}).IsRunning(); running || err != nil {
		return
	}
	cur.Status = config.StatusStopped
	cur.PID = 0
	// A save that fails changes nothing else: the record still says
	// running, so the gate keeps the shed as the record has it, and the
	// next read finds the VMM gone and tries again. Nothing is queued for
	// the gate (a retry would read running and drop it) and no retry is
	// started (one per read while the disk refuses).
	if err := cur.Save(c.cfg.InstanceDir); err != nil {
		log.Printf("Warning: failed to save updated metadata for %q: %v", name, err)
		return
	}
	// A lifecycle change like a stop: a held scan that read the shed as
	// running before this is stale, so a recovery discards it rather than
	// push the shed back to the gate after its removal was queued.
	c.netpolSt.lifecycleGen.Add(1)
	// Clean up stale health state for the stopped VM
	if ht := c.credMgr.HealthTracker(); ht != nil {
		ht.Remove(name)
	}
	// A gated shed's VMM is gone: the gate forgets it (retried until it
	// acknowledges, or the gate is stopped), as a stop would. Not here:
	// a read must not wait on the gate, and the lock is held, here or by
	// the caller; the first try waits for it.
	if isGated(cur.NetworkProfile) && c.gate != nil {
		c.queueGateStale(cur.Name, cur.CreatedAt)
		go c.retryGateStaleOnce(context.Background(), cur.Name, cur.CreatedAt)
	}
}

// ListSheds returns all sheds.
func (c *Client) ListSheds(ctx context.Context) ([]config.Shed, error) {
	sheds, _, err := c.listSheds(ctx)
	return sheds, err
}

// listSheds returns all sheds it can read, and how many shed records it
// could not read and skipped (each is logged; a shed deleted since the
// directory was read is not counted).
func (c *Client) listSheds(ctx context.Context) ([]config.Shed, int, error) {
	names, unreadable, err := listInstancesCounting(c.cfg.InstanceDir)
	if err != nil {
		return nil, 0, err
	}

	var sheds []config.Shed
	skipped := 0
	for _, u := range unreadable {
		log.Printf("Warning: skipping shed %q: its metadata cannot be read: %v", u.name, u.err)
		skipped++
	}
	for _, name := range names {
		shed, err := c.GetShed(ctx, name)
		if err != nil {
			log.Printf("Warning: skipping invalid shed %q: %v", name, err)
			if !errors.Is(err, config.ErrShedNotFoundSentinel) {
				skipped++ // not one deleted since the directory was read
			}
			continue
		}
		sheds = append(sheds, *shed)
	}

	return sheds, skipped, nil
}

// DeleteShed removes a shed.
func (c *Client) DeleteShed(ctx context.Context, name string) error {
	// A provision's step in hand finishes first, and its next step gives
	// way to this one (halting).
	defer c.halting.Raise(name)()
	defer c.acquireCreateLock(name)()

	meta, err := LoadMetadata(c.cfg.InstanceDir, name)
	if err != nil {
		if errors.Is(err, ErrInstanceNotFound) {
			return fmt.Errorf("%w: %s", config.ErrShedNotFoundSentinel, name)
		}
		return err
	}
	// Checked under the per-shed lock, against the shed being deleted.
	if err := checkIdentity(ctx, name, meta); err != nil {
		return err
	}
	// While the network rules are held, a guarded shed is not deleted:
	// nothing is torn down that its entry would have to follow.
	if err := c.networkPolicyDeleteRefusal(meta); err != nil {
		return err
	}
	// A delivery in flight for this shed (this incarnation: its id) ends
	// now, and any admitted run of it that has not started never asks: the
	// identity is checked first, so a stale stop or delete of an older
	// shed of the name never reaches a replacement's run.
	c.deliverySvc.EndShed(name, meta.ID)

	if meta.Status == config.StatusRunning {
		backend.Status(ctx, "Terminating virtual machine...")
		// Use the lock-aware variant so we don't deadlock on the per-shed
		// mutex we already hold (sync.Mutex is non-reentrant).
		if _, err := c.stopShedLocked(ctx, meta, stopDestroy); err != nil {
			log.Printf("Warning: stop failed during delete of %s: %v", name, err)
			// stopShedLocked failed — clean up resources it would have released.
			// The 9P servers are NOT among them: they close below, once the
			// VMM is established gone, and stay up with everything else when
			// it is not.
			c.credMgr.StopListener(name)
			c.mu.Lock()
			delete(c.vms, name)
			c.mu.Unlock()
			// EXCEPTION, pid <= 0: with no recorded pid there is nothing to
			// verify, so — as before #284 — a failed teardown of a pid-0
			// VMM (vm.Kill's StopVMM fallback erroring) still falls through
			// and releases the TAP and the upper, and now also closes its
			// 9P servers. "9P servers close only once the VMM is gone" holds
			// on every verifiable (pid > 0) path below.
			if meta.PID > 0 {
				// Pin the pid before asking whose it is, then signal through
				// that handle (pidfd on Linux) — never by number after a
				// separate check.
				vm := &VM{meta: meta, cfg: c.cfg}
				proc, owns, verifyErr := vm.recordedPIDHandle()
				switch {
				case verifyErr != nil:
					// UNKNOWN identity: refuse to carry on. Everything below
					// this branch releases the TAP, the CID/IP reservation, the
					// upper and the 9P servers, which would strand a VMM that
					// may well still be running.
					return fmt.Errorf("cannot verify pid %d while deleting %s; refusing to release its resources: %w", meta.PID, name, verifyErr)
				case !owns:
					log.Printf("Warning: PID %d is not %s's firecracker VMM (recycled pid?), skipping SIGKILL during delete of %s", meta.PID, name, name)
				default:
					_ = proc.Signal(syscall.SIGKILL)
					if !waitForProcessExit(meta.PID, 2*time.Second) {
						// The VMM survived SIGKILL. Refuse, exactly as for
						// UNKNOWN identity: releasing its TAP, reservations,
						// upper and 9P servers would strand a live VMM. A
						// retried delete succeeds once it is gone.
						return fmt.Errorf("%w: %s (pid %d did not exit after SIGKILL); refusing to release its resources", config.ErrStopIncompleteSentinel, name, meta.PID)
					}
				}
			}
		}
	}

	// Every path that reaches here releases the shed: Stopped metadata, a
	// Running teardown that succeeded, or a fallback whose SIGKILL landed
	// (or that found the recorded pid recycled, or unset — the pid-0
	// exception above; both released before too). Close the shed's 9P
	// servers immediately before its TAP/CID/IP/upper go. A Stopped shed
	// can still hold servers: an unexpected VMM exit that GetShed
	// reconciled to Stopped never closed them.
	c.stopP9Servers(name)
	// The message channel and bridge registration too: a Stopped shed (a VMM
	// exit GetShed reconciled, or a failed create's leftovers) can still hold
	// them, and a channel left under this name would be found by the next
	// shed created with it.
	c.credMgr.StopListener(name)

	backend.Status(ctx, "Releasing network...")
	// The VMM is gone. The gate forgets a gated shed first (acknowledged, or
	// the gate stopped), then the shed's network-policy entry goes, then its
	// TAP and address (plan 043 R15): the address is reused by the next shed.
	if err := c.gateRemove(ctx, meta); err != nil {
		return fmt.Errorf("delete %s: its address is kept until the gate forgets it: %w", name, err)
	}
	c.removeNetworkPolicy(ctx, name)
	if err := c.deleteTAP(meta.TAPDevice); err != nil {
		log.Printf("Warning: failed to delete TAP device %s: %v", meta.TAPDevice, err)
	}

	// The gate acknowledged forgetting a gated shed only after it dropped
	// what the shed left queued in its sockets (its barrier): the address
	// is free for the next shed now.
	c.UnregisterInstance(name, meta.CID, meta.IPAddress)

	backend.Status(ctx, "Removing volume...")
	// The instance directory holds the gate credentials' metadata and the
	// gate CA's key file (plan 045): they go with it.
	if err := meta.Delete(c.cfg.InstanceDir); err != nil {
		return fmt.Errorf("failed to delete instance: %w", err)
	}
	c.gcred.Forget(incOf(meta))

	if err := DeleteUpper(c.cfg.UppersDir, name); err != nil {
		log.Printf("Warning: failed to delete upper layer for %s: %v", name, err)
	}

	return nil
}

// StartShed starts a stopped shed via the BackendStarter orchestrator.
// The per-shed create lock is acquired here (the orchestrator does
// not own it — same contract as CreateShed). All platform-specific
// behavior lives in fcStarter; see internal/backend/orchestrator/
// start.go for the lifecycle contract.
//
// A gated shed's start has a stage after the lock is released (plan 045
// A1): its gate CA installed in the guest and a start request for its gate
// credentials' values (lifecycle.Manager.AfterStart, which takes the lock
// again, for the boot this start began: a stop or start in between ends
// it). It never fails the start.
func (c *Client) StartShed(ctx context.Context, name string) (*config.Shed, error) {
	sh, boot, err := c.startShedLocked(ctx, name)
	if err == nil && sh != nil && isGated(sh.NetworkProfile) {
		c.gcred.AfterStart(ctx, gatecred.Incarnation{Name: sh.Name, CreatedAt: sh.CreatedAt}, boot)
	}
	return sh, err
}

// startShedLocked starts the shed under its lock, and returns the boot it
// began for its gate credentials (read under the lock).
func (c *Client) startShedLocked(ctx context.Context, name string) (*config.Shed, uint64, error) {
	defer c.acquireCreateLock(name)()
	if err := c.checkIdentityLocked(ctx, name); err != nil {
		return nil, 0, err
	}
	sh, err := orchestrator.StartShed(ctx, &fcStarter{c: c}, orchestrator.StartRequest{Name: name})
	if err != nil || sh == nil {
		return sh, 0, err
	}
	return sh, c.gcred.Boot(gatecred.Incarnation{Name: sh.Name, CreatedAt: sh.CreatedAt}), nil
}

// StopShed stops a running shed.
// stopMode selects stopShedLocked's teardown: stopGraceful is StopShed's clean,
// restartable path; stopDestroy is delete's fast SIGKILL path (see the
// stopDestroy case for the project-mount sync exception). stopGraceful is the
// zero value, so a forgotten mode defaults to the safe graceful path.
type stopMode int

const (
	stopGraceful stopMode = iota
	stopDestroy
)

func (c *Client) StopShed(ctx context.Context, name string) (*config.Shed, error) {
	// A provision's step in hand finishes first, and its next step gives
	// way to this one (halting).
	defer c.halting.Raise(name)()
	defer c.acquireCreateLock(name)()

	meta, err := LoadMetadata(c.cfg.InstanceDir, name)
	if err != nil {
		if errors.Is(err, ErrInstanceNotFound) {
			return nil, fmt.Errorf("%w: %s", config.ErrShedNotFoundSentinel, name)
		}
		return nil, err
	}
	if err := checkIdentity(ctx, name, meta); err != nil {
		return nil, err
	}
	// A delivery in flight for this shed (this incarnation: its id) ends
	// now, and any admitted run of it that has not started never asks: the
	// identity is checked first, so a stale stop or delete of an older
	// shed of the name never reaches a replacement's run.
	c.deliverySvc.EndShed(name, meta.ID)

	return c.stopShedLocked(ctx, meta, stopGraceful)
}

// stopShedLocked performs the stop logic assuming the caller already holds
// acquireCreateLock(meta.Name). This split exists so DeleteShed can stop a
// running shed without re-entering the non-reentrant per-shed mutex it is
// already holding. The public StopShed acquires the lock and delegates here.
//
// The shed's 9P servers outlive the guest work (#284): the shutdown hook and
// the sync run with the host mounts still live, and the servers close only
// once the VMM is verifiably gone — whatever vm.Stop / vm.Kill returned. On a
// path where the VMM may still be alive they stay registered (its mounts keep
// working, metadata still says Running), and the next stop or delete closes
// them.
func (c *Client) stopShedLocked(ctx context.Context, meta *Metadata, mode stopMode) (*config.Shed, error) {
	if meta.Status != config.StatusRunning {
		return nil, fmt.Errorf("%w: %s", config.ErrShedNotRunningSentinel, meta.Name)
	}

	// The pid the teardown targets, pinned before anything below can touch
	// the metadata. The post-teardown verdict inspects exactly this pid.
	pid := meta.PID
	vmmGone := false
	defer func() {
		// Runs on every return once the verdict is in, including a
		// meta.Save failure after the VMM is already gone.
		if vmmGone {
			c.stopP9Servers(meta.Name)
		}
	}()

	// Stop notification listener before shutting down
	c.credMgr.StopListener(meta.Name)

	// Get or create VM handle
	c.mu.Lock()
	vm := c.vms[meta.Name]
	c.mu.Unlock()

	if vm == nil {
		vm = &VM{meta: meta, cfg: c.cfg}
	}

	var teardownErr error
	switch mode {
	case stopGraceful:
		agent := c.newAgentClient(meta.Name)
		// Run the shutdown hook, then ask the guest to flush dirty buffers to
		// the virtio-blk devices before firecracker terminates. Without this,
		// post-stop snapshots and any host-side read of upper.ext4 see a stale
		// pre-sync state. Both run while the 9P servers are still up, so a
		// hook that writes to a host mount, and the sync's flush of it, land.
		vmutil.RunShutdownSequence(ctx, agent, meta.Name, meta.LandingDir, c.cfg.StopTimeout.Duration(), os.Stdout, os.Stderr)
		vmutil.SyncFilesystems(ctx, agent, c.cfg.StopTimeout.Duration())
		if err := vm.Stop(ctx); err != nil {
			teardownErr = fmt.Errorf("failed to stop VM: %w", err)
		}
	case stopDestroy:
		// Delete discards the upper, so the shutdown hook and the graceful VM
		// shutdown are wasted work — SIGKILL immediately. EXCEPTION: if the shed
		// has any WRITABLE host-backed mount (--local-dir/--add-dir OR a
		// configured server `mounts:` entry), flush the guest (bounded) first so
		// a raw kill doesn't lose unsynced writes to that host data. A shed with
		// no writable host mount skips the agent entirely (the fast path).
		if config.HasWritableHostMount(meta.ProjectMounts, c.serverCfg) {
			agent := c.newAgentClient(meta.Name)
			vmutil.SyncFilesystems(ctx, agent, c.cfg.StopTimeout.Duration())
		}
		if err := vm.Kill(ctx); err != nil {
			teardownErr = fmt.Errorf("failed to kill VM: %w", err)
		}
	}

	// One liveness/identity probe, after the teardown whatever it returned.
	// It decides both whether the 9P servers may close and the post-check
	// below — the pid is never inspected twice.
	verdict := c.vmmTeardown(meta.Name, pid, teardownErr)
	vmmGone = verdict.gone
	if teardownErr != nil {
		return nil, teardownErr
	}

	// The VM teardown above (vm.Stop or vm.Kill) swallows its post-SIGKILL
	// waitForProcessExit timeout and returns nil even when firecracker refused
	// to die. Verify before flipping status — otherwise the next StartShed
	// would find PID=0 in metadata and silently spawn a second firecracker
	// under the same name.
	if verdict.verifyErr != nil {
		// UNKNOWN identity: do not flip the metadata to Stopped/PID=0.
		// The caller (stop or delete) must fail loudly instead of
		// releasing resources a live VMM may still hold.
		return nil, fmt.Errorf("cannot verify pid %d after stopping %s: %w", pid, meta.Name, verdict.verifyErr)
	}
	if verdict.alive {
		return nil, fmt.Errorf("%w: %s (pid %d)", config.ErrStopIncompleteSentinel, meta.Name, pid)
	}

	// The VMM is gone: a gated shed's policy leaves the gate (the gate stops
	// after the last one). The stopped shed keeps its TAP and address, so a
	// failure here releases nothing; delete tries again before it does.
	if err := c.gateRemove(ctx, meta); err != nil {
		log.Printf("Warning: stop %s: %v", meta.Name, err)
	}

	meta.Status = config.StatusStopped
	meta.PID = 0
	if err := meta.Save(c.cfg.InstanceDir); err != nil {
		return nil, fmt.Errorf("failed to save metadata: %w", err)
	}

	c.mu.Lock()
	delete(c.vms, meta.Name)
	c.mu.Unlock()

	return metadataToShed(meta), nil
}

// vmmVerdict is what one post-teardown probe of a shed's recorded VMM pid
// established.
type vmmVerdict struct {
	// gone: the VMM is verifiably gone, so the shed's 9P servers may close.
	gone bool
	// alive: the pid is live and is still this shed's VMM.
	alive bool
	// verifyErr: the pid is live but whose process it is could not be read
	// (UNKNOWN identity, see isThisVMsProcess). Never "gone".
	verifyErr error
}

// vmmTeardown probes a shed's VMM after vm.Stop / vm.Kill returned
// teardownErr — whatever it returned — and reports whether it is gone.
//
//   - pid > 0: gone iff the process is dead, or alive but definitively not
//     this shed's VMM (a recycled pid). UNKNOWN identity is not gone.
//   - pid <= 0: there is no pid to inspect, and the SDK handle's own
//     StopVMM / machine.Wait path is the only evidence: gone iff the
//     teardown returned nil.
//
// stopShedLocked and the start/create rollback (registerStopVMCleanups) share
// it so both close a shed's 9P servers on exactly the same evidence.
func (c *Client) vmmTeardown(name string, pid int, teardownErr error) vmmVerdict {
	if pid <= 0 {
		return vmmVerdict{gone: teardownErr == nil}
	}
	if !vmutil.IsProcessAlive(pid) {
		return vmmVerdict{gone: true}
	}
	owns, err := isThisVMsProcess(pid, instanceAPISocketPath(c.cfg.SocketDir, name))
	switch {
	case err != nil:
		return vmmVerdict{verifyErr: err}
	case owns:
		return vmmVerdict{alive: true}
	default:
		return vmmVerdict{gone: true}
	}
}

// DialService opens a connection to a service port inside a running Firecracker
// shed by routing through the guest agent's TCP proxy on vsock, exactly like VZ.
//
// Historically this dialed the VM's routable bridge IP directly. That could not
// reach guest services bound to 127.0.0.1 (e.g. the rc hub on 127.0.0.1:1029),
// so those degraded to RC_HUB_UNAVAILABLE on Firecracker. Routing through the
// tcpproxy (the guest agent dials the target on 127.0.0.1) gives parity with VZ:
// connect/{port} now reaches loopback-bound guest services, and the peer address
// the guest sees becomes 127.0.0.1. Services bound only to the bridge IP become
// unreachable via connect/{port} — none exist in-tree; sshd and user services
// bind 0.0.0.0, which the proxy reaches via loopback all the same.
//
// Half-close does not cross Firecracker's vsock in either direction, with any
// agent:
//
//   - Guest to host: the guest-side tcpproxy calls CloseWrite on its vsock
//     conn when the service ends its output (agents before that fix asserted
//     *net.TCPConn, never true for a vsock.Conn, and did not). Firecracker
//     records the guest's one-sided shutdown and does not pass it on to the
//     host's unix socket, so the host sees EOF only once the connection is
//     fully closed, which the proxy does only after the host has closed or
//     half-closed its side. A caller that reads to EOF without closing first
//     waits forever.
//   - Host to guest: Firecracker turns the host's write-side shutdown into a
//     full shutdown of the vsock connection, so whatever the service sends
//     after it sees EOF is lost.
//
// Checked on Firecracker v1.14.1 by running the transport conformance suite
// over FirecrackerDialer against an agent with and without the fix: the same
// two half-close checks fail either way, and nothing else differs. Both
// half-closes do cross where the agent listens on unix sockets (the remote
// backend).
func (c *Client) DialService(ctx context.Context, name string, port uint16) (net.Conn, error) {
	meta, err := LoadMetadata(c.cfg.InstanceDir, name)
	if err != nil {
		if errors.Is(err, ErrInstanceNotFound) {
			return nil, fmt.Errorf("%w: %s", config.ErrShedNotFoundSentinel, name)
		}
		return nil, err
	}
	// The shed dialed is the one checked: it is loaded here, and the vsock
	// socket below is that shed's.
	if err := checkIdentity(ctx, name, meta); err != nil {
		return nil, err
	}
	if meta.Status != config.StatusRunning {
		return nil, fmt.Errorf("%w: %s", config.ErrShedNotRunningSentinel, name)
	}

	return vmutil.DialService(ctx, c.checkedDialer(meta), c.cfg.TCPProxyPort, port)
}

// ResetShed nukes the per-shed upper and recreates it as a fresh
// sparse, unformatted ext4-sized file. The shed must be stopped.
// Project mounts (--local-dir / --add-dir) are mounted post-boot via
// 9P from outside the overlay so they are not affected by this
// operation; the home directory (on the upper) is wiped.
func (c *Client) ResetShed(ctx context.Context, name string) (*config.Shed, error) {
	defer c.acquireCreateLock(name)()

	meta, err := LoadMetadata(c.cfg.InstanceDir, name)
	if err != nil {
		if errors.Is(err, ErrInstanceNotFound) {
			return nil, fmt.Errorf("%w: %s", config.ErrShedNotFoundSentinel, name)
		}
		return nil, err
	}
	// Checked under the per-shed lock, against the shed being reset.
	if err := checkIdentity(ctx, name, meta); err != nil {
		return nil, err
	}
	if meta.Status != config.StatusStopped {
		return nil, fmt.Errorf("%w: %s", config.ErrShedNotStoppedSentinel, name)
	}

	// Refuse to wipe the upper if the lower blob is gone — the shed
	// is unbootable either way, but `shed reset` succeeding without
	// the lower would silently destroy uncommitted in-VM work for a
	// shed that can't be started afterwards. Operators want a clear
	// "pull the image first" signal.
	if meta.LowerDigest != "" && !vmimage.BlobExists(c.cfg.ImagesDir, meta.LowerDigest) {
		ref := meta.LowerImageTag
		if ref == "" {
			ref = "(unknown)"
		}
		return nil, fmt.Errorf("cannot reset %s: lower image blob %s is no longer cached; pull or rebuild %s before resetting",
			name, vmimage.ShortDigest(meta.LowerDigest), ref)
	}

	size := meta.UpperSizeBytes
	if size <= 0 {
		sz := c.cfg.UpperSizeDefault
		if sz == "" {
			sz = config.DefaultUpperSize
		}
		parsed, perr := config.ParseUpperSize(sz)
		if perr != nil {
			return nil, fmt.Errorf("invalid upper_size_default during reset: %w", perr)
		}
		size = parsed
	}

	if err := DeleteUpper(c.cfg.UppersDir, name); err != nil {
		return nil, fmt.Errorf("failed to delete upper during reset: %w", err)
	}
	upperPath, err := EnsureUpper(c.cfg.UppersDir, name, size)
	if err != nil {
		return nil, fmt.Errorf("failed to recreate upper during reset: %w", err)
	}

	meta.UpperPath = upperPath
	meta.RootfsPath = upperPath
	meta.UpperSizeBytes = size
	// The delivered items went with the disk: the record keeps none, and
	// every step is owed until `shed provision` runs again. No source is
	// asked.
	meta.Delivery = delivery.ResetRecord(meta.Delivery)
	meta.ResetGen++
	if err := meta.SaveDurable(c.cfg.InstanceDir); err != nil {
		return nil, fmt.Errorf("failed to persist metadata after reset: %w", err)
	}

	log.Printf("reset shed %s: upper recreated at %s (%d bytes)", name, upperPath, size)
	return metadataToShed(meta), nil
}

// checkIdentityLocked applies checkIdentity to the shed's stored record, for
// an operation that holds the per-shed lock and loads the metadata itself
// later. A shed that cannot be loaded is left to the operation to report.
func (c *Client) checkIdentityLocked(ctx context.Context, name string) error {
	meta, err := LoadMetadata(c.cfg.InstanceDir, name)
	if err != nil {
		return nil
	}
	return checkIdentity(ctx, name, meta)
}

// checkIdentity checks the shed an operation loaded against what its context
// requires (backend.CheckIdentity): the service client that must own it, the
// user it must be reported with, and the incarnation (creation time) the
// caller looked up and was authorized for (backend.WithRequiredCreatedAt and
// PinOwnership, which the access guard sets on every call on a named shed).
// Here a shed's user changes only by `shed assign` (an admin, for a shed with
// no user) and the start-up pass, so the user check refuses only an operation
// authorized on an unassigned shed that was assigned in between. The owner
// and user checked are the ones the shed is reported with
// (config.ShedOwnership), never the raw stored one: a record that names both
// a service client and a user reaches no service client, here as at the API.
// Every authorization read of a record goes through it. The credential bus
// still reads the raw owner, so such a record keeps the bus off. Callers that
// hold the per-shed lock call it under it.
func checkIdentity(ctx context.Context, name string, meta *Metadata) error {
	owner, user := config.ShedOwnership(meta.Owner, meta.User)
	return backend.CheckIdentity(ctx, name, owner, user, meta.CreatedAt)
}
