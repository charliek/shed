//go:build darwin
// +build darwin

package vz

import (
	"context"
	"errors"
	"fmt"
	"io"
	"log"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"slices"
	"strconv"
	"strings"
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
	"github.com/charliek/shed/internal/netrules"
	"github.com/charliek/shed/internal/plugin"
	"github.com/charliek/shed/internal/retry"
	"github.com/charliek/shed/internal/stallwatch"
	"github.com/charliek/shed/internal/vmimage"
	"github.com/charliek/shed/internal/vmutil"
)

// mountRetryBackoffs is the per-attempt wait schedule wrapping the
// VirtioFS mount call. 3 attempts total, max ~2.5 s of added latency
// on the worst failure path — far cheaper than killing a 10 s create
// over a single transient agent RPC blip.
var mountRetryBackoffs = []time.Duration{500 * time.Millisecond, 2 * time.Second}

// Client manages VZ VM instances.
type Client struct {
	cfg       *config.VZConfig
	serverCfg *config.ServerConfig
	// rules is the rule-set catalog the sheds' policies are resolved from
	// (the network helpers' states, gate credentials, the sets a create
	// records).
	rules netrules.Catalog
	// rulesApplied reports the fan-out generations of the rules this
	// backend acknowledged (plan 047 §3.3.8; nil: none told).
	rulesApplied backend.RulesApplied

	mu  sync.Mutex
	vms map[string]*VM // name -> VM

	// shedLocks serializes per-shed-name lifecycle operations. Originally
	// added for CreateShed-vs-CreateShed TOCTOU but the lock has broadened
	// to cover any operation that mutates a shed's on-disk state (Create,
	// Start, Stop, Delete, and CreateSnapshot of this shed as source).
	// Value type so the zero-value Client{} works in tests.
	shedLocks lockmap.NamedMutexMap

	// snapshotLocks serializes CreateSnapshot/DeleteSnapshot/CreateShed-
	// from-snapshot calls by snapshot name. Distinct keyspace from
	// shedLocks (snapshot names vs shed names).
	snapshotLocks lockmap.NamedMutexMap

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

	// beforeStaleSave, when set, runs in GetShed between finding a shed's
	// recorded VM gone and the save that records it stopped (tests: it
	// forces another request in between).
	beforeStaleSave func(name string)

	// beforeVMDial, when set, runs in an operation that reaches into a
	// running VM (exec, sessions, a service dial) after it has checked the
	// shed's record and before it connects (tests: it replaces the shed in
	// that window). See checkedDialer.
	beforeVMDial func(name string)

	// fence runs restricted sheds' network helpers (plan 044; fence.go).
	// nil on a build without the helper, and in tests that make no
	// restricted shed.
	fence *fence
	// gcred is its sheds' gate credentials and CAs (plan 045; nil in a
	// zero-value Client: none).
	gcred *lifecycle.Manager
}

// SetDelivery attaches the delivery service, called by shed-server at
// startup. nil leaves every delivery not applicable.
func (c *Client) SetDelivery(s *delivery.Service) { c.deliverySvc = s }

// NewClient creates a new VZ client whose sheds' rule sets are resolved
// through rules; applied is told each generation of the rules it
// acknowledged (nil: no one).
func NewClient(cfg *config.VZConfig, serverCfg *config.ServerConfig, rules netrules.Catalog, applied backend.RulesApplied, bridge *plugin.Bridge) (*Client, error) {
	if rules == nil {
		return nil, errors.New("vz client: no rule-set catalog")
	}
	if runtime.GOARCH != "arm64" {
		return nil, fmt.Errorf("vz backend currently supports macOS Apple Silicon (arm64) only")
	}

	client := &Client{
		cfg:       cfg,
		serverCfg: serverCfg,
		rules:     rules,
		vms:       make(map[string]*VM),
		credMgr:   vmutil.NewCredentialManager(serverCfg, bridge, string(config.BackendVZ), vmutil.NewHealthTracker()),

		rulesApplied: applied,

		procCmdline: readProcCmdline,
	}
	client.initFence()
	client.initGateCredentials()

	return client, nil
}

// resumeInspectTimeout bounds a single process inspection during the startup
// resume walk. One unreadable or wedged `ps` must never stall the rest of the
// walk. Shortened by tests; 2 s is the production default.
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

// vmmServesInstance reports whether pid is a live vfkit serving THIS
// instance. Family alone (the isVfkitProcess idiom used by VM.IsRunning) is
// not enough for resume: a recycled PID that happens to be another shed's
// vfkit would resurrect a dead record, so the instance's own console-log path
// must appear in the command line too.
//
// The two checks must be INDEPENDENT evidence, which is why the family is
// matched on argv[0] and not on the whole command line: a shed named `vfkit`
// has "vfkit" inside its own console-log path, so a whole-command-line match
// would corroborate nothing for it — a recycled PID merely tailing that log
// would resume a dead record.
func (c *Client) vmmServesInstance(ctx context.Context, pid int, name string) (bool, error) {
	cmdline, err := c.inspectCmdline(ctx, pid)
	if err != nil {
		return false, err
	}
	if !c.isVMMExecutable(cmdline) {
		return false, nil
	}
	// The path VM.Start passes as --device virtio-serial,logFilePath=<path>.
	consoleLog := filepath.Join(c.cfg.InstanceDir, name, "console.log")
	return strings.Contains(cmdline, consoleLog), nil
}

// isVMMExecutable reports whether a `ps -o args=` command line's argv[0] is
// the VMM binary this server starts. Matched against the CONFIGURED
// vfkit_path (vm.go:82 execs exactly that), not a hard-coded "vfkit", so an
// operator who points vfkit_path at a differently named binary still gets
// their running sheds resumed.
//
// argv[0] is taken as the first whitespace-separated field, which is all `ps`
// gives us. A vfkit_path containing a space therefore fails the match and the
// shed is not resumed — a false negative, which is the safe direction, and the
// same direction VM.IsRunning's `ps -o comm=` check already errs in.
func (c *Client) isVMMExecutable(cmdline string) bool {
	fields := strings.Fields(cmdline)
	if len(fields) == 0 {
		return false
	}
	want := filepath.Base(c.cfg.VfkitPath)
	if want == "" || want == "." || want == string(filepath.Separator) {
		return false
	}
	return filepath.Base(fields[0]) == want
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

// readProcCmdline reads a PID's full command line. macOS lacks /proc, so this
// shells out to ps — under the caller's context, because an unbounded
// subprocess here would stall the whole resume walk. `-ww` is load-bearing:
// without it ps truncates the command line to the terminal width and the
// instance-path check below would silently never match.
//
// A missing process makes ps exit non-zero ⇒ error ⇒ not alive.
func readProcCmdline(ctx context.Context, pid int) (string, error) {
	out, err := exec.CommandContext(ctx, "ps", "-ww", "-p", strconv.Itoa(pid), "-o", "args=").Output()
	if err != nil {
		return "", err
	}
	return string(out), nil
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
	return c.shedLocks.Acquire(name)
}

// Close closes the client and releases resources.
func (c *Client) Close() error {
	c.credMgr.Close()
	// No re-push of the rules starts after this, and one waiting to retry
	// ends.
	if c.fence != nil {
		c.fence.closeRules()
	}
	// The gate-credential work ends first: nothing is asked or applied
	// after it, and a fail-closed push or close under way (an owner
	// change) runs to its end before the gate is left to the next server.
	c.gcred.Close()
	return nil
}

// newAgentClient creates a vmutil.AgentClient for the given instance name.
func (c *Client) newAgentClient(name string) *vmutil.AgentClient {
	dialer := NewVZDialer(c.cfg.SocketDir, name)
	return vmutil.NewAgentClient(dialer, c.cfg.ConsolePort, c.cfg.NotifyPort)
}

// checkedDialer returns the dialer for the VM of the shed whose record meta
// the caller has checked (checkIdentity). The per-port sockets are named only
// by the shed's name, so every connection is rechecked once it is made: it is
// kept only while the record is still meta's incarnation (vmutil.
// RecheckedDialer). Exec, the session operations and DialService, which hold
// no lock while they connect (they can run for hours), reach a VM only
// through it.
func (c *Client) checkedDialer(meta *Metadata) vmutil.Dialer {
	name, createdAt := meta.Name, meta.CreatedAt
	return &vmutil.RecheckedDialer{
		Dialer: NewVZDialer(c.cfg.SocketDir, name),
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

// preserveConsoleLog copies the failing shed's console.log into a sibling
// `logs/` directory before the caller wipes the instance dir. Safe to
// call on a failure path that doesn't yet know if vfkit ever started:
// missing logs are logged at debug-level and ignored.
func (c *Client) preserveConsoleLog(meta *Metadata) {
	dest, err := meta.PreserveConsoleLog(c.cfg.InstanceDir, filepath.Join(filepath.Dir(c.cfg.InstanceDir), "logs"))
	if err != nil {
		log.Printf("Warning: failed to preserve console log for %s: %v", meta.Name, err)
		return
	}
	if dest != "" {
		log.Printf("Preserved console log for failed shed %s at %s", meta.Name, dest)
	}
}

// CreateShed creates a new VZ-based shed.
//
// This wrapper handles the parts the orchestrator does NOT own
// (per-shed-name locking, existence-check, orphan-upper sweep, the
// --image vs --from-snapshot exclusivity check). Per-step lifecycle
// logic lives in vzCreator (see orchestrator.go) and is invoked by
// orchestrator.CreateShed. See `internal/backend/orchestrator/create.go`
// for the BackendCreator contract.
func (c *Client) CreateShed(ctx context.Context, req config.CreateShedRequest) (*config.Shed, error) {
	if err := config.ValidateNewShedName(req.Name); err != nil {
		return nil, err
	}
	if err := config.ValidateShedOwnership(req.Owner, req.User); err != nil {
		return nil, err
	}

	// The request's network (the API always writes the effective mode); ""
	// (a non-API caller) is the server's network.default_profile, never
	// silently open, as on Firecracker. The modes are the build's: all four
	// with the VZ network helper (darwin/arm64), open alone without (the
	// API refuses earlier with 422; this is the backend's own refusal, for
	// any other caller, and answers as VZBackend.SupportsNetworkProfile
	// does).
	if req.Network == "" {
		req.Network = c.serverCfg.NetworkDefaultProfile()
	}
	if !slices.Contains(config.VZNetworkModes, req.Network) {
		return nil, fmt.Errorf("%w: %q (the vz backend enforces %s)", config.ErrNetworkProfileUnsupportedSentinel, req.Network, config.JoinChoices(config.VZNetworkModes))
	}
	// A restricted shed's sockets must fit macOS's limit, checked before
	// anything is made (V12); an open shed gets no new check (V2).
	if restrictedMode(req.Network) {
		if err := restrictedPathCheck(c.cfg.SocketDir, req.Name, c.vsockPorts()); err != nil {
			return nil, err
		}
		if err := c.fence.precheck(req.Network); err != nil {
			return nil, err
		}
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
		// Non-not-found errors (corrupt metadata, I/O, permission)
		// must propagate — falling through here would sweep the
		// existing upper and overwrite a possibly-real shed. The
		// pre-orchestrator code silently fell through; CodeRabbit's
		// review of PR #139 flagged this. Loud failure is correct.
		return nil, nil, fmt.Errorf("failed to read metadata for %s: %w", req.Name, err)
	}

	// Sweep an orphan upper from a previously crashed create. We're
	// guaranteed at this point that no metadata.json claims this name
	// (the LoadMetadata check above returned NotFound) and we hold the
	// per-name create lock, so anything still sitting at
	// uppers/<name>/ is leftover state from a half-completed run.
	// Without this, EnsureUpper's strict-rejection would force the
	// operator to manually `rm -rf` to recover.
	_, statErr := os.Stat(UpperPath(c.cfg.UppersDir, req.Name))
	orphan := statErr == nil
	// A restricted launch of a shed of this name still recorded (its
	// teardown kept) holds the name: its files and sockets carry it, so
	// nothing of it is swept and no shed of the name is made. An existing
	// shed was answered above, before this.
	if err := c.fence.checkCreate(req.Name, restrictedMode(req.Network) || orphan); err != nil {
		return nil, nil, err
	}
	if orphan {
		log.Printf("CreateShed %s: sweeping orphan upper from a prior crashed create", req.Name)
		if err := DeleteUpper(c.cfg.UppersDir, req.Name); err != nil {
			return nil, nil, fmt.Errorf("failed to sweep orphan upper for %s: %w", req.Name, err)
		}
	}

	return orchestrator.CreateShed(ctx, &vzCreator{c: c}, req)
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
		if !vm.IsRunning() {
			c.recordStaleStopped(name, meta, held)
			meta.Status = config.StatusStopped
			meta.PID = 0
			status = config.StatusStopped
		}
	}

	var ipAddress string
	if status == config.StatusRunning {
		ipAddress = "127.0.0.1"
	}

	shed := metadataToShed(meta, ipAddress)
	shed.Status = status // may differ from meta.Status after staleness check
	// A restricted shed whose forwarding the server cannot show verified or
	// stopped is an error, never a closed fence (plan 044 P2).
	if c.restrictedUnverified(meta, status == config.StatusRunning) && c.stillUnverified(name, meta) {
		shed.Status = config.StatusError
		shed.StatusReason = config.StatusReasonNetworkUnverified
	}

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
// (seen) and whose VM is gone. An unlocked read can be overtaken: the shed
// may since have been started again, or deleted and replaced by another shed
// of the same name. The save is therefore made under the per-shed lock, and
// only to the record as it is now, when that is still the incarnation that
// was read (same creation time) in the state that was read (running, same
// pid), and when its recorded VM, checked again under the lock, is still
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
	if (&VM{meta: cur, cfg: c.cfg}).IsRunning() {
		return
	}
	cur.Status = config.StatusStopped
	cur.PID = 0
	if err := cur.Save(c.cfg.InstanceDir); err != nil {
		log.Printf("Warning: failed to save updated metadata for %q: %v", name, err)
	}
	// Clean up stale health state for the stopped VM
	if ht := c.credMgr.HealthTracker(); ht != nil {
		ht.Remove(name)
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

// deleteKillFallback is an open shed's delete's last resort when its stop
// failed: the recorded pid is killed if it is a vfkit. A variable for the
// tests.
var deleteKillFallback = func(name string, pid int) {
	if !isVfkitProcess(pid) {
		log.Printf("Warning: PID %d is not a vfkit process, skipping SIGKILL during delete of %s", pid, name)
		return
	}
	_ = syscall.Kill(pid, syscall.SIGKILL)
	if !waitForProcessExit(pid, 2*time.Second) {
		log.Printf("Warning: PID %d did not exit within timeout during delete of %s", pid, name)
	}
}

// fenceTeardownError is a stop's failure in the restricted teardown, after
// the VM step: the delete retries the verified teardown and never falls
// back to a pid.
type fenceTeardownError struct{ err error }

func (e *fenceTeardownError) Error() string { return e.err.Error() }
func (e *fenceTeardownError) Unwrap() error { return e.err }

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
			// stopShedLocked failed — clean up resources it would have released
			c.credMgr.StopListener(name)
			c.mu.Lock()
			delete(c.vms, name)
			c.mu.Unlock()
			// A restricted shed's VM and helper are stopped by the
			// verified teardown below (retried, by recorded identity),
			// never by this pid, which another vfkit may have reused.
			var fte *fenceTeardownError
			if !errors.As(err, &fte) && !restrictedMode(meta.NetworkProfile) && meta.PID > 0 {
				deleteKillFallback(name, meta.PID)
			}
		}
	}

	// A Stopped shed can still hold a message channel and a bridge
	// registration (a VM exit GetShed reconciled, or a failed create's
	// leftovers); a channel left under this name would be found by the next
	// shed created with it.
	c.credMgr.StopListener(name)

	// A restricted shed's recorded helper is torn down whatever the shed's
	// status (a kept teardown included); one that cannot be verified keeps
	// the shed, its record and its files (plan 044 P2), and nothing below
	// runs.
	if err := c.teardownRestricted(ctx, meta, false); err != nil {
		return err
	}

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
// behavior lives in vzStarter; see internal/backend/orchestrator/
// start.go for the lifecycle contract.
//
// A gated shed's start has a stage after the lock is released (plan 045
// A1): its gate CA installed in the guest and a start request for its gate
// credentials' values (lifecycle.Manager.AfterStart, which takes the lock
// again, for the boot this start began: a stop or start in between ends
// it). It never fails the start.
func (c *Client) StartShed(ctx context.Context, name string) (*config.Shed, error) {
	sh, boot, err := c.startShedLocked(ctx, name)
	if err == nil && sh != nil && config.EffectiveNetworkProfile(sh.NetworkProfile) == config.NetworkProfileGated {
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
	sh, err := orchestrator.StartShed(ctx, &vzStarter{c: c}, orchestrator.StartRequest{Name: name})
	if err != nil || sh == nil {
		return sh, 0, err
	}
	return sh, c.gcred.Boot(gatecred.Incarnation{Name: sh.Name, CreatedAt: sh.CreatedAt}), nil
}

// stopMode selects stopShedLocked's teardown: stopGraceful is StopShed's clean,
// restartable path; stopDestroy is delete's fast SIGKILL path (see the
// stopDestroy case for the project-mount sync exception). stopGraceful is the
// zero value, so a forgotten mode defaults to the safe graceful path.
type stopMode int

const (
	stopGraceful stopMode = iota
	stopDestroy
	// stopClose is a fail-closed stop (plan 045 P13: the helper would not
	// take a state without the old user's gate credentials): no shutdown
	// hook, which could still reach the network; the guest's buffers are
	// flushed over vsock (bounded), then the VM is killed and the helper
	// stopped. The shed stays, stopped and restartable.
	stopClose
)

// StopShed stops a running shed.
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

	// A restricted shed recorded stopped (its VM gone) whose teardown was
	// kept (P2) has its teardown retried by the stop, under this lock, as
	// the watch retries it: the shed is kept either way, and its status
	// shows the error until the teardown is verified.
	if meta.Status != config.StatusRunning && restrictedMode(meta.NetworkProfile) && c.fence.keptEntry(meta.Name, meta.CreatedAt) {
		if err := c.teardownRestricted(ctx, meta, false); err != nil {
			return nil, &fenceTeardownError{err: err}
		}
		return metadataToShed(meta, ""), nil
	}

	return c.stopShedLocked(ctx, meta, stopGraceful)
}

// closeHelperAfter stops a restricted shed's network helper alone when a
// fail-closed stop (stopClose) could not stop its VM, so nothing forwards
// with the old state, and returns stopErr (with the helper's error if that
// failed too).
func (c *Client) closeHelperAfter(ctx context.Context, meta *Metadata, stopErr error) error {
	if !restrictedMode(meta.NetworkProfile) {
		return stopErr
	}
	if err := c.fence.closeHelper(ctx, meta.Name, meta.CreatedAt); err != nil {
		return fmt.Errorf("%w; its network helper could not be stopped either: %v", stopErr, err)
	}
	return fmt.Errorf("%w; its network helper is stopped", stopErr)
}

// stopShedLocked performs the stop logic assuming the caller already holds
// acquireCreateLock(meta.Name). This split exists so DeleteShed can stop a
// running shed without re-entering the non-reentrant per-shed mutex it is
// already holding. The public StopShed acquires the lock and delegates here.
func (c *Client) stopShedLocked(ctx context.Context, meta *Metadata, mode stopMode) (*config.Shed, error) {
	if meta.Status != config.StatusRunning {
		return nil, fmt.Errorf("%w: %s", config.ErrShedNotRunningSentinel, meta.Name)
	}

	// Stop notification listener before shutting down
	c.credMgr.StopListener(meta.Name)

	// Get or create VM handle
	c.mu.Lock()
	vm := c.vms[meta.Name]
	c.mu.Unlock()

	if vm == nil {
		vm = &VM{meta: meta, cfg: c.cfg}
	}
	// A restricted shed's vfkit with no process handle of this server's
	// (adopted after a restart) is stopped by the fence alone, by its
	// recorded identity (pid, start time, NIC argument): never by a pid
	// checked only by its command name (plan 044 V14).
	byFence := c.restrictedFenced(meta) && (vm.cmd == nil || vm.cmd.Process == nil)

	switch mode {
	case stopGraceful:
		agent := c.newAgentClient(meta.Name)
		// Run the shutdown hook, then ask the guest to flush its dirty buffers
		// to the virtio-blk devices before vfkit terminates. Without this,
		// post-stop snapshots and any host-side read of upper.ext4 see a stale
		// pre-sync state — vfkit does not synchronously flush on SIGTERM.
		vmutil.RunShutdownSequence(ctx, agent, meta.Name, meta.LandingDir, c.cfg.StopTimeout.Duration(), os.Stdout, os.Stderr)
		vmutil.SyncFilesystems(ctx, agent, c.cfg.StopTimeout.Duration())
		if !byFence {
			if err := vm.Stop(ctx); err != nil {
				return nil, fmt.Errorf("failed to stop VM: %w", err)
			}
		}
	case stopClose:
		vmutil.SyncFilesystems(ctx, c.newAgentClient(meta.Name), c.cfg.StopTimeout.Duration())
		if !byFence {
			if err := vm.Kill(ctx); err != nil {
				// The helper goes all the same: nothing forwards.
				return nil, c.closeHelperAfter(ctx, meta, fmt.Errorf("failed to kill VM: %w", err))
			}
		}
	case stopDestroy:
		// Delete discards the overlay, so the shutdown hook and the graceful VM
		// shutdown are wasted work — SIGKILL immediately. EXCEPTION: if the shed
		// has any WRITABLE host-backed mount (--local-dir/--add-dir OR a
		// configured server `mounts:` entry), flush the guest (bounded) first so
		// a raw kill doesn't lose unsynced writes to that host data. A shed with
		// no writable host mount skips the agent entirely (the fast path).
		if config.HasWritableHostMount(meta.ProjectMounts, c.serverCfg) {
			agent := c.newAgentClient(meta.Name)
			vmutil.SyncFilesystems(ctx, agent, c.cfg.StopTimeout.Duration())
		}
		if !byFence {
			if err := vm.Kill(ctx); err != nil {
				return nil, fmt.Errorf("failed to kill VM: %w", err)
			}
		}
	}

	// The VM teardown above (vm.Stop or vm.Kill) swallows its post-SIGKILL
	// waitForProcessExit timeout and returns nil even when vfkit refused to die
	// (uninterruptible I/O, kernel hang, etc). Verify before flipping status —
	// otherwise the next StartShed would find PID=0 in metadata and silently
	// spawn a second vfkit under the same name.
	// A shed the fence stops is checked by its teardown instead, by
	// identity (a pid another vfkit reuses is not this shed's).
	if !byFence && meta.PID > 0 && vmutil.IsProcessAlive(meta.PID) && isVfkitProcess(meta.PID) {
		err := fmt.Errorf("%w: %s (pid %d)", config.ErrStopIncompleteSentinel, meta.Name, meta.PID)
		if mode == stopClose {
			return nil, c.closeHelperAfter(ctx, meta, err)
		}
		return nil, err
	}

	// A restricted shed's teardown verifies vfkit gone by its recorded
	// identity and removes its vsock sockets, then stops its helper, then
	// removes their files (plan 044 V14). One that cannot be verified is
	// kept and reported (P2): the shed's record is left as it is, and the
	// server retries.
	if err := c.teardownRestricted(ctx, meta, mode == stopGraceful); err != nil {
		c.mu.Lock()
		delete(c.vms, meta.Name)
		c.mu.Unlock()
		if mode == stopClose {
			// vfkit not verified gone stops the teardown before the
			// helper: a fail-closed stop stops the helper alone.
			if herr := c.fence.closeHelper(ctx, meta.Name, meta.CreatedAt); herr != nil {
				log.Printf("ERROR: shed %s: its network helper could not be stopped either: %v", meta.Name, herr)
			}
		}
		return nil, &fenceTeardownError{err: err}
	}

	meta.Status = config.StatusStopped
	meta.PID = 0
	if err := meta.Save(c.cfg.InstanceDir); err != nil {
		return nil, fmt.Errorf("failed to save metadata: %w", err)
	}

	c.mu.Lock()
	delete(c.vms, meta.Name)
	c.mu.Unlock()

	return metadataToShed(meta, ""), nil
}

// DialService opens a TCP connection to a service port inside a running VZ shed.
// It dials the vsock TCP proxy port and performs a CONNECT handshake.
func (c *Client) DialService(ctx context.Context, name string, port uint16) (net.Conn, error) {
	meta, err := LoadMetadata(c.cfg.InstanceDir, name)
	if err != nil {
		if errors.Is(err, ErrInstanceNotFound) {
			return nil, fmt.Errorf("%w: %s", config.ErrShedNotFoundSentinel, name)
		}
		return nil, err
	}
	// The shed dialed is the one checked: it is loaded here, and the socket
	// below is that shed's.
	if err := checkIdentity(ctx, name, meta); err != nil {
		return nil, err
	}
	if meta.Status != config.StatusRunning {
		return nil, fmt.Errorf("%w: %s", config.ErrShedNotRunningSentinel, name)
	}

	return vmutil.DialService(ctx, c.checkedDialer(meta), c.cfg.TCPProxyPort, port)
}

// metadataToShed converts VZ metadata to a config.Shed response.
func metadataToShed(meta *Metadata, ipAddress string) *config.Shed {
	owner, user := config.ShedOwnership(meta.Owner, meta.User)
	return &config.Shed{
		Name:           meta.Name,
		ID:             meta.ID,
		Status:         meta.Status,
		CreatedAt:      meta.CreatedAt,
		Repo:           meta.Repo,
		ContainerID:    fmt.Sprintf("vz-%s", meta.Name),
		Backend:        meta.Backend,
		IPAddress:      ipAddress,
		CPUs:           meta.CPUs,
		MemoryMB:       meta.MemoryMB,
		PID:            meta.PID,
		RootfsPath:     meta.RootfsPath,
		ProjectMounts:  meta.ProjectMounts,
		LandingDir:     meta.LandingDir,
		Image:          meta.Image,
		ImageDigest:    meta.LowerDigest,
		FromSnapshot:   meta.FromSnapshot,
		Owner:          owner,
		User:           user,
		Mounts:         config.EffectiveMountSelection(meta.MountSelection),
		NetworkProfile: config.EffectiveNetworkProfile(meta.NetworkProfile),
		Delivery:       config.NewShedDelivery(meta.Delivery, time.Now()),

		NetworkRules:             slices.Clone(meta.NetworkRules),
		NetworkRulesServer:       slices.Clone(meta.NetworkRulesServer),
		NetworkRulesOrganization: slices.Clone(meta.NetworkRulesOrganization),
		UserOrigin:               meta.UserOrigin,
	}
}

// vzMountArgv builds the guest argv that mounts VirtioFS share tag at target
// with mount options opts ("rw"/"ro"). The mount runs behind
// vmutil.WithMountParents, so the directories it needs under the shed user's
// home are created as (or repaired to) that user rather than left to the
// mount's root `mkdir -p` (#410).
func vzMountArgv(tag, target, opts string) []string {
	// Use positional parameters to avoid shell interpolation of target/tag values.
	mountCmd := `modprobe virtiofs 2>/dev/null; mkdir -p "$1" && mount -t virtiofs -o "$2" "$3" "$1"`
	return vmutil.WithMountParents(target, []string{"sh", "-c", mountCmd, "sh", target, opts, tag})
}

// mountVirtioFSShare mounts a VirtioFS share inside the guest VM.
// Apple's VirtioFS transparently maps UIDs, so no chown is needed.
func (c *Client) mountVirtioFSShare(ctx context.Context, agent *vmutil.AgentClient, mountTag, target string, readOnly bool) error {
	mountOpts := "rw"
	if readOnly {
		mountOpts = "ro"
	}
	opts := backend.ExecOptions{
		Cmd:    vzMountArgv(mountTag, target, mountOpts),
		Stdout: vmutil.NopWriteCloser(io.Discard),
		Stderr: vmutil.NopWriteCloser(os.Stderr),
		TTY:    false,
	}
	if err := agent.Exec(ctx, opts); err != nil {
		return fmt.Errorf("virtiofs mount failed for %s at %s: %w", mountTag, target, err)
	}
	return nil
}

// mountVirtioFSShareWithRetry wraps mountVirtioFSShare in a bounded
// retry envelope. Used by the create/start paths where a transient
// agent RPC blip during the mount would otherwise kill an entire
// 10-second VM bring-up. Credential mounts (mountVirtioFSCredential)
// don't go through here because the credential manager already
// log-and-continues on failure — extra latency before that log isn't
// a useful tradeoff.
func (c *Client) mountVirtioFSShareWithRetry(ctx context.Context, agent *vmutil.AgentClient, mountTag, target string, readOnly bool) error {
	return retry.Do(ctx, "mount virtiofs "+mountTag, mountRetryBackoffs, nil, func() error {
		return c.mountVirtioFSShare(ctx, agent, mountTag, target, readOnly)
	})
}

// buildCredentialShares creates VirtioFS share entries from classified credentials.
func buildCredentialShares(creds map[string]config.MountConfig) []credentialVirtioFS {
	shares := make([]credentialVirtioFS, 0, len(creds))
	for name, mount := range creds {
		shares = append(shares, credentialVirtioFS{
			SourceDir: mount.Source,
			MountTag:  config.CredentialMountTag(name),
		})
	}
	return shares
}

// mountVirtioFSCredential mounts a single directory credential via VirtioFS.
// This implements vmutil.DirMountFunc for the VZ backend.
func (c *Client) mountVirtioFSCredential(ctx context.Context, agent *vmutil.AgentClient, name string, mount config.MountConfig) error {
	mountTag := config.CredentialMountTag(name)
	return c.mountVirtioFSShare(ctx, agent, mountTag, mount.Target, mount.ReadOnly)
}

// ResetShed nukes the per-shed upper and recreates it as a fresh
// sparse, unformatted ext4-sized file. The shed must be stopped.
// Project mounts (--local-dir / --add-dir) are mounted post-boot via
// VirtioFS from outside the overlay so they are not affected by this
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
	// A restricted shed whose last network helper is not verified gone (P2's
	// error) keeps its files, its upper included (plan 044 V14).
	if restrictedMode(meta.NetworkProfile) {
		if err := c.fence.checkNoRecord(meta.Name, meta.CreatedAt, "reset"); err != nil {
			return nil, err
		}
	}

	// Refuse to wipe the upper if the lower blob is gone — see the
	// matching guard in firecracker/client.go for rationale.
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
	if err := meta.Save(c.cfg.InstanceDir); err != nil {
		return nil, fmt.Errorf("failed to persist metadata after reset: %w", err)
	}

	log.Printf("reset shed %s: upper recreated at %s (%d bytes)", name, upperPath, size)
	return metadataToShed(meta, ""), nil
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
