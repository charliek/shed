//go:build darwin

package vz

// The VZ fence's wiring into the client (plan 044 §3.4): the launch from
// both StartVM paths, the teardown of stop, delete and a failed start, the
// status of a shed the server cannot verify (P2), the start hook and the
// reporters. Every entry point returns at once for an open shed (V2).

import (
	"context"
	"errors"
	"fmt"
	"log"
	"net"
	"os"
	"path/filepath"
	"time"

	"github.com/charliek/shed/internal/backend"
	"github.com/charliek/shed/internal/config"
)

// initFence gives the client its fence on a build with the VZ network
// helper (darwin/arm64); elsewhere it has none and offers open alone.
func (c *Client) initFence() {
	if !config.VZFenceInBuild {
		return
	}
	exe, err := os.Executable()
	if err != nil {
		log.Printf("Warning: vz-net: the server's executable cannot be found (%v); restricted sheds cannot start", err)
	}
	f := newFence(fenceConfig{
		RecordsDir:  filepath.Join(c.serverCfg.ServerStateDir(), fenceRecordsDirName),
		SocketDir:   c.cfg.SocketDir,
		InstanceDir: c.cfg.InstanceDir,
		VsockPorts:  c.vsockPorts(),
		Executable:  exe,
		Server:      c.serverCfg,
		Rules:       c.rules,
		StopTimeout: c.cfg.StopTimeout.Duration(),
	})
	f.shedInfo = c.fenceShedInfo
	f.markStopped = c.fenceMarkStopped
	f.lock = c.acquireCreateLock
	f.tryLock = c.shedLocks.TryAcquire
	f.rulesApplied = c.rulesApplied
	c.fence = f
}

// RulesChanged is backend.RulesRepusher (plan 047 §3.3.8): every running
// gated shed's helper is given its state again from a new snapshot of the
// catalog, in the fence's own goroutine. It never blocks. On a build with
// no network helper no gated shed runs, so generation gen holds at once.
func (c *Client) RulesChanged(gen uint64) {
	if c.fence == nil {
		if c.rulesApplied != nil {
			c.rulesApplied(gen)
		}
		return
	}
	c.fence.rulesChanged(gen)
}

// RulesChanged is backend.RulesRepusher (the client's).
func (b *VZBackend) RulesChanged(gen uint64) { b.client.RulesChanged(gen) }

// vsockPorts are the VMs' vsock ports (their host sockets are named for the
// shed in socket_dir).
func (c *Client) vsockPorts() []uint32 {
	return []uint32{c.cfg.ConsolePort, c.cfg.NotifyPort, c.cfg.TCPProxyPort}
}

// StartNetworkFence is the VZ start hook (serve.go): it reads this server's
// restricted-launch records and adopts each helper in the background (V15),
// returning at once. build is this server's stack child build (a child of
// another build is replaced). With no record it does nothing. The channel
// it returns is closed once the adoptions it began have ended.
func (c *Client) StartNetworkFence(ctx context.Context, build string) <-chan struct{} {
	if c.fence == nil {
		return c.fence.start(ctx)
	}
	c.fence.cfg.Build = build
	return c.fence.start(ctx)
}

// fenceShedInfo reads a shed's metadata for the fence.
func (c *Client) fenceShedInfo(name string) (*fenceShed, error) {
	meta, err := LoadMetadata(c.cfg.InstanceDir, name)
	if err != nil {
		if errors.Is(err, ErrInstanceNotFound) {
			return nil, errFenceNoShed
		}
		return nil, err
	}
	sh := metadataToShed(meta, "")
	// The stored mode as stored: an unknown one is fenced as none, never
	// read as open.
	sh.NetworkProfile = config.EffectiveNetworkProfile(meta.NetworkProfile)
	mac, _ := net.ParseMAC(meta.GuestMAC)
	return &fenceShed{Shed: sh, Running: meta.Status == config.StatusRunning, PID: meta.PID, GuestMAC: mac}, nil
}

// fenceMarkStopped records stopped a shed the fence stopped (its helper
// could not be verified, or did not serve its VM), when the record is still
// that incarnation running that VM. The caller holds the shed's lock.
func (c *Client) fenceMarkStopped(name string, createdAt time.Time, pid int) {
	meta, err := LoadMetadata(c.cfg.InstanceDir, name)
	if err != nil || !meta.CreatedAt.Equal(createdAt) || meta.Status != config.StatusRunning || meta.PID != pid {
		return
	}
	c.credMgr.StopListener(name)
	c.mu.Lock()
	delete(c.vms, name)
	c.mu.Unlock()
	meta.Status = config.StatusStopped
	meta.PID = 0
	if err := meta.Save(c.cfg.InstanceDir); err != nil {
		log.Printf("Warning: vz-net: shed %s: failed to record it stopped: %v", name, err)
	}
	if ht := c.credMgr.HealthTracker(); ht != nil {
		ht.Remove(name)
	}
}

// prepareRestrictedVM readies a restricted shed's VM before vfkit is built
// (V14): it registers the teardown, launches the helper (record, socket
// directory, bound, the state applied within 5 s) and gives the VM its NIC
// and the spawn hook. Called from both StartVM paths after the metadata
// exists, under the shed's lifecycle lock. An open shed returns at once.
// On an error the registered teardown undoes whatever was made; nothing
// falls back to NAT.
func (c *Client) prepareRestrictedVM(ctx context.Context, meta *Metadata, vm *VM, cleanup *backend.Cleanup) error {
	if !restrictedMode(meta.NetworkProfile) {
		return nil
	}
	if c.fence == nil {
		return fenceUnavailable("this server has no VZ network helper")
	}
	name, created := meta.Name, meta.CreatedAt
	// Before anything is made: a kept teardown or an adoption under way is
	// never launched over, and paths too long for macOS's sockets never
	// reach the helper.
	if err := c.fence.checkNoRecord(name, created, "start"); err != nil {
		return err
	}
	if err := restrictedPathCheck(c.cfg.SocketDir, name, c.vsockPorts()); err != nil {
		return err
	}
	mac, err := net.ParseMAC(meta.GuestMAC)
	if err != nil {
		// A restricted shed stores its MAC at create; the derivation is
		// the same.
		mac = fenceGuestMAC(name, created)
	}
	cleanup.Register("stop VM + network helper", func() error {
		if err := vm.Stop(context.Background()); err != nil {
			log.Printf("Warning: shed %s: stopping its VM: %v", name, err)
		}
		return c.fence.teardown(context.Background(), name, created, false)
	})
	sh := metadataToShed(meta, "")
	sh.NetworkProfile = meta.NetworkProfile
	if err := c.fence.launch(ctx, &fenceShed{Shed: sh, GuestMAC: mac}); err != nil {
		return err
	}
	vm.nicArg = c.fence.nicArg(name, created, mac)
	vm.onSpawn = func(pid int) error {
		return c.fence.spawned(ctx, name, created, pid, vm.nicArg)
	}
	return nil
}

// restrictedStarted tells the fence a restricted shed's VM is up: the watch
// follows its helper from now. A gated shed whose state was built from
// another snapshot of the catalog than the current one (the rules changed
// while it started) is pushed its state again (plan 047 §3.3.8), under the
// lock the caller holds; that work outlives the request's context.
func (c *Client) restrictedStarted(ctx context.Context, meta *Metadata) {
	if restrictedMode(meta.NetworkProfile) {
		c.fence.started(meta.Name, meta.CreatedAt)
		c.fence.startedRules(context.WithoutCancel(ctx), fenceShedOf(meta))
	}
}

// teardownRestricted is the teardown of stop and delete for a restricted
// shed (V14): vfkit verified gone, the helper stopped and verified gone, its
// files removed. An error (503) means everything is kept and reported (P2):
// the caller must not remove the shed. An open shed returns at once.
// restrictedFenced reports whether the fence holds a launch of meta's
// incarnation, or its record cannot be read (it then stops its vfkit by the
// recorded identity, or refuses: never by a pid).
func (c *Client) restrictedFenced(meta *Metadata) bool {
	return restrictedMode(meta.NetworkProfile) && c.fence.holds(meta.Name, meta.CreatedAt)
}

func (c *Client) teardownRestricted(ctx context.Context, meta *Metadata, graceful bool) error {
	if !restrictedMode(meta.NetworkProfile) {
		return nil
	}
	return c.fence.teardown(ctx, meta.Name, meta.CreatedAt, graceful)
}

// restrictedUnverified reports whether a restricted shed's status is P2's
// error. An open shed is never.
func (c *Client) restrictedUnverified(meta *Metadata, running bool) bool {
	if !restrictedMode(meta.NetworkProfile) {
		return false
	}
	return c.fence.unverified(meta.Name, meta.CreatedAt, running)
}

// stillUnverified asks again, from the metadata read now, whether the shed
// read as meta is unverified: a clean stop that ended after meta was read
// (its VM gone, its helper verified and forgotten) is not reported as P2's
// error. Another incarnation, or none, is not this one's error.
func (c *Client) stillUnverified(name string, meta *Metadata) bool {
	fresh, err := LoadMetadata(c.cfg.InstanceDir, name)
	if err != nil {
		// Unreadable now: the first answer stands; gone: nothing to report.
		return !errors.Is(err, ErrInstanceNotFound)
	}
	if !fresh.CreatedAt.Equal(meta.CreatedAt) {
		return false
	}
	running := fresh.Status == config.StatusRunning && (&VM{meta: fresh, cfg: c.cfg}).IsRunning()
	return c.restrictedUnverified(fresh, running)
}

// keptRestricted reports whether a restricted create's teardown of name was
// kept: its upper and instance directory then stay (P2).
func (c *Client) keptRestricted(mode, name string) bool {
	return restrictedMode(mode) && c.fence.keptName(name)
}

// errTeardownKept is a create cleanup's refusal to remove a kept shed's
// files.
var errTeardownKept = fmt.Errorf("%w: %s: kept with its network helper's record", config.ErrNetworkEnforcementUnavailableSentinel, config.StatusReasonNetworkUnverified)

// The reporters (V17), on the backend so the API reaches them through the
// guard.
var (
	_ backend.GateReporter      = (*VZBackend)(nil)
	_ backend.FenceReporter     = (*VZBackend)(nil)
	_ backend.NetworkPrechecker = (*VZBackend)(nil)

	_ backend.GateCredentialReporter = (*VZBackend)(nil)
	_ backend.CAReporter             = (*VZBackend)(nil)
	_ backend.RulesRepusher          = (*VZBackend)(nil)
)

// GateCredentialLines are the shed's gate credentials
// (backend.GateCredentialReporter).
func (b *VZBackend) GateCredentialLines(sh *config.Shed) []config.ShedGateCredential {
	return b.client.GateCredentialLines(sh)
}

// CAReady is false for a running gated shed whose rules terminate a host
// while no CA is held for it (backend.CAReporter).
func (b *VZBackend) CAReady(sh *config.Shed) bool {
	return b.client.GateCredentials().CAReady(sh)
}

// GateShedState is a running gated shed's gate: its own helper's state
// (backend.GateReporter).
func (b *VZBackend) GateShedState(sh *config.Shed) (state, reason string, ok bool) {
	return b.client.fence.gateShedState(sh)
}

// GateAuditPath is the gated shed's own audit file in its instance
// directory (V17); "" for any other mode.
func (b *VZBackend) GateAuditPath(sh *config.Shed) string {
	if sh == nil || sh.NetworkProfile != config.NetworkProfileGated || config.ValidateShedName(sh.Name) != nil {
		return ""
	}
	return filepath.Join(b.client.cfg.InstanceDir, sh.Name, fenceAuditFile)
}

// FenceShedState is a running restricted shed's fence
// (backend.FenceReporter): open only while its helper is verified and has
// applied the current state; closed only while its forwarding is known
// stopped. A shed the server cannot verify has none here: its status is
// P2's error.
func (b *VZBackend) FenceShedState(sh *config.Shed) (state, reason string, ok bool) {
	return b.client.fence.fenceShedState(sh)
}

// PrecheckNetwork refuses, before a create commits a streamed answer, a
// restricted mode this server cannot run a helper for
// (backend.NetworkPrechecker). Open modes are not checked.
func (b *VZBackend) PrecheckNetwork(_ context.Context, mode string) (release func(), err error) {
	if !restrictedMode(mode) {
		return func() {}, nil
	}
	if err := b.client.fence.precheck(mode); err != nil {
		return nil, err
	}
	return func() {}, nil
}

// storedNetworkRules are the rule-set names a VZ shed created in mode
// stores: the request's (the API resolved them), sorted and each once, for a
// gated shed; none for any other mode (as Firecracker's).
func storedNetworkRules(mode string, names []string) []string {
	if mode != config.NetworkProfileGated {
		return nil
	}
	return config.NormalizeRuleNames(names)
}

// keptEntry reports whether an entry holds the incarnation in the kept
// state (a teardown that could not be verified), not merely a record that
// is blocked from being read.
func (f *fence) keptEntry(name string, createdAt time.Time) bool {
	if f == nil {
		return false
	}
	f.mu.Lock()
	defer f.mu.Unlock()
	e := f.entries[fenceKey(name, createdAt)]
	return e != nil && e.state == fenceKept
}
