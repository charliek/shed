//go:build linux

// This file implements `orchestrator.BackendCreator` for the Firecracker
// backend. It carries the per-step platform logic that used to live
// inline in CreateShed; the orchestrator now owns the call ordering,
// the cleanup-stack scaffolding, and the success/failure return
// contract. See `internal/backend/orchestrator/create.go` for the
// contract and `internal/firecracker/client.go:CreateShed` for the
// wrapper.

package firecracker

import (
	"context"
	"errors"
	"fmt"
	"log"
	"os"
	"time"

	"github.com/charliek/shed/internal/backend"
	"github.com/charliek/shed/internal/backend/orchestrator"
	"github.com/charliek/shed/internal/config"
	"github.com/charliek/shed/internal/delivery"
	"github.com/charliek/shed/internal/netpolicy"
	"github.com/charliek/shed/internal/netrules"
	"github.com/charliek/shed/internal/vmimage"
	"github.com/charliek/shed/internal/vmimage/clone"
	"github.com/charliek/shed/internal/vmutil"
)

// fcCreator is Firecracker's implementation of
// `orchestrator.BackendCreator`. It wraps a *Client and carries the
// per-create resolved values (cpus / memory / upper-size, image
// source) inside `fcPreFlight` so subsequent hooks don't re-derive
// them.
type fcCreator struct {
	c *Client
}

// fcPreFlight is the per-create resolved-input bundle handed from
// PreFlight to the rest of the lifecycle.
type fcPreFlight struct {
	snapshotUpperSource string
	lowerDigest         string
	lowerImageTag       string
	cpus                int
	memoryMB            int
	upperSizeBytes      int64
}

func (p *fcPreFlight) IsFromSnapshot() bool { return p.snapshotUpperSource != "" }

// fcUpper carries the freshly-allocated upper layer between hooks.
type fcUpper struct {
	path string
	size int64
}

// fcNet carries the per-shed network resources from AllocateNetwork
// to subsequent hooks (BuildAndPersistMetadata for Metadata embed
// and the FC-specific RegisterInstance call inside StartVM).
type fcNet struct {
	cid       uint32
	ipAddress string
	tapDevice string
	profile   netpolicy.Profile
}

// fcMetaHandle carries the persisted *Metadata between hooks. The
// VM-build and FinalizeStartedVM hooks type-assert back to access
// the rest of the fields.
type fcMetaHandle struct{ meta *Metadata }

func (h *fcMetaHandle) Name() string { return h.meta.Name }

// fcVMHandle carries the running VM between hooks.
type fcVMHandle struct{ vm *VM }

// ---------------------------------------------------------------------------
// BackendCreator implementation
// ---------------------------------------------------------------------------

// PreFlight resolves the image-source (or snapshot-source) for the
// requested create, derives cpus/memory/upper-size from the request +
// config defaults, and writes the `.creating` marker that protects
// the lower-digest blob from a concurrent `shed image prune`.
func (b *fcCreator) PreFlight(ctx context.Context, req config.CreateShedRequest, cleanup *backend.Cleanup) (orchestrator.PreFlightResult, error) {
	// The host directories first, before any image, network or upper work:
	// a path the server will not serve (a symbolic link in it, "." or "..",
	// missing, not a directory) is an invalid request. Checked again when
	// the record is built and before every boot.
	if err := checkProjectRequest(req); err != nil {
		return nil, err
	}
	// An open shed is served host directories only with its address bound
	// on the bridge: a server that cannot bind any refuses them here
	// (checked again before the VM boots, pinExports).
	if err := b.c.checkOpenBindingRequest(req); err != nil {
		return nil, err
	}
	pre := &fcPreFlight{}

	// Resolve cpus/memory/upper-size with the same bounds checks the
	// old inline CreateShed used.
	cpus := req.CPUs
	if cpus == 0 {
		cpus = b.c.cfg.DefaultCPUs
	}
	memoryMB := req.MemoryMB
	if memoryMB == 0 {
		memoryMB = b.c.cfg.DefaultMemoryMB
	}
	upperSizeBytes := req.UpperSizeBytes
	if upperSizeBytes == 0 {
		sz := b.c.cfg.UpperSizeDefault
		if sz == "" {
			sz = config.DefaultUpperSize
		}
		parsed, err := config.ParseUpperSize(sz)
		if err != nil {
			return nil, fmt.Errorf("invalid upper_size_default: %w", err)
		}
		upperSizeBytes = parsed
	} else {
		if upperSizeBytes < config.MinUpperSizeBytes || upperSizeBytes > config.MaxUpperSizeBytes {
			return nil, fmt.Errorf("upper size out of range: must be between %dG and %dG",
				config.MinUpperSizeBytes/(1024*1024*1024), config.MaxUpperSizeBytes/(1024*1024*1024))
		}
	}
	pre.cpus = cpus
	pre.memoryMB = memoryMB
	pre.upperSizeBytes = upperSizeBytes

	// Resolve image or snapshot source.
	if req.FromSnapshot != "" {
		snap, err := loadSnapshot(b.c.cfg.SnapshotsDir, req.FromSnapshot)
		if err != nil {
			return nil, err
		}
		// CreateShed holds the snapshot's lock here: the snapshot read is
		// the one the caller was authorized to use, not one taken again
		// under the name since.
		if err := backend.CheckSnapshot(ctx, req.FromSnapshot, snap); err != nil {
			return nil, err
		}
		if snap.Backend != config.BackendFirecracker {
			return nil, fmt.Errorf("%w: snapshot %q is for backend %q, server is %q",
				config.ErrSnapshotBackendMismatchSentinel, req.FromSnapshot, snap.Backend, config.BackendFirecracker)
		}
		if snap.LowerDigest == "" {
			return nil, fmt.Errorf("snapshot %q is missing lower_digest; recreate the snapshot from a current shed", req.FromSnapshot)
		}
		if !vmimage.BlobExists(b.c.cfg.ImagesDir, snap.LowerDigest) {
			ref := snap.SourceImage
			if ref == "" {
				ref = "(unknown)"
			}
			return nil, fmt.Errorf("snapshot %q references lower digest %s which is no longer cached; pull the original image (%s) first",
				req.FromSnapshot, vmimage.ShortDigest(snap.LowerDigest), ref)
		}
		pre.snapshotUpperSource = SnapshotRootfsPath(b.c.cfg.SnapshotsDir, req.FromSnapshot)
		pre.lowerDigest = snap.LowerDigest
		pre.lowerImageTag = snap.SourceImage
		// Note: --upper-size with --from-snapshot is silently ignored
		// here (the cloned upper inherits the snapshot's size). See
		// matching note in `internal/vz/orchestrator.go`.
	} else {
		// Resolve and ensure image before allocating network resources
		// (Codex's #138 note: EnsureImage may pull from Docker which
		// can take minutes; doing it in PreFlight avoids holding the
		// network resources during the pull).
		var resolved config.ResolvedImage
		var err error
		if req.Image != "" {
			resolved, err = b.c.cfg.ResolveImage(req.Image)
			if err != nil {
				return nil, err
			}
		} else {
			if b.c.cfg.DefaultImage == "" {
				return nil, fmt.Errorf("%w: no --image specified and no default_image configured in firecracker.default_image; pass --image <ref> or set default_image in server.yaml", config.ErrInvalidShedRequestSentinel)
			}
			resolved, err = b.c.cfg.ResolveBaseRootfs()
			if err != nil {
				return nil, err
			}
		}
		backend.Phase(ctx, "image")
		backend.Status(ctx, "Resolving image...")
		mgr := vmimage.NewManager(b.c.cfg, b.c.refScanner())
		ensureRes, err := mgr.EnsureImage(ctx, vmimage.ResolvedRef{
			Path:      resolved.Path,
			DockerRef: resolved.DockerRef,
			Name:      resolved.Name,
			Digest:    resolved.Digest,
			Policy:    vmimage.PullPolicy(resolved.PullPolicy),
		}, progressBridge(ctx))
		if err != nil {
			return nil, fmt.Errorf("failed to ensure image: %w", err)
		}
		if ensureRes.Digest == "" {
			return nil, fmt.Errorf("image %q resolved to a path outside the blob store; the overlay model requires content-addressed images", resolved.Name)
		}
		pre.lowerDigest = ensureRes.Digest
		pre.lowerImageTag = resolved.Name
	}

	// Drop a `.creating` marker recording the lower digest so a
	// concurrent `shed image prune` can't sweep the blob between
	// here and meta.Save. Skip for from-snapshot: the snapshot
	// already pins the digest via its own LowerDigest field.
	if pre.lowerDigest != "" && req.FromSnapshot == "" {
		if err := writeCreatingMarker(b.c.cfg.InstanceDir, req.Name, pre.lowerDigest); err != nil {
			return nil, fmt.Errorf("failed to write creating marker: %w", err)
		}
		shedName := req.Name
		// AddDeferred (not Register) so the marker is also removed
		// on the success path — the marker's lifetime is the create
		// operation itself, not the resulting shed. The shed's
		// Metadata.LowerDigest takes over blob protection from here.
		// PR #140's Codex review caught this regression in both
		// backends.
		cleanup.AddDeferred("remove creating marker", func() error {
			removeCreatingMarker(b.c.cfg.InstanceDir, shedName)
			return nil
		})
	}

	return pre, nil
}

// AllocateNetwork acquires the per-shed CID + IP + TAP device.
// Cleanups are Registered individually so a failure at any step
// unwinds only what came before.
func (b *fcCreator) AllocateNetwork(ctx context.Context, req config.CreateShedRequest, cleanup *backend.Cleanup) (orchestrator.NetworkResources, error) {
	backend.Phase(ctx, "network")
	backend.Status(ctx, "Allocating network resources...")
	profile, err := b.c.resolveNetworkProfile(req.Network)
	if err != nil {
		return nil, err
	}
	cid, err := b.c.AllocateCID(req.Name)
	if err != nil {
		return nil, fmt.Errorf("failed to allocate CID: %w", err)
	}
	cleanup.Register("release CID", func() error {
		b.c.ReleaseCID(cid)
		return nil
	})

	tapDevice, ipAddress, err := b.c.AllocateNetwork(req.Name)
	if err != nil {
		return nil, fmt.Errorf("failed to allocate network: %w", err)
	}
	// A gated shed's fence entry, TAP and address go in its rollback only
	// once the gate has forgotten it (registerGateCleanup): kept and
	// reserved otherwise (R15).
	var rb *gatedRollback
	if profile == netpolicy.Gated {
		rb = &gatedRollback{}
		b.c.netpolSt.mu.Lock()
		if b.c.netpolSt.rollbacks == nil {
			b.c.netpolSt.rollbacks = map[string]*gatedRollback{}
		}
		b.c.netpolSt.rollbacks[req.Name] = rb
		b.c.netpolSt.mu.Unlock()
		name := req.Name
		cleanup.AddDeferred("forget the gated create", func() error {
			b.c.netpolSt.mu.Lock()
			if b.c.netpolSt.rollbacks[name] == rb {
				delete(b.c.netpolSt.rollbacks, name)
			}
			b.c.netpolSt.mu.Unlock()
			return nil
		})
	}
	cleanup.Register("release IP", func() error {
		if rb != nil && rb.kept {
			return errAddressKept
		}
		b.c.ReleaseIP(ipAddress)
		return nil
	})

	// A gated shed's TAP is created down and held by the create until its
	// fence entry is verified and the gate has acknowledged its state
	// (StartVM raises it, R15).
	if err := b.c.createTAP(tapDevice, profile != netpolicy.Gated); err != nil {
		return nil, fmt.Errorf("failed to create TAP device: %w", err)
	}
	cleanup.Register("delete TAP device", func() error {
		if rb != nil && rb.kept {
			return errAddressKept
		}
		return b.c.deleteTAP(tapDevice)
	})
	if profile == netpolicy.Gated {
		if err := b.c.closeStartingGatedTAP(&Metadata{Name: req.Name, TAPDevice: tapDevice}); err != nil {
			return nil, err
		}
		cleanup.Register("end the gated start", func() error {
			b.c.endGatedStart(tapDevice)
			return nil
		})
	}

	// A guarded shed's rules go in before its VM exists, so the guest's very
	// first frame is already filtered; when they cannot be applied the create
	// fails (503) rather than boot an unguarded guest. An open shed's address
	// binding goes in too; without it the create goes on, but its host
	// directories are refused (pinExports).
	if err := b.c.guardNewShed(ctx, req.Name, profile, tapDevice, cid, ipAddress, cleanup); err != nil {
		return nil, err
	}

	return fcNet{cid: cid, ipAddress: ipAddress, tapDevice: tapDevice, profile: profile}, nil
}

// AllocateUpper provisions the writable upper layer. Includes the
// snapshot-clone branch for --from-snapshot.
func (b *fcCreator) AllocateUpper(ctx context.Context, req config.CreateShedRequest, preRaw orchestrator.PreFlightResult, cleanup *backend.Cleanup) (orchestrator.UpperInfo, error) {
	pre := preRaw.(*fcPreFlight)

	// Phase/Status emitted by the orchestrator before calling this hook.
	upperPath, err := EnsureUpper(b.c.cfg.UppersDir, req.Name, pre.upperSizeBytes)
	if err != nil {
		return nil, fmt.Errorf("failed to create upper: %w", err)
	}
	shedName := req.Name
	cleanup.Register("delete upper layer", func() error {
		return DeleteUpper(b.c.cfg.UppersDir, shedName)
	})

	if pre.snapshotUpperSource != "" {
		// Replace the freshly allocated empty upper with a reflink
		// clone of the snapshot's stored upper so the new shed
		// inherits its parent's writable contents.
		if err := os.Remove(upperPath); err != nil && !os.IsNotExist(err) {
			return nil, fmt.Errorf("failed to clear upper for snapshot clone: %w", err)
		}
		if _, err := clone.CloneFile(pre.snapshotUpperSource, upperPath); err != nil {
			return nil, fmt.Errorf("failed to clone snapshot upper: %w", err)
		}
		if err := os.Chmod(upperPath, 0o644); err != nil {
			return nil, fmt.Errorf("failed to chmod cloned upper: %w", err)
		}
		// The metadata's UpperSizeBytes must reflect the *cloned*
		// file's size; mutate pre so BuildAndPersistMetadata sees
		// the corrected value.
		if fi, statErr := os.Stat(upperPath); statErr == nil {
			pre.upperSizeBytes = fi.Size()
		}
	}
	return fcUpper{path: upperPath, size: pre.upperSizeBytes}, nil
}

// BuildAndPersistMetadata builds the FC Metadata struct and saves it.
// Registers the "delete instance dir" cleanup BEFORE Save (PR #137).
func (b *fcCreator) BuildAndPersistMetadata(ctx context.Context, req config.CreateShedRequest, preRaw orchestrator.PreFlightResult, upperRaw orchestrator.UpperInfo, netRaw orchestrator.NetworkResources, cleanup *backend.Cleanup) (orchestrator.MetadataHandle, error) {
	pre := preRaw.(*fcPreFlight)
	upper := upperRaw.(fcUpper)
	net := netRaw.(fcNet)

	projectMounts, landingDir, err := config.ResolveCreateLayout(req)
	if err != nil {
		return nil, fmt.Errorf("failed to resolve workspace layout: %w", err)
	}
	// Each host directory must be served as every start will open it: an
	// absolute path with no "." or ".." and no symbolic link in it (the
	// error names the link). It is recorded as given, never resolved.
	if err := checkProjectSources(projectMounts); err != nil {
		return nil, err
	}

	id := req.ID
	if id == "" {
		if id, err = config.NewShedID(); err != nil {
			return nil, err
		}
	}
	meta := &Metadata{
		Name:           req.Name,
		ID:             id,
		Status:         config.StatusStopped,
		CreatedAt:      time.Now(),
		Backend:        config.BackendFirecracker,
		CID:            net.cid,
		IPAddress:      net.ipAddress,
		TAPDevice:      net.tapDevice,
		CPUs:           pre.cpus,
		MemoryMB:       pre.memoryMB,
		RootfsPath:     upper.path,
		UpperPath:      upper.path,
		UpperSizeBytes: pre.upperSizeBytes,
		Repo:           req.Repo,
		ProjectMounts:  projectMounts,
		LandingDir:     landingDir,
		Image:          req.Image,
		LowerDigest:    pre.lowerDigest,
		LowerImageTag:  pre.lowerImageTag,
		FromSnapshot:   req.FromSnapshot,
		Owner:          req.Owner,
		User:           req.User,
		// Where the user came from, by the configuration now.
		UserOrigin: b.c.serverCfg.UserOrigin(req.User),
		// Always explicit for a new shed; nil (a non-API caller) is "all",
		// or none for a gated shed (plan 045 P6).
		MountSelection: config.NewShedMountSelection(req.ResolvedMounts, string(net.profile)),
		NetworkProfile: string(net.profile),
		// The names alone, for a gated shed only: its policy is resolved
		// from the server's rule-set catalog when it starts.
		NetworkRules: storedNetworkRules(net.profile, req.NetworkRules),
		// Which of them are the server's own sets, so removing one never
		// gives the shed a built-in set of the same name.
		NetworkRulesServer: b.c.rules.Snapshot().OperatorNames(storedNetworkRules(net.profile, req.NetworkRules)),
		// The names the API gave the organization's published sets: they
		// resolve to those sets alone.
		NetworkRulesOrganization: storedNetworkRules(net.profile, req.NetworkRulesOrganization),
		// Every step owed until the create's delivery decides it.
		Delivery: delivery.NewRecord(),
	}

	cleanup.Register("delete instance dir", func() error {
		return meta.Delete(b.c.cfg.InstanceDir)
	})
	// Runs before the instance dir goes (a rollback runs last first): a
	// failed create keeps no gate credential or value of the shed in the
	// server's memory (branch review, neon #10).
	cleanup.Register("forget gate credentials", func() error {
		b.c.gcred.Forget(incOf(meta))
		return nil
	})
	if err := meta.Save(b.c.cfg.InstanceDir); err != nil {
		return nil, fmt.Errorf("failed to save metadata: %w", err)
	}
	return &fcMetaHandle{meta: meta}, nil
}

// StartVM creates and starts the per-shed VM. Also performs the FC-
// specific RegisterInstance call (a redundant re-record of the CID
// + IP into the client's maps — already populated by Allocate{CID,
// Network} — but kept for symmetry with UnregisterInstance).
func (b *fcCreator) StartVM(ctx context.Context, metaRaw orchestrator.MetadataHandle, _ orchestrator.UpperInfo, _ orchestrator.NetworkResources, cleanup *backend.Cleanup) (orchestrator.VMHandle, error) {
	meta := metaRaw.(*fcMetaHandle).meta

	b.c.RegisterInstance(meta.Name, meta.CID, meta.IPAddress)

	// Every host directory the shed serves is opened before its VM exists.
	if err := b.c.pinExportsForBoot(meta, cleanup); err != nil {
		return nil, err
	}

	// A gated shed's policy is at the gate, acknowledged, and its TAP up
	// (if the fence's tables are verified) before its VM exists.
	if err := b.c.startGatedShed(ctx, meta, cleanup); err != nil {
		return nil, err
	}

	vm, err := CreateVM(ctx, meta, b.c.cfg, b.c.netMgr)
	if err != nil {
		return nil, fmt.Errorf("failed to create VM: %w", err)
	}

	// The launch recheck, the gate set up and no VM process yet: a refusal
	// unwinds the create, the gate's removal included.
	if err := b.c.admitLaunch(meta, netrules.ActionCreate); err != nil {
		return nil, err
	}
	// Phase/Status emitted by the orchestrator before calling this hook.
	if err := vm.Start(ctx); err != nil {
		return nil, fmt.Errorf("failed to start VM: %w", err)
	}
	b.c.registerStopVMCleanups(cleanup, vm)
	return fcVMHandle{vm: vm}, nil
}

// FinalizeStartedVM bumps the metadata's Status, persists the PID,
// re-saves, and registers the c.vms map entry's removal cleanup.
func (b *fcCreator) FinalizeStartedVM(ctx context.Context, metaRaw orchestrator.MetadataHandle, vmRaw orchestrator.VMHandle, cleanup *backend.Cleanup) error {
	meta := metaRaw.(*fcMetaHandle).meta
	vm := vmRaw.(fcVMHandle).vm

	// vm.meta aliases the same *Metadata as meta (CreateVM stores the
	// pointer), so vm.Start's PID write already lands here. Mirror
	// the explicit assignment from vzCreator.FinalizeStartedVM and
	// fcStarter.PersistRunningState — keeps the PID transfer visible
	// at the persistence boundary if the aliasing ever changes.
	meta.Status = config.StatusRunning
	meta.PID = vm.meta.PID
	if err := meta.Save(b.c.cfg.InstanceDir); err != nil {
		return fmt.Errorf("failed to save metadata: %w", err)
	}

	b.c.mu.Lock()
	b.c.vms[meta.Name] = vm
	b.c.mu.Unlock()
	shedName := meta.Name
	cleanup.Register("remove from vms map", func() error {
		b.c.mu.Lock()
		defer b.c.mu.Unlock()
		delete(b.c.vms, shedName)
		return nil
	})
	// SetupCredentials, later in the sequence, opens the shed's message
	// channel; a failure after it must not leave the channel behind for the
	// next shed created under this name. A no-op when no channel was opened.
	cleanup.Register("stop message channel", func() error {
		b.c.credMgr.StopListener(shedName)
		return nil
	})
	return nil
}

// PrepareGuest installs a gated shed's gate CA when its rule sets
// terminate a host (orchestrator.GuestPreparer; plan 045 G6).
func (b *fcCreator) PrepareGuest(ctx context.Context, metaRaw orchestrator.MetadataHandle, _ orchestrator.VMHandle) error {
	return b.c.prepareGuestGate(ctx, metaRaw.(*fcMetaHandle).meta)
}

// MountLocalDir mounts each project directory (--local-dir / --add-dir) via
// 9P when set; no-op otherwise. Each 9P server runs in-process on the host; we
// start them after VM boot, then ask the guest to mount each.
//
// Each server serves a duplicate of the root pinned before boot
// (pinExportsForBoot), never the path opened again.
//
// The 9P servers are per-shed and live as long as the VMM may, so we don't
// register per-server cleanups here: StopShed / DeleteShed close them once the
// VMM is gone, and on a failed create StartVM's "stop 9P servers" rollback
// does (registerStopVMCleanups). On any mount failure we stop all of this
// shed's servers (no leaked listeners) and fail the create.
func (b *fcCreator) MountLocalDir(ctx context.Context, req config.CreateShedRequest, metaRaw orchestrator.MetadataHandle, _ orchestrator.VMHandle) error {
	meta := metaRaw.(*fcMetaHandle).meta
	if len(meta.ProjectMounts) == 0 {
		return nil
	}
	agent := b.c.newAgentClient(meta.Name)
	backend.Phase(ctx, "9p")
	backend.Status(ctx, "Mounting project directories via 9P...")
	bridgeIP := b.c.netMgr.Gateway()
	for _, m := range meta.ProjectMounts {
		root, err := b.c.exportRoot(meta.Name, exportProject, m.Target)
		if err != nil {
			b.c.stopP9Servers(meta.Name)
			return fmt.Errorf("failed to start 9P server for %s: %w", m.Source, err)
		}
		srv, err := b.c.startP9Server(meta.Name, bridgeIP, meta.IPAddress, root, m.Source, m.Target, m.ReadOnly)
		if err != nil {
			b.c.stopP9Servers(meta.Name)
			return fmt.Errorf("failed to start 9P server for %s: %w", m.Source, err)
		}
		tag := config.ProjectMountTagForTarget(m.Target)
		if err := b.c.mount9PInGuestWithRetry(ctx, agent, srv.Addr(), m.Target, m.ReadOnly, tag); err != nil {
			b.c.stopP9Servers(meta.Name)
			return fmt.Errorf("failed to mount 9P in guest for %s: %w", m.Source, err)
		}
	}
	return nil
}

// SetupCredentials mounts configured credentials via 9P post-Start.
// Best-effort. The server mounts are the ones pinned before boot
// (pinExports: selected, and opened with no symbolic link in the path).
func (b *fcCreator) SetupCredentials(ctx context.Context, req config.CreateShedRequest, metaRaw orchestrator.MetadataHandle, _ orchestrator.VMHandle) {
	meta := metaRaw.(*fcMetaHandle).meta
	dirCreds := b.c.pinnedServerMounts(meta.Name)
	if len(dirCreds) > 0 {
		backend.Phase(ctx, "credentials")
		backend.Status(ctx, "Setting up credentials...")
	}
	agent := b.c.newAgentClient(meta.Name)
	b.c.credMgr.SetupCredentials(ctx, agent, req.Name, dirCreds, b.c.mount9PCredentialFunc(req.Name), vmutil.BusIdentityOf(meta.Owner, meta.User, meta.CreatedAt))
}

// GateBoot is the new shed's boot for its gate credentials
// (orchestrator.GateBooter), read under the create's lock.
func (b *fcCreator) GateBoot(metaRaw orchestrator.MetadataHandle) uint64 {
	return b.c.gcred.Boot(incOf(metaRaw.(*fcMetaHandle).meta))
}

// ResetGeneration is the new shed's reset generation (orchestrator).
func (b *fcCreator) ResetGeneration(metaRaw orchestrator.MetadataHandle) uint64 {
	return metaRaw.(*fcMetaHandle).meta.ResetGen
}

// DeliveryService is the service the create's delivery steps ask.
func (b *fcCreator) DeliveryService() *delivery.Service { return b.c.deliverySvc }

// CloneRepo is the clone step: `git clone` inside the guest unless something
// already stands at the project directory. Mirrors VZ's hook.
func (b *fcCreator) CloneRepo(ctx context.Context, req config.CreateShedRequest, metaRaw orchestrator.MetadataHandle, _ orchestrator.VMHandle) delivery.Step {
	meta := metaRaw.(*fcMetaHandle).meta
	agent := b.c.newAgentClient(meta.Name)
	backend.Phase(ctx, "repo")
	backend.Status(ctx, "Cloning repository...")
	return vmutil.CloneStep(ctx, agent, req.Repo, func(ctx context.Context) error {
		return vmutil.CloneRepo(ctx, agent, b.c.serverCfg, req.Repo, cloneServerEnvWithheld(req, meta), nil)
	})
}

// cloneServerEnvWithheld reports whether the clone of the shed meta records
// is given none of the server's env_file variables: as the request says
// (ServerEnvWithheld), and for a shed the create made gated whatever the
// request's network named (its "" is the server's default_profile, which
// AllocateNetwork resolved into meta), plan 045 P6.
func cloneServerEnvWithheld(req config.CreateShedRequest, meta *Metadata) bool {
	return req.ServerEnvWithheld(meta.Owner) ||
		config.EffectiveNetworkProfile(meta.NetworkProfile) == config.NetworkProfileGated
}

// RunProvisioning runs the shed's hooks as the install step.
func (b *fcCreator) RunProvisioning(ctx context.Context, _ config.CreateShedRequest, metaRaw orchestrator.MetadataHandle, _ orchestrator.VMHandle, install bool, startup func(delivery.Step, bool) bool) (delivery.Step, bool) {
	meta := metaRaw.(*fcMetaHandle).meta
	return b.c.provisionerFor(meta).HooksStep(ctx, install, startup)
}

// ToShedResult returns the *config.Shed value the orchestrator hands
// back to the per-backend CreateShed wrapper's caller.
func (b *fcCreator) ToShedResult(metaRaw orchestrator.MetadataHandle) *config.Shed {
	return metadataToShed(metaRaw.(*fcMetaHandle).meta)
}

// ---------------------------------------------------------------------------
// BackendStarter implementation (orchestrator.StartShed lifecycle)
//
// fcStarter wraps the same *Client as fcCreator. Same rationale as VZ
// (see internal/vz/orchestrator.go): the start hooks have different
// input shapes than the create hooks, and keeping them as separate
// methods on a separate type avoids forcing every hook to know which
// mode it's running in.
// ---------------------------------------------------------------------------

type fcStarter struct{ c *Client }

// LoadMetadata reads the per-shed metadata and wraps the canonical
// NotFound error with the API-level sentinel.
func (b *fcStarter) LoadMetadata(_ context.Context, req orchestrator.StartRequest) (orchestrator.MetadataHandle, error) {
	meta, err := LoadMetadata(b.c.cfg.InstanceDir, req.Name)
	if err != nil {
		if errors.Is(err, ErrInstanceNotFound) {
			return nil, fmt.Errorf("%w: %s", config.ErrShedNotFoundSentinel, req.Name)
		}
		return nil, err
	}
	return &fcMetaHandle{meta: meta}, nil
}

// CheckNotRunning enforces the BackendStarter two-sentinel contract.
// Falls through clearing meta.Status / meta.PID when the recorded
// state turns out to be stale (status=Running but no live firecracker).
//
// Once the shed is established not running it also sweeps any 9P servers
// still registered under its name (sweepStaleP9Servers). They are normally
// stale: left by an unexpected VMM exit that GetShed reconciled to Stopped
// (GetShed is not under the lifecycle lock and never closes servers), or by an
// earlier failed start whose rollback could not prove the VMM gone. StartShed
// holds the per-shed lifecycle lock (acquireCreateLock) around this whole
// call, so no concurrent start can be registering servers for this name while
// they are swept.
func (b *fcStarter) CheckNotRunning(_ context.Context, metaRaw orchestrator.MetadataHandle) error {
	meta := metaRaw.(*fcMetaHandle).meta

	if meta.Status == config.StatusRunning {
		vm := &VM{meta: meta, cfg: b.c.cfg}
		running, err := vm.IsRunning()
		if err != nil {
			// UNKNOWN identity (see isThisVMsProcess): refuse to spawn.
			// Treating it as "not running" is how you end up with two
			// firecrackers on one upper.
			return fmt.Errorf("cannot verify whether %s is still running (pid %d): %w", meta.Name, meta.PID, err)
		}
		if running {
			return fmt.Errorf("%w: %s", config.ErrShedAlreadyRunningSentinel, meta.Name)
		}
		meta.Status = config.StatusStopped
		meta.PID = 0
	}

	// Defensive zombie-pid check — same shape as VZ. Refuse to
	// double-spawn even if status reads "stopped" but the recorded
	// PID is still a live firecracker.
	if meta.PID > 0 && vmutil.IsProcessAlive(meta.PID) {
		owns, err := isThisVMsProcess(meta.PID, instanceAPISocketPath(b.c.cfg.SocketDir, meta.Name))
		if err != nil {
			return fmt.Errorf("cannot verify the recorded pid %d for %s; refusing to start: %w", meta.PID, meta.Name, err)
		}
		if owns {
			return fmt.Errorf("%w: %s (pid %d)", config.ErrZombiePresentSentinel, meta.Name, meta.PID)
		}
	}
	meta.PID = 0

	// Not running (either branch above), so whatever is still registered is
	// stale — unless the metadata itself is stale; see sweepStaleP9Servers.
	b.c.sweepStaleP9Servers(meta.Name)

	return nil
}

// sweepStaleP9Servers closes the 9P servers still registered for a shed that
// CheckNotRunning found not running — unless this process still holds a VM
// handle for it whose VMM is alive (or whose identity is UNKNOWN).
//
// That guard exists because the metadata CheckNotRunning trusted can be stale
// in a way the lifecycle lock does not prevent: GetShed is unlocked, so it can
// observe the previous VMM (pid A) dead, lose the CPU while a start brings up
// pid B and saves Running/B, then save its obsolete Stopped/PID=0 over B's
// record. The next start then reads "stopped" while B is alive, and an
// unguarded sweep would force-close B's live mounts. (The lost metadata update
// itself predates #284; this only keeps the sweep from compounding it.) The
// in-process c.vms handle is not written by GetShed, so its pid is the one to
// trust here.
func (c *Client) sweepStaleP9Servers(name string) {
	c.mu.Lock()
	vm := c.vms[name]
	c.mu.Unlock()
	if vm != nil && vm.meta != nil && vm.meta.PID > 0 {
		pid := vm.meta.PID
		if !c.vmmTeardown(name, pid, nil).gone {
			log.Printf("Warning: %s: metadata says stopped, but this server's VM handle has VMM pid %d still running (or unverifiable); keeping its 9P servers", name, pid)
			return
		}
	}
	c.stopP9Servers(name)
}

// StartVM constructs and starts the per-shed firecracker VM. Mirrors
// fcCreator.StartVM but skips RegisterInstance — for StartShed the
// CID + IP are already registered (loadExistingInstances at server
// startup re-populates the maps from on-disk metadata).
func (b *fcStarter) StartVM(ctx context.Context, metaRaw orchestrator.MetadataHandle, cleanup *backend.Cleanup) (orchestrator.VMHandle, error) {
	meta := metaRaw.(*fcMetaHandle).meta

	// An open shed's address is bound before its host directories are
	// opened (they are refused without it).
	b.c.bindOpenForStart(ctx, meta)

	// Every host directory the shed serves is opened before its VM exists.
	if err := b.c.pinExportsForBoot(meta, cleanup); err != nil {
		return nil, err
	}

	// A guarded shed starts only with its rules in place (503 otherwise) and
	// its TAP up. The gate's removal is registered before its Add is sent.
	b.c.registerGateCleanup(cleanup, meta)
	if err := b.c.ensureGuardedForStart(ctx, meta); err != nil {
		return nil, err
	}

	vm, err := CreateVM(ctx, meta, b.c.cfg, b.c.netMgr)
	if err != nil {
		return nil, fmt.Errorf("failed to create VM: %w", err)
	}
	// The launch recheck, the gate set up and no VM process yet: a refusal
	// unwinds the start, the gate's removal included.
	if err := b.c.admitLaunch(meta, netrules.ActionStart); err != nil {
		return nil, err
	}
	if err := vm.Start(ctx); err != nil {
		return nil, fmt.Errorf("failed to start VM: %w", err)
	}
	b.c.registerStopVMCleanups(cleanup, vm)
	return fcVMHandle{vm: vm}, nil
}

// admitLaunch is the launch recheck (plan 047 §3.3.6, ruling B2): under the
// shed's lifecycle lock, after its gate is set up and immediately before
// its VM process starts, the shed is admitted again against a fresh
// snapshot of the catalog the client was built with (netrules.Admit), so a
// change of the organization's settings since the API admitted it is not
// missed. A change after this point finds the shed running (L9).
func (c *Client) admitLaunch(meta *Metadata, act netrules.Action) error {
	return netrules.Admit(c.rules.Snapshot(), metadataToShed(meta), act)
}

// errStopVMNotRun is the rollback's "stop VM" result until that cleanup has
// run. It only matters for a VM with no recorded pid, where the stop's own
// result is the sole evidence the VMM is gone: a stop that never ran (or
// panicked) proves nothing.
var errStopVMNotRun = errors.New("stop-VM cleanup did not run")

// registerStopVMCleanups registers a freshly started VM's rollback: "stop 9P
// servers" FIRST, then "stop VM", so the LIFO unwind stops the VM and only
// then decides about the servers. Any failure after StartVM — a failed
// project mount, a metadata save — unwinds through here, and the
// shed's 9P servers (project and credential) used to stay registered with
// their listeners open.
//
// The servers close only if the VMM is verifiably gone after the stop, on the
// same evidence stopShedLocked uses (vmmTeardown). If it may still be alive
// they stay registered, and the next stop, delete or start sweeps them.
func (c *Client) registerStopVMCleanups(cleanup *backend.Cleanup, vm *VM) {
	name := vm.meta.Name
	stopErr := errStopVMNotRun
	cleanup.Register("stop 9P servers", func() error {
		// vm.meta.PID is read now, not at registration: vm.Start set it, and
		// nothing on the unwind clears it before this runs (the start path's
		// "restore stopped metadata" is registered earlier, so it runs later).
		pid := vm.meta.PID
		if !c.vmmTeardown(name, pid, stopErr).gone {
			log.Printf("Warning: %s: VMM (pid %d) may still be running after the stop-VM cleanup; keeping its 9P servers", name, pid)
			return nil
		}
		c.stopP9Servers(name)
		return nil
	})
	cleanup.Register("stop VM", func() error {
		stopErr = vm.Stop(context.Background())
		return stopErr
	})
}

// PersistRunningState flips the metadata to Running, persists the PID
// (see vz/orchestrator.go for why this assignment is kept explicit
// despite the aliasing through CreateVM), re-saves, and registers the
// c.vms map removal cleanup.
func (b *fcStarter) PersistRunningState(_ context.Context, metaRaw orchestrator.MetadataHandle, vmRaw orchestrator.VMHandle, cleanup *backend.Cleanup) error {
	meta := metaRaw.(*fcMetaHandle).meta
	vm := vmRaw.(fcVMHandle).vm

	meta.Status = config.StatusRunning
	meta.PID = vm.meta.PID
	if err := meta.Save(b.c.cfg.InstanceDir); err != nil {
		return fmt.Errorf("failed to save metadata: %w", err)
	}

	b.c.mu.Lock()
	b.c.vms[meta.Name] = vm
	b.c.mu.Unlock()
	shedName := meta.Name
	cleanup.Register("remove from vms map", func() error {
		b.c.mu.Lock()
		defer b.c.mu.Unlock()
		delete(b.c.vms, shedName)
		return nil
	})
	// SetupCredentials, later in the sequence, opens the shed's message
	// channel; a failure after it must not leave the channel behind for the
	// next shed created under this name. A no-op when no channel was opened.
	cleanup.Register("stop message channel", func() error {
		b.c.credMgr.StopListener(shedName)
		return nil
	})
	return nil
}

// RestoreStoppedMetadata rewrites the persisted metadata back to
// Stopped/PID=0 so a post-PersistRunningState failure doesn't leave
// disk lying. The orchestrator wires this in as a cleanup BEFORE
// StartVM (so LIFO runs it AFTER "stop VM" has unwound); see
// orchestrator/start.go for the ordering rationale.
//
// Defensive check mirrors the VZ sibling: if "stop VM" couldn't
// actually kill firecracker, refuse to clear the PID. GetShed's
// lazy-staleness is a better backstop than a force-cleared
// lying-Stopped state.
func (b *fcStarter) RestoreStoppedMetadata(metaRaw orchestrator.MetadataHandle) error {
	meta := metaRaw.(*fcMetaHandle).meta
	if meta.PID > 0 && vmutil.IsProcessAlive(meta.PID) {
		owns, err := isThisVMsProcess(meta.PID, instanceAPISocketPath(b.c.cfg.SocketDir, meta.Name))
		if err != nil {
			return fmt.Errorf("cannot verify pid %d after stop-VM cleanup of %s; leaving metadata as-is: %w", meta.PID, meta.Name, err)
		}
		if owns {
			return fmt.Errorf("firecracker still alive (pid %d) after stop-VM cleanup; leaving metadata as-is for GetShed staleness check", meta.PID)
		}
	}
	meta.Status = config.StatusStopped
	meta.PID = 0
	return meta.Save(b.c.cfg.InstanceDir)
}

// MountLocalDir starts a 9P server and mounts it in the guest for each project
// directory when meta.ProjectMounts is set. Mounts don't persist across
// firecracker restarts; this is the start-time refresh.
func (b *fcStarter) MountLocalDir(ctx context.Context, metaRaw orchestrator.MetadataHandle, _ orchestrator.VMHandle) error {
	meta := metaRaw.(*fcMetaHandle).meta
	if len(meta.ProjectMounts) == 0 {
		return nil
	}
	agent := b.c.newAgentClient(meta.Name)
	bridgeIP := b.c.netMgr.Gateway()
	for _, m := range meta.ProjectMounts {
		root, err := b.c.exportRoot(meta.Name, exportProject, m.Target)
		if err != nil {
			b.c.stopP9Servers(meta.Name)
			return fmt.Errorf("failed to start 9P server on start for %s: %w", m.Source, err)
		}
		srv, err := b.c.startP9Server(meta.Name, bridgeIP, meta.IPAddress, root, m.Source, m.Target, m.ReadOnly)
		if err != nil {
			b.c.stopP9Servers(meta.Name)
			return fmt.Errorf("failed to start 9P server on start for %s: %w", m.Source, err)
		}
		tag := config.ProjectMountTagForTarget(m.Target)
		if err := b.c.mount9PInGuestWithRetry(ctx, agent, srv.Addr(), m.Target, m.ReadOnly, tag); err != nil {
			b.c.stopP9Servers(meta.Name)
			return fmt.Errorf("failed to mount 9P in guest on start for %s: %w", m.Source, err)
		}
	}
	return nil
}

// SetupCredentials re-mounts configured credentials via 9P.
// Best-effort (the credentials manager itself log-and-continues
// per credential). The server mounts are the ones pinned before boot.
func (b *fcStarter) SetupCredentials(ctx context.Context, metaRaw orchestrator.MetadataHandle, _ orchestrator.VMHandle) {
	meta := metaRaw.(*fcMetaHandle).meta
	dirCreds := b.c.pinnedServerMounts(meta.Name)
	agent := b.c.newAgentClient(meta.Name)
	b.c.credMgr.SetupCredentials(ctx, agent, meta.Name, dirCreds, b.c.mount9PCredentialFunc(meta.Name), vmutil.BusIdentityOf(meta.Owner, meta.User, meta.CreatedAt))
}

// RunStartupHook runs ONLY the `startup` hook from provision.yaml
// (runInstall=false). Best-effort.
func (b *fcStarter) RunStartupHook(ctx context.Context, metaRaw orchestrator.MetadataHandle, _ orchestrator.VMHandle) {
	meta := metaRaw.(*fcMetaHandle).meta
	agent := b.c.newAgentClient(meta.Name)
	provisioner := vmutil.NewProvisioner(agent, meta.Name)
	provisioner.SetWorkDir(meta.LandingDir)
	provisioner.SetAddDirs(config.ProjectAddDirTargets(meta.ProjectMounts, meta.LandingDir))
	provisioner.SetOutput(os.Stdout, os.Stderr)
	cfg, err := provisioner.LoadConfig(ctx)
	if err != nil {
		log.Printf("Warning: failed to load provisioning config: %v", err)
		return
	}
	if err := provisioner.RunProvisioning(ctx, cfg, false); err != nil {
		log.Printf("Warning: startup hook failed: %v", err)
	}
}

// ToShedResult mirrors fcCreator.ToShedResult.
func (b *fcStarter) ToShedResult(metaRaw orchestrator.MetadataHandle) *config.Shed {
	return metadataToShed(metaRaw.(*fcMetaHandle).meta)
}
