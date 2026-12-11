//go:build linux
// +build linux

package firecracker

import (
	"context"
	"errors"
	"fmt"
	"net"
	"strings"

	"github.com/charliek/shed/internal/backend"
	"github.com/charliek/shed/internal/config"
	"github.com/charliek/shed/internal/vmutil"
)

// Compile-time check that FirecrackerBackend implements backend.Backend.
var _ backend.Backend = (*FirecrackerBackend)(nil)

// Compile-time check that FirecrackerBackend stamps snapshots for the start-up pass.
var _ backend.SnapshotStamper = (*FirecrackerBackend)(nil)

// Compile-time check that FirecrackerBackend counts the records its listing skips.
var _ backend.CountingLister = (*FirecrackerBackend)(nil)

// Compile-time check: the network routes read the gate through the backend
// the server holds, and a gated create is checked before it streams.
var (
	_ backend.GateReporter      = (*FirecrackerBackend)(nil)
	_ backend.NetworkPrechecker = (*FirecrackerBackend)(nil)
)

// Compile-time check: `shed provision` is offered.
var _ backend.Provisioner = (*FirecrackerBackend)(nil)

// FirecrackerBackend implements backend.Backend using Firecracker VMs.
type FirecrackerBackend struct {
	client *Client
}

// NewBackend creates a new FirecrackerBackend wrapping the given Client.
func NewBackend(client *Client) *FirecrackerBackend {
	return &FirecrackerBackend{client: client}
}

// Type returns the backend type identifier.
func (b *FirecrackerBackend) Type() backend.Type {
	return backend.TypeFirecracker
}

// Close releases any resources held by the backend.
func (b *FirecrackerBackend) Close() error {
	return b.client.Close()
}

// CreateShed creates a new shed with the given configuration.
func (b *FirecrackerBackend) CreateShed(ctx context.Context, req config.CreateShedRequest) (*config.Shed, error) {
	return b.client.CreateShed(ctx, req)
}

// GetShed returns a shed by name, or an error if not found.
func (b *FirecrackerBackend) GetShed(ctx context.Context, name string) (*config.Shed, error) {
	return b.client.GetShed(ctx, name)
}

// ListSheds returns all sheds managed by this backend.
func (b *FirecrackerBackend) ListSheds(ctx context.Context) ([]config.Shed, error) {
	return b.client.ListSheds(ctx)
}

// ListShedsCounting is ListSheds that also says how many shed records it
// could not read and left out (see backend.CountingLister).
func (b *FirecrackerBackend) ListShedsCounting(ctx context.Context) ([]config.Shed, int, error) {
	return b.client.listSheds(ctx)
}

// DeleteShed removes a shed (destroy semantics — see backend.DeleteShed).
func (b *FirecrackerBackend) DeleteShed(ctx context.Context, name string) error {
	return b.client.DeleteShed(ctx, name)
}

// StartShed starts a stopped shed.
func (b *FirecrackerBackend) StartShed(ctx context.Context, name string) (*config.Shed, error) {
	return b.client.StartShed(ctx, name)
}

// StopShed stops a running shed.
func (b *FirecrackerBackend) StopShed(ctx context.Context, name string) (*config.Shed, error) {
	return b.client.StopShed(ctx, name)
}

// AssignUser gives a shed with no user and no service client to a user.
func (b *FirecrackerBackend) AssignUser(ctx context.Context, name string, req config.AssignShedRequest) (*config.Shed, error) {
	return b.client.AssignUser(ctx, name, req)
}

// StampSnapshotUser records the user of a snapshot with none (the start-up
// pass of a server with one user; see backend.SnapshotStamper).
func (b *FirecrackerBackend) StampSnapshotUser(ctx context.Context, name, user string) (*config.Snapshot, error) {
	return b.client.StampSnapshotUser(ctx, name, user)
}

// ResetShed wipes and recreates a stopped shed's writable upper layer.
func (b *FirecrackerBackend) ResetShed(ctx context.Context, name string) (*config.Shed, error) {
	return b.client.ResetShed(ctx, name)
}

// BeginProvision admits `shed provision` on a running shed
// (backend.Provisioner).
func (b *FirecrackerBackend) BeginProvision(ctx context.Context, name string) (backend.ProvisionRun, error) {
	return b.client.BeginProvision(ctx, name)
}

// GateCredentialLines are the shed's gate credentials
// (backend.GateCredentialReporter).
func (b *FirecrackerBackend) GateCredentialLines(sh *config.Shed) []config.ShedGateCredential {
	return b.client.GateCredentialLines(sh)
}

// CAReady is false for a running gated shed whose rules terminate a host
// while no CA is held for it (backend.CAReporter).
func (b *FirecrackerBackend) CAReady(sh *config.Shed) bool {
	return b.client.GateCredentials().CAReady(sh)
}

// GateShedState is the gate's state for a running gated shed
// (backend.GateReporter).
func (b *FirecrackerBackend) GateShedState(sh *config.Shed) (state, reason string, ok bool) {
	return b.client.GateShedState(sh)
}

// GateAuditPath is the gate's audit log (backend.GateReporter).
func (b *FirecrackerBackend) GateAuditPath(sh *config.Shed) string {
	return b.client.GateAuditPath(sh)
}

// PrecheckNetwork says whether a create's network mode can be enforced now
// (backend.NetworkPrechecker).
func (b *FirecrackerBackend) PrecheckNetwork(ctx context.Context, mode string) (func(), error) {
	return b.client.PrecheckNetwork(ctx, mode)
}

// ListSessions returns all tmux sessions in a shed.
func (b *FirecrackerBackend) ListSessions(ctx context.Context, shedName string) ([]config.Session, error) {
	meta, err := b.loadChecked(ctx, shedName)
	if err != nil {
		return nil, err
	}

	if meta.Status != config.StatusRunning {
		return nil, config.ErrShedNotRunningSentinel
	}

	agent := b.client.newCheckedAgentClient(meta)

	var output strings.Builder
	opts := backend.ExecOptions{
		Cmd:    []string{"tmux", "list-sessions", "-F", "#{session_name}:#{session_created}:#{session_attached}:#{session_windows}"},
		Stdout: vmutil.NopWriteCloser(&output),
		TTY:    false,
	}

	if err := agent.Exec(ctx, opts); err != nil {
		if strings.Contains(err.Error(), "no server running") {
			return []config.Session{}, nil
		}
		var exitErr *vmutil.ExitError
		if errors.As(err, &exitErr) && exitErr.Code == 1 {
			return []config.Session{}, nil
		}
		return nil, fmt.Errorf("failed to list sessions: %w", err)
	}

	sessions := []config.Session{}
	lines := strings.Split(strings.TrimSpace(output.String()), "\n")
	for _, line := range lines {
		if line == "" {
			continue
		}
		parts := strings.SplitN(line, ":", 4)
		if len(parts) < 4 {
			continue
		}

		sessions = append(sessions, config.Session{
			Name:     parts[0],
			ShedName: shedName,
			Attached: parts[2] == "1",
		})
	}

	return sessions, nil
}

// KillSession terminates a tmux session in a shed.
func (b *FirecrackerBackend) KillSession(ctx context.Context, shedName, sessionName string) error {
	meta, err := b.loadChecked(ctx, shedName)
	if err != nil {
		return err
	}

	if meta.Status != config.StatusRunning {
		return config.ErrShedNotRunningSentinel
	}

	agent := b.client.newCheckedAgentClient(meta)

	opts := backend.ExecOptions{
		Cmd: []string{"tmux", "kill-session", "-t", sessionName},
		TTY: false,
	}

	if err := agent.Exec(ctx, opts); err != nil {
		if strings.Contains(err.Error(), "no server running") {
			return config.ErrSessionNotFoundSentinel
		}
		if strings.Contains(err.Error(), "session not found") {
			return config.ErrSessionNotFoundSentinel
		}
		return fmt.Errorf("failed to kill session: %w", err)
	}

	return nil
}

// Exec executes a command in a shed with the given options.
func (b *FirecrackerBackend) Exec(ctx context.Context, shedName string, opts backend.ExecOptions) error {
	// The shed actually dialed is the one checked: the API server's earlier
	// lookups may have seen a shed since deleted and recreated by another
	// caller under this name.
	meta, err := b.loadChecked(ctx, shedName)
	if err != nil {
		return err
	}

	if meta.Status != config.StatusRunning {
		return config.ErrShedNotRunningSentinel
	}

	// Non-empty argv is passed through verbatim: the agent execs argv[0] with
	// argv[1:] directly. The caller decides whether opts.Cmd is direct argv
	// or a shell wrapper. Today's callers:
	//   - SSH session path (internal/sshd/session.go) wraps in `bash -lc <raw>`
	//     so raw SSH from IDE clients gets POSIX-shell semantics and login PATH
	//     (#131). `shed exec`'s argv-literal contract is preserved because the
	//     CLI single-quote-wraps each argv element before SSH (single-quoted
	//     text is literal under bash reparse — that is the security gate; see
	//     cmd/shed/console.go:validateAndQuoteArgs).
	//   - Provisioning hooks (internal/vmutil/provisioning.go) build their own
	//     `bash --login -c <script>` argv directly and bypass sshd entirely.
	// Empty argv still defaults to an interactive login shell for `shed console`.
	if len(opts.Cmd) == 0 {
		opts.Cmd = []string{"/bin/bash", "--login"}
	}

	agent := b.client.newCheckedAgentClient(meta)
	return agent.Exec(ctx, opts)
}

// loadChecked loads a shed's metadata for an operation that reaches into its
// running VM (exec, sessions) and checks it against the identity the context
// requires (checkIdentity): the agent dialed afterwards is that shed's. A
// missing shed is config.ErrShedNotFoundSentinel.
func (b *FirecrackerBackend) loadChecked(ctx context.Context, name string) (*Metadata, error) {
	meta, err := LoadMetadata(b.client.cfg.InstanceDir, name)
	if err != nil {
		if errors.Is(err, ErrInstanceNotFound) {
			return nil, fmt.Errorf("%w: %s", config.ErrShedNotFoundSentinel, name)
		}
		return nil, err
	}
	if err := checkIdentity(ctx, name, meta); err != nil {
		return nil, err
	}
	return meta, nil
}

// DialService opens a TCP connection to a port inside a running shed's VM.
func (b *FirecrackerBackend) DialService(ctx context.Context, shedName string, port uint16) (net.Conn, error) {
	return b.client.DialService(ctx, shedName, port)
}

// ListImages returns available Firecracker image variants from config
// and the blob store.
func (b *FirecrackerBackend) ListImages(_ context.Context) ([]config.ImageInfo, error) {
	return b.client.ListImages()
}

// InspectImage returns full details for a tag or digest.
func (b *FirecrackerBackend) InspectImage(_ context.Context, tagOrDigest string) (config.ImageInspectResponse, error) {
	return b.client.InspectImage(tagOrDigest)
}

// TagImage points newTag at the digest currently held by srcTagOrDigest.
func (b *FirecrackerBackend) TagImage(_ context.Context, src, dst string) error {
	return b.client.TagImage(src, dst)
}

// PullImage pulls a Docker reference into the blob store under the named tag.
func (b *FirecrackerBackend) PullImage(ctx context.Context, dockerRef, tag, platform string, withLayers bool) (string, error) {
	return b.client.PullImage(ctx, dockerRef, tag, platform, withLayers)
}

// PushImage uploads the manifest held by tagOrDigest to dstRef.
func (b *FirecrackerBackend) PushImage(ctx context.Context, tagOrDigest, dstRef string) error {
	return b.client.PushImage(ctx, tagOrDigest, dstRef)
}

// DeleteImage removes a tag.
func (b *FirecrackerBackend) DeleteImage(_ context.Context, name string) error {
	return b.client.DeleteImage(name)
}

// PruneImages removes blobs not protected by any shed/snapshot.
func (b *FirecrackerBackend) PruneImages(_ context.Context, dryRun bool) ([]config.ImageInfo, error) {
	return b.client.PruneImages(dryRun)
}

// DiskUsage returns disk-usage information for the Firecracker server.
func (b *FirecrackerBackend) DiskUsage(ctx context.Context) (config.DiskUsage, error) {
	return b.client.DiskUsage(ctx)
}

// Prune runs the disk cleanup pass. See backend.PruneOptions for semantics.
func (b *FirecrackerBackend) Prune(ctx context.Context, opts backend.PruneOptions) (config.PruneReport, error) {
	return b.client.Prune(ctx, opts)
}

// CreateSnapshot captures a stopped shed's rootfs as a named, immutable artifact.
func (b *FirecrackerBackend) CreateSnapshot(ctx context.Context, req config.SnapshotCreateRequest) (*config.Snapshot, error) {
	return b.client.CreateSnapshot(ctx, req)
}

// ListSnapshots returns all snapshots stored on this server.
func (b *FirecrackerBackend) ListSnapshots(ctx context.Context) ([]config.Snapshot, error) {
	return b.client.ListSnapshots(ctx)
}

// ListSnapshotsCounting is ListSnapshots that also says how many snapshot
// records it could not read and left out (see backend.CountingSnapshotLister).
func (b *FirecrackerBackend) ListSnapshotsCounting(ctx context.Context) ([]config.Snapshot, int, error) {
	return b.client.ListSnapshotsCounting(ctx)
}

// GetSnapshot returns a snapshot by name.
func (b *FirecrackerBackend) GetSnapshot(ctx context.Context, name string) (*config.Snapshot, error) {
	return b.client.GetSnapshot(ctx, name)
}

// DeleteSnapshot removes a snapshot.
func (b *FirecrackerBackend) DeleteSnapshot(ctx context.Context, name string) error {
	return b.client.DeleteSnapshot(ctx, name)
}
