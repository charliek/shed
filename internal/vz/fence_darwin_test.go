//go:build darwin

package vz

// The VZ fence wired into the client (plan 044 C4), darwin only, with no
// real VM: vfkit is a script that records its argv, the helper API and the
// process facts of the helper are fakes (fence_fakes_test.go).

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"testing"
	"time"

	"github.com/charliek/shed/internal/api"
	"github.com/charliek/shed/internal/backend"
	"github.com/charliek/shed/internal/config"
	"github.com/charliek/shed/internal/gate"
	"github.com/charliek/shed/internal/vmimage"
	"github.com/charliek/shed/internal/vznet/helper"
)

// pinnedVfkitArgs is the vfkit command line of a shed built from a
// synthetic image, every element spelled out: vm_test's checks look for
// pieces, this pins the whole line, so an open shed's is byte for byte what
// it was before plan 044.
func pinnedVfkitArgs(t *testing.T, cfg *config.VZConfig, meta *Metadata, kernelCmdline, nic string) []string {
	t.Helper()
	_, kernel, initrd, err := vmimage.NewManager(cfg, nil).ResolveImageBlobs(meta.LowerDigest)
	if err != nil {
		t.Fatal(err)
	}
	lower, err := vmimage.NewManager(cfg, nil).ResolveManifestLower(context.Background(), meta.LowerDigest)
	if err != nil {
		t.Fatal(err)
	}
	console := filepath.Join(cfg.InstanceDir, meta.Name, "console.log")
	args := []string{
		"--cpus", "2",
		"--memory", "4096",
		"--kernel", kernel,
		"--initrd", initrd,
		"--kernel-cmdline", kernelCmdline,
		"--device", "virtio-blk,path=" + meta.RootfsPath,
		"--device", "virtio-blk,path=" + lower + ",readonly",
		"--device", nic,
		"--device", "virtio-serial,logFilePath=" + console,
		"--device", "virtio-fs,sharedDir=/Users/someone/app,mountTag=" + config.ProjectMountTagForTarget("/home/shed/app"),
	}
	for _, port := range []uint32{1024, 1026, 1028} {
		args = append(args, "--device", fmt.Sprintf("virtio-vsock,port=%d,socketURL=%s,connect", port, filepath.Join(cfg.SocketDir, fmt.Sprintf("%s-%d.sock", meta.Name, port))))
	}
	return args
}

// V2, criterion 3: an open shed's vfkit command line is pinned byte for
// byte (vmnet's NAT, shed.mtu from guest_mtu); a restricted shed's is the
// same but for its NIC (the helper's socket and the guest MAC) and no
// shed.mtu.
func TestVfkitArgsPinned(t *testing.T) {
	imagesDir, digest := setupBlobForTest(t)
	cfg := &config.VZConfig{
		ImagesDir: imagesDir, InstanceDir: "/i", SocketDir: "/tmp/sockets",
		ConsolePort: 1024, NotifyPort: 1026, TCPProxyPort: 1028, GuestMTU: 1400,
	}
	meta := &Metadata{
		Name: "box", CPUs: 2, MemoryMB: 4096, RootfsPath: "/u/box/upper.ext4", LowerDigest: digest,
		ProjectMounts: []config.MountConfig{{Source: "/Users/someone/app", Target: "/home/shed/app"}},
	}
	open := &VM{meta: meta, cfg: cfg}
	got, err := open.buildVfkitArgs()
	if err != nil {
		t.Fatal(err)
	}
	want := pinnedVfkitArgs(t, cfg, meta, "console=hvc0 init=/sbin/init shed.name=box shed.upper=/dev/vda shed.lower=/dev/vdb shed.mtu=1400", "virtio-net,nat")
	if !slices.Equal(got, want) {
		t.Fatalf("open vfkit args\n got %q\nwant %q", got, want)
	}

	mac := fenceGuestMAC("box", fenceT0)
	nic := fenceNICArg(fenceSocketDir(cfg.SocketDir, fenceKey("box", fenceT0)), mac)
	restricted := &VM{meta: meta, cfg: cfg, nicArg: nic}
	got, err = restricted.buildVfkitArgs()
	if err != nil {
		t.Fatal(err)
	}
	want = pinnedVfkitArgs(t, cfg, meta, "console=hvc0 init=/sbin/init shed.name=box shed.upper=/dev/vda shed.lower=/dev/vdb", nic)
	if !slices.Equal(got, want) {
		t.Fatalf("restricted vfkit args\n got %q\nwant %q", got, want)
	}
	if !strings.HasPrefix(nic, "virtio-net,unixSocketPath=/tmp/sockets/n/") || !strings.HasSuffix(nic, "/nic.sock,mac="+mac.String()) {
		t.Errorf("NIC %q", nic)
	}
}

// clientEnv is a Client whose fence runs over fakes, with a fake vfkit (a
// script that writes its argv and sleeps).
type clientEnv struct {
	*fenceEnv
	c        *Client
	cfg      *config.VZConfig
	digest   string
	argsFile string
	paths    atomic.Int32
	// vfkitStarts counts vfkit process starts (VM.Start's start of the
	// process), whatever the process then does.
	vfkitStarts atomic.Int32
}

func newClientEnv(t *testing.T, srv *config.ServerConfig) *clientEnv {
	t.Helper()
	root := t.TempDir()
	procs := newFakeProcs()
	procs.fallback = helper.SystemProcs()
	fe := newFenceEnvAt(t, root, srv, procs, nil)
	imagesDir, digest := setupBlobForTest(t)
	argsFile := filepath.Join(root, "vfkit-args")
	script := filepath.Join(root, "vfkit")
	q := shellQuote(argsFile)
	qtmp := shellQuote(argsFile + ".tmp")
	if err := os.WriteFile(script, []byte("#!/bin/sh\nprintf '%s\\n' \"$@\" > "+qtmp+" && mv "+qtmp+" "+q+"\n[ \"$1\" = prime ] && exit 0\nexec sleep 30\n"), 0o755); err != nil {
		t.Fatal(err)
	}
	// The first exec of a new script can wait on macOS's policy check for
	// longer than the 1 s start timeout below, and the fake vfkit would be
	// stopped before it wrote its argv: run it once now.
	if out, err := exec.Command(script, "prime").CombinedOutput(); err != nil {
		t.Fatalf("priming the fake vfkit: %v: %s", err, out)
	}
	if err := os.Remove(argsFile); err != nil {
		t.Fatal(err)
	}
	cfg := &config.VZConfig{
		VfkitPath: script, ImagesDir: imagesDir, InstanceDir: fe.f.cfg.InstanceDir, SocketDir: fe.f.cfg.SocketDir,
		UppersDir: filepath.Join(root, "uppers"), SnapshotsDir: filepath.Join(root, "snapshots"),
		ConsolePort: 1024, NotifyPort: 1026, TCPProxyPort: 1028, GuestMTU: 1400,
		StartTimeout: config.Duration(time.Second), StopTimeout: config.Duration(200 * time.Millisecond),
	}
	c, _ := newResumeTestClient(t, cfg, nil)
	c.serverCfg = srv
	f := fe.f
	c.rules = f.cfg.Rules // one catalog, as NewClient gives the client and its fence
	f.shedInfo = c.fenceShedInfo
	f.markStopped = c.fenceMarkStopped
	f.lock = c.acquireCreateLock
	f.tryLock = c.shedLocks.TryAcquire
	f.cfg.VsockPorts = c.vsockPorts()
	// Real processes (the fake vfkit) are signalled for real.
	fakeSignal := f.signal
	f.signal = func(pid int, sig syscall.Signal) error {
		if _, err := procs.fallback.StartTime(pid); err == nil {
			procs.mu.Lock()
			_, fake := procs.procs[pid]
			procs.mu.Unlock()
			if !fake {
				// Counted with the fake ones, once.
				fe.mu.Lock()
				fe.signals = append(fe.signals, fmt.Sprintf("%d:%s", pid, sig))
				fe.mu.Unlock()
				return syscall.Kill(pid, sig)
			}
		}
		return fakeSignal(pid, sig)
	}
	c.fence = f
	e := &clientEnv{fenceEnv: fe, c: c, cfg: cfg, digest: digest, argsFile: argsFile}
	prev := restrictedPathCheck
	restrictedPathCheck = func(dir, name string, ports []uint32) error {
		e.paths.Add(1)
		return prev(dir, name, ports)
	}
	t.Cleanup(func() { restrictedPathCheck = prev })
	prevStart := startVfkitProcess
	startVfkitProcess = func(cmd *exec.Cmd) error {
		e.vfkitStarts.Add(1)
		return prevStart(cmd)
	}
	t.Cleanup(func() { startVfkitProcess = prevStart })
	return e
}

// shellQuote single-quotes s for sh.
func shellQuote(s string) string {
	return "'" + strings.ReplaceAll(s, "'", `'\''`) + "'"
}

// vfkitArgs is the fake vfkit's argv, one per line, once it wrote it.
func (e *clientEnv) vfkitArgs() []byte {
	e.t.Helper()
	waitFor(e.t, "the fake vfkit's argv", func() bool { return exists(e.argsFile) })
	b, err := os.ReadFile(e.argsFile)
	if err != nil {
		e.t.Fatal(err)
	}
	return b
}

// writeShed writes a shed's metadata in mode, stopped.
func (e *clientEnv) writeShed(name, mode string) *Metadata {
	e.t.Helper()
	upper := filepath.Join(e.cfg.UppersDir, name, "upper.ext4")
	if err := os.MkdirAll(filepath.Dir(upper), 0o755); err != nil {
		e.t.Fatal(err)
	}
	if err := os.WriteFile(upper, nil, 0o644); err != nil {
		e.t.Fatal(err)
	}
	meta := &Metadata{
		Name: name, ID: "id-" + name, Status: config.StatusStopped, CreatedAt: fenceT0, Backend: config.BackendVZ,
		CPUs: 2, MemoryMB: 512, RootfsPath: upper, UpperPath: upper, LowerDigest: e.digest, NetworkProfile: mode,
	}
	if restrictedMode(mode) {
		meta.GuestMAC = fenceGuestMAC(name, fenceT0).String()
	}
	if err := meta.Save(e.cfg.InstanceDir); err != nil {
		e.t.Fatal(err)
	}
	return meta
}

// work is every count of the fence's seams.
func (e *clientEnv) work() string {
	e.mu.Lock()
	signals := len(e.signals)
	e.mu.Unlock()
	return fmt.Sprintf("launch %d adopt %d scutil %d paths %d signals %d records %v sockets %v",
		e.helpers.launchN.Load(), e.helpers.adoptN.Load(), e.scutilN.Load(), e.paths.Load(), signals,
		exists(e.f.cfg.RecordsDir), exists(filepath.Join(e.cfg.SocketDir, fenceSocketsDirName)))
}

const noWork = "launch 0 adopt 0 scutil 0 paths 0 signals 0 records false sockets false"

// V2, criterion 3: an open shed's start, stop, delete and status reads, and
// the start hook with no records, make no call into the fence: no helper
// launch or adoption, no record, no socket directory, no resolver read, no
// path check, no signal.
func TestOpenShedDoesNoFenceWork(t *testing.T) {
	e := newClientEnv(t, nil)
	meta := e.writeShed("plain", config.NetworkProfileOpen)
	e.c.StartNetworkFence(e.ctx, "this-build")
	cleanup := &backend.Cleanup{}
	vm := CreateVM(meta, e.cfg)
	if _, err := e.c.startVM(e.ctx, meta, vm, cleanup, true); err == nil {
		t.Fatal("the fake vfkit passed a health check")
	}
	cleanup.Run()
	args := e.vfkitArgs()
	if !strings.Contains(string(args), "virtio-net,nat\n") || !strings.Contains(string(args), "shed.mtu=1400") {
		t.Errorf("open vfkit args:\n%s", args)
	}
	if _, err := e.c.GetShed(e.ctx, "plain"); err != nil {
		t.Fatal(err)
	}
	if _, err := e.c.StopShed(e.ctx, "plain"); !errors.Is(err, config.ErrShedNotRunningSentinel) {
		t.Fatalf("stop: %v", err)
	}
	if err := e.c.DeleteShed(e.ctx, "plain"); err != nil {
		t.Fatal(err)
	}
	if got := e.work(); got != noWork {
		t.Errorf("an open shed did fence work: %s", got)
	}
}

// V14 through the client: a restricted start launches the helper before
// vfkit, gives vfkit the helper's socket and the guest's MAC (no NAT, no
// shed.mtu), and a failed start's cleanup tears all of it down.
func TestRestrictedStartThroughTheClient(t *testing.T) {
	e := newClientEnv(t, nil)
	meta := e.writeShed("iso", config.NetworkProfileIsolated)
	cleanup := &backend.Cleanup{}
	vm := CreateVM(meta, e.cfg)
	_, err := e.c.startVM(e.ctx, meta, vm, cleanup, true)
	if err == nil {
		t.Fatal("the fake vfkit passed a health check")
	}
	if n := e.vfkitStarts.Load(); n != 1 {
		t.Errorf("vfkit started %d times, want once", n)
	}
	args := e.vfkitArgs()
	nic := fenceNICArg(e.socketDir("iso", fenceT0), fenceGuestMAC("iso", fenceT0))
	if !strings.Contains(string(args), nic+"\n") || strings.Contains(string(args), "virtio-net,nat") || strings.Contains(string(args), "shed.mtu") {
		t.Errorf("restricted vfkit args:\n%s", args)
	}
	rec, rerr := readFenceRecord(e.recordPath("iso", fenceT0))
	if rerr != nil || rec.Vfkit == nil || rec.Vfkit.NICArg != nic || rec.Holder == nil {
		t.Fatalf("record at the health wait: %+v (%v)", rec, rerr)
	}
	if conn := e.helpers.conn(rec.Holder.PID); conn.vfkit == nil || conn.vfkit.PID != rec.Vfkit.PID {
		t.Error("vfkit's identity did not reach the holder before the health wait")
	}
	cleanup.Run()
	if exists(e.recordPath("iso", fenceT0)) || exists(e.socketDir("iso", fenceT0)) || e.procs.alive(rec.Holder.PID) {
		t.Error("the failed start left the helper, its record or its sockets")
	}
	if e.paths.Load() != 1 {
		t.Errorf("path checks %d", e.paths.Load())
	}
}

// A restricted start whose helper never applies its state fails 503 within
// the bound and never spawns vfkit (no NAT fallback).
// Criterion 8, the VZ side: a restricted create whose helper never reaches
// policy_active fails its StartVM step with the sentinel (the API's 503
// and the streamed create's error event, TestCreateFenceNeverActive), and
// the create's rollback leaves nothing: no vfkit spawned, the holder and
// its child gone, no record, no socket directory, no fence entry.
func TestRestrictedCreatePolicyNeverActiveLeavesNothing(t *testing.T) {
	if !config.VZFenceInBuild {
		t.Skip("the restricted modes need the VZ network helper (darwin/arm64)")
	}
	e := newClientEnv(t, nil)
	meta := e.writeShed("iso", config.NetworkProfileIsolated)
	e.helpers.prepare = func(c *fakeConn) { c.inactive = true }
	cleanup := &backend.Cleanup{}
	_, err := (&vzCreator{c: e.c}).StartVM(e.ctx, &vzMetaHandle{meta: meta}, nil, nil, cleanup)
	if !errors.Is(err, config.ErrNetworkEnforcementUnavailableSentinel) {
		t.Fatalf("err = %v", err)
	}
	rec, rerr := readFenceRecord(e.recordPath("iso", fenceT0))
	if rerr != nil || rec.Holder == nil {
		t.Fatalf("the launch's record before the rollback: %v", rerr)
	}
	cleanup.Run()
	if n := e.vfkitStarts.Load(); n != 0 || exists(e.argsFile) {
		t.Errorf("vfkit was started (%d)", n)
	}
	if e.procs.alive(rec.Holder.PID) || (rec.Child != nil && e.procs.alive(rec.Child.PID)) {
		t.Error("the helper is left running")
	}
	if exists(e.recordPath("iso", fenceT0)) || exists(e.socketDir("iso", fenceT0)) || e.entryState("iso", fenceT0) != -1 {
		t.Error("a record, socket directory or entry is left")
	}
	if e.c.restrictedUnverified(meta, false) {
		t.Error("the shed is reported unverified after a clean rollback")
	}
}

func TestRestrictedStartPolicyNeverActive(t *testing.T) {
	e := newClientEnv(t, nil)
	meta := e.writeShed("iso", config.NetworkProfileNone)
	e.helpers.prepare = func(c *fakeConn) { c.inactive = true }
	cleanup := &backend.Cleanup{}
	_, err := e.c.startVM(e.ctx, meta, CreateVM(meta, e.cfg), cleanup, true)
	if !errors.Is(err, config.ErrNetworkEnforcementUnavailableSentinel) {
		t.Fatalf("err = %v", err)
	}
	if n := e.vfkitStarts.Load(); n != 0 || exists(e.argsFile) {
		t.Errorf("vfkit was started (%d)", n)
	}
	cleanup.Run()
	if exists(e.recordPath("iso", fenceT0)) {
		t.Error("record left")
	}
}

// P2 through the client: a kept teardown makes the shed's status error
// with the fixed reason, refuses its start and snapshot (503), and its
// delete never removes the shed while the helper is not verified gone.
func TestKeptTeardownThroughTheClient(t *testing.T) {
	e := newClientEnv(t, nil)
	meta := e.writeShed("iso", config.NetworkProfileIsolated)
	if err := e.f.launch(e.ctx, &fenceShed{Shed: metadataToShed(meta, ""), GuestMAC: fenceGuestMAC("iso", fenceT0)}); err != nil {
		t.Fatal(err)
	}
	rec, _ := readFenceRecord(e.recordPath("iso", fenceT0))
	conn := e.helpers.conn(rec.Holder.PID)
	conn.stopErr = errors.New("stop: no answer")
	e.f.mu.Lock()
	e.f.entries[fenceKey("iso", fenceT0)].kill = func() {}
	e.f.mu.Unlock()
	if err := e.f.teardown(e.ctx, "iso", fenceT0, false); err == nil {
		t.Fatal("teardown verified")
	}
	sh, err := e.c.GetShed(e.ctx, "iso")
	if err != nil || sh.Status != config.StatusError || sh.StatusReason != config.StatusReasonNetworkUnverified {
		t.Fatalf("status %+v (%v)", sh, err)
	}
	if _, err := e.c.StartShed(e.ctx, "iso"); !errors.Is(err, config.ErrNetworkEnforcementUnavailableSentinel) {
		t.Errorf("start: %v", err)
	}
	if _, err := e.c.CreateSnapshot(e.ctx, config.SnapshotCreateRequest{Name: "snap", SourceShed: "iso"}); !errors.Is(err, config.ErrNetworkEnforcementUnavailableSentinel) {
		t.Errorf("snapshot: %v", err)
	}
	if _, err := e.c.ResetShed(e.ctx, "iso"); !errors.Is(err, config.ErrNetworkEnforcementUnavailableSentinel) {
		t.Errorf("reset: %v", err)
	}
	if !exists(meta.UpperPath) {
		t.Error("the upper was removed while the teardown is kept")
	}
	if err := e.c.DeleteShed(e.ctx, "iso"); !errors.Is(err, config.ErrNetworkEnforcementUnavailableSentinel) {
		t.Errorf("delete: %v", err)
	}
	if _, err := LoadMetadata(e.cfg.InstanceDir, "iso"); err != nil {
		t.Fatalf("the delete removed the shed: %v", err)
	}
	if !exists(e.recordPath("iso", fenceT0)) {
		t.Fatal("the record was removed")
	}
	// Once the holder is gone, the delete goes through and takes the
	// audit file with the shed.
	e.procs.kill(rec.Holder.PID)
	if err := e.c.DeleteShed(e.ctx, "iso"); err != nil {
		t.Fatal(err)
	}
	if exists(e.recordPath("iso", fenceT0)) || exists(filepath.Join(e.cfg.InstanceDir, "iso")) {
		t.Error("the delete left the record or the instance")
	}
}

// A stopped restricted shed whose teardown was kept (P2): a stop retries
// the teardown under the shed's lock (not "not running"), keeps the shed
// either way, and answers 503 while it still cannot be verified.
func TestStopRetriesAKeptTeardownOfAStoppedShed(t *testing.T) {
	e := newClientEnv(t, nil)
	meta := e.writeShed("iso", config.NetworkProfileIsolated)
	if err := e.f.launch(e.ctx, &fenceShed{Shed: metadataToShed(meta, ""), GuestMAC: fenceGuestMAC("iso", fenceT0)}); err != nil {
		t.Fatal(err)
	}
	rec, _ := readFenceRecord(e.recordPath("iso", fenceT0))
	conn := e.helpers.conn(rec.Holder.PID)
	conn.stopErr = errors.New("stop: no answer")
	e.f.mu.Lock()
	e.f.entries[fenceKey("iso", fenceT0)].kill = func() {}
	e.f.mu.Unlock()
	if err := e.f.teardown(e.ctx, "iso", fenceT0, false); err == nil {
		t.Fatal("teardown verified")
	}
	if _, err := e.c.StopShed(e.ctx, "iso"); !errors.Is(err, config.ErrNetworkEnforcementUnavailableSentinel) {
		t.Fatalf("stop with the teardown still unverified: %v", err)
	}
	if !exists(e.recordPath("iso", fenceT0)) {
		t.Fatal("the record was removed")
	}
	e.procs.kill(rec.Holder.PID)
	sh, err := e.c.StopShed(e.ctx, "iso")
	if err != nil || sh.Status != config.StatusStopped {
		t.Fatalf("stop once the holder is gone: %+v, %v", sh, err)
	}
	if exists(e.recordPath("iso", fenceT0)) {
		t.Error("the verified teardown left the record")
	}
	if _, err := LoadMetadata(e.cfg.InstanceDir, "iso"); err != nil {
		t.Fatalf("the stop removed the shed: %v", err)
	}
	if got, err := e.c.GetShed(e.ctx, "iso"); err != nil || got.Status != config.StatusStopped {
		t.Errorf("status after the retried stop: %+v, %v", got, err)
	}
	// Nothing kept any more: a stop is "not running" again.
	if _, err := e.c.StopShed(e.ctx, "iso"); !errors.Is(err, config.ErrShedNotRunningSentinel) {
		t.Errorf("a second stop: %v", err)
	}
}

// V15, criterion 3: while a restricted helper's adoption hangs, an open
// shed is served, and the restricted shed reads as P2's error.
func TestOpenServedWhileAdoptionHangs(t *testing.T) {
	e := newClientEnv(t, nil)
	e.writeShed("plain", config.NetworkProfileOpen)
	meta := e.writeShed("iso", config.NetworkProfileGated)
	if err := e.f.launch(e.ctx, &fenceShed{Shed: metadataToShed(meta, ""), GuestMAC: fenceGuestMAC("iso", fenceT0)}); err != nil {
		t.Fatal(err)
	}
	// The record survives a server restart; the new fence adopts it.
	e.f.mu.Lock()
	e.f.entries = map[string]*fenceEntry{}
	e.f.mu.Unlock()
	meta.Status, meta.PID = config.StatusRunning, os.Getpid()
	if err := meta.Save(e.cfg.InstanceDir); err != nil {
		t.Fatal(err)
	}
	prev := runningVfkit
	runningVfkit = func(pid int) bool { return pid == os.Getpid() }
	t.Cleanup(func() { runningVfkit = prev })
	release := make(chan struct{})
	t.Cleanup(func() { close(release) })
	e.helpers.setAdopt(func(context.Context, helper.Identity) (fenceConn, error) {
		<-release
		return nil, errors.New("fake: never answered")
	})
	e.f.adoptTimeout = time.Minute
	e.c.StartNetworkFence(e.ctx, "this-build")
	waitFor(t, "the adoption to hold iso's lock", func() bool {
		unlock, ok := e.c.shedLocks.TryAcquire("iso")
		if ok {
			unlock()
		}
		return !ok
	})
	done := make(chan error, 1)
	go func() {
		sh, err := e.c.GetShed(e.ctx, "plain")
		if err == nil && sh.Status != config.StatusStopped {
			err = fmt.Errorf("plain is %s", sh.Status)
		}
		if err == nil {
			_, err = e.c.StopShed(e.ctx, "plain")
			if errors.Is(err, config.ErrShedNotRunningSentinel) {
				err = nil
			}
		}
		done <- err
	}()
	select {
	case err := <-done:
		if err != nil {
			t.Fatal(err)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("an open shed waited for a restricted adoption")
	}
	sh, err := e.c.GetShed(e.ctx, "iso")
	if err != nil || sh.Status != config.StatusError || sh.StatusReason != config.StatusReasonNetworkUnverified {
		t.Errorf("iso under adoption: %+v (%v)", sh, err)
	}
}

// V17: the reporters are on *VZBackend and reach the API through the guard:
// a running gated shed's network route carries its fence and gate, its log
// route reads the shed's own audit file, and a shed in P2's error state is
// 503.
func TestNetworkRoutesThroughTheVZBackend(t *testing.T) {
	srv := &config.ServerConfig{Name: "test", DefaultBackend: config.BackendVZ, Network: &config.NetworkConfig{Gate: &config.GateConfig{Audit: true}}}
	e := newClientEnv(t, srv)
	srv.VZ = e.cfg
	meta := e.writeShed("box", config.NetworkProfileGated)
	if err := e.f.launch(e.ctx, &fenceShed{Shed: metadataToShed(meta, ""), GuestMAC: fenceGuestMAC("box", fenceT0)}); err != nil {
		t.Fatal(err)
	}
	e.f.started("box", fenceT0)
	meta.Status, meta.PID = config.StatusRunning, os.Getpid()
	if err := meta.Save(e.cfg.InstanceDir); err != nil {
		t.Fatal(err)
	}
	prev := runningVfkit
	runningVfkit = func(pid int) bool { return pid == os.Getpid() }
	t.Cleanup(func() { runningVfkit = prev })

	b := NewBackend(e.c)
	var _ backend.GateReporter = b
	var _ backend.FenceReporter = b
	var _ backend.NetworkPrechecker = b
	audit := b.GateAuditPath(metadataToShed(meta, ""))
	if audit != filepath.Join(e.cfg.InstanceDir, "box", fenceAuditFile) {
		t.Fatalf("audit path %q", audit)
	}
	l, err := gate.OpenAuditLog(audit, 0, 0)
	if err != nil {
		t.Fatal(err)
	}
	if err := l.Record(gate.Record{Event: gate.EventDecision, Shed: "box", ShedCreatedAt: fenceT0.Format(time.RFC3339Nano), Protocol: gate.ProtoTLS, Verdict: "deny", Reason: "not_in_rules", Host: "evil.example.test", Port: 443}); err != nil {
		t.Fatal(err)
	}
	l.Close()
	h := api.NewServer(b, srv, "", nil, nil).Router()
	get := func(path string) *httptest.ResponseRecorder {
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, path, nil))
		return rec
	}
	rec := get("/api/sheds/box/network")
	var resp config.ShedNetworkResponse
	if rec.Code != http.StatusOK || json.Unmarshal(rec.Body.Bytes(), &resp) != nil {
		t.Fatalf("network: %d %s", rec.Code, rec.Body)
	}
	if resp.Fence == nil || resp.Fence.State != config.FenceStateOpen || resp.Gate == nil || resp.Gate.State != config.GateStateLoaded {
		t.Errorf("network %+v %+v", resp.Fence, resp.Gate)
	}
	rec = get("/api/sheds/box/network/log")
	if rec.Code != http.StatusOK || !strings.Contains(rec.Body.String(), "evil.example.test") {
		t.Errorf("log: %d %s", rec.Code, rec.Body)
	}
	// The helper's connection drops and cannot be re-adopted: P2.
	e.helpers.setAdopt(func(context.Context, helper.Identity) (fenceConn, error) { return nil, helper.ErrUnauthenticated })
	e.f.mu.Lock()
	en := e.f.entries[fenceKey("box", fenceT0)]
	en.state = fenceAdopting
	e.f.mu.Unlock()
	rec = get("/api/sheds/box/network")
	if rec.Code != http.StatusServiceUnavailable || !strings.Contains(rec.Body.String(), config.ErrNetworkEnforcementUnavailable) {
		t.Errorf("unverified: %d %s", rec.Code, rec.Body)
	}
	if _, err := b.PrecheckNetwork(e.ctx, config.NetworkProfileOpen); err != nil {
		t.Errorf("precheck open: %v", err)
	}
	// /api/info lists the restricted modes only on a build with the helper
	// (darwin/arm64).
	if config.VZFenceInBuild {
		if info := get("/api/info"); !strings.Contains(info.Body.String(), `"isolated"`) || !strings.Contains(info.Body.String(), `"gated"`) {
			t.Errorf("info: %s", info.Body)
		}
	}
}

// V14 failure injection at vfkit: its spawn fails (no record of it, the
// helper torn down), or the holder refuses its identity (vfkit killed
// before the health wait); either way nothing is left.
func TestRestrictedStartVfkitFailures(t *testing.T) {
	t.Run("spawn fails", func(t *testing.T) {
		e := newClientEnv(t, nil)
		meta := e.writeShed("iso", config.NetworkProfileIsolated)
		e.cfg.VfkitPath = filepath.Join(t.TempDir(), "no-vfkit")
		cleanup := &backend.Cleanup{}
		_, err := e.c.startVM(e.ctx, meta, CreateVM(meta, e.cfg), cleanup, true)
		if err == nil {
			t.Fatal("started")
		}
		// The failure is vfkit's spawn, after the helper was prepared.
		if n := e.vfkitStarts.Load(); n != 1 || !strings.Contains(err.Error(), "no-vfkit") {
			t.Fatalf("vfkit starts %d, err %v: not the spawn's failure", n, err)
		}
		cleanup.Run()
		if exists(e.recordPath("iso", fenceT0)) || exists(e.socketDir("iso", fenceT0)) {
			t.Error("left the record or sockets")
		}
	})
	t.Run("the holder refuses vfkit", func(t *testing.T) {
		e := newClientEnv(t, nil)
		meta := e.writeShed("iso", config.NetworkProfileIsolated)
		e.helpers.prepare = func(c *fakeConn) { c.setVfkitErr = errors.New("vfkit_refused") }
		cleanup := &backend.Cleanup{}
		start := time.Now()
		_, err := e.c.startVM(e.ctx, meta, CreateVM(meta, e.cfg), cleanup, true)
		if !errors.Is(err, config.ErrNetworkEnforcementUnavailableSentinel) {
			t.Fatalf("err = %v", err)
		}
		if meta.PID <= 0 || vmProcessAlive(meta.PID) {
			t.Errorf("vfkit (pid %d) outlived the refusal", meta.PID)
		}
		if time.Since(start) > 5*time.Second {
			t.Errorf("waited %v", time.Since(start))
		}
		cleanup.Run()
		if exists(e.recordPath("iso", fenceT0)) {
			t.Error("left the record")
		}
	})
}

// vmProcessAlive: the pid runs (a zombie reaped by the VM's waiter is not).
func vmProcessAlive(pid int) bool {
	_, err := helper.SystemProcs().StartTime(pid)
	return err == nil
}

// A create of an existing shed's name answers that it exists before any
// fence check; a name a kept launch holds is refused (503) for a restricted
// create, and for an open one that would sweep the name's leftover upper,
// which is left in place.
func TestCreateExistingNameAnsweredFirst(t *testing.T) {
	if !config.VZFenceInBuild {
		t.Skip("the restricted modes need the VZ network helper (darwin/arm64)")
	}
	e := newClientEnv(t, nil)
	e.f.cfg.Executable = e.cfg.VfkitPath // a file that exists
	e.writeShed("iso", config.NetworkProfileIsolated)
	keep := func(name string) {
		created := fenceT0.Add(-time.Hour)
		e.f.mu.Lock()
		e.f.entries[fenceKey(name, created)] = &fenceEntry{rec: &fenceRecord{Name: name, CreatedAt: created}, state: fenceKept}
		e.f.mu.Unlock()
	}
	keep("iso")
	if _, err := e.c.CreateShed(e.ctx, config.CreateShedRequest{Name: "iso", Network: config.NetworkProfileIsolated}); !errors.Is(err, config.ErrShedAlreadyExistsSentinel) {
		t.Fatalf("an existing shed: %v, want already exists", err)
	}
	keep("gone")
	if _, err := e.c.CreateShed(e.ctx, config.CreateShedRequest{Name: "gone", Network: config.NetworkProfileIsolated}); !errors.Is(err, config.ErrNetworkEnforcementUnavailableSentinel) {
		t.Fatalf("a restricted create of a kept name: %v, want 503", err)
	}
	upper := UpperPath(e.cfg.UppersDir, "gone")
	if err := os.MkdirAll(filepath.Dir(upper), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(upper, nil, 0o644); err != nil {
		t.Fatal(err)
	}
	if _, err := e.c.CreateShed(e.ctx, config.CreateShedRequest{Name: "gone", Network: config.NetworkProfileOpen}); !errors.Is(err, config.ErrNetworkEnforcementUnavailableSentinel) {
		t.Fatalf("an open create that would sweep a kept name's upper: %v, want 503", err)
	}
	if !exists(upper) {
		t.Error("the kept name's upper was swept")
	}
}

// A status read that saw the shed running while a clean stop finished (its
// vfkit gone, its helper verified and forgotten) is not reported as P2's
// error: the answer is asked again from the metadata read now.
func TestStatusAfterAConcurrentCleanStop(t *testing.T) {
	e := newClientEnv(t, nil)
	meta := e.writeShed("iso", config.NetworkProfileIsolated)
	stale := *meta
	stale.Status, stale.PID = config.StatusRunning, 999999 // no such process
	// No entry (the stop forgot it), and the read saw it running.
	if !e.c.restrictedUnverified(&stale, true) {
		t.Fatal("the first answer, from the stale read, is not unverified")
	}
	if e.c.stillUnverified("iso", &stale) {
		t.Error("reported unverified after the stop was recorded")
	}
	// Still recorded running, its vfkit gone (the stop between its kill
	// and its save): not unverified either.
	if err := stale.Save(e.cfg.InstanceDir); err != nil {
		t.Fatal(err)
	}
	if e.c.stillUnverified("iso", &stale) {
		t.Error("reported unverified with its vfkit gone")
	}
	// A kept teardown stays unverified, stopped or not.
	e.f.mu.Lock()
	e.f.entries[fenceKey("iso", fenceT0)] = &fenceEntry{rec: &fenceRecord{Name: "iso", CreatedAt: fenceT0}, state: fenceKept}
	e.f.mu.Unlock()
	if !e.c.stillUnverified("iso", &stale) {
		t.Error("a kept teardown is not unverified")
	}
	// A read of another incarnation is not this one's error, even with
	// this one's teardown kept.
	other := stale
	other.CreatedAt = fenceT0.Add(time.Hour)
	if e.c.stillUnverified("iso", &other) {
		t.Error("another incarnation's read reported unverified")
	}
	sh, err := e.c.GetShed(e.ctx, "iso")
	if err != nil || sh.Status != config.StatusError || sh.StatusReason != config.StatusReasonNetworkUnverified {
		t.Errorf("GetShed of a kept teardown: %+v, %v", sh, err)
	}
}

// V14 through the delete: a restricted shed's VM with no process handle of
// this server's is stopped by the fence alone (by its recorded identity),
// and a helper teardown that fails after it never sends the delete to its
// pid fallback (a pid another vfkit may reuse): the delete retries the
// verified teardown, keeps the shed while it fails, and finishes once it
// verifies.
func TestRestrictedDeleteNeverFallsBackToThePID(t *testing.T) {
	e := newClientEnv(t, nil)
	meta := e.writeShed("iso", config.NetworkProfileIsolated)
	if err := e.f.launch(e.ctx, &fenceShed{Shed: metadataToShed(meta, ""), GuestMAC: fenceGuestMAC("iso", fenceT0)}); err != nil {
		t.Fatal(err)
	}
	nic := e.f.nicArg("iso", fenceT0, fenceGuestMAC("iso", fenceT0))
	vfkit := e.procs.spawn("vfkit", "--device", nic)
	if err := e.f.spawned(e.ctx, "iso", fenceT0, vfkit, nic); err != nil {
		t.Fatal(err)
	}
	e.f.started("iso", fenceT0)
	meta.Status, meta.PID = config.StatusRunning, vfkit
	if err := meta.Save(e.cfg.InstanceDir); err != nil {
		t.Fatal(err)
	}
	rec, _ := readFenceRecord(e.recordPath("iso", fenceT0))
	conn := e.helpers.conn(rec.Holder.PID)
	conn.mu.Lock()
	conn.stopErr = errors.New("stop: no answer")
	conn.mu.Unlock()
	e.procs.mu.Lock()
	e.procs.procs[rec.Holder.PID].diesWith = nil
	e.procs.mu.Unlock()
	e.f.mu.Lock()
	e.f.entries[fenceKey("iso", fenceT0)].kill = func() {}
	e.f.mu.Unlock()
	var fallbacks atomic.Int32
	prev := deleteKillFallback
	deleteKillFallback = func(string, int) { fallbacks.Add(1) }
	t.Cleanup(func() { deleteKillFallback = prev })

	if err := e.c.DeleteShed(e.ctx, "iso"); !errors.Is(err, config.ErrNetworkEnforcementUnavailableSentinel) {
		t.Fatalf("delete: %v", err)
	}
	if n := fallbacks.Load(); n != 0 {
		t.Fatalf("the pid fallback ran %d times", n)
	}
	if e.procs.alive(vfkit) {
		t.Error("vfkit was not stopped by its recorded identity")
	}
	if _, err := LoadMetadata(e.cfg.InstanceDir, "iso"); err != nil || !exists(e.recordPath("iso", fenceT0)) {
		t.Fatalf("the shed or its record was removed: %v", err)
	}
	e.procs.kill(rec.Holder.PID)
	if err := e.c.DeleteShed(e.ctx, "iso"); err != nil {
		t.Fatal(err)
	}
	if n := fallbacks.Load(); n != 0 || exists(e.recordPath("iso", fenceT0)) || exists(filepath.Join(e.cfg.InstanceDir, "iso")) {
		t.Errorf("fallbacks %d, or the record or the instance left", n)
	}
}

// lockedBuffer is a log destination safe for the server's goroutines.
type lockedBuffer struct {
	mu  sync.Mutex
	buf bytes.Buffer
}

func (b *lockedBuffer) Write(p []byte) (int, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.buf.Write(p)
}

func (b *lockedBuffer) String() string {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.buf.String()
}

// Live session C4, finding 1: a restricted shed adopted after a server
// restart, whose holder exits with vfkit before it answers the stop, is
// deleted or stopped at once (no kept teardown, no "stop failed during
// delete"), and leaves none of the vsock sockets its vfkit listened on. An
// adopted holder still running after its stop failed keeps the shed P2.
func TestAdoptedRestrictedShedLeavesNoVsockSockets(t *testing.T) {
	for _, op := range []string{"delete", "stop", "stop, the holder alive"} {
		t.Run(op, func(t *testing.T) {
			e := newClientEnv(t, nil)
			meta := e.writeShed("iso", config.NetworkProfileIsolated)
			if err := e.f.launch(e.ctx, &fenceShed{Shed: metadataToShed(meta, ""), GuestMAC: fenceGuestMAC("iso", fenceT0)}); err != nil {
				t.Fatal(err)
			}
			nic := e.f.nicArg("iso", fenceT0, fenceGuestMAC("iso", fenceT0))
			vfkit := e.procs.spawn("vfkit", "--device", nic)
			if err := e.f.spawned(e.ctx, "iso", fenceT0, vfkit, nic); err != nil {
				t.Fatal(err)
			}
			e.f.started("iso", fenceT0)
			meta.Status, meta.PID = config.StatusRunning, vfkit
			if err := meta.Save(e.cfg.InstanceDir); err != nil {
				t.Fatal(err)
			}
			socks := e.writeVsockSockets("iso")
			rec, _ := readFenceRecord(e.recordPath("iso", fenceT0))
			holder := rec.Holder.PID

			// A server restart: the new fence holds nothing and adopts
			// the record's helper.
			e.f.mu.Lock()
			e.f.entries = map[string]*fenceEntry{}
			e.f.mu.Unlock()
			e.c.StartNetworkFence(e.ctx, "this-build")
			waitFor(t, "adoption", func() bool { return e.entryState("iso", fenceT0) == fenceLive })
			conn := e.helpers.conn(holder)
			conn.mu.Lock()
			if op == "stop, the holder alive" {
				conn.stopErr = errors.New("vz-net helper: the holder is not verified gone")
			} else {
				conn.stopLost = errors.New("vz-net helper: the holder is gone but its stack child is not verified gone: EOF")
			}
			conn.mu.Unlock()
			if op == "stop, the holder alive" {
				e.procs.mu.Lock()
				e.procs.procs[holder].diesWith = nil
				e.procs.mu.Unlock()
			}

			logBuf := &lockedBuffer{}
			log.SetOutput(logBuf)
			defer log.SetOutput(os.Stderr)
			switch op {
			case "delete":
				if err := e.c.DeleteShed(e.ctx, "iso"); err != nil {
					t.Fatal(err)
				}
				if exists(e.recordPath("iso", fenceT0)) || exists(filepath.Join(e.cfg.InstanceDir, "iso")) {
					t.Error("the delete left the record or the instance")
				}
				if strings.Contains(logBuf.String(), "stop failed during delete") {
					t.Errorf("the delete's stop failed: %s", logBuf.String())
				}
			case "stop":
				if _, err := e.c.StopShed(e.ctx, "iso"); err != nil {
					t.Fatalf("stop: %v", err)
				}
				got, err := LoadMetadata(e.cfg.InstanceDir, "iso")
				if err != nil || got.Status != config.StatusStopped || got.PID != 0 {
					t.Fatalf("after the stop: %+v (%v)", got, err)
				}
				if exists(e.recordPath("iso", fenceT0)) {
					t.Error("the record outlived the stop")
				}
			case "stop, the holder alive":
				if _, err := e.c.StopShed(e.ctx, "iso"); !errors.Is(err, config.ErrNetworkEnforcementUnavailableSentinel) {
					t.Fatalf("stop: %v", err)
				}
				sh, err := e.c.GetShed(e.ctx, "iso")
				if err != nil || sh.Status != config.StatusError || sh.StatusReason != config.StatusReasonNetworkUnverified {
					t.Fatalf("status %+v (%v)", sh, err)
				}
				if !e.procs.alive(holder) || len(e.signalsTo(holder)) != 0 || !exists(e.recordPath("iso", fenceT0)) {
					t.Error("the running holder was stopped or signalled, or its record removed")
				}
			}
			if len(e.signalsTo(holder)) != 0 {
				t.Errorf("the adopted holder was signalled: %v", e.signalsTo(holder))
			}
			if e.procs.alive(vfkit) {
				t.Error("vfkit outlived the " + op)
			}
			if left := leftPaths(socks); len(left) != 0 {
				t.Errorf("vsock sockets left after the %s: %v", op, left)
			}
		})
	}
}

// A running restricted shed whose launch record cannot be read, with no
// process handle of this server's (after a restart): the stop never takes
// the pid path (which also removes the vsock sockets before anything is
// verified); it answers 503 and keeps everything (P2).
func TestRestrictedStopWithAnUnreadableRecordTakesNoPIDPath(t *testing.T) {
	e := newClientEnv(t, nil)
	meta := e.writeShed("iso", config.NetworkProfileIsolated)
	// A process of the test's own stands in for the shed's vfkit pid (its
	// command is not vfkit, so no path would signal it).
	stand := exec.Command(e.cfg.VfkitPath)
	if err := stand.Start(); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = stand.Process.Kill(); _ = stand.Wait() })
	meta.Status, meta.PID = config.StatusRunning, stand.Process.Pid
	if err := meta.Save(e.cfg.InstanceDir); err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(e.f.cfg.RecordsDir, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(e.recordPath("iso", fenceT0), []byte("not a record"), 0o600); err != nil {
		t.Fatal(err)
	}
	e.f.scan(e.ctx, true)
	var socks []string
	for _, p := range e.f.cfg.VsockPorts {
		path := vsockSocketPath(e.cfg.SocketDir, "iso", p)
		if err := os.WriteFile(path, nil, 0o600); err != nil {
			t.Fatal(err)
		}
		socks = append(socks, path)
	}
	if _, err := e.c.StopShed(e.ctx, "iso"); !errors.Is(err, config.ErrNetworkEnforcementUnavailableSentinel) {
		t.Fatalf("stop: %v", err)
	}
	for _, p := range socks {
		if !exists(p) {
			t.Errorf("%s was removed: the stop took the pid path", p)
		}
	}
	if m, err := LoadMetadata(e.cfg.InstanceDir, "iso"); err != nil || m.Status != config.StatusRunning {
		t.Fatalf("the shed was recorded stopped: %+v %v", m, err)
	}
	if !exists(e.recordPath("iso", fenceT0)) {
		t.Error("the record was removed")
	}
}
