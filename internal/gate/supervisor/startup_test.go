//go:build linux

package supervisor

import (
	"context"
	"errors"
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"syscall"
	"testing"
	"time"

	"github.com/charliek/shed/internal/config"
	"github.com/charliek/shed/internal/gate"
	"github.com/charliek/shed/internal/netrules"
)

// stuckChild is a started gate's handle whose signals fail while blocked:
// its exit cannot be verified.
type stuckChild struct {
	process
	mu      *sync.Mutex
	blocked *bool
}

func (c stuckChild) Signal(sig syscall.Signal) error {
	c.mu.Lock()
	b := *c.blocked
	c.mu.Unlock()
	if b && sig != 0 {
		return syscall.EPERM
	}
	return c.process.Signal(sig)
}

// startupWorld runs the real spawnGate on a stand-in shed-gate that never
// reports ready (a shell script that sleeps), whose signals fail until
// unblocked.
type startupWorld struct {
	cfg     Config
	mu      sync.Mutex
	blocked bool
	pids    []int
}

func newStartupWorld(t *testing.T, procRoot string) *startupWorld {
	t.Helper()
	if os.Geteuid() == 0 {
		t.Skip("run as an ordinary user: the server starts the gate as itself here")
	}
	base, err := os.MkdirTemp("", "sgs")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.RemoveAll(base) })
	bin := filepath.Join(base, "bin", GateBinaryName)
	if err := os.MkdirAll(filepath.Dir(bin), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(bin, []byte("#!/bin/sh\nexec sleep 30\n"), 0o755); err != nil {
		t.Fatal(err)
	}
	sw := &startupWorld{blocked: true}
	sw.cfg = Config{
		ServerName:   "startup-test",
		Rules:        netrules.Static(&config.ServerConfig{Name: "startup-test"}),
		Binary:       bin,
		User:         "startup-user",
		ListenIP:     netip.MustParseAddr("127.0.0.1"),
		Ports:        gate.Ports{HTTP: 1, TLS: 2, TCP: 3, DNS: 4},
		SocketPath:   filepath.Join(base, "run", "gate", "control.sock"),
		RecordPath:   filepath.Join(base, "state", "gate.json"),
		AuditPath:    filepath.Join(base, "state", "gate", "audit.jsonl"),
		LogPath:      filepath.Join(base, "state", "gate.log"),
		ProcRoot:     procRoot,
		LookupUser:   func(string) (uint32, uint32, error) { return uint32(os.Getuid()), uint32(os.Getgid()), nil },
		StartTimeout: 200 * time.Millisecond,
		StopGrace:    100 * time.Millisecond,
		AckTimeout:   200 * time.Millisecond,
		BackoffMin:   20 * time.Millisecond,
		BackoffMax:   50 * time.Millisecond,
		child: func(p *os.Process, exited <-chan struct{}) process {
			sw.mu.Lock()
			sw.pids = append(sw.pids, p.Pid)
			sw.mu.Unlock()
			return stuckChild{process: childProcess{p: p, exited: exited}, mu: &sw.mu, blocked: &sw.blocked}
		},
	}
	t.Cleanup(func() {
		// Whatever happened, no stand-in keeps running.
		sw.mu.Lock()
		defer sw.mu.Unlock()
		for _, pid := range sw.pids {
			_ = syscall.Kill(pid, syscall.SIGKILL)
		}
	})
	return sw
}

func (sw *startupWorld) unblock() {
	sw.mu.Lock()
	sw.blocked = false
	sw.mu.Unlock()
}

func (sw *startupWorld) firstPID() int {
	sw.mu.Lock()
	defer sw.mu.Unlock()
	if len(sw.pids) == 0 {
		return 0
	}
	return sw.pids[0]
}

// checkStuckStart: the failed start returns within a bounded time (the lock
// is not held waiting for the child), the child is unresolved (Remove
// refuses, nothing is open), and once it can be stopped it is.
func checkStuckStart(t *testing.T, sw *startupWorld, want string) {
	t.Helper()
	s, err := New(sw.cfg)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(s.Close)
	ctx := context.Background()
	began := time.Now()
	err = s.Add(ctx, addrA, shed("alpha"))
	took := time.Since(began)
	if !errors.Is(err, config.ErrNetworkEnforcementUnavailableSentinel) || !strings.Contains(err.Error(), want) {
		t.Fatalf("Add = %v, want 503 with %q", err, want)
	}
	if took > 3*time.Second {
		t.Errorf("Add took %s: the cleanup waited unbounded", took)
	}
	pid := sw.firstPID()
	if pid == 0 || syscall.Kill(pid, 0) != nil {
		t.Fatalf("the stand-in (pid %d) is not running: the test proves nothing", pid)
	}
	// The lock is free: other calls answer at once.
	done := make(chan struct{})
	go func() {
		_ = s.Running()
		_, _ = s.ShedState(addrA, shed("alpha"))
		close(done)
	}()
	select {
	case <-done:
	case <-time.After(time.Second):
		t.Fatal("the supervisor's lock is held")
	}
	if err := s.Remove(ctx, addrA); !errors.Is(err, config.ErrNetworkEnforcementUnavailableSentinel) {
		t.Fatalf("Remove = %v, want 503 while the started gate may run", err)
	}
	if s.Open() {
		t.Error("open")
	}
	if !markerExists(sw.cfg.RecordPath) {
		t.Error("no durable mark of the unresolved gate")
	}
	sw.unblock()
	eventually(t, "the stand-in stopped and Remove allowed", func() bool {
		return syscall.Kill(pid, 0) != nil && s.Remove(ctx, addrA) == nil
	})
	if markerExists(sw.cfg.RecordPath) {
		t.Error("the mark outlived the gate")
	}
}

// A gate that never reports ready within the start timeout, and whose exit
// cannot be verified.
func TestAStartupTimeoutWithAnUnstoppableChild(t *testing.T) {
	sw := newStartupWorld(t, "/proc")
	checkStuckStart(t, sw, "did not report ready")
}

// A gate whose start time cannot be read right after it started, and whose
// exit cannot be verified.
func TestAStartTimeReadFailureWithAnUnstoppableChild(t *testing.T) {
	sw := newStartupWorld(t, t.TempDir()) // a process table without it
	checkStuckStart(t, sw, "read the started gate")
}
