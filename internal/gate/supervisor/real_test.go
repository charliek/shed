//go:build linux

package supervisor

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"fmt"
	"net"
	"net/netip"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"syscall"
	"testing"
	"time"

	"github.com/charliek/shed/internal/config"
	"github.com/charliek/shed/internal/gate"
	"github.com/charliek/shed/internal/gate/channel"
	"github.com/charliek/shed/internal/gate/control"
	"github.com/charliek/shed/internal/netrules"
)

// Real-process tests: a real shed-gate binary, built here twice with two
// builds, started as the current user on loopback and free high ports.
// Nothing needs root: the drop to another user is the one path not taken
// (the server already is the gate's user).

var realGates struct {
	dir        string
	binA, binB string
	err        error
}

const (
	realBuildA = "test-a (gatetest)"
	realBuildB = "test-b (gatetest)"
)

func TestMain(m *testing.M) {
	code := func() int {
		dir, err := os.MkdirTemp("", "sgbin")
		if err != nil {
			realGates.err = err
			return m.Run()
		}
		defer os.RemoveAll(dir)
		realGates.dir = dir
		build := func(version, out string) error {
			if err := os.MkdirAll(filepath.Dir(out), 0o755); err != nil {
				return err
			}
			ld := fmt.Sprintf("-X github.com/charliek/shed/internal/version.Version=%s -X github.com/charliek/shed/internal/version.GitCommit=gatetest", version)
			cmd := exec.Command("go", "build", "-ldflags", ld, "-o", out, "github.com/charliek/shed/cmd/shed-gate")
			cmd.Env = append(os.Environ(), "CGO_ENABLED=0")
			if b, err := cmd.CombinedOutput(); err != nil {
				return fmt.Errorf("go build shed-gate: %v: %s", err, b)
			}
			return nil
		}
		// Each in its own directory: the program's file name must be
		// shed-gate.
		realGates.binA = filepath.Join(dir, "a", GateBinaryName)
		realGates.binB = filepath.Join(dir, "b", GateBinaryName)
		if err := build("test-a", realGates.binA); err != nil {
			realGates.err = err
		} else if err := build("test-b", realGates.binB); err != nil {
			realGates.err = err
		}
		return m.Run()
	}()
	os.Exit(code)
}

func needRealGate(t *testing.T) {
	t.Helper()
	if os.Geteuid() == 0 || os.Getgid() == 0 {
		t.Skip("the gate refuses to run as root or group root; run these tests as an ordinary user")
	}
	if realGates.err != nil {
		t.Fatalf("building shed-gate: %v", realGates.err)
	}
}

func freePorts(t *testing.T, n int) []int {
	t.Helper()
	var out []int
	var lns []net.Listener
	for len(out) < n {
		l, err := net.Listen("tcp4", "127.0.0.1:0")
		if err != nil {
			t.Fatal(err)
		}
		port := l.Addr().(*net.TCPAddr).Port
		// The DNS port needs UDP too.
		if pc, err := net.ListenPacket("udp4", fmt.Sprintf("127.0.0.1:%d", port)); err == nil {
			_ = pc.Close()
			out = append(out, port)
		}
		lns = append(lns, l)
	}
	for _, l := range lns {
		_ = l.Close()
	}
	return out
}

type realWorld struct {
	t      *testing.T
	base   string
	server string
	ports  gate.Ports
	logs   chan string
	seen   []string
}

func newRealWorld(t *testing.T) *realWorld {
	t.Helper()
	needRealGate(t)
	base, err := os.MkdirTemp("", "sgr")
	if err != nil {
		t.Fatal(err)
	}
	b := make([]byte, 4)
	_, _ = rand.Read(b)
	p := freePorts(t, 4)
	w := &realWorld{t: t, base: base, server: "gatetest-" + hex.EncodeToString(b),
		ports: gate.Ports{HTTP: p[0], TLS: p[1], TCP: p[2], DNS: p[3]}, logs: make(chan string, 1000)}
	t.Cleanup(func() {
		// Leave nothing running: stop every gate of this test server.
		pt := procTable{root: "/proc"}
		gates, _ := pt.serversGates(pidfdPin, filepath.Join(w.base, "run", "gate", "control.sock"), uint32(os.Getuid()))
		for _, g := range gates {
			_, _ = stopProcess(g.proc, 2*time.Second)
			g.proc.Release()
		}
		if t.Failed() {
			if b, err := os.ReadFile(filepath.Join(base, "state", "gate.log")); err == nil {
				t.Logf("gate log:\n%s", b)
			}
		}
		_ = os.RemoveAll(base)
	})
	return w
}

func (w *realWorld) config(bin, build string) Config {
	return Config{
		ServerName: w.server,
		Rules:      netrules.Static(&config.ServerConfig{Name: w.server}),
		Build:      build,
		Binary:     bin,
		User:       "gatetest-user",
		ListenIP:   netip.MustParseAddr("127.0.0.1"),
		Ports:      w.ports,
		SocketPath: filepath.Join(w.base, "run", "gate", "control.sock"),
		RecordPath: filepath.Join(w.base, "state", "gate.json"),
		AuditPath:  filepath.Join(w.base, "state", "gate", "audit.jsonl"),
		LogPath:    filepath.Join(w.base, "state", "gate.log"),
		ExtraArgs:  []string{"--upstream", "127.0.0.1:9"},
		LookupUser: func(string) (uint32, uint32, error) { return uint32(os.Getuid()), uint32(os.Getgid()), nil },
		Logf: func(format string, args ...any) {
			select {
			case w.logs <- fmt.Sprintf(format, args...):
			default:
			}
		},
		AckTimeout:   5 * time.Second,
		StartTimeout: 10 * time.Second,
		BackoffMin:   50 * time.Millisecond,
		BackoffMax:   200 * time.Millisecond,
	}
}

func (w *realWorld) sup(cfg Config) *Supervisor {
	s, err := New(cfg)
	if err != nil {
		w.t.Fatal(err)
	}
	w.t.Cleanup(s.Close)
	return s
}

func procAliveReal(pid int) bool { return syscall.Kill(pid, 0) == nil }

// gateStatus asks the gate at the socket directly, as the server would.
func gateStatus(t *testing.T, socket string) (control.HelloResult, *control.StatusResult, channel.Peer) {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	conn, err := channel.Dial(ctx, socket)
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	hello, err := conn.Hello(ctx)
	if err != nil {
		t.Fatal(err)
	}
	st, err := conn.Status(ctx)
	if err != nil {
		t.Fatal(err)
	}
	return hello, st, conn.Peer()
}

func TestRealGateLifecycle(t *testing.T) {
	w := newRealWorld(t)
	ctx := context.Background()
	cfgA := w.config(realGates.binA, realBuildA)
	alpha := shed("alpha")

	// Started with the first gated shed, as this user, holding its state.
	s1 := w.sup(cfgA)
	if err := s1.Adopt(ctx); err != nil {
		t.Fatal(err)
	}
	if err := s1.Add(ctx, addrA, alpha); err != nil {
		t.Fatal(err)
	}
	pid := s1.PID()
	if pid == 0 || !procAliveReal(pid) {
		t.Fatalf("no gate process (pid %d)", pid)
	}
	pt := procTable{root: "/proc"}
	if g, ok, err := pt.identify(pidfdPin, pid, filepath.Join(w.base, "run", "gate", "control.sock"), uint32(os.Getuid()), 0); !ok || err != nil {
		t.Fatalf("pid %d is not a gate of %s (%v)", pid, w.server, err)
	} else {
		g.proc.Release()
	}
	rec, err := readRecord(cfgA.RecordPath)
	if err != nil || rec == nil || rec.PID != pid {
		t.Fatalf("record = %+v, %v", rec, err)
	}
	hello, st, peer := gateStatus(t, cfgA.SocketPath)
	if peer.PID != pid || hello.Instance != rec.Instance || hello.Build != realBuildA {
		t.Errorf("peer %d, hello %+v; record %+v", peer.PID, hello, rec)
	}
	if s, ok := st.Sheds[addrA]; !ok || s.State != gate.ShedLoaded || s.Identity.Name != "alpha" {
		t.Errorf("status = %+v", st)
	}
	fi, err := os.Stat(filepath.Dir(cfgA.SocketPath))
	if err != nil || fi.Mode().Perm() != 0o700 {
		t.Errorf("the socket's directory = %v, %v; want 0700", fi.Mode(), err)
	}

	// The server stops: the gate keeps running, and the next server adopts
	// it and pushes.
	s1.Close()
	time.Sleep(100 * time.Millisecond)
	if !procAliveReal(pid) {
		t.Fatal("the gate died with the server")
	}
	s2 := w.sup(cfgA)
	if err := s2.Adopt(ctx); err != nil {
		t.Fatal(err)
	}
	if s2.PID() != pid {
		t.Fatalf("adopted pid %d, want %d", s2.PID(), pid)
	}
	if err := s2.Replace(ctx, map[netip.Addr]*config.Shed{addrA: alpha, addrB: shed("bravo")}); err != nil {
		t.Fatal(err)
	}
	_, st2, _ := gateStatus(t, cfgA.SocketPath)
	if len(st2.Sheds) != 2 || st2.Generation <= st.Generation {
		t.Errorf("after adoption: %+v (before: generation %d)", st2, st.Generation)
	}

	// The gate dies: it is restarted and given the state again.
	if err := syscall.Kill(pid, syscall.SIGKILL); err != nil {
		t.Fatal(err)
	}
	eventually(t, "a restarted gate", func() bool { return s2.Open() && s2.PID() != 0 && s2.PID() != pid })
	pid2 := s2.PID()
	_, st3, peer3 := gateStatus(t, cfgA.SocketPath)
	if peer3.PID != pid2 || len(st3.Sheds) != 2 {
		t.Errorf("restarted gate: peer %d, status %+v", peer3.PID, st3)
	}

	// A server of another build replaces it.
	s2.Close()
	cfgB := w.config(realGates.binB, realBuildB)
	s3 := w.sup(cfgB)
	if err := s3.Adopt(ctx); err != nil {
		t.Fatal(err)
	}
	if s3.Running() {
		t.Fatal("a gate of another build was adopted")
	}
	eventually(t, "the old build's gate to exit", func() bool { return !procAliveReal(pid2) })
	if err := s3.Replace(ctx, map[netip.Addr]*config.Shed{addrA: alpha}); err != nil {
		t.Fatal(err)
	}
	pid3 := s3.PID()
	hello4, st4, _ := gateStatus(t, cfgB.SocketPath)
	if pid3 == pid2 || hello4.Build != realBuildB || len(st4.Sheds) != 1 {
		t.Errorf("replacement: pid %d (old %d), hello %+v, status %+v", pid3, pid2, hello4, st4)
	}

	// After the last gated shed, no gate.
	if err := s3.Remove(ctx, addrA); err != nil {
		t.Fatal(err)
	}
	if s3.Running() {
		t.Error("running after the last gated shed")
	}
	eventually(t, "the gate to exit", func() bool { return !procAliveReal(pid3) })
	if r, _ := readRecord(cfgB.RecordPath); r != nil {
		t.Error("record kept")
	}
	if _, err := os.Stat(cfgB.SocketPath); err == nil {
		t.Error("the stopped gate left its socket")
	}
}

func TestRealGateThatCannotListenIsUnavailable(t *testing.T) {
	w := newRealWorld(t)
	// Something else holds the HTTP port.
	l, err := net.Listen("tcp4", fmt.Sprintf("127.0.0.1:%d", w.ports.HTTP))
	if err != nil {
		t.Fatal(err)
	}
	defer l.Close()
	s := w.sup(w.config(realGates.binA, realBuildA))
	err = s.Add(context.Background(), addrA, shed("alpha"))
	if err == nil || !strings.Contains(err.Error(), "address already in use") {
		t.Fatalf("Add = %v, want the gate's reason", err)
	}
	if s.Running() || s.Open() {
		t.Error("running or open")
	}
}

func TestRealGateWithoutItsProgram(t *testing.T) {
	w := newRealWorld(t)
	s := w.sup(w.config(filepath.Join(w.base, "missing", GateBinaryName), realBuildA))
	err := s.Add(context.Background(), addrA, shed("alpha"))
	if err == nil || !strings.Contains(err.Error(), "is not at") {
		t.Fatalf("Add = %v", err)
	}
}

func TestRealGateUserThatIsRootIsRefused(t *testing.T) {
	w := newRealWorld(t)
	cfg := w.config(realGates.binA, realBuildA)
	cfg.LookupUser = func(string) (uint32, uint32, error) { return 0, 0, nil }
	s := w.sup(cfg)
	err := s.Add(context.Background(), addrA, shed("alpha"))
	if err == nil || !strings.Contains(err.Error(), "never runs as root") {
		t.Fatalf("Add = %v", err)
	}
}

func TestRealGateAsAnotherUserNeedsRoot(t *testing.T) {
	w := newRealWorld(t)
	cfg := w.config(realGates.binA, realBuildA)
	cfg.LookupUser = func(string) (uint32, uint32, error) { return uint32(os.Getuid()) + 1, uint32(os.Getgid()), nil }
	s := w.sup(cfg)
	err := s.Add(context.Background(), addrA, shed("alpha"))
	if err == nil || !strings.Contains(err.Error(), "cannot start the gate as") {
		t.Fatalf("Add = %v", err)
	}
}

// A teardown stops the server's own gate (record and sweep) and never
// another server's.
func TestRealTeardownStopsOnlyThisServersGate(t *testing.T) {
	w := newRealWorld(t)
	ctx := context.Background()
	s := w.sup(w.config(realGates.binA, realBuildA))
	if err := s.Add(ctx, addrA, shed("alpha")); err != nil {
		t.Fatal(err)
	}
	pid := s.PID()
	s.Close()

	// Another server's gate, same user, same program.
	o := newRealWorld(t)
	so := o.sup(o.config(realGates.binA, realBuildA))
	if err := so.Add(ctx, addrA, shed("other")); err != nil {
		t.Fatal(err)
	}
	opid := so.PID()

	orig := teardownLookupUser
	teardownLookupUser = func(string) (uint32, uint32, error) { return uint32(os.Getuid()), uint32(os.Getgid()), nil }
	defer func() { teardownLookupUser = orig }()
	stopped, err := StopServersGate(w.server, filepath.Join(w.base, "run", "gate", "control.sock"), "gatetest-user", filepath.Join(w.base, "state", "gate.json"))
	if err != nil || len(stopped) != 1 || stopped[0] != pid {
		t.Fatalf("stopped %v, %v; want [%d]", stopped, err, pid)
	}
	if procAliveReal(pid) {
		t.Error("this server's gate still runs")
	}
	if !procAliveReal(opid) {
		t.Error("another server's gate was stopped")
	}
	if r, _ := readRecord(filepath.Join(w.base, "state", "gate.json")); r != nil {
		t.Error("record kept")
	}
}

// A teardown signals the recorded gate only when it answers on its control
// socket as the recorded gate, or when nothing answers there: a process
// that answers as another (here, the recorded token is not the one it
// holds) is not signalled, by the record or by the sweep, and the teardown
// refuses, naming its pid.
func TestRealTeardownSignalsOnlyTheGateThatAnswersAsRecorded(t *testing.T) {
	w := newRealWorld(t)
	ctx := context.Background()
	s := w.sup(w.config(realGates.binA, realBuildA))
	if err := s.Add(ctx, addrA, shed("alpha")); err != nil {
		t.Fatal(err)
	}
	pid := s.PID()
	s.Close()
	recPath := filepath.Join(w.base, "state", "gate.json")
	socket := filepath.Join(w.base, "run", "gate", "control.sock")
	rec, err := readRecord(recPath)
	if err != nil || rec == nil {
		t.Fatal(rec, err)
	}
	token := rec.Instance
	rec.Instance = "0123456789abcdef0123456789abcdef"
	if err := writeRecord(recPath, rec); err != nil {
		t.Fatal(err)
	}
	orig := teardownLookupUser
	teardownLookupUser = func(string) (uint32, uint32, error) { return uint32(os.Getuid()), uint32(os.Getgid()), nil }
	defer func() { teardownLookupUser = orig }()
	stopped, err := StopServersGate(w.server, socket, "gatetest-user", recPath)
	if err == nil || !strings.Contains(err.Error(), fmt.Sprintf("pid %d", pid)) || len(stopped) != 0 {
		t.Fatalf("teardown with a gate answering another token = %v, %v; want a refusal naming pid %d", stopped, err, pid)
	}
	if !procAliveReal(pid) {
		t.Fatal("a gate that did not answer as the recorded one was signalled")
	}
	if r, _ := readRecord(recPath); r == nil {
		t.Error("the record was removed with the gate still running")
	}
	// Nothing answers on its socket (the socket file is gone): the pidfd,
	// start time, user and control path in its command line are enough.
	rec.Instance = token
	if err := writeRecord(recPath, rec); err != nil {
		t.Fatal(err)
	}
	if err := os.Remove(socket); err != nil {
		t.Fatal(err)
	}
	stopped, err = StopServersGate(w.server, socket, "gatetest-user", recPath)
	if err != nil || len(stopped) != 1 || stopped[0] != pid {
		t.Fatalf("teardown with no answer on the socket = %v, %v; want [%d]", stopped, err, pid)
	}
}
