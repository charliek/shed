//go:build linux

package main

import (
	"bufio"
	"bytes"
	"context"
	"errors"
	"fmt"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"
	"testing"
	"time"

	"github.com/charliek/shed/internal/gate/channel"
	"github.com/charliek/shed/internal/gate/gatetest"
)

// These tests start the real shed-gate, built here as it ships
// (CGO_ENABLED=0: its all-threads no_new_privs needs it), as the current
// user. Under -tags gatetest it is built with that tag too, so the build it
// reports in hello is the test binary's channel.Build().
var gateBin struct {
	path, cgoPath string
	err           error
}

func TestMain(m *testing.M) {
	os.Exit(func() int {
		dir, err := os.MkdirTemp("", "sgcbin")
		if err != nil {
			gateBin.err = err
			return m.Run()
		}
		defer os.RemoveAll(dir)
		build := func(cgo, out string) error {
			args := []string{"build", "-o", out}
			if gatetest.Built() {
				args = append(args, "-tags", "gatetest")
			}
			cmd := exec.Command("go", append(args, ".")...)
			cmd.Env = append(os.Environ(), "CGO_ENABLED="+cgo)
			if b, err := cmd.CombinedOutput(); err != nil {
				return fmt.Errorf("go build (CGO_ENABLED=%s): %v: %s", cgo, err, b)
			}
			return nil
		}
		gateBin.path = filepath.Join(dir, "shed-gate")
		gateBin.err = build("0", gateBin.path)
		// A cgo build, where the toolchain can make one (a C compiler).
		if build("1", filepath.Join(dir, "cgo", "shed-gate")) == nil {
			gateBin.cgoPath = filepath.Join(dir, "cgo", "shed-gate")
		}
		return m.Run()
	}())
}

func freePort(t *testing.T) int {
	t.Helper()
	for {
		l, err := net.Listen("tcp4", "127.0.0.1:0")
		if err != nil {
			t.Fatal(err)
		}
		p := l.Addr().(*net.TCPAddr).Port
		pc, err := net.ListenPacket("udp4", fmt.Sprintf("127.0.0.1:%d", p))
		_ = l.Close()
		if err == nil {
			_ = pc.Close()
			return p
		}
	}
}

type gateProc struct {
	cmd    *exec.Cmd
	ready  string
	dir    string
	socket string
	done   chan struct{}
	err    error
}

// startGate starts the program with args (control and audit paths and ports
// filled in unless given) and waits for its ready line.
func startGate(t *testing.T, env []string, extra ...string) *gateProc {
	t.Helper()
	return startGateBin(t, gateBin.path, env, extra...)
}

func startGateBin(t *testing.T, bin string, env []string, extra ...string) *gateProc {
	t.Helper()
	if os.Geteuid() == 0 || os.Getegid() == 0 {
		t.Skip("the gate refuses to run as root")
	}
	if gateBin.err != nil {
		t.Fatalf("building shed-gate: %v", gateBin.err)
	}
	dir, err := os.MkdirTemp("", "sgc")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.RemoveAll(dir) })
	socket := filepath.Join(dir, "control.sock")
	args := []string{
		"--server", "unit", "--listen", "127.0.0.1",
		"--http", strconv.Itoa(freePort(t)), "--tls", strconv.Itoa(freePort(t)),
		"--tcp", strconv.Itoa(freePort(t)), "--dns", strconv.Itoa(freePort(t)),
		"--control", socket, "--audit", filepath.Join(dir, "audit.jsonl"),
		"--upstream", "127.0.0.1:9", "--ready-fd", "3",
	}
	args = append(args, extra...)
	r, w, err := os.Pipe()
	if err != nil {
		t.Fatal(err)
	}
	defer r.Close()
	cmd := exec.Command(bin, args...)
	cmd.Env = env
	stderrPath := filepath.Join(dir, "stderr")
	stderr, err := os.Create(stderrPath)
	if err != nil {
		t.Fatal(err)
	}
	defer stderr.Close()
	cmd.Stderr = stderr
	cmd.ExtraFiles = []*os.File{w}
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	w.Close()
	p := &gateProc{cmd: cmd, dir: dir, socket: socket, done: make(chan struct{})}
	go func() {
		p.err = cmd.Wait()
		close(p.done)
	}()
	t.Cleanup(func() {
		_ = cmd.Process.Signal(syscall.SIGTERM)
		select {
		case <-p.done:
		case <-time.After(5 * time.Second):
			_ = cmd.Process.Kill()
		}
	})
	line := make(chan string, 1)
	go func() {
		l, _ := bufio.NewReader(r).ReadString('\n')
		line <- strings.TrimSpace(l)
	}()
	select {
	case p.ready = <-line:
	case <-time.After(10 * time.Second):
		b, _ := os.ReadFile(stderrPath)
		t.Fatalf("no ready line; stderr: %s", b)
	}
	return p
}

func (p *gateProc) exitCode(t *testing.T) int {
	t.Helper()
	select {
	case <-p.done:
		err := p.err
		var ee *exec.ExitError
		if errors.As(err, &ee) {
			return ee.ExitCode()
		}
		if err != nil {
			t.Fatal(err)
		}
		return 0
	case <-time.After(10 * time.Second):
		t.Fatal("still running")
		return -1
	}
}

func TestGateServesTheServerUser(t *testing.T) {
	p := startGate(t, []string{"SHED_GATE_INSTANCE=tok-1"}, "--server-uid", strconv.Itoa(os.Getuid()))
	if p.ready != "ready" {
		t.Fatalf("ready = %q", p.ready)
	}
	fi, err := os.Lstat(p.socket)
	if err != nil || fi.Mode().Perm() != 0o600 {
		t.Errorf("socket mode = %v, %v; want 0600", fi.Mode(), err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	c, err := channel.Dial(ctx, p.socket)
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	if c.Peer().PID != p.cmd.Process.Pid {
		t.Errorf("peer pid %d, gate pid %d", c.Peer().PID, p.cmd.Process.Pid)
	}
	h, err := c.Hello(ctx)
	if err != nil || h.Instance != "tok-1" || h.Build != channel.Build() {
		t.Fatalf("hello = %+v, %v", h, err)
	}
	// Every thread of the gate has no_new_privs and no capability.
	tasks, err := os.ReadDir(fmt.Sprintf("/proc/%d/task", p.cmd.Process.Pid))
	if err != nil || len(tasks) < 2 {
		t.Fatalf("the gate's threads: %d, %v", len(tasks), err)
	}
	for _, task := range tasks {
		st, err := os.ReadFile(fmt.Sprintf("/proc/%d/task/%s/status", p.cmd.Process.Pid, task.Name()))
		if err != nil {
			t.Fatal(err)
		}
		if !bytes.Contains(st, []byte("\nNoNewPrivs:\t1\n")) {
			t.Errorf("thread %s lacks no_new_privs", task.Name())
		}
		if err := checkThreadStatus(string(st)); err != nil {
			t.Errorf("thread %s: %v", task.Name(), err)
		}
	}
	// The token is not on the command line, which every user can read.
	argv, err := os.ReadFile(fmt.Sprintf("/proc/%d/cmdline", p.cmd.Process.Pid))
	if err != nil || bytes.Contains(argv, []byte("tok-1")) {
		t.Errorf("the instance token is on the command line (%v)", err)
	}
	if err := p.cmd.Process.Signal(syscall.SIGTERM); err != nil {
		t.Fatal(err)
	}
	if code := p.exitCode(t); code != 0 {
		t.Errorf("exit code on SIGTERM = %d", code)
	}
	if _, err := os.Lstat(p.socket); err == nil {
		t.Error("socket left behind")
	}
}

func TestGateRefusesAnotherUserOnItsSocket(t *testing.T) {
	p := startGate(t, []string{"SHED_GATE_INSTANCE=tok"}, "--server-uid", strconv.Itoa(os.Getuid()+1))
	if p.ready != "ready" {
		t.Fatalf("ready = %q", p.ready)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	c, err := channel.Dial(ctx, p.socket)
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	if _, err := c.Hello(ctx); !errors.Is(err, channel.ErrConnDead) {
		t.Fatalf("hello from another user = %v, want refused", err)
	}
}

func TestGateNeedsItsInstanceToken(t *testing.T) {
	p := startGate(t, nil, "--server-uid", strconv.Itoa(os.Getuid()))
	if !strings.HasPrefix(p.ready, "error: ") || !strings.Contains(p.ready, "SHED_GATE_INSTANCE") {
		t.Errorf("ready = %q", p.ready)
	}
	if code := p.exitCode(t); code != 1 {
		t.Errorf("exit code = %d", code)
	}
}

func TestGateReportsAPortInUse(t *testing.T) {
	l, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer l.Close()
	port := l.Addr().(*net.TCPAddr).Port
	// A later --http wins over the one startGate fills in.
	p := startGate(t, []string{"SHED_GATE_INSTANCE=tok"}, "--server-uid", strconv.Itoa(os.Getuid()), "--http", strconv.Itoa(port))
	if !strings.Contains(p.ready, "address already in use") {
		t.Errorf("ready = %q", p.ready)
	}
	if code := p.exitCode(t); code != 1 {
		t.Errorf("exit code = %d", code)
	}
}

func TestParseRefusesIncompleteCommandLines(t *testing.T) {
	ok := []string{"--server", "s", "--listen", "127.0.0.1", "--http", "1", "--tls", "2", "--tcp", "3", "--dns", "4",
		"--control", "/run/x.sock", "--audit", "/var/x.jsonl", "--server-uid", "0"}
	if _, err := parse(ok, &bytes.Buffer{}); err != nil {
		t.Fatalf("parse = %v", err)
	}
	for _, drop := range []string{"--server", "--listen", "--http", "--control", "--audit", "--server-uid"} {
		var args []string
		for i := 0; i < len(ok); i += 2 {
			if ok[i] != drop {
				args = append(args, ok[i], ok[i+1])
			}
		}
		if _, err := parse(args, &bytes.Buffer{}); err == nil {
			t.Errorf("parse without %s succeeded", drop)
		}
	}
	bad := append(append([]string(nil), ok...), "--dns", "70000")
	if _, err := parse(bad, &bytes.Buffer{}); err == nil {
		t.Error("a port over 65535 parsed")
	}
	rel := append(append([]string(nil), ok...), "--control", "x.sock")
	if _, err := parse(rel, &bytes.Buffer{}); err == nil {
		t.Error("a relative control path parsed")
	}
}

func TestCheckUnprivilegedAsAnOrdinaryUser(t *testing.T) {
	if os.Geteuid() == 0 || os.Getegid() == 0 {
		if err := checkUnprivileged(); err == nil {
			t.Fatal("root passed the check")
		}
		return
	}
	if err := checkUnprivileged(); err != nil {
		t.Fatalf("an ordinary user failed the check: %v", err)
	}
}

func TestACgoBuildRefusesToRun(t *testing.T) {
	if gateBin.cgoPath == "" {
		t.Skip("no cgo build here (no C compiler)")
	}
	p := startGateBin(t, gateBin.cgoPath, []string{"SHED_GATE_INSTANCE=tok"}, "--server-uid", strconv.Itoa(os.Getuid()))
	if !strings.Contains(p.ready, "CGO_ENABLED=0") {
		t.Errorf("ready = %q", p.ready)
	}
	if code := p.exitCode(t); code != 1 {
		t.Errorf("exit code = %d", code)
	}
}

// status is a thread status file with the given values.
func status(nnp, inh, prm, eff, amb string) string {
	return "Name:\tshed-gate\nUid:\t1000\t1000\t1000\t1000\nCapInh:\t" + inh + "\nCapPrm:\t" + prm +
		"\nCapEff:\t" + eff + "\nCapBnd:\t000001ffffffffff\nCapAmb:\t" + amb + "\nNoNewPrivs:\t" + nnp + "\nSeccomp:\t0\n"
}

func TestThreadStatusDecision(t *testing.T) {
	const zero = "0000000000000000"
	for _, tc := range []struct {
		name, status, want string
	}{
		{"unprivileged", status("1", zero, zero, zero, zero), ""},
		{"no no_new_privs", status("0", zero, zero, zero, zero), "no_new_privs is 0"},
		// cap_net_admin permitted only: not in effect, but the thread could
		// raise it.
		{"permitted only", status("1", zero, "0000000000001000", zero, zero), "CapPrm"},
		{"inheritable", status("1", "0000000000000400", zero, zero, zero), "CapInh"},
		{"effective", status("1", zero, zero, "0000000000000400", zero), "CapEff"},
		{"ambient", status("1", zero, zero, zero, "0000000000000400"), "CapAmb"},
		{"no ambient line", strings.Replace(status("1", zero, zero, zero, zero), "CapAmb:", "Other:", 1), "no CapAmb"},
		{"no NoNewPrivs line", strings.Replace(status("1", zero, zero, zero, zero), "NoNewPrivs:", "Other:", 1), "no NoNewPrivs"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			err := checkThreadStatus(tc.status)
			if tc.want == "" {
				if err != nil {
					t.Fatalf("refused: %v", err)
				}
				return
			}
			if err == nil || !strings.Contains(err.Error(), tc.want) {
				t.Fatalf("err = %v, want %q", err, tc.want)
			}
		})
	}
}

// Every thread is checked: one thread holding a permitted capability among
// clean ones refuses the gate.
func TestCheckThreadsReadsEveryThread(t *testing.T) {
	const zero = "0000000000000000"
	dir := t.TempDir()
	write := func(tid, body string) {
		if err := os.MkdirAll(filepath.Join(dir, tid), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(dir, tid, "status"), []byte(body), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	write("100", status("1", zero, zero, zero, zero))
	write("101", status("1", zero, zero, zero, zero))
	if err := checkThreads(dir); err != nil {
		t.Fatal(err)
	}
	write("102", status("1", zero, "0000000000001000", zero, zero))
	if err := checkThreads(dir); err == nil || !strings.Contains(err.Error(), "thread 102") {
		t.Fatalf("err = %v", err)
	}
	write("102", status("0", zero, zero, zero, zero))
	if err := checkThreads(dir); err == nil || !strings.Contains(err.Error(), "no_new_privs") {
		t.Fatalf("err = %v", err)
	}
	if err := checkThreads(t.TempDir()); err == nil {
		t.Error("no thread passed")
	}
}
