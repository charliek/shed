package helper

import (
	"bufio"
	"context"
	"crypto/rand"
	"encoding/hex"
	"errors"
	"fmt"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"golang.org/x/sys/unix"
)

// The process tests run the test binary itself as the holder, the stack
// child and a stand-in vfkit, chosen by an environment variable (tests
// only: the helper reads nothing from its environment). The child runs a
// fake stack that logs what it does to an events file, so a test can see
// which child read which frame and in what order.

const (
	roleEnv      = "SHED_VZNET_HELPER_TEST_ROLE"
	eventsEnv    = "SHED_VZNET_HELPER_TEST_EVENTS"
	delayFileEnv = "SHED_VZNET_HELPER_TEST_DELAY_FILE"
	delayForEnv  = "SHED_VZNET_HELPER_TEST_DELAY_FOR"
	fakeBuild    = "fake-build"
)

func TestMain(m *testing.M) {
	switch os.Getenv(roleEnv) {
	case "holder":
		// argv: <exe> vz-net holder <flags>
		os.Exit(HolderMain(os.Args[3:], HolderMainOptions{ChildEnv: []string{roleEnv + "=child"}}))
	case "child":
		os.Exit(ChildMain(ChildMainOptions{NewNet: newFakeNet, Build: fakeBuild}))
	case "vfkit":
		time.Sleep(time.Hour)
		os.Exit(0)
	}
	os.Exit(m.Run())
}

// fakeNet is the stack the test child runs: it learns its peer as the real
// link does (the first datagram "VFKT", then connect), logs each frame it
// reads, and logs each state it receives and applies.
type fakeNet struct {
	nic    *net.UnixConn
	events string
	mu     sync.Mutex
	peer   bool
}

func newFakeNet(cfg NetConfig) (Net, error) {
	n := &fakeNet{nic: cfg.NIC, events: os.Getenv(eventsEnv)}
	rc, err := cfg.NIC.SyscallConn()
	if err != nil {
		return nil, err
	}
	_ = rc.Control(func(fd uintptr) {
		if _, err := unix.Getpeername(int(fd)); err == nil {
			n.peer = true
		}
	})
	n.event("new", "connected=%v vfkit=%d", n.peer, cfg.VfkitPID)
	return n, nil
}

func (n *fakeNet) event(kind, format string, args ...any) {
	if n.events == "" {
		return
	}
	f, err := os.OpenFile(n.events, os.O_APPEND|os.O_WRONLY|os.O_CREATE, 0o600)
	if err != nil {
		return
	}
	defer f.Close()
	fmt.Fprintf(f, "%d %s %s\n", os.Getpid(), kind, fmt.Sprintf(format, args...))
}

func (n *fakeNet) Apply(ps *ParsedState) (bool, error) {
	n.event("recv", "%d", ps.Generation)
	if p := os.Getenv(delayFileEnv); p != "" && os.Remove(p) == nil {
		d, _ := time.ParseDuration(os.Getenv(delayForEnv))
		time.Sleep(d)
	}
	n.event("applied", "%d", ps.Generation)
	return true, nil
}

func (n *fakeNet) Start() error {
	n.event("start", "")
	go func() {
		buf := make([]byte, 2048)
		for {
			k, from, err := n.nic.ReadFromUnix(buf)
			if err != nil {
				return
			}
			n.mu.Lock()
			peer := n.peer
			n.mu.Unlock()
			if !peer {
				if string(buf[:k]) == "VFKT" && from != nil {
					rc, _ := n.nic.SyscallConn()
					var cerr error
					_ = rc.Control(func(fd uintptr) { cerr = unix.Connect(int(fd), &unix.SockaddrUnix{Name: from.Name}) })
					if cerr == nil {
						n.mu.Lock()
						n.peer = true
						n.mu.Unlock()
						n.event("peer", "%s", from.Name)
					}
				}
				continue
			}
			n.event("frame", "%s", buf[:k])
		}
	}()
	return nil
}

func (n *fakeNet) SetVfkitPID(pid int) { n.event("vfkit", "%d", pid) }

func (n *fakeNet) Stop() {
	n.event("stop", "")
	_ = n.nic.Close()
}

// event is one line of the events file.
type event struct {
	pid  int
	kind string
	arg  string
}

func readEvents(t *testing.T, path string) []event {
	t.Helper()
	f, err := os.Open(path)
	if errors.Is(err, os.ErrNotExist) {
		return nil
	}
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	var out []event
	sc := bufio.NewScanner(f)
	for sc.Scan() {
		parts := strings.SplitN(sc.Text(), " ", 3)
		if len(parts) < 2 {
			continue
		}
		pid, _ := strconv.Atoi(parts[0])
		e := event{pid: pid, kind: parts[1]}
		if len(parts) == 3 {
			e.arg = parts[2]
		}
		out = append(out, e)
	}
	return out
}

// frameSeqs are the sequence numbers of the frames pid read.
func frameSeqs(evs []event, pid int) []int {
	var out []int
	for _, e := range evs {
		if e.pid == pid && e.kind == "frame" {
			if n, err := strconv.Atoi(strings.TrimPrefix(e.arg, "seq=")); err == nil {
				out = append(out, n)
			}
		}
	}
	return out
}

func eventually(t *testing.T, timeout time.Duration, what string, cond func() bool) {
	t.Helper()
	deadline := time.Now().Add(timeout)
	for !cond() {
		if time.Now().After(deadline) {
			t.Fatalf("timed out waiting for %s", what)
		}
		time.Sleep(10 * time.Millisecond)
	}
}

// shortDir is a socket directory with a short path (macOS's temporary
// directories are too long for a socket path), mode 0700.
func shortDir(t *testing.T) string {
	t.Helper()
	d, err := os.MkdirTemp("/tmp", "vzh-")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.RemoveAll(d) })
	return d
}

var testMAC = net.HardwareAddr{0x52, 0x54, 0x00, 0xaa, 0xbb, 0xcc}

// world is one shed's helper started as a process.
type world struct {
	t      *testing.T
	exe    string
	dir    string
	events string
	cred   []byte
	l      *Launched
	vfkit  *exec.Cmd
	vsock  *net.UnixConn
	procs  Procs
}

type worldOpts struct {
	deadline time.Duration
	env      []string
}

func newWorld(t *testing.T, o worldOpts) *world {
	t.Helper()
	exe, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	if o.deadline == 0 {
		o.deadline = 30 * time.Second
	}
	w := &world{t: t, exe: exe, dir: shortDir(t), events: filepath.Join(t.TempDir(), "events"), procs: SystemProcs()}
	w.cred, err = NewCredential()
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	env := append([]string{roleEnv + "=holder", eventsEnv + "=" + w.events}, o.env...)
	w.l, err = Launch(ctx, LaunchOptions{Executable: exe, SocketDir: w.dir, GuestMAC: testMAC,
		StartDeadline: o.deadline, Credential: w.cred, Log: os.Stderr, Env: env})
	if err != nil {
		t.Fatalf("launch: %v", err)
	}
	t.Cleanup(func() {
		// Through the managed process: a holder already reaped (the
		// deadline and stop cases) is not signalled by its old pid.
		select {
		case <-w.l.Exited:
		default:
			w.l.Kill()
		}
		<-w.l.Exited
		if w.vfkit != nil {
			_ = w.vfkit.Process.Kill()
			_ = w.vfkit.Wait()
		}
		if w.vsock != nil {
			_ = w.vsock.Close()
		}
	})
	return w
}

func (w *world) ctx() context.Context {
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	w.t.Cleanup(cancel)
	return ctx
}

func (w *world) status() *Status {
	w.t.Helper()
	s, err := w.l.Status(w.ctx())
	if err != nil {
		w.t.Fatalf("status: %v", err)
	}
	return s
}

func noneState(gen uint64) ShedState { return ShedState{Generation: gen, Mode: ModeNone} }

func (w *world) apply(gen uint64) {
	w.t.Helper()
	r, err := w.l.SetShedState(w.ctx(), noneState(gen))
	if err != nil {
		w.t.Fatalf("set_shed_state %d: %v", gen, err)
	}
	if !r.PolicyActive || r.Generation != gen {
		w.t.Fatalf("set_shed_state %d: %+v", gen, r)
	}
}

func (w *world) nicArg() string {
	return "virtio-net,unixSocketPath=" + NICPath(w.dir) + ",mac=" + testMAC.String()
}

// startVfkit starts the stand-in vfkit (its argv carries the NIC argument)
// and returns its identity.
func (w *world) startVfkit() VfkitIdentity {
	w.t.Helper()
	cmd := exec.Command(w.exe, "--device", w.nicArg())
	cmd.Env = append(os.Environ(), roleEnv+"=vfkit")
	if err := cmd.Start(); err != nil {
		w.t.Fatal(err)
	}
	w.vfkit = cmd
	start, err := w.procs.StartTime(cmd.Process.Pid)
	if err != nil {
		w.t.Fatal(err)
	}
	// Wait for the argv to be the stand-in's (after exec).
	eventually(w.t, 5*time.Second, "vfkit's argv", func() bool {
		a, err := w.procs.Args(cmd.Process.Pid)
		return err == nil && len(a) == 3 && a[2] == w.nicArg()
	})
	return VfkitIdentity{PID: cmd.Process.Pid, StartTime: start, NICArg: w.nicArg()}
}

func (w *world) setVfkit() VfkitIdentity {
	w.t.Helper()
	v := w.startVfkit()
	if _, err := w.l.SetVfkit(w.ctx(), v); err != nil {
		w.t.Fatalf("set_vfkit: %v", err)
	}
	return v
}

// connectNIC binds the stand-in vfkit's socket (named as vfkit names it)
// and sends its hello, then waits for the child to take it as its peer.
func (w *world) connectNIC() {
	w.t.Helper()
	var r [4]byte
	_, _ = rand.Read(r[:])
	path := filepath.Join(w.dir, fmt.Sprintf("vfkit-%x-%s.sock", w.vfkit.Process.Pid, hex.EncodeToString(r[:])))
	c, err := net.ListenUnixgram("unixgram", &net.UnixAddr{Name: path, Net: "unixgram"})
	if err != nil {
		w.t.Fatal(err)
	}
	w.vsock = c
	if _, err := c.WriteToUnix([]byte("VFKT"), &net.UnixAddr{Name: NICPath(w.dir), Net: "unixgram"}); err != nil {
		w.t.Fatal(err)
	}
	eventually(w.t, 5*time.Second, "the child's peer", func() bool {
		for _, e := range readEvents(w.t, w.events) {
			if e.kind == "peer" {
				return true
			}
		}
		return false
	})
}

// traffic sends numbered frames every interval until stop is called, and
// returns the next sequence number and the first send error.
type traffic struct {
	mu   sync.Mutex
	next int
	err  error
	quit chan struct{}
	done chan struct{}
}

func (w *world) traffic(interval time.Duration) *traffic {
	tr := &traffic{next: 1, quit: make(chan struct{}), done: make(chan struct{})}
	nic := &net.UnixAddr{Name: NICPath(w.dir), Net: "unixgram"}
	go func() {
		defer close(tr.done)
		for {
			select {
			case <-tr.quit:
				return
			case <-time.After(interval):
			}
			tr.mu.Lock()
			seq := tr.next
			tr.mu.Unlock()
			_ = w.vsock.SetWriteDeadline(time.Now().Add(2 * time.Second))
			_, err := w.vsock.WriteToUnix(fmt.Appendf(nil, "seq=%d", seq), nic)
			tr.mu.Lock()
			if err != nil {
				if tr.err == nil {
					tr.err = err
				}
			} else {
				tr.next++
			}
			tr.mu.Unlock()
		}
	}()
	// Stopped even when a test ends early (t.Fatal); a test that must stop
	// sending before it reads still calls stop itself.
	w.t.Cleanup(tr.stop)
	return tr
}

func (tr *traffic) sent() int {
	tr.mu.Lock()
	defer tr.mu.Unlock()
	return tr.next - 1
}

func (tr *traffic) stop() {
	select {
	case <-tr.quit:
	default:
		close(tr.quit)
	}
	<-tr.done
}

func (w *world) holderPID() int { return w.l.Identity().PID }

func hexOf(b []byte) string { return hex.EncodeToString(b) }

// filepathProc is a /proc file (Linux; elsewhere reading it fails).
func filepathProc(pid int, name string) string {
	return filepath.Join("/proc", strconv.Itoa(pid), name)
}

func countEvents(evs []event, kind string) int {
	n := 0
	for _, e := range evs {
		if e.kind == kind {
			n++
		}
	}
	return n
}
