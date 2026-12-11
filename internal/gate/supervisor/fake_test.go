//go:build linux

package supervisor

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"testing"
	"time"

	"github.com/charliek/shed/internal/config"
	"github.com/charliek/shed/internal/gate"
	"github.com/charliek/shed/internal/gate/channel"
	"github.com/charliek/shed/internal/gate/control"
	"github.com/charliek/shed/internal/gate/policy"
	"github.com/charliek/shed/internal/netrules"
)

// The fake world: a fake process table, and gates served in this process
// over the real control channel. Every fake gate's socket peer is this
// process, so a fake gate is "pid os.Getpid()" with a start time of its own;
// other fake pids are entries in the table only.

const testServer = "srv-a"

type fakeBackend struct {
	mu      sync.Mutex
	gen     uint64
	sheds   map[netip.Addr]gate.ShedState
	refuse  map[netip.Addr]string
	block   chan struct{} // non-nil: SetState waits for it
	dead    chan struct{} // closed when the fake gate is killed
	applied []uint64
}

func (b *fakeBackend) SetState(generation uint64, sheds map[netip.Addr]gate.ShedState) (gate.SetStateResult, error) {
	b.mu.Lock()
	block := b.block
	b.mu.Unlock()
	if block != nil {
		select {
		case <-block:
		case <-b.dead:
			return gate.SetStateResult{}, gate.ErrClosed
		}
	}
	b.mu.Lock()
	defer b.mu.Unlock()
	if generation <= b.gen {
		return gate.SetStateResult{}, fmt.Errorf("%w: %d is not newer than %d", gate.ErrStaleGeneration, generation, b.gen)
	}
	b.gen = generation
	b.sheds = sheds
	b.applied = append(b.applied, generation)
	res := gate.SetStateResult{Generation: generation, Sheds: map[netip.Addr]gate.ShedResult{}}
	for a := range sheds {
		if why, ok := b.refuse[a]; ok {
			res.Sheds[a] = gate.ShedResult{State: gate.ShedRefused, Reason: why}
		} else {
			res.Sheds[a] = gate.ShedResult{State: gate.ShedLoaded}
		}
	}
	return res, nil
}

func (b *fakeBackend) Status() map[netip.Addr]gate.ShedStatus {
	b.mu.Lock()
	defer b.mu.Unlock()
	out := map[netip.Addr]gate.ShedStatus{}
	for a, s := range b.sheds {
		st := gate.ShedStatus{Identity: s.Identity, State: gate.ShedLoaded}
		// The names it holds a value for: a list's (this fake keeps
		// nothing across a "keep", as a gate that was restarted).
		if s.Credentials != nil {
			for _, v := range s.Credentials.Values {
				st.Credentials = append(st.Credentials, v.Name)
			}
		}
		out[a] = st
	}
	return out
}

func (b *fakeBackend) Generation() uint64 {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.gen
}

func (b *fakeBackend) names() []string {
	b.mu.Lock()
	defer b.mu.Unlock()
	var out []string
	for _, s := range b.sheds {
		out = append(out, s.Identity.Name)
	}
	return sortStrings(out)
}

func sortStrings(s []string) []string {
	for i := 1; i < len(s); i++ {
		for j := i; j > 0 && s[j] < s[j-1]; j-- {
			s[j], s[j-1] = s[j-1], s[j]
		}
	}
	return s
}

type fakeGate struct {
	start  uint64
	cancel context.CancelFunc
	served chan struct{}
	exited chan struct{}
	be     *fakeBackend
	once   sync.Once
}

type fakeWorld struct {
	t       *testing.T
	base    string
	proc    string
	mu      sync.Mutex
	nextST  uint64
	gates   []*fakeGate
	spawns  int
	signals []string
	events  []string
	// Settings for the next spawned gate.
	build      string
	be         func() *fakeBackend
	spawnErr   error
	signalErr  error
	closedWhy  []string
	openCalls  int
	logs       []string
	tokenEvery string // when set, the gate answers this instance token
	// reuseAfterSpawn: the spawned gate exits at once and its pid is given
	// to another process (a shed-gate of this server, at another start
	// time) before the supervisor connects.
	reuseAfterSpawn bool
	reused          uint64
}

func newFakeWorld(t *testing.T) *fakeWorld {
	t.Helper()
	base, err := os.MkdirTemp("", "gsup")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.RemoveAll(base) })
	w := &fakeWorld{t: t, base: base, proc: filepath.Join(base, "proc"), nextST: 1000, build: channel.Build()}
	if err := os.MkdirAll(w.proc, 0o755); err != nil {
		t.Fatal(err)
	}
	w.be = func() *fakeBackend { return &fakeBackend{} }
	return w
}

func (w *fakeWorld) event(e string) {
	w.mu.Lock()
	defer w.mu.Unlock()
	w.events = append(w.events, e)
}

// writeProc writes a process table entry.
func (w *fakeWorld) writeProc(pid int, start uint64, argv []string, uid uint32) {
	w.t.Helper()
	dir := filepath.Join(w.proc, strconv.Itoa(pid))
	if err := os.MkdirAll(dir, 0o755); err != nil {
		w.t.Fatal(err)
	}
	stat := fmt.Sprintf("%d (%s) S%s %d 0 0\n", pid, filepath.Base(argv[0]), strings.Repeat(" 0", 18), start)
	files := map[string]string{
		"stat":    stat,
		"cmdline": strings.Join(argv, "\x00") + "\x00",
		"status":  fmt.Sprintf("Name:\t%s\nUid:\t%d\t%d\t%d\t%d\n", filepath.Base(argv[0]), uid, uid, uid, uid),
	}
	for name, body := range files {
		if err := os.WriteFile(filepath.Join(dir, name), []byte(body), 0o644); err != nil {
			w.t.Fatal(err)
		}
	}
}

func (w *fakeWorld) removeProc(pid int) { _ = os.RemoveAll(filepath.Join(w.proc, strconv.Itoa(pid))) }

// gateArgv is a gate's command line with control socket socket.
func gateArgv(socket string) []string {
	return []string{"/usr/local/bin/shed-gate", "--server", testServer, "--listen", "172.30.0.1", "--control", socket}
}

func (w *fakeWorld) config() Config {
	return Config{
		ServerName: testServer,
		Binary:     "/usr/local/bin/shed-gate",
		User:       "gateuser",
		ListenIP:   netip.MustParseAddr("172.30.0.1"),
		Ports:      gate.Ports{HTTP: 15080, TLS: 15443, TCP: 15000, DNS: 15353},
		SocketPath: filepath.Join(w.base, "run", "gate", "control.sock"),
		RecordPath: filepath.Join(w.base, "state", "gate.json"),
		AuditPath:  filepath.Join(w.base, "state", "gate", "audit.jsonl"),
		LogPath:    filepath.Join(w.base, "state", "gate.log"),
		ProcRoot:   w.proc,
		LookupUser: func(string) (uint32, uint32, error) { return uint32(os.Getuid()), uint32(os.Getgid()), nil },
		Rules:      netrules.Static(&config.ServerConfig{Name: testServer}),
		BuildState: func(_ *netrules.Snapshot, id, gen uint64, sheds []control.StateShed) (*control.BuiltState, error) {
			return buildTestState(id, gen, sheds)
		},
		OnClosed: func(why string) {
			w.mu.Lock()
			w.closedWhy = append(w.closedWhy, why)
			w.events = append(w.events, "closed")
			w.mu.Unlock()
		},
		OnOpen: func() {
			w.mu.Lock()
			w.openCalls++
			w.events = append(w.events, "open")
			w.mu.Unlock()
		},
		Logf: func(format string, args ...any) {
			w.mu.Lock()
			w.logs = append(w.logs, fmt.Sprintf(format, args...))
			w.mu.Unlock()
		},
		AckTimeout:   500 * time.Millisecond,
		StartTimeout: 2 * time.Second,
		StopGrace:    500 * time.Millisecond,
		BackoffMin:   20 * time.Millisecond,
		BackoffMax:   100 * time.Millisecond,
		pin:          w.pin,
		spawn:        w.spawn,
	}
}

// buildTestState builds a set_state with a fixed policy per shed.
func buildTestState(id, gen uint64, sheds []control.StateShed) (*control.BuiltState, error) {
	p := &control.SetStateParams{Generation: gen, Sheds: map[netip.Addr]gate.ShedState{}}
	for _, s := range sheds {
		st := gate.ShedState{
			Identity: gate.ShedIdentity{Name: s.Shed.Name, CreatedAt: s.Shed.CreatedAt},
			Policy:   json.RawMessage(`{"version":1,"mode":"gated","audit":false,"allow":[]}`),
		}
		if g := s.Gate; g != nil {
			raw, err := json.Marshal(policy.Policy{Version: policy.Version, Mode: policy.ModeGated, Credentials: g.Credentials})
			if err != nil {
				return nil, err
			}
			st.Policy, st.Credentials, st.CA = raw, g.Values, g.CA
		}
		p.Sheds[s.Addr] = st
	}
	msg, err := control.EncodeSetState(id, p)
	if err != nil {
		return nil, err
	}
	return &control.BuiltState{Message: msg, Params: p, Missing: map[netip.Addr][]string{}, Unresolved: map[netip.Addr]error{}}, nil
}

func (w *fakeWorld) newSup(cfg Config) *Supervisor {
	w.t.Helper()
	s, err := New(cfg)
	if err != nil {
		w.t.Fatal(err)
	}
	w.t.Cleanup(s.Close)
	return s
}

// serve starts an in-process gate at the config's socket with token, as
// pid os.Getpid() with a new start time.
func (w *fakeWorld) serve(cfg *Config, token string) *fakeGate {
	w.t.Helper()
	if err := os.MkdirAll(filepath.Dir(cfg.SocketPath), 0o700); err != nil {
		w.t.Fatal(err)
	}
	_ = os.Remove(cfg.SocketPath)
	ln, err := net.Listen("unix", cfg.SocketPath)
	if err != nil {
		w.t.Fatal(err)
	}
	w.mu.Lock()
	w.nextST++
	st := w.nextST
	be := w.be()
	be.dead = make(chan struct{})
	build := w.build
	if w.tokenEvery != "" {
		token = w.tokenEvery
	}
	w.mu.Unlock()
	w.writeProc(os.Getpid(), st, gateArgv(cfg.SocketPath), uint32(os.Getuid()))
	ctx, cancel := context.WithCancel(context.Background())
	fg := &fakeGate{start: st, cancel: cancel, served: make(chan struct{}), exited: make(chan struct{}), be: be}
	go func() {
		defer close(fg.served)
		_ = channel.Serve(ctx, ln, channel.ServeConfig{Backend: be, Build: build, Instance: token, AllowUID: uint32(os.Getuid())})
	}()
	w.mu.Lock()
	w.gates = append(w.gates, fg)
	w.mu.Unlock()
	w.t.Cleanup(func() { w.kill(fg) })
	return fg
}

// kill ends a fake gate as if its process exited.
func (w *fakeWorld) kill(fg *fakeGate) {
	fg.once.Do(func() {
		close(fg.be.dead)
		fg.cancel()
		<-fg.served
		// The pid entry goes, if it is still this gate's.
		if st, err := (procTable{root: w.proc}).startTime(os.Getpid()); err == nil && st == fg.start {
			w.removeProc(os.Getpid())
		}
		close(fg.exited)
	})
}

func (w *fakeWorld) spawn(_ context.Context, s *Supervisor, uid, gid uint32, token string) (*spawned, error) {
	w.mu.Lock()
	err := w.spawnErr
	w.spawns++
	reuse := w.reuseAfterSpawn
	w.mu.Unlock()
	if err != nil {
		return nil, err
	}
	w.event("spawn")
	fg := w.serve(&s.cfg, token)
	if reuse {
		w.kill(fg)
		w.mu.Lock()
		w.nextST++
		w.reused = w.nextST
		w.mu.Unlock()
		w.writeProc(os.Getpid(), w.reused, gateArgv(s.cfg.SocketPath), uint32(os.Getuid()))
	}
	return &spawned{pid: os.Getpid(), start: fg.start, proc: &fakeProc{w: w, pid: os.Getpid(), start: fg.start}, exited: fg.exited}, nil
}

// pin takes a handle on the process at pid now: bound to its start time,
// as a pidfd is bound to the process.
func (w *fakeWorld) pin(pid int) (process, error) {
	st, err := (procTable{root: w.proc}).startTime(pid)
	if err != nil {
		return nil, os.ErrProcessDone
	}
	return &fakeProc{w: w, pid: pid, start: st}, nil
}

// fakeProc is a handle on one fake process (pid and start time).
type fakeProc struct {
	w     *fakeWorld
	pid   int
	start uint64
}

// gate is the fake gate this handle holds, if it holds one.
func (p *fakeProc) gate() *fakeGate {
	if p.pid != os.Getpid() {
		return nil
	}
	p.w.mu.Lock()
	defer p.w.mu.Unlock()
	for _, fg := range p.w.gates {
		if fg.start == p.start {
			return fg
		}
	}
	return nil
}

func (p *fakeProc) alive() bool {
	if fg := p.gate(); fg != nil {
		select {
		case <-fg.exited:
			return false
		default:
			return true
		}
	}
	st, err := (procTable{root: p.w.proc}).startTime(p.pid)
	return err == nil && st == p.start
}

func (p *fakeProc) Signal(sig syscall.Signal) error {
	if sig == 0 {
		if p.alive() {
			return nil
		}
		return os.ErrProcessDone
	}
	w := p.w
	w.mu.Lock()
	w.signals = append(w.signals, fmt.Sprintf("%d/%d %s", p.pid, p.start, sig))
	w.events = append(w.events, "signal "+sig.String())
	err := w.signalErr
	w.mu.Unlock()
	if err != nil {
		return err
	}
	if !p.alive() {
		return os.ErrProcessDone
	}
	if fg := p.gate(); fg != nil {
		w.kill(fg)
		return nil
	}
	w.removeProc(p.pid)
	return nil
}

func (p *fakeProc) Exited(d time.Duration) (bool, error) {
	deadline := time.Now().Add(d)
	for p.alive() {
		if time.Now().After(deadline) {
			return false, nil
		}
		time.Sleep(5 * time.Millisecond)
	}
	return true, nil
}

func (p *fakeProc) Release() {}

func (w *fakeWorld) current() *fakeGate {
	w.mu.Lock()
	defer w.mu.Unlock()
	if len(w.gates) == 0 {
		return nil
	}
	return w.gates[len(w.gates)-1]
}

func (w *fakeWorld) count() (spawns int, signals []string) {
	w.mu.Lock()
	defer w.mu.Unlock()
	return w.spawns, append([]string(nil), w.signals...)
}

func (w *fakeWorld) logged(sub string) bool {
	w.mu.Lock()
	defer w.mu.Unlock()
	for _, l := range w.logs {
		if strings.Contains(l, sub) {
			return true
		}
	}
	return false
}

func (w *fakeWorld) countLogged(sub string) int {
	w.mu.Lock()
	defer w.mu.Unlock()
	n := 0
	for _, l := range w.logs {
		if strings.Contains(l, sub) {
			n++
		}
	}
	return n
}

func shed(name string) *config.Shed {
	return &config.Shed{Name: name, CreatedAt: time.Date(2026, 12, 3, 10, 0, 0, 0, time.UTC), NetworkProfile: "gated"}
}

var (
	addrA = netip.MustParseAddr("172.30.0.5")
	addrB = netip.MustParseAddr("172.30.0.6")
)

func eventually(t *testing.T, what string, cond func() bool) {
	t.Helper()
	deadline := time.Now().Add(5 * time.Second)
	for !cond() {
		if time.Now().After(deadline) {
			t.Fatalf("timed out waiting for %s", what)
		}
		time.Sleep(10 * time.Millisecond)
	}
}

func TestGateStartsWithTheFirstGatedShedAndStopsAfterTheLast(t *testing.T) {
	w := newFakeWorld(t)
	cfg := w.config()
	s := w.newSup(cfg)
	ctx := context.Background()

	// A server with no gated shed starts nothing.
	if err := s.Adopt(ctx); err != nil {
		t.Fatal(err)
	}
	if err := s.Replace(ctx, nil); err != nil {
		t.Fatal(err)
	}
	if n, _ := w.count(); n != 0 || s.Running() {
		t.Fatalf("spawns = %d, running = %v with no gated shed", n, s.Running())
	}

	if err := s.Add(ctx, addrA, shed("alpha")); err != nil {
		t.Fatal(err)
	}
	fg := w.current()
	if n, _ := w.count(); n != 1 || !s.Open() {
		t.Fatalf("spawns = %d, open = %v after the first gated shed", n, s.Open())
	}
	if got := fg.be.names(); strings.Join(got, ",") != "alpha" {
		t.Errorf("gate state = %v", got)
	}
	rec, err := readRecord(cfg.RecordPath)
	if err != nil || rec == nil || rec.PID != os.Getpid() || rec.Start != fg.start || rec.Server != testServer || rec.Instance == "" {
		t.Fatalf("record = %+v, %v", rec, err)
	}
	if st, _ := s.ShedState(addrA, shed("alpha")); st != StateLoaded {
		t.Errorf("ShedState = %q", st)
	}

	if err := s.Add(ctx, addrB, shed("bravo")); err != nil {
		t.Fatal(err)
	}
	if n, _ := w.count(); n != 1 {
		t.Errorf("a second gated shed started another gate (%d)", n)
	}
	if got := strings.Join(fg.be.names(), ","); got != "alpha,bravo" {
		t.Errorf("gate state = %v", got)
	}
	if err := s.Remove(ctx, addrA); err != nil {
		t.Fatal(err)
	}
	if got := strings.Join(fg.be.names(), ","); got != "bravo" {
		t.Errorf("gate state after removing alpha = %v", got)
	}
	gens := fg.be.applied
	for i := 1; i < len(gens); i++ {
		if gens[i] <= gens[i-1] {
			t.Errorf("generations not increasing: %v", gens)
		}
	}

	if err := s.Remove(ctx, addrB); err != nil {
		t.Fatal(err)
	}
	if s.Running() {
		t.Error("the gate runs after the last gated shed")
	}
	select {
	case <-fg.exited:
	default:
		t.Error("the gate process was not stopped")
	}
	if rec, _ := readRecord(cfg.RecordPath); rec != nil {
		t.Error("the record outlived the gate")
	}
}

func TestAdoptsItsOwnGateAcrossAServerRestart(t *testing.T) {
	w := newFakeWorld(t)
	cfg := w.config()
	ctx := context.Background()
	s1 := w.newSup(cfg)
	if err := s1.Add(ctx, addrA, shed("alpha")); err != nil {
		t.Fatal(err)
	}
	fg := w.current()
	genBefore := fg.be.Generation()
	s1.Close() // the server stops; the gate keeps running (Q2)
	select {
	case <-fg.exited:
		t.Fatal("closing the supervisor stopped the gate")
	default:
	}

	s2 := w.newSup(cfg)
	if err := s2.Adopt(ctx); err != nil {
		t.Fatal(err)
	}
	if n, sig := w.count(); n != 1 || len(sig) != 0 {
		t.Fatalf("spawns = %d, signals = %v at adoption", n, sig)
	}
	if !s2.Running() || s2.PID() != os.Getpid() {
		t.Fatal("the gate was not adopted")
	}
	// Until the server pushes, what the gate holds is unknown: removing a
	// shed needs an acknowledgement or a stop.
	if err := s2.Replace(ctx, map[netip.Addr]*config.Shed{addrA: shed("alpha"), addrB: shed("bravo")}); err != nil {
		t.Fatal(err)
	}
	if got := strings.Join(fg.be.names(), ","); got != "alpha,bravo" {
		t.Errorf("gate state = %v", got)
	}
	if g := fg.be.Generation(); g <= genBefore {
		t.Errorf("generation %d after adoption is not past %d", g, genBefore)
	}
	if !s2.Open() {
		t.Error("not open after the push")
	}
}

// A change of the gate's resolvers while it runs replaces it: the gated
// sheds are closed, and the gate starts again with the new ones (and its
// record names them).
func TestSetExtraArgsReplacesTheRunningGate(t *testing.T) {
	w := newFakeWorld(t)
	cfg := w.config()
	ctx := context.Background()
	var mu sync.Mutex
	var closed []string
	cfg.OnClosed = func(why string) {
		mu.Lock()
		closed = append(closed, why)
		mu.Unlock()
	}
	s := w.newSup(cfg)
	if err := s.Add(ctx, addrA, shed("alpha")); err != nil {
		t.Fatal(err)
	}
	first := w.current()
	s.SetExtraArgs(cfg.ExtraArgs)
	if n, _ := w.count(); n != 1 {
		t.Fatalf("the same arguments replaced the gate (%d spawns)", n)
	}
	s.SetExtraArgs([]string{"--upstream", "192.0.2.53:53"})
	select {
	case <-first.exited:
	case <-time.After(5 * time.Second):
		t.Fatal("the gate started with the old resolvers was not stopped")
	}
	mu.Lock()
	if len(closed) == 0 || !strings.Contains(closed[0], "resolvers changed") {
		t.Errorf("the gated sheds were not closed: %v", closed)
	}
	mu.Unlock()
	deadline := time.Now().Add(5 * time.Second)
	for !s.Open() && time.Now().Before(deadline) {
		time.Sleep(10 * time.Millisecond)
	}
	if !s.Open() {
		t.Fatal("the gate did not start again with the new resolvers")
	}
	rec, err := readRecord(cfg.RecordPath)
	if err != nil || rec == nil || !slices.Equal(rec.Args, []string{"--upstream", "192.0.2.53:53"}) {
		t.Fatalf("record after the restart = %+v, %v", rec, err)
	}
}

func TestAdoptionRefusals(t *testing.T) {
	for _, tc := range []struct {
		name string
		// edit changes the record (and the world) after the first server
		// stopped.
		edit func(w *fakeWorld, r *Record, cfg *Config)
		// gateStopped: the gate the first server left is stopped.
		gateStopped bool
		// notSignalled are pids that must never be signalled.
		notSignalled []int
		log          string
		// noReAdd: the fake world cannot start a gate as another user.
		noReAdd bool
		// suspect: the recorded process does not answer as the gate on its
		// socket: it is never signalled, the record is kept, and no gate
		// starts (a gate may hold any shed's policy) until it answers or
		// exits.
		suspect bool
	}{
		{
			name:    "another instance token",
			edit:    func(_ *fakeWorld, r *Record, _ *Config) { r.Instance = "0123456789abcdef" },
			log:     "another instance token",
			suspect: true,
		},
		{
			name: "a peer pid that is not the recorded pid",
			edit: func(w *fakeWorld, r *Record, _ *Config) {
				// The record names pid 4242, a gate of this server by its
				// command line; the socket is answered by another process.
				w.writeProc(4242, 77, gateArgv(w.config().SocketPath), uint32(os.Getuid()))
				r.PID, r.Start = 4242, 77
			},
			gateStopped:  true, // swept: it is a gate of this server, not adopted
			notSignalled: []int{4242},
			log:          "the socket's peer is pid",
			suspect:      true,
		},
		{
			name: "a start time that is not the recorded one",
			edit: func(_ *fakeWorld, r *Record, _ *Config) {
				r.Start++
			},
			gateStopped: true, // swept, as a gate of this server it did not adopt
			log:         "is gone or is not this server's gate",
		},
		{
			name: "a recorded pid that is not a gate",
			edit: func(w *fakeWorld, r *Record, _ *Config) {
				w.writeProc(4343, 88, []string{"/usr/bin/sleep", "60"}, uint32(os.Getuid()))
				r.PID, r.Start = 4343, 88
			},
			gateStopped:  true, // the real gate is swept
			notSignalled: []int{4343},
			log:          "is gone or is not this server's gate",
		},
		{
			name: "another build",
			edit: func(_ *fakeWorld, _ *Record, cfg *Config) {
				cfg.Build = "v9.9.9 (other)"
			},
			gateStopped: true,
			log:         "replacing it",
		},
		{
			name: "the gate user changed",
			edit: func(_ *fakeWorld, _ *Record, cfg *Config) {
				cfg.LookupUser = func(string) (uint32, uint32, error) { return uint32(os.Getuid()) + 1, 4000, nil }
			},
			gateStopped: true,
			log:         "and the gate user",
			noReAdd:     true,
		},
		{
			name: "other ports",
			edit: func(_ *fakeWorld, _ *Record, cfg *Config) {
				cfg.Ports.HTTP = 16080
			},
			gateStopped: true,
			log:         "and the config says",
		},
		{
			// The host's resolvers changed while the server was down: the
			// gate still asks the old ones, which the fence no longer
			// lets it reach.
			name: "other resolvers",
			edit: func(_ *fakeWorld, _ *Record, cfg *Config) {
				cfg.ExtraArgs = []string{"--upstream", "192.0.2.53:53"}
			},
			gateStopped: true,
			log:         "the host's resolvers changed",
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			w := newFakeWorld(t)
			cfg := w.config()
			ctx := context.Background()
			s1 := w.newSup(cfg)
			if err := s1.Add(ctx, addrA, shed("alpha")); err != nil {
				t.Fatal(err)
			}
			fg := w.current()
			s1.Close()
			rec, err := readRecord(cfg.RecordPath)
			if err != nil || rec == nil {
				t.Fatal(rec, err)
			}
			cfg2 := w.config()
			tc.edit(w, rec, &cfg2)
			if err := writeRecord(cfg.RecordPath, rec); err != nil {
				t.Fatal(err)
			}
			s2 := w.newSup(cfg2)
			if err := s2.Adopt(ctx); (err != nil) != tc.suspect {
				t.Fatalf("Adopt = %v, want an error: %v", err, tc.suspect)
			}
			if s2.Running() {
				t.Fatal("adopted")
			}
			stopped := false
			select {
			case <-fg.exited:
				stopped = true
			default:
			}
			if stopped != tc.gateStopped {
				t.Errorf("gate stopped = %v, want %v", stopped, tc.gateStopped)
			}
			_, sigs := w.count()
			for _, pid := range tc.notSignalled {
				for _, s := range sigs {
					if strings.HasPrefix(s, strconv.Itoa(pid)+"/") {
						t.Errorf("pid %d was signalled: %v", pid, sigs)
					}
				}
			}
			if !w.logged(tc.log) {
				t.Errorf("no log line with %q: %v", tc.log, w.logs)
			}
			if tc.suspect {
				if r, _ := readRecord(cfg.RecordPath); r == nil {
					t.Error("the record of a process not verified as the gate is gone")
				}
				if err := s2.Add(ctx, addrA, shed("alpha")); !errors.Is(err, config.ErrNetworkEnforcementUnavailableSentinel) {
					t.Errorf("Add with a suspect running = %v, want 503", err)
				}
				return
			}
			if r, _ := readRecord(cfg.RecordPath); r != nil {
				t.Error("a record of a gate not adopted is kept")
			}
			if tc.noReAdd {
				return
			}
			// The next gated shed starts a gate of its own.
			if err := s2.Add(ctx, addrA, shed("alpha")); err != nil {
				t.Fatal(err)
			}
			if n, _ := w.count(); n != 2 {
				t.Errorf("spawns = %d, want a new gate", n)
			}
		})
	}
}

func TestAnotherServersGateIsNeverTouched(t *testing.T) {
	w := newFakeWorld(t)
	cfg := w.config()
	ctx := context.Background()
	// Another server's gate, as the same user, and a record naming it.
	w.writeProc(5151, 99, gateArgv("srv-b"), uint32(os.Getuid()))
	rec := &Record{Server: testServer, PID: 5151, Start: 99, UID: uint32(os.Getuid()), Instance: "aa", Socket: cfg.SocketPath,
		Listen: "172.30.0.1", Ports: cfg.Ports}
	if err := writeRecord(cfg.RecordPath, rec); err != nil {
		t.Fatal(err)
	}
	s := w.newSup(cfg)
	if err := s.Adopt(ctx); err != nil {
		t.Fatal(err)
	}
	if err := s.Add(ctx, addrA, shed("alpha")); err != nil {
		t.Fatal(err)
	}
	_, sigs := w.count()
	for _, sg := range sigs {
		if strings.HasPrefix(sg, "5151/") {
			t.Errorf("another server's gate was signalled: %v", sigs)
		}
	}
	if _, err := os.Stat(filepath.Join(w.proc, "5151")); err != nil {
		t.Error("another server's gate is gone")
	}
}

func TestAGateThatDiesClosesTheShedsAndIsRestarted(t *testing.T) {
	w := newFakeWorld(t)
	cfg := w.config()
	ctx := context.Background()
	s := w.newSup(cfg)
	if err := s.Add(ctx, addrA, shed("alpha")); err != nil {
		t.Fatal(err)
	}
	first := w.current()
	gen := first.be.Generation()
	w.kill(first) // the gate exits

	eventually(t, "the gated sheds to be closed", func() bool {
		w.mu.Lock()
		defer w.mu.Unlock()
		return len(w.closedWhy) > 0
	})
	eventually(t, "a new gate holding the state", func() bool {
		cur := w.current()
		return cur != first && s.Open() && strings.Join(cur.be.names(), ",") == "alpha"
	})
	// Closed before it opened again, and nothing between.
	w.mu.Lock()
	ev := strings.Join(w.events, ",")
	w.mu.Unlock()
	if c, sp, o := strings.Index(ev, "closed"), strings.LastIndex(ev, "spawn"), strings.LastIndex(ev, "open"); c < 0 || c > sp || sp > o {
		t.Errorf("events = %s; want closed, then a new gate, then open", ev)
	}
	if g := w.current().be.Generation(); g <= gen {
		t.Errorf("the new gate's generation %d does not continue past %d", g, gen)
	}
	if st, _ := s.ShedState(addrA, shed("alpha")); st != StateLoaded {
		t.Errorf("ShedState = %q", st)
	}
}

func TestRestartBackoffIsBounded(t *testing.T) {
	s := &Supervisor{cfg: Config{BackoffMin: 500 * time.Millisecond, BackoffMax: 30 * time.Second}}
	var got []time.Duration
	for s.attempts = 0; s.attempts <= 10; s.attempts++ {
		got = append(got, s.backoff())
	}
	want := []time.Duration{500 * time.Millisecond, 500 * time.Millisecond, time.Second, 2 * time.Second, 4 * time.Second,
		8 * time.Second, 16 * time.Second, 30 * time.Second, 30 * time.Second, 30 * time.Second, 30 * time.Second}
	for i := range want {
		if got[i] != want[i] {
			t.Fatalf("backoff = %v, want %v", got, want)
		}
	}
}

func TestAGateThatCannotStartStaysClosedAndRetries(t *testing.T) {
	w := newFakeWorld(t)
	cfg := w.config()
	ctx := context.Background()
	w.spawnErr = unavailable("shed-gate did not start: address already in use")
	s := w.newSup(cfg)
	err := s.Add(ctx, addrA, shed("alpha"))
	if !errors.Is(err, config.ErrNetworkEnforcementUnavailableSentinel) || !strings.Contains(err.Error(), "address already in use") {
		t.Fatalf("Add = %v, want 503 with the reason", err)
	}
	if st, _ := s.ShedState(addrA, shed("alpha")); st != "" {
		t.Errorf("a shed whose add failed is in the state (%q)", st)
	}
	// A running shed whose gate cannot start is retried, with a growing wait.
	w.mu.Lock()
	w.spawnErr = nil
	w.mu.Unlock()
	if err := s.Add(ctx, addrA, shed("alpha")); err != nil {
		t.Fatal(err)
	}
	w.mu.Lock()
	w.spawnErr = unavailable("no")
	w.mu.Unlock()
	w.kill(w.current())
	eventually(t, "several attempts", func() bool {
		n, _ := w.count()
		return n >= 5
	})
	if s.Open() {
		t.Error("open while the gate cannot start")
	}
	if st, _ := s.ShedState(addrA, shed("alpha")); st != StateDown {
		t.Errorf("ShedState = %q, want down", st)
	}
	w.mu.Lock()
	w.spawnErr = nil
	w.mu.Unlock()
	eventually(t, "the gate back", s.Open)
}

func TestAStateTooLargeFailsClosed(t *testing.T) {
	w := newFakeWorld(t)
	cfg := w.config()
	tooLarge := func(_ *netrules.Snapshot, id, gen uint64, sheds []control.StateShed) (*control.BuiltState, error) {
		if len(sheds) > 1 {
			return nil, &control.StateTooLargeError{Bytes: 99, Limit: 10, Sheds: len(sheds)}
		}
		return buildTestState(id, gen, sheds)
	}
	cfg.BuildState = tooLarge
	ctx := context.Background()
	s := w.newSup(cfg)
	if err := s.Add(ctx, addrA, shed("alpha")); err != nil {
		t.Fatal(err)
	}
	fg := w.current()

	// Adding a shed whose state cannot be sent: nothing is sent, the shed
	// is refused, and the gate keeps the state it acknowledged.
	err := s.Add(ctx, addrB, shed("bravo"))
	var tl *control.StateTooLargeError
	if !errors.As(err, &tl) || !errors.Is(err, config.ErrNetworkEnforcementUnavailableSentinel) {
		t.Fatalf("Add = %v, want the too-large error as 503", err)
	}
	if st, _ := s.ShedState(addrB, shed("bravo")); st != "" {
		t.Errorf("bravo ShedState = %q", st)
	}
	if got := strings.Join(fg.be.names(), ","); got != "alpha" || !s.Open() {
		t.Errorf("gate state = %v, open = %v", got, s.Open())
	}

	// A whole state that cannot be sent (at server start) closes the gated
	// sheds and stops the gate: it may hold an older state.
	err = s.Replace(ctx, map[netip.Addr]*config.Shed{addrA: shed("alpha"), addrB: shed("bravo")})
	if !errors.As(err, &tl) {
		t.Fatalf("Replace = %v", err)
	}
	if s.Open() || s.Running() {
		t.Errorf("open = %v, running = %v after a state too large", s.Open(), s.Running())
	}
	select {
	case <-fg.exited:
	default:
		t.Error("the gate with an older state was not stopped")
	}
	w.mu.Lock()
	closed := len(w.closedWhy)
	w.mu.Unlock()
	if closed == 0 {
		t.Error("the gated sheds were not closed")
	}
	if st, _ := s.ShedState(addrA, shed("alpha")); st != StateDown {
		t.Errorf("alpha ShedState = %q, want down", st)
	}
	// No gate is started for a state it cannot be sent.
	time.Sleep(300 * time.Millisecond)
	if n, _ := w.count(); n != 1 {
		t.Errorf("spawns = %d; a gate was started for a state that cannot be sent", n)
	}
	// A state that fits is acknowledged and opens them again.
	if err := s.Remove(ctx, addrB); err != nil {
		t.Fatal(err)
	}
	eventually(t, "open again", s.Open)
}

func TestAnUnansweredPushClosesAndRemoveWaitsForTheStop(t *testing.T) {
	w := newFakeWorld(t)
	cfg := w.config()
	ctx := context.Background()
	s := w.newSup(cfg)
	if err := s.Add(ctx, addrA, shed("alpha")); err != nil {
		t.Fatal(err)
	}
	if err := s.Add(ctx, addrB, shed("bravo")); err != nil {
		t.Fatal(err)
	}
	fg := w.current()
	block := make(chan struct{})
	defer close(block)
	fg.be.mu.Lock()
	fg.be.block = block
	fg.be.mu.Unlock()

	// An add the gate does not answer: refused, the gated sheds closed, the
	// gate stopped (it may have applied it).
	w.mu.Lock()
	w.be = func() *fakeBackend { return &fakeBackend{block: make(chan struct{})} } // the next gate hangs too
	w.mu.Unlock()
	err := s.Add(ctx, netip.MustParseAddr("172.30.0.7"), shed("charlie"))
	if !errors.Is(err, config.ErrNetworkEnforcementUnavailableSentinel) {
		t.Fatalf("Add = %v", err)
	}
	select {
	case <-fg.exited:
	default:
		t.Fatal("a gate that did not answer was not stopped")
	}
	w.mu.Lock()
	closed := len(w.closedWhy)
	w.mu.Unlock()
	if closed == 0 || s.Open() {
		t.Fatal("the gated sheds were not closed")
	}

	// Remove while the restarted gate does not answer either: it returns
	// only once the gate is stopped.
	eventually(t, "a restarted gate", func() bool { return w.current() != fg })
	w.event("remove-start")
	if err := s.Remove(ctx, addrA); err != nil {
		t.Fatal(err)
	}
	w.event("remove-returned")
	w.mu.Lock()
	ev := strings.Join(w.events, ",")
	w.mu.Unlock()
	i, j := strings.LastIndex(ev, "remove-start"), strings.LastIndex(ev, "remove-returned")
	if !strings.Contains(ev[i:j], "signal") {
		t.Errorf("Remove returned without the gate being stopped: %s", ev)
	}
}

func TestRemoveRefusesWhenTheGateCannotBeStopped(t *testing.T) {
	w := newFakeWorld(t)
	cfg := w.config()
	ctx := context.Background()
	s := w.newSup(cfg)
	for addr, name := range map[netip.Addr]string{addrA: "alpha", addrB: "bravo"} {
		if err := s.Add(ctx, addr, shed(name)); err != nil {
			t.Fatal(err)
		}
	}
	fg := w.current()
	block := make(chan struct{})
	defer close(block)
	fg.be.mu.Lock()
	fg.be.block = block
	fg.be.mu.Unlock()
	w.mu.Lock()
	w.signalErr = errors.New("operation not permitted")
	w.mu.Unlock()
	// The push without alpha goes unanswered, and the gate cannot be
	// stopped: alpha's address must not be released.
	err := s.Remove(ctx, addrA)
	if !errors.Is(err, config.ErrNetworkEnforcementUnavailableSentinel) || !strings.Contains(err.Error(), "could not be stopped") {
		t.Fatalf("Remove = %v; the address must not be released", err)
	}
	if s.Open() {
		t.Error("open after an unanswered push")
	}
	// The last shed: the gate is stopped, which fails too.
	if err := s.Remove(ctx, addrB); err == nil {
		t.Error("Remove of the last shed succeeded with a gate that cannot be stopped")
	}
	// Once it can be stopped, the removal goes through.
	w.mu.Lock()
	w.signalErr = nil
	w.mu.Unlock()
	if err := s.Remove(ctx, addrB); err != nil {
		t.Fatal(err)
	}
	if s.Running() {
		t.Error("still running")
	}
}

func TestARefusedPolicyIsReportedAndLogged(t *testing.T) {
	w := newFakeWorld(t)
	w.be = func() *fakeBackend {
		return &fakeBackend{refuse: map[netip.Addr]string{addrA: `policy: unknown member "credentials"`}}
	}
	s := w.newSup(w.config())
	if err := s.Add(context.Background(), addrA, shed("alpha")); err != nil {
		t.Fatal(err)
	}
	st, why := s.ShedState(addrA, shed("alpha"))
	if st != StateRefused || !strings.Contains(why, "credentials") {
		t.Errorf("ShedState = %q, %q", st, why)
	}
	if !w.logged("refused gated shed alpha") {
		t.Errorf("not logged: %v", w.logs)
	}
}

func TestMissingRuleSetsAreLoggedAtPush(t *testing.T) {
	w := newFakeWorld(t)
	cfg := w.config()
	cfg.BuildState = nil // the real BuildSetState
	s := w.newSup(cfg)
	sh := shed("alpha")
	sh.NetworkRules = []string{"github", "staging"}
	sh.NetworkRulesServer = []string{"staging"}
	if err := s.Add(context.Background(), addrA, sh); err != nil {
		t.Fatal(err)
	}
	const warning = "gated shed alpha names rule set(s) staging that this server does not have"
	if !w.logged(warning) {
		t.Errorf("not logged: %v", w.logs)
	}
	// Once per incarnation: another push, and a stop and start of the same
	// shed, log nothing more; the shed created again (a new creation time,
	// the same name and address) is logged again.
	if err := s.Add(context.Background(), addrB, shed("beta")); err != nil {
		t.Fatal(err)
	}
	if err := s.Remove(context.Background(), addrA); err != nil {
		t.Fatal(err)
	}
	if err := s.Add(context.Background(), addrA, sh); err != nil {
		t.Fatal(err)
	}
	if n := w.countLogged(warning); n != 1 {
		t.Errorf("logged %d times in one incarnation: %v", n, w.logs)
	}
	if err := s.Remove(context.Background(), addrA); err != nil {
		t.Fatal(err)
	}
	again := *sh
	again.CreatedAt = sh.CreatedAt.Add(time.Hour)
	if err := s.Add(context.Background(), addrA, &again); err != nil {
		t.Fatal(err)
	}
	if n := w.countLogged(warning); n != 2 {
		t.Errorf("logged %d times over two incarnations, want 2: %v", n, w.logs)
	}
}

// flipCatalog hands out snapshots of two configs in turn, so no two
// snapshots in a row agree: staging allows one host in the first and
// another in the second.
type flipCatalog struct {
	mu    sync.Mutex
	calls int
	cfgs  [2]*config.ServerConfig
}

func (c *flipCatalog) Snapshot() *netrules.Snapshot {
	c.mu.Lock()
	defer c.mu.Unlock()
	cfg := c.cfgs[c.calls%2]
	c.calls++
	return netrules.Static(cfg).Snapshot()
}

func (c *flipCatalog) count() int {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.calls
}

// A push reads the rule-set catalog once, and resolves every shed it sends,
// in every attempt (a stale generation answered by sending again), from
// that one snapshot (plan 047 §3.3.1): a catalog that changes between two
// reads is never half sent.
func TestOneSnapshotPerPush(t *testing.T) {
	staging := func(host string) *config.ServerConfig {
		return &config.ServerConfig{Name: testServer, Network: &config.NetworkConfig{RuleSets: map[string]config.RuleSetConfig{
			"staging": {Allow: []config.RuleEntryConfig{{Host: host}}},
		}}}
	}
	w := newFakeWorld(t)
	cfg := w.config()
	cfg.BuildState = nil // the real BuildSetState
	cat := &flipCatalog{cfgs: [2]*config.ServerConfig{staging("one.example.test"), staging("two.example.test")}}
	cfg.Rules = cat
	s := w.newSup(cfg)
	ctx := context.Background()
	gated := func(name string) *config.Shed {
		sh := shed(name)
		sh.NetworkRules, sh.NetworkRulesServer = []string{"staging"}, []string{"staging"}
		return sh
	}
	if err := s.Add(ctx, addrA, gated("alpha")); err != nil {
		t.Fatal(err)
	}
	fg := w.current()
	// hosts are the host each shed the gate holds is allowed.
	hosts := func(t *testing.T) map[string]string {
		t.Helper()
		fg.be.mu.Lock()
		defer fg.be.mu.Unlock()
		out := map[string]string{}
		for _, st := range fg.be.sheds {
			pol, err := policy.Parse(st.Policy)
			if err != nil || len(pol.Allow) != 1 {
				t.Fatalf("%s: policy %s (%v)", st.Identity.Name, st.Policy, err)
			}
			out[st.Identity.Name] = pol.Allow[0].Host
		}
		return out
	}

	// The cases run in order: each adds a shed to the gate the one before
	// left running.
	held := 1
	for _, tt := range []struct {
		name  string
		stale bool
		addr  netip.Addr
		shed  string
	}{
		{"a push", false, addrB, "bravo"},
		{"a push sent again after a stale generation", true, netip.MustParseAddr("172.30.0.7"), "charlie"},
	} {
		t.Run(tt.name, func(t *testing.T) {
			var bumped uint64
			if tt.stale {
				// The gate holds a newer generation than the server knows
				// of: the first send is refused, and the push sends again.
				fg.be.mu.Lock()
				fg.be.gen += 10
				bumped = fg.be.gen
				fg.be.mu.Unlock()
			}
			before := cat.count()
			if err := s.Add(ctx, tt.addr, gated(tt.shed)); err != nil {
				t.Fatal(err)
			}
			held++
			if n := cat.count() - before; n != 1 {
				t.Errorf("the catalog was read %d times", n)
			}
			if tt.stale && fg.be.Generation() <= bumped {
				t.Fatalf("generation %d, not sent again past %d", fg.be.Generation(), bumped)
			}
			got := hosts(t)
			if len(got) != held {
				t.Fatalf("the gate holds %v, want %d sheds", got, held)
			}
			for name, host := range got {
				if host != got["alpha"] {
					t.Errorf("one push sent two snapshots: %v (%s)", got, name)
					break
				}
			}
		})
	}
}

// A gate is this server's by its control socket (in the server's own
// runtime directory), not by its server name: two servers of one name are
// told apart.
func TestIsServersGate(t *testing.T) {
	const sock = "/run/shed-a/gate/control.sock"
	for _, tc := range []struct {
		argv []string
		want bool
	}{
		{gateArgv(sock), true},
		{gateArgv("/run/shed-b/gate/control.sock"), false},
		{[]string{"/usr/local/bin/shed-gate", "--server", "srv-a", "--control", sock}, true},
		{[]string{"/usr/local/bin/shed-gate", "--server", "srv-a", "--control", sock + "x"}, false},
		{[]string{"/usr/local/bin/shed-gate", "--server", "srv-a"}, false},
		{[]string{"/tmp/not-shed-gate", "--control", sock}, false},
		{[]string{"shed-gate", "--control=" + sock}, false},
		{[]string{"/usr/local/bin/shed-gate"}, false},
		{nil, false},
	} {
		if got := isServersGate(tc.argv, sock); got != tc.want {
			t.Errorf("isServersGate(%q) = %v", tc.argv, got)
		}
	}
	if isServersGate(gateArgv(""), "") {
		t.Error("an empty socket matches")
	}
}

// Another deployment with the same server name (its own paths and ports)
// runs a gate as the same user: this server's sweep never touches it.
func TestTheSweepLeavesAGateOfTheSameNameElsewhere(t *testing.T) {
	w := newFakeWorld(t)
	cfg := w.config()
	other := []string{"/usr/local/bin/shed-gate", "--server", cfg.ServerName, "--control", "/run/shed-other/gate/control.sock"}
	w.writeProc(5252, 98, other, uint32(os.Getuid()))
	if err := writeRecord(cfg.RecordPath, &Record{Server: testServer, PID: 7373, Start: 1, UID: uint32(os.Getuid()), Instance: "aa",
		Socket: cfg.SocketPath, Listen: "172.30.0.1", Ports: cfg.Ports}); err != nil {
		t.Fatal(err)
	}
	s := w.newSup(cfg)
	if err := s.Adopt(context.Background()); err != nil {
		t.Fatal(err)
	}
	if _, sigs := w.count(); len(sigs) != 0 {
		t.Errorf("signalled %v: the other deployment's gate was swept", sigs)
	}
}

// A recorded process that does not answer as the gate is not signalled;
// once it exits, the next gated shed starts a gate.
func TestASuspectIsDroppedOnceItExits(t *testing.T) {
	w := newFakeWorld(t)
	cfg := w.config()
	ctx := context.Background()
	s1 := w.newSup(cfg)
	if err := s1.Add(ctx, addrA, shed("alpha")); err != nil {
		t.Fatal(err)
	}
	fg := w.current()
	s1.Close()
	rec, _ := readRecord(cfg.RecordPath)
	rec.Instance = "0123456789abcdef"
	if err := writeRecord(cfg.RecordPath, rec); err != nil {
		t.Fatal(err)
	}
	s2 := w.newSup(w.config())
	if err := s2.Adopt(ctx); err == nil {
		t.Fatal("Adopt with a suspect = nil")
	}
	if _, sigs := w.count(); len(sigs) != 0 {
		t.Fatalf("the suspect was signalled: %v", sigs)
	}
	w.kill(fg)
	if err := s2.Add(ctx, addrA, shed("alpha")); err != nil {
		t.Fatalf("Add once the suspect exited = %v", err)
	}
}

// An address reused by another shed: the state the supervisor holds at it
// is never answered for a shed that is not the one it holds (the name and
// created_at must both be the held shed's).
func TestShedStateIsTheIncarnations(t *testing.T) {
	w := newFakeWorld(t)
	s := w.newSup(w.config())
	ctx := context.Background()
	if err := s.Add(ctx, addrA, shed("alpha")); err != nil {
		t.Fatal(err)
	}
	if st, _ := s.ShedState(addrA, shed("alpha")); st != StateLoaded {
		t.Fatalf("alpha: %q", st)
	}
	// alice's shed was deleted; bob's shed got its address.
	if err := s.Remove(ctx, addrA); err != nil {
		t.Fatal(err)
	}
	if err := s.Add(ctx, addrA, shed("bravo")); err != nil {
		t.Fatal(err)
	}
	if st, why := s.ShedState(addrA, shed("alpha")); st != "" || why != "" {
		t.Errorf("alpha after bravo took its address: %q %q", st, why)
	}
	// The same name made again is another incarnation too.
	again := shed("bravo")
	again.CreatedAt = again.CreatedAt.Add(time.Minute)
	if st, _ := s.ShedState(addrA, again); st != "" {
		t.Errorf("an earlier bravo: %q", st)
	}
	if st, _ := s.ShedState(addrA, shed("bravo")); st != StateLoaded {
		t.Errorf("bravo: %q", st)
	}
	if st, _ := s.ShedState(addrA, nil); st != "" {
		t.Errorf("nil: %q", st)
	}
}

// Hold: a gated create's hold starts the gate (acknowledged, with the empty
// state) before its shed is added. Released with no shed added, the gate is
// stopped again (the stop-after-the-last-gated-shed rule); released after
// the shed was added, it keeps running. A gate that cannot start is 503
// and leaves nothing held. Once the server is stopping, 503.
func TestHold(t *testing.T) {
	ctx := context.Background()
	t.Run("a create that fails before its shed is added leaves no gate", func(t *testing.T) {
		w := newFakeWorld(t)
		s := w.newSup(w.config())
		release, err := s.Hold(ctx)
		if err != nil {
			t.Fatal(err)
		}
		if n, _ := w.count(); n != 1 || !s.Open() || !s.Running() {
			t.Fatalf("held: spawns %d open %v running %v", n, s.Open(), s.Running())
		}
		// A second hold reuses the gate.
		release2, err := s.Hold(ctx)
		if err != nil {
			t.Fatal(err)
		}
		release()
		release() // once
		if !s.Running() {
			t.Fatal("stopped while another create holds it")
		}
		release2()
		if s.Running() || s.Open() {
			t.Errorf("a gate left running with no gated shed and no hold")
		}
	})
	t.Run("a create that adds its shed keeps the gate", func(t *testing.T) {
		w := newFakeWorld(t)
		s := w.newSup(w.config())
		release, err := s.Hold(ctx)
		if err != nil {
			t.Fatal(err)
		}
		if err := s.Add(ctx, addrA, shed("alpha")); err != nil {
			t.Fatal(err)
		}
		release()
		if n, _ := w.count(); n != 1 || !s.Running() || !s.Open() {
			t.Errorf("spawns %d running %v open %v", n, s.Running(), s.Open())
		}
		if st, _ := s.ShedState(addrA, shed("alpha")); st != StateLoaded {
			t.Errorf("alpha: %q", st)
		}
	})
	t.Run("a gate that cannot start", func(t *testing.T) {
		w := newFakeWorld(t)
		w.spawnErr = unavailable("shed-gate did not start: listen tcp 172.30.0.1:15001: bind: address already in use")
		s := w.newSup(w.config())
		if _, err := s.Hold(ctx); !errors.Is(err, config.ErrNetworkEnforcementUnavailableSentinel) || !strings.Contains(err.Error(), "address already in use") {
			t.Fatalf("Hold = %v", err)
		}
		s.mu.Lock()
		pending := s.pending
		s.mu.Unlock()
		if pending != 0 || s.Running() {
			t.Errorf("pending %d running %v", pending, s.Running())
		}
	})
	t.Run("the server stopping", func(t *testing.T) {
		w := newFakeWorld(t)
		s := w.newSup(w.config())
		s.Close()
		if _, err := s.Hold(ctx); !errors.Is(err, config.ErrNetworkEnforcementUnavailableSentinel) {
			t.Errorf("closed: %v", err)
		}
	})
}

// MayStart refuses a gate as a uid the server's fence does not hold:
// nothing is started, and the add is 503 with the reason.
func TestMayStartRefusesTheGate(t *testing.T) {
	w := newFakeWorld(t)
	cfg := w.config()
	cfg.MayStart = func(uid uint32) error { return fmt.Errorf("uid %d is not the fence's", uid) }
	s := w.newSup(cfg)
	err := s.Add(context.Background(), addrA, shed("alpha"))
	if !errors.Is(err, config.ErrNetworkEnforcementUnavailableSentinel) || !strings.Contains(err.Error(), "is not the fence's") {
		t.Fatalf("Add = %v, want 503 with the reason", err)
	}
	if n, _ := w.count(); n != 0 {
		t.Errorf("%d gates started", n)
	}
}
