package helper

import (
	"errors"
	"net"
	"slices"
	"sync"
	"testing"
	"time"
)

// RunChild in this process: its pipe driven by the test, its stack a
// recorder, its holder watch a fake.

type recNet struct {
	mu     sync.Mutex
	log    []string
	active bool
	err    error
}

func (n *recNet) add(s string) {
	n.mu.Lock()
	n.log = append(n.log, s)
	n.mu.Unlock()
}

func (n *recNet) Apply(ps *ParsedState) (bool, error) {
	n.add("apply")
	n.mu.Lock()
	defer n.mu.Unlock()
	return n.active, n.err
}
func (n *recNet) Start() error        { n.add("start"); return nil }
func (n *recNet) SetVfkitPID(pid int) { n.add("vfkit") }
func (n *recNet) Stop()               { n.add("stop") }

func (n *recNet) entries() []string {
	n.mu.Lock()
	defer n.mu.Unlock()
	return append([]string(nil), n.log...)
}

// fakeProcs watches a holder that the test ends by closing gone.
type fakeProcs struct {
	gone chan struct{}
}

func (f *fakeProcs) StartTime(int) (uint64, error) { return 1, nil }
func (f *fakeProcs) Args(int) ([]string, error)    { return nil, nil }
func (f *fakeProcs) PeerOf(net.Conn) (Peer, error) { return Peer{}, nil }
func (f *fakeProcs) WatchExit(int, uint64) (<-chan struct{}, func(), error) {
	return f.gone, func() {}, nil
}

type childRun struct {
	p    *pipe
	n    *recNet
	exit chan int
	ret  chan int
	gone chan struct{}
}

func runChild(t *testing.T, n *recNet) *childRun {
	t.Helper()
	a, b := net.Pipe()
	cr := &childRun{p: newPipe(a), n: n, exit: make(chan int, 4), ret: make(chan int, 1), gone: make(chan struct{})}
	finished := make(chan struct{})
	go func() {
		defer close(finished)
		cr.ret <- RunChild(ChildConfig{Pipe: b, NewNet: func(NetConfig) (Net, error) { return n, nil },
			Build: "b", Procs: &fakeProcs{gone: cr.gone}, Logf: t.Logf,
			Exit: func(code int) {
				select {
				case cr.exit <- code:
				default:
				}
				_ = b.Close()
			}})
	}()
	// RunChild joins its workers before it returns, so once it has
	// returned nothing of the child can log after the test.
	t.Cleanup(func() {
		_ = a.Close()
		_ = b.Close()
		select {
		case <-finished:
		case <-time.After(5 * time.Second):
			t.Error("RunChild did not return after its pipe closed")
		}
	})
	return cr
}

func (cr *childRun) hello(t *testing.T, version int) {
	t.Helper()
	if err := cr.p.send(&pipeMsg{Type: msgHello, Version: version, HolderPID: 1, HolderStart: 1, Dir: "/x", GuestMAC: testMAC.String()}); err != nil {
		t.Fatal(err)
	}
}

func (cr *childRun) recv(t *testing.T) *pipeMsg {
	t.Helper()
	_ = cr.p.c.SetReadDeadline(time.Now().Add(5 * time.Second))
	m, err := cr.p.recv()
	if err != nil {
		t.Fatal(err)
	}
	return m
}

func TestChildRefusesAnotherPipeVersion(t *testing.T) {
	n := &recNet{active: true}
	cr := runChild(t, n)
	cr.hello(t, ChildProtocolVersion+1)
	select {
	case code := <-cr.ret:
		if code != ChildExitVersion {
			t.Fatalf("exit %d", code)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("the child stayed")
	}
	_ = cr.p.c.SetReadDeadline(time.Now().Add(200 * time.Millisecond))
	if m, err := cr.p.recv(); err == nil {
		t.Fatalf("the child answered: %+v", m)
	}
	if len(n.entries()) != 0 {
		t.Fatalf("the stack was touched: %v", n.entries())
	}
}

func TestChildReadsTheNICOnlyAfterAnActiveState(t *testing.T) {
	n := &recNet{active: false, err: errors.New("the gate refused the policy")}
	cr := runChild(t, n)
	cr.hello(t, ChildProtocolVersion)
	if m := cr.recv(t); m.Type != msgHello || m.Version != ChildProtocolVersion || m.Build != "b" {
		t.Fatalf("hello: %+v", m)
	}
	_ = cr.p.send(&pipeMsg{Type: msgState, State: &ShedState{Generation: 1, Mode: ModeNone}})
	m := cr.recv(t)
	if m.Type != msgApplied || m.Generation != 1 || m.Active || m.Error == "" {
		t.Fatalf("applied: %+v", m)
	}
	for _, e := range n.entries() {
		if e == "start" {
			t.Fatal("the NIC is read with no active state")
		}
	}
	// A state the child cannot read is reported, not applied.
	_ = cr.p.send(&pipeMsg{Type: msgState, State: &ShedState{Generation: 2, Mode: "open"}})
	if m := cr.recv(t); m.Generation != 2 || m.Active || m.Error == "" {
		t.Fatalf("a bad state: %+v", m)
	}
	n.mu.Lock()
	n.active, n.err = true, nil
	n.mu.Unlock()
	_ = cr.p.send(&pipeMsg{Type: msgState, State: &ShedState{Generation: 3, Mode: ModeNone}})
	if m := cr.recv(t); m.Generation != 3 || !m.Active || m.Error != "" {
		t.Fatalf("applied: %+v", m)
	}
	_ = cr.p.send(&pipeMsg{Type: msgState, State: &ShedState{Generation: 4, Mode: ModeNone}})
	if m := cr.recv(t); m.Type != msgApplied || m.Generation != 4 || !m.Active || m.Error != "" {
		t.Fatalf("applied: %+v", m)
	}
	want := []string{"apply", "apply", "start", "apply"}
	if got := n.entries(); !slices.Equal(got, want) {
		t.Fatalf("stack calls %v, want %v (start once, after the first active state)", got, want)
	}
	_ = cr.p.send(&pipeMsg{Type: msgVfkit, VfkitPID: 7})
	_ = cr.p.send(&pipeMsg{Type: msgStop})
	if m := cr.recv(t); m.Type != msgStopped {
		t.Fatalf("stop: %+v", m)
	}
	got := n.entries()
	if got[len(got)-2] != "vfkit" || got[len(got)-1] != "stop" {
		t.Fatalf("stack calls %v: the stack must be stopped (A5) before stopped is answered", got)
	}
	if code := <-cr.ret; code != ChildExitOK {
		t.Fatalf("exit %d", code)
	}
	// The holder watch ended with the run: a holder exit after it calls
	// nothing.
	close(cr.gone)
	select {
	case code := <-cr.exit:
		t.Fatalf("the holder watch outlived RunChild (exit %d)", code)
	case <-time.After(200 * time.Millisecond):
	}
}

func TestChildExitsAtOnceOnPipeEOF(t *testing.T) {
	n := &recNet{active: true}
	cr := runChild(t, n)
	cr.hello(t, ChildProtocolVersion)
	cr.recv(t)
	_ = cr.p.c.Close()
	select {
	case code := <-cr.exit:
		if code != ChildExitPipe {
			t.Fatalf("exit %d", code)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("the child stayed after the pipe's EOF")
	}
}

func TestChildExitsWhenTheHolderExits(t *testing.T) {
	n := &recNet{active: true}
	cr := runChild(t, n)
	cr.hello(t, ChildProtocolVersion)
	cr.recv(t)
	close(cr.gone)
	select {
	case code := <-cr.exit:
		if code != ChildExitHolderGone {
			t.Fatalf("exit %d", code)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("the child outlived its holder")
	}
}

func TestChildWithItsHolderAlreadyGone(t *testing.T) {
	n := &recNet{active: true}
	cr := runChild(t, n)
	close(cr.gone)
	cr.hello(t, ChildProtocolVersion)
	select {
	case code := <-cr.ret:
		if code != ChildExitHolderGone {
			t.Fatalf("exit %d", code)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("the child started with its holder gone")
	}
}
