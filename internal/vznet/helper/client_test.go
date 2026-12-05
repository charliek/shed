package helper

import (
	"context"
	"net"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/charliek/shed/internal/gate/control"
)

// The client against a scripted holder on a socket pair: what it does with
// an answer that is followed at once by the end of the connection, and
// which child Stop verifies.

// tableProcs is a process table the test writes: a pid runs while it has a
// start time here.
type tableProcs struct {
	mu    sync.Mutex
	start map[int]uint64
}

func (p *tableProcs) set(pid int, start uint64) {
	p.mu.Lock()
	defer p.mu.Unlock()
	if start == 0 {
		delete(p.start, pid)
	} else {
		p.start[pid] = start
	}
}

func (p *tableProcs) StartTime(pid int) (uint64, error) {
	p.mu.Lock()
	defer p.mu.Unlock()
	if s, ok := p.start[pid]; ok {
		return s, nil
	}
	return 0, ErrNoProcess
}
func (p *tableProcs) Args(int) ([]string, error)    { return nil, nil }
func (p *tableProcs) PeerOf(net.Conn) (Peer, error) { return Peer{}, nil }

// WatchExit: closed at once for a process not running; otherwise never
// (WaitGone then ends on its context).
func (p *tableProcs) WatchExit(pid int, start uint64) (<-chan struct{}, func(), error) {
	ch := make(chan struct{})
	if ok, _ := Alive(p, pid, start); !ok {
		close(ch)
	}
	return ch, func() {}, nil
}

// scriptedHolder answers each request on its end of a socket pair with
// answer, then, when closeAfter says so, closes the connection after any
// answer but a status's (a holder exits after stop, not after status).
func scriptedHolder(t *testing.T, answer func(*control.Request) *control.Response, closeAfter bool) *Client {
	t.Helper()
	a, b, err := socketpair()
	if err != nil {
		t.Fatal(err)
	}
	ca, err := net.FileConn(a)
	_ = a.Close()
	if err != nil {
		t.Fatal(err)
	}
	cb, err := net.FileConn(b)
	_ = b.Close()
	if err != nil {
		t.Fatal(err)
	}
	done := make(chan struct{})
	go func() {
		defer close(done)
		defer cb.Close()
		r := control.NewReader(cb)
		for {
			msg, err := r.Next()
			if err != nil {
				return
			}
			req, err := control.DecodeRequest(msg)
			if err != nil {
				return
			}
			data, _ := control.Encode(answer(req))
			if _, err := cb.Write(data); err != nil {
				return
			}
			if closeAfter && req.Call != CallStatus {
				return
			}
		}
	}()
	k := newClient(ca, Identity{PID: 100, StartTime: 1}, nil)
	t.Cleanup(func() {
		k.Close()
		<-done
	})
	return k
}

func TestAnswerJustBeforeTheEndIsRead(t *testing.T) {
	// The answer is queued and the end seen before the call waits, so
	// both are ready when it does.
	testHookAfterWrite = func(k *Client) {
		select {
		case <-k.dead:
		case <-time.After(5 * time.Second):
			t.Error("the end of the connection was not seen")
		}
	}
	t.Cleanup(func() { testHookAfterWrite = nil })
	for i := 0; i < 200; i++ {
		k := scriptedHolder(t, func(req *control.Request) *control.Response {
			return control.NewError(req.ID, CodeVfkitGone, "vfkit (pid 7) is gone")
		}, true)
		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		_, err := k.SetVfkit(ctx, VfkitIdentity{PID: 7, StartTime: 1})
		cancel()
		if k.Err() == nil {
			t.Fatalf("run %d: the call waited before the end was seen", i)
		}
		if Code(err) != CodeVfkitGone {
			t.Fatalf("run %d: the holder's answer was lost to the end of the connection: %v", i, err)
		}
	}
}

func TestStopVerifiesTheChildItsAnswerNames(t *testing.T) {
	const holder, statusChild, stoppedChild = 100, 200, 300
	stopAnswer := func(r StopResult) func(*control.Request) *control.Response {
		return func(req *control.Request) *control.Response {
			if req.Call == CallStatus {
				resp, _ := control.NewResult(req.ID, Status{Protocol: ProtocolVersion, HolderPID: holder, HolderStart: 1, ChildPID: statusChild, ChildStart: 2})
				return resp
			}
			resp, _ := control.NewResult(req.ID, r)
			return resp
		}
	}
	stop := func(k *Client, procs *tableProcs) error {
		k.procs = procs
		ctx, cancel := context.WithTimeout(context.Background(), 300*time.Millisecond)
		defer cancel()
		return k.Stop(ctx)
	}
	t.Run("a child restarted after a status", func(t *testing.T) {
		// The holder is gone, the child a status named is gone, the one
		// the stop answer names still runs: not verified.
		procs := &tableProcs{start: map[int]uint64{stoppedChild: 3}}
		k := scriptedHolder(t, stopAnswer(StopResult{ChildPID: stoppedChild, ChildStart: 3}), true)
		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		s, err := k.Status(ctx)
		if err != nil || s.ChildPID != statusChild {
			t.Fatalf("status: %+v, %v", s, err)
		}
		err = stop(k, procs)
		if err == nil || !strings.Contains(err.Error(), "stack child is not verified gone") || !strings.Contains(err.Error(), "process 300 still runs") {
			t.Fatalf("stop with the stopped child running: %v", err)
		}
	})
	t.Run("called again after the holder's verification ran out", func(t *testing.T) {
		// The holder answers and exits, but is not seen gone within the
		// first Stop's time: the answer is kept, and a later Stop verifies
		// the child it named, not a lost answer.
		procs := &tableProcs{start: map[int]uint64{holder: 1, stoppedChild: 3}}
		k := scriptedHolder(t, stopAnswer(StopResult{ChildPID: stoppedChild, ChildStart: 3}), true)
		if err := stop(k, procs); err == nil || !strings.Contains(err.Error(), "holder is not verified gone") {
			t.Fatalf("stop with the holder running: %v", err)
		}
		procs.set(holder, 0)
		if err := stop(k, procs); err == nil || !strings.Contains(err.Error(), "process 300 still runs") {
			t.Fatalf("stop again with the named child running: %v", err)
		}
		procs.set(stoppedChild, 0)
		if err := stop(k, procs); err != nil {
			t.Fatalf("stop again with the holder and the named child gone: %v", err)
		}
	})
	t.Run("the named child gone", func(t *testing.T) {
		procs := &tableProcs{start: map[int]uint64{statusChild: 2}}
		k := scriptedHolder(t, stopAnswer(StopResult{ChildPID: stoppedChild, ChildStart: 3}), true)
		if err := stop(k, procs); err != nil {
			t.Fatalf("stop: %v", err)
		}
	})
	t.Run("no answer", func(t *testing.T) {
		// The holder failed to verify its child (or never answered): the
		// child is not verified, even with the holder gone.
		procs := &tableProcs{start: map[int]uint64{}}
		k := scriptedHolder(t, func(req *control.Request) *control.Response {
			return control.NewError(req.ID, control.CodeInternal, "stack child 300 is not verified gone")
		}, true)
		if err := stop(k, procs); err == nil || !strings.Contains(err.Error(), "child is not verified gone") || Code(err) != control.CodeInternal {
			t.Fatalf("stop without a verified child: %v", err)
		}
	})
	t.Run("a child with no start time", func(t *testing.T) {
		procs := &tableProcs{start: map[int]uint64{}}
		k := scriptedHolder(t, stopAnswer(StopResult{ChildPID: stoppedChild}), true)
		if err := stop(k, procs); err == nil {
			t.Fatal("stop verified a child with no start time")
		}
	})
	t.Run("the holder still runs", func(t *testing.T) {
		procs := &tableProcs{start: map[int]uint64{holder: 1}}
		k := scriptedHolder(t, stopAnswer(StopResult{}), false)
		if err := stop(k, procs); err == nil || !strings.Contains(err.Error(), "holder is not verified gone") {
			t.Fatalf("stop with the holder running: %v", err)
		}
	})
}
