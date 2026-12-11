package helper

import (
	"context"
	"errors"
	"fmt"
	"net"
	"time"
)

// ErrNoProcess: no process has the pid (or it has exited and is a zombie).
var ErrNoProcess = errors.New("no such process")

// Peer is the process at the other end of a unix socket, as the kernel
// reports it: darwin LOCAL_PEERPID and LOCAL_PEERCRED, Linux SO_PEERCRED.
type Peer struct {
	PID int
	UID uint32
}

// Procs are the operating system's process facts the helper relies on.
// SystemProcs is this platform's; tests substitute fakes.
type Procs interface {
	// StartTime is pid's start time as an opaque number (darwin: the
	// microseconds of kern.proc.pid's p_starttime; Linux: field 22 of
	// /proc/<pid>/stat). ErrNoProcess when the process is gone, a zombie
	// included.
	StartTime(pid int) (uint64, error)
	// Args is pid's argv (darwin: kern.procargs2; Linux:
	// /proc/<pid>/cmdline), read without running ps.
	Args(pid int) ([]string, error)
	// PeerOf is the process at the other end of a unix socket.
	PeerOf(c net.Conn) (Peer, error)
	// WatchExit returns a channel closed when the process pid with start
	// time start has exited. The watch is armed first (darwin: kqueue
	// EVFILT_PROC NOTE_EXIT) and the process re-checked after, so a
	// process already gone, or a pid now another process's, closes the
	// channel at once. stop releases the watch.
	WatchExit(pid int, start uint64) (exited <-chan struct{}, stop func(), err error)
}

// ProcTable reads the process table, read-only: a server ending a helper
// whose holder does not answer finds the holder's children by their parent
// (plan 047, ruling B5). SystemProcTable is this platform's.
type ProcTable interface {
	// Children are the pids of the processes whose parent is ppid, zombies
	// left out (darwin: kern.proc.all's e_ppid; Linux: /proc/<pid>/stat
	// field 4).
	Children(ppid int) ([]int, error)
	// Parent is pid's parent pid. ErrNoProcess when the process is gone,
	// a zombie included.
	Parent(pid int) (int, error)
}

// Alive reports whether the process pid with start time start runs.
func Alive(p Procs, pid int, start uint64) (bool, error) {
	if pid <= 0 {
		return false, nil
	}
	got, err := p.StartTime(pid)
	if errors.Is(err, ErrNoProcess) {
		return false, nil
	}
	if err != nil {
		return false, err
	}
	return got == start, nil
}

// WaitGone waits until the process pid with start time start is gone,
// verified by its pid and start time, or ctx ends.
func WaitGone(ctx context.Context, p Procs, pid int, start uint64) error {
	if pid <= 0 {
		return nil
	}
	if start == 0 {
		return fmt.Errorf("process %d: no start time to verify it by", pid)
	}
	exited, stop, err := p.WatchExit(pid, start)
	if err != nil {
		return err
	}
	defer stop()
	select {
	case <-exited:
	case <-ctx.Done():
		return fmt.Errorf("process %d still runs: %w", pid, ctx.Err())
	}
	// The exit event and the process table can disagree for a moment
	// (darwin: NOTE_EXIT before the zombie state), so the verification is
	// repeated until it agrees or ctx ends. A process that really runs is
	// never reported gone.
	for {
		alive, err := Alive(p, pid, start)
		if err != nil {
			return err
		}
		if !alive {
			return nil
		}
		select {
		case <-ctx.Done():
			return fmt.Errorf("process %d still runs: %w", pid, ctx.Err())
		case <-time.After(2 * time.Millisecond):
		}
	}
}

// withRawConn runs fn with c's descriptor (c must be a *net.UnixConn).
func withRawConn(c net.Conn, fn func(fd int) error) error {
	uc, ok := c.(*net.UnixConn)
	if !ok {
		return fmt.Errorf("not a unix socket (%T)", c)
	}
	rc, err := uc.SyscallConn()
	if err != nil {
		return err
	}
	var ferr error
	if err := rc.Control(func(fd uintptr) { ferr = fn(int(fd)) }); err != nil {
		return err
	}
	return ferr
}
