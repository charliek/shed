//go:build darwin

package helper

import (
	"bytes"
	"encoding/binary"
	"errors"
	"fmt"
	"net"
	"sync"
	"time"

	"golang.org/x/sys/unix"
)

// The darwin mechanics (plan 044 V5, V13, V14): sysctl kern.proc.pid for a
// process's start time, kern.procargs2 for its argv (no ps), LOCAL_PEERPID
// and LOCAL_PEERCRED for a unix socket's peer, and kqueue EVFILT_PROC
// NOTE_EXIT for an exit watch.

// SystemProcs is this platform's process facts.
func SystemProcs() Procs { return darwinProcs{} }

type darwinProcs struct{}

// sZomb is p_stat of a zombie (sys/proc.h SZOMB).
const sZomb = 5

func (darwinProcs) StartTime(pid int) (uint64, error) {
	if pid <= 0 {
		return 0, ErrNoProcess
	}
	k, err := unix.SysctlKinfoProc("kern.proc.pid", pid)
	if err != nil {
		// A pid with no process answers an empty record (EIO here).
		if kerr := unix.Kill(pid, 0); errors.Is(kerr, unix.ESRCH) {
			return 0, ErrNoProcess
		}
		return 0, fmt.Errorf("sysctl kern.proc.pid.%d: %w", pid, err)
	}
	if int(k.Proc.P_pid) != pid {
		return 0, ErrNoProcess
	}
	if k.Proc.P_stat == sZomb {
		return 0, ErrNoProcess
	}
	tv := k.Proc.P_starttime
	return uint64(tv.Sec)*1_000_000 + uint64(tv.Usec), nil
}

// SystemProcTable is this platform's process table.
func SystemProcTable() ProcTable { return darwinProcs{} }

func (darwinProcs) Children(ppid int) ([]int, error) {
	all, err := unix.SysctlKinfoProcSlice("kern.proc.all")
	if err != nil {
		return nil, fmt.Errorf("sysctl kern.proc.all: %w", err)
	}
	var out []int
	for i := range all {
		k := &all[i]
		if int(k.Eproc.Ppid) == ppid && k.Proc.P_stat != sZomb {
			out = append(out, int(k.Proc.P_pid))
		}
	}
	return out, nil
}

func (darwinProcs) Parent(pid int) (int, error) {
	if pid <= 0 {
		return 0, ErrNoProcess
	}
	k, err := unix.SysctlKinfoProc("kern.proc.pid", pid)
	if err != nil {
		if kerr := unix.Kill(pid, 0); errors.Is(kerr, unix.ESRCH) {
			return 0, ErrNoProcess
		}
		return 0, fmt.Errorf("sysctl kern.proc.pid.%d: %w", pid, err)
	}
	if int(k.Proc.P_pid) != pid || k.Proc.P_stat == sZomb {
		return 0, ErrNoProcess
	}
	return int(k.Eproc.Ppid), nil
}

func (darwinProcs) Args(pid int) ([]string, error) {
	buf, err := unix.SysctlRaw("kern.procargs2", pid)
	if err != nil {
		if kerr := unix.Kill(pid, 0); errors.Is(kerr, unix.ESRCH) {
			return nil, ErrNoProcess
		}
		return nil, fmt.Errorf("sysctl kern.procargs2.%d: %w", pid, err)
	}
	return parseProcArgs2(buf)
}

// parseProcArgs2 reads kern.procargs2: argc (a 32-bit int), the executable
// path, NUL padding, then argc NUL-terminated arguments (the environment
// follows and is not read).
func parseProcArgs2(buf []byte) ([]string, error) {
	if len(buf) < 4 {
		return nil, errors.New("kern.procargs2: short")
	}
	argc := int(binary.LittleEndian.Uint32(buf[:4]))
	rest := buf[4:]
	i := bytes.IndexByte(rest, 0)
	if i < 0 {
		return nil, errors.New("kern.procargs2: no executable path")
	}
	rest = rest[i:]
	for len(rest) > 0 && rest[0] == 0 {
		rest = rest[1:]
	}
	args := make([]string, 0, argc)
	for len(args) < argc {
		j := bytes.IndexByte(rest, 0)
		if j < 0 {
			return nil, errors.New("kern.procargs2: truncated argv")
		}
		args = append(args, string(rest[:j]))
		rest = rest[j+1:]
	}
	return args, nil
}

func (darwinProcs) PeerOf(c net.Conn) (Peer, error) {
	var p Peer
	err := withRawConn(c, func(fd int) error {
		pid, err := unix.GetsockoptInt(fd, unix.SOL_LOCAL, unix.LOCAL_PEERPID)
		if err != nil {
			return fmt.Errorf("LOCAL_PEERPID: %w", err)
		}
		cred, err := unix.GetsockoptXucred(fd, unix.SOL_LOCAL, unix.LOCAL_PEERCRED)
		if err != nil {
			return fmt.Errorf("LOCAL_PEERCRED: %w", err)
		}
		p = Peer{PID: pid, UID: cred.Uid}
		return nil
	})
	return p, err
}

func (d darwinProcs) WatchExit(pid int, start uint64) (<-chan struct{}, func(), error) {
	ch := make(chan struct{})
	kq, err := unix.Kqueue()
	if err != nil {
		return nil, nil, fmt.Errorf("kqueue: %w", err)
	}
	var ev unix.Kevent_t
	unix.SetKevent(&ev, pid, unix.EVFILT_PROC, unix.EV_ADD|unix.EV_ONESHOT)
	ev.Fflags = unix.NOTE_EXIT
	if _, err := unix.Kevent(kq, []unix.Kevent_t{ev}, nil, nil); err != nil {
		_ = unix.Close(kq)
		if errors.Is(err, unix.ESRCH) {
			close(ch) // gone before the watch was armed
			return ch, func() {}, nil
		}
		return nil, nil, fmt.Errorf("kevent EVFILT_PROC %d: %w", pid, err)
	}
	// Armed: now the process is checked, so an exit between the caller's
	// last look and the arming, or a pid reused by another process, is
	// seen here.
	alive, err := Alive(d, pid, start)
	if err != nil || !alive {
		_ = unix.Close(kq)
		if err != nil {
			return nil, nil, err
		}
		close(ch)
		return ch, func() {}, nil
	}
	var mu sync.Mutex
	stopped := false
	go func() {
		defer func() {
			mu.Lock()
			_ = unix.Close(kq)
			mu.Unlock()
		}()
		events := make([]unix.Kevent_t, 1)
		timeout := unix.NsecToTimespec(int64(250e6))
		for {
			mu.Lock()
			s := stopped
			mu.Unlock()
			if s {
				return
			}
			n, err := unix.Kevent(kq, nil, events, &timeout)
			if err != nil && !errors.Is(err, unix.EINTR) {
				// The watch failed: fall back to the start time, so a
				// lost watch never reads as a live process forever.
				if ok, aerr := Alive(d, pid, start); aerr == nil && !ok {
					close(ch)
					return
				}
				time.Sleep(250 * time.Millisecond)
				continue
			}
			if n > 0 && events[0].Fflags&unix.NOTE_EXIT != 0 {
				// XNU posts NOTE_EXIT before it marks the process a
				// zombie: until then kern.proc.pid still shows it
				// running. The one-shot filter fires no second event, so
				// the start time is re-read until the process is gone.
				for {
					if ok, aerr := Alive(d, pid, start); aerr == nil && !ok {
						close(ch)
						return
					}
					mu.Lock()
					s := stopped
					mu.Unlock()
					if s {
						return
					}
					time.Sleep(2 * time.Millisecond)
				}
			}
		}
	}()
	return ch, func() {
		mu.Lock()
		stopped = true
		mu.Unlock()
	}, nil
}
