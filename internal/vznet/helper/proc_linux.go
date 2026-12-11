//go:build linux

package helper

import (
	"bytes"
	"errors"
	"fmt"
	"net"
	"os"
	"strconv"
	"strings"
	"sync"
	"time"

	"golang.org/x/sys/unix"
)

// The Linux stand-ins for the darwin mechanics (plan 044 C3): the helper
// runs only on darwin, but its logic is tested here. /proc for the start
// time and argv, SO_PEERCRED for the peer, polling for the exit watch.

// SystemProcs is this platform's process facts.
func SystemProcs() Procs { return linuxProcs{} }

type linuxProcs struct{}

func (linuxProcs) StartTime(pid int) (uint64, error) {
	f, err := statFields(pid)
	if err != nil {
		return 0, err
	}
	if len(f) < 20 {
		return 0, fmt.Errorf("/proc/%d/stat: %d fields", pid, len(f))
	}
	return strconv.ParseUint(f[19], 10, 64) // field 22
}

func (linuxProcs) Args(pid int) ([]string, error) {
	data, err := os.ReadFile("/proc/" + strconv.Itoa(pid) + "/cmdline")
	if errors.Is(err, os.ErrNotExist) {
		return nil, ErrNoProcess
	}
	if err != nil {
		return nil, err
	}
	if len(data) == 0 {
		return nil, ErrNoProcess // a zombie has no argv
	}
	return strings.Split(strings.TrimSuffix(string(data), "\x00"), "\x00"), nil
}

// SystemProcTable is this platform's process table (the Linux stand-in).
func SystemProcTable() ProcTable { return linuxProcs{} }

// statFields are /proc/<pid>/stat's fields after the command name (field 3
// on: the command name, field 2, is in parentheses and may hold anything);
// ErrNoProcess for a process that is gone or a zombie.
func statFields(pid int) ([]string, error) {
	data, err := os.ReadFile("/proc/" + strconv.Itoa(pid) + "/stat")
	if errors.Is(err, os.ErrNotExist) || errors.Is(err, unix.ESRCH) {
		return nil, ErrNoProcess
	}
	if err != nil {
		return nil, err
	}
	i := bytes.LastIndexByte(data, ')')
	if i < 0 {
		return nil, fmt.Errorf("/proc/%d/stat: no command name", pid)
	}
	f := strings.Fields(string(data[i+1:]))
	if len(f) < 2 {
		return nil, fmt.Errorf("/proc/%d/stat: %d fields", pid, len(f))
	}
	if f[0] == "Z" || f[0] == "X" {
		return nil, ErrNoProcess
	}
	return f, nil
}

func (linuxProcs) Children(ppid int) ([]int, error) {
	ents, err := os.ReadDir("/proc")
	if err != nil {
		return nil, err
	}
	var out []int
	for _, d := range ents {
		pid, err := strconv.Atoi(d.Name())
		if err != nil {
			continue
		}
		f, err := statFields(pid)
		if errors.Is(err, ErrNoProcess) {
			continue
		}
		if err != nil {
			return nil, err
		}
		if f[1] == strconv.Itoa(ppid) {
			out = append(out, pid)
		}
	}
	return out, nil
}

func (linuxProcs) Parent(pid int) (int, error) {
	f, err := statFields(pid)
	if err != nil {
		return 0, err
	}
	return strconv.Atoi(f[1]) // field 4
}

func (linuxProcs) PeerOf(c net.Conn) (Peer, error) {
	var p Peer
	err := withRawConn(c, func(fd int) error {
		u, err := unix.GetsockoptUcred(fd, unix.SOL_SOCKET, unix.SO_PEERCRED)
		if err != nil {
			return err
		}
		p = Peer{PID: int(u.Pid), UID: u.Uid}
		return nil
	})
	return p, err
}

func (l linuxProcs) WatchExit(pid int, start uint64) (<-chan struct{}, func(), error) {
	return pollExit(l, pid, start, 10*time.Millisecond)
}

// pollExit is a watch by polling, for platforms without an exit event (the
// Linux stand-in): every interval it checks the process's start time.
func pollExit(p Procs, pid int, start uint64, interval time.Duration) (<-chan struct{}, func(), error) {
	ch := make(chan struct{})
	quit := make(chan struct{})
	alive, err := Alive(p, pid, start)
	if err != nil {
		return nil, nil, err
	}
	if !alive {
		close(ch)
		return ch, func() {}, nil
	}
	go func() {
		t := time.NewTicker(interval)
		defer t.Stop()
		for {
			select {
			case <-quit:
				return
			case <-t.C:
				if ok, err := Alive(p, pid, start); err == nil && !ok {
					close(ch)
					return
				}
			}
		}
	}()
	var once sync.Once
	return ch, func() { once.Do(func() { close(quit) }) }, nil
}
