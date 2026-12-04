//go:build linux

package supervisor

import (
	"bufio"
	"bytes"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"
	"time"

	"golang.org/x/sys/unix"
)

// GateBinaryName is the gate program's file name.
const GateBinaryName = "shed-gate"

// procTable reads processes from a /proc tree (the real one, or a test's
// fake one). afterRead, when set, runs after each read of a process's file
// in identify (tests replace the process there).
type procTable struct {
	root      string
	afterRead func(pid int, file string)
}

func (p procTable) after(pid int, file string) {
	if p.afterRead != nil {
		p.afterRead(pid, file)
	}
}

func (p procTable) dir(pid int) string { return filepath.Join(p.root, strconv.Itoa(pid)) }

// gone reports whether a /proc read failed because the process exited.
func gone(err error) bool {
	return errors.Is(err, fs.ErrNotExist) || errors.Is(err, syscall.ESRCH)
}

// startTime reads a process's start time (field 22 of /proc/<pid>/stat, in
// clock ticks since boot): a pid reused by another process has another.
func (p procTable) startTime(pid int) (uint64, error) {
	data, err := os.ReadFile(filepath.Join(p.dir(pid), "stat"))
	if err != nil {
		return 0, err
	}
	i := bytes.LastIndexByte(data, ')')
	if i < 0 {
		return 0, fmt.Errorf("pid %d: malformed stat", pid)
	}
	f := strings.Fields(string(data[i+1:]))
	if len(f) < 20 {
		return 0, fmt.Errorf("pid %d: malformed stat", pid)
	}
	start, err := strconv.ParseUint(f[19], 10, 64)
	if err != nil {
		return 0, fmt.Errorf("pid %d: malformed start time %q", pid, f[19])
	}
	return start, nil
}

// cmdline reads a process's argv.
func (p procTable) cmdline(pid int) ([]string, error) {
	data, err := os.ReadFile(filepath.Join(p.dir(pid), "cmdline"))
	if err != nil {
		return nil, err
	}
	s := strings.TrimRight(string(data), "\x00")
	if s == "" {
		return nil, nil
	}
	return strings.Split(s, "\x00"), nil
}

// uid reads a process's real and effective user (the Uid line of
// /proc/<pid>/status); both must be the gate's.
func (p procTable) uid(pid int) (real, effective uint32, err error) {
	f, err := os.Open(filepath.Join(p.dir(pid), "status"))
	if err != nil {
		return 0, 0, err
	}
	defer f.Close()
	sc := bufio.NewScanner(f)
	for sc.Scan() {
		v, ok := strings.CutPrefix(sc.Text(), "Uid:")
		if !ok {
			continue
		}
		fields := strings.Fields(v)
		if len(fields) < 2 {
			break
		}
		r, err1 := strconv.ParseUint(fields[0], 10, 32)
		e, err2 := strconv.ParseUint(fields[1], 10, 32)
		if err1 != nil || err2 != nil {
			break
		}
		return uint32(r), uint32(e), nil
	}
	if err := sc.Err(); err != nil {
		return 0, 0, err
	}
	return 0, 0, fmt.Errorf("pid %d: no Uid line in status", pid)
}

// pids lists the processes in the table.
func (p procTable) pids() ([]int, error) {
	entries, err := os.ReadDir(p.root)
	if err != nil {
		return nil, err
	}
	var out []int
	for _, e := range entries {
		if pid, err := strconv.Atoi(e.Name()); err == nil && pid > 0 {
			out = append(out, pid)
		}
	}
	return out, nil
}

// procIdent is a process as the supervisor identifies a gate: its pid, start
// time and user.
type procIdent struct {
	pid   int
	start uint64
	uid   uint32
}

// isServersGate reports whether argv is a shed-gate started by the server
// whose gate control socket is socket: argv[0]'s base name is shed-gate and
// the arguments carry "--control <socket>" exactly (plan 043 R16). The
// socket's path, in the server's own runtime directory, is what tells two
// servers apart: their names (--server) may be the same.
func isServersGate(argv []string, socket string) bool {
	if len(argv) == 0 || filepath.Base(argv[0]) != GateBinaryName || socket == "" {
		return false
	}
	for i := 1; i+1 < len(argv); i++ {
		if argv[i] == "--control" {
			return argv[i+1] == socket
		}
	}
	return false
}

// process is a handle on one process, taken when it was identified (a pidfd,
// or the os.Process of a child): its signals reach that process or none,
// never a later process given its pid.
type process interface {
	// Signal sends sig (0: only checks it still exists); os.ErrProcessDone
	// once it has exited.
	Signal(sig syscall.Signal) error
	// Exited waits up to d and reports whether it has exited.
	Exited(d time.Duration) (bool, error)
	// Release lets the handle go.
	Release()
}

// pinFunc takes a handle on the process that has pid now.
type pinFunc func(pid int) (process, error)

// pidfdProcess is a process held by a pidfd.
type pidfdProcess struct{ fd int }

// pidfdPin opens a pidfd on pid: os.ErrProcessDone when there is none.
func pidfdPin(pid int) (process, error) {
	fd, err := unix.PidfdOpen(pid, 0)
	if err != nil {
		if errors.Is(err, unix.ESRCH) {
			return nil, os.ErrProcessDone
		}
		return nil, fmt.Errorf("pidfd_open %d: %w", pid, err)
	}
	return &pidfdProcess{fd: fd}, nil
}

func (p *pidfdProcess) Signal(sig syscall.Signal) error {
	err := unix.PidfdSendSignal(p.fd, sig, nil, 0)
	if errors.Is(err, unix.ESRCH) {
		return os.ErrProcessDone
	}
	return err
}

// Exited polls the pidfd, which is readable once the process has exited.
func (p *pidfdProcess) Exited(d time.Duration) (bool, error) {
	deadline := time.Now().Add(d)
	for {
		ms := int(time.Until(deadline) / time.Millisecond)
		if ms < 0 {
			ms = 0
		}
		fds := []unix.PollFd{{Fd: int32(p.fd), Events: unix.POLLIN}}
		n, err := unix.Poll(fds, ms)
		if errors.Is(err, unix.EINTR) {
			continue
		}
		if err != nil {
			return false, err
		}
		return n > 0, nil
	}
}

func (p *pidfdProcess) Release() { _ = unix.Close(p.fd) }

// childProcess is a gate this server started: its os.Process (a pidfd on
// Linux) and the channel closed once it has been reaped. A child's pid is not
// reused before it is reaped, and once it is, Signal reports
// os.ErrProcessDone instead of reaching any other process.
type childProcess struct {
	p      *os.Process
	exited <-chan struct{}
}

func (c childProcess) Signal(sig syscall.Signal) error {
	select {
	case <-c.exited:
		return os.ErrProcessDone
	default:
	}
	return c.p.Signal(sig)
}

func (c childProcess) Exited(d time.Duration) (bool, error) {
	t := time.NewTimer(d)
	defer t.Stop()
	select {
	case <-c.exited:
		return true, nil
	case <-t.C:
		return false, nil
	}
}

func (c childProcess) Release() {}

// pinnedGate is a gate identified through a handle taken first.
type pinnedGate struct {
	id   procIdent
	proc process
}

// identify reports whether pid is a gate of this server: a shed-gate whose
// command line names socket as its control socket, running (real and effective) as uid, and, when
// want is not zero, started at want. It takes a handle on the process first,
// then reads its start time, command line and user, then its start time
// again, and then checks through the handle that the process still exists:
// so every read was of the process the handle holds, and a pid reused in
// between is refused, never mistaken for the gate. ok is false (and no handle
// is kept) when it is not the gate or has exited.
func (p procTable) identify(pin pinFunc, pid int, socket string, uid uint32, want uint64) (pinnedGate, bool, error) {
	h, err := pin(pid)
	if err != nil {
		if errors.Is(err, os.ErrProcessDone) || gone(err) {
			return pinnedGate{}, false, nil
		}
		return pinnedGate{}, false, err
	}
	keep := false
	defer func() {
		if !keep {
			h.Release()
		}
	}()
	no := func(err error) (pinnedGate, bool, error) {
		if err != nil && !gone(err) {
			return pinnedGate{}, false, err
		}
		return pinnedGate{}, false, nil
	}
	start, err := p.startTime(pid)
	if err != nil {
		return no(err)
	}
	p.after(pid, "stat")
	if want != 0 && start != want {
		return no(nil)
	}
	argv, err := p.cmdline(pid)
	if err != nil {
		return no(err)
	}
	p.after(pid, "cmdline")
	if !isServersGate(argv, socket) {
		return no(nil)
	}
	r, e, err := p.uid(pid)
	if err != nil {
		return no(err)
	}
	p.after(pid, "status")
	if r != uid || e != uid {
		return no(nil)
	}
	again, err := p.startTime(pid)
	if err != nil {
		return no(err)
	}
	if again != start {
		return no(nil)
	}
	// The handle's process still exists: it held pid through every read.
	if err := h.Signal(0); err != nil {
		if errors.Is(err, os.ErrProcessDone) {
			return no(nil)
		}
		return no(err)
	}
	keep = true
	return pinnedGate{id: procIdent{pid: pid, start: start, uid: uid}, proc: h}, true, nil
}

// serversGates lists every running gate of this server (identify: the
// gates whose control socket is socket), each held by its handle; the
// caller releases them.
func (p procTable) serversGates(pin pinFunc, socket string, uid uint32) ([]pinnedGate, error) {
	pids, err := p.pids()
	if err != nil {
		return nil, err
	}
	var out []pinnedGate
	for _, pid := range pids {
		g, ok, err := p.identify(pin, pid, socket, uid, 0)
		if err != nil {
			for _, o := range out {
				o.proc.Release()
			}
			return nil, fmt.Errorf("pid %d: %w", pid, err)
		}
		if ok {
			out = append(out, g)
		}
	}
	return out, nil
}

// stopProcess stops a process through its handle: SIGTERM, then SIGKILL
// after grace, and waits for it to have exited. It reports whether the
// process is verifiably gone.
func stopProcess(h process, grace time.Duration) (bool, error) {
	for _, sig := range []syscall.Signal{syscall.SIGTERM, syscall.SIGKILL} {
		if err := h.Signal(sig); err != nil {
			if errors.Is(err, os.ErrProcessDone) {
				return h.Exited(grace)
			}
			return false, fmt.Errorf("send %s: %w", sig, err)
		}
		ok, err := h.Exited(grace)
		if err != nil || ok {
			return ok, err
		}
	}
	return false, errors.New("still running after SIGKILL")
}
