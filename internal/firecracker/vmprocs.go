//go:build linux

package firecracker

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
)

// vmProc is one of this server's Firecracker VM processes, as /proc shows it.
type vmProc struct {
	// pid and start (the start time, field 22 of /proc/<pid>/stat, in clock
	// ticks since boot) identify the process: a pid reused by another
	// process has another start time.
	pid   int
	start uint64
	// name is the shed the VM serves: its --api-sock is "<name>.sock" in
	// this server's socket directory.
	name string
	// tap is the TAP the VM holds open (the "iff:" line of the fdinfo of its
	// /dev/net/tun descriptor); "" while it holds none (the VM has not been
	// given its network yet).
	tap string
}

func (p vmProc) String() string {
	tap := p.tap
	if tap == "" {
		tap = "no TAP yet"
	}
	return fmt.Sprintf("pid %d (shed %s, %s)", p.pid, p.name, tap)
}

// procRootDir is where c reads processes from: /proc, or a test's fake
// process table.
func (c *Client) procRootDir() string {
	if c.procRoot != "" {
		return c.procRoot
	}
	return "/proc"
}

// listVMProcs returns this server's Firecracker VM processes: each process
// whose argv[0] is the firecracker binary and whose --api-sock is a socket
// in socketDir (this server's own: two servers on one host never share a
// socket directory, since a shed's socket is named after the shed alone), so
// another server's VMs, whatever their TAPs are called, are never among
// them. A process that exits while it is read is left out. Any other failure
// to read /proc, or a VM process of this server, is an error: the caller
// cannot know which VMs it has.
func listVMProcs(root, socketDir string) ([]vmProc, error) {
	entries, err := os.ReadDir(root)
	if err != nil {
		return nil, fmt.Errorf("read %s: %w", root, err)
	}
	socketDir = filepath.Clean(socketDir)
	var out []vmProc
	for _, e := range entries {
		pid, err := strconv.Atoi(e.Name())
		if err != nil || pid <= 0 {
			continue
		}
		dir := filepath.Join(root, e.Name())
		cmdline, err := os.ReadFile(filepath.Join(dir, "cmdline"))
		if err != nil {
			if gone(err) {
				continue
			}
			return nil, fmt.Errorf("read the command line of pid %d: %w", pid, err)
		}
		name, ok := vmmShedName(string(cmdline), socketDir)
		if !ok {
			continue
		}
		start, err := procStartTime(root, pid)
		if err != nil {
			if gone(err) {
				continue
			}
			return nil, err
		}
		tap, err := procTAP(dir)
		if err != nil {
			if gone(err) {
				continue
			}
			return nil, fmt.Errorf("read the descriptors of pid %d (shed %s): %w", pid, name, err)
		}
		out = append(out, vmProc{pid: pid, start: start, name: name, tap: tap})
	}
	return out, nil
}

// gone reports whether a /proc read failed because the process exited.
func gone(err error) bool {
	return errors.Is(err, fs.ErrNotExist) || errors.Is(err, syscall.ESRCH)
}

// vmmShedName returns the shed a NUL-separated /proc command line serves when
// it is a firecracker VMM whose --api-sock is "<name>.sock" directly in
// socketDir (the argv shape vmmCmdlineServesInstance checks for one shed).
func vmmShedName(cmdline, socketDir string) (string, bool) {
	argv := strings.Split(strings.TrimRight(cmdline, "\x00"), "\x00")
	if len(argv) == 0 || filepath.Base(argv[0]) != "firecracker" {
		return "", false
	}
	for i := 0; i+1 < len(argv); i++ {
		if argv[i] != "--api-sock" {
			continue
		}
		sock := filepath.Clean(argv[i+1])
		if filepath.Dir(sock) != socketDir || !strings.HasSuffix(sock, ".sock") {
			return "", false
		}
		name := strings.TrimSuffix(filepath.Base(sock), ".sock")
		return name, name != ""
	}
	return "", false
}

// procStartTime reads a process's start time (field 22 of /proc/<pid>/stat).
func procStartTime(root string, pid int) (uint64, error) {
	data, err := os.ReadFile(filepath.Join(root, strconv.Itoa(pid), "stat"))
	if err != nil {
		return 0, err
	}
	// The command name (field 2) is in parentheses and may hold anything,
	// spaces and parentheses included: the fields after it follow the last
	// ")". Field 3 (the state) is the first of them, so field 22 is the 20th.
	i := bytes.LastIndexByte(data, ')')
	if i < 0 {
		return 0, fmt.Errorf("pid %d: malformed stat %q", pid, data)
	}
	f := strings.Fields(string(data[i+1:]))
	if len(f) < 20 {
		return 0, fmt.Errorf("pid %d: malformed stat %q", pid, data)
	}
	start, err := strconv.ParseUint(f[19], 10, 64)
	if err != nil {
		return 0, fmt.Errorf("pid %d: malformed start time %q", pid, f[19])
	}
	return start, nil
}

// procTAP returns the TAP a process holds open: the interface named by the
// "iff:" line of the fdinfo of its /dev/net/tun descriptor (Linux
// drivers/net/tun.c, tun_chr_show_fdinfo); "" when it holds none.
func procTAP(dir string) (string, error) {
	fds, err := os.ReadDir(filepath.Join(dir, "fd"))
	if err != nil {
		return "", err
	}
	for _, fd := range fds {
		target, err := os.Readlink(filepath.Join(dir, "fd", fd.Name()))
		if err != nil {
			if errors.Is(err, fs.ErrNotExist) {
				continue // closed meanwhile
			}
			return "", err
		}
		if target != "/dev/net/tun" {
			continue
		}
		info, err := os.ReadFile(filepath.Join(dir, "fdinfo", fd.Name()))
		if err != nil {
			if errors.Is(err, fs.ErrNotExist) {
				continue
			}
			return "", err
		}
		sc := bufio.NewScanner(bytes.NewReader(info))
		for sc.Scan() {
			if v, ok := strings.CutPrefix(sc.Text(), "iff:"); ok {
				if tap := strings.TrimSpace(v); tap != "" {
					return tap, nil
				}
			}
		}
	}
	return "", nil
}

// vmProcs lists this server's VM processes, waiting for at most limit: a
// /proc read can block on a process wedged in the kernel. When it does not
// finish in time it is an error (the read goes on in the background, and its
// result is dropped).
func (c *Client) vmProcs(limit time.Duration) ([]vmProc, error) {
	type result struct {
		procs []vmProc
		err   error
	}
	done := make(chan result, 1)
	root, socketDir := c.procRootDir(), c.cfg.SocketDir
	go func() {
		procs, err := listVMProcs(root, socketDir)
		done <- result{procs, err}
	}()
	t := time.NewTimer(limit)
	defer t.Stop()
	select {
	case r := <-done:
		return r.procs, r.err
	case <-t.C:
		return nil, fmt.Errorf("reading %s took more than %s", root, limit)
	}
}

// procAlive reports whether p is still running: its pid has p's start time.
// An error means it could not be told.
func (c *Client) procAlive(p vmProc) (bool, error) {
	start, err := procStartTime(c.procRootDir(), p.pid)
	if err != nil {
		if gone(err) {
			return false, nil
		}
		return false, err
	}
	return start == p.start, nil
}
