//go:build linux

package firecracker

import (
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// fakeVM puts a firecracker process in c's fake process table (c.procRoot):
// pid, started at start, serving shed name with its --api-sock in socketDir
// ("" is c's own socket directory), and holding tap open through
// /dev/net/tun ("" for none).
func fakeVM(t *testing.T, c *Client, pid int, start uint64, socketDir, name, tap string) vmProc {
	t.Helper()
	if socketDir == "" {
		socketDir = c.cfg.SocketDir
	}
	fakeProc(t, c.procRootDir(), pid, start, []string{"/usr/local/bin/firecracker", "--api-sock", filepath.Join(socketDir, name+".sock"), "--id", name}, tap)
	return vmProc{pid: pid, start: start, name: name, tap: tap}
}

// fakeProc writes one process of a fake /proc: its command line, its stat
// (with start as field 22, after a command name with a space and a
// parenthesis in it), a few descriptors, and, when tap is set, a
// /dev/net/tun descriptor whose fdinfo names it.
func fakeProc(t *testing.T, root string, pid int, start uint64, argv []string, tap string) {
	t.Helper()
	dir := filepath.Join(root, fmt.Sprint(pid))
	for _, d := range []string{"fd", "fdinfo"} {
		if err := os.MkdirAll(filepath.Join(dir, d), 0o755); err != nil {
			t.Fatal(err)
		}
	}
	write := func(name, data string) {
		if err := os.WriteFile(filepath.Join(dir, name), []byte(data), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	write("cmdline", strings.Join(argv, "\x00")+"\x00")
	fields := []string{"S", "1", "1", "1", "0", "-1", "4194560", "0", "0", "0", "0", "0", "0", "0", "0", "20", "0", "3", "0", fmt.Sprint(start), "100", "200"}
	write("stat", fmt.Sprintf("%d (fc vmm) x) %s\n", pid, strings.Join(fields, " ")))
	link := func(fd, target string) {
		if err := os.Symlink(target, filepath.Join(dir, "fd", fd)); err != nil {
			t.Fatal(err)
		}
	}
	link("0", "/dev/null")
	link("3", "socket:[1234]")
	write("fdinfo/0", "pos:\t0\nflags:\t0100002\n")
	write("fdinfo/3", "pos:\t0\nflags:\t02\n")
	if tap != "" {
		link("7", "/dev/net/tun")
		write("fdinfo/7", "pos:\t0\nflags:\t0104002\nmnt_id:\t25\nino:\t1050\niff:\t"+tap+"\n")
	}
}

// killFakeVM takes a process out of c's fake process table.
func killFakeVM(t *testing.T, c *Client, pid int) {
	t.Helper()
	if err := os.RemoveAll(filepath.Join(c.procRootDir(), fmt.Sprint(pid))); err != nil {
		t.Fatal(err)
	}
}

// listVMProcs finds this server's firecracker VMs (by the socket directory
// of their --api-sock) and the TAP each holds, and nothing else: another
// server's VM, another program, a firecracker whose socket is elsewhere and
// a process that exited are left out.
func TestListVMProcs(t *testing.T) {
	root := t.TempDir()
	socketDir := "/var/run/shed/firecracker"
	fakeProc(t, root, 100, 5000, []string{"/usr/bin/firecracker", "--api-sock", socketDir + "/web.sock"}, "fc-tap-0")
	fakeProc(t, root, 101, 5001, []string{"firecracker", "--api-sock", socketDir + "/booting.sock"}, "")
	// Another server on the host, with a colliding TAP name.
	fakeProc(t, root, 200, 6000, []string{"/usr/bin/firecracker", "--api-sock", "/var/run/shed-dev/firecracker/web.sock"}, "fc-tap-0")
	// Not a firecracker, though it names this server's socket and a TAP.
	fakeProc(t, root, 300, 7000, []string{"/usr/bin/socat", "--api-sock", socketDir + "/web.sock"}, "fc-tap-9")
	// A firecracker with its socket below this server's directory.
	fakeProc(t, root, 301, 7001, []string{"/usr/bin/firecracker", "--api-sock", socketDir + "/sub/x.sock"}, "fc-tap-8")
	// Kernel threads have an empty command line; a non-numeric entry is no
	// process.
	fakeProc(t, root, 2, 1, nil, "")
	if err := os.MkdirAll(filepath.Join(root, "self"), 0o755); err != nil {
		t.Fatal(err)
	}
	got, err := listVMProcs(root, socketDir+"/")
	if err != nil {
		t.Fatal(err)
	}
	want := []vmProc{{pid: 100, start: 5000, name: "web", tap: "fc-tap-0"}, {pid: 101, start: 5001, name: "booting"}}
	if fmt.Sprint(got) != fmt.Sprint(want) || len(got) != 2 || got[0] != want[0] || got[1] != want[1] {
		t.Errorf("listVMProcs = %+v, want %+v", got, want)
	}
	// A process gone between the listing and its reads is left out.
	if err := os.Remove(filepath.Join(root, "100", "stat")); err != nil {
		t.Fatal(err)
	}
	if got, err := listVMProcs(root, socketDir); err != nil || len(got) != 1 || got[0].pid != 101 {
		t.Errorf("with pid 100 gone: %+v, %v", got, err)
	}
	// /proc that cannot be read at all is an error.
	if _, err := listVMProcs(filepath.Join(root, "missing"), socketDir); err == nil {
		t.Error("an unreadable process table gave no error")
	}
}

func TestProcStartTime(t *testing.T) {
	root := t.TempDir()
	fakeProc(t, root, 42, 987654, []string{"x"}, "")
	if got, err := procStartTime(root, 42); err != nil || got != 987654 {
		t.Errorf("procStartTime = %d, %v", got, err)
	}
	if err := os.WriteFile(filepath.Join(root, "42", "stat"), []byte("42 (x) S 1"), 0o644); err != nil {
		t.Fatal(err)
	}
	if _, err := procStartTime(root, 42); err == nil {
		t.Error("a short stat parsed")
	}
}
