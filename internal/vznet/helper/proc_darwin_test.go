//go:build darwin

package helper

import (
	"encoding/binary"
	"errors"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"testing"
	"time"
)

// The darwin mechanics: sysctl kern.proc.pid start times, kern.procargs2,
// LOCAL_PEERPID, the kqueue exit watch. Run on CI macOS and the Mac.

func startSleep(t *testing.T, args ...string) *exec.Cmd {
	t.Helper()
	cmd := exec.Command("/bin/sleep", append([]string{"30"}, args...)...)
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		_ = cmd.Process.Kill()
		_ = cmd.Wait()
	})
	return cmd
}

func TestDarwinStartTime(t *testing.T) {
	p := SystemProcs()
	a, err := p.StartTime(os.Getpid())
	if err != nil || a == 0 {
		t.Fatalf("own start time: %d, %v", a, err)
	}
	if b, _ := p.StartTime(os.Getpid()); b != a {
		t.Fatalf("start time moved: %d then %d", a, b)
	}
	cmd := startSleep(t)
	s, err := p.StartTime(cmd.Process.Pid)
	if err != nil || s < a {
		t.Fatalf("a child's start time: %d, %v (ours %d)", s, err, a)
	}
	// A zombie (exited, not reaped) counts as gone.
	exited, stop, err := p.WatchExit(cmd.Process.Pid, s)
	if err != nil {
		t.Fatal(err)
	}
	defer stop()
	_ = cmd.Process.Kill()
	select {
	case <-exited:
	case <-time.After(5 * time.Second):
		t.Fatal("kqueue did not see the exit")
	}
	// NOTE_EXIT can come before the zombie state: the lookup agrees
	// within a moment, still unreaped.
	eventually(t, 5*time.Second, "a zombie's start time to be ErrNoProcess", func() bool {
		_, err := p.StartTime(cmd.Process.Pid)
		return errors.Is(err, ErrNoProcess)
	})
	_ = cmd.Wait()
	if _, err := p.StartTime(cmd.Process.Pid); !errors.Is(err, ErrNoProcess) {
		t.Fatalf("a reaped process's start time: %v", err)
	}
}

func TestDarwinArgs(t *testing.T) {
	cmd := startSleep(t)
	p := SystemProcs()
	var args []string
	eventually(t, 5*time.Second, "sleep's argv", func() bool {
		var err error
		args, err = p.Args(cmd.Process.Pid)
		return err == nil && slices.Equal(args, []string{"/bin/sleep", "30"})
	})
	if _, err := p.Args(1 << 30); err == nil {
		t.Fatal("argv of no process")
	}
}

func TestParseProcArgs2(t *testing.T) {
	buf := binary.LittleEndian.AppendUint32(nil, 3)
	buf = append(buf, "/usr/bin/x\x00\x00\x00\x00x\x00--dir\x00/a b\x00HOME=/h\x00"...)
	got, err := parseProcArgs2(buf)
	if err != nil || !slices.Equal(got, []string{"x", "--dir", "/a b"}) {
		t.Fatalf("%q, %v", got, err)
	}
	if _, err := parseProcArgs2(binary.LittleEndian.AppendUint32(nil, 5)); err == nil {
		t.Fatal("a truncated record parsed")
	}
}

func TestDarwinPeerPID(t *testing.T) {
	dir := shortDir(t)
	ln, err := net.ListenUnix("unix", &net.UnixAddr{Name: filepath.Join(dir, "s.sock"), Net: "unix"})
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	c, err := net.Dial("unix", filepath.Join(dir, "s.sock"))
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	s, err := ln.Accept()
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	for _, conn := range []net.Conn{c, s} {
		p, err := SystemProcs().PeerOf(conn)
		if err != nil || p.PID != os.Getpid() || p.UID != uint32(os.Getuid()) {
			t.Fatalf("peer: %+v, %v", p, err)
		}
	}
}

func TestDarwinWatchExit(t *testing.T) {
	p := SystemProcs()
	cmd := startSleep(t)
	start, err := p.StartTime(cmd.Process.Pid)
	if err != nil {
		t.Fatal(err)
	}
	exited, stop, err := p.WatchExit(cmd.Process.Pid, start)
	if err != nil {
		t.Fatal(err)
	}
	defer stop()
	select {
	case <-exited:
		t.Fatal("a live process reads as gone")
	case <-time.After(300 * time.Millisecond):
	}
	// Another start time: a pid now another process's reads as gone at
	// once.
	other, stop2, err := p.WatchExit(cmd.Process.Pid, start+1)
	if err != nil {
		t.Fatal(err)
	}
	defer stop2()
	select {
	case <-other:
	case <-time.After(time.Second):
		t.Fatal("a pid with another start time reads as alive")
	}
	_ = cmd.Process.Kill()
	_ = cmd.Wait()
	select {
	case <-exited:
	case <-time.After(5 * time.Second):
		t.Fatal("the exit was not seen")
	}
	// Armed after the exit: closed at once.
	gone, stop3, err := p.WatchExit(cmd.Process.Pid, start)
	if err != nil {
		t.Fatal(err)
	}
	defer stop3()
	select {
	case <-gone:
	case <-time.After(time.Second):
		t.Fatal("a process already gone reads as alive")
	}
}
