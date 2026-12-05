//go:build darwin && arm64

package helper_test

import (
	"context"
	"os"
	"os/exec"
	"path/filepath"
	"testing"
	"time"

	"github.com/charliek/shed/internal/vznet/helper"
	"github.com/charliek/shed/internal/vznet/helper/vzstack"
)

// The real subcommand: shed-server built from this tree, `vz-net holder`
// launched by Launch, its `vz-net stack` child running the real stack, a
// stand-in vfkit watched by kqueue, adoption checked through sysctl and
// LOCAL_PEERPID. Run on the Mac and CI macOS.
func TestRealSubcommandSpawnsAHolder(t *testing.T) {
	if testing.Short() {
		t.Skip("builds shed-server")
	}
	bin := filepath.Join(t.TempDir(), "shed-server")
	build := exec.Command("go", "build", "-o", bin, "../../../cmd/shed-server")
	if out, err := build.CombinedOutput(); err != nil {
		t.Fatalf("go build: %v\n%s", err, out)
	}
	dir, err := os.MkdirTemp("/tmp", "vzh-")
	if err != nil {
		t.Fatal(err)
	}
	defer os.RemoveAll(dir)
	cred, _ := helper.NewCredential()
	ctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
	defer cancel()
	l, err := helper.Launch(ctx, helper.LaunchOptions{Executable: bin, SocketDir: dir,
		GuestMAC: []byte{0x52, 0x54, 0, 1, 2, 3}, StartDeadline: time.Minute, Credential: cred,
		AuditPath: filepath.Join(t.TempDir(), "audit.jsonl"), Log: os.Stderr})
	if err != nil {
		t.Fatalf("launch: %v", err)
	}
	defer func() {
		// Bounded, on a context of its own (the test's may be spent): a
		// holder still running is stopped, then killed through its own
		// process if it does not exit, and never waited for without end.
		select {
		case <-l.Exited:
			return
		default:
		}
		cctx, ccancel := context.WithTimeout(context.Background(), 15*time.Second)
		defer ccancel()
		if err := l.Stop(cctx); err != nil {
			t.Errorf("cleanup: stopping the holder: %v", err)
		}
		select {
		case <-l.Exited:
			return
		case <-time.After(10 * time.Second):
		}
		t.Errorf("cleanup: the holder did not exit after its stop; killing it")
		l.Kill()
		select {
		case <-l.Exited:
		case <-time.After(10 * time.Second):
			t.Errorf("cleanup: the holder was not reaped after SIGKILL")
		}
	}()
	s, err := l.Status(ctx)
	if err != nil || s.ChildPID == 0 || s.ChildBuild != vzstack.Build() || s.ChildPath != bin {
		t.Fatalf("status: %+v, %v (want build %q)", s, err, vzstack.Build())
	}
	r, err := l.SetShedState(ctx, helper.ShedState{Generation: 1, Mode: helper.ModeNone})
	if err != nil || !r.PolicyActive {
		t.Fatalf("set_shed_state: %+v, %v", r, err)
	}

	nicArg := "virtio-net,unixSocketPath=" + helper.NICPath(dir)
	vfkit := exec.Command("/bin/sh", "-c", "sleep 60; :", "vfkit", nicArg)
	if err := vfkit.Start(); err != nil {
		t.Fatal(err)
	}
	defer func() { _ = vfkit.Process.Kill(); _ = vfkit.Wait() }()
	procs := helper.SystemProcs()
	start, err := procs.StartTime(vfkit.Process.Pid)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := l.SetVfkit(ctx, helper.VfkitIdentity{PID: vfkit.Process.Pid, StartTime: start, NICArg: nicArg}); err != nil {
		t.Fatalf("set_vfkit: %v", err)
	}

	// Adoption: the start time and argv from sysctl, the peer from
	// LOCAL_PEERPID, the challenge.
	k, err := helper.Adopt(ctx, l.Identity(), procs)
	if err != nil {
		t.Fatalf("adopt: %v", err)
	}
	k.Close()

	s2, err := l.ReplaceChild(ctx, bin)
	if err != nil || s2.ChildPID == s.ChildPID || !s2.PolicyActive {
		t.Fatalf("replace_child: %+v, %v", s2, err)
	}
	if alive, err := helper.Alive(procs, s.ChildPID, s.ChildStart); err != nil || alive {
		t.Fatalf("the old child: alive %v, %v", alive, err)
	}

	// vfkit exits: the holder follows (kqueue), and its child with it.
	_ = vfkit.Process.Kill()
	_ = vfkit.Wait()
	select {
	case <-l.Exited:
	case <-time.After(10 * time.Second):
		t.Fatal("the holder outlived vfkit")
	}
	if err := helper.WaitGone(ctx, procs, s2.ChildPID, s2.ChildStart); err != nil {
		t.Fatal(err)
	}
}
