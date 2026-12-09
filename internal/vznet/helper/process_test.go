package helper

import (
	"errors"
	"io"
	"net"
	"os"
	"path/filepath"
	"runtime"
	"slices"
	"strings"
	"syscall"
	"testing"
	"time"
)

// The helper as processes: the test binary is the holder, its children and
// a stand-in vfkit (main_test.go). These are the plan's C3 cases that need
// real processes: signals, exits, the shared NIC socket.

func TestLaunchReportsBoundAndStatus(t *testing.T) {
	w := newWorld(t, worldOpts{})
	if w.l.Phase() != PhaseBound {
		t.Fatalf("phase %q, want bound", w.l.Phase())
	}
	s := w.status()
	if s.HolderPID != w.holderPID() || s.ChildPID == 0 || s.ChildStart == 0 || s.ChildBuild != fakeBuild || s.ChildPath != w.exe {
		t.Fatalf("status %+v", s)
	}
	if s.PolicyActive || s.StoredGeneration != 0 {
		t.Fatalf("active before any state: %+v", s)
	}
	for _, name := range []string{NICSocketName, CtlSocketName} {
		fi, err := os.Lstat(filepath.Join(w.dir, name))
		if err != nil {
			t.Fatalf("%s: %v", name, err)
		}
		if fi.Mode()&os.ModeSocket == 0 || fi.Mode().Perm() != 0o600 {
			t.Fatalf("%s: mode %v, want a socket 0600", name, fi.Mode())
		}
	}
	// The credential is in neither argv nor the environment.
	args, err := w.procs.Args(w.holderPID())
	if err != nil {
		t.Fatal(err)
	}
	cred := strings.ToLower(hexOf(w.cred))
	for _, a := range args {
		if strings.Contains(strings.ToLower(a), cred) {
			t.Fatalf("the credential is on the holder's command line: %q", args)
		}
	}
	// The environment is read from procfs, so on Linux only (darwin's
	// kern.procargs2 environment is not parsed here); there a failed read
	// fails the test.
	//
	// The holder makes itself undumpable at start (plan 045 P16), so on
	// Linux its environ is root's alone: a read refused, with the file
	// owned by root while the process is ours, is that, and nobody but
	// root reads its environment at all. A read that succeeds (the tests
	// run as root) is checked for the credential; root without
	// CAP_SYS_PTRACE is refused too, which is no failure.
	if runtime.GOOS == "linux" {
		envPath := filepathProc(w.holderPID(), "environ")
		env, err := os.ReadFile(envPath)
		switch {
		case err == nil:
			if strings.Contains(strings.ToLower(string(env)), cred) {
				t.Fatal("the credential is in the holder's environment")
			}
		case errors.Is(err, os.ErrPermission) && os.Geteuid() == 0:
			t.Logf("the holder's environment is refused to root here (no CAP_SYS_PTRACE): %v", err)
		case errors.Is(err, os.ErrPermission):
			fi, serr := os.Stat(envPath)
			if serr != nil {
				t.Fatalf("the holder's environment: %v", serr)
			}
			if st, ok := fi.Sys().(*syscall.Stat_t); !ok || st.Uid != 0 {
				t.Fatalf("the holder's environment is refused but it is not undumpable: %v", err)
			}
		default:
			t.Fatalf("the holder's environment: %v", err)
		}
	}
	w.apply(1)
	if s := w.status(); !s.PolicyActive || s.AppliedGeneration != 1 || s.StoredGeneration != 1 {
		t.Fatalf("status after a state: %+v", s)
	}
}

// SIGKILL of the holder during traffic closes the network and the child
// exits.
func TestHolderKilledDuringTrafficClosesTheNetwork(t *testing.T) {
	w := newWorld(t, worldOpts{})
	w.apply(1)
	w.setVfkit()
	w.connectNIC()
	tr := w.traffic(time.Millisecond)
	defer tr.stop()
	s := w.status()
	eventually(t, 5*time.Second, "frames", func() bool { return len(frameSeqs(readEvents(t, w.events), s.ChildPID)) > 20 })

	w.l.Kill()
	select {
	case <-w.l.Exited:
	case <-time.After(5 * time.Second):
		t.Fatal("the holder did not exit")
	}
	ctx := w.ctx()
	if err := WaitGone(ctx, w.procs, s.ChildPID, s.ChildStart); err != nil {
		t.Fatalf("the child outlived the holder: %v", err)
	}
	// Nothing reads the NIC socket any more: frames sent now reach no
	// child (the socket is gone with its last holder).
	read := len(frameSeqs(readEvents(t, w.events), s.ChildPID))
	time.Sleep(200 * time.Millisecond)
	if got := len(frameSeqs(readEvents(t, w.events), s.ChildPID)); got != read {
		t.Fatalf("frames read after the child exited: %d then %d", read, got)
	}
	// A send made now, after the teardown, fails: an error the traffic
	// met before the kill does not count.
	tr.stop()
	_ = w.vsock.SetWriteDeadline(time.Now().Add(2 * time.Second))
	if _, err := w.vsock.WriteToUnix([]byte("seq=after"), &net.UnixAddr{Name: NICPath(w.dir), Net: "unixgram"}); err == nil {
		t.Fatal("a send to the NIC still succeeds with no holder")
	}
}

// A child killed between receiving a state and applying it comes back on
// the newest state and forwards nothing before.
func TestChildKilledBeforeApplyComesBackOnTheNewestState(t *testing.T) {
	delay := filepath.Join(t.TempDir(), "delay")
	// The child holds generation 2 far longer than the test takes to kill
	// it: it cannot have applied it first.
	w := newWorld(t, worldOpts{env: []string{delayFileEnv + "=" + delay, delayForEnv + "=30s"}})
	w.apply(1)
	w.setVfkit()
	w.connectNIC()
	tr := w.traffic(2 * time.Millisecond)
	defer tr.stop()
	first := w.status()

	if err := os.WriteFile(delay, nil, 0o600); err != nil {
		t.Fatal(err)
	}
	done := make(chan error, 1)
	go func() {
		_, err := w.l.SetShedState(w.ctx(), noneState(2))
		done <- err
	}()
	eventually(t, 5*time.Second, "the child receiving generation 2", func() bool {
		return slices.ContainsFunc(readEvents(t, w.events), func(e event) bool {
			return e.pid == first.ChildPID && e.kind == "recv" && e.arg == "2"
		})
	})
	// ESRCH: the holder's own apply timeout killed it first (a slow
	// runner); it applied nothing either way.
	if err := syscall.Kill(first.ChildPID, syscall.SIGKILL); err != nil && !errors.Is(err, syscall.ESRCH) {
		t.Fatal(err)
	}
	if err := <-done; Code(err) != CodeNotApplied {
		t.Fatalf("set_shed_state with its child killed: %v (code %q)", err, Code(err))
	}
	var s *Status
	eventually(t, 10*time.Second, "a new child on generation 2", func() bool {
		s = w.status()
		return s.ChildPID != 0 && s.ChildPID != first.ChildPID && s.PolicyActive && s.AppliedGeneration == 2
	})
	eventually(t, 5*time.Second, "the new child's frames", func() bool { return len(frameSeqs(readEvents(t, w.events), s.ChildPID)) > 5 })

	var states []string
	applied := -1
	for i, e := range readEvents(t, w.events) {
		if e.pid != s.ChildPID {
			continue
		}
		switch e.kind {
		case "recv":
			states = append(states, e.arg)
		case "applied":
			if applied < 0 {
				applied = i
			}
		case "start":
			if applied < 0 {
				t.Fatal("the new child read the NIC before applying a state")
			}
		case "frame":
			if applied < 0 {
				t.Fatal("the new child forwarded a frame before applying a state")
			}
		}
	}
	if len(states) == 0 || states[0] != "2" {
		t.Fatalf("the new child's states: %v (its first must be the newest, 2)", states)
	}
}

// Frames are never split between two children across replace_child: the
// old child is stopped (its guest connections reset) and gone before the
// new one reads.
func TestReplaceChildNeverSplitsFrames(t *testing.T) {
	w := newWorld(t, worldOpts{})
	w.apply(1)
	w.setVfkit()
	w.connectNIC()
	tr := w.traffic(500 * time.Microsecond)
	old := w.status()
	eventually(t, 5*time.Second, "frames", func() bool { return len(frameSeqs(readEvents(t, w.events), old.ChildPID)) > 50 })

	s, err := w.l.ReplaceChild(w.ctx(), w.exe)
	// The frames sent from here on were sent after replace_child returned
	// (but the one in flight as it returned).
	sentAtReplace := tr.sent() + 1
	if err != nil {
		t.Fatalf("replace_child: %v", err)
	}
	if s.ChildPID == old.ChildPID || !s.PolicyActive || s.AppliedGeneration != 1 {
		t.Fatalf("status after replace_child: %+v", s)
	}
	if alive, err := Alive(w.procs, old.ChildPID, old.ChildStart); err != nil || alive {
		t.Fatalf("the old child after replace_child: alive %v, %v", alive, err)
	}
	eventually(t, 5*time.Second, "the new child's frames", func() bool {
		return len(frameSeqs(readEvents(t, w.events), s.ChildPID)) > 50
	})
	tr.stop()
	evs := readEvents(t, w.events)
	a, b := frameSeqs(evs, old.ChildPID), frameSeqs(evs, s.ChildPID)
	if len(a) == 0 || len(b) == 0 {
		t.Fatalf("frames: old %d, new %d", len(a), len(b))
	}
	if slices.Max(a) >= slices.Min(b) {
		t.Fatalf("frames split between two children: the old read up to %d, the new from %d", slices.Max(a), slices.Min(b))
	}
	if slices.Max(a) > sentAtReplace {
		t.Fatalf("the old child read frame %d, sent after replace_child returned (%d)", slices.Max(a), sentAtReplace)
	}
	stopAt, newAt := -1, -1
	for i, e := range evs {
		if e.pid == old.ChildPID && e.kind == "stop" && stopAt < 0 {
			stopAt = i
		}
		if e.pid == s.ChildPID && e.kind == "new" && newAt < 0 {
			newAt = i
		}
	}
	if stopAt < 0 || newAt < 0 || stopAt > newAt {
		t.Fatalf("the old child's stop (%d) must come before the new child's start (%d)", stopAt, newAt)
	}
}

// The 2 s kill: a child that does not apply a state in time is killed and
// restarted, and the restarted child applies it.
func TestChildNotApplyingInTimeIsKilled(t *testing.T) {
	delay := filepath.Join(t.TempDir(), "delay")
	w := newWorld(t, worldOpts{env: []string{delayFileEnv + "=" + delay, delayForEnv + "=30s"}})
	w.apply(1)
	first := w.status()
	if err := os.WriteFile(delay, nil, 0o600); err != nil {
		t.Fatal(err)
	}
	t0 := time.Now()
	_, err := w.l.SetShedState(w.ctx(), noneState(2))
	took := time.Since(t0)
	if Code(err) != CodeNotApplied {
		t.Fatalf("set_shed_state: %v", err)
	}
	if took < DefaultApplyTimeout || took > DefaultApplyTimeout+3*time.Second {
		t.Fatalf("answered after %s, want about %s", took, DefaultApplyTimeout)
	}
	if err := WaitGone(w.ctx(), w.procs, first.ChildPID, first.ChildStart); err != nil {
		t.Fatalf("the slow child was not killed: %v", err)
	}
	eventually(t, 10*time.Second, "a new child on generation 2", func() bool {
		s := w.status()
		return s.ChildPID != first.ChildPID && s.PolicyActive && s.AppliedGeneration == 2
	})
}

// A dead child whose executable is gone is not restarted: the network
// stays closed until a server replaces the child.
func TestRestartFromAMissingExecutableLeavesTheNetworkClosed(t *testing.T) {
	w := newWorld(t, worldOpts{})
	w.apply(1)
	w.setVfkit()
	w.connectNIC()
	cp := filepath.Join(t.TempDir(), "shed-server-copy")
	copyFile(t, w.exe, cp)
	s, err := w.l.ReplaceChild(w.ctx(), cp)
	if err != nil || s.ChildPath != cp || !s.PolicyActive {
		t.Fatalf("replace_child to a copy: %+v, %v", s, err)
	}
	if err := os.Remove(cp); err != nil {
		t.Fatal(err)
	}
	if err := syscall.Kill(s.ChildPID, syscall.SIGKILL); err != nil {
		t.Fatal(err)
	}
	eventually(t, 5*time.Second, "the child error", func() bool {
		st := w.status()
		return st.ChildPID == 0 && strings.Contains(st.ChildError, "gone")
	})
	started := countEvents(readEvents(t, w.events), "new")
	frames := countEvents(readEvents(t, w.events), "frame")
	tr := w.traffic(2 * time.Millisecond)
	time.Sleep(time.Second)
	tr.stop()
	st := w.status()
	if st.ChildPID != 0 || st.PolicyActive {
		t.Fatalf("a child runs from a missing executable: %+v", st)
	}
	evs := readEvents(t, w.events)
	if countEvents(evs, "new") != started {
		t.Fatal("a child was started from a missing executable")
	}
	if countEvents(evs, "frame") != frames {
		t.Fatal("frames were read with no child running")
	}
	s, err = w.l.ReplaceChild(w.ctx(), w.exe)
	if err != nil || !s.PolicyActive || s.ChildPath != w.exe {
		t.Fatalf("replace_child after: %+v, %v", s, err)
	}
}

// A holder whose vfkit identity never arrives exits by its start deadline,
// and its child with it.
func TestHolderWithoutVfkitExitsAtItsDeadline(t *testing.T) {
	w := newWorld(t, worldOpts{deadline: time.Second})
	s := w.status()
	select {
	case <-w.l.Exited:
	case <-time.After(5 * time.Second):
		t.Fatal("the holder outlived its start deadline")
	}
	if err := WaitGone(w.ctx(), w.procs, s.ChildPID, s.ChildStart); err != nil {
		t.Fatal(err)
	}
}

// A holder whose launch connection drops before set_vfkit exits.
func TestHolderExitsWhenItsLaunchConnectionDrops(t *testing.T) {
	w := newWorld(t, worldOpts{})
	s := w.status()
	w.l.Close()
	select {
	case <-w.l.Exited:
	case <-time.After(5 * time.Second):
		t.Fatal("the holder outlived its launch connection")
	}
	if err := WaitGone(w.ctx(), w.procs, s.ChildPID, s.ChildStart); err != nil {
		t.Fatal(err)
	}
}

// Once vfkit's identity is set, the launch connection may drop (the server
// restarted): the holder stays, and a server adopts it.
func TestHolderOutlivesItsServerAndIsAdopted(t *testing.T) {
	w := newWorld(t, worldOpts{})
	w.apply(1)
	w.setVfkit()
	id := w.l.Identity()
	w.l.Close()
	time.Sleep(300 * time.Millisecond)
	if alive, err := Alive(w.procs, id.PID, id.StartTime); err != nil || !alive {
		t.Fatalf("the holder exited with its launch connection after vfkit's identity: alive %v, %v", alive, err)
	}
	k, err := Adopt(w.ctx(), id, w.procs)
	if err != nil {
		t.Fatalf("adopt: %v", err)
	}
	defer k.Close()
	s, err := k.Status(w.ctx())
	if err != nil || s.Phase != PhaseRunning || !s.PolicyActive || s.Vfkit == nil {
		t.Fatalf("status: %+v, %v", s, err)
	}
	// A new server's generation follows the stored one.
	if _, err := k.SetShedState(w.ctx(), noneState(s.StoredGeneration)); Code(err) != "stale_generation" {
		t.Fatalf("an equal generation: %v", err)
	}
	if r, err := k.SetShedState(w.ctx(), noneState(s.StoredGeneration+1)); err != nil || !r.PolicyActive {
		t.Fatalf("the next generation: %+v, %v", r, err)
	}
}

// Adoption verifies the record against the process and the socket.
func TestAdoptRefusesWhatTheRecordDoesNotName(t *testing.T) {
	a := newWorld(t, worldOpts{})
	b := newWorld(t, worldOpts{})
	ida, idb := a.l.Identity(), b.l.Identity()
	cases := []struct {
		name string
		id   Identity
		want error
	}{
		{"another start time", with(ida, func(i *Identity) { i.StartTime++ }), ErrIdentity},
		{"another argv", with(ida, func(i *Identity) { i.Argv = slices.Clone(i.Argv); i.Argv[len(i.Argv)-1] = "1h" }), ErrIdentity},
		// A's record pointed at B's socket: the socket's peer is not A.
		{"a crossed record", with(ida, func(i *Identity) { i.SocketDir = idb.SocketDir }), ErrIdentity},
		// B's process and socket with A's credential.
		{"a crossed credential", with(idb, func(i *Identity) { i.Credential = ida.Credential }), ErrUnauthenticated},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			k, err := Adopt(a.ctx(), c.id, a.procs)
			if err == nil {
				k.Close()
				t.Fatal("adopted")
			}
			if !errors.Is(err, c.want) {
				t.Fatalf("got %v, want %v", err, c.want)
			}
		})
	}
	// Both are untouched.
	for _, w := range []*world{a, b} {
		if _, err := w.l.Status(w.ctx()); err != nil {
			t.Fatal(err)
		}
	}
	gone := with(ida, func(i *Identity) { i.PID = 1 << 22 })
	if _, err := Adopt(a.ctx(), gone, a.procs); !errors.Is(err, ErrNoProcess) {
		t.Fatalf("a holder that is gone: %v", err)
	}
}

// vfkit's identity: armed, then checked; a vfkit that exits ends the
// holder, and one already gone ends it at once.
func TestHolderFollowsVfkit(t *testing.T) {
	t.Run("exits with vfkit", func(t *testing.T) {
		w := newWorld(t, worldOpts{})
		w.apply(1)
		w.setVfkit()
		s := w.status()
		_ = w.vfkit.Process.Kill()
		_ = w.vfkit.Wait()
		w.vfkit = nil
		select {
		case <-w.l.Exited:
		case <-time.After(5 * time.Second):
			t.Fatal("the holder outlived vfkit")
		}
		if err := WaitGone(w.ctx(), w.procs, s.ChildPID, s.ChildStart); err != nil {
			t.Fatal(err)
		}
		if !slices.ContainsFunc(readEvents(t, w.events), func(e event) bool { return e.pid == s.ChildPID && e.kind == "stop" }) {
			t.Fatal("the child was not stopped (its guest connections reset) before the holder exited")
		}
	})
	t.Run("already gone", func(t *testing.T) {
		w := newWorld(t, worldOpts{})
		v := w.startVfkit()
		_ = w.vfkit.Process.Kill()
		_ = w.vfkit.Wait()
		w.vfkit = nil
		if _, err := w.l.SetVfkit(w.ctx(), v); Code(err) != CodeVfkitGone {
			t.Fatalf("set_vfkit for a vfkit that is gone: %v", err)
		}
		select {
		case <-w.l.Exited:
		case <-time.After(5 * time.Second):
			t.Fatal("the holder stayed")
		}
	})
	t.Run("refused identities", func(t *testing.T) {
		w := newWorld(t, worldOpts{})
		v := w.startVfkit()
		other := v
		other.NICArg = "virtio-net,unixSocketPath=/tmp/elsewhere/nic.sock"
		if _, err := w.l.SetVfkit(w.ctx(), other); Code(err) != CodeVfkitRefused {
			t.Fatalf("a NIC argument for another socket: %v", err)
		}
		other = v
		other.NICArg = v.NICArg + ",extra"
		if _, err := w.l.SetVfkit(w.ctx(), other); Code(err) != CodeVfkitRefused {
			t.Fatalf("a NIC argument not on vfkit's command line: %v", err)
		}
		if _, err := w.l.SetVfkit(w.ctx(), v); err != nil {
			t.Fatal(err)
		}
		if _, err := w.l.SetVfkit(w.ctx(), v); err != nil {
			t.Fatalf("the same identity again: %v", err)
		}
		other = v
		other.PID = w.holderPID()
		if _, err := w.l.SetVfkit(w.ctx(), other); Code(err) != CodeVfkitRefused {
			t.Fatalf("a second identity: %v", err)
		}
	})
}

// Stop: the child resets its guest connections and is reaped, then the
// holder exits, both verified gone.
func TestStopIsVerified(t *testing.T) {
	w := newWorld(t, worldOpts{})
	w.apply(1)
	w.setVfkit()
	s := w.status()
	if err := w.l.Stop(w.ctx()); err != nil {
		t.Fatalf("stop: %v", err)
	}
	if alive, err := Alive(w.procs, s.ChildPID, s.ChildStart); err != nil || alive {
		t.Fatalf("the child after stop: alive %v, %v", alive, err)
	}
	if alive, err := Alive(w.procs, s.HolderPID, s.HolderStart); err != nil || alive {
		t.Fatalf("the holder after stop: alive %v, %v", alive, err)
	}
	if !slices.ContainsFunc(readEvents(t, w.events), func(e event) bool { return e.pid == s.ChildPID && e.kind == "stop" }) {
		t.Fatal("the child was not told to stop")
	}
	for _, name := range []string{NICSocketName, CtlSocketName} {
		if _, err := os.Lstat(filepath.Join(w.dir, name)); !errors.Is(err, os.ErrNotExist) {
			t.Fatalf("%s left behind: %v", name, err)
		}
	}
}

// A second holder for the same directory refuses to start.
func TestSecondHolderForADirectoryRefuses(t *testing.T) {
	w := newWorld(t, worldOpts{})
	cred, _ := NewCredential()
	_, err := Launch(w.ctx(), LaunchOptions{Executable: w.exe, SocketDir: w.dir, GuestMAC: testMAC,
		StartDeadline: time.Minute, Credential: cred, Env: []string{roleEnv + "=holder"}})
	if err == nil {
		t.Fatal("a second holder started")
	}
	if _, err := w.l.Status(w.ctx()); err != nil {
		t.Fatalf("the first holder: %v", err)
	}
}

func with(id Identity, f func(*Identity)) Identity {
	f(&id)
	return id
}

func copyFile(t *testing.T, from, to string) {
	t.Helper()
	in, err := os.Open(from)
	if err != nil {
		t.Fatal(err)
	}
	defer in.Close()
	out, err := os.OpenFile(to, os.O_CREATE|os.O_WRONLY|os.O_TRUNC, 0o755)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := io.Copy(out, in); err != nil {
		t.Fatal(err)
	}
	if err := out.Close(); err != nil {
		t.Fatal(err)
	}
}
