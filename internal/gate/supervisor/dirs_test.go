//go:build linux

package supervisor

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"syscall"
	"testing"

	"github.com/charliek/shed/internal/config"
	"github.com/charliek/shed/internal/netrules"
)

// passableTempDir is a temporary directory that, with its parent (both
// made 0700 by the test framework), any user may pass through.
func passableTempDir(t *testing.T) string {
	t.Helper()
	base := t.TempDir()
	for _, d := range []string{filepath.Dir(base), base} {
		if err := os.Chmod(d, 0o711); err != nil {
			t.Fatal(err)
		}
	}
	return base
}

func mode(t *testing.T, p string) os.FileMode {
	t.Helper()
	fi, err := os.Stat(p)
	if err != nil {
		t.Fatal(err)
	}
	return fi.Mode().Perm()
}

func mkdirMode(t *testing.T, p string, m os.FileMode) {
	t.Helper()
	if err := os.MkdirAll(p, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(p, m); err != nil {
		t.Fatal(err)
	}
}

// A supervisor for a server with no gated shed (an open-only server) makes
// and changes no directory: the gate's path is prepared only when a gated
// shed starts the gate.
func TestNewSupervisorMakesNoDirectory(t *testing.T) {
	base := t.TempDir()
	state := filepath.Join(base, "state")
	mkdirMode(t, state, 0o700)
	cfg := Config{
		ServerName: "open-only", Binary: filepath.Join(base, "bin", GateBinaryName), User: "shed-gate",
		ListenIP:   addrA,
		SocketPath: filepath.Join(base, "run", "gate", "control.sock"),
		RecordPath: filepath.Join(state, "gate.json"),
		AuditPath:  filepath.Join(state, "gate", "audit.jsonl"),
		LogPath:    filepath.Join(state, "gate.log"),
		Rules:      netrules.Static(nil),
		Logf:       t.Logf,
	}
	s, err := New(cfg)
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	if _, err := os.Stat(filepath.Join(base, "run")); !errors.Is(err, os.ErrNotExist) {
		t.Errorf("made the socket's directory: %v", err)
	}
	if _, err := os.Stat(filepath.Join(state, "gate")); !errors.Is(err, os.ErrNotExist) {
		t.Errorf("made the audit directory: %v", err)
	}
	if m := mode(t, state); m != 0o700 {
		t.Errorf("state changed to %04o", m)
	}
}

// The preflight names the first directory the gate's user cannot pass, and
// the fix; with it fixed, a gate directory it does not own is refused.
func TestCheckReachNamesTheDirectoryAndTheFix(t *testing.T) {
	base := passableTempDir(t)
	top := filepath.Join(base, "top")
	gateDir := filepath.Join(top, "state", "gate")
	mkdirMode(t, gateDir, 0o700)
	mkdirMode(t, filepath.Join(top, "state"), 0o711)
	mkdirMode(t, top, 0o700)
	other := uint32(os.Getuid()) + 4242
	otherGID := uint32(os.Getgid()) + 4242

	err := checkReach("shed-gate", gateDir, other, otherGID, nil)
	if err == nil {
		t.Fatal("a 0700 parent of another user passed")
	}
	for _, want := range []string{"shed-gate", top + " is mode 0700", "chmod o+x " + top, gateDir} {
		if !strings.Contains(err.Error(), want) {
			t.Errorf("error %q lacks %q", err, want)
		}
	}

	if err := os.Chmod(top, 0o711); err != nil {
		t.Fatal(err)
	}
	err = checkReach("shed-gate", gateDir, other, otherGID, nil)
	if err == nil || !strings.Contains(err.Error(), "cannot write its directory "+gateDir) {
		t.Fatalf("a gate directory of another user: %v", err)
	}

	// The gate's own user, owning its directory: reached.
	if err := checkReach("shed-gate", gateDir, uint32(os.Getuid()), uint32(os.Getgid()), nil); err != nil {
		t.Fatal(err)
	}

	// Group search permission is enough for a member of the group.
	if err := os.Chmod(top, 0o710); err != nil {
		t.Fatal(err)
	}
	st, _ := os.Stat(top)
	gid := st.Sys().(*syscall.Stat_t).Gid
	if err := checkReach("shed-gate", filepath.Join(top, "state"), other, gid, nil); err == nil || !strings.Contains(err.Error(), "cannot write") {
		t.Errorf("a group member: %v (want only the last directory refused)", err)
	}
}

// Through a symbolic link, the directories of the real path are checked.
func TestCheckReachFollowsSymlinks(t *testing.T) {
	base := passableTempDir(t)
	hidden := filepath.Join(base, "hidden")
	real := filepath.Join(hidden, "real")
	mkdirMode(t, real, 0o777)
	mkdirMode(t, hidden, 0o700)
	link := filepath.Join(base, "link")
	if err := os.Symlink(real, link); err != nil {
		t.Fatal(err)
	}
	err := checkReach("shed-gate", link, uint32(os.Getuid())+4242, uint32(os.Getgid())+4242, nil)
	if err == nil || !strings.Contains(err.Error(), hidden+" is mode 0700") {
		t.Fatalf("checkReach = %v, want the real path's 0700 directory named", err)
	}
}

// A real gate start leaves an owner-only state directory as it is (the gate
// here runs as the server's own user, who may pass it) and starts.
func TestRealGateStartLeavesAnOwnerOnlyStateDirectory(t *testing.T) {
	w := newRealWorld(t)
	state := filepath.Join(w.base, "state")
	mkdirMode(t, state, 0o700)
	s := w.sup(w.config(realGates.binA, realBuildA))
	if err := s.Add(context.Background(), addrA, shed("alpha")); err != nil {
		t.Fatal(err)
	}
	if m := mode(t, state); m != 0o700 {
		t.Errorf("state mode changed to %04o", m)
	}
	if m := mode(t, filepath.Join(state, "gate")); m != 0o700 {
		t.Errorf("gate dir mode %04o, want 0700", m)
	}
}

// A gate that exits at start without reporting: what it wrote reaches the
// server's log and the 503, not only its own log.
func TestAGateThatExitsAtStartIsQuotedInTheServerLog(t *testing.T) {
	w := newRealWorld(t)
	bin := filepath.Join(w.base, "bin", GateBinaryName)
	mkdirMode(t, filepath.Dir(bin), 0o755)
	script := "#!/bin/sh\necho 'shed-gate: open the audit log: permission denied' >&2\nexit 1\n"
	if err := os.WriteFile(bin, []byte(script), 0o755); err != nil {
		t.Fatal(err)
	}
	s := w.sup(w.config(bin, realBuildA))
	err := s.Add(context.Background(), addrA, shed("alpha"))
	if !errors.Is(err, config.ErrNetworkEnforcementUnavailableSentinel) || !strings.Contains(err.Error(), "open the audit log: permission denied") {
		t.Fatalf("Add = %v, want 503 quoting the gate", err)
	}
	if !w.logged("ERROR: gate:", "open the audit log: permission denied") {
		t.Error("the gate's start-up error is not in the server log")
	}
}

// A gate that reports its start-up error: in the server's log too, though
// no gated shed runs yet (the first create).
func TestARealGateStartErrorIsInTheServerLog(t *testing.T) {
	w := newRealWorld(t)
	cfg := w.config(realGates.binA, realBuildA)
	// The audit log's name is taken by a directory. The gate's directory is
	// made as the server makes it (0700), whatever the test's umask.
	mkdirMode(t, filepath.Dir(cfg.AuditPath), 0o700)
	mkdirMode(t, cfg.AuditPath, 0o700)
	s := w.sup(cfg)
	if err := s.Add(context.Background(), addrA, shed("alpha")); err == nil {
		t.Fatal("started with an audit log it cannot open")
	}
	if !w.logged("ERROR: gate:", "audit") {
		t.Error("the gate's start-up error is not in the server log")
	}
}

// The fake world: a start failure on the first create is logged.
func TestAStartFailureOnTheFirstCreateIsLogged(t *testing.T) {
	w := newFakeWorld(t)
	w.spawnErr = unavailable("cannot start: its user gateuser (uid 997) cannot reach /x/gate: /x is mode 0700")
	s := w.newSup(w.config())
	if err := s.Add(context.Background(), addrA, shed("alpha")); err == nil {
		t.Fatal("Add succeeded")
	}
	if n := w.countLogged("cannot reach /x/gate"); n != 1 {
		t.Errorf("logged %d times, want once: %v", n, w.logs)
	}
	release, err := s.Hold(context.Background())
	if err == nil {
		release()
		t.Fatal("Hold succeeded")
	}
	if n := w.countLogged("cannot reach /x/gate"); n != 2 {
		t.Errorf("a failed Hold: logged %d in all, want 2: %v", n, w.logs)
	}
}

// logged reports whether a line logged so far holds every one of subs.
func (w *realWorld) logged(subs ...string) bool {
	for {
		select {
		case l := <-w.logs:
			w.seen = append(w.seen, l)
			continue
		default:
		}
		break
	}
	for _, l := range w.seen {
		all := true
		for _, s := range subs {
			all = all && strings.Contains(l, s)
		}
		if all {
			return true
		}
	}
	w.t.Logf("server log: %q", w.seen)
	return false
}
