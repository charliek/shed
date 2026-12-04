//go:build unix

package gatepath

import (
	"os"
	"path/filepath"
	"strings"
	"syscall"
	"testing"

	"golang.org/x/sys/unix"
)

func owner(t *testing.T, p string) (uint32, uint32) {
	t.Helper()
	fi, err := os.Lstat(p)
	if err != nil {
		t.Fatal(err)
	}
	st := fi.Sys().(*syscall.Stat_t)
	return st.Uid, st.Gid
}

func me() (uint32, uint32) { return uint32(os.Geteuid()), uint32(os.Getegid()) }

// The directories made on the way to a gate directory are 0711 whatever
// the umask, and the gate directory is made 0700 and the gate's user's.
func TestPrepareGateDirMakesTheWayAndTheLeaf(t *testing.T) {
	old := syscall.Umask(0o077)
	defer syscall.Umask(old)
	base := t.TempDir()
	gate := filepath.Join(base, "var", "state", "gate")
	uid, gid := me()
	if err := PrepareGateDir(gate, uid, gid); err != nil {
		t.Fatal(err)
	}
	for _, d := range []string{filepath.Join(base, "var"), filepath.Join(base, "var", "state")} {
		if m := perm(t, d); m != TraverseMode {
			t.Errorf("%s mode %04o, want 0711", d, m)
		}
	}
	if m := perm(t, gate); m != GateLeafMode {
		t.Errorf("the gate directory is %04o", m)
	}
	// Again: everything exists and is right; nothing changes.
	if err := PrepareGateDir(gate, uid, gid); err != nil {
		t.Fatal(err)
	}
}

// An existing directory on the way is never changed, whatever its mode.
func TestPrepareGateDirNeverChangesAnExistingParent(t *testing.T) {
	base := t.TempDir()
	up := filepath.Join(base, "up")
	state := filepath.Join(up, "state")
	if err := os.MkdirAll(state, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(up, 0o700); err != nil {
		t.Fatal(err)
	}
	uid, gid := me()
	if err := PrepareGateDir(filepath.Join(state, "gate"), uid, gid); err != nil {
		t.Fatal(err)
	}
	for _, d := range []string{up, state} {
		if m := perm(t, d); m != 0o700 {
			t.Errorf("%s was changed to %04o", d, m)
		}
	}
}

// An existing gate directory of the wrong mode (or owner) is reported,
// naming it and the fix, and left exactly as it is; a link in its place is
// refused.
func TestPrepareGateDirLeavesAWrongExistingLeafAndReportsIt(t *testing.T) {
	base := t.TempDir()
	gate := filepath.Join(base, "gate")
	if err := os.Mkdir(gate, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(gate, 0o755); err != nil {
		t.Fatal(err)
	}
	uid, gid := me()
	err := PrepareGateDir(gate, uid, gid)
	if err == nil || !strings.Contains(err.Error(), gate) || !strings.Contains(err.Error(), "mode 0755") ||
		!strings.Contains(err.Error(), "chmod 0700 "+gate) || !strings.Contains(err.Error(), "does not change a directory that exists") {
		t.Fatalf("PrepareGateDir = %v", err)
	}
	if m := perm(t, gate); m != 0o755 {
		t.Errorf("the existing gate directory was changed to %04o", m)
	}
	// Another owner (as the gate's user would be).
	if err := os.Chmod(gate, 0o700); err != nil {
		t.Fatal(err)
	}
	err = PrepareGateDir(gate, uid+4242, gid)
	if err == nil || !strings.Contains(err.Error(), "chown") {
		t.Fatalf("PrepareGateDir with another owner = %v", err)
	}
	if u, _ := owner(t, gate); u != uid {
		t.Errorf("the existing gate directory was given to %d", u)
	}
	// A link where the gate directory belongs.
	target := filepath.Join(base, "target")
	if err := os.Mkdir(target, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(target, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(target, filepath.Join(base, "gate2")); err != nil {
		t.Fatal(err)
	}
	if err := PrepareGateDir(filepath.Join(base, "gate2"), uid, gid); err == nil || !strings.Contains(err.Error(), "not a directory") {
		t.Fatalf("a link as the gate directory = %v", err)
	}
	if m := perm(t, target); m != 0o755 {
		t.Errorf("the link's target was changed to %04o", m)
	}
}

// A parent swapped for a link between two steps of the walk changes
// nothing through the link: the walk holds the parent's descriptor, so
// the directories it makes go into the directory it opened (now moved),
// and the link's target keeps its mode and gains nothing.
func TestWalkIsNotRedirectedByAParentSwappedForALink(t *testing.T) {
	old := syscall.Umask(0o077)
	defer syscall.Umask(old)
	base := t.TempDir()
	victim := filepath.Join(base, "victim")
	if err := os.Mkdir(victim, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(victim, 0o700); err != nil {
		t.Fatal(err)
	}
	x := filepath.Join(base, "x")
	moved := filepath.Join(base, "moved")
	dest := moved
	swapped := false
	defer func(h func(string)) { afterOpen = h }(afterOpen)
	afterOpen = func(p string) {
		if p == x && !swapped {
			swapped = true
			if err := os.Rename(x, dest); err != nil {
				t.Error(err)
			}
			if err := os.Symlink(victim, x); err != nil {
				t.Error(err)
			}
		}
	}
	uid, gid := me()
	if err := PrepareGateDir(filepath.Join(x, "y", "gate"), uid, gid); err != nil {
		t.Fatal(err)
	}
	if !swapped {
		t.Fatal("the hook never ran")
	}
	if entries, _ := os.ReadDir(victim); len(entries) != 0 || perm(t, victim) != 0o700 {
		t.Errorf("the link's target was changed: %d entries, %04o", len(entries), perm(t, victim))
	}
	if perm(t, filepath.Join(moved, "y")) != TraverseMode || perm(t, filepath.Join(moved, "y", "gate")) != GateLeafMode {
		t.Errorf("the walk did not stay in the directory it opened")
	}
	// The same through MkdirAll with a gate configured.
	t.Cleanup(func() { Configure() })
	swapped, dest = false, filepath.Join(base, "moved2")
	if err := os.Remove(x); err != nil {
		t.Fatal(err)
	}
	x2 := filepath.Join(base, "x")
	Configure(GateDirs(filepath.Join(x2, "y2", "run"), filepath.Join(base, "inst", "instances"))...)
	if err := MkdirAll(filepath.Join(x2, "y2", "run"), 0o700); err != nil {
		t.Fatal(err)
	}
	if !swapped {
		t.Fatal("the hook never ran for MkdirAll")
	}
	if entries, _ := os.ReadDir(victim); len(entries) != 0 || perm(t, victim) != 0o700 {
		t.Errorf("MkdirAll: the link's target was changed: %d entries, %04o", len(entries), perm(t, victim))
	}
	if perm(t, filepath.Join(dest, "y2")) != TraverseMode {
		t.Errorf("MkdirAll did not stay in the directory it opened")
	}
}

// A directory that appears between the look and the make (EEXIST), owned
// by another user, is not used, and nothing is changed; one of this
// process's user is used as it is.
func TestWalkRefusesADirectoryOfAnotherUserThatAppeared(t *testing.T) {
	base := t.TempDir()
	defer func(m func(int, string, uint32) error, e func() int) { mkdirat, geteuid = m, e }(mkdirat, geteuid)
	mkdirat = func(fd int, name string, m uint32) error {
		if err := unix.Mkdirat(fd, name, 0o700); err != nil {
			return err
		}
		return unix.EEXIST
	}
	real := os.Geteuid()
	geteuid = func() int { return real + 4242 }
	uid, gid := me()
	err := PrepareGateDir(filepath.Join(base, "state", "gate"), uid, gid)
	if err == nil || !strings.Contains(err.Error(), "appeared while the server was making it") {
		t.Fatalf("PrepareGateDir = %v", err)
	}
	if m := perm(t, filepath.Join(base, "state")); m != 0o700 {
		t.Errorf("the directory that appeared was changed to %04o", m)
	}
	geteuid = func() int { return real }
	mkdirat = func(fd int, name string, m uint32) error {
		if err := unix.Mkdirat(fd, name, 0o700); err != nil {
			return err
		}
		return unix.EEXIST
	}
	if err := PrepareGateDir(filepath.Join(base, "state2", "gate"), uid, gid); err != nil {
		t.Fatal(err)
	}
	if m := perm(t, filepath.Join(base, "state2")); m != 0o700 {
		t.Errorf("an existing directory was changed to %04o", m)
	}
}

// A link on the way is followed only when root or this process's user owns
// it; one of another user stops the walk before anything is made.
func TestWalkAndASymlinkedAncestor(t *testing.T) {
	base := t.TempDir()
	target := filepath.Join(base, "elsewhere")
	if err := os.Mkdir(target, 0o755); err != nil {
		t.Fatal(err)
	}
	link := filepath.Join(base, "link")
	if err := os.Symlink(target, link); err != nil {
		t.Fatal(err)
	}
	defer func(e func() int) { geteuid = e }(geteuid)
	real := os.Geteuid()
	uid, gid := me()
	geteuid = func() int { return real + 4242 }
	err := PrepareGateDir(filepath.Join(link, "state", "gate"), uid, gid)
	if err == nil || !strings.Contains(err.Error(), "symbolic link owned by uid") {
		t.Fatalf("PrepareGateDir = %v", err)
	}
	if _, err := os.Stat(filepath.Join(target, "state")); !os.IsNotExist(err) {
		t.Errorf("made something through another user's link: %v", err)
	}
	geteuid = func() int { return real }
	if err := PrepareGateDir(filepath.Join(link, "state", "gate"), uid, gid); err != nil {
		t.Fatal(err)
	}
	if m := perm(t, filepath.Join(target, "state")); m != TraverseMode {
		t.Errorf("%04o", m)
	}
}

// A directory on the way made with a mode that already lets others in
// (socket_dir, 0755) keeps it exactly, whatever the umask: under umask
// 077 os.MkdirAll would make it 0700 and the gate could not reach its
// socket directory.
func TestMkdirAllOnTheWayIgnoresTheUmask(t *testing.T) {
	old := syscall.Umask(0o077)
	defer syscall.Umask(old)
	t.Cleanup(func() { Configure() })
	base := t.TempDir()
	run := filepath.Join(base, "run", "shed", "firecracker")
	Configure(GateDirs(run, filepath.Join(base, "lib", "firecracker", "instances"))...)
	if err := MkdirAll(run, 0o755); err != nil {
		t.Fatal(err)
	}
	for _, d := range []string{filepath.Join(base, "run"), filepath.Join(base, "run", "shed"), run} {
		if m := perm(t, d); m != 0o755 {
			t.Errorf("%s: %04o, want 0755", d, m)
		}
	}
	// Off the way it is the umask's, as os.MkdirAll.
	off := filepath.Join(base, "lib", "firecracker", "instances", "a")
	if err := MkdirAll(off, 0o755); err != nil {
		t.Fatal(err)
	}
	if m := perm(t, off); m != 0o700 {
		t.Errorf("off the way: %04o, want the umask's 0700", m)
	}
	if m := perm(t, filepath.Join(base, "lib", "firecracker")); m != 0o755 {
		t.Errorf("the instance directory's parent is on the way: %04o", m)
	}
}
