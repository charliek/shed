//go:build unix

package gatepath

import (
	"os"
	"path/filepath"
	"syscall"
	"testing"
)

func perm(t *testing.T, p string) os.FileMode {
	t.Helper()
	fi, err := os.Stat(p)
	if err != nil {
		t.Fatal(err)
	}
	return fi.Mode().Perm()
}

func TestGateDirs(t *testing.T) {
	got := GateDirs("/run/shed/firecracker", "/var/lib/shed/firecracker/instances")
	want := []string{"/run/shed/firecracker/gate", "/var/lib/shed/firecracker/gate"}
	if len(got) != 2 || got[0] != want[0] || got[1] != want[1] {
		t.Fatalf("GateDirs = %v, want %v", got, want)
	}
}

// With a gate configured, the owner-only directories made on the way to
// its directories are 0711 whatever the umask; a directory off the way,
// and the gate's own directory, are made as asked.
func TestMkdirAllMakesTheWayTraversable(t *testing.T) {
	old := syscall.Umask(0o077)
	defer syscall.Umask(old)
	t.Cleanup(func() { Configure() })
	base := t.TempDir()
	state := filepath.Join(base, "lib", "shed")
	Configure(GateDirs(filepath.Join(base, "run"), filepath.Join(state, "firecracker", "instances"))...)

	// The source bindings' directory (the Firecracker state directory)
	// made first, with its parents, owner-only as asked.
	fcState := filepath.Join(state, "firecracker")
	if err := MkdirAll(fcState, 0o700); err != nil {
		t.Fatal(err)
	}
	for _, d := range []string{filepath.Join(base, "lib"), state, fcState} {
		if m := perm(t, d); m != TraverseMode {
			t.Errorf("%s: %04o, want 0711", d, m)
		}
	}
	// Off the way: as asked.
	off := filepath.Join(state, "delivery")
	if err := MkdirAll(off, 0o700); err != nil {
		t.Fatal(err)
	}
	if m := perm(t, off); m != 0o700 {
		t.Errorf("%s: %04o, want 0700", off, m)
	}
	// The gate directory itself is not on the way (the supervisor gives it
	// to the gate's user).
	if OnPath(filepath.Join(fcState, "gate")) || !OnPath(fcState) || !OnPath(base+"/") {
		t.Error("OnPath")
	}
	// A mode that already lets others in is not touched.
	if Mode(state, 0o755) != 0o755 || Mode(state, 0o700) != TraverseMode || Mode(state, 0o750) != 0o751 || Mode(off, 0o700) != 0o700 {
		t.Error("Mode")
	}
}

// An existing owner-only directory on the way is never changed.
func TestMkdirAllNeverChangesAnExistingDirectory(t *testing.T) {
	t.Cleanup(func() { Configure() })
	base := t.TempDir()
	state := filepath.Join(base, "state")
	if err := os.Mkdir(state, 0o700); err != nil {
		t.Fatal(err)
	}
	Configure(GateDirs(filepath.Join(base, "run"), filepath.Join(state, "instances"))...)
	if err := MkdirAll(state, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := MkdirAll(filepath.Join(state, "x"), 0o700); err != nil {
		t.Fatal(err)
	}
	if m := perm(t, state); m != 0o700 {
		t.Errorf("an existing directory was changed to %04o", m)
	}
}

// With no gate configured (an open-only backend, or another backend) the
// directories are made exactly as before.
func TestMkdirAllWithoutAGateIsUnchanged(t *testing.T) {
	old := syscall.Umask(0o022)
	defer syscall.Umask(old)
	Configure()
	base := t.TempDir()
	d := filepath.Join(base, "a", "b")
	if err := MkdirAll(d, 0o700); err != nil {
		t.Fatal(err)
	}
	for _, p := range []string{filepath.Join(base, "a"), d} {
		if m := perm(t, p); m != 0o700 {
			t.Errorf("%s: %04o, want 0700", p, m)
		}
	}
	if OnPath(base) {
		t.Error("OnPath with no gate")
	}
}
