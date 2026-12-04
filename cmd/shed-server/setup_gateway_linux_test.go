//go:build linux

package main

import (
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/charliek/shed/internal/config"
	"github.com/charliek/shed/internal/gatepath"
)

// shed-server setup gives others' search permission only to the
// directories the config names as the server's own (state_dir, socket_dir,
// the instance directory) that are on the gate's way, owner-only and owned
// by root or the server's user. A parent of them (here the Firecracker
// state directory, the instance directory's parent) is never touched, even
// when it is on the way and the server's user owns it: it may be an
// operator's.
func TestSetupOpensOnlyTheServersNamedDirectories(t *testing.T) {
	t.Cleanup(func() { gatepath.Configure() })
	base := t.TempDir()
	fc := config.DefaultFirecrackerConfig()
	fcState := filepath.Join(base, "state", "firecracker")
	// The gate's audit directory is beside the instance directory
	// (fcState/gate), so fcState, its parent state_dir and base are on its
	// way; only state_dir and socket_dir are named by the config.
	fc.InstanceDir = filepath.Join(fcState, "instances")
	fc.SocketDir = filepath.Join(base, "run", "fc")
	cfg := &config.ServerConfig{DefaultBackend: config.BackendFirecracker, Firecracker: fc, StateDir: filepath.Join(base, "state")}
	parentOfSocket := filepath.Join(base, "run")
	for d, m := range map[string]os.FileMode{fc.InstanceDir: 0o700, fcState: 0o700, cfg.StateDir: 0o750, fc.SocketDir: 0o700, parentOfSocket: 0o700} {
		if err := os.MkdirAll(d, 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.Chmod(d, m); err != nil {
			t.Fatal(err)
		}
	}
	dirs := ownGateWayDirs(cfg)
	if !slices.Contains(dirs, cfg.StateDir) || !slices.Contains(dirs, fc.SocketDir) {
		t.Fatalf("named directories on the way: %v", dirs)
	}
	for _, p := range []string{parentOfSocket, base, fcState} {
		if slices.Contains(dirs, p) {
			t.Fatalf("a parent of the named directories would be changed: %v", dirs)
		}
	}
	lines := openGateWay(dirs, uint32(os.Geteuid()))
	mode := func(p string) os.FileMode { fi, _ := os.Stat(p); return fi.Mode().Perm() }
	if mode(cfg.StateDir) != 0o751 || mode(fc.SocketDir) != 0o711 {
		t.Errorf("named: state %04o, socket %04o", mode(cfg.StateDir), mode(fc.SocketDir))
	}
	// The Firecracker state directory (the instance directory's parent)
	// and the parent of socket_dir are on the way, owner-only and the
	// server's user's: still left as they are (the preflight names them).
	if mode(parentOfSocket) != 0o700 || mode(fcState) != 0o700 || mode(fc.InstanceDir) != 0o700 {
		t.Errorf("unnamed: run %04o, fc state %04o, instances %04o", mode(parentOfSocket), mode(fcState), mode(fc.InstanceDir))
	}
	if len(lines) != 2 || !strings.Contains(strings.Join(lines, "\n"), fc.SocketDir+" was mode 0700; made it 0711") {
		t.Errorf("printed %q", lines)
	}
	// Another owner's directory is left as it is.
	if err := os.Chmod(fc.SocketDir, 0o700); err != nil {
		t.Fatal(err)
	}
	if got := openGateWay([]string{fc.SocketDir}, uint32(os.Geteuid())+4242); os.Geteuid() != 0 && (len(got) != 0 || mode(fc.SocketDir) != 0o700) {
		t.Errorf("another owner's directory: %q, %04o", got, mode(fc.SocketDir))
	}
	// A link in a named directory's place is not followed.
	target := filepath.Join(base, "target")
	if err := os.Mkdir(target, 0o700); err != nil {
		t.Fatal(err)
	}
	link := filepath.Join(base, "link")
	if err := os.Symlink(target, link); err != nil {
		t.Fatal(err)
	}
	if got := openGateWay([]string{link}, uint32(os.Geteuid())); len(got) != 0 || mode(target) != 0o700 {
		t.Errorf("a link: %q, target %04o", got, mode(target))
	}
}
