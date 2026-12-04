//go:build linux

package firecracker

import (
	"os"
	"path/filepath"
	"strings"
	"syscall"
	"testing"

	"github.com/charliek/shed/internal/config"
	"github.com/charliek/shed/internal/gatepath"
	"github.com/charliek/shed/internal/vmimage"
)

// The gate's directories the supervisor prepares are the ones the server's
// directory making knows the way to (internal/gatepath).
func TestGatePathsAgreeWithGatepath(t *testing.T) {
	cfg := config.DefaultFirecrackerConfig()
	cfg.SocketDir = "/run/shed-test/firecracker"
	cfg.InstanceDir = "/srv/shed-test/firecracker/instances"
	p := gatePaths(cfg)
	want := gatepath.GateDirs(cfg.SocketDir, cfg.InstanceDir)
	if got := []string{filepath.Dir(p.Socket), filepath.Dir(p.Audit)}; got[0] != want[0] || got[1] != want[1] {
		t.Fatalf("gate dirs %v, gatepath %v", got, want)
	}
}

// A fresh server under umask 077: an open shed is created first (its
// instance directory and socket_dir made, with their missing parents), then
// the first gated shed prepares the gate's directories. Every directory on
// the gate's way must let others pass (the gate's user is another user):
// the open shed's makes went through gatepath, not os.MkdirAll (which
// would leave them 0700 and the gated create would fail its preflight).
func TestOpenThenGatedUnderARestrictiveUmask(t *testing.T) {
	old := syscall.Umask(0o077)
	defer syscall.Umask(old)
	t.Cleanup(func() { gatepath.Configure() })
	base := t.TempDir()
	if err := os.Chmod(base, 0o711); err != nil {
		t.Fatal(err)
	}
	cfg := config.DefaultFirecrackerConfig()
	cfg.SocketDir = filepath.Join(base, "run", "shed", "firecracker")
	cfg.InstanceDir = filepath.Join(base, "lib", "shed", "firecracker", "instances")
	gatepath.Configure(gatepath.GateDirs(cfg.SocketDir, cfg.InstanceDir)...)

	// The open shed.
	m := &Metadata{Name: "open-first"}
	if err := m.save(cfg.InstanceDir, false); err != nil {
		t.Fatal(err)
	}
	if err := ensureSocketDir(cfg.SocketDir); err != nil {
		t.Fatal(err)
	}
	// The first gated shed: the gate's directories.
	p := gatePaths(cfg)
	uid, gid := uint32(os.Geteuid()), uint32(os.Getegid())
	for _, d := range []string{filepath.Dir(p.Socket), filepath.Dir(p.Audit)} {
		if err := gatepath.PrepareGateDir(d, uid, gid); err != nil {
			t.Fatal(err)
		}
		for a := filepath.Dir(d); a != filepath.Dir(base); a = filepath.Dir(a) {
			fi, err := os.Stat(a)
			if err != nil {
				t.Fatal(err)
			}
			if fi.Mode().Perm()&0o001 == 0 {
				t.Errorf("%s is %04o: the gate's user cannot pass it to reach %s", a, fi.Mode().Perm(), d)
			}
		}
	}
}

// The same with the image store first: a pull (here a tag write) on a fresh
// server makes the Firecracker state directory above images/, which is on
// the way to the gate's audit directory. vmimage makes it through gatepath,
// so the umask cannot close the way.
func TestImagesFirstUnderARestrictiveUmask(t *testing.T) {
	old := syscall.Umask(0o077)
	defer syscall.Umask(old)
	t.Cleanup(func() { gatepath.Configure() })
	base := t.TempDir()
	if err := os.Chmod(base, 0o711); err != nil {
		t.Fatal(err)
	}
	cfg := config.DefaultFirecrackerConfig()
	cfg.SocketDir = filepath.Join(base, "run", "shed", "firecracker")
	cfg.InstanceDir = filepath.Join(base, "lib", "shed", "firecracker", "instances")
	gatepath.Configure(gatepath.GateDirs(cfg.SocketDir, cfg.InstanceDir)...)

	images := filepath.Join(filepath.Dir(cfg.InstanceDir), "images")
	digest := "sha256:" + strings.Repeat("ab", 32)
	if err := vmimage.SetTag(images, "first", digest); err != nil {
		t.Fatal(err)
	}
	audit := filepath.Dir(gatePaths(cfg).Audit)
	for a := filepath.Dir(audit); a != filepath.Dir(base); a = filepath.Dir(a) {
		fi, err := os.Stat(a)
		if err != nil {
			t.Fatal(err)
		}
		if fi.Mode().Perm()&0o001 == 0 {
			t.Errorf("%s is %04o after the image store was made: the gate's user cannot pass it", a, fi.Mode().Perm())
		}
	}
	// The image store itself is not on the way: made as asked, under the umask.
	fi, err := os.Stat(images)
	if err != nil {
		t.Fatal(err)
	}
	if fi.Mode().Perm() != 0o700 {
		t.Errorf("%s is %04o, want 0700 (0755 under umask 077)", images, fi.Mode().Perm())
	}
}
