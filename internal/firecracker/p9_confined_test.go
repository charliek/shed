//go:build linux

package firecracker

// Unit tests of the confined 9P file (p9_confined.go) through its p9.File
// methods. They replace the tests of the removed remapping wrapper
// (p9_remap.go), keeping each behaviour those asserted that is still intended,
// and add the file's own rules: flag translation, the openat2 requirement,
// Lock on an unopened file, a rename it cannot follow, and Close. The
// protocol-level tests are p9_confine_test.go and p9_confine_ordinary_test.go.

import (
	"errors"
	"fmt"
	"io"
	"math"
	"net"
	"os"
	"path/filepath"
	"reflect"
	"strconv"
	"strings"
	"sync/atomic"
	"syscall"
	"testing"
	"time"

	"github.com/hugelgupf/p9/linux"
	"github.com/hugelgupf/p9/p9"
	"golang.org/x/sys/unix"
)

// confinedRoot opens dir as an export and attaches its root file. The root
// descriptor and the file are closed at cleanup.
func confinedRoot(t *testing.T, dir string, readOnly bool, uid, gid int) (*p9Export, *confinedFile) {
	t.Helper()
	root, err := openExportRoot(dir, exportProject)
	if err != nil {
		t.Fatalf("openExportRoot(%s): %v", dir, err)
	}
	t.Cleanup(func() { _ = root.Close() })
	exp, err := newP9Export(dir, root, readOnly, uid, gid)
	if err != nil {
		t.Fatalf("newP9Export: %v", err)
	}
	f, err := exp.Attach()
	if err != nil {
		t.Fatalf("Attach: %v", err)
	}
	t.Cleanup(func() { _ = f.Close() })
	return exp, f.(*confinedFile)
}

func walkConfined(t *testing.T, f p9.File, names ...string) *confinedFile {
	t.Helper()
	_, nf, err := f.Walk(names)
	if err != nil {
		t.Fatalf("Walk(%v): %v", names, err)
	}
	t.Cleanup(func() { _ = nf.Close() })
	return nf.(*confinedFile)
}

func writeHostFile(t *testing.T, p, content string, mode os.FileMode) {
	t.Helper()
	if err := os.MkdirAll(filepath.Dir(p), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(p, []byte(content), mode); err != nil {
		t.Fatal(err)
	}
}

func hostOwner(t *testing.T, p string) (uint32, uint32) {
	t.Helper()
	info, err := os.Lstat(p)
	if err != nil {
		t.Fatalf("Lstat %s: %v", p, err)
	}
	st := info.Sys().(*syscall.Stat_t)
	return st.Uid, st.Gid
}

// A file is the root plus a relative path: a clone keeps it, a walk extends it.
func TestConfinedWalkPathTracking(t *testing.T) {
	hostDir := p9TempDir(t)
	if err := os.MkdirAll(filepath.Join(hostDir, "a", "b"), 0o755); err != nil {
		t.Fatal(err)
	}
	_, root := confinedRoot(t, hostDir, false, 1000, 1000)

	tests := []struct {
		name  string
		walk  []string
		want  string
		nqids int
	}{
		{"root", nil, "", 0},
		{"one", []string{"a"}, "a", 1},
		{"two", []string{"a", "b"}, "a/b", 2},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			qids, f, err := root.Walk(tt.walk)
			if err != nil {
				t.Fatalf("Walk(%v): %v", tt.walk, err)
			}
			defer f.Close()
			if len(qids) != tt.nqids {
				t.Errorf("Walk(%v) returned %d qids, want %d", tt.walk, len(qids), tt.nqids)
			}
			if got := f.(*confinedFile).rel; got != tt.want {
				t.Errorf("Walk(%v) path = %q, want %q", tt.walk, got, tt.want)
			}
		})
	}
	// A name that is not one plain entry is refused before any lookup.
	for _, bad := range []struct{ name, elem string }{
		{"empty", ""},
		{"dot", "."},
		{"dot-dot", ".."},
		{"slash", "a/b"},
		{"nul", "x\x00y"},
	} {
		t.Run("invalid-name/"+bad.name, func(t *testing.T) {
			if _, _, err := root.Walk([]string{bad.elem}); !errors.Is(err, linux.EINVAL) {
				t.Errorf("Walk(%q) = %v, want EINVAL", bad.elem, err)
			}
		})
	}
}

// In remap, an owner of 0 is reported to the guest as the target user; other
// owners pass through. In passthrough nothing is changed.
func TestConfinedGetAttrRemapsRootOwner(t *testing.T) {
	hostDir := p9TempDir(t)
	st := func() *syscall.Stat_t {
		info, err := os.Stat(hostDir)
		if err != nil {
			t.Fatal(err)
		}
		return info.Sys().(*syscall.Stat_t)
	}()
	for _, tt := range []struct {
		name     string
		uid, gid int
	}{{"remap", 1000, 1000}, {"passthrough", 0, 0}} {
		t.Run(tt.name, func(t *testing.T) {
			_, root := confinedRoot(t, hostDir, false, tt.uid, tt.gid)
			_, _, attr, err := root.GetAttr(p9.AttrMaskAll)
			if err != nil {
				t.Fatalf("GetAttr: %v", err)
			}
			wantUID, wantGID := st.Uid, st.Gid
			if tt.uid != 0 && wantUID == 0 {
				wantUID = uint32(tt.uid)
			}
			if tt.gid != 0 && wantGID == 0 {
				wantGID = uint32(tt.gid)
			}
			if uint32(attr.UID) != wantUID || uint32(attr.GID) != wantGID {
				t.Errorf("GetAttr owner = %d:%d, want %d:%d", attr.UID, attr.GID, wantUID, wantGID)
			}
		})
	}
}

// UnlinkAt removes a file, and a directory only with AT_REMOVEDIR (the flag
// the Linux client sends for rmdir), relative to the pinned directory.
func TestConfinedUnlinkAt(t *testing.T) {
	hostDir := p9TempDir(t)
	writeHostFile(t, filepath.Join(hostDir, "deleteme"), "data", 0o644)
	if err := os.Mkdir(filepath.Join(hostDir, "removedir"), 0o755); err != nil {
		t.Fatal(err)
	}
	_, root := confinedRoot(t, hostDir, false, 1000, 1000)

	if err := root.UnlinkAt("deleteme", 0); err != nil {
		t.Fatalf("UnlinkAt file: %v", err)
	}
	if _, err := os.Lstat(filepath.Join(hostDir, "deleteme")); !os.IsNotExist(err) {
		t.Errorf("file still exists after UnlinkAt (%v)", err)
	}
	if err := root.UnlinkAt("removedir", 0); !errors.Is(err, linux.EISDIR) {
		t.Errorf("UnlinkAt dir without AT_REMOVEDIR = %v, want EISDIR", err)
	}
	if err := root.UnlinkAt("removedir", p9WireAtRemoveDir); err != nil {
		t.Fatalf("UnlinkAt dir with AT_REMOVEDIR: %v", err)
	}
	if _, err := os.Lstat(filepath.Join(hostDir, "removedir")); !os.IsNotExist(err) {
		t.Errorf("directory still exists after UnlinkAt (%v)", err)
	}
	if err := root.UnlinkAt("nonexistent", 0); !errors.Is(err, linux.ENOENT) {
		t.Errorf("UnlinkAt nonexistent = %v, want ENOENT", err)
	}
}

// Link and RenameAt take the other file as a file of the same export (the
// removed wrapper had to unwrap it for localfs); one from another export is
// EXDEV, never a path resolved somewhere else.
func TestConfinedLinkAndRenameStayInTheExport(t *testing.T) {
	dirA, dirB := p9TempDir(t), p9TempDir(t)
	writeHostFile(t, filepath.Join(dirA, "a"), "a", 0o644)
	if err := os.Mkdir(filepath.Join(dirA, "sub"), 0o755); err != nil {
		t.Fatal(err)
	}
	_, rootA := confinedRoot(t, dirA, false, 0, 0)
	_, rootB := confinedRoot(t, dirB, false, 0, 0)
	fa := walkConfined(t, rootA, "a")
	sub := walkConfined(t, rootA, "sub")

	if err := rootB.Link(fa, "stolen"); !errors.Is(err, linux.EXDEV) {
		t.Errorf("Link across exports = %v, want EXDEV", err)
	}
	if err := rootA.RenameAt("a", rootB, "moved"); !errors.Is(err, linux.EXDEV) {
		t.Errorf("RenameAt across exports = %v, want EXDEV", err)
	}
	if err := rootA.Link(rootA, "rootlink"); !errors.Is(err, linux.EPERM) {
		t.Errorf("Link of the root = %v, want EPERM", err)
	}

	if err := sub.Link(fa, "hard"); err != nil {
		t.Fatalf("Link in the export: %v", err)
	}
	ia, ih := inodeOf(t, filepath.Join(dirA, "a")), inodeOf(t, filepath.Join(dirA, "sub", "hard"))
	if ia != ih {
		t.Errorf("sub/hard has inode %d, want a's %d", ih, ia)
	}
	if err := rootA.RenameAt("a", sub, "renamed"); err != nil {
		t.Fatalf("RenameAt into sub: %v", err)
	}
	if _, err := os.Lstat(filepath.Join(dirA, "sub", "renamed")); err != nil {
		t.Errorf("sub/renamed missing after RenameAt: %v", err)
	}
	if entries, _ := os.ReadDir(dirB); len(entries) != 0 {
		t.Errorf("the other export was written: %v", entries)
	}
}

func inodeOf(t *testing.T, p string) uint64 {
	t.Helper()
	info, err := os.Lstat(p)
	if err != nil {
		t.Fatalf("Lstat %s: %v", p, err)
	}
	return info.Sys().(*syscall.Stat_t).Ino
}

// When the target owner is 0:0 the server is passthrough: no remap, files
// created keep the server's own owner.
func TestConfinedPassthroughWhenZero(t *testing.T) {
	hostDir := p9TempDir(t)
	srv, err := NewP9Server("127.0.0.1", "127.0.0.1", hostDir, "/workspace", false, 0, 0)
	if err != nil {
		t.Fatalf("NewP9Server: %v", err)
	}
	srv.Start()
	t.Cleanup(func() { srv.Close() })

	root := attachP9Client(t, srv)
	if _, _, _, err := root.GetAttr(p9.AttrMask{Mode: true}); err != nil {
		t.Fatalf("GetAttr: %v", err)
	}
	_, dir, err := root.Walk(nil)
	if err != nil {
		t.Fatalf("Walk(nil): %v", err)
	}
	f, _, _, err := dir.Create("made", p9.ReadWrite, 0o644, p9.NoUID, p9.NoGID)
	if err != nil {
		t.Fatalf("Create: %v", err)
	}
	f.Close()
	uid, gid := hostOwner(t, filepath.Join(hostDir, "made"))
	if int(uid) != os.Geteuid() || int(gid) != os.Getegid() {
		t.Errorf("passthrough created a file owned by %d:%d, want the server's %d:%d", uid, gid, os.Geteuid(), os.Getegid())
	}
}

// attachP9Client connects the library's client to srv and attaches its root.
func attachP9Client(t *testing.T, srv *P9Server) p9.File {
	t.Helper()
	conn, err := net.DialTimeout("tcp", srv.Addr(), 2*time.Second)
	if err != nil {
		t.Fatalf("connect: %v", err)
	}
	client, err := p9.NewClient(conn, p9.WithMessageSize(1048576))
	if err != nil {
		conn.Close()
		t.Fatalf("NewClient: %v", err)
	}
	t.Cleanup(func() { client.Close() })
	root, err := client.Attach("")
	if err != nil {
		t.Fatalf("Attach: %v", err)
	}
	t.Cleanup(func() { root.Close() })
	return root
}

// remapTarget is a target owner the test can give files to: the test's own
// ids (any process may chown to itself), or 1000:1000 when it runs as root.
func remapTarget() (int, int) {
	uid, gid := os.Getuid(), os.Getgid()
	if uid == 0 && gid == 0 {
		return 1000, 1000
	}
	return uid, gid
}

// Create, Mkdir and Symlink give the new entry (the symlink itself, never its
// target) to the remap owner.
func TestConfinedCreateMkdirSymlinkSetOwner(t *testing.T) {
	uid, gid := remapTarget()
	hostDir := p9TempDir(t)
	writeHostFile(t, filepath.Join(hostDir, "target"), "data", 0o644)
	tu, tg := hostOwner(t, filepath.Join(hostDir, "target"))
	_, root := confinedRoot(t, hostDir, false, uid, gid)

	dir := walkConfined(t, root)
	f, _, _, err := dir.Create("testfile", p9.ReadWrite, 0o644, p9.NoUID, p9.NoGID)
	if err != nil {
		t.Fatalf("Create: %v", err)
	}
	f.Close()
	if _, err := root.Mkdir("testdir", 0o755, p9.NoUID, p9.NoGID); err != nil {
		t.Fatalf("Mkdir: %v", err)
	}
	if _, err := root.Symlink("target", "link", p9.NoUID, p9.NoGID); err != nil {
		t.Fatalf("Symlink: %v", err)
	}
	for _, name := range []string{"testfile", "testdir", "link"} {
		u, g := hostOwner(t, filepath.Join(hostDir, name))
		if int(u) != uid || int(g) != gid {
			t.Errorf("%s owner = %d:%d, want %d:%d", name, u, g, uid, gid)
		}
	}
	if u, g := hostOwner(t, filepath.Join(hostDir, "target")); u != tu || g != tg {
		t.Errorf("the symlink's target owner changed to %d:%d (was %d:%d)", u, g, tu, tg)
	}
}

// otherID is an id that is not own (and not 0).
func otherID(own int) int {
	if own == 65534 {
		return 65533
	}
	return 65534
}

// A new entry the server cannot give to the remap owner is still made, and the
// failure is logged. (Only reachable when the server is not root.)
func TestConfinedCreateSucceedsWhenOwnerFails(t *testing.T) {
	if os.Geteuid() == 0 {
		t.Skip("root can give a file to any owner")
	}
	logs := captureLog(t)
	hostDir := p9TempDir(t)
	// An owner that is not the test process's own: a process that is not
	// root cannot give a file to another user, so every fchownat fails.
	uid, gid := otherID(os.Geteuid()), otherID(os.Getegid())
	_, root := confinedRoot(t, hostDir, false, uid, gid)
	failed := fmt.Sprintf("giving a new entry to %d:%d failed", uid, gid)
	// Each of Create, Mkdir and Symlink must try to give its new entry to
	// the remap owner: each succeeds and logs its own failed fchownat (one
	// more failure logged than before it ran).
	for _, op := range []struct {
		name string
		run  func(dir *confinedFile) error
	}{
		{"Create", func(dir *confinedFile) error {
			f, _, _, err := dir.Create("newfile", p9.ReadWrite, 0o644, p9.NoUID, p9.NoGID)
			if err == nil {
				f.Close()
			}
			return err
		}},
		{"Mkdir", func(dir *confinedFile) error {
			_, err := dir.Mkdir("newdir", 0o755, p9.NoUID, p9.NoGID)
			return err
		}},
		{"Symlink", func(dir *confinedFile) error {
			_, err := dir.Symlink("newfile", "newlink", p9.NoUID, p9.NoGID)
			return err
		}},
	} {
		t.Run(op.name, func(t *testing.T) {
			before := strings.Count(logs.String(), failed)
			if err := op.run(walkConfined(t, root)); err != nil {
				t.Fatalf("%s should succeed even if the owner cannot be set: %v", op.name, err)
			}
			if got := strings.Count(logs.String(), failed); got != before+1 {
				t.Errorf("after %s: %d owner failures logged, want %d (it did not try to set the owner); log:\n%s", op.name, got, before+1, logs.String())
			}
		})
	}
}

func TestConfinedSetAttrChmod(t *testing.T) {
	hostDir := p9TempDir(t)
	p := filepath.Join(hostDir, "chmod-test")
	writeHostFile(t, p, "data", 0o644)
	_, root := confinedRoot(t, hostDir, false, 1000, 1000)
	child := walkConfined(t, root, "chmod-test")
	if err := child.SetAttr(p9.SetAttrMask{Permissions: true}, p9.SetAttr{Permissions: 0o755}); err != nil {
		t.Fatalf("SetAttr Permissions: %v", err)
	}
	info, err := os.Lstat(p)
	if err != nil {
		t.Fatal(err)
	}
	if got := info.Mode().Perm(); got != 0o755 {
		t.Errorf("permissions = %o, want 0755", got)
	}
}

func TestConfinedSetAttrTimestamps(t *testing.T) {
	hostDir := p9TempDir(t)
	p := filepath.Join(hostDir, "time-test")
	writeHostFile(t, p, "data", 0o644)
	_, root := confinedRoot(t, hostDir, false, 1000, 1000)
	child := walkConfined(t, root, "time-test")

	want := time.Date(2024, 1, 1, 0, 0, 0, 0, time.UTC)
	err := child.SetAttr(
		p9.SetAttrMask{ATime: true, MTime: true, ATimeNotSystemTime: true, MTimeNotSystemTime: true},
		p9.SetAttr{ATimeSeconds: uint64(want.Unix()), MTimeSeconds: uint64(want.Unix())},
	)
	if err != nil {
		t.Fatalf("SetAttr timestamps: %v", err)
	}
	info, err := os.Lstat(p)
	if err != nil {
		t.Fatal(err)
	}
	if got := info.ModTime().Unix(); got != want.Unix() {
		t.Errorf("mtime = %d, want %d", got, want.Unix())
	}
	if got := info.Sys().(*syscall.Stat_t).Atim.Sec; got != want.Unix() {
		t.Errorf("atime = %d, want %d", got, want.Unix())
	}

	// MTime without MTimeNotSystemTime is "now"; ATime is left alone.
	before := time.Now().Add(-time.Second)
	if err := child.SetAttr(p9.SetAttrMask{MTime: true}, p9.SetAttr{}); err != nil {
		t.Fatalf("SetAttr mtime now: %v", err)
	}
	info, _ = os.Lstat(p)
	if info.ModTime().Before(before) {
		t.Errorf("mtime = %v after an mtime-now setattr, want about now", info.ModTime())
	}
	if got := info.Sys().(*syscall.Stat_t).Atim.Sec; got != want.Unix() {
		t.Errorf("atime = %d after an mtime-only setattr, want it unchanged at %d", got, want.Unix())
	}
}

// Mode and times on a symlink's own file are skipped (no error) and never
// reach its target; size is EINVAL.
func TestConfinedSetAttrSkipsSymlinks(t *testing.T) {
	hostDir := p9TempDir(t)
	target := filepath.Join(hostDir, "target")
	writeHostFile(t, target, "data", 0o644)
	if err := os.Symlink("target", filepath.Join(hostDir, "link")); err != nil {
		t.Fatal(err)
	}
	before, _ := os.Lstat(target)
	_, root := confinedRoot(t, hostDir, false, 1000, 1000)
	link := walkConfined(t, root, "link")

	if err := link.SetAttr(p9.SetAttrMask{Permissions: true}, p9.SetAttr{Permissions: 0o777}); err != nil {
		t.Errorf("SetAttr Permissions on symlink: %v", err)
	}
	if err := link.SetAttr(p9.SetAttrMask{MTime: true, MTimeNotSystemTime: true},
		p9.SetAttr{MTimeSeconds: uint64(time.Date(2020, 1, 1, 0, 0, 0, 0, time.UTC).Unix())}); err != nil {
		t.Errorf("SetAttr timestamps on symlink: %v", err)
	}
	if err := link.SetAttr(p9.SetAttrMask{Size: true}, p9.SetAttr{Size: 0}); !errors.Is(err, linux.EINVAL) {
		t.Errorf("SetAttr Size on symlink = %v, want EINVAL", err)
	}
	after, _ := os.Lstat(target)
	if after.Mode() != before.Mode() || !after.ModTime().Equal(before.ModTime()) || after.Size() != before.Size() {
		t.Errorf("the symlink's target changed: mode %v -> %v, mtime %v -> %v, size %d -> %d",
			before.Mode(), after.Mode(), before.ModTime(), after.ModTime(), before.Size(), after.Size())
	}
}

// Ownership changes act on the object itself (a symlink's own owner).
func TestConfinedSetAttrChown(t *testing.T) {
	uid, gid := remapTarget()
	hostDir := p9TempDir(t)
	p := filepath.Join(hostDir, "setattr-test")
	writeHostFile(t, p, "data", 0o644)
	_, root := confinedRoot(t, hostDir, false, 1000, 1000)
	child := walkConfined(t, root, "setattr-test")
	if err := child.SetAttr(p9.SetAttrMask{UID: true, GID: true}, p9.SetAttr{UID: p9.UID(uid), GID: p9.GID(gid)}); err != nil {
		t.Fatalf("SetAttr: %v", err)
	}
	if u, g := hostOwner(t, p); int(u) != uid || int(g) != gid {
		t.Errorf("owner = %d:%d, want %d:%d", u, g, uid, gid)
	}
}

// The full path through NewP9Server in remap: a file created over 9P is given
// to the target owner, written, and read back.
func TestP9Server_RemappingIntegration(t *testing.T) {
	targetUID, targetGID := remapTarget()
	hostDir := p9TempDir(t)
	srv, err := NewP9Server("127.0.0.1", "127.0.0.1", hostDir, "/workspace", false, targetUID, targetGID)
	if err != nil {
		t.Fatalf("NewP9Server: %v", err)
	}
	srv.Start()
	t.Cleanup(func() { srv.Close() })
	root := attachP9Client(t, srv)

	_, dir, err := root.Walk(nil)
	if err != nil {
		t.Fatalf("Walk(nil): %v", err)
	}
	f, _, _, err := dir.Create("integration-test", p9.ReadWrite, 0o644, p9.NoUID, p9.NoGID)
	if err != nil {
		t.Fatalf("Create: %v", err)
	}
	content := []byte("hello remapping")
	if _, err := f.WriteAt(content, 0); err != nil {
		t.Fatalf("WriteAt: %v", err)
	}
	f.Close()

	if u, g := hostOwner(t, filepath.Join(hostDir, "integration-test")); int(u) != targetUID || int(g) != targetGID {
		t.Errorf("file owner = %d:%d, want %d:%d", u, g, targetUID, targetGID)
	}
	_, rf, err := root.Walk([]string{"integration-test"})
	if err != nil {
		t.Fatalf("Walk: %v", err)
	}
	defer rf.Close()
	if _, _, err := rf.Open(p9.ReadOnly); err != nil {
		t.Fatalf("Open: %v", err)
	}
	buf := make([]byte, 1024)
	n, err := rf.ReadAt(buf, 0)
	if err != nil && err != io.EOF {
		t.Fatalf("ReadAt: %v", err)
	}
	if string(buf[:n]) != string(content) {
		t.Errorf("ReadAt = %q, want %q", buf[:n], content)
	}
}

// Open flags arrive as 9P2000.L wire values (the x86 numbers) and are
// translated to the host's one by one: the access mode and five kept flags;
// everything else is dropped.
func TestP9HostOpenFlags(t *testing.T) {
	tests := []struct {
		name string
		wire uint32
		want int
		err  error
	}{
		{"rdonly", 0, unix.O_RDONLY, nil},
		{"wronly", 1, unix.O_WRONLY, nil},
		{"rdwr", 2, unix.O_RDWR, nil},
		{"access mode 3", 3, 0, linux.EINVAL},
		{"trunc", 1 | 0o1000, unix.O_WRONLY | unix.O_TRUNC, nil},
		{"append", 1 | 0o2000, unix.O_WRONLY | unix.O_APPEND, nil},
		{"nonblock", 0o4000, unix.O_NONBLOCK, nil},
		{"dsync", 1 | 0o10000, unix.O_WRONLY | unix.O_DSYNC, nil},
		{"sync (sent with dsync)", 1 | 0o10000 | 0o4000000, unix.O_WRONLY | unix.O_SYNC | unix.O_DSYNC, nil},
		// Dropped: creat, excl, noctty, fasync, direct, largefile,
		// directory, nofollow, noatime, cloexec, and bits no flag uses.
		{"creat excl dropped", 1 | 0o100 | 0o200, unix.O_WRONLY, nil},
		{"noctty fasync direct dropped", 0o400 | 0o20000 | 0o40000, unix.O_RDONLY, nil},
		{"largefile directory nofollow dropped", 0o100000 | 0o200000 | 0o400000, unix.O_RDONLY, nil},
		{"noatime cloexec dropped", 0o1000000 | 0o2000000, unix.O_RDONLY, nil},
		{"o_path and tmpfile bits dropped", 0o10000000 | 0o20000000 | 0o40000000, unix.O_RDONLY, nil},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got, err := p9HostOpenFlags(p9.OpenFlags(tt.wire))
			if !errors.Is(err, tt.err) || (err == nil && got != tt.want) {
				t.Errorf("p9HostOpenFlags(%#o) = %#o, %v; want %#o, %v", tt.wire, got, err, tt.want, tt.err)
			}
		})
	}
}

func TestP9OpenWrites(t *testing.T) {
	tests := []struct {
		name string
		wire uint32
		want bool
	}{
		{"rdonly", 0, false},
		{"rdonly-nonblock", 0o4000, false},
		{"wronly", 1, true},
		{"rdwr", 2, true},
		{"accmode-3", 3, true},
		{"rdonly-trunc", 0o1000, true},
		{"rdonly-append", 0o2000, true},
		{"rdonly-creat", 0o100, true},
		{"rdonly-directory", 0o200000, false},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if got := p9OpenWrites(p9.OpenFlags(tt.wire)); got != tt.want {
				t.Errorf("p9OpenWrites(%#o) = %v, want %v", tt.wire, got, tt.want)
			}
		})
	}
}

// Without openat2 (an older kernel, or a seccomp filter answering EPERM) no
// export is served: NewP9Server fails with a message saying why, and nothing
// is written to the directory.
func TestNewP9ServerFailsClosedWithoutOpenat2(t *testing.T) {
	for _, errno := range []error{unix.ENOSYS, unix.EPERM} {
		t.Run(errno.Error(), func(t *testing.T) {
			prev := p9Openat2Probe
			p9Openat2Probe = func() error { return errno }
			t.Cleanup(func() { p9Openat2Probe = prev })

			hostDir := p9TempDir(t)
			srv, err := NewP9Server("127.0.0.1", "127.0.0.1", hostDir, "/mnt/x", false, 1000, 1000)
			if err == nil {
				_ = srv.Close()
				t.Fatal("NewP9Server served a directory without openat2")
			}
			for _, want := range []string{hostDir, "openat2", "Linux 5.6", "not served"} {
				if !strings.Contains(err.Error(), want) {
					t.Errorf("error %q does not mention %q", err, want)
				}
			}
			if entries, _ := os.ReadDir(hostDir); len(entries) != 0 {
				t.Errorf("the refused server wrote into the directory: %v", entries)
			}
		})
	}
	// And the probe on this machine (the gate needs openat2).
	if err := probeOpenat2(); err != nil {
		t.Errorf("probeOpenat2 on this host: %v", err)
	}
}

// Lock acts on the open descriptor only: on an unopened file it is EBADF
// (the library would otherwise have nothing to lock); an unknown type EINVAL.
func TestConfinedLockNeedsAnOpenFile(t *testing.T) {
	hostDir := p9TempDir(t)
	writeHostFile(t, filepath.Join(hostDir, "f"), "x", 0o644)
	_, root := confinedRoot(t, hostDir, false, 0, 0)
	f := walkConfined(t, root, "f")
	if _, err := f.Lock(1, p9.WriteLock, 0, 0, 0, ""); !errors.Is(err, linux.EBADF) {
		t.Errorf("Lock on an unopened file = %v, want EBADF", err)
	}
	if _, _, err := f.Open(p9.ReadOnly); err != nil {
		t.Fatalf("Open: %v", err)
	}
	if st, err := f.Lock(1, p9.ReadLock, 0, 0, 0, ""); err != nil || st != p9.LockStatusOK {
		t.Errorf("Lock read = %v, %v; want OK", st, err)
	}
	if _, err := f.Lock(1, p9.LockType(9), 0, 0, 0, ""); !errors.Is(err, linux.EINVAL) {
		t.Errorf("Lock with an unknown type = %v, want EINVAL", err)
	}
}

// Renamed follows a rename into a directory of the same export; into anything
// else, or with a name that is not one plain entry, the file cannot know where
// it is and every later operation is ESTALE.
func TestConfinedRenamedFollowsOrGoesStale(t *testing.T) {
	hostDir, otherDir := p9TempDir(t), p9TempDir(t)
	writeHostFile(t, filepath.Join(hostDir, "sub", "f"), "moved", 0o644)
	exp, root := confinedRoot(t, hostDir, false, 0, 0)
	_, otherRoot := confinedRoot(t, otherDir, false, 0, 0)
	sub := walkConfined(t, root, "sub")

	f := &confinedFile{exp: exp, rel: "f-old-name"}
	f.Renamed(sub, "f")
	if f.rel != "sub/f" {
		t.Errorf("after Renamed into sub, path = %q, want sub/f", f.rel)
	}
	if _, _, _, err := f.GetAttr(p9.AttrMaskAll); err != nil {
		t.Errorf("GetAttr after a followed rename: %v", err)
	}

	for _, tt := range []struct {
		name string
		dir  p9.File
		to   string
	}{
		{"another export", otherRoot, "f"},
		{"not a confined file", nil, "f"},
		{"a name with a slash", sub, "../f"},
		{"dot-dot", sub, ".."},
	} {
		t.Run(tt.name, func(t *testing.T) {
			g := walkConfined(t, root, "sub", "f")
			g.Renamed(tt.dir, tt.to)
			if _, _, err := g.Walk(nil); !errors.Is(err, linux.ESTALE) {
				t.Errorf("Walk after Renamed(%s) = %v, want ESTALE", tt.name, err)
			}
			if _, _, _, err := g.GetAttr(p9.AttrMaskAll); !errors.Is(err, linux.ESTALE) {
				t.Errorf("GetAttr after Renamed(%s) = %v, want ESTALE", tt.name, err)
			}
			if _, _, err := g.Open(p9.ReadOnly); !errors.Is(err, linux.ESTALE) {
				t.Errorf("Open after Renamed(%s) = %v, want ESTALE", tt.name, err)
			}
			// A later rename into a good place does not revive it.
			g.Renamed(sub, "f")
			if _, _, _, err := g.GetAttr(p9.AttrMaskAll); !errors.Is(err, linux.ESTALE) {
				t.Errorf("GetAttr after a stale file's second Renamed = %v, want ESTALE", err)
			}
		})
	}
}

// Close releases only the open descriptor. Path operations go on; the open
// descriptor is gone (EBADF, never a reused number). Close is idempotent.
func TestConfinedCloseReleasesOnlyTheOpenFile(t *testing.T) {
	hostDir := p9TempDir(t)
	writeHostFile(t, filepath.Join(hostDir, "f"), "content", 0o644)
	_, root := confinedRoot(t, hostDir, false, 0, 0)

	f := walkConfined(t, root, "f")
	if err := f.Close(); err != nil {
		t.Fatalf("Close of an unopened file: %v", err)
	}
	if _, _, _, err := f.GetAttr(p9.AttrMaskAll); err != nil {
		t.Errorf("GetAttr after Close of an unopened file: %v", err)
	}
	if _, _, err := f.Open(p9.ReadOnly); err != nil {
		t.Fatalf("Open after Close: %v", err)
	}
	buf := make([]byte, 16)
	if n, err := f.ReadAt(buf, 0); string(buf[:n]) != "content" {
		t.Errorf("ReadAt = %q, %v", buf[:n], err)
	}
	if err := f.Close(); err != nil {
		t.Fatalf("Close of an open file: %v", err)
	}
	if err := f.Close(); err != nil {
		t.Errorf("second Close: %v", err)
	}
	if _, err := f.ReadAt(buf, 0); !errors.Is(err, linux.EBADF) {
		t.Errorf("ReadAt after Close = %v, want EBADF", err)
	}
	if _, err := f.Lock(1, p9.WriteLock, 0, 0, 0, ""); !errors.Is(err, linux.EBADF) {
		t.Errorf("Lock after Close = %v, want EBADF", err)
	}
	if _, err := f.Readdir(0, 4096); !errors.Is(err, linux.EBADF) {
		t.Errorf("Readdir after Close = %v, want EBADF", err)
	}
	if _, _, _, err := f.GetAttr(p9.AttrMaskAll); err != nil {
		t.Errorf("GetAttr after Close of an open file: %v", err)
	}
}

// Once the server has closed the root, every operation is EBADF: nothing
// resolves against a descriptor number that may since name something else.
func TestConfinedRootClosedIsEBADF(t *testing.T) {
	hostDir := p9TempDir(t)
	writeHostFile(t, filepath.Join(hostDir, "f"), "x", 0o644)
	root, err := openExportRoot(hostDir, exportProject)
	if err != nil {
		t.Fatal(err)
	}
	exp, err := newP9Export(hostDir, root, false, 0, 0)
	if err != nil {
		t.Fatal(err)
	}
	af, _ := exp.Attach()
	f := af.(*confinedFile)
	_ = root.Close()
	if _, _, err := f.Walk([]string{"f"}); !errors.Is(err, linux.EBADF) {
		t.Errorf("Walk after the root closed = %v, want EBADF", err)
	}
	if _, _, _, err := f.GetAttr(p9.AttrMaskAll); !errors.Is(err, linux.EBADF) {
		t.Errorf("GetAttr after the root closed = %v, want EBADF", err)
	}
	if _, err := f.Mkdir("d", 0o755, p9.NoUID, p9.NoGID); !errors.Is(err, linux.EBADF) {
		t.Errorf("Mkdir after the root closed = %v, want EBADF", err)
	}
}

// The owner new files are given comes from the opened root: its owner, or the
// shed user when the directory is root's.
func TestP9RootOwner(t *testing.T) {
	hostDir := p9TempDir(t)
	root, err := openExportRoot(hostDir, exportProject)
	if err != nil {
		t.Fatal(err)
	}
	defer root.Close()
	u, g := hostOwner(t, hostDir)
	wantU, wantG := int(u), int(g)
	if u == 0 {
		wantU, wantG = 1000, 1000
	}
	if gotU, gotG := p9RootOwner(root); gotU != wantU || gotG != wantG {
		t.Errorf("p9RootOwner = %d:%d, want %d:%d", gotU, gotG, wantU, wantG)
	}
	// After the directory is renamed away, the owner is still the opened
	// root's, not whatever the path names now.
	if err := os.Rename(hostDir, hostDir+".moved"); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.Rename(hostDir+".moved", hostDir) })
	if gotU, gotG := p9RootOwner(root); gotU != wantU || gotG != wantG {
		t.Errorf("p9RootOwner after a rename = %d:%d, want %d:%d", gotU, gotG, wantU, wantG)
	}
}

// A guest reads and writes no extended attributes on a host directory: every
// xattr call is refused (EOPNOTSUPP; EROFS first for a change on a read-only
// export) on a regular file, a directory, a symlink and a FIFO, open or not,
// and the host's attributes are left as they were.
func TestConfinedXattrsRefused(t *testing.T) {
	for _, ro := range []bool{false, true} {
		t.Run(fmt.Sprintf("readOnly=%v", ro), func(t *testing.T) {
			hostDir := p9TempDir(t)
			p := filepath.Join(hostDir, "f")
			writeHostFile(t, p, "x", 0o644)
			setUserXattr(t, p, "user.a", "va")
			if err := os.Mkdir(filepath.Join(hostDir, "d"), 0o755); err != nil {
				t.Fatal(err)
			}
			if err := os.Symlink("f", filepath.Join(hostDir, "l")); err != nil {
				t.Fatal(err)
			}
			if err := unix.Mkfifo(filepath.Join(hostDir, "q"), 0o644); err != nil {
				t.Fatal(err)
			}
			before := recordXattrs(t, p)
			rootBefore := recordXattrs(t, hostDir) // a host label (security.selinux) may be there already
			_, root := confinedRoot(t, hostDir, ro, 0, 0)
			wantChange := linux.EOPNOTSUPP
			if ro {
				wantChange = linux.EROFS
			}
			check := func(label string, f *confinedFile) {
				t.Helper()
				if v, err := f.GetXattr("user.a"); !errors.Is(err, linux.EOPNOTSUPP) || v != nil {
					t.Errorf("%s: GetXattr = %q, %v; want nil, EOPNOTSUPP", label, v, err)
				}
				if v, err := f.ListXattrs(); !errors.Is(err, linux.EOPNOTSUPP) || v != nil {
					t.Errorf("%s: ListXattrs = %q, %v; want nil, EOPNOTSUPP", label, v, err)
				}
				if err := f.SetXattr("user.new", []byte("v"), 0); !errors.Is(err, wantChange) {
					t.Errorf("%s: SetXattr = %v, want %v", label, err, wantChange)
				}
				if err := f.RemoveXattr("user.a"); !errors.Is(err, wantChange) {
					t.Errorf("%s: RemoveXattr = %v, want %v", label, err, wantChange)
				}
			}
			check("root", root)
			for _, name := range []string{"f", "d", "l", "q"} {
				check(name, walkConfined(t, root, name))
			}
			f := walkConfined(t, root, "f")
			if _, _, err := f.Open(p9.ReadOnly); err != nil {
				t.Fatalf("Open: %v", err)
			}
			check("open f", f)
			buf := make([]byte, 4)
			if n, err := f.ReadAt(buf, 0); string(buf[:n]) != "x" {
				t.Errorf("ReadAt after the refused xattr calls = %q, %v", buf[:n], err)
			}
			_ = f.Close()
			if after := recordXattrs(t, p); !reflect.DeepEqual(after, before) {
				t.Errorf("host xattrs of f changed: %v -> %v", before, after)
			}
			if after := recordXattrs(t, hostDir); !reflect.DeepEqual(after, rootBefore) {
				t.Errorf("host xattrs of the export's root changed: %v -> %v", rootBefore, after)
			}
		})
	}
}

// WalkGetAttr walks and reports attributes from one resolution per name, and
// answers what Walk then GetAttr would; a symlink in the middle is refused.
func TestConfinedWalkGetAttr(t *testing.T) {
	uid, gid := remapTarget()
	hostDir := p9TempDir(t)
	writeHostFile(t, filepath.Join(hostDir, "d", "f"), "content", 0o640)
	if err := os.Symlink("f", filepath.Join(hostDir, "d", "ln")); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink("d", filepath.Join(hostDir, "dl")); err != nil {
		t.Fatal(err)
	}
	for _, mode := range []struct {
		name     string
		uid, gid int
	}{{"passthrough", 0, 0}, {"remap", uid, gid}} {
		_, root := confinedRoot(t, hostDir, false, mode.uid, mode.gid)
		for _, names := range [][]string{nil, {"d"}, {"d", "f"}, {"d", "ln"}} {
			t.Run(fmt.Sprintf("%s/%v", mode.name, names), func(t *testing.T) {
				qids, nf, valid, attr, err := root.WalkGetAttr(names)
				if err != nil {
					t.Fatalf("WalkGetAttr(%v): %v", names, err)
				}
				defer nf.Close()
				wqids, wf, err := root.Walk(names)
				if err != nil {
					t.Fatalf("Walk(%v): %v", names, err)
				}
				defer wf.Close()
				wqid, wvalid, wattr, err := wf.GetAttr(p9.AttrMaskAll)
				if err != nil {
					t.Fatalf("GetAttr: %v", err)
				}
				// A stat has no birth time, generation or data version:
				// neither call may say those are valid (zero values would
				// read as a 1970 birth time in the guest).
				wantValid := p9.AttrMaskAll
				wantValid.BTime, wantValid.Gen, wantValid.DataVersion = false, false, false
				if wvalid != wantValid {
					t.Errorf("GetAttr valid %+v, want %+v", wvalid, wantValid)
				}
				if fmt.Sprint(qids) != fmt.Sprint(wqids) {
					t.Errorf("WalkGetAttr qids %v, Walk qids %v", qids, wqids)
				}
				if len(qids) > 0 && qids[len(qids)-1] != wqid {
					t.Errorf("WalkGetAttr last qid %v, GetAttr qid %v", qids[len(qids)-1], wqid)
				}
				if attr != wattr {
					t.Errorf("WalkGetAttr attr %+v, GetAttr attr %+v", attr, wattr)
				}
				if valid != wantValid {
					t.Errorf("WalkGetAttr valid %+v, want %+v", valid, wantValid)
				}
				if got, want := nf.(*confinedFile).rel, strings.Join(names, "/"); got != want {
					t.Errorf("WalkGetAttr file path %q, want %q", got, want)
				}
			})
		}
		t.Run(mode.name+"/symlinked-intermediate", func(t *testing.T) {
			if _, _, _, _, err := root.WalkGetAttr([]string{"dl", "f"}); !errors.Is(err, linux.ELOOP) {
				t.Errorf("WalkGetAttr through a symlinked directory = %v, want ELOOP", err)
			}
		})
	}
	// The owner remap is the same as GetAttr's: owner and group 0 are the
	// target's.
	exp := &p9Export{remap: true, uid: 1234, gid: 5678}
	if a := exp.statToAttr(&unix.Stat_t{Uid: 0, Gid: 0}); a.UID != 1234 || a.GID != 5678 {
		t.Errorf("statToAttr remap of 0:0 = %d:%d, want 1234:5678", a.UID, a.GID)
	}
	if a := exp.statToAttr(&unix.Stat_t{Uid: 7, Gid: 8}); a.UID != 7 || a.GID != 8 {
		t.Errorf("statToAttr remap of 7:8 = %d:%d, want 7:8", a.UID, a.GID)
	}
}

// A directory made inside a set-group-ID directory keeps the set-group-ID bit
// the kernel gave it (as mkdir does on the host), with exactly the requested
// permissions besides; a file made there has exactly the requested mode (the
// bit is not inherited by files).
func TestConfinedMkdirKeepsInheritedSetgid(t *testing.T) {
	uid, gid := remapTarget()
	for _, mode := range []struct {
		name     string
		uid, gid int
	}{{"passthrough", 0, 0}, {"remap", uid, gid}} {
		t.Run(mode.name, func(t *testing.T) {
			hostDir := p9TempDir(t)
			if err := unix.Chmod(hostDir, 0o2775); err != nil {
				t.Fatal(err)
			}
			if info, err := os.Stat(hostDir); err != nil || info.Mode()&os.ModeSetgid == 0 {
				// chmod quietly drops the bit when the caller is not in the
				// directory's group.
				t.Skipf("cannot make a set-group-ID directory here (%v)", err)
			}
			_, root := confinedRoot(t, hostDir, false, mode.uid, mode.gid)
			for _, tt := range []struct {
				name string
				perm p9.FileMode
			}{{"sub-0775", 0o775}, {"sub-0700", 0o700}, {"sub-0755", 0o755}} {
				if _, err := root.Mkdir(tt.name, tt.perm, p9.NoUID, p9.NoGID); err != nil {
					t.Fatalf("Mkdir %s: %v", tt.name, err)
				}
				var st unix.Stat_t
				if err := unix.Lstat(filepath.Join(hostDir, tt.name), &st); err != nil {
					t.Fatal(err)
				}
				if got, want := st.Mode&0o7777, uint32(tt.perm)|unix.S_ISGID; got != want {
					t.Errorf("Mkdir %s: host mode %#o, want %#o", tt.name, got, want)
				}
			}
			dir := walkConfined(t, root)
			f, _, _, err := dir.Create("file", p9.ReadWrite, 0o664, p9.NoUID, p9.NoGID)
			if err != nil {
				t.Fatalf("Create: %v", err)
			}
			f.Close()
			var st unix.Stat_t
			if err := unix.Lstat(filepath.Join(hostDir, "file"), &st); err != nil {
				t.Fatal(err)
			}
			if got := st.Mode & 0o7777; got != 0o664 {
				t.Errorf("Create: host mode %#o, want 0664", got)
			}
		})
	}
}

// A size asked of anything but a regular file makes the whole SetAttr EINVAL
// before any change: no owner change goes through first. Permissions are only
// the permission bits: a set-user-ID bit is not applied.
func TestConfinedSetAttrRefusesBeforeChanging(t *testing.T) {
	hostDir := p9TempDir(t)
	d := filepath.Join(hostDir, "d")
	if err := os.Mkdir(d, 0o755); err != nil {
		t.Fatal(err)
	}
	p := filepath.Join(hostDir, "f")
	writeHostFile(t, p, "x", 0o644)
	_, root := confinedRoot(t, hostDir, false, 0, 0)

	before := recordPath(t, d)
	df := walkConfined(t, root, "d")
	err := df.SetAttr(p9.SetAttrMask{UID: true, GID: true, Size: true, Permissions: true},
		p9.SetAttr{UID: p9.UID(os.Getuid()), GID: p9.GID(os.Getgid()), Size: 0, Permissions: 0o700})
	if !errors.Is(err, linux.EINVAL) {
		t.Errorf("SetAttr owner+size+mode on a directory = %v, want EINVAL", err)
	}
	// An owner change to the same owner still moves ctime: it is in the
	// comparison.
	if ch := before.changes(recordPath(t, d)); len(ch) > 0 {
		t.Errorf("the refused SetAttr changed the directory: %s", strings.Join(ch, ", "))
	}

	ff := walkConfined(t, root, "f")
	if err := ff.SetAttr(p9.SetAttrMask{Permissions: true}, p9.SetAttr{Permissions: p9.FileMode(unix.S_ISUID | 0o755)}); err != nil {
		t.Fatalf("SetAttr Permissions: %v", err)
	}
	var st unix.Stat_t
	if err := unix.Lstat(p, &st); err != nil {
		t.Fatal(err)
	}
	if got := st.Mode & 0o7777; got != 0o755 {
		t.Errorf("SetAttr with a set-user-ID bit: host mode %#o, want 0755", got)
	}
}

// WriteAt's own guard: on a read-only export it is EROFS whatever the open
// mode (the library refuses a Twrite on a read-only fid first, with EPERM; this
// is the server's check behind it). On a writable export, a file opened
// read-only cannot be written through (EBADF from the descriptor).
func TestConfinedWriteAtReadOnly(t *testing.T) {
	hostDir := p9TempDir(t)
	p := filepath.Join(hostDir, "f")
	writeHostFile(t, p, "content", 0o644)
	for _, tt := range []struct {
		name     string
		readOnly bool
		want     error
	}{{"read-only-export", true, linux.EROFS}, {"read-only-open", false, linux.EBADF}} {
		t.Run(tt.name, func(t *testing.T) {
			_, root := confinedRoot(t, hostDir, tt.readOnly, 0, 0)
			f := walkConfined(t, root, "f")
			if _, _, err := f.Open(p9.ReadOnly); err != nil {
				t.Fatalf("Open: %v", err)
			}
			if n, err := f.WriteAt([]byte("WRITTEN"), 0); !errors.Is(err, tt.want) || n != 0 {
				t.Errorf("WriteAt = %d, %v; want 0, %v", n, err, tt.want)
			}
			if got := hostContent(t, p); got != "content" {
				t.Errorf("host content %q, want content", got)
			}
		})
	}
}

// p9FIFOGrace is how long a worker stuck on a FIFO is given to return once
// the FIFO's other end has been opened for it.
const p9FIFOGrace = 2 * time.Second

// releaseFIFO is the recovery after what did not return in time: it opens
// the FIFO at path read-write (which never blocks and satisfies both ends),
// so a worker blocked opening it returns, and waits for done a bounded time.
// A worker still stuck is blocked somewhere else: the test fails naming
// what, rather than waiting for ever. The caller fails the test either way.
func releaseFIFO[T any](t *testing.T, path, what string, done <-chan T) {
	t.Helper()
	fd, err := unix.Open(path, unix.O_RDWR|unix.O_NONBLOCK|unix.O_CLOEXEC, 0)
	if err != nil {
		t.Fatalf("%s did not return within 5s, and opening the FIFO to release it failed: %v", what, err)
	}
	defer unix.Close(fd)
	select {
	case <-done:
	case <-time.After(p9FIFOGrace):
		t.Fatalf("%s did not return within 5s, nor within %v of the FIFO being opened: it is stuck elsewhere", what, p9FIFOGrace)
	}
}

// Metadata calls on a FIFO act on the pinned inode and never open it (an open
// would block until a writer came): each returns promptly. Each call has a
// deadline, so a regression fails instead of hanging the run.
func TestConfinedFIFOMetadataNeverOpens(t *testing.T) {
	uid, gid := remapTarget()
	hostDir := p9TempDir(t)
	fifo := filepath.Join(hostDir, "fifo")
	if err := unix.Mkfifo(fifo, 0o644); err != nil {
		t.Fatal(err)
	}
	_, root := confinedRoot(t, hostDir, false, uid, gid)
	f := walkConfined(t, root, "fifo")

	within := func(what string, fn func()) {
		t.Helper()
		done := make(chan struct{})
		go func() { defer close(done); fn() }()
		select {
		case <-done:
		case <-time.After(5 * time.Second):
			releaseFIFO(t, fifo, what, done)
			t.Fatalf("%s on a FIFO did not return within 5s: it opened the FIFO", what)
		}
	}

	within("GetAttr", func() {
		if _, _, a, err := f.GetAttr(p9.AttrMaskAll); err != nil || a.Mode.FileType() != p9.ModeNamedPipe {
			t.Errorf("GetAttr = %v, %v; want a named pipe", a.Mode, err)
		}
	})
	within("WalkGetAttr", func() {
		if _, nf, _, a, err := root.WalkGetAttr([]string{"fifo"}); err != nil || a.Mode.FileType() != p9.ModeNamedPipe {
			t.Errorf("WalkGetAttr = %v, %v; want a named pipe", a.Mode, err)
		} else {
			nf.Close()
		}
	})
	within("SetAttr mode", func() {
		if err := f.SetAttr(p9.SetAttrMask{Permissions: true}, p9.SetAttr{Permissions: 0o600}); err != nil {
			t.Errorf("SetAttr mode: %v", err)
		}
	})
	within("SetAttr times", func() {
		if err := f.SetAttr(p9.SetAttrMask{ATime: true, MTime: true, ATimeNotSystemTime: true, MTimeNotSystemTime: true},
			p9.SetAttr{ATimeSeconds: 1_000_000, MTimeSeconds: 2_000_000}); err != nil {
			t.Errorf("SetAttr times: %v", err)
		}
	})
	within("SetAttr owner", func() {
		if err := f.SetAttr(p9.SetAttrMask{UID: true, GID: true}, p9.SetAttr{UID: p9.UID(os.Getuid()), GID: p9.GID(os.Getgid())}); err != nil {
			t.Errorf("SetAttr owner: %v", err)
		}
	})
	within("SetAttr size", func() {
		if err := f.SetAttr(p9.SetAttrMask{Size: true}, p9.SetAttr{Size: 0}); !errors.Is(err, linux.EINVAL) {
			t.Errorf("SetAttr size = %v, want EINVAL", err)
		}
	})
	within("GetXattr", func() {
		if _, err := f.GetXattr("user.x"); !errors.Is(err, linux.EOPNOTSUPP) {
			t.Errorf("GetXattr = %v, want EOPNOTSUPP", err)
		}
	})
	within("ListXattrs", func() {
		if names, err := f.ListXattrs(); !errors.Is(err, linux.EOPNOTSUPP) {
			t.Errorf("ListXattrs = %v, %v; want EOPNOTSUPP", names, err)
		}
	})
	within("SetXattr", func() {
		if err := f.SetXattr("user.x", []byte("v"), 0); !errors.Is(err, linux.EOPNOTSUPP) {
			t.Errorf("SetXattr = %v, want EOPNOTSUPP", err)
		}
	})
	within("RemoveXattr", func() {
		if err := f.RemoveXattr("user.x"); !errors.Is(err, linux.EOPNOTSUPP) {
			t.Errorf("RemoveXattr = %v, want EOPNOTSUPP", err)
		}
	})
	var st unix.Stat_t
	if err := unix.Lstat(fifo, &st); err != nil {
		t.Fatal(err)
	}
	if st.Mode&unix.S_IFMT != unix.S_IFIFO || st.Mode&0o7777 != 0o600 || st.Mtim.Sec != 2_000_000 || st.Atim.Sec != 1_000_000 {
		t.Errorf("FIFO after SetAttr: mode %#o atime %d mtime %d; want a 0600 FIFO, atime 1000000, mtime 2000000",
			st.Mode, st.Atim.Sec, st.Mtim.Sec)
	}
}

// Open itself opens only regular files and directories: a FIFO (with no
// writer: a host open would block, so each call has a deadline), a socket
// and a character device are EPERM, a symlink ELOOP, in every mode, also
// when the path changed type after the walk (the library's own type check
// used the walk's answer); a regular file and a directory still open.
func TestConfinedOpenRefusesSpecialFiles(t *testing.T) {
	uid, gid := remapTarget()
	hostDir := p9TempDir(t)
	fifo := filepath.Join(hostDir, "fifo")
	if err := unix.Mkfifo(fifo, 0o666); err != nil {
		t.Fatal(err)
	}
	if err := unix.Mknod(filepath.Join(hostDir, "sock"), unix.S_IFSOCK|0o666, 0); err != nil {
		t.Fatal(err)
	}
	devErr := unix.Mknod(filepath.Join(hostDir, "null"), unix.S_IFCHR|0o666, int(unix.Mkdev(1, 3)))
	writeHostFile(t, filepath.Join(hostDir, "f"), "x", 0o644)
	writeHostFile(t, filepath.Join(hostDir, "was-file"), "x", 0o644)
	if err := os.Mkdir(filepath.Join(hostDir, "d"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink("f", filepath.Join(hostDir, "ln")); err != nil {
		t.Fatal(err)
	}
	_, root := confinedRoot(t, hostDir, false, uid, gid)

	open := func(name string, f *confinedFile, mode p9.OpenFlags) error {
		t.Helper()
		done := make(chan error, 1)
		go func() {
			_, _, err := f.Open(mode)
			done <- err
		}()
		select {
		case err := <-done:
			return err
		case <-time.After(5 * time.Second):
			what := fmt.Sprintf("Open(%s, %v)", name, mode)
			releaseFIFO(t, filepath.Join(hostDir, name), what, done)
			t.Fatalf("%s did not return within 5s: it opened a FIFO", what)
			return nil
		}
	}
	modes := []p9.OpenFlags{p9.ReadOnly, p9.WriteOnly, p9.ReadWrite, p9.ReadOnly | p9.OpenFlags(p9WireNonblock)}

	// Changed after the walk: the walk saw a regular file, a FIFO is there
	// now; Open checks the object it opens, not the walk's answer.
	swapped := walkConfined(t, root, "was-file")
	if err := os.Remove(filepath.Join(hostDir, "was-file")); err != nil {
		t.Fatal(err)
	}
	if err := unix.Mkfifo(filepath.Join(hostDir, "was-file"), 0o666); err != nil {
		t.Fatal(err)
	}
	if err := open("was-file", swapped, p9.ReadOnly); !errors.Is(err, linux.EPERM) {
		t.Errorf("Open of a FIFO that was a file at the walk = %v, want EPERM", err)
	}

	for _, tc := range []struct {
		name string
		want error
	}{
		{"fifo", linux.EPERM},
		{"sock", linux.EPERM},
		{"null", linux.EPERM},
		{"ln", linux.ELOOP},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if tc.name == "null" && devErr != nil {
				t.Skipf("mknod of a character device is not permitted here (%v): the device case is not run", devErr)
			}
			for _, mode := range modes {
				f := walkConfined(t, root, tc.name)
				if err := open(tc.name, f, mode); !errors.Is(err, tc.want) {
					t.Errorf("Open(%s, %v) = %v, want %v", tc.name, mode, err, tc.want)
				}
				if f.openFile() != nil {
					t.Errorf("Open(%s, %v) left an open descriptor", tc.name, mode)
				}
			}
		})
	}

	for _, tc := range []struct {
		name  string
		modes []p9.OpenFlags
	}{
		{"f", modes},
		{"d", []p9.OpenFlags{p9.ReadOnly}},
	} {
		for _, mode := range tc.modes {
			f := walkConfined(t, root, tc.name)
			if err := open(tc.name, f, mode); err != nil {
				t.Errorf("Open(%s, %v) = %v", tc.name, mode, err)
			}
		}
	}
}

// Open opens the object it pinned and type-checked, never what the path
// names by the time it opens: a path replaced right after the check (by a
// FIFO, or by another regular file) still opens the original regular file.
func TestConfinedOpenOpensThePinnedObject(t *testing.T) {
	const name = "pinned.swap"
	for _, tc := range []struct {
		name    string
		replace func(t *testing.T, p string)
	}{
		{"fifo", func(t *testing.T, p string) { mustP9(t, "mkfifo", unix.Mkfifo(p, 0o666)) }},
		{"other-regular-file", func(t *testing.T, p string) { writeHostFile(t, p, "OTHER", 0o644) }},
	} {
		t.Run(tc.name, func(t *testing.T) {
			hostDir := p9TempDir(t)
			p := filepath.Join(hostDir, name)
			writeHostFile(t, p, "ORIGINAL", 0o644)
			var orig unix.Stat_t
			mustP9(t, "stat original", unix.Stat(p, &orig))
			_, root := confinedRoot(t, hostDir, false, os.Getuid(), os.Getgid())
			f := walkConfined(t, root, name)

			fired := false
			hook := func(rel string) {
				if rel != name {
					return
				}
				fired = true
				// Keep the original inode alive under another name, so an
				// open of the path cannot land on it by inode reuse.
				mustP9(t, "move original", os.Rename(p, p+".moved"))
				tc.replace(t, p)
			}
			p9OpenPinnedTestHook.Store(&hook)
			t.Cleanup(func() { p9OpenPinnedTestHook.Store(nil) })

			// Read-write: an open of a FIFO that way does not block, so an
			// open of the path (the regression) returns and is caught below.
			if _, _, err := f.Open(p9.ReadWrite); err != nil {
				t.Fatalf("Open: %v", err)
			}
			if !fired {
				t.Fatal("the hook after the pin was not called")
			}
			file := f.openFile()
			if file == nil {
				t.Fatal("Open left no open descriptor")
			}
			info, err := file.Stat()
			if err != nil {
				t.Fatal(err)
			}
			got := info.Sys().(*syscall.Stat_t)
			if got.Ino != orig.Ino || got.Dev != orig.Dev || !info.Mode().IsRegular() {
				t.Errorf("opened inode %d (mode %v), want the pinned regular file's inode %d", got.Ino, info.Mode(), orig.Ino)
			}
			buf := make([]byte, 16)
			n, err := f.ReadAt(buf, 0)
			if string(buf[:n]) != "ORIGINAL" {
				t.Errorf("read %q, %v from the opened file, want the pinned file's ORIGINAL", buf[:n], err)
			}
		})
	}
}

// The openat2 probe keeps only a definitive answer (it works, ENOSYS,
// EPERM); a transient error (out of descriptors, of memory) is returned
// and asked again next time, not kept for the daemon's life.
func TestOpenat2AnswerKeepsOnlyDefinitiveAnswers(t *testing.T) {
	for _, tc := range []struct {
		first error
		kept  bool
	}{
		{nil, true},
		{unix.ENOSYS, true},
		{unix.EPERM, true},
		{unix.EMFILE, false},
		{unix.ENFILE, false},
		{unix.ENOMEM, false},
	} {
		t.Run(fmt.Sprint(tc.first), func(t *testing.T) {
			var a openat2Answer
			calls := 0
			try := func() error {
				calls++
				if calls == 1 {
					return tc.first
				}
				return nil
			}
			if err := a.get(try); err != tc.first {
				t.Fatalf("first answer = %v, want %v", err, tc.first)
			}
			second := a.get(try)
			third := a.get(try)
			if tc.kept {
				if calls != 1 || second != tc.first || third != tc.first {
					t.Errorf("after %v: %d probes, answers %v, %v; want 1 probe and %v kept", tc.first, calls, second, third, tc.first)
				}
				return
			}
			if calls != 2 || second != nil || third != nil {
				t.Errorf("after %v: %d probes, answers %v, %v; want the probe asked again (2 probes) and nil kept", tc.first, calls, second, third)
			}
		})
	}
}

// O_DIRECTORY keeps its meaning on Open: a directory opens, anything else is
// ENOTDIR, including a directory replaced by a regular file after the walk
// (which an open without the flag opens), a symlink and a FIFO (never opened).
func TestConfinedOpenDirectoryFlag(t *testing.T) {
	hostDir := p9TempDir(t)
	if err := os.Mkdir(filepath.Join(hostDir, "d"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.Mkdir(filepath.Join(hostDir, "was-dir"), 0o755); err != nil {
		t.Fatal(err)
	}
	writeHostFile(t, filepath.Join(hostDir, "f"), "file", 0o644)
	if err := os.Symlink("d", filepath.Join(hostDir, "ln")); err != nil {
		t.Fatal(err)
	}
	if err := unix.Mkfifo(filepath.Join(hostDir, "fifo"), 0o644); err != nil {
		t.Fatal(err)
	}
	_, root := confinedRoot(t, hostDir, false, 0, 0)
	dirFlag := p9.ReadOnly | p9.OpenFlags(p9WireDirectory)

	if _, _, err := walkConfined(t, root, "d").Open(dirFlag); err != nil {
		t.Errorf("Open(d, O_DIRECTORY) = %v, want success", err)
	}
	for _, name := range []string{"f", "ln", "fifo"} {
		if _, _, err := walkConfined(t, root, name).Open(dirFlag); !errors.Is(err, linux.ENOTDIR) {
			t.Errorf("Open(%s, O_DIRECTORY) = %v, want ENOTDIR", name, err)
		}
	}
	if _, _, err := walkConfined(t, root, "f").Open(p9.ReadOnly); err != nil {
		t.Errorf("Open(f) without O_DIRECTORY = %v, want success", err)
	}

	// The directory is replaced by a regular file between the walk and the
	// open.
	swapped := walkConfined(t, root, "was-dir")
	again := walkConfined(t, root, "was-dir")
	if err := os.Remove(filepath.Join(hostDir, "was-dir")); err != nil {
		t.Fatal(err)
	}
	writeHostFile(t, filepath.Join(hostDir, "was-dir"), "now a file", 0o644)
	if _, _, err := swapped.Open(dirFlag); !errors.Is(err, linux.ENOTDIR) {
		t.Errorf("Open(O_DIRECTORY) of a directory replaced by a file = %v, want ENOTDIR", err)
	}
	if _, _, err := again.Open(p9.ReadOnly); err != nil {
		t.Errorf("Open without O_DIRECTORY of the same replaced name = %v, want success (the control)", err)
	}
}

// countReaddirWork counts the getdents64 and fstatat calls Readdir makes
// until the test ends.
func countReaddirWork(t *testing.T) (getdents, fstatat *atomic.Int64) {
	t.Helper()
	getdents, fstatat = new(atomic.Int64), new(atomic.Int64)
	prevG, prevF := p9Getdents, p9Fstatat
	p9Getdents = func(fd int, buf []byte) (int, error) { getdents.Add(1); return prevG(fd, buf) }
	p9Fstatat = func(dirfd int, path string, st *unix.Stat_t, flags int) error {
		fstatat.Add(1)
		return prevF(dirfd, path, st, flags)
	}
	t.Cleanup(func() { p9Getdents, p9Fstatat = prevG, prevF })
	return getdents, fstatat
}

// p9ReaddirBoundedName is the i-th entry of the bounded-readdir tests: 60
// bytes, so that 20,000 of them (84 bytes each in an Rreaddir) are more than
// one largest page.
func p9ReaddirBoundedName(i int) string {
	return fmt.Sprintf("entry-%05d-%s", i, strings.Repeat("n", 48))
}

// p9ReaddirLinksPerInode bounds the hard links any one fixture inode gets:
// btrfs without extref holds far fewer same-directory links to one inode
// than a big listing has names.
const p9ReaddirLinksPerInode = 500

// makeP9ReaddirFixture fills dir (which exists and starts empty) with n
// p9ReaddirBoundedName entries: hard links to empty files made beside dir,
// at most p9ReaddirLinksPerInode names to an inode.
func makeP9ReaddirFixture(t *testing.T, dir string, n int) {
	t.Helper()
	parent := filepath.Dir(dir)
	var src string
	for i := 0; i < n; i++ {
		if i%p9ReaddirLinksPerInode == 0 {
			src = filepath.Join(parent, fmt.Sprintf("src-%03d", i/p9ReaddirLinksPerInode))
			if err := os.WriteFile(src, nil, 0o644); err != nil {
				t.Fatalf("readdir fixture: %v", err)
			}
		}
		if err := os.Link(src, filepath.Join(dir, p9ReaddirBoundedName(i))); err != nil {
			t.Fatalf("readdir fixture: %v", err)
		}
	}
}

// One Readdir page of a huge directory does work for that page only: a
// 20,000-entry directory's first 4 KiB page reads a batch or two of entries
// and fstatats about as many as it returns, never the whole directory. The
// next page goes on from the last entry's cookie. A guest's count is cut to
// p9MaxReaddir: a page asked with the largest count holds no more, and its
// work is that page's.
func TestConfinedReaddirPageIsBounded(t *testing.T) {
	const n = 20000
	const libraryMaximumLength = 4 << 20 // maximumLength, p9/transport.go
	if p9MaxReaddir+11 > 1<<20 || p9MaxReaddir+11 > libraryMaximumLength {
		t.Fatalf("p9MaxReaddir %d and an 11-byte header exceed the 1 MiB msize or the library's limit %d", p9MaxReaddir, libraryMaximumLength)
	}
	hostDir := p9TempDir(t)
	big := filepath.Join(hostDir, "big")
	if err := os.Mkdir(big, 0o755); err != nil {
		t.Fatal(err)
	}
	makeP9ReaddirFixture(t, big, n)
	_, root := confinedRoot(t, hostDir, false, 0, 0)
	d := walkConfined(t, root, "big")
	if _, _, err := d.Open(p9.ReadOnly); err != nil {
		t.Fatalf("Open: %v", err)
	}
	getdents, fstatat := countReaddirWork(t)
	ents, err := d.Readdir(0, 4096)
	if err != nil {
		t.Fatalf("Readdir: %v", err)
	}
	if len(ents) < 40 {
		t.Fatalf("first page has %d entries, want a full 4 KiB page", len(ents))
	}
	if g := getdents.Load(); g > 2 {
		t.Errorf("first page: %d getdents64 calls for %d entries, want at most 2 (the whole directory was read)", g, len(ents))
	}
	if s := fstatat.Load(); s > int64(len(ents))+3 {
		t.Errorf("first page: %d fstatat calls for %d entries, want at most %d", s, len(ents), len(ents)+3)
	}

	getdents.Store(0)
	next, err := d.Readdir(ents[len(ents)-1].Offset, 4096)
	if err != nil || len(next) == 0 {
		t.Fatalf("second page: %d entries, %v", len(next), err)
	}
	if g := getdents.Load(); g > 2 {
		t.Errorf("second page: %d getdents64 calls, want at most 2", g)
	}
	seen := map[string]bool{}
	for _, e := range append(ents, next...) {
		if seen[e.Name] {
			t.Errorf("%s listed twice across the first two pages", e.Name)
		}
		seen[e.Name] = true
	}

	// The largest count a guest can send: one page of at most p9MaxReaddir
	// bytes, full, with work for that page only, and the rest after it.
	getdents.Store(0)
	fstatat.Store(0)
	huge, err := d.Readdir(0, math.MaxUint32)
	if err != nil {
		t.Fatalf("Readdir(0, MaxUint32): %v", err)
	}
	size := 0
	for _, e := range huge {
		size += p9DirentSize(e.Name)
	}
	if size > int(p9MaxReaddir) || len(huge) >= n {
		t.Fatalf("Readdir(0, MaxUint32) = %d entries, %d bytes; want at most %d bytes (the guest's count was not cut)", len(huge), size, p9MaxReaddir)
	}
	if size+p9DirentSize(p9ReaddirBoundedName(0)) <= int(p9MaxReaddir) {
		t.Errorf("Readdir(0, MaxUint32) = %d bytes, want a full page of %d", size, p9MaxReaddir)
	}
	// A getdents64 record of a 60-byte name is 80 bytes.
	if g, most := getdents.Load(), int64((len(huge)+3)*80/p9ReaddirBuf+2); g > most {
		t.Errorf("Readdir(0, MaxUint32): %d getdents64 calls for %d entries, want at most %d", g, len(huge), most)
	}
	if s := fstatat.Load(); s > int64(len(huge))+3 {
		t.Errorf("Readdir(0, MaxUint32): %d fstatat calls for %d entries, want at most %d", s, len(huge), len(huge)+3)
	}
	rest, err := d.Readdir(huge[len(huge)-1].Offset, math.MaxUint32)
	if err != nil {
		t.Fatalf("Readdir after the largest page: %v", err)
	}
	all := map[string]bool{}
	for _, e := range append(huge, rest...) {
		if all[e.Name] {
			t.Errorf("%s listed twice", e.Name)
		}
		all[e.Name] = true
	}
	if len(all) != n {
		t.Errorf("two largest pages listed %d names, want all %d", len(all), n)
	}
}

// readdirTestDirs is where the readdir tests list: the test's temporary
// directory, and a tmpfs one when /dev/shm is a writable tmpfs on Linux 6.6
// or later. From 6.6 tmpfs's d_off cookies are stable per-entry offsets
// (simple_offset_dir_operations); before it they are positions in the
// directory's list (dcache_readdir), so removing an entry already listed
// moves later ones back by one and a reader seeking to a cookie skips one:
// a kernel's behaviour, not the server's, so such a kernel lists only the
// temporary directory.
func readdirTestDirs(t *testing.T) map[string]string {
	t.Helper()
	dirs := map[string]string{"tempdir": p9TempDir(t)}
	var fs unix.Statfs_t
	if !kernelAtLeast(t, 6, 6) {
		t.Logf("/dev/shm not listed: kernel before 6.6, tmpfs cookies are list positions")
	} else if err := unix.Statfs("/dev/shm", &fs); err == nil && fs.Type == unix.TMPFS_MAGIC {
		if d, err := os.MkdirTemp("/dev/shm", "shed-p9-readdir-"); err == nil {
			t.Cleanup(func() { _ = os.RemoveAll(d) })
			dirs["tmpfs"] = d
		}
	}
	return dirs
}

// kernelAtLeast reports whether the running kernel's release (uname -r,
// "major.minor[.patch][-extra]") is major.minor or later. A release it cannot
// parse counts as older.
func kernelAtLeast(t *testing.T, major, minor int) bool {
	t.Helper()
	var u unix.Utsname
	if err := unix.Uname(&u); err != nil {
		t.Logf("uname: %v", err)
		return false
	}
	gotMajor, gotMinor, ok := parseKernelRelease(unix.ByteSliceToString(u.Release[:]))
	return ok && (gotMajor > major || gotMajor == major && gotMinor >= minor)
}

// parseKernelRelease reads major and minor from a kernel release string.
func parseKernelRelease(rel string) (major, minor int, ok bool) {
	parts := strings.SplitN(rel, ".", 3)
	if len(parts) < 2 {
		return 0, 0, false
	}
	digits := func(s string) (int, bool) {
		end := 0
		for end < len(s) && s[end] >= '0' && s[end] <= '9' {
			end++
		}
		if end == 0 {
			return 0, false
		}
		n, err := strconv.Atoi(s[:end])
		return n, err == nil
	}
	major, ok1 := digits(parts[0])
	minor, ok2 := digits(parts[1])
	return major, minor, ok1 && ok2
}

func TestParseKernelRelease(t *testing.T) {
	for _, tc := range []struct {
		rel          string
		major, minor int
		ok           bool
	}{
		{"6.6.0", 6, 6, true},
		{"7.2.6-76070206-generic", 7, 2, true},
		{"5.15.0-91-generic", 5, 15, true},
		{"6.10-rc1", 6, 10, true},
		{"6", 0, 0, false},
		{"x.y", 0, 0, false},
	} {
		t.Run(tc.rel, func(t *testing.T) {
			major, minor, ok := parseKernelRelease(tc.rel)
			if major != tc.major || minor != tc.minor || ok != tc.ok {
				t.Errorf("parseKernelRelease(%q) = %d, %d, %v; want %d, %d, %v", tc.rel, major, minor, ok, tc.major, tc.minor, tc.ok)
			}
		})
	}
}

// Entries removed and added between two Readdir pages never make the listing
// repeat or lose an entry that existed throughout: every name that was there
// from start to end is listed exactly once, a name removed before it was
// listed is not listed, and no name is listed twice. The changes stop after
// a fixed number of pages; the listing must then end (an empty page) within
// its limit.
func TestConfinedReaddirChangesBetweenPages(t *testing.T) {
	for fsName, hostDir := range readdirTestDirs(t) {
		t.Run(fsName, func(t *testing.T) {
			const n = 300
			dir := filepath.Join(hostDir, "d")
			if err := os.Mkdir(dir, 0o755); err != nil {
				t.Fatal(err)
			}
			var names []string
			for i := 0; i < n; i++ {
				name := fmt.Sprintf("orig-%03d-%s", i, strings.Repeat("y", i%13))
				writeHostFile(t, filepath.Join(dir, name), "", 0o644)
				names = append(names, name)
			}
			_, root := confinedRoot(t, hostDir, false, 0, 0)
			d := walkConfined(t, root, "d")
			if _, _, err := d.Open(p9.ReadOnly); err != nil {
				t.Fatalf("Open: %v", err)
			}

			listed := map[string]int{}
			removed := map[string]bool{}       // removed while the listing ran
			removedUnseen := map[string]bool{} // removed before it was listed
			// mutating is how many pages have changes after them; the listing
			// (some 23 pages of 512 bytes) must end within limit pages.
			const mutating, limit = 10, 200
			var off uint64
			pages, added, ended := 0, 0, false
			for ; pages < limit; pages++ {
				ents, err := d.Readdir(off, 512)
				if err != nil {
					t.Fatalf("Readdir at %d: %v", off, err)
				}
				if len(ents) == 0 {
					ended = true
					break
				}
				for _, e := range ents {
					listed[e.Name]++
					off = e.Offset
				}
				if pages >= mutating {
					continue // the changes are over: drain
				}
				// Between pages: remove one name already listed and one not
				// yet listed, and add one.
				for _, name := range names {
					if listed[name] > 0 && !removed[name] {
						removed[name] = true
						mustP9(t, "remove a listed name", os.Remove(filepath.Join(dir, name)))
						break
					}
				}
				for i := len(names) - 1; i >= 0; i-- {
					if name := names[i]; listed[name] == 0 && !removed[name] {
						removed[name], removedUnseen[name] = true, true
						mustP9(t, "remove an unlisted name", os.Remove(filepath.Join(dir, name)))
						break
					}
				}
				writeHostFile(t, filepath.Join(dir, fmt.Sprintf("added-%03d", added)), "", 0o644)
				added++
			}
			if !ended {
				t.Fatalf("no empty page after %d pages (changes stopped after %d): the listing does not end", limit, mutating)
			}
			if pages <= mutating {
				t.Fatalf("the listing took %d pages; the test needs more than the %d with changes", pages, mutating)
			}
			for name, k := range listed {
				if k > 1 {
					t.Errorf("%s listed %d times", name, k)
				}
			}
			missing := 0
			for _, name := range names {
				switch {
				case removedUnseen[name] && listed[name] > 0:
					t.Errorf("%s listed after it was removed", name)
				case !removed[name] && listed[name] != 1:
					missing++
					if missing <= 5 {
						t.Errorf("%s, present throughout, listed %d times", name, listed[name])
					}
				}
			}
			if missing > 5 {
				t.Errorf("%d names present throughout were not listed exactly once", missing)
			}
		})
	}
}

// WriteAt that stops part way returns the bytes written and no error (the
// library's Rwrite would carry only the error, and the guest would write the
// first part again); the error is returned only when nothing was written. A
// pwrite of zero bytes is EIO when nothing was written; EINTR is retried.
func TestConfinedWriteAtPartial(t *testing.T) {
	hostDir := p9TempDir(t)
	p := filepath.Join(hostDir, "f")
	_, root := confinedRoot(t, hostDir, false, 0, 0)
	prev := p9Pwrite
	t.Cleanup(func() { p9Pwrite = prev })
	for _, tc := range []struct {
		name string
		// step answers pwrite call n (from 1) for b; real writes it to fd.
		step    func(call int, fd int, b []byte, off int64) (int, error)
		wantN   int
		wantErr error
		host    string
	}{
		{"partial-then-ENOSPC", func(call, fd int, b []byte, off int64) (int, error) {
			if call == 1 {
				return unix.Pwrite(fd, b[:3], off)
			}
			return 0, unix.ENOSPC
		}, 3, nil, "abc"},
		{"ENOSPC-at-once", func(_, _ int, _ []byte, _ int64) (int, error) {
			return 0, unix.ENOSPC
		}, 0, linux.ENOSPC, ""},
		{"partial-then-zero", func(call, fd int, b []byte, off int64) (int, error) {
			if call == 1 {
				return unix.Pwrite(fd, b[:2], off)
			}
			return 0, nil
		}, 2, nil, "ab"},
		{"zero-at-once", func(_, _ int, _ []byte, _ int64) (int, error) {
			return 0, nil
		}, 0, linux.EIO, ""},
		{"EINTR-retried", func(call, fd int, b []byte, off int64) (int, error) {
			if call == 1 {
				return 0, unix.EINTR
			}
			return unix.Pwrite(fd, b, off)
		}, 6, nil, "abcdef"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			writeHostFile(t, p, "", 0o644)
			calls := 0
			p9Pwrite = func(fd int, b []byte, off int64) (int, error) {
				calls++
				return tc.step(calls, fd, b, off)
			}
			f := walkConfined(t, root, "f")
			if _, _, err := f.Open(p9.ReadWrite); err != nil {
				t.Fatalf("Open: %v", err)
			}
			defer f.Close()
			n, err := f.WriteAt([]byte("abcdef"), 0)
			if n != tc.wantN || !errors.Is(err, tc.wantErr) || (tc.wantErr == nil && err != nil) {
				t.Errorf("WriteAt = %d, %v; want %d, %v", n, err, tc.wantN, tc.wantErr)
			}
			if got, _ := os.ReadFile(p); string(got) != tc.host {
				t.Errorf("host file = %q, want %q", got, tc.host)
			}
		})
	}
}
