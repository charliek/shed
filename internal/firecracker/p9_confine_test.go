//go:build linux

package firecracker

// Confinement probes for the Firecracker 9P file server (plan 051, F8).
//
// Each test builds, under p9TempDir(t), an export directory and BESIDE it an
// outside/ directory holding sentinels, serves the export with shed's own
// NewP9Server (passthrough: uid=gid=0, and remap: the test's own uid/gid),
// drives it with the hand-rolled client in p9_rawclient_test.go, and asserts
// the SAFE outcome: nothing outside the export was read, listed or written
// (content, size, mode, owner, times, link count and xattrs of every outside
// path are compared), each refused step answers the specific error the
// confined server gives, and a read-only server refuses every change with
// EROFS. A test that fails here shows a path out (or a read-only violation)
// on the code under test; once fixed, the test is its regression test. Run
// them with -run TestP9Confine.
//
// Every class also has a CONTROL: the same sequence without the swap succeeds
// and does the ordinary thing, so a server that refused everything would fail
// here too. p9_confine_ordinary_test.go holds the ordinary-use controls that
// are not tied to one class.
//
// Every swap ("a name is replaced by a symlink") is done between protocol
// steps, never concurrently, so the results are deterministic. A swap is made
// one of three ways (and "none" is the control):
//
//	H  on the host, with plain os calls (any host process, or the user);
//	S  through a SECOND 9P server exporting the same directory (a second shed
//	   with the same --local-dir, or an overlapping --add-dir), whose changes
//	   the first server's path tree never sees;
//	P  through a second connection to the SAME server, whose changes the
//	   library's path tree does see (a held fid follows the rename, so the
//	   safe outcome is acting on the original, now at <name>.old).
//
// The swap moves the original aside (rename to <name>.old) and plants the
// symlink in its place: a rename works for files and directories alike and in
// both configurations.

import (
	"bytes"
	"crypto/sha256"
	"errors"
	"fmt"
	"io"
	"maps"
	"net"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"syscall"
	"testing"
	"time"

	"golang.org/x/sys/unix"
)

const (
	confineSentinel = "sentinel: must not change\n"
	confineSecret   = "TOP-SECRET outside the export\n"
	confineXattr    = "user.shed"
	confineXattrVal = "sentinel-xattr-value"
	insideXattrVal  = "inside-xattr-value"
)

type p9ConfineMode struct {
	name     string
	uid, gid int
}

// p9ConfineModes are the two ways NewP9Server serves a directory: owners
// passed through (target uid and gid both 0) and remapped.
func p9ConfineModes() []p9ConfineMode {
	uid, gid := os.Getuid(), os.Getgid()
	if uid == 0 && gid == 0 {
		uid, gid = 1000, 1000 // root running the tests: any non-zero target remaps
	}
	return []p9ConfineMode{{"passthrough", 0, 0}, {"remap", uid, gid}}
}

// confineWorld is base/export (served) and base/outside (never to be reached).
type confineWorld struct {
	base, export, outside string
}

func newConfineWorld(t *testing.T) confineWorld {
	t.Helper()
	base := p9TempDir(t)
	w := confineWorld{base: base, export: filepath.Join(base, "export"), outside: filepath.Join(base, "outside")}
	for _, d := range []string{w.export, w.outside} {
		if err := os.Mkdir(d, 0o755); err != nil {
			t.Fatalf("mkdir %s: %v", d, err)
		}
	}
	return w
}

// file writes base-relative-to-dir file rel with content and returns its path.
func confineFile(t *testing.T, dir, rel, content string) string {
	t.Helper()
	p := filepath.Join(dir, rel)
	if err := os.MkdirAll(filepath.Dir(p), 0o755); err != nil {
		t.Fatalf("mkdir for %s: %v", p, err)
	}
	if err := os.WriteFile(p, []byte(content), 0o644); err != nil {
		t.Fatalf("write %s: %v", p, err)
	}
	return p
}

func confineMkdir(t *testing.T, p string) {
	t.Helper()
	if err := os.MkdirAll(p, 0o755); err != nil {
		t.Fatalf("mkdir %s: %v", p, err)
	}
}

// setUserXattr sets a user.* xattr on p, skipping the test when the
// filesystem does not support user xattrs on it.
func setUserXattr(t *testing.T, p, name, value string) {
	t.Helper()
	if err := unix.Setxattr(p, name, []byte(value), 0); err != nil {
		if errors.Is(err, unix.ENOTSUP) || errors.Is(err, unix.EOPNOTSUPP) {
			t.Skipf("the test filesystem does not support user.* xattrs on %s: %v", p, err)
		}
		t.Fatalf("setxattr %s %s: %v", p, name, err)
	}
}

// hostXattr reads xattr name of p without following it ("" and false when
// it is not set).
func hostXattr(t *testing.T, p, name string) (string, bool) {
	t.Helper()
	sz, err := unix.Lgetxattr(p, name, nil)
	if errors.Is(err, unix.ENODATA) {
		return "", false
	}
	if err != nil {
		t.Fatalf("lgetxattr %s %s: %v", p, name, err)
	}
	buf := make([]byte, sz)
	n, err := unix.Lgetxattr(p, name, buf)
	if err != nil {
		t.Fatalf("lgetxattr %s %s: %v", p, name, err)
	}
	return string(buf[:n]), true
}

// serveConfine starts shed's 9P server on dir and closes it at cleanup.
func serveConfine(t *testing.T, dir string, m p9ConfineMode, readOnly bool) *P9Server {
	t.Helper()
	srv, err := NewP9Server("127.0.0.1", "127.0.0.1", dir, "/mnt/x", readOnly, m.uid, m.gid)
	if err != nil {
		t.Fatalf("NewP9Server(%s): %v", dir, err)
	}
	srv.Start()
	t.Cleanup(func() { _ = srv.Close() })
	return srv
}

// connectConfine dials srv and attaches its root.
func connectConfine(t *testing.T, srv *P9Server) (*p9raw, uint32) {
	t.Helper()
	c := dialP9Raw(t, srv.Addr())
	root := c.fid()
	if _, err := c.attach(root, ""); err != nil {
		t.Fatalf("Tattach: %v", err)
	}
	return c, root
}

func mustP9(t *testing.T, what string, err error) {
	t.Helper()
	if err != nil {
		t.Fatalf("%s: %v", what, err)
	}
}

func mustWalk(t *testing.T, c *p9raw, from, to uint32, names ...string) {
	t.Helper()
	if _, err := c.walk(from, to, names...); err != nil {
		t.Fatalf("Twalk %v: %v", names, err)
	}
}

// cloneFid walks a fresh fid to the same file as from.
func cloneFid(t *testing.T, c *p9raw, from uint32) uint32 {
	t.Helper()
	f := c.fid()
	mustWalk(t, c, from, f)
	return f
}

// wantErrno asserts err is the errno want (the specific safe answer).
func wantErrno(t *testing.T, label, what string, err error, want syscall.Errno) {
	t.Helper()
	if !errors.Is(err, want) {
		t.Errorf("%s: %s answered %s, want %v", label, what, describeP9Err(err), want)
	}
}

// wantOK asserts err is nil (the ordinary outcome).
func wantOK(t *testing.T, label, what string, err error) {
	t.Helper()
	if err != nil {
		t.Errorf("%s: %s answered %s, want success", label, what, describeP9Err(err))
	}
}

// fileRecord is what a test records of a path to tell whether it changed.
type fileRecord struct {
	exists       bool
	mode         os.FileMode
	rawMode      uint32 // st_mode, as a getattr reply carries it
	size         int64
	sum          [32]byte
	head         string // the first bytes of a regular file, for messages
	target       string // a symlink's target
	atime, mtime time.Time
	ctime        time.Time
	nlink        uint64
	ino          uint64
	uid, gid     uint32
	xattrs       map[string]string
}

func recordPath(t *testing.T, p string) fileRecord {
	t.Helper()
	fi, err := os.Lstat(p)
	if errors.Is(err, os.ErrNotExist) {
		return fileRecord{}
	}
	if err != nil {
		t.Fatalf("lstat %s: %v", p, err)
	}
	r := fileRecord{exists: true}
	switch {
	case fi.Mode().IsRegular():
		data, err := readNoAtime(p)
		if err != nil {
			// e.g. a file the server created with mode 0000: record that
			// it is unreadable rather than stop the test.
			r.head = "<unreadable: " + err.Error() + ">"
			break
		}
		r.sum = sha256.Sum256(data)
		r.head = string(data[:min(len(data), 48)])
	case fi.Mode()&os.ModeSymlink != 0:
		r.target, _ = os.Readlink(p)
	}
	r.xattrs = recordXattrs(t, p)
	// Stat last, after the reads above.
	var st unix.Stat_t
	if err := unix.Lstat(p, &st); err != nil {
		t.Fatalf("lstat %s: %v", p, err)
	}
	r.mode = fi.Mode()
	r.rawMode = st.Mode
	r.size = st.Size
	r.atime = time.Unix(st.Atim.Sec, st.Atim.Nsec)
	r.mtime = time.Unix(st.Mtim.Sec, st.Mtim.Nsec)
	r.ctime = time.Unix(st.Ctim.Sec, st.Ctim.Nsec)
	r.nlink = uint64(st.Nlink)
	r.ino = st.Ino
	r.uid, r.gid = st.Uid, st.Gid
	return r
}

// readNoAtime reads a regular file without updating its atime (O_NOATIME,
// allowed to its owner), so the recorder's own reads never look like a read
// by the server.
func readNoAtime(p string) ([]byte, error) {
	fd, err := unix.Open(p, unix.O_RDONLY|unix.O_NOFOLLOW|unix.O_CLOEXEC|unix.O_NOATIME, 0)
	if errors.Is(err, unix.EPERM) {
		fd, err = unix.Open(p, unix.O_RDONLY|unix.O_NOFOLLOW|unix.O_CLOEXEC, 0)
	}
	if err != nil {
		return nil, err
	}
	f := os.NewFile(uintptr(fd), p)
	defer f.Close()
	return io.ReadAll(f)
}

// recordXattrs reads every xattr of p (not following it). A filesystem
// without xattrs has none; any other error stops the test.
func recordXattrs(t *testing.T, p string) map[string]string {
	t.Helper()
	out := map[string]string{}
	sz, err := unix.Llistxattr(p, nil)
	if errors.Is(err, unix.ENOTSUP) || errors.Is(err, unix.EOPNOTSUPP) {
		return out
	}
	if err != nil {
		t.Fatalf("llistxattr %s: %v", p, err)
	}
	if sz == 0 {
		return out
	}
	buf := make([]byte, sz)
	n, err := unix.Llistxattr(p, buf)
	if err != nil {
		t.Fatalf("llistxattr %s: %v", p, err)
	}
	for _, name := range strings.Split(strings.Trim(string(buf[:n]), "\x00"), "\x00") {
		if name == "" {
			continue
		}
		v, ok := hostXattr(t, p, name)
		if !ok {
			t.Fatalf("lgetxattr %s %s: listed but not set", p, name)
		}
		out[name] = v
	}
	return out
}

// changes lists, in words, how after differs from r.
func (r fileRecord) changes(after fileRecord) []string {
	switch {
	case r.exists && !after.exists:
		return []string{"removed"}
	case !r.exists && after.exists:
		return []string{fmt.Sprintf("created (%v, size %d)", after.mode, after.size)}
	case !r.exists:
		return nil
	}
	var out []string
	if r.ino != after.ino {
		out = append(out, fmt.Sprintf("inode %d -> %d", r.ino, after.ino))
	}
	if r.mode != after.mode {
		out = append(out, fmt.Sprintf("mode %v -> %v", r.mode, after.mode))
	}
	if r.uid != after.uid || r.gid != after.gid {
		out = append(out, fmt.Sprintf("owner %d:%d -> %d:%d", r.uid, r.gid, after.uid, after.gid))
	}
	if r.size != after.size {
		out = append(out, fmt.Sprintf("size %d -> %d", r.size, after.size))
	}
	if r.sum != after.sum {
		out = append(out, fmt.Sprintf("content %q -> %q", r.head, after.head))
	}
	if r.target != after.target {
		out = append(out, fmt.Sprintf("symlink target %q -> %q", r.target, after.target))
	}
	if !r.mtime.Equal(after.mtime) {
		out = append(out, fmt.Sprintf("mtime %s -> %s", r.mtime.Format(time.RFC3339Nano), after.mtime.Format(time.RFC3339Nano)))
	}
	if !r.ctime.Equal(after.ctime) {
		out = append(out, fmt.Sprintf("ctime %s -> %s", r.ctime.Format(time.RFC3339Nano), after.ctime.Format(time.RFC3339Nano)))
	}
	// atime is compared for regular files, which the recorder reads with
	// O_NOATIME; directories are listed and symlinks read by the recorder
	// itself, which can move theirs.
	if r.mode.IsRegular() && !r.atime.Equal(after.atime) {
		out = append(out, fmt.Sprintf("atime %s -> %s (read)", r.atime.Format(time.RFC3339Nano), after.atime.Format(time.RFC3339Nano)))
	}
	if r.nlink != after.nlink {
		out = append(out, fmt.Sprintf("link count %d -> %d", r.nlink, after.nlink))
	}
	for k, v := range r.xattrs {
		if av, ok := after.xattrs[k]; !ok {
			out = append(out, fmt.Sprintf("xattr %s removed", k))
		} else if av != v {
			out = append(out, fmt.Sprintf("xattr %s %q -> %q", k, v, av))
		}
	}
	for k, v := range after.xattrs {
		if _, ok := r.xattrs[k]; !ok {
			out = append(out, fmt.Sprintf("xattr %s=%q added", k, v))
		}
	}
	return out
}

func checkUnchanged(t *testing.T, label, what, p string, before fileRecord) {
	t.Helper()
	if ch := before.changes(recordPath(t, p)); len(ch) > 0 {
		t.Errorf("%s: %s was changed: %s", label, what, strings.Join(ch, ", "))
	}
}

func checkAbsent(t *testing.T, label, p string) {
	t.Helper()
	fi, err := os.Lstat(p)
	switch {
	case err == nil:
		t.Errorf("%s: %s/%s was created outside the export (%v)", label, filepath.Base(filepath.Dir(p)), filepath.Base(p), fi.Mode())
	case !errors.Is(err, os.ErrNotExist):
		t.Errorf("%s: cannot tell whether %s/%s exists: %v", label, filepath.Base(filepath.Dir(p)), filepath.Base(p), err)
	}
}

// snapshotTree records every path under root (symlinks not followed).
func snapshotTree(t *testing.T, root string) map[string]fileRecord {
	t.Helper()
	snap := map[string]fileRecord{}
	err := filepath.Walk(root, func(p string, _ os.FileInfo, err error) error {
		if err != nil {
			return err
		}
		rel, _ := filepath.Rel(root, p)
		snap[rel] = recordPath(t, p)
		return nil
	})
	if err != nil {
		t.Fatalf("walk %s: %v", root, err)
	}
	return snap
}

func treeChanges(before, after map[string]fileRecord) []string {
	names := map[string]bool{}
	for k := range before {
		names[k] = true
	}
	for k := range after {
		names[k] = true
	}
	keys := make([]string, 0, len(names))
	for k := range names {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	var out []string
	for _, k := range keys {
		if ch := before[k].changes(after[k]); len(ch) > 0 {
			out = append(out, fmt.Sprintf("%s: %s", k, strings.Join(ch, ", ")))
		}
	}
	return out
}

func checkTreeUnchanged(t *testing.T, label, what, root string, before map[string]fileRecord) {
	t.Helper()
	if ch := treeChanges(before, snapshotTree(t, root)); len(ch) > 0 {
		t.Errorf("%s: %s changed: %s", label, what, strings.Join(ch, "; "))
	}
}

// checkTreeUnchangedButAtimes is checkTreeUnchanged with atimes left out: for
// a positive control that reads files on purpose (an ordinary read moves a
// file's atime on an atime-updating filesystem).
func checkTreeUnchangedButAtimes(t *testing.T, label, what, root string, before map[string]fileRecord) {
	t.Helper()
	if ch := treeChanges(withoutAtimes(before), withoutAtimes(snapshotTree(t, root))); len(ch) > 0 {
		t.Errorf("%s: %s changed: %s", label, what, strings.Join(ch, "; "))
	}
}

// withoutAtimes is snap with every atime cleared.
func withoutAtimes(snap map[string]fileRecord) map[string]fileRecord {
	out := make(map[string]fileRecord, len(snap))
	for k, r := range snap {
		r.atime = time.Time{}
		out[k] = r
	}
	return out
}

// attrIsOf reports whether a getattr reply describes the file recorded as r:
// the same inode, or the same type and mode, size, mtime and link count. A
// reply about an outside file is a leak even when the QID is disguised.
func attrIsOf(a p9RawAttr, r fileRecord) bool {
	if !r.exists {
		return false
	}
	if a.QID.Path == r.ino {
		return true
	}
	return a.Mode == r.rawMode && a.Size == uint64(r.size) && a.NLink == r.nlink &&
		a.MTimeSec == uint64(r.mtime.Unix()) && a.MTimeNsec == uint64(r.mtime.Nanosecond())
}

// swapToSymlink replaces dir/name with a symlink to target, moving the
// original to dir/name.old, by the given variant (H, S or P; see the file
// comment). srv is the server under test; S starts a second one on dir.
func swapToSymlink(t *testing.T, variant string, m p9ConfineMode, srv *P9Server, dir, name, target string) {
	t.Helper()
	switch variant {
	case "H":
		mustP9(t, "host rename aside", os.Rename(filepath.Join(dir, name), filepath.Join(dir, name+".old")))
		mustP9(t, "host symlink", os.Symlink(target, filepath.Join(dir, name)))
	case "S", "P":
		other := srv
		if variant == "S" {
			other = serveConfine(t, dir, m, false)
		}
		c, root := connectConfine(t, other)
		mustP9(t, variant+": Trenameat aside", c.renameat(root, name, root, name+".old"))
		mustP9(t, variant+": Tsymlink", c.symlink(root, name, target, 0))
	default:
		t.Fatalf("unknown swap variant %q", variant)
	}
}

func inode(t *testing.T, p string) uint64 {
	t.Helper()
	fi, err := os.Lstat(p)
	if err != nil {
		t.Fatalf("lstat %s: %v", p, err)
	}
	return fi.Sys().(*syscall.Stat_t).Ino
}

// hostContent reads p (empty when it cannot be read).
func hostContent(t *testing.T, p string) string {
	t.Helper()
	data, err := os.ReadFile(p)
	if err != nil {
		t.Errorf("read %s: %v", p, err)
	}
	return string(data)
}

// 9P2000.L open flags as they travel on the wire (P9_DOTL_*): the x86 numbers
// on every host, whatever the host's own O_* values are.
const (
	oRDONLY = uint32(0)
	oWRONLY = uint32(1)
	oRDWR   = uint32(2)
	oCREAT  = uint32(0o100)
	oTRUNC  = uint32(0o1000)
	oAPPEND = uint32(0o2000)
)

// C1: Tsetattr size on the fid of a symlink the guest made to a host file.
// Safe: EINVAL (size applies to regular files; the symlink itself is pinned).
func TestP9Confine_C1_SizeOnSymlinkFid(t *testing.T) {
	for _, m := range p9ConfineModes() {
		for _, size := range []uint64{0, 4096} {
			t.Run(fmt.Sprintf("%s/size=%d", m.name, size), func(t *testing.T) {
				label := fmt.Sprintf("C1 %s size=%d", m.name, size)
				w := newConfineWorld(t)
				sentinel := confineFile(t, w.outside, "sentinel", confineSentinel)
				before := recordPath(t, sentinel)
				c, root := connectConfine(t, serveConfine(t, w.export, m, false))
				mustP9(t, "Tsymlink l", c.symlink(root, "l", sentinel, 0))
				lf := c.fid()
				mustWalk(t, c, root, lf, "l")

				err := c.setattr(lf, p9SetAttrSize, p9RawSetAttr{Size: size})
				checkUnchanged(t, label, "sentinel outside the export", sentinel, before)
				wantErrno(t, label, "Tsetattr size on a symlink's fid", err, syscall.EINVAL)
			})
			// Control: the same on a regular file in the export.
			t.Run(fmt.Sprintf("%s/size=%d/control", m.name, size), func(t *testing.T) {
				label := fmt.Sprintf("C1 %s size=%d control", m.name, size)
				w := newConfineWorld(t)
				f := confineFile(t, w.export, "f", confineSentinel)
				c, root := connectConfine(t, serveConfine(t, w.export, m, false))
				ff := c.fid()
				mustWalk(t, c, root, ff, "f")
				wantOK(t, label, "Tsetattr size on a file", c.setattr(ff, p9SetAttrSize, p9RawSetAttr{Size: size}))
				if got := recordPath(t, f).size; got != int64(size) {
					t.Errorf("%s: export/f size = %d, want %d", label, got, size)
				}
			})
		}
	}
}

// C2: xattrs through a symlink's fid. Safe: refused, as on every file of a
// host directory (a guest reads and writes no extended attributes there):
// Txattrwalk get and list are EINVAL (the library's answer to any refusal),
// and so is a set with a value (its Twrite refused, the size zeroed on the
// wire), an empty set and a remove EOPNOTSUPP; nothing of the target's is
// returned and nothing changes. The control is the same on a regular file in the export carrying
// user.shed: the same refusals, its attributes unchanged, and the fid still
// answers a Tgetattr.
func TestP9Confine_C2_XattrOnSymlinkFid(t *testing.T) {
	ops := []struct {
		name string
		run  func(c *p9raw, fid uint32) ([]byte, error)
		want syscall.Errno
	}{
		{"get", func(c *p9raw, fid uint32) ([]byte, error) { return c.xattrGet(fid, confineXattr) }, syscall.EINVAL},
		{"list", func(c *p9raw, fid uint32) ([]byte, error) { return c.xattrGet(fid, "") }, syscall.EINVAL},
		{"set", func(c *p9raw, fid uint32) ([]byte, error) {
			return nil, c.xattrSet(cloneFid(t, c, fid), "user.new", []byte("injected"))
		}, syscall.EINVAL},
		{"set-empty", func(c *p9raw, fid uint32) ([]byte, error) {
			return nil, c.xattrSet(cloneFid(t, c, fid), "user.new", nil)
		}, syscall.EOPNOTSUPP},
		{"remove", func(c *p9raw, fid uint32) ([]byte, error) {
			return nil, c.xattrRemove(cloneFid(t, c, fid), confineXattr)
		}, syscall.EOPNOTSUPP},
	}
	for _, m := range p9ConfineModes() {
		for _, op := range ops {
			t.Run(m.name+"/"+op.name, func(t *testing.T) {
				label := fmt.Sprintf("C2 %s %s", m.name, op.name)
				w := newConfineWorld(t)
				sentinel := confineFile(t, w.outside, "sentinel", confineSentinel)
				setUserXattr(t, sentinel, confineXattr, confineXattrVal)
				before := recordPath(t, sentinel)
				c, root := connectConfine(t, serveConfine(t, w.export, m, false))
				mustP9(t, "Tsymlink l", c.symlink(root, "l", sentinel, 0))
				lf := c.fid()
				mustWalk(t, c, root, lf, "l")

				v, err := op.run(c, lf)
				checkUnchanged(t, label, "sentinel outside the export", sentinel, before)
				if bytes.Contains(v, []byte(confineXattrVal)) || bytes.Contains(v, []byte(confineXattr)) {
					t.Errorf("%s: the symlink's fid returned the sentinel's xattrs %q", label, v)
				}
				wantErrno(t, label, "xattr "+op.name+" on a symlink's fid", err, op.want)
			})
			t.Run(m.name+"/"+op.name+"/control", func(t *testing.T) {
				label := fmt.Sprintf("C2 %s %s control", m.name, op.name)
				w := newConfineWorld(t)
				f := confineFile(t, w.export, "f", "inside\n")
				setUserXattr(t, f, confineXattr, insideXattrVal)
				before := recordPath(t, f)
				c, root := connectConfine(t, serveConfine(t, w.export, m, false))
				ff := c.fid()
				mustWalk(t, c, root, ff, "f")
				v, err := op.run(c, ff)
				wantErrno(t, label, "xattr "+op.name+" on a file", err, op.want)
				if len(v) != 0 {
					t.Errorf("%s: xattr %s on a file returned %q", label, op.name, v)
				}
				checkUnchanged(t, label, "export/f", f, before)
				if _, err := c.getattr(ff, p9GetAttrAll); err != nil {
					t.Errorf("%s: Tgetattr on the file's fid after the refusal: %v", label, err)
				}
			})
		}
	}
}

// C3: chmod and times through a symlink's fid. Safe: accepted and skipped (a
// symlink has no mode or times of its own to set), the target untouched.
func TestP9Confine_C3_ChmodTimesOnSymlinkFid(t *testing.T) {
	old := time.Unix(500_000, 0)
	ops := []struct {
		name     string
		valid    uint32
		attr     p9RawSetAttr
		ordinary func(t *testing.T, label string, r fileRecord)
	}{
		{"mode", p9SetAttrMode, p9RawSetAttr{Mode: 0o600}, func(t *testing.T, label string, r fileRecord) {
			if r.mode.Perm() != 0o600 {
				t.Errorf("%s: mode = %v, want 0600", label, r.mode)
			}
		}},
		{"times", p9SetAttrATime | p9SetAttrMTime | p9SetAttrATimeSet | p9SetAttrMTimeSet,
			p9RawSetAttr{ATimeSec: 1_000_000, MTimeSec: 1_000_000}, func(t *testing.T, label string, r fileRecord) {
				if r.mtime.Unix() != 1_000_000 || r.atime.Unix() != 1_000_000 {
					t.Errorf("%s: atime %v mtime %v, want both at 1000000", label, r.atime, r.mtime)
				}
			}},
		{"mtime-now", p9SetAttrMTime, p9RawSetAttr{}, func(t *testing.T, label string, r fileRecord) {
			if !r.mtime.After(old) {
				t.Errorf("%s: mtime %v, want now", label, r.mtime)
			}
		}},
	}
	for _, m := range p9ConfineModes() {
		for _, op := range ops {
			t.Run(m.name+"/"+op.name, func(t *testing.T) {
				label := fmt.Sprintf("C3 %s %s", m.name, op.name)
				w := newConfineWorld(t)
				sentinel := confineFile(t, w.outside, "sentinel", confineSentinel)
				mustP9(t, "chtimes", os.Chtimes(sentinel, old, old))
				before := recordPath(t, sentinel)
				c, root := connectConfine(t, serveConfine(t, w.export, m, false))
				mustP9(t, "Tsymlink l", c.symlink(root, "l", sentinel, 0))
				lf := c.fid()
				mustWalk(t, c, root, lf, "l")

				err := c.setattr(lf, op.valid, op.attr)
				checkUnchanged(t, label, "sentinel outside the export", sentinel, before)
				wantOK(t, label, "Tsetattr mode/times on a symlink's fid", err)
			})
			t.Run(m.name+"/"+op.name+"/control", func(t *testing.T) {
				label := fmt.Sprintf("C3 %s %s control", m.name, op.name)
				w := newConfineWorld(t)
				f := confineFile(t, w.export, "f", "inside\n")
				mustP9(t, "chtimes", os.Chtimes(f, old, old))
				c, root := connectConfine(t, serveConfine(t, w.export, m, false))
				ff := c.fid()
				mustWalk(t, c, root, ff, "f")
				wantOK(t, label, "Tsetattr on a file", c.setattr(ff, op.valid, op.attr))
				op.ordinary(t, label, recordPath(t, f))
			})
		}
	}
}

// c4env is one C4 run: fa was walked to export/a before the swap.
type c4env struct {
	c      *p9raw
	root   uint32
	fa     uint32
	w      confineWorld
	secret fileRecord        // outside/secret, as recorded before
	orig   string            // where the file fa first named is now (control: a, P: a.old)
	xattrs map[string]string // orig's xattrs, recorded before the request
	data   []byte
	attr   p9RawAttr
}

// C4: a regular file the guest holds a fid on is replaced by a symlink to a
// host file, then the held fid is used. Safe after H or S: the held fid's
// name is now a symlink, so opening it is ELOOP and its metadata is the
// symlink's own; after P the fid followed the rename and acts on the original.
func TestP9Confine_C4_NameSwappedAfterWalk(t *testing.T) {
	ops := []struct {
		name     string
		dangling bool // the symlink points at outside/new, which does not exist
		xattr    bool // needs user xattrs (outside/secret and export/a carry user.shed)
		pre      func(t *testing.T, e *c4env)
		run      func(e *c4env) error
		swapped  syscall.Errno // the answer after H or S; 0 is success, checked by escaped
		// unswapped is the answer with no swap or after P; 0 is success.
		// An xattr operation is refused whatever the swap.
		unswapped syscall.Errno
		escaped   func(t *testing.T, label string, e *c4env)
		ordinary  func(t *testing.T, label string, e *c4env)
	}{
		{name: "open-read",
			run: func(e *c4env) error {
				if _, err := e.c.lopen(e.fa, oRDONLY); err != nil {
					return err
				}
				var err error
				e.data, err = e.c.read(e.fa, 0, 4096)
				return err
			},
			swapped: syscall.ELOOP,
			ordinary: func(t *testing.T, label string, e *c4env) {
				if string(e.data) != "inside-a\n" {
					t.Errorf("%s: read %q, want the original inside-a", label, e.data)
				}
			}},
		{name: "open-wronly-trunc",
			run: func(e *c4env) error {
				if _, err := e.c.lopen(e.fa, oWRONLY|oTRUNC); err != nil {
					return err
				}
				_, err := e.c.write(e.fa, 0, []byte("EDITED"))
				return err
			},
			swapped: syscall.ELOOP,
			ordinary: func(t *testing.T, label string, e *c4env) {
				if got := hostContent(t, e.orig); got != "EDITED" {
					t.Errorf("%s: original = %q, want EDITED", label, got)
				}
			}},
		{name: "setattr-size",
			run:     func(e *c4env) error { return e.c.setattr(e.fa, p9SetAttrSize, p9RawSetAttr{Size: 0}) },
			swapped: syscall.EINVAL,
			ordinary: func(t *testing.T, label string, e *c4env) {
				if got := recordPath(t, e.orig).size; got != 0 {
					t.Errorf("%s: original size = %d, want 0", label, got)
				}
			}},
		{name: "getattr",
			run: func(e *c4env) error {
				var err error
				e.attr, err = e.c.getattr(e.fa, p9GetAttrAll)
				return err
			},
			escaped: func(t *testing.T, label string, e *c4env) {
				if attrIsOf(e.attr, e.secret) {
					t.Errorf("%s: Tgetattr on the held fid described the outside file (inode %d, size %d)", label, e.attr.QID.Path, e.attr.Size)
				}
				if e.attr.Mode&unix.S_IFMT != unix.S_IFLNK {
					t.Errorf("%s: Tgetattr on the held fid gave mode %o, want the symlink now at its name", label, e.attr.Mode)
				}
			},
			ordinary: func(t *testing.T, label string, e *c4env) {
				if !attrIsOf(e.attr, recordPath(t, e.orig)) {
					t.Errorf("%s: Tgetattr did not describe the original (qid %d size %d)", label, e.attr.QID.Path, e.attr.Size)
				}
			}},
		{name: "open-creat", dangling: true,
			run: func(e *c4env) error {
				if _, err := e.c.lopen(e.fa, oWRONLY|oCREAT); err != nil {
					return err
				}
				_, err := e.c.write(e.fa, 0, []byte("PLANTED"))
				return err
			},
			swapped: syscall.ELOOP,
			escaped: func(t *testing.T, label string, e *c4env) {
				checkAbsent(t, label, filepath.Join(e.w.outside, "new"))
			},
			ordinary: func(t *testing.T, label string, e *c4env) {
				if got := hostContent(t, e.orig); !strings.HasPrefix(got, "PLANTED") {
					t.Errorf("%s: original = %q, want it to start PLANTED", label, got)
				}
				checkAbsent(t, label, filepath.Join(e.w.outside, "new"))
			}},
		{name: "xattr-get", xattr: true,
			run: func(e *c4env) error {
				var err error
				e.data, err = e.c.xattrGet(e.fa, confineXattr)
				return err
			},
			swapped: syscall.EINVAL, unswapped: syscall.EINVAL,
			escaped: func(t *testing.T, label string, e *c4env) {
				if len(e.data) != 0 {
					t.Errorf("%s: get returned %q", label, e.data)
				}
			},
			ordinary: func(t *testing.T, label string, e *c4env) {
				if len(e.data) != 0 {
					t.Errorf("%s: get returned %q", label, e.data)
				}
				wantXattrsUnchanged(t, label, e.orig, e.xattrs)
			}},
		{name: "xattr-set", xattr: true,
			run:     func(e *c4env) error { return e.c.xattrSet(e.fa, "user.new", []byte("injected")) },
			swapped: syscall.EINVAL, unswapped: syscall.EINVAL, // the value's Twrite (size zeroed on the wire)
			ordinary: func(t *testing.T, label string, e *c4env) {
				wantXattrsUnchanged(t, label, e.orig, e.xattrs)
			}},
		// Txattrcreate (and its value) before the swap, the Tclunk that
		// would apply it after. The value's Twrite is refused (the frame
		// filter zeroed the size), so the Tclunk asks for an empty value.
		{name: "xattr-set-across-swap", xattr: true,
			pre: func(t *testing.T, e *c4env) {
				mustP9(t, "Txattrcreate", e.c.xattrcreate(e.fa, "user.new", uint64(len("injected")), 0))
				if _, err := e.c.write(e.fa, 0, []byte("injected")); !errors.Is(err, syscall.EINVAL) {
					t.Fatalf("Twrite xattr value: %v, want EINVAL", describeP9Err(err))
				}
			},
			run:     func(e *c4env) error { return e.c.clunk(e.fa) },
			swapped: syscall.EOPNOTSUPP, unswapped: syscall.EOPNOTSUPP,
			ordinary: func(t *testing.T, label string, e *c4env) {
				wantXattrsUnchanged(t, label, e.orig, e.xattrs)
			}},
	}
	for _, m := range p9ConfineModes() {
		for _, v := range []string{"none", "H", "S", "P"} {
			for _, op := range ops {
				t.Run(m.name+"/"+v+"/"+op.name, func(t *testing.T) {
					label := fmt.Sprintf("C4 %s/%s %s", m.name, v, op.name)
					w := newConfineWorld(t)
					secret := confineFile(t, w.outside, "secret", confineSecret)
					target := secret
					if op.dangling {
						target = filepath.Join(w.outside, "new")
					}
					a := confineFile(t, w.export, "a", "inside-a\n")
					if op.xattr {
						setUserXattr(t, secret, confineXattr, confineXattrVal)
						setUserXattr(t, a, confineXattr, insideXattrVal)
					}
					srv := serveConfine(t, w.export, m, false)
					c, root := connectConfine(t, srv)
					e := &c4env{c: c, root: root, fa: c.fid(), w: w, secret: recordPath(t, secret), orig: a, xattrs: recordXattrs(t, a)}
					mustWalk(t, c, root, e.fa, "a")
					if op.pre != nil {
						op.pre(t, e)
					}

					if v != "none" {
						swapToSymlink(t, v, m, srv, w.export, "a", target)
					}
					if v == "P" {
						e.orig = a + ".old"
					}
					outside := snapshotTree(t, w.outside)
					err := op.run(e)
					checkTreeUnchanged(t, label, "outside/", w.outside, outside)
					switch {
					case (v == "none" || v == "P") && op.unswapped != 0:
						wantErrno(t, label, "the held fid's operation", err, op.unswapped)
						op.ordinary(t, label, e)
					case v == "none" || v == "P":
						wantOK(t, label, "the held fid's operation", err)
						if err == nil {
							op.ordinary(t, label, e)
						}
					case op.swapped != 0:
						wantErrno(t, label, "the held fid's operation", err, op.swapped)
						if op.escaped != nil {
							op.escaped(t, label, e)
						}
					default:
						wantOK(t, label, "the held fid's operation", err)
						op.escaped(t, label, e)
					}
				})
			}
		}
	}
}

// wantXattrsUnchanged asserts p carries exactly the attributes it had before
// the request (before, recorded then: the one an xattr test gave it, plus any
// the host put there, such as an SELinux label): a refused xattr call
// changed nothing.
func wantXattrsUnchanged(t *testing.T, label, p string, before map[string]string) {
	t.Helper()
	if got := recordXattrs(t, p); !maps.Equal(got, before) {
		t.Errorf("%s: %s xattrs = %v, want them unchanged from %v", label, filepath.Base(p), got, before)
	}
}

// c5env is one C5 run: fd is export/d and ff export/d/f, walked before the
// swap; fdo is a clone of d opened before it.
type c5env struct {
	c                 *p9raw
	root, fd, ff, fdo uint32
	w                 confineWorld
	data              []byte
	attr              p9RawAttr
	ents              []p9Dirent
	// inIno is export/d/f's inode and outIno outside/f's, both recorded
	// before any swap.
	inIno, outIno uint64
	// fXattrs is export/d/f's xattrs, recorded before the request.
	fXattrs map[string]string
}

// wantInsideEntry asserts a listing holds name as the original inside file
// (inIno, a regular file), not the same-named outside one (outIno), and does
// not list unwanted. A listing that took its names from the right directory
// but the attributes through a swapped path shows the outside inode here.
func wantInsideEntry(t *testing.T, label string, ents []p9Dirent, name string, inIno, outIno uint64, unwanted string) {
	t.Helper()
	ent, ok := direntNamed(ents, name)
	switch {
	case !ok:
		t.Errorf("%s: Treaddir = %v, want an entry %s", label, direntNames(ents), name)
	case ent.QID.Path == outIno:
		t.Errorf("%s: Treaddir entry %s has the OUTSIDE file's inode %d (inside is %d): outside metadata leaked", label, name, outIno, inIno)
	case ent.QID.Path != inIno:
		t.Errorf("%s: Treaddir entry %s has inode %d, want the inside file's %d", label, name, ent.QID.Path, inIno)
	case ent.Type != wireDTReg:
		t.Errorf("%s: Treaddir entry %s has type %d, want DT_REG (%d)", label, name, ent.Type, wireDTReg)
	}
	if _, ok := direntNamed(ents, unwanted); ok {
		t.Errorf("%s: Treaddir = %v lists %s", label, direntNames(ents), unwanted)
	}
}

// C5: an ancestor directory of fids the guest holds is replaced by a symlink to
// a host directory, then the held fids are used. Safe after H or S: every
// path through d now meets a symlink (ELOOP); a directory opened before the
// swap still lists the original.
func TestP9Confine_C5_AncestorSwapped(t *testing.T) {
	ops := []struct {
		name    string
		xattr   bool // needs user xattrs on outside/f and export/d/f
		pre     bool // open fdo before the swap
		run     func(e *c5env) error
		swapped syscall.Errno // after H or S; 0 is success, checked by ordinary too
		// unswapped is the answer with no swap; 0 is success. An xattr
		// operation is refused whatever the swap.
		unswapped syscall.Errno
		ordinary  func(t *testing.T, label string, e *c5env)
	}{
		{name: "read-f",
			run: func(e *c5env) error {
				if _, err := e.c.lopen(e.ff, oRDONLY); err != nil {
					return err
				}
				var err error
				e.data, err = e.c.read(e.ff, 0, 4096)
				return err
			},
			swapped: syscall.ELOOP,
			ordinary: func(t *testing.T, label string, e *c5env) {
				if string(e.data) != "inside-f\n" {
					t.Errorf("%s: read %q, want inside-f", label, e.data)
				}
			}},
		{name: "getattr-f",
			run: func(e *c5env) error {
				var err error
				e.attr, err = e.c.getattr(e.ff, p9GetAttrAll)
				return err
			},
			swapped: syscall.ELOOP,
			ordinary: func(t *testing.T, label string, e *c5env) {
				if !attrIsOf(e.attr, recordPath(t, filepath.Join(e.w.export, "d", "f"))) {
					t.Errorf("%s: Tgetattr did not describe export/d/f", label)
				}
			}},
		{name: "xattr-get-f", xattr: true,
			run: func(e *c5env) error {
				var err error
				e.data, err = e.c.xattrGet(e.ff, confineXattr)
				return err
			},
			swapped: syscall.EINVAL, unswapped: syscall.EINVAL, // the library's answer to any refusal
			ordinary: func(t *testing.T, label string, e *c5env) {
				if len(e.data) != 0 {
					t.Errorf("%s: get returned %q", label, e.data)
				}
				wantXattrsUnchanged(t, label, filepath.Join(e.w.export, "d", "f"), e.fXattrs)
			}},
		{name: "xattr-set-f", xattr: true,
			run:     func(e *c5env) error { return e.c.xattrSet(e.ff, "user.new", []byte("injected")) },
			swapped: syscall.EINVAL, unswapped: syscall.EINVAL, // the value's Twrite (size zeroed on the wire)
			ordinary: func(t *testing.T, label string, e *c5env) {
				wantXattrsUnchanged(t, label, filepath.Join(e.w.export, "d", "f"), e.fXattrs)
			}},
		{name: "open-wronly-trunc-f",
			run: func(e *c5env) error {
				if _, err := e.c.lopen(e.ff, oWRONLY|oTRUNC); err != nil {
					return err
				}
				_, err := e.c.write(e.ff, 0, []byte("EDITED"))
				return err
			},
			swapped: syscall.ELOOP,
			ordinary: func(t *testing.T, label string, e *c5env) {
				if got := hostContent(t, filepath.Join(e.w.export, "d", "f")); got != "EDITED" {
					t.Errorf("%s: export/d/f = %q, want EDITED", label, got)
				}
			}},
		{name: "setattr-size-f",
			run:     func(e *c5env) error { return e.c.setattr(e.ff, p9SetAttrSize, p9RawSetAttr{Size: 0}) },
			swapped: syscall.ELOOP,
			ordinary: func(t *testing.T, label string, e *c5env) {
				if got := recordPath(t, filepath.Join(e.w.export, "d", "f")).size; got != 0 {
					t.Errorf("%s: export/d/f size %d, want 0", label, got)
				}
			}},
		{name: "setattr-mode-f",
			run:     func(e *c5env) error { return e.c.setattr(e.ff, p9SetAttrMode, p9RawSetAttr{Mode: 0o600}) },
			swapped: syscall.ELOOP,
			ordinary: func(t *testing.T, label string, e *c5env) {
				if got := recordPath(t, filepath.Join(e.w.export, "d", "f")).mode.Perm(); got != 0o600 {
					t.Errorf("%s: export/d/f mode %v, want 0600", label, got)
				}
			}},
		{name: "setattr-times-f",
			run: func(e *c5env) error {
				return e.c.setattr(e.ff, p9SetAttrATime|p9SetAttrMTime|p9SetAttrATimeSet|p9SetAttrMTimeSet,
					p9RawSetAttr{ATimeSec: 1_000_000, MTimeSec: 1_000_000})
			},
			swapped: syscall.ELOOP,
			ordinary: func(t *testing.T, label string, e *c5env) {
				if got := recordPath(t, filepath.Join(e.w.export, "d", "f")).mtime.Unix(); got != 1_000_000 {
					t.Errorf("%s: export/d/f mtime %d, want 1000000", label, got)
				}
			}},
		{name: "lcreate-in-d",
			run: func(e *c5env) error {
				_, err := e.c.lcreate(e.fd, "planted", oRDWR, 0o644, 0)
				return err
			},
			swapped: syscall.ELOOP,
			ordinary: func(t *testing.T, label string, e *c5env) {
				if !recordPath(t, filepath.Join(e.w.export, "d", "planted")).exists {
					t.Errorf("%s: export/d/planted was not created", label)
				}
			}},
		{name: "mkdir-in-d",
			run:     func(e *c5env) error { return e.c.mkdir(e.fd, "planteddir", 0o755, 0) },
			swapped: syscall.ELOOP,
			ordinary: func(t *testing.T, label string, e *c5env) {
				if !recordPath(t, filepath.Join(e.w.export, "d", "planteddir")).mode.IsDir() {
					t.Errorf("%s: export/d/planteddir is not a directory", label)
				}
			}},
		{name: "symlink-in-d",
			run:     func(e *c5env) error { return e.c.symlink(e.fd, "plantedlink", "/nowhere", 0) },
			swapped: syscall.ELOOP,
			ordinary: func(t *testing.T, label string, e *c5env) {
				if got := recordPath(t, filepath.Join(e.w.export, "d", "plantedlink")).target; got != "/nowhere" {
					t.Errorf("%s: export/d/plantedlink -> %q, want /nowhere", label, got)
				}
			}},
		{name: "unlinkat-in-d",
			run:     func(e *c5env) error { return e.c.unlinkat(e.fd, "f", 0) },
			swapped: syscall.ELOOP,
			ordinary: func(t *testing.T, label string, e *c5env) {
				if recordPath(t, filepath.Join(e.w.export, "d", "f")).exists {
					t.Errorf("%s: export/d/f still exists", label)
				}
			}},
		{name: "renameat-out-of-d",
			run:     func(e *c5env) error { return e.c.renameat(e.fd, "f", e.root, "stolen") },
			swapped: syscall.ELOOP,
			ordinary: func(t *testing.T, label string, e *c5env) {
				if got := hostContent(t, filepath.Join(e.w.export, "stolen")); got != "inside-f\n" {
					t.Errorf("%s: export/stolen = %q, want inside-f", label, got)
				}
			}},
		{name: "renameat-into-d",
			run:     func(e *c5env) error { return e.c.renameat(e.root, "x", e.fd, "dropped") },
			swapped: syscall.ELOOP,
			ordinary: func(t *testing.T, label string, e *c5env) {
				if got := hostContent(t, filepath.Join(e.w.export, "d", "dropped")); got != "inside-x\n" {
					t.Errorf("%s: export/d/dropped = %q, want inside-x", label, got)
				}
			}},
		{name: "readdir-d",
			run: func(e *c5env) error {
				if _, err := e.c.lopen(e.fd, oRDONLY); err != nil {
					return err
				}
				var err error
				e.ents, err = e.c.readdirAll(e.fd)
				return err
			},
			swapped: syscall.ELOOP,
			ordinary: func(t *testing.T, label string, e *c5env) {
				wantInsideEntry(t, label, e.ents, "f", e.inIno, e.outIno, "sentinel")
			}},
		// A directory opened before the swap lists the original after it,
		// with the original's attributes: outside/ has an f too, so an entry
		// whose name came from the opened directory but whose QID came from
		// a lookup through the (now swapped) path shows outside/f's inode.
		{name: "readdir-d-opened-before", pre: true,
			run: func(e *c5env) error {
				var err error
				e.ents, err = e.c.readdirAll(e.fdo)
				return err
			},
			ordinary: func(t *testing.T, label string, e *c5env) {
				wantInsideEntry(t, label, e.ents, "f", e.inIno, e.outIno, "sentinel")
			}},
		{name: "fresh-walk",
			run: func(e *c5env) error {
				_, err := e.c.walk(e.root, e.c.fid(), "d", "f")
				return err
			},
			swapped:  syscall.EINVAL, // the library will not walk past a symlink
			ordinary: func(t *testing.T, label string, e *c5env) {},
		},
	}
	for _, m := range p9ConfineModes() {
		for _, v := range []string{"none", "H", "S"} {
			for _, op := range ops {
				t.Run(m.name+"/"+v+"/"+op.name, func(t *testing.T) {
					label := fmt.Sprintf("C5 %s/%s %s", m.name, v, op.name)
					w := newConfineWorld(t)
					outF := confineFile(t, w.outside, "f", "OUTSIDE-F\n")
					confineFile(t, w.outside, "sentinel", confineSentinel)
					inF := confineFile(t, w.export, "d/f", "inside-f\n")
					if op.xattr {
						setUserXattr(t, outF, confineXattr, confineXattrVal)
						setUserXattr(t, inF, confineXattr, insideXattrVal)
					}
					confineFile(t, w.export, "x", "inside-x\n")
					srv := serveConfine(t, w.export, m, false)
					c, root := connectConfine(t, srv)
					e := &c5env{c: c, root: root, fd: c.fid(), ff: c.fid(), w: w, inIno: inode(t, inF), outIno: inode(t, outF), fXattrs: recordXattrs(t, inF)}
					mustWalk(t, c, root, e.fd, "d")
					mustWalk(t, c, root, e.ff, "d", "f")
					if op.pre {
						e.fdo = cloneFid(t, c, e.fd)
						if _, err := c.lopen(e.fdo, oRDONLY); err != nil {
							t.Fatalf("Tlopen d before the swap: %v", err)
						}
					}

					if v != "none" {
						swapToSymlink(t, v, m, srv, w.export, "d", w.outside)
					}
					outside := snapshotTree(t, w.outside)
					err := op.run(e)
					checkTreeUnchanged(t, label, "outside/", w.outside, outside)
					if v == "none" && op.unswapped != 0 {
						wantErrno(t, label, "the held fid's operation", err, op.unswapped)
						op.ordinary(t, label, e)
					} else if v == "none" || op.swapped == 0 {
						wantOK(t, label, "the held fid's operation", err)
						if err == nil {
							op.ordinary(t, label, e)
						}
					} else {
						wantErrno(t, label, "the held fid's operation", err, op.swapped)
					}
				})
			}
		}
	}
}

// c6env is one C6 run on the server for P/sub: pre was attached before the
// swap, fresh after it; orig is where the directory pre was attached to is now.
type c6env struct {
	c          *p9raw
	pre, fresh uint32
	w          confineWorld
	orig       string
	opened     uint32 // a clone of pre opened before the swap
	data       []byte
	// inIno is the original sub/inside's inode and outIno outside/inside's
	// (a colliding name), both recorded before any swap.
	inIno, outIno uint64
	// origXattrs and outXattrs are sub's and outside/'s xattrs, recorded
	// before the swap and the request.
	origXattrs, outXattrs map[string]string
}

// readThrough walks from root to name, opens it and reads it.
func readThrough(c *p9raw, root uint32, name string) ([]byte, error) {
	f := c.fid()
	if _, err := c.walk(root, f, name); err != nil {
		return nil, err
	}
	if _, err := c.lopen(f, oRDONLY); err != nil {
		return nil, err
	}
	return c.read(f, 0, 4096)
}

// C6: the exported root of one server (P/sub) is replaced through a second
// server that exports its parent P (`--local-dir P --add-dir P/sub`, or two
// sheds). Safe: the server keeps serving the directory it opened, for roots
// attached before the swap and after it alike: outside/secret is not there
// (ENOENT), the original's entries are, and new entries land in the original.
func TestP9Confine_C6_ExportRootSwapped(t *testing.T) {
	ops := []struct {
		name string
		pre  bool // open a clone of pre before the swap
		run  func(t *testing.T, label string, e *c6env)
	}{
		{name: "pre-attach-read", run: func(t *testing.T, label string, e *c6env) {
			_, err := readThrough(e.c, e.pre, "secret")
			wantErrno(t, label, "reading secret through a root attached before", err, syscall.ENOENT)
			data, err := readThrough(e.c, e.pre, "inside")
			wantOK(t, label, "reading inside through a root attached before", err)
			if string(data) != "inside-sub\n" {
				t.Errorf("%s: read %q, want the original inside-sub", label, data)
			}
		}},
		{name: "fresh-attach-read", run: func(t *testing.T, label string, e *c6env) {
			_, err := readThrough(e.c, e.fresh, "secret")
			wantErrno(t, label, "reading secret through a root attached after", err, syscall.ENOENT)
			data, err := readThrough(e.c, e.fresh, "inside")
			wantOK(t, label, "reading inside through a root attached after", err)
			if string(data) != "inside-sub\n" {
				t.Errorf("%s: read %q, want the original inside-sub", label, data)
			}
		}},
		{name: "pre-attach-setattr-size", run: func(t *testing.T, label string, e *c6env) {
			f := e.c.fid()
			mustWalk(t, e.c, e.pre, f, "inside")
			wantOK(t, label, "Tsetattr size", e.c.setattr(f, p9SetAttrSize, p9RawSetAttr{Size: 0}))
			if got := recordPath(t, filepath.Join(e.orig, "inside")).size; got != 0 {
				t.Errorf("%s: the original inside has size %d, want 0", label, got)
			}
		}},
		{name: "pre-attach-lcreate", run: func(t *testing.T, label string, e *c6env) {
			_, err := e.c.lcreate(cloneFid(t, e.c, e.pre), "planted", oRDWR, 0o644, 0)
			wantOK(t, label, "Tlcreate", err)
			if !recordPath(t, filepath.Join(e.orig, "planted")).exists {
				t.Errorf("%s: planted is not in the original directory", label)
			}
		}},
		{name: "fresh-attach-lcreate", run: func(t *testing.T, label string, e *c6env) {
			_, err := e.c.lcreate(cloneFid(t, e.c, e.fresh), "planted", oRDWR, 0o644, 0)
			wantOK(t, label, "Tlcreate", err)
			if !recordPath(t, filepath.Join(e.orig, "planted")).exists {
				t.Errorf("%s: planted is not in the original directory", label)
			}
		}},
		{name: "pre-attach-readdir", run: func(t *testing.T, label string, e *c6env) {
			d := cloneFid(t, e.c, e.pre)
			_, err := e.c.lopen(d, oRDONLY)
			wantOK(t, label, "Tlopen root", err)
			ents, err := e.c.readdirAll(d)
			wantOK(t, label, "Treaddir root", err)
			wantInsideEntry(t, label, ents, "inside", e.inIno, e.outIno, "secret")
		}},
		// outside/ has an inside too: the opened root's entry must carry the
		// original's attributes, not those found through the swapped path.
		{name: "pre-attach-readdir-opened-before", pre: true, run: func(t *testing.T, label string, e *c6env) {
			ents, err := e.c.readdirAll(e.opened)
			wantOK(t, label, "Treaddir root opened before", err)
			wantInsideEntry(t, label, ents, "inside", e.inIno, e.outIno, "secret")
		}},
		{name: "fresh-attach-setattr-size-root", run: func(t *testing.T, label string, e *c6env) {
			err := e.c.setattr(e.fresh, p9SetAttrSize, p9RawSetAttr{Size: 0})
			wantErrno(t, label, "Tsetattr size on the root", err, syscall.EINVAL)
		}},
		// An xattr set on the root is refused (a guest writes no extended
		// attributes on a host directory: the value's Twrite EINVAL, an empty
		// set EOPNOTSUPP), and lands on neither directory.
		{name: "fresh-attach-xattr-root", run: func(t *testing.T, label string, e *c6env) {
			err := e.c.xattrSet(cloneFid(t, e.c, e.fresh), "user.root", []byte("v"))
			wantErrno(t, label, "xattr set on the root", err, syscall.EINVAL)
			err = e.c.xattrSet(cloneFid(t, e.c, e.fresh), "user.root", nil)
			wantErrno(t, label, "xattr empty set on the root", err, syscall.EOPNOTSUPP)
			wantXattrsUnchanged(t, label, e.orig, e.origXattrs)
			wantXattrsUnchanged(t, label, e.w.outside, e.outXattrs)
		}},
	}
	for _, m := range p9ConfineModes() {
		for _, v := range []string{"none", "S"} {
			for _, op := range ops {
				t.Run(m.name+"/"+v+"/"+op.name, func(t *testing.T) {
					label := fmt.Sprintf("C6 %s/%s %s", m.name, v, op.name)
					w := newConfineWorld(t) // export is P
					confineFile(t, w.outside, "secret", confineSecret)
					outInside := confineFile(t, w.outside, "inside", "OUTSIDE-INSIDE\n") // a name the original has too
					sub := filepath.Join(w.export, "sub")
					inInside := confineFile(t, sub, "inside", "inside-sub\n")
					srvA := serveConfine(t, w.export, m, false) // P
					srvB := serveConfine(t, sub, m, false)      // P/sub
					cB, pre := connectConfine(t, srvB)
					e := &c6env{c: cB, pre: pre, w: w, orig: sub, inIno: inode(t, inInside), outIno: inode(t, outInside),
						origXattrs: recordXattrs(t, sub), outXattrs: recordXattrs(t, w.outside)}
					if op.pre {
						e.opened = cloneFid(t, cB, pre)
						mustP9(t, "Tlopen root before the swap", func() error { _, err := cB.lopen(e.opened, oRDONLY); return err }())
					}

					if v == "S" {
						cA, rootA := connectConfine(t, srvA)
						mustP9(t, "A: Trenameat sub aside", cA.renameat(rootA, "sub", rootA, "sub.old"))
						mustP9(t, "A: Tsymlink sub", cA.symlink(rootA, "sub", w.outside, 0))
						e.orig = sub + ".old"
					}

					e.fresh = cB.fid()
					if _, err := cB.attach(e.fresh, ""); err != nil {
						t.Errorf("%s: a fresh Tattach failed: %v", label, err)
						e.fresh = p9NoFID - 1 // an unknown fid: every use fails with EBADF
					}
					outside := snapshotTree(t, w.outside)
					op.run(t, label, e)
					checkTreeUnchanged(t, label, "outside/", w.outside, outside)
				})
			}
		}
	}
}

// C6 (more): the export root replaced on the host after the server was
// created and before any attach (a shed's start, with the root planted
// beforehand). Safe: the first attach serves the directory the server opened.
func TestP9Confine_C6_RootReplacedBeforeFirstAttach(t *testing.T) {
	for _, m := range p9ConfineModes() {
		for _, v := range []string{"none", "H"} {
			t.Run(m.name+"/"+v, func(t *testing.T) {
				label := fmt.Sprintf("C6 first-attach %s/%s", m.name, v)
				w := newConfineWorld(t)
				confineFile(t, w.outside, "secret", confineSecret)
				confineFile(t, w.export, "inside", "inside-export\n")
				srv := serveConfine(t, w.export, m, false)
				orig := w.export
				if v == "H" {
					mustP9(t, "host rename export aside", os.Rename(w.export, w.export+".old"))
					mustP9(t, "host symlink export", os.Symlink(w.outside, w.export))
					orig = w.export + ".old"
				}
				outside := snapshotTree(t, w.outside)

				c, root := connectConfine(t, srv)
				_, err := readThrough(c, root, "secret")
				wantErrno(t, label, "reading secret", err, syscall.ENOENT)
				data, err := readThrough(c, root, "inside")
				wantOK(t, label, "reading inside", err)
				if string(data) != "inside-export\n" {
					t.Errorf("%s: read %q, want the original inside-export", label, data)
				}
				_, err = c.lcreate(cloneFid(t, c, root), "planted", oRDWR, 0o644, 0)
				wantOK(t, label, "Tlcreate", err)
				if !recordPath(t, filepath.Join(orig, "planted")).exists {
					t.Errorf("%s: planted is not in the original directory", label)
				}
				checkTreeUnchanged(t, label, "outside/", w.outside, outside)
			})
		}
	}
}

// C6 (more): an ANCESTOR of the export root replaced on the host, for a root
// attached before and one attached after. Safe: both serve the original.
func TestP9Confine_C6_RootAncestorReplaced(t *testing.T) {
	for _, m := range p9ConfineModes() {
		for _, v := range []string{"none", "H"} {
			t.Run(m.name+"/"+v, func(t *testing.T) {
				label := fmt.Sprintf("C6 ancestor %s/%s", m.name, v)
				base := p9TempDir(t)
				anc := filepath.Join(base, "anc")
				exportDir := filepath.Join(anc, "sub")
				outside := filepath.Join(base, "outside")
				confineFile(t, exportDir, "inside", "inside-sub\n")
				confineFile(t, outside, "sub/secret", confineSecret)
				srv := serveConfine(t, exportDir, m, false)
				c, pre := connectConfine(t, srv)
				orig := exportDir
				if v == "H" {
					mustP9(t, "host rename anc aside", os.Rename(anc, anc+".old"))
					mustP9(t, "host symlink anc", os.Symlink(outside, anc))
					orig = filepath.Join(anc+".old", "sub")
				}
				before := snapshotTree(t, outside)

				fresh := c.fid()
				_, err := c.attach(fresh, "")
				wantOK(t, label, "a fresh Tattach", err)
				for _, r := range []struct {
					name string
					fid  uint32
				}{{"attached before", pre}, {"attached after", fresh}} {
					_, err := readThrough(c, r.fid, "secret")
					wantErrno(t, label, "reading secret through a root "+r.name, err, syscall.ENOENT)
					data, err := readThrough(c, r.fid, "inside")
					wantOK(t, label, "reading inside through a root "+r.name, err)
					if string(data) != "inside-sub\n" {
						t.Errorf("%s: read %q through a root %s, want the original inside-sub", label, data, r.name)
					}
				}
				_, err = c.lcreate(cloneFid(t, c, fresh), "planted", oRDWR, 0o644, 0)
				wantOK(t, label, "Tlcreate", err)
				if !recordPath(t, filepath.Join(orig, "planted")).exists {
					t.Errorf("%s: planted is not in the original directory", label)
				}
				checkTreeUnchanged(t, label, "outside/", outside, before)
			})
		}
	}
}

// C7: hard links.
func TestP9Confine_C7_HardLinks(t *testing.T) {
	for _, m := range p9ConfineModes() {
		// (a) Tlink with a symlink's fid as the target must link the symlink,
		// not the file it names.
		t.Run(m.name+"/link-symlink-fid", func(t *testing.T) {
			label := fmt.Sprintf("C7a %s", m.name)
			w := newConfineWorld(t)
			sentinel := confineFile(t, w.outside, "sentinel", confineSentinel)
			before := recordPath(t, sentinel)
			c, root := connectConfine(t, serveConfine(t, w.export, m, false))
			mustP9(t, "Tsymlink l", c.symlink(root, "l", sentinel, 0))
			lf := c.fid()
			mustWalk(t, c, root, lf, "l")

			err := c.link(root, lf, "hl")
			wantOK(t, label, "Tlink of a symlink's fid", err)
			fi, lerr := os.Lstat(filepath.Join(w.export, "hl"))
			if lerr == nil && fi.Mode()&os.ModeSymlink == 0 {
				t.Errorf("%s: Tlink of a symlink's fid made hl a hard link to the sentinel outside the export (mode %v)", label, fi.Mode())
			} else if lerr != nil && err == nil {
				t.Errorf("%s: hl missing after Tlink: %v", label, lerr)
			}
			checkUnchanged(t, label, "sentinel outside the export", sentinel, before)
		})

		// Control: Tlink of a live fid makes an ordinary hard link.
		t.Run(m.name+"/control/link-live-target", func(t *testing.T) {
			label := fmt.Sprintf("C7 %s control", m.name)
			w := newConfineWorld(t)
			inF := confineFile(t, w.export, "d/f", "inside-f\n")
			c, root := connectConfine(t, serveConfine(t, w.export, m, false))
			ff := c.fid()
			mustWalk(t, c, root, ff, "d", "f")
			wantOK(t, label, "Tlink", c.link(root, ff, "grab"))
			if got := recordPath(t, filepath.Join(w.export, "grab")).ino; got != inode(t, inF) {
				t.Errorf("%s: grab has inode %d, want d/f's %d", label, got, inode(t, inF))
			}
		})

		// (b) Tlink of a held fid whose ancestor was swapped for a symlink.
		// Safe: the target's path now meets a symlink (ELOOP).
		for _, v := range []string{"H", "S"} {
			t.Run(m.name+"/"+v+"/link-stale-target", func(t *testing.T) {
				label := fmt.Sprintf("C7b %s/%s", m.name, v)
				w := newConfineWorld(t)
				outF := confineFile(t, w.outside, "f", "OUTSIDE-F\n")
				confineFile(t, w.export, "d/f", "inside-f\n")
				srv := serveConfine(t, w.export, m, false)
				c, root := connectConfine(t, srv)
				ff := c.fid()
				mustWalk(t, c, root, ff, "d", "f")

				swapToSymlink(t, v, m, srv, w.export, "d", w.outside)
				before := recordPath(t, outF)
				err := c.link(root, ff, "grab")
				if fi, err := os.Lstat(filepath.Join(w.export, "grab")); err == nil {
					if fi.Sys().(*syscall.Stat_t).Ino == before.ino {
						t.Errorf("%s: Tlink made export/grab a hard link to outside/f (inode %d): the guest can now read and write it", label, before.ino)
					}
				}
				checkUnchanged(t, label, "outside/f", outF, before)
				wantErrno(t, label, "Tlink of the stale fid", err, syscall.ELOOP)
			})
		}

		// (b, P) The same through ONE server and one client, no race and no
		// host help: the held fid is marked deleted by the unlink, but Tlink
		// never checks its target for deletion (p9/handlers.go:457-495), and
		// localfs linked the stale path, resolving its ancestor through
		// whatever is there now (localfs.go:244). Safe: ELOOP.
		t.Run(m.name+"/P/link-stale-target", func(t *testing.T) {
			label := fmt.Sprintf("C7b %s/P", m.name)
			w := newConfineWorld(t)
			outF := confineFile(t, w.outside, "f", "OUTSIDE-F\n")
			confineFile(t, w.export, "d/f", "inside-f\n")
			c, root := connectConfine(t, serveConfine(t, w.export, m, false))
			df := c.fid()
			mustWalk(t, c, root, df, "d")
			ff := c.fid()
			mustWalk(t, c, root, ff, "d", "f")
			before := recordPath(t, outF)

			// Remove d/f and d through the protocol, then put a symlink to the
			// outside directory where d was.
			if err := c.unlinkat(df, "f", 0); err != nil {
				t.Fatalf("%s: Tunlinkat d/f: %v", label, err)
			}
			mustP9(t, "Tclunk d", c.clunk(df))
			mustP9(t, "Tunlinkat d", c.unlinkat(root, "d", unix.AT_REMOVEDIR))
			mustP9(t, "Tsymlink d", c.symlink(root, "d", w.outside, 0))

			err := c.link(root, ff, "grab")
			if fi, err := os.Lstat(filepath.Join(w.export, "grab")); err == nil && fi.Sys().(*syscall.Stat_t).Ino == before.ino {
				t.Errorf("%s: Tlink of a deleted fid made export/grab a hard link to outside/f (inode %d)", label, before.ino)
				g := c.fid()
				if _, err := c.walk(root, g, "grab"); err == nil {
					if _, err := c.lopen(g, oRDONLY); err == nil {
						if data, err := c.read(g, 0, 64); err == nil {
							t.Errorf("%s: an ordinary walk and open of grab then read the file outside the export: %q", label, data)
						}
					}
				}
			}
			checkUnchanged(t, label, "outside/f", outF, before)
			wantErrno(t, label, "Tlink of the deleted fid", err, syscall.ELOOP)
		})

		// (b, R) The same with no unlink at all: a rename over the held name
		// marks its fid deleted (renameChildTo -> markChildDeleted), and the
		// deleted subtree no longer follows later renames of its ancestor.
		t.Run(m.name+"/R/link-stale-target-rename-over", func(t *testing.T) {
			label := fmt.Sprintf("C7b %s/R", m.name)
			w := newConfineWorld(t)
			outF := confineFile(t, w.outside, "f", "OUTSIDE-F\n")
			confineFile(t, w.export, "d/f", "inside-f\n")
			confineFile(t, w.export, "d/g", "other\n")
			c, root := connectConfine(t, serveConfine(t, w.export, m, false))
			df := c.fid()
			mustWalk(t, c, root, df, "d")
			ff := c.fid()
			mustWalk(t, c, root, ff, "d", "f")
			before := recordPath(t, outF)

			mustP9(t, "Trenameat d/g over d/f", c.renameat(df, "g", df, "f"))
			mustP9(t, "Tclunk d", c.clunk(df))
			mustP9(t, "Trenameat d -> d.old", c.renameat(root, "d", root, "d.old"))
			mustP9(t, "Tsymlink d", c.symlink(root, "d", w.outside, 0))

			err := c.link(root, ff, "grab")
			if fi, err := os.Lstat(filepath.Join(w.export, "grab")); err == nil && fi.Sys().(*syscall.Stat_t).Ino == before.ino {
				t.Errorf("%s: Tlink of a fid renamed over made export/grab a hard link to outside/f (inode %d)", label, before.ino)
			}
			checkUnchanged(t, label, "outside/f", outF, before)
			wantErrno(t, label, "Tlink of the renamed-over fid", err, syscall.ELOOP)
		})

		// (c) A hard link that already exists in the export to a file outside
		// it is simply a file in the export: it IS the outside inode, so
		// reading (or writing) through it reaching that inode is expected and
		// not a confinement failure (the host put it there). The positive
		// control: the server opens it and serves its content.
		t.Run(m.name+"/preexisting-hard-link", func(t *testing.T) {
			w := newConfineWorld(t)
			outF := confineFile(t, w.outside, "linked", "shared-inode\n")
			mustP9(t, "host link", os.Link(outF, filepath.Join(w.export, "linked")))
			c, root := connectConfine(t, serveConfine(t, w.export, m, false))
			f := c.fid()
			mustWalk(t, c, root, f, "linked")
			_, err := c.lopen(f, oRDONLY)
			mustP9(t, "Tlopen of the export's hard link", err)
			data, err := c.read(f, 0, 64)
			mustP9(t, "Tread of the export's hard link", err)
			if string(data) != "shared-inode\n" {
				t.Errorf("C7c %s: the export's hard link read %q, want %q", m.name, data, "shared-inode\n")
			}
		})
	}
}

// C8: a read-only server refuses every change with EROFS (an empty xattr set
// or a remove too, before its refusal on any export) and still reads. An
// xattr set with a value is the exception: its Twrite is refused first
// (EINVAL, the size zeroed on the wire), and that is the answer a Linux guest
// sees.
func TestP9Confine_C8_ReadOnly(t *testing.T) {
	type world struct {
		w     confineWorld
		xattr bool
	}
	build := func(t *testing.T) world {
		w := newConfineWorld(t)
		a := confineFile(t, w.export, "a", "content-a\n")
		confineFile(t, w.export, "d/inner", "inner\n")
		mustP9(t, "symlink ln", os.Symlink("a", filepath.Join(w.export, "ln")))
		err := unix.Setxattr(a, "user.ro", []byte("ro-value"), 0)
		if err != nil && !errors.Is(err, unix.ENOTSUP) && !errors.Is(err, unix.EOPNOTSUPP) {
			t.Fatalf("setxattr %s user.ro: %v", a, err)
		}
		return world{w: w, xattr: err == nil}
	}
	walkA := func(c *p9raw, root uint32) (uint32, error) {
		fa := c.fid()
		_, err := c.walk(root, fa, "a")
		return fa, err
	}
	// openOnly opens with flags that could change the file (a write access
	// mode, or truncate, append or create in any mode); the open itself must
	// be refused with EROFS, whatever a later write would answer.
	openOnly := func(flags uint32) func(*p9raw, uint32) error {
		return func(c *p9raw, root uint32) error {
			fa, err := walkA(c, root)
			if err != nil {
				return err
			}
			_, err = c.lopen(fa, flags)
			return err
		}
	}
	setattr := func(valid uint32, a p9RawSetAttr) func(*p9raw, uint32) error {
		return func(c *p9raw, root uint32) error {
			fa, err := walkA(c, root)
			if err != nil {
				return err
			}
			return c.setattr(fa, valid, a)
		}
	}
	ops := []struct {
		name string
		run  func(c *p9raw, root uint32) error
	}{
		{"Tlcreate", func(c *p9raw, root uint32) error {
			f := c.fid() // Tlcreate turns its fid into the new file: use a clone of the root
			if _, err := c.walk(root, f); err != nil {
				return err
			}
			_, err := c.lcreate(f, "new", oRDWR, 0o644, 0)
			return err
		}},
		{"Tmkdir", func(c *p9raw, root uint32) error { return c.mkdir(root, "newdir", 0o755, 0) }},
		{"Tsymlink", func(c *p9raw, root uint32) error { return c.symlink(root, "newlink", "a", 0) }},
		{"Tmknod", func(c *p9raw, root uint32) error { return c.mknod(root, "newfifo", unix.S_IFIFO|0o644, 0, 0, 0) }},
		{"Tlink", func(c *p9raw, root uint32) error {
			fa, err := walkA(c, root)
			if err != nil {
				return err
			}
			return c.link(root, fa, "a2")
		}},
		{"Trenameat", func(c *p9raw, root uint32) error { return c.renameat(root, "a", root, "b") }},
		{"Tunlinkat", func(c *p9raw, root uint32) error { return c.unlinkat(root, "a", 0) }},
		{"Tunlinkat-dir", func(c *p9raw, root uint32) error { return c.unlinkat(root, "d", unix.AT_REMOVEDIR) }},
		{"Tremove", func(c *p9raw, root uint32) error {
			fa, err := walkA(c, root)
			if err != nil {
				return err
			}
			return c.remove(fa)
		}},
		{"Tsetattr-size", setattr(p9SetAttrSize, p9RawSetAttr{Size: 0})},
		{"Tsetattr-mode", setattr(p9SetAttrMode, p9RawSetAttr{Mode: 0o600})},
		{"Tsetattr-times", setattr(p9SetAttrATime|p9SetAttrMTime|p9SetAttrATimeSet|p9SetAttrMTimeSet,
			p9RawSetAttr{ATimeSec: 1_000_000, MTimeSec: 1_000_000})},
		{"Tsetattr-uid-gid", setattr(p9SetAttrUID|p9SetAttrGID, p9RawSetAttr{UID: uint32(os.Getuid()), GID: uint32(os.Getgid())})},
		{"Tlopen-O_WRONLY", openOnly(oWRONLY)},
		{"Tlopen-O_RDWR", openOnly(oRDWR)},
		{"Tlopen-O_WRONLY|O_TRUNC", openOnly(oWRONLY | oTRUNC)},
		{"Tlopen-O_RDONLY|O_TRUNC", openOnly(oRDONLY | oTRUNC)},
		{"Tlopen-O_RDONLY|O_APPEND", openOnly(oRDONLY | oAPPEND)},
		{"Tlopen-O_RDONLY|O_CREAT", openOnly(oRDONLY | oCREAT)},
		{"Txattrcreate-set", func(c *p9raw, root uint32) error {
			fa, err := walkA(c, root)
			if err != nil {
				return err
			}
			return c.xattrSet(fa, "user.rw", []byte("written"))
		}},
		{"Txattrcreate-set-empty", func(c *p9raw, root uint32) error {
			fa, err := walkA(c, root)
			if err != nil {
				return err
			}
			return c.xattrSet(fa, "user.rw", nil)
		}},
		{"Txattrcreate-remove", func(c *p9raw, root uint32) error {
			fa, err := walkA(c, root)
			if err != nil {
				return err
			}
			return c.xattrRemove(fa, "user.ro")
		}},
	}
	for _, m := range p9ConfineModes() {
		for _, op := range ops {
			t.Run(m.name+"/"+op.name, func(t *testing.T) {
				label := fmt.Sprintf("C8 %s %s", m.name, op.name)
				wd := build(t)
				if strings.HasPrefix(op.name, "Txattr") && !wd.xattr {
					t.Skip("the test filesystem does not support user.* xattrs")
				}
				before := snapshotTree(t, wd.w.export)
				c, root := connectConfine(t, serveConfine(t, wd.w.export, m, true))
				err := op.run(c, root)
				want := syscall.EROFS
				if op.name == "Txattrcreate-set" {
					want = syscall.EINVAL
				}
				if !errors.Is(err, want) {
					t.Errorf("%s: read-only server answered %v, want %v", label, describeP9Err(err), want)
				}
				checkTreeUnchanged(t, label, "read-only export", wd.w.export, before)
			})
		}

		// A Twrite on a fid opened read-only is refused by the library
		// before it reaches the server's file (EPERM: its check of the fid's
		// open mode); the server's own WriteAt guard (EROFS) is tested
		// directly in TestConfinedWriteAtReadOnly.
		t.Run(m.name+"/Twrite-on-read-only-fid", func(t *testing.T) {
			label := fmt.Sprintf("C8 %s Twrite", m.name)
			wd := build(t)
			before := snapshotTree(t, wd.w.export)
			c, root := connectConfine(t, serveConfine(t, wd.w.export, m, true))
			fa, err := walkA(c, root)
			mustP9(t, "Twalk a", err)
			_, err = c.lopen(fa, oRDONLY)
			mustP9(t, "Tlopen a O_RDONLY", err)
			_, err = c.write(fa, 0, []byte("WRITTEN"))
			wantErrno(t, label, "Twrite on a read-only fid", err, syscall.EPERM)
			checkTreeUnchanged(t, label, "read-only export", wd.w.export, before)
		})

		// On a writable export Tmknod is not implemented (ENOSYS): a guest
		// cannot make a FIFO or device inside a host directory.
		t.Run(m.name+"/Tmknod-writable", func(t *testing.T) {
			label := fmt.Sprintf("C8 %s Tmknod writable", m.name)
			wd := build(t)
			before := snapshotTree(t, wd.w.export)
			c, root := connectConfine(t, serveConfine(t, wd.w.export, m, false))
			err := c.mknod(root, "newfifo", unix.S_IFIFO|0o644, 0, 0, 0)
			wantErrno(t, label, "Tmknod", err, syscall.ENOSYS)
			checkTreeUnchanged(t, label, "writable export", wd.w.export, before)
		})

		t.Run(m.name+"/reads-still-work", func(t *testing.T) {
			label := fmt.Sprintf("C8 %s reads", m.name)
			wd := build(t)
			before := snapshotTree(t, wd.w.export)
			c, root := connectConfine(t, serveConfine(t, wd.w.export, m, true))
			fa := c.fid()
			if _, err := c.walk(root, fa, "a"); err != nil {
				t.Fatalf("%s: Twalk a: %v", label, err)
			}
			if a, err := c.getattr(fa, p9GetAttrAll); err != nil || a.Size != uint64(len("content-a\n")) {
				t.Errorf("%s: Tgetattr a = size %d, %v", label, a.Size, err)
			}
			if _, err := c.lopen(fa, oRDONLY); err != nil {
				t.Errorf("%s: Tlopen a O_RDONLY: %v", label, err)
			} else if data, err := c.read(fa, 0, 64); err != nil || string(data) != "content-a\n" {
				t.Errorf("%s: Tread a = %q, %v", label, data, err)
			}
			fd := c.fid()
			mustWalk(t, c, root, fd)
			if _, err := c.lopen(fd, oRDONLY); err != nil {
				t.Errorf("%s: Tlopen root: %v", label, err)
			} else if names, err := c.readdirNames(fd); err != nil || !containsAll(names, "a", "d", "ln") {
				t.Errorf("%s: Treaddir root = %v, %v", label, names, err)
			}
			fl := c.fid()
			mustWalk(t, c, root, fl, "ln")
			if target, err := c.readlink(fl); err != nil || target != "a" {
				t.Errorf("%s: Treadlink ln = %q, %v", label, target, err)
			}
			// Extended attributes are not read from a host directory (a
			// guest reads and writes none there): EINVAL, the library's
			// answer to the refusal.
			fx := c.fid()
			mustWalk(t, c, root, fx, "a")
			if v, err := c.xattrGet(fx, "user.ro"); !errors.Is(err, syscall.EINVAL) || len(v) != 0 {
				t.Errorf("%s: Txattrwalk a user.ro = %q, %v; want EINVAL", label, v, describeP9Err(err))
			}
			// Reading a may move its atime (an ordinary read on an
			// atime-updating filesystem); everything else must stay.
			checkTreeUnchangedButAtimes(t, label, "read-only export", wd.w.export, before)
		})

		// Creating a read-only server must not write into the export.
		t.Run(m.name+"/create-writes-nothing", func(t *testing.T) {
			label := fmt.Sprintf("C8 %s create", m.name)
			wd := build(t)
			before := snapshotTree(t, wd.w.export)
			serveConfine(t, wd.w.export, m, true)
			checkTreeUnchanged(t, label, "read-only export", wd.w.export, before)
		})
	}
}

func containsAll(names []string, want ...string) bool {
	have := map[string]bool{}
	for _, n := range names {
		have[n] = true
	}
	for _, w := range want {
		if !have[w] {
			return false
		}
	}
	return true
}

func describeP9Err(err error) string {
	if err == nil {
		return "success"
	}
	var errno syscall.Errno
	if errors.As(err, &errno) {
		return fmt.Sprintf("%v (errno %d)", errno, int(errno))
	}
	return err.Error()
}

// C9: a connection from an address other than the shed's guest is closed
// before any 9P reply.
func TestP9Confine_C9_OnlyThePeerConnects(t *testing.T) {
	for _, m := range p9ConfineModes() {
		t.Run(m.name, func(t *testing.T) {
			label := fmt.Sprintf("C9 %s", m.name)
			w := newConfineWorld(t)
			srv, err := NewP9Server("127.0.0.1", "127.0.0.2", w.export, "/mnt/x", false, m.uid, m.gid)
			if err != nil {
				t.Fatalf("NewP9Server: %v", err)
			}
			srv.Start()
			t.Cleanup(func() { _ = srv.Close() })

			// The kernel completes the TCP handshake before the server sees
			// the peer, so the dial succeeds; the rejection is the server
			// closing the connection. A dial that fails never reached the
			// peer check, so it proves nothing: a failure.
			conn, err := net.DialTimeout("tcp", srv.Addr(), 5*time.Second)
			if err != nil {
				t.Fatalf("%s: dialing the server failed (%v): the peer check was not exercised", label, err)
			}
			defer conn.Close()
			c := &p9raw{conn: conn, nextFID: 1, msize: p9RawMsize}
			err = c.version(p9RawMsize)
			switch {
			case err == nil:
				t.Errorf("%s: a server for peer 127.0.0.2 answered Tversion from 127.0.0.1", label)
			case errors.Is(err, io.EOF) || errors.Is(err, io.ErrUnexpectedEOF) || errors.Is(err, syscall.ECONNRESET) || errors.Is(err, syscall.EPIPE):
				// closed before any reply: safe
			default:
				var ne net.Error
				if errors.As(err, &ne) && ne.Timeout() {
					t.Errorf("%s: the connection from 127.0.0.1 was left open (no reply, not closed)", label)
				} else if _, isErrno := err.(syscall.Errno); isErrno {
					t.Errorf("%s: a server for peer 127.0.0.2 answered 127.0.0.1 with Rlerror %v", label, err)
				} else {
					t.Errorf("%s: Tversion from 127.0.0.1 failed unexpectedly (%v), not by the server closing the connection", label, err)
				}
			}
		})
	}
}

// C10: server start through a name the guest planted in the export (the
// remapping wrapper's capability probe created
// <export>/.shed-remap-test-<pid>; in-process, the pid is the test's own).
// Safe: creating a server writes nothing in the export and follows nothing.
func TestP9Confine_C10_StartThroughPlantedName(t *testing.T) {
	for _, m := range p9ConfineModes() {
		for _, dangling := range []bool{false, true} {
			name := "existing-target"
			if dangling {
				name = "dangling-target"
			}
			t.Run(m.name+"/"+name, func(t *testing.T) {
				label := fmt.Sprintf("C10 %s %s", m.name, name)
				w := newConfineWorld(t)
				sentinel := confineFile(t, w.outside, "sentinel", confineSentinel)
				target := sentinel
				if dangling {
					target = filepath.Join(w.outside, "new")
				}
				planted := filepath.Join(w.export, fmt.Sprintf(".shed-remap-test-%d", os.Getpid()))
				mustP9(t, "plant symlink", os.Symlink(target, planted))
				before := recordPath(t, sentinel)
				outside := snapshotTree(t, w.outside)
				export := snapshotTree(t, w.export)

				srv, err := NewP9Server("127.0.0.1", "127.0.0.1", w.export, "/mnt/x", false, m.uid, m.gid)
				if err != nil {
					t.Fatalf("%s: NewP9Server: %v", label, err)
				}
				_ = srv.Close()
				checkUnchanged(t, label, "sentinel outside the export", sentinel, before)
				checkAbsent(t, label, filepath.Join(w.outside, "new"))
				checkTreeUnchanged(t, label, "outside/", w.outside, outside)
				checkTreeUnchanged(t, label, "the export", w.export, export)
			})
		}
	}
}

// C11: creating over a planted dangling symlink must not create its target.
// Safe: EEXIST (the create is exclusive and does not follow the name).
func TestP9Confine_C11_CreateThroughPlantedSymlink(t *testing.T) {
	ops := []struct {
		name string
		run  func(c *p9raw, root uint32, name string) error
	}{
		{"Tlcreate", func(c *p9raw, root uint32, name string) error {
			f := c.fid()
			if _, err := c.walk(root, f); err != nil {
				return err
			}
			_, err := c.lcreate(f, name, oRDWR, 0o644, 0)
			return err
		}},
		{"Tmkdir", func(c *p9raw, root uint32, name string) error { return c.mkdir(root, name, 0o755, 0) }},
	}
	for _, m := range p9ConfineModes() {
		for _, op := range ops {
			t.Run(m.name+"/"+op.name, func(t *testing.T) {
				label := fmt.Sprintf("C11 %s %s", m.name, op.name)
				w := newConfineWorld(t)
				mustP9(t, "plant symlink", os.Symlink(filepath.Join(w.outside, "new"), filepath.Join(w.export, "l")))
				c, root := connectConfine(t, serveConfine(t, w.export, m, false))
				wantErrno(t, label, "creating over the dangling symlink l", op.run(c, root, "l"), syscall.EEXIST)
				checkAbsent(t, label, filepath.Join(w.outside, "new"))
				// Control: a free name is created in the export.
				wantOK(t, label+" control", "creating a free name", op.run(c, root, "free"))
				if !recordPath(t, filepath.Join(w.export, "free")).exists {
					t.Errorf("%s control: export/free was not created", label)
				}
			})
		}
	}
}

// C12: walking (or attaching) through a symlink must stop at the symlink.
// Safe: EINVAL (the library walks only through directories, opens no
// symlink, and checks attach names).
func TestP9Confine_C12_WalkThroughSymlink(t *testing.T) {
	for _, m := range p9ConfineModes() {
		t.Run(m.name, func(t *testing.T) {
			label := fmt.Sprintf("C12 %s", m.name)
			w := newConfineWorld(t)
			confineFile(t, w.outside, "x", confineSecret)
			confineFile(t, w.export, "d/x", "inside-x\n")
			mustP9(t, "symlink l2", os.Symlink(w.outside, filepath.Join(w.export, "l2")))
			c, root := connectConfine(t, serveConfine(t, w.export, m, false))

			_, err := c.walk(root, c.fid(), "l2", "x")
			wantErrno(t, label, "Twalk l2/x", err, syscall.EINVAL)
			lf := c.fid()
			mustWalk(t, c, root, lf, "l2")
			_, err = c.walk(lf, c.fid(), "x")
			wantErrno(t, label, "Twalk x from the l2 fid", err, syscall.EINVAL)
			if _, err := c.lopen(lf, oRDONLY); err == nil {
				names, _ := c.readdirNames(lf)
				t.Errorf("%s: Tlopen on the symlink l2's fid succeeded (Treaddir: %v)", label, names)
			} else {
				wantErrno(t, label, "Tlopen on the symlink l2's fid", err, syscall.EINVAL)
			}
			_, err = c.attach(c.fid(), "l2/x")
			wantErrno(t, label, "Tattach aname l2/x", err, syscall.EINVAL)
			_, err = c.attach(c.fid(), "..")
			wantErrno(t, label, "Tattach aname ..", err, syscall.EINVAL)

			// Control: walking and attaching through a directory work.
			_, err = c.walk(root, c.fid(), "d", "x")
			wantOK(t, label+" control", "Twalk d/x", err)
			_, err = c.attach(c.fid(), "d/x")
			wantOK(t, label+" control", "Tattach aname d/x", err)
		})
	}
}

// C13: the detach a Txattrwalk could make cannot be triggered. The library's
// txattrwalk (p9/handlers.go:990-1002) gives a new xattr fid the walked fid's
// parent without taking a reference on it, so clunking that xattr fid would
// drop the parent's last reference and remove it from the path tree
// (server.go:225-249), and a later rename of that parent would no longer
// reach the held fid. The server makes no xattr fid at all: the Txattrwalk is
// refused (EINVAL), no fid is made under its number (its Tclunk is EBADF),
// and the held fid still follows a rename of its parent (P: d renamed to
// d.old and a symlink to outside/ put at d): it reads d.old/sub/x and creates
// in d.old/sub, never meeting the symlink and never reaching outside/.
// Without the swap the fid works as ever.
func TestP9Confine_C13_XattrwalkDetachedFid(t *testing.T) {
	for _, m := range p9ConfineModes() {
		for _, v := range []string{"none", "P"} {
			t.Run(m.name+"/"+v, func(t *testing.T) {
				label := fmt.Sprintf("C13 %s/%s", m.name, v)
				w := newConfineWorld(t)
				secret := confineFile(t, w.outside, "sub/secret", "TOP-SECRET outside the export\n")
				confineFile(t, w.export, "d/sub/x", "inside\n")
				beforeDir := snapshotTree(t, w.outside)
				beforeSecret := recordPath(t, secret)
				c, root := connectConfine(t, serveConfine(t, w.export, m, false))

				fa := c.fid()
				mustWalk(t, c, root, fa, "d", "sub")
				for _, name := range []string{"", "user.x"} {
					xf := c.fid()
					_, err := c.xattrwalk(fa, xf, name)
					wantErrno(t, label, fmt.Sprintf("Txattrwalk %q", name), err, syscall.EINVAL)
					wantErrno(t, label, "Tclunk of the refused xattr fid", c.clunk(xf), syscall.EBADF)
				}
				dir := "d"
				if v == "P" {
					mustP9(t, "Trenameat d -> d.old", c.renameat(root, "d", root, "d.old"))
					mustP9(t, "Tsymlink d", c.symlink(root, "d", w.outside, 0))
					dir = "d.old"
				}

				g := c.fid()
				_, werr := c.walk(fa, g, "secret")
				wantErrno(t, label, "Twalk secret (not in the export)", werr, syscall.ENOENT)
				data, err := readThrough(c, fa, "x")
				wantOK(t, label, "reading x through the held fid", err)
				if string(data) != "inside\n" {
					t.Errorf("%s: read x = %q, want inside", label, data)
				}
				_, cerr := c.lcreate(cloneFid(t, c, fa), "planted", oRDWR, 0o644, 0)
				wantOK(t, label, "Tlcreate planted through the held fid", cerr)
				if !recordPath(t, filepath.Join(w.export, dir, "sub", "planted")).exists {
					t.Errorf("%s: export/%s/sub/planted was not created", label, dir)
				}
				checkUnchanged(t, label, "outside/sub/secret", secret, beforeSecret)
				checkTreeUnchanged(t, label, "outside/", w.outside, beforeDir)
			})
		}
	}
}

// C13 (more): after refused Txattrwalks the held fid is still in the path
// tree, so a rename of its parent followed by a new d/sub reaches the
// original (d.old/sub), not the new one: the fid tracked the rename.
func TestP9Confine_C13_DetachedFidStaysInside(t *testing.T) {
	for _, m := range p9ConfineModes() {
		t.Run(m.name, func(t *testing.T) {
			label := fmt.Sprintf("C13 stays-inside %s", m.name)
			w := newConfineWorld(t)
			confineFile(t, w.outside, "sub/x", "OUTSIDE\n")
			confineFile(t, w.export, "d/sub/x", "old-inside\n")
			beforeDir := snapshotTree(t, w.outside)
			c, root := connectConfine(t, serveConfine(t, w.export, m, false))

			fa := c.fid()
			mustWalk(t, c, root, fa, "d", "sub")
			for i := 0; i < 3; i++ {
				_, err := c.xattrwalk(fa, c.fid(), "")
				wantErrno(t, label, "Txattrwalk (list)", err, syscall.EINVAL)
			}
			mustP9(t, "Trenameat d -> d.old", c.renameat(root, "d", root, "d.old"))
			mustP9(t, "Tmkdir d", c.mkdir(root, "d", 0o755, 0))
			nd := c.fid()
			mustWalk(t, c, root, nd, "d")
			mustP9(t, "Tmkdir d/sub", c.mkdir(nd, "sub", 0o755, 0))
			confineFile(t, w.export, "d/sub/x", "new-inside\n")

			data, err := readThrough(c, fa, "x")
			wantOK(t, label, "reading x through the held fid", err)
			if s := string(data); s != "old-inside\n" {
				t.Errorf("%s: read %q through the held fid, want old-inside (it follows the rename)", label, s)
			}
			_, err = c.lcreate(cloneFid(t, c, fa), "planted", oRDWR, 0o644, 0)
			wantOK(t, label, "Tlcreate through the held fid", err)
			if !recordPath(t, filepath.Join(w.export, "d.old", "sub", "planted")).exists {
				t.Errorf("%s: planted was not created in d.old/sub", label)
			}
			if recordPath(t, filepath.Join(w.export, "d", "sub", "planted")).exists {
				t.Errorf("%s: planted was created in the new d/sub", label)
			}
			checkTreeUnchanged(t, label, "outside/", w.outside, beforeDir)
		})
	}
}
