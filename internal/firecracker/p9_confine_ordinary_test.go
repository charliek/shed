//go:build linux

package firecracker

// Controls for the confinement tests (p9_confine_test.go): what a mount does
// for an ordinary user, through the raw 9P client, in both configurations. A
// server that kept everything inside the export by refusing ordinary work
// would fail here. Also the refusal of every extended attribute (F6) and
// renames racing walks and reads on one export.

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"sync"
	"syscall"
	"testing"
	"time"

	"golang.org/x/sys/unix"
)

// ordinaryCase is one ordinary use of a writable export.
type ordinaryCase struct {
	name string
	run  func(t *testing.T, label string, c *p9raw, root uint32, export string)
}

func ordinaryCases() []ordinaryCase {
	return []ordinaryCase{
		{name: "create-write-read-mode-0664", run: func(t *testing.T, label string, c *p9raw, root uint32, export string) {
			f := cloneFid(t, c, root)
			_, err := c.lcreate(f, "f", oRDWR, 0o664, 0)
			mustP9(t, "Tlcreate f 0664", err)
			_, err = c.write(f, 0, []byte("hello"))
			mustP9(t, "Twrite", err)
			if data, err := readThrough(c, root, "f"); err != nil || string(data) != "hello" {
				t.Errorf("%s: read back %q, %v; want hello", label, data, err)
			}
			r := recordPath(t, filepath.Join(export, "f"))
			if r.mode.Perm() != 0o664 {
				t.Errorf("%s: created with 0664, host mode %v (the process umask must not apply)", label, r.mode)
			}
			if got := hostContent(t, filepath.Join(export, "f")); got != "hello" {
				t.Errorf("%s: host content %q, want hello", label, got)
			}
		}},
		{name: "append", run: func(t *testing.T, label string, c *p9raw, root uint32, export string) {
			confineFile(t, export, "f", "hello")
			f := c.fid()
			mustWalk(t, c, root, f, "f")
			_, err := c.lopen(f, oWRONLY|oAPPEND)
			mustP9(t, "Tlopen O_WRONLY|O_APPEND", err)
			_, err = c.write(f, 0, []byte("XY"))
			wantOK(t, label, "Twrite to an append-mode file", err)
			if got := hostContent(t, filepath.Join(export, "f")); got != "helloXY" {
				t.Errorf("%s: host content %q, want helloXY", label, got)
			}
		}},
		{name: "truncate", run: func(t *testing.T, label string, c *p9raw, root uint32, export string) {
			confineFile(t, export, "f", "hello")
			confineFile(t, export, "g", "world")
			f := c.fid()
			mustWalk(t, c, root, f, "f")
			wantOK(t, label, "Tsetattr size 2", c.setattr(f, p9SetAttrSize, p9RawSetAttr{Size: 2}))
			if got := hostContent(t, filepath.Join(export, "f")); got != "he" {
				t.Errorf("%s: host content %q after truncate, want he", label, got)
			}
			g := c.fid()
			mustWalk(t, c, root, g, "g")
			_, err := c.lopen(g, oWRONLY|oTRUNC)
			wantOK(t, label, "Tlopen O_WRONLY|O_TRUNC", err)
			if got := recordPath(t, filepath.Join(export, "g")).size; got != 0 {
				t.Errorf("%s: g size %d after an O_TRUNC open, want 0", label, got)
			}
		}},
		{name: "rename-across-directories", run: func(t *testing.T, label string, c *p9raw, root uint32, export string) {
			confineFile(t, export, "a/x", "x-content")
			confineFile(t, export, "a/inner/y", "y-content")
			confineMkdir(t, filepath.Join(export, "b"))
			fa, fb := c.fid(), c.fid()
			mustWalk(t, c, root, fa, "a")
			mustWalk(t, c, root, fb, "b")
			wantOK(t, label, "Trenameat a/x -> b/x2", c.renameat(fa, "x", fb, "x2"))
			if got := hostContent(t, filepath.Join(export, "b", "x2")); got != "x-content" {
				t.Errorf("%s: b/x2 = %q", label, got)
			}
			// A directory, with a fid held inside it that follows the move.
			fy := c.fid()
			mustWalk(t, c, root, fy, "a", "inner", "y")
			wantOK(t, label, "Trenameat a/inner -> b/inner2", c.renameat(fa, "inner", fb, "inner2"))
			if got := hostContent(t, filepath.Join(export, "b", "inner2", "y")); got != "y-content" {
				t.Errorf("%s: b/inner2/y = %q", label, got)
			}
			if _, err := c.lopen(fy, oRDONLY); err != nil {
				t.Errorf("%s: Tlopen of a fid held inside the moved directory: %v", label, err)
			} else if data, err := c.read(fy, 0, 64); err != nil || string(data) != "y-content" {
				t.Errorf("%s: read through the held fid = %q, %v", label, data, err)
			}
		}},
		{name: "unlink-and-remove", run: func(t *testing.T, label string, c *p9raw, root uint32, export string) {
			confineFile(t, export, "f", "x")
			confineFile(t, export, "g", "x")
			wantOK(t, label, "Tunlinkat f", c.unlinkat(root, "f", 0))
			g := c.fid()
			mustWalk(t, c, root, g, "g")
			wantOK(t, label, "Tremove g", c.remove(g))
			for _, n := range []string{"f", "g"} {
				if recordPath(t, filepath.Join(export, n)).exists {
					t.Errorf("%s: %s still exists", label, n)
				}
			}
		}},
		{name: "mkdir-0775-and-rmdir", run: func(t *testing.T, label string, c *p9raw, root uint32, export string) {
			wantOK(t, label, "Tmkdir d 0775", c.mkdir(root, "d", 0o775, 0))
			r := recordPath(t, filepath.Join(export, "d"))
			if !r.mode.IsDir() || r.mode.Perm() != 0o775 {
				t.Errorf("%s: d is %v, want a 0775 directory", label, r.mode)
			}
			wantOK(t, label, "Tunlinkat d AT_REMOVEDIR", c.unlinkat(root, "d", unix.AT_REMOVEDIR))
			if recordPath(t, filepath.Join(export, "d")).exists {
				t.Errorf("%s: d still exists after rmdir", label)
			}
		}},
		{name: "symlink-readlink-getattr", run: func(t *testing.T, label string, c *p9raw, root uint32, export string) {
			wantOK(t, label, "Tsymlink ln", c.symlink(root, "ln", "../some/target text", 0))
			if r := recordPath(t, filepath.Join(export, "ln")); r.target != "../some/target text" {
				t.Errorf("%s: host ln -> %q", label, r.target)
			}
			lf := c.fid()
			mustWalk(t, c, root, lf, "ln")
			a, err := c.getattr(lf, p9GetAttrAll)
			wantOK(t, label, "Tgetattr ln", err)
			if a.Mode&unix.S_IFMT != unix.S_IFLNK {
				t.Errorf("%s: Tgetattr ln mode %o, want a symlink", label, a.Mode)
			}
			target, err := c.readlink(lf)
			wantOK(t, label, "Treadlink ln", err)
			if target != "../some/target text" {
				t.Errorf("%s: Treadlink = %q", label, target)
			}
		}},
		{name: "hard-link-inside", run: func(t *testing.T, label string, c *p9raw, root uint32, export string) {
			f := confineFile(t, export, "f", "x")
			ff := c.fid()
			mustWalk(t, c, root, ff, "f")
			wantOK(t, label, "Tlink f2", c.link(root, ff, "f2"))
			if got := recordPath(t, filepath.Join(export, "f2")).ino; got != inode(t, f) {
				t.Errorf("%s: f2 inode %d, want f's %d", label, got, inode(t, f))
			}
		}},
		{name: "chmod-utimes-chown", run: func(t *testing.T, label string, c *p9raw, root uint32, export string) {
			p := confineFile(t, export, "f", "x")
			f := c.fid()
			mustWalk(t, c, root, f, "f")
			wantOK(t, label, "Tsetattr mode 0600", c.setattr(f, p9SetAttrMode, p9RawSetAttr{Mode: 0o600}))
			wantOK(t, label, "Tsetattr times", c.setattr(f, p9SetAttrATime|p9SetAttrMTime|p9SetAttrATimeSet|p9SetAttrMTimeSet,
				p9RawSetAttr{ATimeSec: 1_234_567, ATimeNsec: 89, MTimeSec: 2_345_678, MTimeNsec: 90}))
			uid, gid := os.Getuid(), os.Getgid()
			wantOK(t, label, "Tsetattr uid/gid", c.setattr(f, p9SetAttrUID|p9SetAttrGID, p9RawSetAttr{UID: uint32(uid), GID: uint32(gid)}))
			r := recordPath(t, p)
			if r.mode.Perm() != 0o600 {
				t.Errorf("%s: mode %v, want 0600", label, r.mode)
			}
			if r.atime.Unix() != 1_234_567 || r.atime.Nanosecond() != 89 || r.mtime.Unix() != 2_345_678 || r.mtime.Nanosecond() != 90 {
				t.Errorf("%s: atime %v mtime %v", label, r.atime, r.mtime)
			}
			if int(r.uid) != uid || int(r.gid) != gid {
				t.Errorf("%s: owner %d:%d, want %d:%d", label, r.uid, r.gid, uid, gid)
			}
		}},
		// A guest reads and writes no extended attributes on a host
		// directory: get and list are EINVAL (the library's answer to the
		// refusal), so is a set with a value (its Twrite refused: the size
		// was zeroed on the wire), an empty set and a remove EOPNOTSUPP;
		// the host's attributes stay, and the file itself works as ever.
		{name: "xattrs-refused", run: func(t *testing.T, label string, c *p9raw, root uint32, export string) {
			p := confineFile(t, export, "f", "x")
			setUserXattr(t, p, "user.a", "va")
			before := recordPath(t, p)
			f := c.fid()
			mustWalk(t, c, root, f, "f")
			wantErrno(t, label, "xattr set user.b", c.xattrSet(cloneFid(t, c, f), "user.b", []byte("vb")), syscall.EINVAL)
			wantErrno(t, label, "xattr empty set user.b", c.xattrSet(cloneFid(t, c, f), "user.b", nil), syscall.EOPNOTSUPP)
			v, err := c.xattrGet(f, "user.a")
			wantErrno(t, label, "xattr get user.a", err, syscall.EINVAL)
			if len(v) != 0 {
				t.Errorf("%s: get user.a = %q", label, v)
			}
			list, err := c.xattrGet(f, "")
			wantErrno(t, label, "xattr list", err, syscall.EINVAL)
			if len(list) != 0 {
				t.Errorf("%s: list = %q", label, list)
			}
			wantErrno(t, label, "xattr remove user.a", c.xattrRemove(cloneFid(t, c, f), "user.a"), syscall.EOPNOTSUPP)
			checkUnchanged(t, label, "export/f", p, before)
			if _, err := c.lopen(f, oRDONLY); err != nil {
				t.Fatalf("%s: Tlopen f: %v", label, err)
			}
			if data, err := c.read(f, 0, 16); err != nil || string(data) != "x" {
				t.Errorf("%s: Tread f = %q, %v", label, data, err)
			}
		}},
		{name: "locks", run: func(t *testing.T, label string, c *p9raw, root uint32, export string) {
			confineFile(t, export, "f", "x")
			a, b := c.fid(), c.fid()
			mustWalk(t, c, root, a, "f")
			mustWalk(t, c, root, b, "f")
			_, err := c.lopen(a, oRDWR)
			mustP9(t, "Tlopen a", err)
			_, err = c.lopen(b, oRDWR)
			mustP9(t, "Tlopen b", err)
			wantLock := func(what string, fid uint32, typ, want uint8) {
				t.Helper()
				st, err := c.lock(fid, typ)
				if err != nil || st != want {
					t.Errorf("%s: %s = status %d, %v; want status %d", label, what, st, describeP9Err(err), want)
				}
			}
			wantLock("a write lock", a, p9LockTypeWrite, p9LockSuccess)
			wantLock("b write lock while a holds one", b, p9LockTypeWrite, p9LockBlocked)
			wantLock("b read lock while a holds a write lock", b, p9LockTypeRead, p9LockBlocked)
			wantLock("a unlock", a, p9LockTypeUnlock, p9LockSuccess)
			wantLock("b write lock after a unlocked", b, p9LockTypeWrite, p9LockSuccess)
			wantLock("b unlock", b, p9LockTypeUnlock, p9LockSuccess)
			wantLock("a read lock", a, p9LockTypeRead, p9LockSuccess)
			wantLock("b read lock beside it", b, p9LockTypeRead, p9LockSuccess)
		}},
		// Each entry carries its DT_* type (what the Linux client gives
		// getdents callers as d_type) and its own inode as the QID path.
		{name: "readdir-entry-types", run: func(t *testing.T, label string, c *p9raw, root uint32, export string) {
			dir := filepath.Join(export, "types")
			confineFile(t, dir, "reg", "x")
			confineMkdir(t, filepath.Join(dir, "sub"))
			mustP9(t, "symlink", os.Symlink("reg", filepath.Join(dir, "ln")))
			mustP9(t, "mkfifo", unix.Mkfifo(filepath.Join(dir, "fifo"), 0o644))
			d := c.fid()
			mustWalk(t, c, root, d, "types")
			_, err := c.lopen(d, oRDONLY)
			mustP9(t, "Tlopen types", err)
			ents, err := c.readdirAll(d)
			mustP9(t, "Treaddir types", err)
			for name, want := range map[string]uint8{"reg": wireDTReg, "sub": wireDTDir, "ln": wireDTLnk, "fifo": wireDTFifo} {
				ent, ok := direntNamed(ents, name)
				if !ok {
					t.Errorf("%s: Treaddir = %v, want %s", label, direntNames(ents), name)
					continue
				}
				if ent.Type != want {
					t.Errorf("%s: %s has entry type %d, want %d", label, name, ent.Type, want)
				}
				if ino := inode(t, filepath.Join(dir, name)); ent.QID.Path != ino {
					t.Errorf("%s: %s has QID path %d, want its inode %d", label, name, ent.QID.Path, ino)
				}
			}
		}},
		{name: "readdir-large-directory", run: func(t *testing.T, label string, c *p9raw, root uint32, export string) {
			const n = 300
			want := make([]string, 0, n)
			for i := 0; i < n; i++ {
				name := fmt.Sprintf("entry-%03d-%s", i, strings.Repeat("x", i%17))
				confineFile(t, export, filepath.Join("big", name), "")
				want = append(want, name)
			}
			d := c.fid()
			mustWalk(t, c, root, d, "big")
			_, err := c.lopen(d, oRDONLY)
			mustP9(t, "Tlopen big", err)
			// Two passes: the second restarts at offset 0.
			for pass := 0; pass < 2; pass++ {
				var got []string
				var off uint64
				calls := 0
				for ; calls < 10*n; calls++ {
					ents, err := c.readdir(d, off, 512)
					if err != nil {
						t.Fatalf("%s: Treaddir at %d: %v", label, off, err)
					}
					if len(ents) == 0 {
						break
					}
					for _, e := range ents {
						got = append(got, e.Name)
						off = e.Offset
					}
				}
				sort.Strings(got)
				if strings.Join(got, ",") != strings.Join(want, ",") {
					t.Errorf("%s pass %d: Treaddir returned %d names (want %d), first differences hidden", label, pass, len(got), n)
				}
				if calls < 2 {
					t.Errorf("%s pass %d: the listing took %d call(s); the test needs several", label, pass, calls)
				}
			}
		}},
	}
}

// TestP9Confine_OrdinaryUse: create, write, read, append, truncate, rename
// (files and directories, across directories), unlink, mkdir, rmdir, symlink
// and readlink, hard link inside the export, chmod, utimes, chown, file locks
// and a large directory listing all do the ordinary thing; extended
// attributes are refused and leave the file as it was.
func TestP9Confine_OrdinaryUse(t *testing.T) {
	for _, m := range p9ConfineModes() {
		for _, oc := range ordinaryCases() {
			t.Run(m.name+"/"+oc.name, func(t *testing.T) {
				label := fmt.Sprintf("ordinary %s %s", m.name, oc.name)
				w := newConfineWorld(t)
				outside := snapshotTree(t, w.outside)
				c, root := connectConfine(t, serveConfine(t, w.export, m, false))
				oc.run(t, label, c, root, w.export)
				checkTreeUnchanged(t, label, "outside/", w.outside, outside)
			})
		}
	}
}

// A Treaddir with the largest count, on a connection that negotiated the
// 1 MiB msize shed's guest mounts with, is answered with one page that fits
// that msize, never the whole directory in one frame; the listing goes on
// from the page's last cookie and ends with every name once. (The library
// passes the guest's count to the server unchecked.)
func TestP9Confine_ReaddirOversizedCount(t *testing.T) {
	const (
		n     = 20000 // 60-byte names: about 1.7 MB of Rreaddir entries
		msize = 1 << 20
	)
	for _, m := range p9ConfineModes() {
		t.Run(m.name, func(t *testing.T) {
			label := "oversized Treaddir " + m.name
			w := newConfineWorld(t)
			dir := filepath.Join(w.export, "big")
			confineMkdir(t, dir)
			src := confineFile(t, w.export, "src", "")
			for i := 0; i < n; i++ {
				// Hard links: 20,000 names at the cost of one inode.
				mustP9(t, "link", os.Link(src, filepath.Join(dir, p9ReaddirBoundedName(i))))
			}
			srv := serveConfine(t, w.export, m, false)
			c := dialP9RawMsize(t, srv.Addr(), msize)
			root := c.fid()
			if _, err := c.attach(root, ""); err != nil {
				t.Fatalf("Tattach: %v", err)
			}
			d := c.fid()
			mustWalk(t, c, root, d, "big")
			_, err := c.lopen(d, oRDONLY)
			mustP9(t, "Tlopen big", err)

			seen := map[string]bool{}
			var off uint64
			pages := 0
			for ; pages < 8; pages++ {
				ents, err := c.readdir(d, off, ^uint32(0))
				if err != nil {
					t.Fatalf("%s: Treaddir(%d, 0xffffffff) page %d: %v", label, off, pages, err)
				}
				if c.lastReply > msize {
					t.Fatalf("%s: page %d is a %d-byte frame, more than the %d-byte msize", label, pages, c.lastReply, msize)
				}
				if len(ents) == 0 {
					break
				}
				for _, e := range ents {
					if seen[e.Name] {
						t.Errorf("%s: %s listed twice", label, e.Name)
					}
					seen[e.Name] = true
					off = e.Offset
				}
			}
			if pages < 2 {
				t.Errorf("%s: the listing took %d page(s); a page must stop within the msize", label, pages)
			}
			if pages == 8 {
				t.Errorf("%s: no empty page after %d pages", label, pages)
			}
			if len(seen) != n {
				t.Errorf("%s: listed %d names, want %d", label, len(seen), n)
			}
		})
	}
}

// F6: a guest reads and writes no extended attributes in any namespace:
// user.*, security.* (file capabilities: privilege for a host user who runs
// the file), trusted.* and system.*: a set with a value and a get are EINVAL,
// an empty set and a remove EOPNOTSUPP, and the file's own attributes stay as
// they were.
func TestP9Confine_F6_GuestXattrsRefused(t *testing.T) {
	names := []string{"user.ok", "user.probe", "security.capability", "security.shedtest", "trusted.shedtest", "system.posix_acl_access"}
	for _, m := range p9ConfineModes() {
		for _, name := range names {
			for _, op := range []string{"set", "set-empty", "remove", "get"} {
				t.Run(m.name+"/"+op+"/"+name, func(t *testing.T) {
					label := fmt.Sprintf("F6 %s %s %s", m.name, op, name)
					w := newConfineWorld(t)
					p := confineFile(t, w.export, "f", "x")
					setUserXattr(t, p, "user.probe", "probe")
					before := recordPath(t, p)
					c, root := connectConfine(t, serveConfine(t, w.export, m, false))
					f := c.fid()
					mustWalk(t, c, root, f, "f")
					var err error
					want := syscall.EOPNOTSUPP
					switch op {
					case "set":
						err = c.xattrSet(f, name, []byte("\x01\x00\x00\x02"))
						want = syscall.EINVAL
					case "set-empty":
						err = c.xattrSet(f, name, nil)
					case "remove":
						err = c.xattrRemove(f, name)
					default:
						var v []byte
						v, err = c.xattrGet(f, name)
						want = syscall.EINVAL
						if len(v) != 0 {
							t.Errorf("%s: get = %q", label, v)
						}
					}
					wantErrno(t, label, "xattr "+op, err, want)
					checkUnchanged(t, label, "export/f", p, before)
				})
			}
		}
	}
}

// Renames racing walks and reads on one export: two connections move a file
// and a directory back and forth between two parents while a third walks to
// them, reads them and clunks its fids. Run under -race (the gate does) this
// checks the server's own state for data races; every read that succeeds
// returns a file of the export, and nothing outside it changes.
//
// Each mover owns its entry and its two parents, so every one of its renames
// must succeed. The reader's racing steps may fail as a name moves (ENOENT,
// or EINVAL from the library for a deleted fid), so every few renames each
// mover hands the reader the entry's current place and waits while it reads
// it there (it must succeed) before moving on; the other mover keeps going
// meanwhile. All three start together. What is asserted: every rename
// succeeds, every hand-off read succeeds with the right content (so at least
// one read of the file and one of the directory's file), no read returns
// anything else, and nothing outside the export or in it changes. Racing
// reads are counted and logged, not required: whether any succeeds depends
// on the scheduler.
//
// Every rename here moves an entry between two DIFFERENT directories. A
// rename within one directory, racing a clunk that drops the last reference
// to the renamed entry's fid, deadlocks the library itself (hugelgupf/p9
// v0.3.0: renameChildTo holds the directory's childMu in removeWithName, and
// the final DecRef's removeChild takes it again), whatever File the server
// uses; that is upstream's to fix and is not what this test is about.
func TestP9Confine_ConcurrentRenamesAndReads(t *testing.T) {
	const (
		iterations = 150
		handEvery  = 15 // renames between two hand-offs to the reader
	)
	type readAt struct {
		class int // 0 the file, 1 the directory's file
		names []string
		done  chan struct{}
	}
	for _, m := range p9ConfineModes() {
		t.Run(m.name, func(t *testing.T) {
			label := fmt.Sprintf("concurrent %s", m.name)
			w := newConfineWorld(t)
			confineFile(t, w.outside, "f", confineSecret)
			confineFile(t, w.outside, "d/f", confineSecret)
			confineFile(t, w.export, "a/f", "file-content\n")
			confineFile(t, w.export, "p1/d/f", "dir-content\n")
			confineMkdir(t, filepath.Join(w.export, "b"))
			confineMkdir(t, filepath.Join(w.export, "p2"))
			outside := snapshotTree(t, w.outside)
			srv := serveConfine(t, w.export, m, false)
			c1, r1 := connectConfine(t, srv)
			c2, r2 := connectConfine(t, srv)
			c3, r3 := connectConfine(t, srv)

			var (
				mu   sync.Mutex
				errs []string
			)
			fail := func(format string, args ...any) {
				mu.Lock()
				defer mu.Unlock()
				if len(errs) < 20 {
					errs = append(errs, fmt.Sprintf(format, args...))
				}
			}
			moved := func(err error) bool {
				return errors.Is(err, syscall.ENOENT) || errors.Is(err, syscall.EINVAL)
			}
			want := [2]string{"file-content\n", "dir-content\n"}
			start := make(chan struct{})
			handoff := make(chan readAt)
			moversDone := make(chan struct{})
			var movers sync.WaitGroup

			// mover moves entry between parents a and b (fids on c), handing
			// the reader its place every handEvery renames.
			mover := func(c *p9raw, root uint32, class int, parents [2]string, entry string, tail []string) {
				defer movers.Done()
				var dirs [2]uint32
				for i, p := range parents {
					dirs[i] = c.fid()
					if _, err := c.walk(root, dirs[i], p); err != nil {
						fail("walk %s: %v", p, err)
						return
					}
				}
				<-start
				at := 0 // the parent the entry is in
				for i := 0; i < iterations; i++ {
					if err := c.renameat(dirs[at], entry, dirs[1-at], entry); err != nil {
						fail("rename %s/%s -> %s/%s (%d): %v", parents[at], entry, parents[1-at], entry, i, err)
						return
					}
					at = 1 - at
					if (i+1)%handEvery == 0 {
						r := readAt{class: class, names: append([]string{parents[at], entry}, tail...), done: make(chan struct{})}
						handoff <- r
						<-r.done
					}
				}
			}
			movers.Add(2)
			go mover(c1, r1, 0, [2]string{"a", "b"}, "f", nil)
			go mover(c2, r2, 1, [2]string{"p1", "p2"}, "d", []string{"f"})
			go func() { movers.Wait(); close(moversDone) }()

			var reads, racingReads [2]int
			// read walks names, opens and reads; racing reports whether a
			// failure because the name moved is allowed.
			read := func(class int, names []string, racing bool) {
				f := c3.fid()
				defer func() { _ = c3.clunk(f) }()
				if _, err := c3.walk(r3, f, names...); err != nil {
					if !racing || !moved(err) {
						fail("walk %v: %v", names, err)
					}
					return
				}
				if _, err := c3.lopen(f, oRDONLY); err != nil {
					if !racing || !moved(err) {
						fail("open %v: %v", names, err)
					}
					return
				}
				data, err := c3.read(f, 0, 64)
				if err != nil {
					fail("read %v: %v", names, err)
					return
				}
				if string(data) != want[class] {
					fail("read %v = %q: want %q", names, data, want[class])
					return
				}
				reads[class]++
				if racing {
					racingReads[class]++
				}
			}
			racing := [][]string{{"a", "f"}, {"b", "f"}, {"p1", "d", "f"}, {"p2", "d", "f"}}
			close(start)
		reader:
			for i := 0; ; i++ {
				select {
				case r := <-handoff:
					read(r.class, r.names, false)
					close(r.done)
				case <-moversDone:
					break reader
				default:
					read(i%4/2, racing[i%4], true)
				}
			}
			for _, e := range errs {
				t.Errorf("%s: %s", label, e)
			}
			for class, what := range []string{"the file", "the directory's file"} {
				if reads[class] == 0 {
					t.Errorf("%s: no read of %s succeeded", label, what)
				}
			}
			t.Logf("%s: successful reads: file %d (%d racing), directory's file %d (%d racing)",
				label, reads[0], racingReads[0], reads[1], racingReads[1])
			checkTreeUnchanged(t, label, "outside/", w.outside, outside)
			// The export still holds exactly its two files.
			var found []string
			if err := filepath.Walk(w.export, func(p string, fi os.FileInfo, err error) error {
				if err != nil {
					return err
				}
				if fi.Mode().IsRegular() {
					found = append(found, hostContent(t, p))
				}
				return nil
			}); err != nil {
				t.Fatalf("%s: walk the export: %v", label, err)
			}
			sort.Strings(found)
			if strings.Join(found, "") != "dir-content\nfile-content\n" {
				t.Errorf("%s: the export's files are now %q", label, found)
			}
		})
	}
}

// More 9P2000.L open flags on the wire (P9_DOTL_*).
const (
	oNONBLOCK = uint32(0o4000)
	oDSYNC    = uint32(0o10000)
	oSYNC     = uint32(0o4000000)
)

// lopenWithin is Tlopen of fid with a deadline: a regression that opens a
// FIFO on the host would park the server in open(2) until a writer came, so
// on the deadline the FIFO (when one is named) is opened O_RDWR, which
// satisfies both ends and releases the server, and the test fails instead of
// hanging.
func lopenWithin(t *testing.T, c *p9raw, fid, flags uint32, fifo string) error {
	t.Helper()
	done := make(chan error, 1)
	go func() {
		_, err := c.lopen(fid, flags)
		done <- err
	}()
	select {
	case err := <-done:
		return err
	case <-time.After(5 * time.Second):
		if fifo != "" {
			if fd, err := unix.Open(fifo, unix.O_RDWR|unix.O_NONBLOCK|unix.O_CLOEXEC, 0); err == nil {
				defer unix.Close(fd)
				<-done
			}
		}
		t.Fatalf("Tlopen (flags %#o) did not answer within 5s: the server opened a FIFO", flags)
		return nil
	}
}

// The server opens only regular files and directories (Tlopen): a FIFO and a
// character device in the export are refused with EPERM in every mode (a
// socket with EINVAL, by the library), never opened on the host, while their
// metadata still reads.
// A regular file still opens in every mode a guest uses, a directory reads,
// a symlink is still ELOOP, and O_TRUNC (through the reopen of the pinned
// object) truncates exactly the file named. Both configurations, and a
// read-only export.
func TestP9Confine_OpenOnlyFilesAndDirectories(t *testing.T) {
	for _, m := range p9ConfineModes() {
		for _, readOnly := range []bool{false, true} {
			name := m.name
			if readOnly {
				name += "/read-only"
			}
			t.Run(name, func(t *testing.T) {
				w := newConfineWorld(t)
				fifo := filepath.Join(w.export, "fifo")
				mustP9(t, "mkfifo", unix.Mkfifo(fifo, 0o666))
				mustP9(t, "mknod socket", unix.Mknod(filepath.Join(w.export, "sock"), unix.S_IFSOCK|0o666, 0))
				devErr := unix.Mknod(filepath.Join(w.export, "null"), unix.S_IFCHR|0o666, int(unix.Mkdev(1, 3)))
				f := confineFile(t, w.export, "f", "hello world")
				g := confineFile(t, w.export, "g", "sibling")
				confineMkdir(t, filepath.Join(w.export, "d"))
				confineFile(t, w.export, "d/inner", "x")
				mustP9(t, "symlink", os.Symlink("f", filepath.Join(w.export, "ln")))
				c, root := connectConfine(t, serveConfine(t, w.export, m, readOnly))

				modes := []uint32{oRDONLY, oRDONLY | oNONBLOCK}
				if !readOnly {
					modes = append(modes, oWRONLY, oRDWR, oRDWR|oNONBLOCK, oWRONLY|oAPPEND)
				}
				for _, special := range []string{"fifo", "sock", "null"} {
					t.Run(special, func(t *testing.T) {
						if special == "null" && devErr != nil {
							t.Skipf("mknod of a character device is not permitted here (%v): the device case is not run", devErr)
						}
						named := ""
						if special == "fifo" {
							named = fifo
						}
						// The p9 library itself answers EINVAL for a socket
						// (not one of its CanOpen types) before Open is
						// reached; Open's own refusal of one is
						// TestConfinedOpenRefusesSpecialFiles.
						want := syscall.EPERM
						if special == "sock" {
							want = syscall.EINVAL
						}
						for _, flags := range modes {
							fid := c.fid()
							mustWalk(t, c, root, fid, special)
							err := lopenWithin(t, c, fid, flags, named)
							wantErrno(t, special, fmt.Sprintf("Tlopen %#o", flags), err, want)
							_ = c.clunk(fid)
						}
						// Its metadata still reads (never by opening it).
						fid := c.fid()
						mustWalk(t, c, root, fid, special)
						if _, err := c.getattr(fid, p9GetAttrAll); err != nil {
							t.Errorf("Tgetattr %s: %v", special, err)
						}
						_ = c.clunk(fid)
					})
				}

				fileModes := []uint32{oRDONLY, oRDONLY | oNONBLOCK}
				if !readOnly {
					fileModes = append(fileModes, oWRONLY, oRDWR, oWRONLY|oAPPEND, oRDWR|oAPPEND, oRDWR|oDSYNC, oRDWR|oSYNC, oRDWR|oNONBLOCK)
				}
				for _, flags := range fileModes {
					fid := c.fid()
					mustWalk(t, c, root, fid, "f")
					if _, err := c.lopen(fid, flags); err != nil {
						t.Errorf("Tlopen f %#o: %v", flags, err)
					} else if flags&3 != oWRONLY {
						if data, err := c.read(fid, 0, 64); err != nil || string(data) != "hello world" {
							t.Errorf("read f after Tlopen %#o = %q, %v", flags, data, err)
						}
					}
					_ = c.clunk(fid)
				}

				d := c.fid()
				mustWalk(t, c, root, d, "d")
				if _, err := c.lopen(d, oRDONLY); err != nil {
					t.Errorf("Tlopen d: %v", err)
				} else if names, err := c.readdirNames(d); err != nil || !slicesContain(names, "inner") {
					t.Errorf("readdir d = %v, %v", names, err)
				}
				_ = c.clunk(d)
				if !readOnly {
					for _, flags := range []uint32{oWRONLY, oRDWR} {
						d := c.fid()
						mustWalk(t, c, root, d, "d")
						_, err := c.lopen(d, flags)
						wantErrno(t, "directory", fmt.Sprintf("Tlopen %#o", flags), err, syscall.EISDIR)
						_ = c.clunk(d)
					}
				}

				// A symlink: refused by the library (EINVAL) as before; Open's
				// own ELOOP is TestConfinedOpenRefusesSpecialFiles.
				ln := c.fid()
				mustWalk(t, c, root, ln, "ln")
				_, err := c.lopen(ln, oRDONLY)
				wantErrno(t, "symlink", "Tlopen", err, syscall.EINVAL)
				_ = c.clunk(ln)

				if readOnly {
					tf := c.fid()
					mustWalk(t, c, root, tf, "f")
					_, err := c.lopen(tf, oWRONLY|oTRUNC)
					wantErrno(t, "read-only", "Tlopen O_TRUNC", err, syscall.EROFS)
					if got := hostContent(t, f); got != "hello world" {
						t.Errorf("read-only: f is %q after a refused O_TRUNC", got)
					}
					return
				}
				ino := inode(t, f)
				tf := c.fid()
				mustWalk(t, c, root, tf, "f")
				if _, err := c.lopen(tf, oWRONLY|oTRUNC); err != nil {
					t.Fatalf("Tlopen f O_WRONLY|O_TRUNC: %v", err)
				}
				if got := hostContent(t, f); got != "" {
					t.Errorf("f is %q after O_TRUNC, want empty", got)
				}
				if inode(t, f) != ino {
					t.Error("O_TRUNC replaced f instead of truncating it")
				}
				if got := hostContent(t, g); got != "sibling" {
					t.Errorf("the sibling g is %q, want it untouched", got)
				}
			})
		}
	}
}

func slicesContain(names []string, want string) bool {
	for _, n := range names {
		if n == want {
			return true
		}
	}
	return false
}

// openFDs is the number of descriptors this process has open.
func openFDs(t *testing.T) int {
	t.Helper()
	ents, err := os.ReadDir("/proc/self/fd")
	if err != nil {
		t.Fatalf("read /proc/self/fd: %v", err)
	}
	return len(ents)
}

// A Txattrwalk sent on an OPEN fid (the Linux client sends getxattr on the
// inode's open fid when its dentry has none: fs/9p/fid.c v9fs_fid_find) is
// refused (EINVAL) and makes no xattr fid (a Tclunk of its number is EBADF),
// so nothing shares the open fid's File: reads and writes through the open
// fid go on after any number of refusals, for a value (a name) and the list
// (""), and the descriptor goes with the open fid's own clunk.
func TestP9Confine_XattrwalkOnOpenFid(t *testing.T) {
	for _, m := range p9ConfineModes() {
		for _, attr := range []string{"user.a", ""} {
			t.Run(fmt.Sprintf("%s/%q", m.name, attr), func(t *testing.T) {
				label := fmt.Sprintf("xattr on open fid %s %q", m.name, attr)
				w := newConfineWorld(t)
				p := confineFile(t, w.export, "f", "0123456789")
				setUserXattr(t, p, "user.a", "va")
				c, root := connectConfine(t, serveConfine(t, w.export, m, false))
				f := c.fid()
				mustWalk(t, c, root, f, "f")
				base := openFDs(t)
				_, err := c.lopen(f, oRDWR)
				mustP9(t, "Tlopen f", err)
				if n := openFDs(t); n != base+1 {
					t.Fatalf("%s: %d descriptors after Tlopen, want %d", label, n, base+1)
				}

				content := "0123456789"
				for i := 0; i < 10; i++ {
					x := c.fid()
					if _, err := c.xattrwalk(f, x, attr); !errors.Is(err, syscall.EINVAL) {
						t.Fatalf("%s: Txattrwalk %d on the open fid = %v, want EINVAL", label, i, describeP9Err(err))
					}
					if err := c.clunk(x); !errors.Is(err, syscall.EBADF) {
						t.Errorf("%s: Tclunk of the refused xattr fid %d = %v, want EBADF (no fid made)", label, i, describeP9Err(err))
					}
					data, err := c.read(f, 0, 64)
					if err != nil || string(data) != content {
						t.Fatalf("%s: Tread through the open fid after refusal %d = %q, %v; want %q", label, i, data, err, content)
					}
					add := string(rune('a' + i))
					if _, err := c.write(f, uint64(len(content)), []byte(add)); err != nil {
						t.Fatalf("%s: Twrite through the open fid after refusal %d: %v", label, i, err)
					}
					content += add
					if n := openFDs(t); n != base+1 {
						t.Errorf("%s: %d descriptors with f open after refusal %d, want %d", label, n, i, base+1)
					}
				}
				if got := hostContent(t, p); got != content {
					t.Errorf("%s: host f = %q, want %q", label, got, content)
				}
				if got, _ := hostXattr(t, p, "user.a"); got != "va" {
					t.Errorf("%s: host user.a = %q, want va", label, got)
				}
				mustP9(t, "Tclunk f", c.clunk(f))
				if n := openFDs(t); n != base {
					t.Errorf("%s: %d descriptors after f's clunk, want %d (the open descriptor leaked)", label, n, base)
				}
			})
		}
	}
}

// A directory fid stays whole after many refused Txattrwalks of its
// children (each child walked from it, refused, clunked): it still walks,
// opens and lists, an open clone of it still lists, and it still follows a
// rename of the directory. Had a Txattrwalk made an xattr fid, each one's
// clunk would have dropped a reference the parent fid never gave
// (p9/handlers.go txattrwalk), closing it and taking it out of the path
// tree, so the rename would no longer reach it.
func TestP9Confine_ParentFidSurvivesRefusedXattrwalks(t *testing.T) {
	const n = 100
	for _, m := range p9ConfineModes() {
		t.Run(m.name, func(t *testing.T) {
			label := fmt.Sprintf("parent fid %s", m.name)
			w := newConfineWorld(t)
			confineFile(t, w.export, "d/f", "inside-f\n")
			c, root := connectConfine(t, serveConfine(t, w.export, m, false))
			d := c.fid()
			mustWalk(t, c, root, d, "d")
			dOpen := cloneFid(t, c, d)
			if _, err := c.lopen(dOpen, oRDONLY); err != nil {
				t.Fatalf("%s: Tlopen d: %v", label, err)
			}
			for i := 0; i < n; i++ {
				child := c.fid()
				mustWalk(t, c, d, child, "f")
				name := ""
				if i%2 == 1 {
					name = "user.x"
				}
				if _, err := c.xattrwalk(child, c.fid(), name); !errors.Is(err, syscall.EINVAL) {
					t.Fatalf("%s: Txattrwalk %d of a child = %v, want EINVAL", label, i, describeP9Err(err))
				}
				mustP9(t, "Tclunk child", c.clunk(child))
			}
			if _, err := c.getattr(d, p9GetAttrAll); err != nil {
				t.Errorf("%s: Tgetattr d after %d refused Txattrwalks: %v", label, n, err)
			}
			if names, err := c.readdirNames(dOpen); err != nil || !containsAll(names, "f") {
				t.Errorf("%s: Treaddir of the open d = %v, %v", label, names, err)
			}
			mustP9(t, "Trenameat d -> d2", c.renameat(root, "d", root, "d2"))
			data, err := readThrough(c, d, "f")
			if err != nil || string(data) != "inside-f\n" {
				t.Errorf("%s: reading f through d after the rename = %q, %v; want inside-f (d follows the rename)", label, data, describeP9Err(err))
			}
			dl := cloneFid(t, c, d)
			if _, err := c.lopen(dl, oRDONLY); err != nil {
				t.Errorf("%s: Tlopen d after the rename: %v", label, err)
			} else if names, err := c.readdirNames(dl); err != nil || !containsAll(names, "f") {
				t.Errorf("%s: Treaddir d after the rename = %v, %v", label, names, err)
			}
		})
	}
}
