//go:build unix

package gatepath

import (
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"strings"

	"golang.org/x/sys/unix"
)

// Seams for the tests: a directory made by someone else between the look
// and the make, this process's user, and a hook run with each component's
// path once the walk holds its descriptor (a parent swapped meanwhile).
var (
	mkdirat   = unix.Mkdirat
	geteuid   = os.Geteuid
	afterOpen = func(string) {}
)

const dirFlags = unix.O_DIRECTORY | unix.O_RDONLY | unix.O_CLOEXEC

// trusted reports whether a file of owner uid may be relied on: root's or
// this process's user's.
func trusted(uid uint32) bool { return uid == 0 || uid == uint32(geteuid()) }

// modeFunc gives the mode to make a missing directory at path with, and
// whether that mode is set exactly (through the new directory's
// descriptor) rather than left to the umask.
type modeFunc func(path string) (fs.FileMode, bool)

// walk opens dir from the root, one component at a time, making each
// missing component with mode(path), and returns dir's descriptor (the
// caller closes it). An existing directory is never changed.
func walk(dir string, mode modeFunc) (int, error) {
	dir = filepath.Clean(dir)
	if !filepath.IsAbs(dir) {
		return -1, fmt.Errorf("%s is not an absolute path", dir)
	}
	fd, err := unix.Open("/", dirFlags, 0)
	if err != nil {
		return -1, fmt.Errorf("open /: %w", err)
	}
	cur := "/"
	for _, name := range strings.Split(strings.TrimPrefix(dir, "/"), "/") {
		if name == "" {
			continue
		}
		path := filepath.Join(cur, name)
		next, err := step(fd, path, name, mode)
		unix.Close(fd)
		if err != nil {
			return -1, err
		}
		afterOpen(path)
		fd, cur = next, path
	}
	return fd, nil
}

// step opens name in the directory pfd (name's path is path), making it
// when it is missing. A link is followed only when root or this process's
// user owns it; a directory that appears between the look and the make
// (EEXIST) is used only when root or this process's user owns it, and is
// never changed.
func step(pfd int, path, name string, mode modeFunc) (int, error) {
	fd, err := unix.Openat(pfd, name, dirFlags|unix.O_NOFOLLOW, 0)
	switch {
	case err == nil:
		return fd, nil
	case errors.Is(err, unix.ELOOP) || errors.Is(err, unix.ENOTDIR):
		var st unix.Stat_t
		if err := unix.Fstatat(pfd, name, &st, unix.AT_SYMLINK_NOFOLLOW); err != nil {
			return -1, fmt.Errorf("%s: %w", path, err)
		}
		if st.Mode&unix.S_IFMT != unix.S_IFLNK {
			return -1, fmt.Errorf("%s is not a directory", path)
		}
		if !trusted(st.Uid) {
			return -1, fmt.Errorf("%s is a symbolic link owned by uid %d (not root or this server's user): not followed on the way to the gate's directories", path, st.Uid)
		}
		fd, err := unix.Openat(pfd, name, dirFlags, 0)
		if err != nil {
			return -1, fmt.Errorf("%s: %w", path, err)
		}
		return fd, nil
	case !errors.Is(err, unix.ENOENT):
		return -1, fmt.Errorf("%s: %w", path, err)
	}
	m, fix := mode(path)
	made := true
	if err := mkdirat(pfd, name, uint32(m.Perm())); err != nil {
		if !errors.Is(err, unix.EEXIST) {
			return -1, &fs.PathError{Op: "mkdir", Path: path, Err: err}
		}
		made = false
	}
	fd, err = unix.Openat(pfd, name, dirFlags|unix.O_NOFOLLOW, 0)
	if err != nil {
		return -1, fmt.Errorf("%s: %w", path, err)
	}
	var st unix.Stat_t
	if err := unix.Fstat(fd, &st); err != nil {
		unix.Close(fd)
		return -1, fmt.Errorf("%s: %w", path, err)
	}
	if !made {
		if !trusted(st.Uid) {
			unix.Close(fd)
			return -1, fmt.Errorf("%s appeared while the server was making it, owned by uid %d (not root or this server's user): not used", path, st.Uid)
		}
		return fd, nil
	}
	if st.Uid != uint32(geteuid()) {
		unix.Close(fd)
		return -1, fmt.Errorf("%s: the directory the server made is owned by uid %d", path, st.Uid)
	}
	if fix {
		if err := unix.Fchmod(fd, uint32(m.Perm())); err != nil {
			unix.Close(fd)
			return -1, fmt.Errorf("%s: %w", path, err)
		}
	}
	return fd, nil
}

// MkdirAll is os.MkdirAll(dir, perm) when no gate is configured. With one,
// it is one descriptor-relative walk (see the package comment): each
// directory it makes on the way to the gate's directories gets Mode(dir,
// perm) exactly, whatever the umask; any other it makes gets perm under the
// umask; a directory that exists is never changed.
func MkdirAll(dir string, perm fs.FileMode) error {
	if !configured() {
		return os.MkdirAll(dir, perm)
	}
	if !filepath.IsAbs(dir) {
		abs, err := filepath.Abs(dir)
		if err != nil {
			return err
		}
		dir = abs
	}
	if fi, err := os.Stat(dir); err == nil && fi.IsDir() {
		return nil // nothing to make, and nothing that exists is changed
	}
	fd, err := walk(dir, func(p string) (fs.FileMode, bool) { return Mode(p, perm), fixed(p) })
	if err != nil {
		return err
	}
	unix.Close(fd)
	return nil
}

// PrepareGateDir makes the gate directory dir and every missing directory
// above it, through one descriptor-relative walk: the directories above
// are made TraverseMode, dir is made GateLeafMode and given to uid:gid,
// each through its own descriptor. Nothing that exists is changed: an
// existing dir that is not a directory of uid:gid, mode GateLeafMode, is
// an error naming it and the fix.
func PrepareGateDir(dir string, uid, gid uint32) error {
	dir = filepath.Clean(dir)
	pfd, err := walk(filepath.Dir(dir), func(string) (fs.FileMode, bool) { return TraverseMode, true })
	if err != nil {
		return err
	}
	defer unix.Close(pfd)
	name := filepath.Base(dir)
	made := true
	if err := mkdirat(pfd, name, uint32(GateLeafMode)); err != nil {
		if !errors.Is(err, unix.EEXIST) {
			return &fs.PathError{Op: "mkdir", Path: dir, Err: err}
		}
		made = false
	}
	fd, err := unix.Openat(pfd, name, dirFlags|unix.O_NOFOLLOW, 0)
	if err != nil {
		if errors.Is(err, unix.ELOOP) || errors.Is(err, unix.ENOTDIR) {
			return fmt.Errorf("the gate directory %s exists and is not a directory (a link or a file); remove it and the server makes it at the next gated start", dir)
		}
		return fmt.Errorf("%s: %w", dir, err)
	}
	defer unix.Close(fd)
	var st unix.Stat_t
	if err := unix.Fstat(fd, &st); err != nil {
		return fmt.Errorf("%s: %w", dir, err)
	}
	if !made {
		if st.Uid != uid || st.Gid != gid || fs.FileMode(st.Mode).Perm() != GateLeafMode {
			return fmt.Errorf("the gate directory %s exists with owner %d:%d and mode %04o, not %d:%d and %04o; the server does not change a directory that exists: remove it (the server makes it at the next gated start) or run chown %d:%d %s && chmod %04o %s",
				dir, st.Uid, st.Gid, fs.FileMode(st.Mode).Perm(), uid, gid, GateLeafMode, uid, gid, dir, GateLeafMode, dir)
		}
		return nil
	}
	if st.Uid != uint32(geteuid()) {
		return fmt.Errorf("%s: the directory the server made is owned by uid %d", dir, st.Uid)
	}
	if st.Uid != uid || st.Gid != gid {
		if err := unix.Fchown(fd, int(uid), int(gid)); err != nil {
			return fmt.Errorf("give %s to %d:%d: %w", dir, uid, gid, err)
		}
	}
	return unix.Fchmod(fd, uint32(GateLeafMode))
}
