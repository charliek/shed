//go:build linux

package supervisor

import (
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"syscall"

	"golang.org/x/sys/unix"
)

// The directories on the way to the gate's, and the gate's own, are made
// by gatepath.PrepareGateDir (one descriptor-relative walk that changes no
// directory that exists); checkReach is the preflight after it.

// checkReach is the preflight before the gate starts: the gate's user
// (uid, its group gid and the groups it will hold) can search every
// directory on the way to dir, through any symbolic link, and can write
// and search dir itself. It reads the mode bits; a directory carrying an
// access control list is not judged (the gate's own start-up error then
// says what it met). The error names the first directory that stops it and
// the fix.
func checkReach(user, dir string, uid, gid uint32, groups []uint32) error {
	var paths []string
	for d := filepath.Clean(dir); ; d = filepath.Dir(d) {
		paths = append(paths, d)
		if filepath.Dir(d) == d {
			break
		}
	}
	if real, err := filepath.EvalSymlinks(dir); err == nil && real != filepath.Clean(dir) {
		for d := real; ; d = filepath.Dir(d) {
			paths = append(paths, d)
			if filepath.Dir(d) == d {
				break
			}
		}
	}
	// From the root down, so the first refusal is the one the gate meets.
	slices.Reverse(paths)
	seen := map[string]bool{}
	for _, p := range paths {
		if seen[p] {
			continue
		}
		seen[p] = true
		last := p == filepath.Clean(dir)
		need := uint32(1) // search
		if last {
			need = 3 // write and search
		}
		fi, err := os.Stat(p)
		if err != nil {
			return fmt.Errorf("its user %s cannot reach %s: %v", user, dir, err)
		}
		st, ok := fi.Sys().(*syscall.Stat_t)
		if !ok || hasACL(p) || permits(st, uid, gid, groups, need) {
			continue
		}
		if last {
			return fmt.Errorf("its user %s (uid %d) cannot write its directory %s (mode %04o, owner uid %d, group %d); remove the directory and let the server make it again", user, uid, p, fi.Mode().Perm(), st.Uid, st.Gid)
		}
		return fmt.Errorf("its user %s (uid %d) cannot reach %s: %s is mode %04o (owner uid %d, group %d) and gives it no search permission; give others search permission on it (chmod o+x %s) or choose a directory it can reach", user, uid, dir, p, fi.Mode().Perm(), st.Uid, st.Gid, p)
	}
	return nil
}

// permits reports whether the mode bits of st give need (a mask of
// read 4, write 2, search 1) to a process of uid, gid and groups: the
// owner's bits when it owns the file, else the group's when it is in the
// group, else the others'.
func permits(st *syscall.Stat_t, uid, gid uint32, groups []uint32, need uint32) bool {
	m := st.Mode & 0o777
	switch {
	case st.Uid == uid:
		return (m>>6)&need == need
	case st.Gid == gid || slices.Contains(groups, st.Gid):
		return (m>>3)&need == need
	default:
		return m&need == need
	}
}

// hasACL reports whether path carries a POSIX access control list.
func hasACL(path string) bool {
	n, err := unix.Getxattr(path, "system.posix_acl_access", nil)
	return err == nil && n > 0
}
