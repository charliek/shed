// Package gatepath is the way to a Firecracker server's gate directories
// (plan 043): the directories above the gate's control-socket and audit
// directories, which the gate's own user must be able to pass through.
//
// The server never changes a directory that exists. When it makes one on
// that way (its state directory, the Firecracker state and socket
// directories, the directories of the credential source bindings, the
// upgrade marker and the rest), it makes it so others may pass through it
// (0711 for an owner-only request, the mode asked for otherwise), whatever
// the umask, and only when a gate is configured (Configure) and the
// directory is on the way. Everything else is made as asked.
//
// Every make is one descriptor-relative walk from the root (walk_unix.go):
// each component is opened without following a link (a link owned by root
// or this process's user is followed: a system link such as /var/run), a
// missing one is made in the descriptor of its parent, and a mode is set
// only on a directory this call made, through its own descriptor. A
// parent swapped for a link between two steps changes nothing: the walk
// holds the parent's descriptor, not its name.
package gatepath

import (
	"io/fs"
	"path/filepath"
	"sync"
)

// TraverseMode is the mode of an owner-only directory made on the way to
// the gate's directories.
const TraverseMode fs.FileMode = 0o711

// GateLeafMode is the mode of a gate directory itself (PrepareGateDir).
const GateLeafMode fs.FileMode = 0o700

var (
	mu   sync.RWMutex
	ways map[string]bool // every proper ancestor of a gate directory
)

// GateDirs are the gate's two directories for a Firecracker server: its
// control socket's (in socket_dir) and its audit log's (beside the instance
// directory). internal/firecracker derives the same paths.
func GateDirs(socketDir, instanceDir string) []string {
	return []string{
		filepath.Join(socketDir, "gate"),
		filepath.Join(filepath.Dir(instanceDir), "gate"),
	}
}

// Configure records the gate's directories of this server: the server has a
// gate. With none (Configure not called, or called with none) the package
// changes nothing.
func Configure(gateDirs ...string) {
	m := map[string]bool{}
	for _, g := range gateDirs {
		g = filepath.Clean(g)
		for d := filepath.Dir(g); ; d = filepath.Dir(d) {
			m[d] = true
			if filepath.Dir(d) == d {
				break
			}
		}
	}
	mu.Lock()
	defer mu.Unlock()
	if len(m) == 0 {
		ways = nil
		return
	}
	ways = m
}

func configured() bool {
	mu.RLock()
	defer mu.RUnlock()
	return ways != nil
}

// OnPath reports whether dir is a directory above one of the gate's
// directories (Configure).
func OnPath(dir string) bool {
	mu.RLock()
	defer mu.RUnlock()
	return ways[filepath.Clean(dir)]
}

// Mode is the mode to make dir with: on the way to the gate's directories a
// mode without others' search gains it (0700 becomes 0711, 0750 0751);
// otherwise, or when perm already has it, perm.
func Mode(dir string, perm fs.FileMode) fs.FileMode {
	if perm.Perm()&0o001 == 0 && OnPath(dir) {
		return perm | 0o011
	}
	return perm
}

// fixed reports whether a directory made at dir with perm is given its
// mode exactly (the umask would take others' search bit): the ones on the
// way to the gate's directories.
func fixed(dir string) bool { return OnPath(dir) }
