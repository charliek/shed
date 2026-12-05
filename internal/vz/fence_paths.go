package vz

// Socket paths of a restricted shed (plan 044 V12, S0 A3). Portable: tested
// on Linux.

import (
	"fmt"
	"path/filepath"
	"strings"

	"github.com/charliek/shed/internal/config"
	"github.com/charliek/shed/internal/vznet/helper"
)

// sunPathMax is macOS's sun_path: 104 bytes, the terminating NUL included,
// so a socket path is at most 103 bytes.
const sunPathMax = 104

// vfkitSocketWorst is the longest name vfkit gives its own NIC-side socket
// in nic.sock's directory: S0 saw `vfkit-<pid hex>-<rand hex>.sock` of 20
// to 21 characters; this allows a pid of 8 hex digits and 16 random ones.
const vfkitSocketWorst = "vfkit-ffffffff-ffffffffffffffff.sock"

// vsockSocketPath is the host side of a VM's vsock port: vm.go's
// buildVfkitArgs and NewVZDialer name it so.
func vsockSocketPath(socketDir, name string, port uint32) string {
	return filepath.Join(socketDir, fmt.Sprintf("%s-%d.sock", name, port))
}

// restrictedSocketPaths are every socket path a restricted shed named name
// uses: its per-shed directory's nic.sock, ctl.sock and vfkit's own socket
// (the worst case), and the vsock sockets. The per-shed directory's name has
// a fixed length, so the key here stands for any incarnation's.
func restrictedSocketPaths(socketDir, name string, ports []uint32) []string {
	dir := fenceSocketDir(socketDir, strings.Repeat("f", fenceKeyLen))
	paths := []string{
		helper.NICPath(dir),
		filepath.Join(dir, helper.CtlSocketName),
		filepath.Join(dir, vfkitSocketWorst),
	}
	for _, p := range ports {
		paths = append(paths, vsockSocketPath(socketDir, name, p))
	}
	return paths
}

// restrictedPathCheck is the check a restricted create and start make
// (checkRestrictedSocketPaths); tests count its calls.
var restrictedPathCheck = checkRestrictedSocketPaths

// checkRestrictedSocketPaths refuses a restricted shed whose socket paths do
// not fit macOS's sun_path, before anything is launched, naming socket_dir.
// Open sheds are never checked (V2): their vsock paths overflow as they did
// before this plan (a pre-existing bug for names of 61 characters and more
// on the default socket_dir, S0 A3).
func checkRestrictedSocketPaths(socketDir, name string, ports []uint32) error {
	if !filepath.IsAbs(socketDir) {
		// The helper refuses a relative socket directory: refused here,
		// before anything is created.
		return fmt.Errorf("%w: shed %q: a restricted shed needs an absolute vz.socket_dir (now %s)",
			config.ErrInvalidShedRequestSentinel, name, socketDir)
	}
	for _, p := range restrictedSocketPaths(socketDir, name, ports) {
		if len(p) >= sunPathMax {
			return fmt.Errorf("%w: shed %q: its socket path %s is %d bytes, longer than macOS allows a socket (%d); a restricted shed needs a shorter name or a shorter vz.socket_dir (now %s)",
				config.ErrInvalidShedRequestSentinel, name, p, len(p), sunPathMax-1, socketDir)
		}
	}
	return nil
}
