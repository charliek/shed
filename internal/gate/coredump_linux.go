//go:build linux

package gate

import (
	"fmt"

	"golang.org/x/sys/unix"
)

// RefuseCoreDumps makes this process write no core file and not be dumpable
// (plan 045 P16): a process that holds gate credentials' values and shed
// CA keys in memory must not leave them on disk when it crashes, nor let
// another process of its user read its memory. Linux: PR_SET_DUMPABLE 0 and
// RLIMIT_CORE 0. Called early in shed-gate, and in the VZ holder and child.
func RefuseCoreDumps() error {
	if err := unix.Setrlimit(unix.RLIMIT_CORE, &unix.Rlimit{Cur: 0, Max: 0}); err != nil {
		return fmt.Errorf("refuse core dumps: RLIMIT_CORE: %w", err)
	}
	if err := unix.Prctl(unix.PR_SET_DUMPABLE, 0, 0, 0, 0); err != nil {
		return fmt.Errorf("refuse core dumps: PR_SET_DUMPABLE: %w", err)
	}
	return nil
}
