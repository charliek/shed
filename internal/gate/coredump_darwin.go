//go:build darwin

package gate

import (
	"fmt"

	"golang.org/x/sys/unix"
)

// RefuseCoreDumps makes this process write no core file (plan 045 P16): a
// process that holds gate credentials' values and shed CA keys in memory
// must not leave them on disk when it crashes. darwin: RLIMIT_CORE 0.
// Called early in the VZ holder and child.
func RefuseCoreDumps() error {
	if err := unix.Setrlimit(unix.RLIMIT_CORE, &unix.Rlimit{Cur: 0, Max: 0}); err != nil {
		return fmt.Errorf("refuse core dumps: RLIMIT_CORE: %w", err)
	}
	return nil
}
