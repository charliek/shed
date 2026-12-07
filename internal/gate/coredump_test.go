//go:build linux || darwin

package gate

import (
	"os"
	"os/exec"
	"testing"

	"golang.org/x/sys/unix"
)

// Plan 045 P16: after RefuseCoreDumps the process writes no core file (and
// on Linux is not dumpable). Run in a child process: the settings are the
// process's own and would outlive the test.
func TestRefuseCoreDumps(t *testing.T) {
	if os.Getenv("SHED_TEST_COREDUMP_CHILD") == "1" {
		if err := RefuseCoreDumps(); err != nil {
			t.Fatal(err)
		}
		var rl unix.Rlimit
		if err := unix.Getrlimit(unix.RLIMIT_CORE, &rl); err != nil {
			t.Fatal(err)
		}
		if rl.Cur != 0 || rl.Max != 0 {
			t.Fatalf("RLIMIT_CORE %d/%d", rl.Cur, rl.Max)
		}
		checkNotDumpable(t)
		return
	}
	cmd := exec.Command(os.Args[0], "-test.run", "^TestRefuseCoreDumps$", "-test.count=1")
	cmd.Env = append(os.Environ(), "SHED_TEST_COREDUMP_CHILD=1")
	if out, err := cmd.CombinedOutput(); err != nil {
		t.Fatalf("child: %v\n%s", err, out)
	}
}
