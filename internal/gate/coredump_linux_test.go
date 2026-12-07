//go:build linux

package gate

import (
	"testing"

	"golang.org/x/sys/unix"
)

func checkNotDumpable(t *testing.T) {
	t.Helper()
	v, err := unix.PrctlRetInt(unix.PR_GET_DUMPABLE, 0, 0, 0, 0)
	if err != nil {
		t.Fatal(err)
	}
	if v != 0 {
		t.Fatalf("dumpable %d", v)
	}
}
