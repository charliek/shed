//go:build darwin || linux

package helper

import (
	"errors"
	"os"
	"os/exec"
	"slices"
	"testing"
)

// The process table (ProcTable) names a running child of this process with
// this process as its parent, and neither once it is gone.
func TestSystemProcTable(t *testing.T) {
	table := SystemProcTable()
	c := exec.Command("sleep", "30")
	if err := c.Start(); err != nil {
		t.Fatal(err)
	}
	pid := c.Process.Pid
	for _, tc := range []struct {
		name string
		gone bool
	}{{"running", false}, {"gone", true}} {
		t.Run(tc.name, func(t *testing.T) {
			if tc.gone {
				_ = c.Process.Kill()
				_ = c.Wait()
			}
			kids, err := table.Children(os.Getpid())
			if err != nil {
				t.Fatal(err)
			}
			if slices.Contains(kids, pid) == tc.gone {
				t.Fatalf("children %v, pid %d listed: %v", kids, pid, !tc.gone)
			}
			pp, err := table.Parent(pid)
			if tc.gone {
				if !errors.Is(err, ErrNoProcess) {
					t.Fatalf("parent of a gone pid: %d (%v)", pp, err)
				}
				return
			}
			if err != nil || pp != os.Getpid() {
				t.Fatalf("parent %d (%v), want %d", pp, err, os.Getpid())
			}
		})
	}
}
