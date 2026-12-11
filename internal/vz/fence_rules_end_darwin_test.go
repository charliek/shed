//go:build darwin

package vz

// Ruling B5 against real processes and macOS's real process table (plan
// 047 §3.3.8): a frozen holder, a frozen holder and child, and a holder
// already gone with its recorded child alive are ended by the launch record
// with no answer from the holder. The holder and its stack child are this
// test binary run again in a role (endTestRole), with a holder's and a
// stack child's argv.

import (
	"bufio"
	"os"
	"os/exec"
	"slices"
	"strconv"
	"strings"
	"syscall"
	"testing"
	"time"

	"github.com/charliek/shed/internal/config"
	"github.com/charliek/shed/internal/vznet/helper"
)

const endTestRole = "SHED_VZ_ENDTEST_ROLE"

func init() {
	switch os.Getenv(endTestRole) {
	case "stack":
		time.Sleep(time.Minute)
		os.Exit(0)
	case "holder":
		// Starts its stack child, prints its pid, and waits.
		exe, err := os.Executable()
		if err != nil {
			os.Exit(2)
		}
		c := exec.Command(exe)
		c.Args = []string{exe, "vz-net", "stack"}
		c.Env = append(os.Environ(), endTestRole+"=stack")
		if err := c.Start(); err != nil {
			os.Exit(2)
		}
		os.Stdout.WriteString(strconv.Itoa(c.Process.Pid) + "\n")
		time.Sleep(time.Minute)
		os.Exit(0)
	}
}

func TestFenceRulesEndRealHelper(t *testing.T) {
	for _, tc := range []struct {
		name string
		// freezeHolder, freezeChild: SIGSTOPped before the end;
		// holderGone: the holder is ended (and reaped) before it.
		freezeHolder, freezeChild, holderGone bool
	}{
		{name: "a frozen holder whose status does not answer", freezeHolder: true},
		{name: "a frozen holder and a frozen child", freezeHolder: true, freezeChild: true},
		{name: "the holder is gone, its recorded child alive", holderGone: true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			exe, err := os.Executable()
			if err != nil {
				t.Fatal(err)
			}
			hc := exec.Command(exe)
			hc.Args = []string{exe, "vz-net", "holder"}
			hc.Env = append(os.Environ(), endTestRole+"=holder")
			out, err := hc.StdoutPipe()
			if err != nil {
				t.Fatal(err)
			}
			if err := hc.Start(); err != nil {
				t.Fatal(err)
			}
			hpid := hc.Process.Pid
			line, err := bufio.NewReader(out).ReadString('\n')
			if err != nil {
				_ = hc.Process.Kill()
				t.Fatal(err)
			}
			cpid, err := strconv.Atoi(strings.TrimSpace(line))
			if err != nil {
				t.Fatal(err)
			}
			reaped := false
			t.Cleanup(func() {
				_ = syscall.Kill(cpid, syscall.SIGKILL)
				_ = syscall.Kill(hpid, syscall.SIGKILL)
				if !reaped {
					_ = hc.Wait()
				}
			})

			procs, table := helper.SystemProcs(), helper.SystemProcTable()
			hstart, err := procs.StartTime(hpid)
			if err != nil {
				t.Fatal(err)
			}
			hargv, err := procs.Args(hpid)
			if err != nil {
				t.Fatal(err)
			}
			var cstart uint64
			waitFor(t, "the stack child's exec", func() bool {
				a, err := procs.Args(cpid)
				return err == nil && stackChildArgv(a)
			})
			if cstart, err = procs.StartTime(cpid); err != nil {
				t.Fatal(err)
			}
			if kids, err := table.Children(hpid); err != nil || !slices.Contains(kids, cpid) {
				t.Fatalf("the process table's children of %d: %v (%v)", hpid, kids, err)
			}
			if pp, err := table.Parent(cpid); err != nil || pp != hpid {
				t.Fatalf("parent of %d: %d (%v)", cpid, pp, err)
			}
			if tc.freezeHolder {
				if err := syscall.Kill(hpid, syscall.SIGSTOP); err != nil {
					t.Fatal(err)
				}
			}
			if tc.freezeChild {
				if err := syscall.Kill(cpid, syscall.SIGSTOP); err != nil {
					t.Fatal(err)
				}
			}
			if tc.holderGone {
				_ = hc.Process.Kill()
				_ = hc.Wait()
				reaped = true
			}

			e := newFenceEnv(t, &config.ServerConfig{})
			f := e.f
			f.procs, f.table = procs, table
			f.signal = func(pid int, sig syscall.Signal) error { return syscall.Kill(pid, sig) }
			f.verifyTimeout = 5 * time.Second
			rec := &fenceRecord{Name: "box", CreatedAt: fenceT0, Mode: config.NetworkProfileGated, SocketDir: t.TempDir(),
				Holder: &fenceProc{PID: hpid, StartTime: hstart, Argv: hargv}, Child: &fenceProc{PID: cpid, StartTime: cstart}}
			en := &fenceEntry{rec: rec, state: fenceLive}
			key := fenceKey("box", fenceT0)
			f.mu.Lock()
			f.entries[key] = en
			f.mu.Unlock()

			unlock := e.locks.Acquire("box")
			err = f.endHelper(e.ctx, key, en)
			unlock()
			if err != nil {
				t.Fatal(err)
			}
			for _, p := range []fenceProc{*rec.Holder, *rec.Child} {
				if alive, err := helper.Alive(procs, p.PID, p.StartTime); err != nil || alive {
					t.Fatalf("pid %d alive %v (%v) after the end", p.PID, alive, err)
				}
			}
			if st := e.entryState("box", fenceT0); st != fenceClosed {
				t.Fatalf("entry %v", st)
			}
		})
	}
}
