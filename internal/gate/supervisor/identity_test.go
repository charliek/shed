//go:build linux

package supervisor

import (
	"context"
	"errors"
	"net/netip"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/charliek/shed/internal/config"
)

// signalledStart reports whether any signal went to pid at start.
func (w *fakeWorld) signalledStart(pid int, start uint64) bool {
	_, sigs := w.count()
	prefix := strconv.Itoa(pid) + "/" + strconv.FormatUint(start, 10) + " "
	for _, s := range sigs {
		if strings.HasPrefix(s, prefix) {
			return true
		}
	}
	return false
}

func (w *fakeWorld) signalledPID(pid int) bool {
	_, sigs := w.count()
	for _, s := range sigs {
		if strings.HasPrefix(s, strconv.Itoa(pid)+"/") {
			return true
		}
	}
	return false
}

// A gate the server started exits and is reaped, and its pid goes to
// another process before the server connects: the cleanup signals through
// the child's own handle, which finds it gone, and never reaches the
// process that has the pid now.
func TestAStartedGateWhosePidIsReusedIsNeverSignalled(t *testing.T) {
	w := newFakeWorld(t)
	w.reuseAfterSpawn = true
	cfg := w.config()
	s := w.newSup(cfg)
	err := s.Add(context.Background(), addrA, shed("alpha"))
	if err == nil || !errors.Is(err, config.ErrNetworkEnforcementUnavailableSentinel) {
		t.Fatalf("Add = %v, want 503", err)
	}
	w.mu.Lock()
	reused := w.reused
	w.mu.Unlock()
	// Make the process that took the pid an ordinary one, then let the
	// restarter try again a few times.
	w.writeProc(os.Getpid(), reused, []string{"/usr/bin/sleep", "60"}, uint32(os.Getuid()))
	w.mu.Lock()
	w.reuseAfterSpawn = false
	w.spawnErr = errors.New("no more gates")
	w.mu.Unlock()
	time.Sleep(150 * time.Millisecond)
	if w.signalledStart(os.Getpid(), reused) {
		t.Fatalf("the process that took the gate's pid was signalled: %v", w.signals)
	}
	if st, err := (procTable{root: w.proc}).startTime(os.Getpid()); err != nil || st != reused {
		t.Errorf("the process that took the pid is gone (start %d, %v)", st, err)
	}
}

// A process found in the table is replaced between the reads that identify
// it: the start time read before and after the command line differ, so it is
// not taken for a gate and nothing is signalled. Both at adoption (the
// record's pid) and in the sweep.
func TestAProcessReplacedBetweenReadsIsNeverSignalled(t *testing.T) {
	for _, viaRecord := range []bool{true, false} {
		name := "sweep"
		if viaRecord {
			name = "adoption"
		}
		t.Run(name, func(t *testing.T) {
			w := newFakeWorld(t)
			cfg := w.config()
			const pid = 6161
			w.writeProc(pid, 50, gateArgv(w.config().SocketPath), uint32(os.Getuid()))
			rec := &Record{Server: testServer, PID: 7171, Start: 1, UID: uint32(os.Getuid()), Instance: "aa",
				Socket: cfg.SocketPath, Listen: "172.30.0.1", Ports: cfg.Ports}
			if viaRecord {
				rec.PID, rec.Start = pid, 50
			}
			if err := writeRecord(cfg.RecordPath, rec); err != nil {
				t.Fatal(err)
			}
			var once sync.Once
			cfg.procAfterRead = func(p int, file string) {
				if p == pid && file == "cmdline" {
					// The gate exits, is reaped, and its pid goes to another
					// process, after its command line was read.
					once.Do(func() { w.writeProc(pid, 51, []string{"/usr/bin/sleep", "60"}, uint32(os.Getuid())) })
				}
			}
			s := w.newSup(cfg)
			if err := s.Adopt(context.Background()); err != nil {
				t.Fatal(err)
			}
			if s.Running() {
				t.Fatal("adopted a replaced process")
			}
			if w.signalledPID(pid) {
				t.Fatalf("pid %d was signalled: %v", pid, w.signals)
			}
			if st, err := (procTable{root: w.proc}).startTime(pid); err != nil || st != 51 {
				t.Errorf("the process at pid %d is gone (start %d, %v)", pid, st, err)
			}
		})
	}
}

// identify's reads: pinned before reading, and the same process throughout.
func TestIdentifyNeedsOneProcessThroughout(t *testing.T) {
	w := newFakeWorld(t)
	pt := procTable{root: w.proc}
	w.writeProc(8181, 70, gateArgv(w.config().SocketPath), uint32(os.Getuid()))
	g, ok, err := pt.identify(w.pin, 8181, w.config().SocketPath, uint32(os.Getuid()), 70)
	if err != nil || !ok || g.id != (procIdent{pid: 8181, start: 70, uid: uint32(os.Getuid())}) {
		t.Fatalf("identify = %+v, %v, %v", g, ok, err)
	}
	// Another start time than the one wanted.
	if _, ok, _ := pt.identify(w.pin, 8181, w.config().SocketPath, uint32(os.Getuid()), 69); ok {
		t.Error("identified at another start time")
	}
	// Replaced after the handle was taken and before the first read: the
	// reads agree with each other but the handle's process is gone.
	pt.afterRead = nil
	pin := func(pid int) (process, error) {
		h, err := w.pin(pid)
		w.writeProc(pid, 71, gateArgv(w.config().SocketPath), uint32(os.Getuid()))
		return h, err
	}
	if _, ok, _ := pt.identify(pin, 8181, w.config().SocketPath, uint32(os.Getuid()), 0); ok {
		t.Error("identified a process other than the one its handle holds")
	}
}

// adoptRejectedUnstoppable leaves a gate that the next server rejects
// (another build) and cannot stop.
func adoptRejectedUnstoppable(t *testing.T) (*fakeWorld, Config, *Supervisor, *fakeGate) {
	t.Helper()
	w := newFakeWorld(t)
	cfg := w.config()
	ctx := context.Background()
	s1 := w.newSup(cfg)
	if err := s1.Add(ctx, addrA, shed("alpha")); err != nil {
		t.Fatal(err)
	}
	fg := w.current()
	s1.Close()
	cfg2 := w.config()
	cfg2.Build = "v9.9.9 (other)"
	w.mu.Lock()
	w.signalErr = errors.New("operation not permitted")
	w.mu.Unlock()
	s2 := w.newSup(cfg2)
	err := s2.Adopt(ctx)
	if !errors.Is(err, config.ErrNetworkEnforcementUnavailableSentinel) {
		t.Fatalf("Adopt = %v, want 503", err)
	}
	return w, cfg2, s2, fg
}

// A gate that adoption rejects and that cannot be stopped is unresolved:
// its record is kept, no address is released, no gate starts, and the
// gated sheds stay closed, until it is verifiably stopped.
func TestAnUnstoppableRejectedGateHoldsEveryAddress(t *testing.T) {
	w, cfg, s, fg := adoptRejectedUnstoppable(t)
	ctx := context.Background()
	if r, _ := readRecord(cfg.RecordPath); r == nil {
		t.Fatal("the record of the unresolved gate was removed")
	}
	// The shed the old gate held (alpha, at addrA) is deleted: its address
	// is kept.
	err := s.Remove(ctx, addrA)
	if !errors.Is(err, config.ErrNetworkEnforcementUnavailableSentinel) {
		t.Fatalf("Remove = %v, want 503", err)
	}
	// Running gated sheds are closed, and no new gate starts.
	err = s.Replace(ctx, map[netip.Addr]*config.Shed{addrB: shed("bravo")})
	if err == nil {
		t.Fatal("Replace succeeded with an unresolved gate")
	}
	if s.Open() {
		t.Error("open with an unresolved gate")
	}
	if st, _ := s.ShedState(addrB, shed("bravo")); st != StateDown {
		t.Errorf("ShedState = %q", st)
	}
	w.mu.Lock()
	closed := len(w.closedWhy) > 0
	w.mu.Unlock()
	if !closed {
		t.Error("the gated sheds were not closed")
	}
	if n, _ := w.count(); n != 1 {
		t.Errorf("spawns = %d: a gate started beside the unresolved one", n)
	}
	select {
	case <-fg.exited:
		t.Fatal("the old gate exited")
	default:
	}

	// The stop works now: the retry stops it, and the gated shed opens on
	// a new gate.
	w.mu.Lock()
	w.signalErr = nil
	w.mu.Unlock()
	eventually(t, "the old gate to be stopped and a new one to hold bravo", func() bool {
		select {
		case <-fg.exited:
		default:
			return false
		}
		cur := w.current()
		return cur != fg && s.Open() && strings.Join(cur.be.names(), ",") == "bravo"
	})
	if err := s.Remove(ctx, addrA); err != nil {
		t.Errorf("Remove after it was stopped = %v", err)
	}
}

// With no gated shed running, the background retry alone resolves it, and
// the record goes.
func TestAnUnresolvedGateIsRetriedInTheBackground(t *testing.T) {
	w, cfg, s, fg := adoptRejectedUnstoppable(t)
	w.mu.Lock()
	w.signalErr = nil
	w.mu.Unlock()
	eventually(t, "the old gate to be stopped and its record removed", func() bool {
		select {
		case <-fg.exited:
		default:
			return false
		}
		r, _ := readRecord(cfg.RecordPath)
		return r == nil
	})
	if err := s.Remove(context.Background(), addrA); err != nil {
		t.Errorf("Remove = %v", err)
	}
}

// A gate of this server found by the sweep (not the record's) that cannot
// be stopped is unresolved the same way.
func TestAnUnstoppableSweptGateHoldsEveryAddress(t *testing.T) {
	w := newFakeWorld(t)
	cfg := w.config()
	ctx := context.Background()
	w.writeProc(6262, 60, gateArgv(w.config().SocketPath), uint32(os.Getuid()))
	rec := &Record{Server: testServer, PID: 7272, Start: 1, UID: uint32(os.Getuid()), Instance: "aa",
		Socket: cfg.SocketPath, Listen: "172.30.0.1", Ports: cfg.Ports}
	if err := writeRecord(cfg.RecordPath, rec); err != nil {
		t.Fatal(err)
	}
	w.signalErr = errors.New("operation not permitted")
	s := w.newSup(cfg)
	if err := s.Adopt(ctx); !errors.Is(err, config.ErrNetworkEnforcementUnavailableSentinel) {
		t.Fatalf("Adopt = %v, want 503", err)
	}
	if err := s.Remove(ctx, addrA); !errors.Is(err, config.ErrNetworkEnforcementUnavailableSentinel) {
		t.Fatalf("Remove = %v, want 503", err)
	}
	if err := s.Add(ctx, addrB, shed("bravo")); err == nil || s.Open() {
		t.Fatalf("Add = %v, open %v", err, s.Open())
	}
	w.mu.Lock()
	w.signalErr = nil
	w.mu.Unlock()
	eventually(t, "the swept gate to be stopped", func() bool {
		_, err := os.Stat(filepath.Join(w.proc, "6262"))
		return err != nil
	})
	eventually(t, "Remove to succeed", func() bool { return s.Remove(ctx, addrA) == nil })
}

// A process table that cannot be read leaves the search unverified: the
// same refusals until it can be read.
func TestAnUnreadableProcessTableHoldsEveryAddress(t *testing.T) {
	if os.Geteuid() == 0 {
		t.Skip("root reads a directory of mode 0")
	}
	w := newFakeWorld(t)
	cfg := w.config()
	ctx := context.Background()
	rec := &Record{Server: testServer, PID: 7373, Start: 1, UID: uint32(os.Getuid()), Instance: "aa",
		Socket: cfg.SocketPath, Listen: "172.30.0.1", Ports: cfg.Ports}
	if err := writeRecord(cfg.RecordPath, rec); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(w.proc, 0); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.Chmod(w.proc, 0o755) })
	s := w.newSup(cfg)
	if err := s.Adopt(ctx); !errors.Is(err, config.ErrNetworkEnforcementUnavailableSentinel) {
		t.Fatalf("Adopt = %v, want 503", err)
	}
	if err := s.Remove(ctx, addrA); !errors.Is(err, config.ErrNetworkEnforcementUnavailableSentinel) {
		t.Fatalf("Remove = %v, want 503", err)
	}
	if r, _ := readRecord(cfg.RecordPath); r == nil {
		t.Error("the record was removed while unverified")
	}
	if err := os.Chmod(w.proc, 0o755); err != nil {
		t.Fatal(err)
	}
	eventually(t, "the search to be repeated and the record removed", func() bool {
		r, _ := readRecord(cfg.RecordPath)
		return r == nil
	})
	if err := s.Remove(ctx, addrA); err != nil {
		t.Errorf("Remove = %v", err)
	}
	if err := s.Add(ctx, addrA, shed("alpha")); err != nil || !s.Open() {
		t.Errorf("Add = %v, open %v", err, s.Open())
	}
}

// A malformed record and a gate of this server that cannot be stopped: the
// record is kept (and the unresolved state marked) until the gate is
// verifiably stopped, so a second server start, with nothing in memory,
// still refuses to release addresses and keeps the gated sheds closed.
func TestAMalformedRecordWithAnUnstoppableGateSurvivesARestart(t *testing.T) {
	w := newFakeWorld(t)
	cfg := w.config()
	ctx := context.Background()
	w.writeProc(6363, 60, gateArgv(w.config().SocketPath), uint32(os.Getuid()))
	if err := os.MkdirAll(filepath.Dir(cfg.RecordPath), 0o755); err != nil {
		t.Fatal(err)
	}
	const garbage = "{not a record"
	if err := os.WriteFile(cfg.RecordPath, []byte(garbage), 0o600); err != nil {
		t.Fatal(err)
	}
	w.signalErr = errors.New("operation not permitted")

	s1 := w.newSup(cfg)
	if err := s1.Adopt(ctx); !errors.Is(err, config.ErrNetworkEnforcementUnavailableSentinel) {
		t.Fatalf("first Adopt = %v, want 503", err)
	}
	if b, err := os.ReadFile(cfg.RecordPath); err != nil || string(b) != garbage {
		t.Fatalf("the malformed record was not kept: %q, %v", b, err)
	}
	if !markerExists(cfg.RecordPath) {
		t.Fatal("no durable mark of the unresolved gate")
	}
	s1.Close()

	// The second start knows nothing but what is on disk.
	s2 := w.newSup(cfg)
	if err := s2.Adopt(ctx); !errors.Is(err, config.ErrNetworkEnforcementUnavailableSentinel) {
		t.Fatalf("second Adopt = %v, want 503", err)
	}
	if err := s2.Remove(ctx, addrA); !errors.Is(err, config.ErrNetworkEnforcementUnavailableSentinel) {
		t.Fatalf("Remove after the second start = %v, want 503", err)
	}
	if err := s2.Replace(ctx, map[netip.Addr]*config.Shed{addrB: shed("bravo")}); err == nil || s2.Open() {
		t.Fatalf("Replace = %v, open %v", err, s2.Open())
	}
	if n, _ := w.count(); n != 0 {
		t.Errorf("spawns = %d beside the unresolved gate", n)
	}

	w.mu.Lock()
	w.signalErr = nil
	w.mu.Unlock()
	eventually(t, "the gate stopped, the record and the mark gone, bravo open", func() bool {
		if _, err := os.Stat(filepath.Join(w.proc, "6363")); err == nil {
			return false
		}
		if markerExists(cfg.RecordPath) {
			return false
		}
		cur := w.current()
		return cur != nil && s2.Open() && strings.Join(cur.be.names(), ",") == "bravo"
	})
	if err := s2.Remove(ctx, addrA); err != nil {
		t.Errorf("Remove = %v", err)
	}
}

// With no record and no gate running, a gated shed's removal searches for a
// gate of this server first (its record may have been lost): one that cannot
// be stopped keeps the address, and is marked so the next start searches
// too.
func TestARemovalWithNoRecordSearchesForAGate(t *testing.T) {
	w := newFakeWorld(t)
	cfg := w.config()
	ctx := context.Background()
	s := w.newSup(cfg)
	if err := s.Adopt(ctx); err != nil {
		t.Fatal(err)
	}
	// Nothing runs: the removal releases the address.
	if err := s.Remove(ctx, addrA); err != nil {
		t.Fatalf("Remove with no gate = %v", err)
	}
	// A gate of this server whose record was lost, which cannot be stopped.
	w.writeProc(6464, 61, gateArgv(w.config().SocketPath), uint32(os.Getuid()))
	w.mu.Lock()
	w.signalErr = errors.New("operation not permitted")
	w.mu.Unlock()
	if err := s.Remove(ctx, addrA); !errors.Is(err, config.ErrNetworkEnforcementUnavailableSentinel) {
		t.Fatalf("Remove = %v, want 503", err)
	}
	if !markerExists(cfg.RecordPath) {
		t.Fatal("no durable mark")
	}
	s.Close()
	// The next start searches (the mark), with no record at all.
	s2 := w.newSup(cfg)
	if err := s2.Adopt(ctx); !errors.Is(err, config.ErrNetworkEnforcementUnavailableSentinel) {
		t.Fatalf("Adopt with the mark = %v, want 503", err)
	}
	w.mu.Lock()
	w.signalErr = nil
	w.mu.Unlock()
	eventually(t, "Remove to succeed once the gate is stopped", func() bool { return s2.Remove(ctx, addrA) == nil })
	if _, err := os.Stat(filepath.Join(w.proc, "6464")); err == nil {
		t.Error("the gate still runs")
	}
	if markerExists(cfg.RecordPath) {
		t.Error("the mark outlived the gate")
	}
}
