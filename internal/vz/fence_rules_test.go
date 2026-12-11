package vz

// Plan 047 §3.3.8 on VZ (A11, ruling B5): a change of the rules from the
// account service reaches every running gated shed's helper; a shed it does
// not apply to is quarantined (none's state), closed when that is not
// acknowledged, and its helper ended by its launch record when the close
// fails; the generation is reported only once each is done.

import (
	"context"
	"crypto/sha256"
	"errors"
	"net"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"testing"
	"time"

	"github.com/charliek/shed/internal/config"
	"github.com/charliek/shed/internal/gate"
	"github.com/charliek/shed/internal/gate/control"
	"github.com/charliek/shed/internal/gate/policy"
	"github.com/charliek/shed/internal/netrules"
	"github.com/charliek/shed/internal/netrules/netrulestest"
	"github.com/charliek/shed/internal/vznet/helper"
)

// rulesLayer is a linked server's layer of revision rev: the organization's
// set corp allows host. gen is the fan-out generation.
func rulesLayer(rev uint64, host string, gen uint64) netrules.Layer {
	m := &netrules.Member{Version: 1, Revision: rev,
		RuleSets: map[string]netrules.RuleSet{"corp": {Allow: []policy.Entry{{Host: host}}}}}
	m.Digest = sha256.Sum256([]byte(host))
	return netrules.Layer{Published: m, Received: true, Trusted: true, HasUser: func(string) bool { return true }, Gen: gen}
}

// rulesEnv is a fence over fakes whose catalog a test switches, with a
// running gated shed "box" naming the organization's set corp (revision 1,
// a.example.test).
type rulesEnv struct {
	*fenceEnv
	cat  *netrulestest.Catalog
	conn *fakeConn
	sh   *config.Shed
	rec  *fenceRecord
	// keep: the fake signal records a signal and does not end the process.
	keep atomic.Bool
	// held releases a lifecycle lock a case holds.
	held func()
	// vfkit is box's VM; other is a process a case adds (a restarted
	// child).
	vfkit, other int

	mu      sync.Mutex
	reports []uint64
	// gone are the sheds gateGone was told of.
	gone []string
}

// newRulesEnv builds the env; setup runs before box starts.
func newRulesEnv(t *testing.T, setup ...func(r *rulesEnv)) *rulesEnv {
	t.Helper()
	srv := &config.ServerConfig{}
	r := &rulesEnv{fenceEnv: newFenceEnv(t, srv)}
	r.cat = netrulestest.New(srv, rulesLayer(1, "a.example.test", 1))
	r.f.cfg.Rules = r.cat
	r.f.rulesRetryEvery = 20 * time.Millisecond
	r.f.rulesApplied = func(gen uint64) {
		r.mu.Lock()
		r.reports = append(r.reports, gen)
		r.mu.Unlock()
	}
	signal := r.f.signal
	r.f.signal = func(pid int, sig syscall.Signal) error {
		if r.keep.Load() {
			r.fenceEnv.mu.Lock()
			r.signals = append(r.signals, "kept:"+sig.String())
			r.fenceEnv.mu.Unlock()
			return nil
		}
		return signal(pid, sig)
	}
	r.f.gateGone = func(name string, _ time.Time) {
		r.mu.Lock()
		r.gone = append(r.gone, name)
		r.mu.Unlock()
	}
	for _, fn := range setup {
		fn(r)
	}
	box := r.addShed("box", config.NetworkProfileGated, fenceT0)
	box.Shed.NetworkRulesOrganization = []string{"corp"}
	vfkit, err := r.startShed("box")
	if err != nil {
		t.Fatal(err)
	}
	r.vfkit = vfkit
	r.rec = r.record("box")
	r.conn = r.helpers.conn(r.rec.Holder.PID)
	running := *box.Shed
	running.Status = config.StatusRunning
	r.sh = &running
	return r
}

// record reads name's restricted-launch record, which names its holder and
// child.
func (r *rulesEnv) record(name string) *fenceRecord {
	r.t.Helper()
	rec, err := readFenceRecord(r.recordPath(name, fenceT0))
	if err != nil || rec == nil || rec.Holder == nil || rec.Child == nil {
		r.t.Fatalf("record of %s: %+v (%v)", name, rec, err)
	}
	return rec
}

// startGated starts another gated shed naming corp, and returns its
// helper's connection.
func (r *rulesEnv) startGated(name string) *fakeConn {
	r.t.Helper()
	sh := r.addShed(name, config.NetworkProfileGated, fenceT0)
	sh.Shed.NetworkRulesOrganization = []string{"corp"}
	if _, err := r.startShed(name); err != nil {
		r.t.Fatal(err)
	}
	return r.helpers.conn(r.record(name).Holder.PID)
}

// idle waits for the fan-out's goroutine to end.
func (r *rulesEnv) idle() {
	r.t.Helper()
	waitFor(r.t, "the fan-out to end", func() bool {
		r.f.rulesRun.mu.Lock()
		defer r.f.rulesRun.mu.Unlock()
		return !r.f.rulesRun.busy
	})
}

// setConn changes box's helper connection under its lock.
func (r *rulesEnv) setConn(fn func(c *fakeConn)) {
	r.conn.mu.Lock()
	defer r.conn.mu.Unlock()
	fn(r.conn)
}

// publish makes revision rev (allowing host) the catalog's, at generation
// gen, and tells the fence, as the fan-out does.
func (r *rulesEnv) publish(rev uint64, host string, gen uint64) {
	r.cat.Set(rulesLayer(rev, host, gen))
	r.f.rulesChanged(gen)
}

func (r *rulesEnv) goneNames() []string {
	r.mu.Lock()
	defer r.mu.Unlock()
	return slices.Clone(r.gone)
}

func (r *rulesEnv) reported() []uint64 {
	r.mu.Lock()
	defer r.mu.Unlock()
	return slices.Clone(r.reports)
}

func (r *rulesEnv) waitReported(gen uint64) {
	r.t.Helper()
	waitFor(r.t, "the generation's report", func() bool { return slices.Contains(r.reported(), gen) })
}

// notReported holds for several retries: gen is not reported.
func (r *rulesEnv) notReported(gen uint64) {
	r.t.Helper()
	time.Sleep(8 * r.f.rulesRetryEvery)
	if slices.Contains(r.reported(), gen) {
		r.t.Fatalf("generation %d reported: %v", gen, r.reported())
	}
}

func (r *rulesEnv) entry() *fenceEntry {
	r.f.mu.Lock()
	defer r.f.mu.Unlock()
	return r.f.entries[fenceKey("box", fenceT0)]
}

func (r *rulesEnv) quarantined() bool {
	r.f.mu.Lock()
	defer r.f.mu.Unlock()
	e := r.f.entries[fenceKey("box", fenceT0)]
	return e != nil && e.quarantined
}

// withEntry changes the entry under the fence's lock.
func (r *rulesEnv) withEntry(fn func(e *fenceEntry)) {
	r.f.mu.Lock()
	defer r.f.mu.Unlock()
	fn(r.f.entries[fenceKey("box", fenceT0)])
}

// withProc changes a fake process under its table's lock.
func (r *rulesEnv) withProc(pid int, fn func(p *fakeProc)) {
	r.procs.mu.Lock()
	defer r.procs.mu.Unlock()
	fn(r.procs.procs[pid])
}

// stateHosts is a sent state's mode and, for gated, its policy's hosts.
func stateHosts(t *testing.T, st helper.ShedState) (string, []string) {
	t.Helper()
	if st.Mode != helper.ModeGated {
		return st.Mode, nil
	}
	pol, err := policy.Parse(st.Policy)
	if err != nil {
		t.Fatal(err)
	}
	var hosts []string
	for _, a := range pol.Allow {
		hosts = append(hosts, a.Host)
	}
	return st.Mode, hosts
}

func lastState(t *testing.T, c *fakeConn) helper.ShedState {
	t.Helper()
	s := c.sent()
	if len(s) == 0 {
		t.Fatal("no state sent")
	}
	return s[len(s)-1]
}

// wantFence asserts the shed's fence report, and that its reason is one
// the API passes on.
func (r *rulesEnv) wantFence(state, reason string) {
	r.t.Helper()
	gs, gr, ok := r.f.fenceShedState(r.sh)
	if !ok || gs != state || gr != reason {
		r.t.Fatalf("fence %q %q %v, want %q %q", gs, gr, ok, state, reason)
	}
	if reason != "" && !slices.Contains(config.FenceReasons, reason) {
		r.t.Fatalf("reason %q is not one of the fence reasons", reason)
	}
}

// A change of the rules is applied: a new revision is pushed to the running
// gated shed's helper from a new snapshot and reported once applied (an
// isolated shed's helper is not touched); a newer generation replaces one
// whose shed cannot be finished, and only the newer one is reported.
func TestFenceRulesApplied(t *testing.T) {
	for _, tc := range []struct {
		name string
		run  func(t *testing.T, r *rulesEnv)
	}{
		{"a new revision is pushed; an isolated shed is not", func(t *testing.T, r *rulesEnv) {
			r.addShed("iso", config.NetworkProfileIsolated, fenceT0)
			if _, err := r.startShed("iso"); err != nil {
				t.Fatal(err)
			}
			iso := r.helpers.conn(r.record("iso").Holder.PID)
			isoSent := len(iso.sent())

			r.publish(2, "b.example.test", 2)
			r.waitReported(2)
			if mode, hosts := stateHosts(t, lastState(t, r.conn)); mode != helper.ModeGated || !slices.Equal(hosts, []string{"b.example.test"}) {
				t.Fatalf("pushed %s %v", mode, hosts)
			}
			if r.quarantined() {
				t.Fatal("quarantined after an applied push")
			}
			r.wantFence(config.FenceStateOpen, "")
			if n := len(iso.sent()); n != isoSent {
				t.Fatalf("the isolated shed's helper was pushed (%d states, was %d)", n, isoSent)
			}
		}},
		{"a newer generation replaces one not finished", func(t *testing.T, r *rulesEnv) {
			r.withEntry(func(e *fenceEntry) { e.state = fenceAdopting })
			r.publish(2, "b.example.test", 2)
			r.notReported(2)
			r.publish(3, "c.example.test", 3)
			r.notReported(3)
			r.withEntry(func(e *fenceEntry) { e.state = fenceLive })
			r.waitReported(3)
			time.Sleep(4 * r.f.rulesRetryEvery)
			if got := r.reported(); !slices.Equal(got, []uint64{3}) {
				t.Fatalf("reports %v", got)
			}
			if _, hosts := stateHosts(t, lastState(t, r.conn)); !slices.Equal(hosts, []string{"c.example.test"}) {
				t.Fatalf("pushed %v", hosts)
			}
		}},
	} {
		t.Run(tc.name, func(t *testing.T) { tc.run(t, newRulesEnv(t)) })
	}
}

// A push the helper does not apply quarantines the shed (none's state, a
// fixed fence reason). Acknowledged, every later push (the watch's
// resolvers, a gate credential's push, a re-adoption) stays none's until a
// later push of the rules applies; not acknowledged, the helper is stopped.
// One the helper never answered, or stored and did not apply (no child, or
// the old one not verified gone), leaves the shed unverified: no fence is
// reported for it.
func TestFenceRulesQuarantine(t *testing.T) {
	for _, tc := range []struct {
		name string
		run  func(t *testing.T, r *rulesEnv)
	}{
		{"acknowledged: it survives the watch until a later push applies", func(t *testing.T, r *rulesEnv) {
			r.setConn(func(c *fakeConn) { c.inactive = true }) // the child applies closed: never policy_active
			r.publish(2, "b.example.test", 2)
			r.waitReported(2)
			if !r.quarantined() {
				t.Fatal("not quarantined")
			}
			if mode, _ := stateHosts(t, lastState(t, r.conn)); mode != helper.ModeNone {
				t.Fatalf("quarantine sent %s", mode)
			}
			r.wantFence(config.FenceStateClosed, config.FenceReasonRulesNotApplied)
			if st, _, ok := r.f.gateShedState(r.sh); !ok || st != config.GateStateDown {
				t.Fatalf("gate %q %v", st, ok)
			}
			if r.f.unverified("box", fenceT0, true) {
				t.Fatal("an acknowledged quarantine is unverified")
			}

			// The watch: the resolvers change.
			r.fenceEnv.mu.Lock()
			r.scutil = "DNS configuration\n\nresolver #1\n  nameserver[0] : 192.0.2.99\n"
			r.fenceEnv.mu.Unlock()
			before := len(r.conn.sent())
			r.f.refreshResolvers(r.ctx)
			if s := r.conn.sent(); len(s) == before {
				t.Fatal("the watch pushed nothing")
			} else if mode, _ := stateHosts(t, s[len(s)-1]); mode != helper.ModeNone {
				t.Fatalf("the watch restored %s", mode)
			}
			// A gate credential's push.
			unlock := r.locks.Acquire("box")
			_ = r.f.repush(r.ctx, r.sh)
			unlock()
			if mode, _ := stateHosts(t, lastState(t, r.conn)); mode != helper.ModeNone {
				t.Fatalf("a repush restored %s", mode)
			}
			// The connection drops: the helper is adopted again, given none's.
			r.conn.Close()
			var again *fakeConn
			waitFor(t, "the re-adoption's push", func() bool {
				again = r.helpers.conn(r.rec.Holder.PID)
				return again != r.conn && len(again.sent()) > 0 && r.entry().state == fenceLive
			})
			if mode, _ := stateHosts(t, lastState(t, again)); mode != helper.ModeNone || !r.quarantined() {
				t.Fatalf("the re-adoption restored %s (quarantined %v)", mode, r.quarantined())
			}

			// A later push of the rules that applies lifts it.
			again.mu.Lock()
			again.inactive = false
			again.mu.Unlock()
			r.publish(3, "c.example.test", 3)
			r.waitReported(3)
			if mode, hosts := stateHosts(t, lastState(t, again)); mode != helper.ModeGated || !slices.Equal(hosts, []string{"c.example.test"}) || r.quarantined() {
				t.Fatalf("after the later push: %s %v quarantined %v", mode, hosts, r.quarantined())
			}
			r.wantFence(config.FenceStateOpen, "")
		}},
		{"not acknowledged: the helper is told to stop", func(t *testing.T, r *rulesEnv) {
			r.setConn(func(c *fakeConn) { c.setStateErr = &control.Error{Code: control.CodeBadRequest, Message: "refused"} })
			r.publish(2, "b.example.test", 2)
			r.waitReported(2)
			if st := r.entryState("box", fenceT0); st != fenceClosed {
				t.Fatalf("entry %v", st)
			}
			if r.procs.alive(r.rec.Holder.PID) || r.procs.alive(r.rec.Child.PID) {
				t.Fatal("the helper outlived the close")
			}
			if s := r.signalsTo(r.rec.Holder.PID); len(s) != 0 {
				t.Fatalf("the holder was signalled (%v): its own stop sufficed", s)
			}
			if g := r.goneNames(); !slices.Equal(g, []string{"box"}) {
				t.Fatalf("gateGone %v after the helper's stop", g)
			}
			r.wantFence(config.FenceStateClosed, config.FenceReasonRulesNotApplied)
			if r.f.unverified("box", fenceT0, true) {
				t.Fatal("a closed shed is unverified")
			}
		}},
		{"never answered and not ended: unverified", func(t *testing.T, r *rulesEnv) {
			r.setConn(func(c *fakeConn) {
				c.hangState = true
				c.stopErr = errors.New("no answer")
			})
			r.withEntry(func(e *fenceEntry) { e.kill = nil })
			r.procs.mu.Lock()
			r.procs.startErr = map[int]error{r.rec.Holder.PID: errors.New("unreadable")}
			r.procs.mu.Unlock()
			r.publish(2, "b.example.test", 2)
			waitFor(t, "a failed end", func() bool { return r.logged("nor ended by its record") })
			// Between two attempts (the fan-out takes the lock it holds now
			// only with TryAcquire).
			unlock := r.locks.Acquire("box")
			defer unlock()
			r.withEntry(func(e *fenceEntry) {
				if e.stale || !e.quarantined {
					t.Fatalf("stale %v quarantined %v", e.stale, e.quarantined)
				}
			})
			if !r.f.unverified("box", fenceT0, true) {
				t.Fatal("an unanswered quarantine is not unverified")
			}
			if _, _, ok := r.f.fenceShedState(r.sh); ok {
				t.Fatal("a fence is reported for an unanswered quarantine")
			}
			if slices.Contains(r.reported(), 2) {
				t.Fatal("generation reported")
			}
		}},
		{"stored and not applied: unverified", func(t *testing.T, r *rulesEnv) {
			unlock := r.locks.Acquire("box")
			defer unlock()
			r.withEntry(func(e *fenceEntry) { e.quarantined = true })
			r.setConn(func(c *fakeConn) {
				c.setStateErr = &control.Error{Code: helper.CodeNotApplied, Message: "stored; the old child is not verified gone"}
			})
			if err := r.f.pushState(r.ctx, r.entry(), r.sh); helper.Code(err) != helper.CodeNotApplied {
				t.Fatalf("push: %v", err)
			}
			r.withEntry(func(e *fenceEntry) {
				if !e.noneSent || !e.awaitApply || e.apply == nil || e.apply.Generation != e.gen {
					t.Fatalf("none's state not recorded as stored and unapplied: %+v", e.apply)
				}
			})
			if !r.f.unverified("box", fenceT0, true) {
				t.Fatal("a quarantine stored and not applied is not unverified")
			}
			if _, _, ok := r.f.fenceShedState(r.sh); ok {
				t.Fatal("a fence is reported for a quarantine stored and not applied")
			}
		}},
	} {
		t.Run(tc.name, func(t *testing.T) { tc.run(t, newRulesEnv(t)) })
	}
}

// A stop that fails ends the helper by its launch record, with no answer
// needed from it (ruling B5): the holder, verified, is SIGSTOPped; its
// stack children are read from the process table (so a child the holder
// restarted since the record was written is found), each verified (pid,
// start time, argv, parent the holder) and SIGKILLed; then the holder.
// Each is verified gone after. A holder already gone has its recorded child
// ended alone. Until the end is verified the shed stays quarantined and
// unverified, nothing is reported for it, no process is SIGKILLed and the
// holder is not left stopped; once it is (after the failure clears), the
// generation is reported with no second publication.
func TestFenceRulesFailedCloseEndsByRecord(t *testing.T) {
	stop, cont, kill := syscall.SIGSTOP.String(), syscall.SIGCONT.String(), syscall.SIGKILL.String()
	restart := func(r *rulesEnv) {
		// The holder restarted its child: the record names the old one,
		// and the new one, the holder's child, does not die with it (only
		// its SIGKILL ends it).
		r.procs.kill(r.rec.Child.PID)
		r.other = r.procs.spawnChild(r.rec.Holder.PID, "/opt/shed/bin/shed-server", "vz-net", "stack")
		r.setConn(func(c *fakeConn) { c.child = r.other })
	}
	freeze := func(pid int) func(r *rulesEnv) {
		return func(r *rulesEnv) { r.withProc(pid, func(p *fakeProc) { p.stopped = true }) }
	}
	for _, tc := range []struct {
		name string
		// brk makes the end fail; fix clears it.
		brk, fix func(r *rulesEnv)
		// fails: the end fails until fix (else it holds at once).
		fails bool
		// launched: the holder was launched by this server (it has a
		// process handle), so a failed stop kills it.
		launched bool
		// holderGone: the holder is gone before it is signalled.
		// childKilled: the recorded child is SIGKILLed (else it is gone
		// first, with its holder or replaced).
		holderGone, childKilled bool
		check                   func(t *testing.T, r *rulesEnv)
	}{
		{name: "a frozen holder whose status does not answer is ended",
			brk: func(r *rulesEnv) { freeze(r.rec.Holder.PID)(r) }, fix: func(*rulesEnv) {}, childKilled: true},
		{name: "a frozen holder and a frozen child are ended",
			brk: func(r *rulesEnv) {
				freeze(r.rec.Holder.PID)(r)
				freeze(r.rec.Child.PID)(r)
			}, fix: func(*rulesEnv) {}, childKilled: true},
		{name: "a child the holder restarted, not in the record, is found and ended",
			brk: restart, fix: func(*rulesEnv) {}, check: func(t *testing.T, r *rulesEnv) { r.wantEnded(r.other) }},
		{name: "a frozen holder's restarted child is found in the process table",
			brk: func(r *rulesEnv) {
				restart(r)
				freeze(r.rec.Holder.PID)(r)
			}, fix: func(*rulesEnv) {}, check: func(t *testing.T, r *rulesEnv) { r.wantEnded(r.other) }},
		{name: "a holder that restarts a lost child is stopped first: none is started",
			brk: func(r *rulesEnv) {
				r.withProc(r.rec.Holder.PID, func(p *fakeProc) { p.restarts = true })
			}, fix: func(*rulesEnv) {}, childKilled: true,
			check: func(t *testing.T, r *rulesEnv) {
				var started []int
				r.withProc(r.rec.Holder.PID, func(p *fakeProc) { started = slices.Clone(p.restarted) })
				if len(started) != 0 {
					t.Fatalf("the holder started children %v during the end", started)
				}
			}},
		{name: "the status names a stack child not the holder's: not signalled",
			brk: func(r *rulesEnv) {
				r.other = r.procs.spawnChild(r.vfkit, "/opt/shed/bin/shed-server", "vz-net", "stack")
				r.setConn(func(c *fakeConn) { c.child = r.other })
			},
			fix:   func(r *rulesEnv) { r.setConn(func(c *fakeConn) { c.child = r.rec.Child.PID }) },
			fails: true, childKilled: true,
			check: func(t *testing.T, r *rulesEnv) {
				if s := r.signalsTo(r.other); len(s) != 0 || !r.procs.alive(r.other) {
					t.Fatalf("another's child was signalled: %v", s)
				}
			}},
		{name: "a launched holder whose stop fails: its restarted child is found",
			brk: restart, fix: func(*rulesEnv) {}, launched: true, check: func(t *testing.T, r *rulesEnv) { r.wantEnded(r.other) }},
		{name: "the holder is gone, its recorded child alive: the child is ended",
			brk: func(r *rulesEnv) {
				r.withProc(r.rec.Child.PID, func(p *fakeProc) { p.diesWith = nil })
				// The stop's answer is lost while the holder exits.
				r.setConn(func(c *fakeConn) { c.stopErr, c.stopLost = nil, errors.New("answer lost") })
			}, fix: func(*rulesEnv) {}, holderGone: true, childKilled: true},
		{name: "the process table cannot be read: nothing is reported",
			brk: func(r *rulesEnv) {
				r.procs.mu.Lock()
				r.procs.tableErr = errors.New("unreadable")
				r.procs.mu.Unlock()
			},
			fix: func(r *rulesEnv) {
				r.procs.mu.Lock()
				r.procs.tableErr = nil
				r.procs.mu.Unlock()
			}, fails: true, childKilled: true},
		{name: "the holder cannot be verified",
			brk: func(r *rulesEnv) {
				r.procs.mu.Lock()
				r.procs.startErr = map[int]error{r.rec.Holder.PID: errors.New("unreadable")}
				r.procs.mu.Unlock()
			},
			fix: func(r *rulesEnv) {
				r.procs.mu.Lock()
				r.procs.startErr = nil
				r.procs.mu.Unlock()
			}, fails: true, childKilled: true},
		{name: "the holder's argv is not the record's",
			brk: func(r *rulesEnv) {
				r.withProc(r.rec.Holder.PID, func(p *fakeProc) { p.args = []string{"/usr/bin/other"} })
			},
			fix: func(r *rulesEnv) {
				r.withProc(r.rec.Holder.PID, func(p *fakeProc) { p.args = slices.Clone(r.rec.Holder.Argv) })
			}, fails: true, childKilled: true},
		{name: "a child's argv is not a stack child's: not signalled",
			brk: func(r *rulesEnv) {
				r.withProc(r.rec.Child.PID, func(p *fakeProc) { p.args = []string{"/opt/shed/bin/shed-server", "vz-net", "holder"} })
			},
			fix: func(r *rulesEnv) {
				r.withProc(r.rec.Child.PID, func(p *fakeProc) { p.args = []string{"/opt/shed/bin/shed-server", "vz-net", "stack"} })
			}, fails: true, childKilled: true},
		{name: "the holder is not gone after its SIGKILL",
			brk: func(r *rulesEnv) { r.keep.Store(true) },
			fix: func(r *rulesEnv) { r.keep.Store(false) },
			// A signal while kept is recorded as kept:<signal>, not
			// against the pid.
			fails: true, childKilled: true},
		{name: "the holder exits while its argv is read: not signalled",
			brk: func(r *rulesEnv) {
				pid := r.rec.Holder.PID
				var once sync.Once
				r.procs.mu.Lock()
				r.procs.onArgs = func(p int) {
					if p == pid {
						once.Do(func() { r.procs.kill(pid) })
					}
				}
				r.procs.mu.Unlock()
			},
			fix: func(*rulesEnv) {}, holderGone: true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			r := newRulesEnv(t)
			r.setConn(func(c *fakeConn) {
				c.setStateErr = &control.Error{Code: control.CodeBadRequest, Message: "refused"}
				c.stopErr = errors.New("no answer")
			})
			if !tc.launched {
				// Adopted (no process handle): a failed stop kills nothing.
				r.withEntry(func(e *fenceEntry) { e.kill = nil })
			}
			tc.brk(r)
			r.publish(2, "b.example.test", 2)
			if !tc.fails {
				r.waitReported(2)
				goto ended
			}
			waitFor(t, "a failed end", func() bool { return r.logged("nor ended by its record") })
			r.notReported(2)
			func() {
				// Between two attempts (the pass takes the lock only with
				// TryAcquire, and an attempt lifts the quarantine while it
				// pushes).
				unlock := r.locks.Acquire("box")
				defer unlock()
				if !r.quarantined() || r.entryState("box", fenceT0) != fenceLive {
					t.Fatalf("quarantined %v entry %v", r.quarantined(), r.entryState("box", fenceT0))
				}
				if !r.f.unverified("box", fenceT0, true) {
					t.Fatal("a shed whose end is not verified is not unverified")
				}
				if _, _, ok := r.f.fenceShedState(r.sh); ok {
					t.Fatal("a fence is reported for a shed whose end is not verified")
				}
				if r.killed() {
					t.Fatalf("a process was SIGKILLed while the end fails: %v", r.allSignals())
				}
				if r.procs.frozen(r.rec.Holder.PID) {
					t.Fatal("an end that failed left the holder stopped")
				}
			}()
			tc.fix(r)
			r.waitReported(2) // no second publication
		ended:
			if got := r.reported(); !slices.Equal(got, []uint64{2}) {
				t.Fatalf("reports %v", got)
			}
			if r.procs.alive(r.rec.Holder.PID) || r.procs.alive(r.rec.Child.PID) {
				t.Fatal("the helper is not ended")
			}
			hs := r.signalsTo(r.rec.Holder.PID)
			if tc.holderGone {
				if len(hs) != 0 {
					t.Fatalf("a holder gone was signalled: %v", hs)
				}
			} else {
				// Stopped, then killed last; every earlier stop was undone
				// (a kept stop's continue may be recorded after the fix).
				n := len(hs)
				if n < 2 || hs[n-2] != fmtSig(r.rec.Holder.PID, stop) || hs[n-1] != fmtSig(r.rec.Holder.PID, kill) ||
					countSig(hs, cont) < countSig(hs, stop)-1 || countSig(hs, kill) != 1 {
					t.Fatalf("holder signals %v", hs)
				}
			}
			wantChild := []string(nil)
			if tc.childKilled {
				wantChild = []string{fmtSig(r.rec.Child.PID, kill)}
			}
			if s := r.signalsTo(r.rec.Child.PID); !slices.Equal(s, wantChild) {
				t.Fatalf("child signals %v, want %v", s, wantChild)
			}
			if tc.check != nil {
				tc.check(t, r)
			}
			if g := r.goneNames(); !slices.Equal(g, []string{"box"}) {
				t.Fatalf("gateGone %v", g)
			}
			if st := r.entryState("box", fenceT0); st != fenceClosed {
				t.Fatalf("entry %v", st)
			}
			if !r.procs.alive(r.vfkit) {
				t.Fatal("the VM was stopped")
			}
			r.wantFence(config.FenceStateClosed, config.FenceReasonRulesNotApplied)
			if r.f.unverified("box", fenceT0, true) {
				t.Fatal("an ended helper's shed is unverified")
			}
		})
	}
}

// wantEnded: pid was SIGKILLed once and is gone.
func (r *rulesEnv) wantEnded(pid int) {
	r.t.Helper()
	if r.procs.alive(pid) {
		r.t.Fatalf("pid %d outlived the end", pid)
	}
	if s := r.signalsTo(pid); !slices.Equal(s, []string{fmtSig(pid, syscall.SIGKILL.String())}) {
		r.t.Fatalf("pid %d signals %v", pid, s)
	}
}

// killed: some process was SIGKILLed (a kept signal, which ends nothing,
// is recorded as kept:<signal> and is not counted: that case's processes
// are verified, only not ended).
func (r *rulesEnv) killed() bool {
	return slices.ContainsFunc(r.allSignals(), func(s string) bool {
		return !strings.HasPrefix(s, "kept:") && strings.HasSuffix(s, ":"+syscall.SIGKILL.String())
	})
}

func (r *rulesEnv) allSignals() []string {
	r.fenceEnv.mu.Lock()
	defer r.fenceEnv.mu.Unlock()
	return slices.Clone(r.signals)
}

func countSig(sigs []string, sig string) int {
	n := 0
	for _, s := range sigs {
		if strings.HasSuffix(s, ":"+sig) {
			n++
		}
	}
	return n
}

func fmtSig(pid int, sig string) string {
	return itoa(pid) + ":" + sig
}

func itoa(n int) string {
	if n == 0 {
		return "0"
	}
	var b []byte
	for ; n > 0; n /= 10 {
		b = append([]byte{byte('0' + n%10)}, b...)
	}
	return string(b)
}

// A record naming no holder: the end closes the connection and holds only
// once nothing answers the control socket; then the stack child is ended.
// (A live entry
// always names its holder; endHelper is called directly, under the shed's
// lock as the fan-out calls it.)
func TestFenceRulesEndWithNoHolderInTheRecord(t *testing.T) {
	for _, tc := range []struct {
		name string
		// answers: a process answers the control socket.
		answers bool
	}{
		{"a process answers the control socket", true},
		{"nothing answers the control socket", false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			r := newRulesEnv(t)
			r.withEntry(func(e *fenceEntry) {
				rec := *e.rec
				rec.Holder = nil
				e.rec = &rec
			})
			if tc.answers {
				ln, err := net.Listen("unix", filepath.Join(r.rec.SocketDir, helper.CtlSocketName))
				if err != nil {
					t.Fatal(err)
				}
				t.Cleanup(func() { _ = ln.Close() })
				go func() {
					for {
						c, err := ln.Accept()
						if err != nil {
							return
						}
						_ = c.Close()
					}
				}()
			}
			key := fenceKey("box", fenceT0)
			// The watch's re-adoption of the closed connection waits for
			// the lock.
			unlock := r.locks.Acquire("box")
			defer unlock()
			err := r.f.endHelper(r.ctx, key, r.entry())
			select {
			case <-r.conn.Dead():
			default:
				t.Fatal("the connection was not closed")
			}
			if s := r.signalsTo(r.rec.Holder.PID); len(s) != 0 {
				t.Fatalf("a holder the record does not name was signalled: %v", s)
			}
			gone := r.goneNames()
			if tc.answers {
				if err == nil {
					t.Fatal("ended while a process answers the control socket")
				}
				if len(r.signalsTo(r.rec.Child.PID)) != 0 || len(gone) != 0 || r.entryState("box", fenceT0) == fenceClosed {
					t.Fatalf("ended before the control socket was verified silent: child signals %v, gone %v", r.signalsTo(r.rec.Child.PID), gone)
				}
				return
			}
			if err != nil {
				t.Fatal(err)
			}
			if s := r.signalsTo(r.rec.Child.PID); !slices.Equal(s, []string{fmtSig(r.rec.Child.PID, syscall.SIGKILL.String())}) {
				t.Fatalf("child signals %v", s)
			}
			if st := r.entryState("box", fenceT0); st != fenceClosed {
				t.Fatalf("entry %v", st)
			}
		})
	}
}

// A shed whose helper is not live (launching, adopting, a kept teardown),
// whose lifecycle lock is busy, or a record that cannot be read, is not
// quarantined or pushed; the generation is reported only once it is
// resolved. A closed shed is done at once.
func TestFenceRulesNotLiveSkipped(t *testing.T) {
	for _, tc := range []struct {
		name     string
		brk, fix func(r *rulesEnv)
		// pushed: once fixed, the shed is pushed the new state.
		pushed bool
		// early: the live shed is pushed at once (another launch, not it,
		// holds the report).
		early bool
	}{
		{name: "adopting",
			brk: func(r *rulesEnv) { r.withEntry(func(e *fenceEntry) { e.state = fenceAdopting }) },
			fix: func(r *rulesEnv) { r.withEntry(func(e *fenceEntry) { e.state = fenceLive }) }, pushed: true},
		{name: "launching",
			brk: func(r *rulesEnv) { r.withEntry(func(e *fenceEntry) { e.state = fenceLaunching }) },
			fix: func(r *rulesEnv) { r.withEntry(func(e *fenceEntry) { e.state = fenceLive }) }, pushed: true},
		{name: "kept",
			brk: func(r *rulesEnv) { r.withEntry(func(e *fenceEntry) { e.state = fenceKept }) },
			fix: func(r *rulesEnv) {
				r.f.mu.Lock()
				delete(r.f.entries, fenceKey("box", fenceT0))
				r.f.mu.Unlock()
			}},
		{name: "lifecycle lock busy",
			brk:    func(r *rulesEnv) { r.held = r.locks.Acquire("box") },
			fix:    func(r *rulesEnv) { r.held() },
			pushed: true},
		{name: "a record cannot be read",
			brk: func(r *rulesEnv) { r.f.mu.Lock(); r.f.unreadable["0123456789abcdef"] = "bad"; r.f.mu.Unlock() },
			fix: func(r *rulesEnv) {
				r.f.mu.Lock()
				delete(r.f.unreadable, "0123456789abcdef")
				r.f.mu.Unlock()
			}, pushed: true, early: true},
		{name: "the records cannot be listed",
			brk:    func(r *rulesEnv) { r.f.mu.Lock(); r.f.listErr = "bad"; r.f.mu.Unlock() },
			fix:    func(r *rulesEnv) { r.f.mu.Lock(); r.f.listErr = ""; r.f.mu.Unlock() },
			pushed: true, early: true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			r := newRulesEnv(t)
			before := len(r.conn.sent())
			tc.brk(r)
			r.publish(2, "b.example.test", 2)
			r.notReported(2)
			if tc.early {
				before++ // the live shed itself is done
			}
			if len(r.conn.sent()) != before || r.quarantined() {
				t.Fatalf("a shed not to be touched now was pushed (%d states, was %d) or quarantined (%v)", len(r.conn.sent()), before, r.quarantined())
			}
			tc.fix(r)
			r.waitReported(2)
			if !tc.pushed {
				return
			}
			if mode, hosts := stateHosts(t, lastState(t, r.conn)); mode != helper.ModeGated || !slices.Equal(hosts, []string{"b.example.test"}) {
				t.Fatalf("pushed %s %v", mode, hosts)
			}
		})
	}
	t.Run("closed", func(t *testing.T) {
		r := newRulesEnv(t)
		before := len(r.conn.sent())
		r.withEntry(func(e *fenceEntry) { e.state = fenceClosed })
		r.publish(2, "b.example.test", 2)
		r.waitReported(2)
		if len(r.conn.sent()) != before {
			t.Fatal("a closed shed was pushed")
		}
	})
}

// With no gated shed, a generation is reported at once; after the close,
// nothing more is.
func TestFenceRulesNoGatedShedAndClose(t *testing.T) {
	for _, tc := range []struct {
		name string
		// closed: the client closes before the call.
		closed bool
	}{
		{"no gated shed: reported at once", false},
		{"after the close: nothing is", true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			e := newFenceEnv(t, &config.ServerConfig{})
			var n atomic.Int32
			e.f.rulesApplied = func(uint64) { n.Add(1) }
			if tc.closed {
				e.f.closeRules()
			}
			e.f.rulesChanged(4)
			if !tc.closed {
				waitFor(t, "the report", func() bool { return n.Load() == 1 })
			}
			time.Sleep(50 * time.Millisecond)
			want := int32(1)
			if tc.closed {
				want = 0
			}
			if n.Load() != want {
				t.Fatalf("%d reports, want %d", n.Load(), want)
			}
		})
	}
}

// A start racing a revision: the state its launch was built from is not
// the catalog's current one once it is live, so it is pushed again (and a
// failure quarantines it); a start with no change pushes nothing more.
func TestFenceRulesStartDigestCompare(t *testing.T) {
	for _, tc := range []struct {
		name         string
		change, fail bool
		want         [][]string // the hosts of each state sent; nil: none's
	}{
		{"no change", false, false, [][]string{{"a.example.test"}}},
		{"a revision raced the start", true, false, [][]string{{"a.example.test"}, {"b.example.test"}}},
		{"its push does not apply", true, true, [][]string{{"a.example.test"}, {"b.example.test"}, nil}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			srv := &config.ServerConfig{}
			e := newFenceEnv(t, srv)
			cat := netrulestest.New(srv, rulesLayer(1, "a.example.test", 1))
			e.f.cfg.Rules = cat
			box := e.addShed("box", config.NetworkProfileGated, fenceT0)
			box.Shed.NetworkRulesOrganization = []string{"corp"}
			e.helpers.prepare = func(c *fakeConn) {
				// The launch's state is built before the helper is
				// launched: the change lands after it.
				if tc.change {
					cat.Set(rulesLayer(2, "b.example.test", 2))
				}
				if tc.fail {
					c.onSet = func() {
						c.mu.Lock()
						c.inactive = true // every state after the first
						c.mu.Unlock()
					}
				}
			}
			if _, err := e.startShed("box"); err != nil {
				t.Fatal(err)
			}
			rec, err := readFenceRecord(e.recordPath("box", fenceT0))
			if err != nil || rec == nil || rec.Holder == nil {
				t.Fatalf("record %+v (%v)", rec, err)
			}
			var got [][]string
			for _, st := range e.helpers.conn(rec.Holder.PID).sent() {
				_, hosts := stateHosts(t, st)
				got = append(got, hosts)
			}
			if !slices.EqualFunc(got, tc.want, slices.Equal[[]string]) {
				t.Fatalf("states %v, want %v", got, tc.want)
			}
			e.f.mu.Lock()
			q := e.f.entries[fenceKey("box", fenceT0)].quarantined
			e.f.mu.Unlock()
			if q != tc.fail {
				t.Fatalf("quarantined %v", q)
			}
		})
	}
}

// A server that stops during a pass escalates nothing (a server's stop
// stops no shed's helper): when the stop comes while a push fails, that
// shed is not quarantined and its helper is neither stopped nor signalled;
// the sheds still pending are not tried; the generation is not reported. A
// start's push (on a context the server's stop does not end) sees the stop
// through the fence's background context, and tries nothing.
func TestFenceRulesServerStopEscalatesNothing(t *testing.T) {
	for _, tc := range []struct {
		name string
		stop func(r *rulesEnv)
		// viaStart: the server stops first, then a start's push runs.
		viaStart bool
	}{
		{"the server's context ends", func(r *rulesEnv) { r.cancel() }, false},
		{"the client closes", func(r *rulesEnv) { r.f.closeRules() }, false},
		{"a start's push after the server's context ended", func(r *rulesEnv) { r.cancel() }, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			r := newRulesEnv(t)
			other := r.startGated("box2")
			conns := []*fakeConn{r.conn, other}
			sent := 0
			for _, c := range conns {
				sent += len(c.sent())
				c.mu.Lock()
				c.setStateErr = &control.Error{Code: control.CodeBadRequest, Message: "refused"}
				c.stopErr = errors.New("no answer")
				// The stop comes while the first push of the pass fails.
				c.onSet = func() { tc.stop(r) }
				c.mu.Unlock()
			}
			r.f.mu.Lock()
			for _, e := range r.f.entries {
				e.kill = nil // adopted: a failed close would end them by record
			}
			r.f.mu.Unlock()
			want := sent + 1 // the one the stop came during
			if tc.viaStart {
				tc.stop(r)
				unlock := r.locks.Acquire("box")
				done := r.f.applyRules(context.WithoutCancel(r.ctx), fenceKey("box", fenceT0), r.entry(), r.sh)
				unlock()
				if done {
					t.Fatal("a start's push after the stop reported done")
				}
				want = sent
			} else {
				r.publish(2, "b.example.test", 2)
				r.idle()
			}
			n := 0
			for _, c := range conns {
				n += len(c.sent())
			}
			if n != want {
				t.Fatalf("%d states sent, want %d", n-sent, want-sent)
			}
			r.fenceEnv.mu.Lock()
			sigs := slices.Clone(r.signals)
			r.fenceEnv.mu.Unlock()
			if len(sigs) != 0 {
				t.Fatalf("signals %v", sigs)
			}
			for _, name := range []string{"box", "box2"} {
				rec := r.record(name)
				if !r.procs.alive(rec.Holder.PID) || !r.procs.alive(rec.Child.PID) {
					t.Fatalf("%s's helper was ended by the server's stop", name)
				}
				r.f.mu.Lock()
				e := r.f.entries[fenceKey(name, fenceT0)]
				q, st := e.quarantined, e.state
				r.f.mu.Unlock()
				if q || st != fenceLive {
					t.Fatalf("%s: quarantined %v state %v", name, q, st)
				}
			}
			for _, c := range conns {
				c.mu.Lock()
				stops := c.stops
				c.mu.Unlock()
				if stops != 0 {
					t.Fatalf("a helper was told to stop (%d)", stops)
				}
			}
			if r.logged("ERROR: vz-net") || len(r.reported()) != 0 {
				t.Fatalf("escalated or reported: %v", r.reported())
			}
		})
	}
}

// The push that lifts a quarantine (none's state, which holds no gate
// credentials' values) sends the values when they are loaded; when they
// are not, it never asks the helper to keep what it no longer holds: an
// empty list (the credentials refused), and gateHeld is told the helper
// holds none, which asks for them again. The push after that asks to keep
// again.
//
// This pins the server's side only. The real holder stores an empty list
// for a keep after none's state too (helper's mergeKeep, tested in
// internal/vznet/helper), and the fake models that (a keep leaves what it
// holds: nothing after none's): the effect, no value held and gateHeld told
// so, is asserted, and is the same either way; what the flag changes is
// that the server says so on the wire rather than relying on the merge.
func TestFenceRulesLiftedQuarantineCredentials(t *testing.T) {
	for _, tc := range []struct {
		name   string
		loaded bool
	}{
		{"values loaded: sent", true},
		{"values not loaded: an empty list, never keep", false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var mu sync.Mutex
			var held [][]string
			r := newRulesEnv(t, func(r *rulesEnv) {
				r.f.gateAttach = func(*config.Shed) *control.ShedGate {
					if tc.loaded {
						return &control.ShedGate{Seq: 1, Values: &gate.CredentialSet{Values: []gate.CredentialValue{{Name: "tok", Value: gate.Secret("v")}}}}
					}
					return &control.ShedGate{Values: &gate.CredentialSet{Keep: true}}
				}
				r.f.gateHeld = func(_ *config.Shed, names []string) {
					mu.Lock()
					held = append(held, names)
					mu.Unlock()
				}
			})
			heldCalls := func() int {
				mu.Lock()
				defer mu.Unlock()
				return len(held)
			}
			creds := func(st helper.ShedState) string {
				switch {
				case st.Credentials == nil:
					return "none"
				case st.Credentials.Keep:
					return "keep"
				}
				var names []string
				for _, v := range st.Credentials.Values {
					names = append(names, v.Name)
				}
				return "list" + itoa(len(names)) + strings.Join(names, ",")
			}
			repush := func() string {
				unlock := r.locks.Acquire("box")
				defer unlock()
				if err := r.f.repush(r.ctx, r.sh); err != nil {
					t.Fatal(err)
				}
				return creds(lastState(t, r.conn))
			}
			want := "keep"
			if tc.loaded {
				want = "list1tok"
			}
			if got := repush(); got != want {
				t.Fatalf("an ordinary push sent %s, want %s", got, want)
			}

			r.setConn(func(c *fakeConn) { c.inactive = true })
			r.publish(2, "b.example.test", 2)
			r.waitReported(2)
			if !r.quarantined() || creds(lastState(t, r.conn)) != "none" {
				t.Fatalf("quarantined %v, sent %s", r.quarantined(), creds(lastState(t, r.conn)))
			}

			r.setConn(func(c *fakeConn) { c.inactive = false })
			before := heldCalls()
			r.publish(3, "c.example.test", 3)
			r.waitReported(3)
			if r.quarantined() {
				t.Fatal("still quarantined")
			}
			lift := "list0"
			if tc.loaded {
				lift = "list1tok"
			}
			if got := creds(lastState(t, r.conn)); got != lift {
				t.Fatalf("the lifting push sent %s, want %s", got, lift)
			}
			// The effect: what the helper holds after the lift.
			r.conn.mu.Lock()
			holds := slices.Clone(r.conn.held)
			r.conn.mu.Unlock()
			wantHolds := []string(nil)
			if tc.loaded {
				wantHolds = []string{"tok"}
			}
			if !slices.Equal(holds, wantHolds) {
				t.Fatalf("the helper holds %v after the lift, want %v", holds, wantHolds)
			}
			if !tc.loaded {
				mu.Lock()
				last := held[len(held)-1]
				mu.Unlock()
				if heldCalls() == before || len(last) != 0 {
					t.Fatalf("gateHeld not told the helper holds none: %d calls (was %d), last %v", heldCalls(), before, last)
				}
			}
			if got := repush(); got != want {
				t.Fatalf("the push after the lift sent %s, want %s", got, want)
			}
		})
	}
}

// A pass overlapping a launch of the same key: the launch replaces the
// entry's record (updateRecord, under f.mu and the shed's lock) while the
// pass, which cannot take that lock, reads the entry's name each round. Run
// under -race: the name is read under f.mu.
func TestFenceRulesPassOverlapsALaunch(t *testing.T) {
	r := newRulesEnv(t)
	unlock := r.locks.Acquire("box") // the launch's lock
	r.withEntry(func(e *fenceEntry) { e.state = fenceLaunching })
	e := r.entry()
	r.publish(2, "b.example.test", 2)
	for i := 0; i < 15; i++ {
		if err := r.f.updateRecord(e, func(rec *fenceRecord) {}); err != nil {
			t.Fatal(err)
		}
		time.Sleep(r.f.rulesRetryEvery / 4)
	}
	r.withEntry(func(e *fenceEntry) { e.state = fenceLive })
	unlock()
	r.waitReported(2)
}
