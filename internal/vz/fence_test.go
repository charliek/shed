package vz

// The VZ fence (plan 044 §3.4) over fakes: records (P1), launch and its
// failure injection (V14), teardown and P2, adoption (V15), the watch and
// the resolvers (V11), the reports (V17). Portable: runs on Linux.

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"testing"
	"time"

	"github.com/charliek/shed/internal/config"
	"github.com/charliek/shed/internal/gate/control"
	"github.com/charliek/shed/internal/gate/policy"
	"github.com/charliek/shed/internal/netrules"
	"github.com/charliek/shed/internal/vznet/helper"
)

var fenceT0 = time.Date(2026, 12, 4, 10, 0, 0, 123456789, time.UTC)

func TestFenceKeyAndGuestMAC(t *testing.T) {
	k := fenceKey("box", fenceT0)
	if !fenceKeyPattern.MatchString(k) {
		t.Fatalf("key %q is not 16 hex", k)
	}
	if fenceKey("box", fenceT0.In(time.FixedZone("x", 3600))) != k {
		t.Error("the key depends on the time zone")
	}
	if fenceKey("box", fenceT0.Add(time.Nanosecond)) == k || fenceKey("box2", fenceT0) == k {
		t.Error("another incarnation has the same key")
	}
	mac := fenceGuestMAC("box", fenceT0)
	if len(mac) != 6 || mac[0]&0x02 == 0 || mac[0]&0x01 != 0 {
		t.Errorf("guest MAC %s is not a locally administered unicast address", mac)
	}
	if !bytes.Equal(mac, fenceGuestMAC("box", fenceT0)) || bytes.Equal(mac, fenceGuestMAC("box", fenceT0.Add(time.Second))) {
		t.Error("the guest MAC is not derived from (name, created_at)")
	}
	if bytes.Equal(mac, fenceGatewayMAC) {
		t.Error("guest MAC is the gateway's")
	}
	if got := fenceNICArg("/s/n/k", mac); got != "virtio-net,unixSocketPath=/s/n/k/nic.sock,mac="+mac.String() {
		t.Errorf("NIC arg %q", got)
	}
}

// P1: the record is 0600 in a 0700 directory, written atomically, read back
// whole, and a file that is not one (another name, version, trailing data,
// unknown field) is refused.
func TestFenceRecordFile(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "vz-net")
	r := &fenceRecord{Name: "box", CreatedAt: fenceT0, ID: "id1", Mode: "gated", Credential: strings.Repeat("ab", helper.CredentialSize),
		SocketDir: "/s/n/" + fenceKey("box", fenceT0), InstanceDir: "/i",
		Holder: &fenceProc{PID: 10, StartTime: 11, Argv: []string{"a", "b"}},
		Vfkit:  &helper.VfkitIdentity{PID: 12, StartTime: 13, NICArg: "virtio-net,unixSocketPath=x"}}
	if err := writeFenceRecord(dir, r); err != nil {
		t.Fatal(err)
	}
	path := fenceRecordPath(dir, r.key())
	fi, err := os.Stat(path)
	if err != nil || fi.Mode().Perm() != 0o600 {
		t.Fatalf("record mode %v (%v)", fi.Mode(), err)
	}
	if di, _ := os.Stat(dir); di.Mode().Perm() != 0o700 {
		t.Errorf("records dir mode %v", di.Mode())
	}
	got, err := readFenceRecord(path)
	if err != nil {
		t.Fatal(err)
	}
	if got.Name != "box" || !got.CreatedAt.Equal(fenceT0) || got.Holder.PID != 10 || *got.Vfkit != *r.Vfkit || got.Mode != "gated" {
		t.Errorf("read back %+v", got)
	}
	if entries, _ := os.ReadDir(dir); len(entries) != 1 {
		t.Errorf("temporary files left: %v", entries)
	}
	data, _ := os.ReadFile(path)
	bad := map[string][]byte{
		"0123456789abcdef.json": data, // not named for its shed
		r.key() + ".json":       append(slices.Clone(data), []byte(" {}")...),
	}
	var m map[string]any
	_ = json.Unmarshal(data, &m)
	m["extra"] = 1
	extra, _ := json.Marshal(m)
	m["version"] = 99
	delete(m, "extra")
	newer, _ := json.Marshal(m)
	other := t.TempDir()
	for name, body := range bad {
		p := filepath.Join(other, name)
		if err := os.WriteFile(p, body, 0o600); err != nil {
			t.Fatal(err)
		}
		if _, err := readFenceRecord(p); err == nil {
			t.Errorf("%s read", name)
		}
		_ = os.Remove(p)
	}
	for i, body := range [][]byte{extra, newer} {
		p := filepath.Join(other, r.key()+".json")
		if err := os.WriteFile(p, body, 0o600); err != nil {
			t.Fatal(err)
		}
		if _, err := readFenceRecord(p); err == nil {
			t.Errorf("case %d read", i)
		}
	}
	recs, errs, err := listFenceRecords(other)
	if err != nil || len(recs) != 0 || len(errs) != 1 {
		t.Errorf("list of a bad record: %v %v %v", recs, errs, err)
	}
	if recs, _, err := listFenceRecords(filepath.Join(other, "missing")); err != nil || recs != nil {
		t.Errorf("missing dir: %v %v", recs, err)
	}
	if err := removeFenceRecord(dir, r.key()); err != nil || exists(path) {
		t.Errorf("remove: %v", err)
	}
	if err := removeFenceRecord(dir, r.key()); err != nil {
		t.Errorf("remove of a gone record: %v", err)
	}
	if err := removeFenceRecord(filepath.Join(dir, "never-made"), r.key()); err != nil {
		t.Errorf("remove from a records directory that does not exist: %v", err)
	}
}

// V12, A3: every socket path a restricted shed uses is checked against
// macOS's 104 bytes, refusing with socket_dir named; the vfkit socket's
// worst case is 36 characters (S0 saw 20-21).
func TestRestrictedSocketPaths(t *testing.T) {
	if len(vfkitSocketWorst) != len("vfkit-")+8+1+16+len(".sock") {
		t.Fatalf("worst vfkit name %q", vfkitSocketWorst)
	}
	ports := []uint32{1024, 1025, 1026}
	short := "/Users/someone/.shed/vz/sockets"
	if err := checkRestrictedSocketPaths(short, "box", ports); err != nil {
		t.Fatalf("short: %v", err)
	}
	paths := restrictedSocketPaths(short, "box", ports)
	if len(paths) != 6 || !strings.HasSuffix(paths[0], "/n/ffffffffffffffff/nic.sock") || !strings.HasSuffix(paths[1], "/ctl.sock") || !strings.HasSuffix(paths[2], vfkitSocketWorst) || !strings.HasSuffix(paths[5], "/box-1026.sock") {
		t.Fatalf("paths %v", paths)
	}
	// A name whose vsock socket is 104 bytes with the NUL is refused.
	name := strings.Repeat("n", sunPathMax-1-len(short+"/-1026.sock"))
	if err := checkRestrictedSocketPaths(short, name, ports); err != nil {
		t.Fatalf("103 bytes refused: %v", err)
	}
	err := checkRestrictedSocketPaths(short, name+"n", ports)
	if !errors.Is(err, config.ErrInvalidShedRequestSentinel) || !strings.Contains(err.Error(), short) {
		t.Fatalf("104 bytes: %v", err)
	}
	long := "/" + strings.Repeat("d", 70)
	if err := checkRestrictedSocketPaths(long, "", nil); err == nil || !strings.Contains(err.Error(), "vz.socket_dir") {
		t.Fatalf("long socket_dir: %v", err)
	}
	// A relative socket_dir, which the helper would refuse after the
	// create began, is refused before anything is created.
	if err := checkRestrictedSocketPaths("sockets", "box", ports); !errors.Is(err, config.ErrInvalidShedRequestSentinel) || !strings.Contains(err.Error(), "absolute vz.socket_dir") {
		t.Fatalf("relative socket_dir: %v", err)
	}
}

func TestParseScutilDNS(t *testing.T) {
	out := `DNS configuration

resolver #1
  search domain[0] : lan.example.test
  nameserver[0] : 192.168.1.1
  nameserver[1] : 127.0.0.1
  nameserver[2] : 2001:db8::1
  nameserver[3] : 192.168.1.1
  nameserver[4] : 192.0.2.53
  if_index : 6 (en0)

resolver #2
  domain   : local
  nameserver[0] : 198.51.100.1

DNS configuration (for scoped queries)

resolver #1
  nameserver[0] : 203.0.113.1
`
	if got := parseScutilDNS(out); !slices.Equal(got, []string{"192.168.1.1:53", "192.0.2.53:53"}) {
		t.Errorf("parse = %v", got)
	}
	if got := parseScutilDNS("DNS configuration\n\nresolver #1\n  nameserver[0] : 127.0.0.1\n"); got != nil {
		t.Errorf("loopback only = %v", got)
	}
	// A scoped section first is never read, nor one that follows.
	scopedFirst := "DNS configuration (for scoped queries)\n\nresolver #1\n  nameserver[0] : 203.0.113.1\n\n" +
		"DNS configuration\n\nresolver #1\n  nameserver[0] : 192.0.2.53\n\n" +
		"DNS configuration (for scoped queries)\n\nresolver #1\n  nameserver[0] : 203.0.113.2\n"
	if got := parseScutilDNS(scopedFirst); !slices.Equal(got, []string{"192.0.2.53:53"}) {
		t.Errorf("scoped first = %v", got)
	}
	if got := parseScutilDNS("DNS configuration (for scoped queries)\n\nresolver #1\n  nameserver[0] : 203.0.113.1\n"); got != nil {
		t.Errorf("scoped only = %v", got)
	}
	// More nameservers than a helper's state carries: the first ones.
	many := "DNS configuration\n\nresolver #1\n"
	var want []string
	for i := range helper.MaxUpstreams + 2 {
		many += fmt.Sprintf("  nameserver[%d] : 192.0.2.%d\n", i, i+1)
		if i < helper.MaxUpstreams {
			want = append(want, fmt.Sprintf("192.0.2.%d:53", i+1))
		}
	}
	if got := parseScutilDNS(many); !slices.Equal(got, want) {
		t.Errorf("%d nameservers = %v, want the first %d", helper.MaxUpstreams+2, got, helper.MaxUpstreams)
	}
	// The unscoped section ends at the next header, whatever it is.
	if got := parseScutilDNS("DNS configuration\n\nresolver #2\n  nameserver[0] : 198.51.100.1\nDNS configuration (other)\nresolver #1\n  nameserver[0] : 203.0.113.3\n"); got != nil {
		t.Errorf("a following section's resolver #1 = %v", got)
	}
}

// The state of each mode (P3, V16): isolated carries allow_cidrs, gated its
// policy and the audit switch, none nothing; an unknown mode, or a gated
// policy that cannot be resolved, is given none's and says why.
func TestFenceBuildState(t *testing.T) {
	srv := &config.ServerConfig{Network: &config.NetworkConfig{AllowCIDRs: []string{"10.9.0.0/16"}, Gate: &config.GateConfig{Audit: true}}}
	e := newFenceEnv(t, srv)
	ups := []string{"192.0.2.53:53"}
	sh := &config.Shed{Name: "box", CreatedAt: fenceT0, ID: "id1"}
	for _, tt := range []struct {
		mode, want string
		cidrs, pol bool
		err        bool
	}{
		{config.NetworkProfileIsolated, helper.ModeIsolated, true, false, false},
		{config.NetworkProfileGated, helper.ModeGated, false, true, false},
		{config.NetworkProfileNone, helper.ModeNone, false, false, false},
		{"something-newer", helper.ModeNone, false, false, true},
	} {
		t.Run(tt.mode, func(t *testing.T) {
			sh := *sh
			sh.NetworkProfile = tt.mode
			st, why := e.f.buildState(&sh, 4, ups)
			if st.Mode != tt.want || st.Generation != 4 || st.Identity.Name != "box" || !st.Identity.CreatedAt.Equal(fenceT0) || st.Identity.ID != "id1" {
				t.Errorf("%s: %+v", tt.mode, st)
			}
			if (len(st.AllowCIDRs) > 0) != tt.cidrs || (len(st.Policy) > 0) != tt.pol || (why != "") != tt.err {
				t.Errorf("%s: cidrs %v policy %s why %q", tt.mode, st.AllowCIDRs, st.Policy, why)
			}
			if tt.mode == config.NetworkProfileGated && !st.Audit {
				t.Errorf("gated: audit not carried")
			}
			if tt.mode != config.NetworkProfileNone && tt.want != helper.ModeNone && !slices.Equal(st.Upstreams, ups) {
				t.Errorf("%s: upstreams %v", tt.mode, st.Upstreams)
			}
		})
	}
	// A gated shed's sets that resolve to too much is none's state.
	many := make([]config.RuleEntryConfig, config.MaxResolvedRuleEntries+1)
	for i := range many {
		many[i] = config.RuleEntryConfig{Host: "h" + strconv.Itoa(i) + ".example.test"}
	}
	srv.Network.RuleSets = map[string]config.RuleSetConfig{"big": {Allow: many}}
	sh.NetworkProfile, sh.NetworkRules = config.NetworkProfileGated, []string{"big"}
	if st, why := e.f.buildState(sh, 5, ups); st.Mode != helper.ModeNone || why == "" {
		t.Errorf("unresolvable gated policy: %+v %q", st, why)
	}
}

// A gated shed's policy comes from a snapshot of the fence's rule-set
// catalog (plan 047 S1b), not from the server config beside it; with no
// catalog the shed is given none's state, and why.
func TestFenceBuildStateReadsTheCatalog(t *testing.T) {
	staging := netrules.Static(&config.ServerConfig{Network: &config.NetworkConfig{RuleSets: map[string]config.RuleSetConfig{
		"staging": {Allow: []config.RuleEntryConfig{{Host: "api.staging.example.test"}}},
	}}})
	sh := &config.Shed{Name: "box", CreatedAt: fenceT0, NetworkProfile: config.NetworkProfileGated,
		NetworkRules: []string{"staging"}, NetworkRulesServer: []string{"staging"}}
	for _, tt := range []struct {
		name  string
		rules netrules.Catalog
		host  string // "": none's state, with a reason
	}{
		{"the catalog's set", staging, "api.staging.example.test"},
		{"no catalog", nil, ""},
	} {
		t.Run(tt.name, func(t *testing.T) {
			e := newFenceEnv(t, &config.ServerConfig{})
			e.f.cfg.Rules = tt.rules
			st, why := e.f.buildState(sh, 1, nil)
			if tt.host == "" {
				if st.Mode != helper.ModeNone || why == "" {
					t.Errorf("no catalog: %+v %q", st, why)
				}
				return
			}
			pol, err := policy.Parse(st.Policy)
			if st.Mode != helper.ModeGated || why != "" || err != nil || len(pol.Allow) != 1 || pol.Allow[0].Host != tt.host {
				t.Fatalf("state %+v why %q policy %+v (%v)", st, why, pol, err)
			}
		})
	}
}

// V14: a restricted start writes the record, launches the holder with the
// shed's socket directory, MAC and (gated) audit file, records the holder,
// applies generation 1 with policy_active, and records vfkit at spawn,
// before anything else; the teardown verifies vfkit, the holder and the
// child gone and removes the socket directory and the record.
func TestFenceLaunchAndTeardown(t *testing.T) {
	e := newFenceEnv(t, &config.ServerConfig{Network: &config.NetworkConfig{AllowCIDRs: []string{"10.9.0.0/16"}}})
	e.addShed("box", config.NetworkProfileGated, fenceT0)
	vfkit, err := e.startShed("box")
	if err != nil {
		t.Fatal(err)
	}
	o := e.helpers.options[0]
	if o.SocketDir != e.socketDir("box", fenceT0) || !bytes.Equal(o.GuestMAC, fenceGuestMAC("box", fenceT0)) || o.AuditPath != filepath.Join(e.f.cfg.InstanceDir, "box", fenceAuditFile) || len(o.Credential) != helper.CredentialSize || o.Executable != e.f.cfg.Executable {
		t.Errorf("launch options %+v", o)
	}
	rec, err := readFenceRecord(e.recordPath("box", fenceT0))
	if err != nil {
		t.Fatal(err)
	}
	holder := rec.Holder.PID
	conn := e.helpers.conn(holder)
	if rec.Mode != "gated" || rec.Vfkit == nil || rec.Vfkit.PID != vfkit || rec.Vfkit.StartTime != e.procs.start(vfkit) || !strings.Contains(rec.Vfkit.NICArg, "unixSocketPath="+helper.NICPath(o.SocketDir)) || rec.Child == nil {
		t.Errorf("record %+v", rec)
	}
	if conn.vfkit == nil || *conn.vfkit != *rec.Vfkit {
		t.Errorf("vfkit's identity did not reach the holder: %+v", conn.vfkit)
	}
	if s := conn.sent(); len(s) != 1 || s[0].Generation != 1 || s[0].Mode != helper.ModeGated || len(s[0].AllowCIDRs) != 0 || !slices.Equal(s[0].Upstreams, []string{"192.0.2.53:53"}) {
		t.Errorf("state sent %+v", s)
	}
	sh := &config.Shed{Name: "box", CreatedAt: fenceT0, NetworkProfile: "gated", Status: config.StatusRunning}
	if st, _, ok := e.f.fenceShedState(sh); !ok || st != config.FenceStateOpen {
		t.Errorf("fence %q %v", st, ok)
	}
	if st, _, ok := e.f.gateShedState(sh); !ok || st != config.GateStateLoaded {
		t.Errorf("gate %q %v", st, ok)
	}
	if e.f.unverified("box", fenceT0, true) {
		t.Error("a verified shed reported unverified")
	}
	child := rec.Child.PID
	if err := e.f.teardown(e.ctx, "box", fenceT0, true); err != nil {
		t.Fatal(err)
	}
	if e.procs.alive(vfkit) || e.procs.alive(holder) || e.procs.alive(child) {
		t.Error("a process outlived the teardown")
	}
	if exists(e.recordPath("box", fenceT0)) || exists(e.socketDir("box", fenceT0)) {
		t.Error("the record or the socket directory outlived the teardown")
	}
	if len(e.signalsTo(holder)) != 0 {
		t.Errorf("the holder was signalled: %v", e.signalsTo(holder))
	}
	if e.entryState("box", fenceT0) != -1 {
		t.Error("the entry outlived the teardown")
	}
	// isolated carries allow_cidrs.
	e.addShed("iso", config.NetworkProfileIsolated, fenceT0)
	if _, err := e.startShed("iso"); err != nil {
		t.Fatal(err)
	}
	rec, _ = readFenceRecord(e.recordPath("iso", fenceT0))
	if s := e.helpers.conn(rec.Holder.PID).sent(); s[0].Mode != helper.ModeIsolated || !slices.Equal(s[0].AllowCIDRs, []string{"10.9.0.0/16"}) {
		t.Errorf("isolated state %+v", s[0])
	}
	if e.helpers.options[1].AuditPath != "" {
		t.Errorf("isolated has an audit file: %q", e.helpers.options[1].AuditPath)
	}
}

// V14 failure injection: every acquisition and persistence step fails in
// turn; the start fails 503, nothing falls back, and the teardown leaves
// nothing running and no record.
func TestFenceLaunchFailures(t *testing.T) {
	for _, tt := range []struct {
		name  string
		setup func(e *fenceEnv)
		spawn bool // the failure is at vfkit's spawn
	}{
		{"record write fails", func(e *fenceEnv) {
			old := fenceRecordWrite
			fenceRecordWrite = func(string, *fenceRecord) error { return errors.New("disk full") }
			e.t.Cleanup(func() { fenceRecordWrite = old })
		}, false},
		{"holder launch fails", func(e *fenceEnv) { e.helpers.launchErr = errors.New("exec: no such file") }, false},
		{"bound never comes", func(e *fenceEnv) { e.helpers.hangLaunch = true }, false},
		{"policy_active never comes", func(e *fenceEnv) {
			e.helpers.prepare = func(c *fakeConn) { c.inactive = true }
		}, false},
		{"the state is never answered", func(e *fenceEnv) {
			e.helpers.prepare = func(c *fakeConn) { c.hangState = true }
		}, false},
		{"no child applies it", func(e *fenceEnv) {
			e.helpers.prepare = func(c *fakeConn) {
				c.setStateErr = &control.Error{Code: helper.CodeNoChild, Message: "no child"}
			}
		}, false},
		{"the holder refuses vfkit", func(e *fenceEnv) {
			e.helpers.prepare = func(c *fakeConn) { c.setVfkitErr = errors.New("vfkit_refused") }
		}, true},
		{"the record's vfkit update fails", nil, true},
	} {
		t.Run(tt.name, func(t *testing.T) {
			e := newFenceEnv(t, nil)
			e.addShed("box", config.NetworkProfileNone, fenceT0)
			if tt.setup != nil {
				tt.setup(e)
			}
			sh := e.sheds["box"]
			start := time.Now()
			err := e.f.launch(e.ctx, sh)
			var vfkit int
			if tt.spawn {
				if err != nil {
					t.Fatalf("launch: %v", err)
				}
				if tt.setup == nil {
					old := fenceRecordWrite
					fenceRecordWrite = func(string, *fenceRecord) error { return errors.New("disk full") }
					t.Cleanup(func() { fenceRecordWrite = old })
				}
				nic := e.f.nicArg("box", fenceT0, sh.GuestMAC)
				vfkit = e.procs.spawn("vfkit", "--device", nic)
				err = e.f.spawned(e.ctx, "box", fenceT0, vfkit, nic)
				fenceRecordWrite = writeFenceRecord
			}
			if !errors.Is(err, config.ErrNetworkEnforcementUnavailableSentinel) {
				t.Fatalf("err = %v, want 503", err)
			}
			if time.Since(start) > 2*time.Second {
				t.Errorf("took %v", time.Since(start))
			}
			// The caller's registered teardown (vm.Kill first, as the
			// darwin wiring does: here vfkit is killed by the fake).
			if vfkit > 0 {
				e.procs.kill(vfkit)
			}
			if err := e.f.teardown(e.ctx, "box", fenceT0, false); err != nil {
				t.Fatalf("teardown: %v", err)
			}
			for pid, p := range e.procs.procs {
				if !p.dead && pid != vfkit {
					t.Errorf("pid %d (%v) left running", pid, p.args)
				}
			}
			if exists(e.recordPath("box", fenceT0)) || exists(e.socketDir("box", fenceT0)) {
				t.Error("record or socket directory left")
			}
			if e.f.unverified("box", fenceT0, false) {
				t.Error("reported unverified after a clean rollback")
			}
		})
	}
}

// A holder that stops nothing during a rollback (or a stop) keeps
// everything (P2): the record and the socket directory stay, the shed is
// unverified, start and snapshot refuse, a create of the name refuses, and
// the watch's retry finishes it once the holder is gone.
func TestFenceTeardownUnverifiedIsKept(t *testing.T) {
	e := newFenceEnv(t, nil)
	e.addShed("box", config.NetworkProfileIsolated, fenceT0)
	vfkit, err := e.startShed("box")
	if err != nil {
		t.Fatal(err)
	}
	rec, _ := readFenceRecord(e.recordPath("box", fenceT0))
	holder := rec.Holder.PID
	conn := e.helpers.conn(holder)
	conn.stopErr = errors.New("stop: connection reset")
	// The holder outlives vfkit and refuses its own kill.
	e.procs.mu.Lock()
	e.procs.procs[holder].diesWith = nil
	e.procs.mu.Unlock()
	e.f.mu.Lock()
	e.f.entries[fenceKey("box", fenceT0)].kill = func() {}
	e.f.mu.Unlock()

	err = e.f.teardown(e.ctx, "box", fenceT0, false)
	if !errors.Is(err, config.ErrNetworkEnforcementUnavailableSentinel) || !strings.Contains(err.Error(), config.StatusReasonNetworkUnverified) {
		t.Fatalf("teardown = %v", err)
	}
	if e.procs.alive(vfkit) {
		t.Error("vfkit was not stopped first")
	}
	if !exists(e.recordPath("box", fenceT0)) || !exists(e.socketDir("box", fenceT0)) {
		t.Fatal("the record or socket directory was removed")
	}
	if !e.f.kept("box", fenceT0) || !e.f.keptName("box") || !e.f.unverified("box", fenceT0, false) {
		t.Error("not reported kept and unverified")
	}
	if _, _, ok := e.f.fenceShedState(&config.Shed{Name: "box", CreatedAt: fenceT0, NetworkProfile: "isolated", Status: config.StatusRunning}); ok {
		t.Error("a kept shed reports a fence (never closed)")
	}
	for _, what := range []string{"start", "snapshot"} {
		if err := e.f.checkNoRecord("box", fenceT0, what); !errors.Is(err, config.ErrNetworkEnforcementUnavailableSentinel) {
			t.Errorf("%s: %v", what, err)
		}
	}
	if err := e.f.checkCreate("box", false); !errors.Is(err, config.ErrNetworkEnforcementUnavailableSentinel) {
		t.Errorf("create: %v", err)
	}
	// A retry while the holder runs keeps it; once the holder is gone it
	// finishes.
	e.f.retry(e.ctx)
	if !e.f.kept("box", fenceT0) {
		t.Fatal("retried away while the holder runs")
	}
	e.procs.kill(holder)
	e.f.retry(e.ctx)
	if e.f.kept("box", fenceT0) || exists(e.recordPath("box", fenceT0)) || exists(e.socketDir("box", fenceT0)) {
		t.Error("the retry did not finish the teardown")
	}
	if err := e.f.checkNoRecord("box", fenceT0, "start"); err != nil {
		t.Errorf("start after the retry: %v", err)
	}
	// The verified teardown records the shed stopped (by its record's
	// incarnation and vfkit pid).
	e.mu.Lock()
	stopped := slices.Clone(e.stopped)
	e.mu.Unlock()
	if !slices.Equal(stopped, []string{"box"}) {
		t.Errorf("recorded stopped: %v", stopped)
	}
}

// The retry takes the shed's lifecycle lock, never waits for it.
func TestFenceRetryUnderTheLock(t *testing.T) {
	e := newFenceEnv(t, nil)
	e.addShed("box", config.NetworkProfileNone, fenceT0)
	if err := e.f.launch(e.ctx, e.sheds["box"]); err != nil {
		t.Fatal(err)
	}
	e.f.mu.Lock()
	en := e.f.entries[fenceKey("box", fenceT0)]
	en.state = fenceKept
	e.f.mu.Unlock()
	func() {
		unlock := e.locks.Acquire("box")
		defer unlock() // released on a fatal too: the cleanup takes it
		done := make(chan struct{})
		go func() { e.f.retry(e.ctx); close(done) }()
		select {
		case <-done:
		case <-time.After(time.Second):
			t.Fatal("the retry waited for the lifecycle lock")
		}
		if !e.f.kept("box", fenceT0) {
			t.Error("retried without the lock")
		}
	}()
	e.f.retry(e.ctx)
	if e.f.kept("box", fenceT0) {
		t.Error("not retried under the lock")
	}
}

// A vfkit pid whose argv lacks the shed's NIC argument is never signalled,
// and the teardown is kept.
func TestFenceVfkitNotOursIsNotSignalled(t *testing.T) {
	e := newFenceEnv(t, nil)
	e.addShed("box", config.NetworkProfileNone, fenceT0)
	vfkit, err := e.startShed("box")
	if err != nil {
		t.Fatal(err)
	}
	e.procs.mu.Lock()
	e.procs.procs[vfkit].args = []string{"something-else"}
	e.procs.mu.Unlock()
	if err := e.f.teardown(e.ctx, "box", fenceT0, true); err == nil {
		t.Fatal("teardown succeeded")
	}
	if len(e.signalsTo(vfkit)) != 0 || !e.procs.alive(vfkit) {
		t.Error("a process without the NIC argument was signalled")
	}
}

// V15: the server died between vfkit's spawn and the health result. The
// next server finds the record with vfkit's identity and verifies it: a
// shed recorded running on that vfkit is adopted (the current state pushed
// at once, above the stored generation); one that never got there is
// stopped, vfkit by its record, and the record removed.
func TestFenceAdoptionAfterARestart(t *testing.T) {
	for _, running := range []bool{true, false} {
		t.Run(map[bool]string{true: "running", false: "never reported running"}[running], func(t *testing.T) {
			root := t.TempDir()
			procs := newFakeProcs()
			helpers := newFakeHelpers(procs)
			e1 := newFenceEnvAt(t, root, nil, procs, helpers)
			e1.addShed("box", config.NetworkProfileGated, fenceT0)
			vfkit, err := e1.startShed("box")
			if err != nil {
				t.Fatal(err)
			}
			rec, _ := readFenceRecord(e1.recordPath("box", fenceT0))
			holder := rec.Holder.PID

			// A new server on the same directories, the old one gone.
			e1.die()
			e2 := newFenceEnvAt(t, root, nil, procs, helpers)
			e2.addShed("box", config.NetworkProfileGated, fenceT0)
			if running {
				e2.setRunning("box", vfkit)
			}
			helpers.childBuild = "older-build"
			helpers.conn(holder).build = "older-build"
			e2.f.start(e2.ctx)
			if running {
				waitFor(t, "adoption", func() bool { return e2.entryState("box", fenceT0) == fenceLive })
				c := helpers.conn(holder)
				s := c.sent()
				if len(s) != 1 || s[0].Generation != 2 || s[0].Mode != helper.ModeGated {
					t.Errorf("state on adoption %+v", s)
				}
				if !slices.Equal(c.replaced, []string{e2.f.cfg.Executable}) {
					t.Errorf("a child of another build was not replaced: %v", c.replaced)
				}
				if !procs.alive(vfkit) || len(e2.stopped) != 0 {
					t.Error("an adopted shed was stopped")
				}
				return
			}
			waitFor(t, "the stop", func() bool { return e2.entryState("box", fenceT0) == -1 })
			if procs.alive(vfkit) || procs.alive(holder) || exists(e2.recordPath("box", fenceT0)) {
				t.Error("vfkit, the holder or the record outlived the stop")
			}
			if len(e2.signalsTo(holder)) != 0 {
				t.Error("the holder was signalled")
			}
		})
	}
}

// writeVsockSockets stands in for the vsock sockets a vfkit of name listens
// on (a killed vfkit leaves them) and returns their paths.
func (e *fenceEnv) writeVsockSockets(name string) []string {
	e.t.Helper()
	var paths []string
	for _, p := range e.f.cfg.VsockPorts {
		path := vsockSocketPath(e.f.cfg.SocketDir, name, p)
		if err := os.WriteFile(path, nil, 0o600); err != nil {
			e.t.Fatal(err)
		}
		paths = append(paths, path)
	}
	return paths
}

func leftPaths(paths []string) []string {
	var left []string
	for _, p := range paths {
		if exists(p) {
			left = append(left, p)
		}
	}
	return left
}

// Live session C4, finding 1: a restricted shed's teardown removes the
// vsock sockets its vfkit listened on whichever server launched vfkit and
// whichever caller finishes the teardown: a stop of a launch of this
// server, a delete after an adoption whose holder exits with vfkit before
// answering the stop (the first teardown kept, the retry verifying it),
// and an adoption's own stop. Another shed's sockets stay.
func TestFenceTeardownRemovesVsockSockets(t *testing.T) {
	adopted := func(t *testing.T, adopt func(context.Context, helper.Identity) (fenceConn, error)) (*fenceEnv, *fakeHelpers, int, int, []string) {
		root := t.TempDir()
		procs := newFakeProcs()
		helpers := newFakeHelpers(procs)
		e1 := newFenceEnvAt(t, root, nil, procs, helpers)
		e1.addShed("box", config.NetworkProfileIsolated, fenceT0)
		vfkit, err := e1.startShed("box")
		if err != nil {
			t.Fatal(err)
		}
		socks := e1.writeVsockSockets("box")
		rec, _ := readFenceRecord(e1.recordPath("box", fenceT0))
		e1.die()
		if adopt != nil {
			helpers.setAdopt(adopt)
		}
		e2 := newFenceEnvAt(t, root, nil, procs, helpers)
		e2.addShed("box", config.NetworkProfileIsolated, fenceT0)
		e2.setRunning("box", vfkit)
		return e2, helpers, vfkit, rec.Holder.PID, socks
	}

	t.Run("launched here, stopped", func(t *testing.T) {
		e := newFenceEnv(t, nil)
		e.addShed("box", config.NetworkProfileGated, fenceT0)
		if _, err := e.startShed("box"); err != nil {
			t.Fatal(err)
		}
		socks := e.writeVsockSockets("box")
		other := e.writeVsockSockets("other")
		if err := e.f.teardown(e.ctx, "box", fenceT0, true); err != nil {
			t.Fatal(err)
		}
		if left := leftPaths(socks); len(left) != 0 {
			t.Errorf("vsock sockets left: %v", left)
		}
		if left := leftPaths(other); len(left) != len(other) {
			t.Errorf("another shed's sockets were removed: %v left of %v", left, other)
		}
	})

	t.Run("adopted, deleted, the stop's answer lost", func(t *testing.T) {
		e, helpers, vfkit, holder, socks := adopted(t, nil)
		e.f.start(e.ctx)
		waitFor(t, "adoption", func() bool { return e.entryState("box", fenceT0) == fenceLive })
		c := helpers.conn(holder)
		c.mu.Lock()
		c.stopLost = errors.New("vz-net helper: the holder is gone but its stack child is not verified gone: EOF")
		c.mu.Unlock()
		unlock := e.locks.Acquire("box")
		err := e.f.teardown(e.ctx, "box", fenceT0, false)
		unlock()
		if err != nil {
			t.Fatalf("a holder verified gone after its lost stop answer was kept: %v", err)
		}
		if e.procs.alive(vfkit) || e.procs.alive(holder) {
			t.Fatal("vfkit or the holder outlived the teardown")
		}
		if len(e.signalsTo(holder)) != 0 {
			t.Errorf("the adopted holder was signalled: %v", e.signalsTo(holder))
		}
		if left := leftPaths(socks); len(left) != 0 || exists(e.recordPath("box", fenceT0)) || e.entryState("box", fenceT0) != -1 {
			t.Errorf("vsock sockets %v, the record or the entry left", left)
		}
		if e.logged("Warning") || e.logged("ERROR") {
			t.Error("a verified teardown logged a warning or an error")
		}
	})

	// The adopted connection is gone at the stop: the holder is adopted
	// afresh, and that stop's answer is lost too.
	t.Run("adopted afresh at the stop, the answer lost", func(t *testing.T) {
		e, helpers, vfkit, holder, socks := adopted(t, nil)
		e.f.start(e.ctx)
		waitFor(t, "adoption", func() bool { return e.entryState("box", fenceT0) == fenceLive })
		e.procs.mu.Lock()
		e.procs.procs[holder].diesWith = nil
		e.procs.mu.Unlock()
		// The shed's lock is held before the connection ends, so the watch
		// cannot adopt the holder first: the teardown's own adoption is
		// the one under test.
		unlock := e.locks.Acquire("box")
		helpers.setAdopt(func(_ context.Context, id helper.Identity) (fenceConn, error) {
			c, err := helpers.adoptLive(id)
			if err == nil {
				fc := c.(*fakeConn)
				fc.mu.Lock()
				fc.stopLost = errors.New("vz-net helper: the holder is gone but its stack child is not verified gone: EOF")
				fc.mu.Unlock()
			}
			return c, err
		})
		adoptsBefore := helpers.adoptN.Load()
		helpers.conn(holder).Close()
		err := e.f.teardown(e.ctx, "box", fenceT0, false)
		if n := helpers.adoptN.Load() - adoptsBefore; n != 1 {
			t.Errorf("the teardown adopted the holder %d times, want once", n)
		}
		unlock()
		if err != nil {
			t.Fatalf("a holder verified gone after a fresh adoption's lost stop answer was kept: %v", err)
		}
		if e.procs.alive(vfkit) || e.procs.alive(holder) {
			t.Fatal("vfkit or the holder outlived the teardown")
		}
		if left := leftPaths(socks); len(left) != 0 || exists(e.recordPath("box", fenceT0)) {
			t.Errorf("vsock sockets %v or the record left", left)
		}
	})

	// A lost answer is verified by the record's holder and child; a record
	// naming no child cannot show the child gone, so the stop is kept.
	t.Run("adopted, the answer lost, the record names no child", func(t *testing.T) {
		e, helpers, _, holder, _ := adopted(t, nil)
		e.f.start(e.ctx)
		waitFor(t, "adoption", func() bool { return e.entryState("box", fenceT0) == fenceLive })
		e.f.mu.Lock()
		en := e.f.entries[fenceKey("box", fenceT0)]
		r := *en.rec
		r.Child = nil
		en.rec = &r
		e.f.mu.Unlock()
		c := helpers.conn(holder)
		c.mu.Lock()
		c.stopLost = errors.New("vz-net helper: the holder is gone but its stack child is not verified gone: EOF")
		c.mu.Unlock()
		unlock := e.locks.Acquire("box")
		err := e.f.teardown(e.ctx, "box", fenceT0, false)
		unlock()
		if !errors.Is(err, config.ErrNetworkEnforcementUnavailableSentinel) {
			t.Fatalf("teardown: %v", err)
		}
		if !e.f.kept("box", fenceT0) || !exists(e.recordPath("box", fenceT0)) {
			t.Error("an unverifiable child is not kept (P2) with its record")
		}
	})

	t.Run("adopted, stopped by the adoption", func(t *testing.T) {
		e, _, vfkit, _, socks := adopted(t, func(context.Context, helper.Identity) (fenceConn, error) {
			return nil, helper.ErrUnsupportedVersion
		})
		e.f.start(e.ctx)
		waitFor(t, "the adoption's stop", func() bool { return e.entryState("box", fenceT0) == -1 })
		if e.procs.alive(vfkit) {
			t.Fatal("vfkit outlived the adoption's stop")
		}
		if left := leftPaths(socks); len(left) != 0 {
			t.Errorf("vsock sockets left: %v", left)
		}
	})

	// An adopted holder that still runs after its stop failed is kept
	// (P2) and never signalled; vfkit, verified gone, takes its sockets.
	t.Run("adopted, the holder alive after a failed stop", func(t *testing.T) {
		e, helpers, vfkit, holder, socks := adopted(t, nil)
		e.f.start(e.ctx)
		waitFor(t, "adoption", func() bool { return e.entryState("box", fenceT0) == fenceLive })
		e.procs.mu.Lock()
		e.procs.procs[holder].diesWith = nil
		e.procs.mu.Unlock()
		c := helpers.conn(holder)
		c.mu.Lock()
		c.stopErr = errors.New("vz-net helper: the holder is not verified gone")
		c.mu.Unlock()
		unlock := e.locks.Acquire("box")
		err := e.f.teardown(e.ctx, "box", fenceT0, false)
		unlock()
		if !errors.Is(err, config.ErrNetworkEnforcementUnavailableSentinel) {
			t.Fatalf("teardown: %v", err)
		}
		if !e.f.kept("box", fenceT0) || !e.f.unverified("box", fenceT0, false) || !exists(e.recordPath("box", fenceT0)) {
			t.Error("a holder still running is not kept (P2) with its record")
		}
		if !e.procs.alive(holder) || len(e.signalsTo(holder)) != 0 {
			t.Errorf("the adopted holder was stopped or signalled: %v", e.signalsTo(holder))
		}
		if e.procs.alive(vfkit) {
			t.Error("vfkit outlived the teardown")
		}
		if left := leftPaths(socks); len(left) != 0 {
			t.Errorf("vsock sockets left: %v", left)
		}
	})
}

// V15: a helper that cannot be verified (another credential, another
// version) is never signalled; the shed is stopped by its vfkit, verified
// by the record, and while that cannot be confirmed the shed is P2.
func TestFenceAdoptionUnverifiable(t *testing.T) {
	for _, tt := range []struct {
		name        string
		holderDies  bool
		wantKept    bool
		adoptErr    error
		wantStopped bool
		// typedNil: the failed adoption hands back a nil *fakeConn inside
		// a non-nil fenceConn, as helper.Adopt's *Client once did (live-c5
		// finding: the server panicked on every start).
		typedNil bool
	}{
		{"another version: stopped, helper exits with vfkit", true, false, helper.ErrUnsupportedVersion, true, false},
		{"unauthenticated: helper never exits, kept", false, true, helper.ErrUnauthenticated, false, false},
		{"unauthenticated, typed nil: helper exits with vfkit", true, false, helper.ErrUnauthenticated, true, true},
		{"holder gone, typed nil", true, false, helper.ErrNoProcess, true, true},
	} {
		t.Run(tt.name, func(t *testing.T) {
			root := t.TempDir()
			procs := newFakeProcs()
			helpers := newFakeHelpers(procs)
			e1 := newFenceEnvAt(t, root, nil, procs, helpers)
			e1.addShed("box", config.NetworkProfileIsolated, fenceT0)
			vfkit, err := e1.startShed("box")
			if err != nil {
				t.Fatal(err)
			}
			rec, _ := readFenceRecord(e1.recordPath("box", fenceT0))
			holder := rec.Holder.PID
			if !tt.holderDies {
				procs.mu.Lock()
				procs.procs[holder].diesWith = nil
				procs.mu.Unlock()
			}
			e1.die()
			helpers.setAdopt(func(context.Context, helper.Identity) (fenceConn, error) {
				if tt.typedNil {
					var c *fakeConn
					return c, tt.adoptErr
				}
				return nil, tt.adoptErr
			})
			e2 := newFenceEnvAt(t, root, nil, procs, helpers)
			e2.addShed("box", config.NetworkProfileIsolated, fenceT0)
			e2.setRunning("box", vfkit)
			if !e2.f.unverified("box", fenceT0, true) {
				t.Error("a running restricted shed before adoption is not P2")
			}
			e2.f.start(e2.ctx)
			waitFor(t, "the adoption's end", func() bool {
				s := e2.entryState("box", fenceT0)
				return s == -1 || s == fenceKept
			})
			// The adoption records the stop after it forgets the entry,
			// under the shed's lock: wait for it to let go.
			e2.locks.Acquire("box")()
			if procs.alive(vfkit) || len(e2.signalsTo(vfkit)) == 0 {
				t.Error("vfkit was not stopped by its record")
			}
			if len(e2.signalsTo(holder)) != 0 {
				t.Errorf("the unverified helper was signalled: %v", e2.signalsTo(holder))
			}
			if got := e2.f.kept("box", fenceT0); got != tt.wantKept {
				t.Errorf("kept = %v", got)
			}
			if tt.wantKept && (!e2.f.unverified("box", fenceT0, false) || !exists(e2.recordPath("box", fenceT0))) {
				t.Error("an unconfirmed stop is not P2 with its record")
			}
			e2.mu.Lock()
			stopped := slices.Clone(e2.stopped)
			e2.mu.Unlock()
			if got := len(stopped) == 1; got != tt.wantStopped {
				t.Errorf("marked stopped = %v", stopped)
			}
		})
	}
}

// V9, V15: a record whose shed's metadata is gone (or unreadable) stops
// the shed from the record; a holder whose vfkit is gone is stopped after
// verification; an unknown stored mode is adopted as none and reported.
func TestFenceAdoptionCases(t *testing.T) {
	setup := func(t *testing.T) (*fenceEnv, *fakeProcs, *fakeHelpers, int, int, string) {
		root := t.TempDir()
		procs := newFakeProcs()
		helpers := newFakeHelpers(procs)
		e1 := newFenceEnvAt(t, root, nil, procs, helpers)
		e1.addShed("box", config.NetworkProfileNone, fenceT0)
		vfkit, err := e1.startShed("box")
		if err != nil {
			t.Fatal(err)
		}
		rec, _ := readFenceRecord(e1.recordPath("box", fenceT0))
		e1.die()
		e2 := newFenceEnvAt(t, root, nil, procs, helpers)
		return e2, procs, helpers, vfkit, rec.Holder.PID, root
	}
	t.Run("metadata gone", func(t *testing.T) {
		e, procs, _, vfkit, holder, _ := setup(t)
		e.f.start(e.ctx)
		waitFor(t, "the stop", func() bool { return e.entryState("box", fenceT0) == -1 })
		if procs.alive(vfkit) || procs.alive(holder) || exists(e.recordPath("box", fenceT0)) {
			t.Error("not stopped from the record")
		}
	})
	t.Run("metadata unreadable", func(t *testing.T) {
		e, procs, _, vfkit, _, _ := setup(t)
		e.f.shedInfo = func(string) (*fenceShed, error) { return nil, errors.New("unexpected end of JSON input") }
		e.f.start(e.ctx)
		waitFor(t, "the stop", func() bool { return e.entryState("box", fenceT0) == -1 })
		if procs.alive(vfkit) || !e.logged("cannot be read") {
			t.Error("not stopped from the record, or not logged")
		}
	})
	t.Run("vfkit gone", func(t *testing.T) {
		e, procs, _, vfkit, holder, _ := setup(t)
		e.addShed("box", config.NetworkProfileNone, fenceT0)
		e.setRunning("box", vfkit)
		procs.mu.Lock()
		procs.procs[holder].diesWith = nil
		procs.mu.Unlock()
		procs.kill(vfkit)
		e.f.start(e.ctx)
		waitFor(t, "the stop", func() bool { return e.entryState("box", fenceT0) == -1 })
		if procs.alive(holder) || exists(e.recordPath("box", fenceT0)) {
			t.Error("a helper whose vfkit is gone was kept")
		}
	})
	t.Run("unknown stored mode adopted as none", func(t *testing.T) {
		e, _, helpers, vfkit, holder, _ := setup(t)
		e.addShed("box", "something-newer", fenceT0)
		e.setRunning("box", vfkit)
		e.f.start(e.ctx)
		waitFor(t, "adoption", func() bool { return e.entryState("box", fenceT0) == fenceLive })
		s := helpers.conn(holder).sent()
		if len(s) != 1 || s[0].Mode != helper.ModeNone || !e.logged("unknown stored network mode") {
			t.Errorf("state %+v", s)
		}
	})
	t.Run("crossed record: another server's directories", func(t *testing.T) {
		e, procs, helpers, vfkit, _, _ := setup(t)
		e.f.cfg.SocketDir = filepath.Join(t.TempDir(), "other-sockets")
		before := helpers.adoptN.Load()
		e.f.start(e.ctx)
		if helpers.adoptN.Load() != before || e.entryState("box", fenceT0) != -1 || !procs.alive(vfkit) || !exists(e.recordPath("box", fenceT0)) {
			t.Error("a record of another server was acted on")
		}
		if !e.logged("another server's directories") {
			t.Error("not logged")
		}
		// Nothing of the launch is verified: the shed stays blocked (P2),
		// and its vfkit is the fence's to refuse to stop, never a pid's.
		if err := e.f.checkNoRecord("box", fenceT0, "start"); !errors.Is(err, config.ErrNetworkEnforcementUnavailableSentinel) {
			t.Errorf("start of a shed whose record names other directories: %v", err)
		}
		if !e.f.unverified("box", fenceT0, true) || !e.f.holds("box", fenceT0) {
			t.Error("the shed is not P2's error while its record names other directories")
		}
		if err := e.f.teardown(e.ctx, "box", fenceT0, false); !errors.Is(err, config.ErrNetworkEnforcementUnavailableSentinel) || !procs.alive(vfkit) {
			t.Errorf("teardown of a shed whose record names other directories: %v", err)
		}
	})
}

// V15: adoption runs in the background, one goroutine per record, each
// bounded; a hung helper holds only its own shed's lock.
func TestFenceAdoptionHangDoesNotBlock(t *testing.T) {
	root := t.TempDir()
	procs := newFakeProcs()
	helpers := newFakeHelpers(procs)
	e1 := newFenceEnvAt(t, root, nil, procs, helpers)
	e1.addShed("box", config.NetworkProfileNone, fenceT0)
	vfkit, err := e1.startShed("box")
	if err != nil {
		t.Fatal(err)
	}
	release := make(chan struct{})
	// Released on a fatal too, so the adoption ends and the cleanup's
	// teardown is not held behind it.
	t.Cleanup(func() { close(release) })
	e1.die()
	helpers.setAdopt(func(ctx context.Context, _ helper.Identity) (fenceConn, error) {
		<-release
		return nil, errors.New("fake: the helper never answered")
	})
	e2 := newFenceEnvAt(t, root, nil, procs, helpers)
	e2.addShed("box", config.NetworkProfileNone, fenceT0)
	e2.setRunning("box", vfkit)
	done := make(chan struct{})
	go func() { e2.f.start(e2.ctx); close(done) }()
	select {
	case <-done:
	case <-time.After(time.Second):
		t.Fatal("start waited for an adoption")
	}
	waitFor(t, "the adoption to hold box's lock", func() bool {
		unlock, ok := e2.locks.TryAcquire("box")
		if ok {
			unlock()
		}
		return !ok
	})
	unlock, ok := e2.locks.TryAcquire("open-shed")
	if !ok {
		t.Fatal("another shed's lock is held")
	}
	unlock()
	if !e2.f.unverified("box", fenceT0, true) {
		t.Error("a shed under adoption is not P2")
	}
}

// The watch: a dropped connection is adopted again (live again); a holder
// gone with its child, while vfkit runs, is a closed fence (forwarding
// known stopped), never open.
func TestFenceWatch(t *testing.T) {
	e := newFenceEnv(t, nil)
	e.addShed("box", config.NetworkProfileIsolated, fenceT0)
	vfkit, err := e.startShed("box")
	if err != nil {
		t.Fatal(err)
	}
	rec, _ := readFenceRecord(e.recordPath("box", fenceT0))
	holder := rec.Holder.PID
	before := e.helpers.adoptN.Load()
	e.helpers.conn(holder).Close()
	waitFor(t, "re-adoption", func() bool {
		return e.helpers.adoptN.Load() > before && e.entryState("box", fenceT0) == fenceLive
	})
	// The holder and its child exit; vfkit runs on.
	procs := e.procs
	procs.mu.Lock()
	procs.procs[holder].diesWith = nil
	procs.mu.Unlock()
	procs.kill(holder)
	e.helpers.conn(holder).Close()
	waitFor(t, "closed", func() bool { return e.entryState("box", fenceT0) == fenceClosed })
	sh := &config.Shed{Name: "box", CreatedAt: fenceT0, NetworkProfile: "isolated", Status: config.StatusRunning}
	if st, reason, ok := e.f.fenceShedState(sh); !ok || st != config.FenceStateClosed || reason != config.FenceReasonTAPDown {
		t.Errorf("fence %q %q %v", st, reason, ok)
	}
	if e.f.unverified("box", fenceT0, true) || !procs.alive(vfkit) {
		t.Error("closed is reported unverified, or vfkit was stopped")
	}
}

// V11: network.gate.resolvers overrides macOS's (no scutil read); the read
// is cached, refreshed on the watch's tick, and pushed only when it
// changes; a failed read logs resolver_unavailable and opens nothing.
func TestFenceResolvers(t *testing.T) {
	t.Run("configured", func(t *testing.T) {
		e := newFenceEnv(t, &config.ServerConfig{Network: &config.NetworkConfig{Gate: &config.GateConfig{Resolvers: []string{"198.51.100.7"}}}})
		if got, _ := e.f.upstreamsNow(e.ctx); !slices.Equal(got, []string{"198.51.100.7:53"}) || e.scutilN.Load() != 0 {
			t.Errorf("upstreams %v, scutil %d", got, e.scutilN.Load())
		}
		e.f.refreshResolvers(e.ctx)
		if e.scutilN.Load() != 0 {
			t.Error("scutil read with resolvers configured")
		}
	})
	t.Run("read and pushed on change", func(t *testing.T) {
		e := newFenceEnv(t, nil)
		e.addShed("box", config.NetworkProfileIsolated, fenceT0)
		if _, err := e.startShed("box"); err != nil {
			t.Fatal(err)
		}
		if e.scutilN.Load() != 1 {
			t.Fatalf("scutil read %d times", e.scutilN.Load())
		}
		rec, _ := readFenceRecord(e.recordPath("box", fenceT0))
		conn := e.helpers.conn(rec.Holder.PID)
		e.f.refreshResolvers(e.ctx)
		if len(conn.sent()) != 1 {
			t.Error("pushed without a change")
		}
		e.mu.Lock()
		e.scutil = "DNS configuration\n\nresolver #1\n  nameserver[0] : 203.0.113.9\n"
		e.mu.Unlock()
		e.f.refreshResolvers(e.ctx)
		s := conn.sent()
		if len(s) != 2 || s[1].Generation != 2 || !slices.Equal(s[1].Upstreams, []string{"203.0.113.9:53"}) {
			t.Errorf("after a change: %+v", s)
		}
		e.mu.Lock()
		e.scutilErr = errors.New("scutil: exit status 1")
		e.mu.Unlock()
		e.f.refreshResolvers(e.ctx)
		if len(conn.sent()) != 2 || !e.logged("resolver_unavailable") {
			t.Error("a failed read pushed something or was not logged")
		}
	})
	t.Run("first read fails", func(t *testing.T) {
		e := newFenceEnv(t, nil)
		e.scutilErr = errors.New("no scutil")
		e.addShed("box", config.NetworkProfileIsolated, fenceT0)
		if _, err := e.startShed("box"); err != nil {
			t.Fatal(err)
		}
		rec, _ := readFenceRecord(e.recordPath("box", fenceT0))
		if s := e.helpers.conn(rec.Holder.PID).sent(); len(s[0].Upstreams) != 0 || !e.logged("resolver_unavailable") {
			t.Errorf("state %+v", s[0])
		}
	})
}

// A stale generation (an earlier server stored a newer one) is answered by
// reading the stored one and sending above it.
func TestFencePushStaleGeneration(t *testing.T) {
	e := newFenceEnv(t, nil)
	e.addShed("box", config.NetworkProfileNone, fenceT0)
	if _, err := e.startShed("box"); err != nil {
		t.Fatal(err)
	}
	rec, _ := readFenceRecord(e.recordPath("box", fenceT0))
	conn := e.helpers.conn(rec.Holder.PID)
	conn.mu.Lock()
	conn.stored = 9
	conn.mu.Unlock()
	e.f.mu.Lock()
	en := e.f.entries[fenceKey("box", fenceT0)]
	e.f.mu.Unlock()
	if err := e.f.pushState(e.ctx, en, e.sheds["box"].Shed); err != nil {
		t.Fatal(err)
	}
	if s := conn.sent(); s[len(s)-1].Generation != 10 || en.gen != 10 {
		t.Errorf("sent %+v gen %d", s, en.gen)
	}
	sh := &config.Shed{Name: "box", CreatedAt: fenceT0, NetworkProfile: "none", Status: config.StatusRunning}
	if st, _, ok := e.f.fenceShedState(sh); !ok || st != config.FenceStateOpen {
		t.Errorf("fence %q %v", st, ok)
	}
}

// The reports for what is not a restricted running shed: nothing.
func TestFenceReportsNothingForOthers(t *testing.T) {
	var nilFence *fence
	for _, sh := range []*config.Shed{
		nil,
		{Name: "o", NetworkProfile: "open", Status: config.StatusRunning},
		{Name: "o", NetworkProfile: "", Status: config.StatusRunning},
		{Name: "s", NetworkProfile: "isolated", Status: config.StatusStopped},
	} {
		if _, _, ok := nilFence.fenceShedState(sh); ok {
			t.Errorf("%+v: a fence", sh)
		}
		if _, _, ok := nilFence.gateShedState(sh); ok {
			t.Errorf("%+v: a gate", sh)
		}
	}
	if nilFence.unverified("o", fenceT0, false) || nilFence.kept("o", fenceT0) || nilFence.checkCreate("o", true) != nil || nilFence.teardown(context.Background(), "o", fenceT0, true) != nil {
		t.Error("a nil fence does work")
	}
	if err := nilFence.precheck("isolated"); !errors.Is(err, config.ErrNetworkEnforcementUnavailableSentinel) {
		t.Errorf("precheck without a helper: %v", err)
	}
	if err := nilFence.precheck("open"); err != nil {
		t.Errorf("precheck open: %v", err)
	}
}

// V2: with no restricted shed the fence does no work: its start hook reads
// an absent records directory and starts nothing (no adoption, no watch,
// no scutil read).
func TestFenceNoWorkWithoutRestrictedSheds(t *testing.T) {
	e := newFenceEnv(t, nil)
	e.f.resolverEvery = time.Millisecond
	e.f.retryEvery = time.Millisecond
	e.f.start(e.ctx)
	time.Sleep(20 * time.Millisecond)
	e.f.mu.Lock()
	loop := e.f.loopRunning
	e.f.mu.Unlock()
	if loop || e.scutilN.Load() != 0 || e.helpers.adoptN.Load() != 0 || e.helpers.launchN.Load() != 0 {
		t.Errorf("work done: loop %v scutil %d adopt %d launch %d", loop, e.scutilN.Load(), e.helpers.adoptN.Load(), e.helpers.launchN.Load())
	}
	if exists(e.f.cfg.RecordsDir) || exists(filepath.Join(e.f.cfg.SocketDir, fenceSocketsDirName)) {
		t.Error("a records or socket directory was made")
	}
}

// P2: a record this server cannot read (or a records directory it cannot)
// is never taken for "no launch": the shed it may name is unverified,
// stopped or not; its teardown, start and snapshot are refused and nothing
// is signalled; a create that is restricted or would sweep is refused. A
// later read that succeeds adopts the record; one that finds it gone frees
// the shed.
func TestFenceUnreadableRecordBlocks(t *testing.T) {
	blocked := func(t *testing.T, e *fenceEnv, vfkit int, dirErr bool) {
		t.Helper()
		if err := e.f.teardown(e.ctx, "box", fenceT0, true); !errors.Is(err, config.ErrNetworkEnforcementUnavailableSentinel) || !strings.Contains(err.Error(), config.StatusReasonNetworkUnverified) {
			t.Errorf("teardown = %v", err)
		}
		for _, what := range []string{"start", "snapshot"} {
			if err := e.f.checkNoRecord("box", fenceT0, what); !errors.Is(err, config.ErrNetworkEnforcementUnavailableSentinel) {
				t.Errorf("%s: %v", what, err)
			}
		}
		if !e.f.unverified("box", fenceT0, false) || !e.f.kept("box", fenceT0) {
			t.Error("not unverified and kept")
		}
		if err := e.f.checkCreate("other", true); !errors.Is(err, config.ErrNetworkEnforcementUnavailableSentinel) {
			t.Errorf("a restricted create: %v", err)
		}
		if err := e.f.checkCreate("other", false); err != nil {
			t.Errorf("an open create that sweeps nothing: %v", err)
		}
		if dirErr {
			// No launch at all: its record could not be told from the
			// ones that cannot be read.
			e.addShed("fresh", config.NetworkProfileIsolated, fenceT0.Add(time.Hour))
			if err := e.f.launch(e.ctx, e.sheds["fresh"]); !errors.Is(err, config.ErrNetworkEnforcementUnavailableSentinel) {
				t.Errorf("a launch with the records directory unreadable: %v", err)
			}
		}
		if len(e.signalsTo(vfkit)) != 0 || !e.procs.alive(vfkit) {
			t.Error("vfkit was signalled")
		}
	}
	setup := func(t *testing.T) (root string, procs *fakeProcs, helpers *fakeHelpers, vfkit int, good []byte, path string) {
		root = t.TempDir()
		procs = newFakeProcs()
		helpers = newFakeHelpers(procs)
		e1 := newFenceEnvAt(t, root, nil, procs, helpers)
		e1.addShed("box", config.NetworkProfileIsolated, fenceT0)
		vfkit, err := e1.startShed("box")
		if err != nil {
			t.Fatal(err)
		}
		path = e1.recordPath("box", fenceT0)
		good, err = os.ReadFile(path)
		if err != nil {
			t.Fatal(err)
		}
		e1.die()
		return root, procs, helpers, vfkit, good, path
	}

	t.Run("a record that does not parse, then reads", func(t *testing.T) {
		root, procs, helpers, vfkit, good, path := setup(t)
		if err := os.WriteFile(path, []byte("{not json"), 0o600); err != nil {
			t.Fatal(err)
		}
		e2 := newFenceEnvAt(t, root, nil, procs, helpers)
		e2.addShed("box", config.NetworkProfileIsolated, fenceT0)
		e2.setRunning("box", vfkit)
		e2.f.start(e2.ctx)
		if !e2.logged("cannot be read") {
			t.Error("not logged")
		}
		blocked(t, e2, vfkit, false)
		if !exists(path) {
			t.Fatal("the unreadable record was removed")
		}
		if err := os.WriteFile(path, good, 0o600); err != nil {
			t.Fatal(err)
		}
		e2.f.retry(e2.ctx)
		waitFor(t, "the record to be adopted", func() bool { return e2.entryState("box", fenceT0) == fenceLive })
		if e2.f.unverified("box", fenceT0, true) {
			t.Error("unverified once adopted")
		}
	})
	t.Run("a record that does not parse, then is gone", func(t *testing.T) {
		root, procs, helpers, vfkit, _, path := setup(t)
		if err := os.WriteFile(path, []byte("{not json"), 0o600); err != nil {
			t.Fatal(err)
		}
		e2 := newFenceEnvAt(t, root, nil, procs, helpers)
		e2.addShed("box", config.NetworkProfileIsolated, fenceT0)
		e2.f.start(e2.ctx)
		blocked(t, e2, vfkit, false)
		if err := os.Remove(path); err != nil {
			t.Fatal(err)
		}
		e2.f.retry(e2.ctx)
		if e2.f.unverified("box", fenceT0, false) || e2.f.kept("box", fenceT0) {
			t.Error("still blocked with the record gone")
		}
		if err := e2.f.teardown(e2.ctx, "box", fenceT0, true); err != nil {
			t.Errorf("teardown with no record: %v", err)
		}
	})
	t.Run("a records directory that cannot be read", func(t *testing.T) {
		root, procs, helpers, vfkit, good, _ := setup(t)
		dir := filepath.Join(root, "state", fenceRecordsDirName)
		if err := os.RemoveAll(dir); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(dir, good, 0o600); err != nil { // a file, not a directory
			t.Fatal(err)
		}
		e2 := newFenceEnvAt(t, root, nil, procs, helpers)
		e2.addShed("box", config.NetworkProfileIsolated, fenceT0)
		e2.f.start(e2.ctx)
		blocked(t, e2, vfkit, true)
		if err := os.Remove(dir); err != nil {
			t.Fatal(err)
		}
		e2.f.retry(e2.ctx)
		if e2.f.unverified("box", fenceT0, false) {
			t.Error("still blocked with the directory readable")
		}
	})
}

// V14: the escalation after a graceful wait that timed out verifies vfkit
// again: a pid that no longer carries the NIC argument, or that cannot be
// read, is never sent SIGKILL and the teardown is kept; one still ours is
// killed.
func TestFenceVfkitReverifiedBeforeKill(t *testing.T) {
	for _, tt := range []struct {
		name     string
		change   func(p *fakeProcs, pid int) // at SIGTERM, which vfkit ignores
		wantKill bool
	}{
		{"still ours: killed", func(*fakeProcs, int) {}, true},
		{"argv changed: kept", func(p *fakeProcs, pid int) {
			p.mu.Lock()
			p.procs[pid].args = []string{"something-else"}
			p.mu.Unlock()
		}, false},
		{"unreadable: kept", func(p *fakeProcs, pid int) {
			p.mu.Lock()
			p.startErr = map[int]error{pid: errors.New("fake: proc_pidinfo: permission denied")}
			p.mu.Unlock()
		}, false},
	} {
		t.Run(tt.name, func(t *testing.T) {
			e := newFenceEnv(t, nil)
			e.addShed("box", config.NetworkProfileIsolated, fenceT0)
			vfkit, err := e.startShed("box")
			if err != nil {
				t.Fatal(err)
			}
			prev := e.f.signal
			e.f.signal = func(pid int, sig syscall.Signal) error {
				if pid == vfkit && sig == syscall.SIGTERM {
					e.mu.Lock()
					e.signals = append(e.signals, fmt.Sprintf("%d:%s", pid, sig))
					e.mu.Unlock()
					tt.change(e.procs, pid)
					return nil
				}
				return prev(pid, sig)
			}
			err = e.f.teardown(e.ctx, "box", fenceT0, true)
			sigs := e.signalsTo(vfkit)
			if tt.wantKill {
				if err != nil || len(sigs) != 2 || e.procs.alive(vfkit) {
					t.Fatalf("teardown %v, signals %v", err, sigs)
				}
				return
			}
			if !errors.Is(err, config.ErrNetworkEnforcementUnavailableSentinel) || len(sigs) != 1 {
				t.Fatalf("teardown %v, signals %v: want kept after SIGTERM alone", err, sigs)
			}
			if !e.f.kept("box", fenceT0) || !exists(e.recordPath("box", fenceT0)) || !e.procs.alive(vfkit) {
				t.Error("not kept with its record")
			}
		})
	}
}

// V11: a resolver change read while a shed launches (its state carried the
// old list) is pushed once the shed is live.
func TestFenceResolversChangedDuringLaunch(t *testing.T) {
	e := newFenceEnv(t, nil)
	e.addShed("box", config.NetworkProfileIsolated, fenceT0)
	sh := e.sheds["box"]
	unlock := e.locks.Acquire("box")
	if err := e.f.launch(e.ctx, sh); err != nil {
		unlock()
		t.Fatal(err)
	}
	e.mu.Lock()
	e.scutil = "DNS configuration\n\nresolver #1\n  nameserver[0] : 203.0.113.9\n"
	e.mu.Unlock()
	e.f.refreshResolvers(e.ctx) // the launch is not live: not pushed now
	nic := e.f.nicArg("box", fenceT0, sh.GuestMAC)
	vfkit := e.procs.spawn("vfkit", "--device", nic)
	if err := e.f.spawned(e.ctx, "box", fenceT0, vfkit, nic); err != nil {
		unlock()
		t.Fatal(err)
	}
	e.f.started("box", fenceT0)
	e.setRunning("box", vfkit)
	unlock()
	rec, _ := readFenceRecord(e.recordPath("box", fenceT0))
	conn := e.helpers.conn(rec.Holder.PID)
	if s := conn.sent(); len(s) != 1 || !slices.Equal(s[0].Upstreams, []string{"192.0.2.53:53"}) {
		t.Fatalf("the launch's state: %+v", s)
	}
	e.f.retry(e.ctx)
	s := conn.sent()
	if len(s) != 2 || !slices.Equal(s[1].Upstreams, []string{"203.0.113.9:53"}) {
		t.Fatalf("after the launch: %+v", s)
	}
	// Nothing more to push.
	e.f.retry(e.ctx)
	if len(conn.sent()) != 2 {
		t.Error("pushed again")
	}
}

// V11: a resolver change read while a helper is adopted (its state carried
// the old list) is pushed once it is live; one with no change is not.
func TestFenceResolversChangedDuringAdoption(t *testing.T) {
	for _, change := range []bool{true, false} {
		t.Run(map[bool]string{true: "changed", false: "unchanged"}[change], func(t *testing.T) {
			root := t.TempDir()
			procs := newFakeProcs()
			helpers := newFakeHelpers(procs)
			e1 := newFenceEnvAt(t, root, nil, procs, helpers)
			e1.addShed("box", config.NetworkProfileIsolated, fenceT0)
			vfkit, err := e1.startShed("box")
			if err != nil {
				t.Fatal(err)
			}
			e1.die()
			e2 := newFenceEnvAt(t, root, nil, procs, helpers)
			e2.addShed("box", config.NetworkProfileIsolated, fenceT0)
			e2.setRunning("box", vfkit)
			var once sync.Once
			var adopted *fakeConn
			helpers.setAdopt(func(_ context.Context, id helper.Identity) (fenceConn, error) {
				c, err := helpers.adoptLive(id)
				if err != nil {
					return nil, err
				}
				adopted = c.(*fakeConn)
				adopted.onSet = func() {
					once.Do(func() {
						if change {
							e2.mu.Lock()
							e2.scutil = "DNS configuration\n\nresolver #1\n  nameserver[0] : 203.0.113.9\n"
							e2.mu.Unlock()
						}
						e2.f.refreshResolvers(e2.ctx) // the entry is adopting: not pushed now
					})
				}
				return c, nil
			})
			e2.f.start(e2.ctx)
			waitFor(t, "the adoption", func() bool { return e2.entryState("box", fenceT0) == fenceLive })
			// The adoption is live before it lets go of the shed's lock; the
			// retry below skips a shed whose lock is busy.
			e2.locks.Acquire("box")()
			sent := adopted.sent()
			if len(sent) != 1 || !slices.Equal(sent[0].Upstreams, []string{"192.0.2.53:53"}) {
				t.Fatalf("the adoption's state: %+v", sent)
			}
			e2.f.retry(e2.ctx)
			sent = adopted.sent()
			switch {
			case change && (len(sent) != 2 || !slices.Equal(sent[1].Upstreams, []string{"203.0.113.9:53"})):
				t.Errorf("after a change during adoption: %+v", sent)
			case !change && len(sent) != 1:
				t.Errorf("pushed with no change: %+v", sent)
			}
		})
	}
}

// A state the holder stored without applying it (no child) is reported
// not applied (a gated shed's gate down, its fence closed), and once the
// holder's status, over the same connection, shows that generation
// applied, from that status: loaded and open when it forwards, closed when
// it confirms it does not.
func TestFenceStoredStateAppliedLater(t *testing.T) {
	for _, active := range []bool{true, false} {
		t.Run(map[bool]string{true: "forwarding", false: "not forwarding"}[active], func(t *testing.T) {
			e := newFenceEnv(t, nil)
			e.addShed("box", config.NetworkProfileGated, fenceT0)
			if _, err := e.startShed("box"); err != nil {
				t.Fatal(err)
			}
			rec, _ := readFenceRecord(e.recordPath("box", fenceT0))
			conn := e.helpers.conn(rec.Holder.PID)
			conn.mu.Lock()
			conn.setStateErr = &control.Error{Code: helper.CodeNoChild, Message: "no child"}
			conn.mu.Unlock()
			e.f.pushTo(e.ctx, e.f.entries[fenceKey("box", fenceT0)])
			sh := e.sheds["box"].Shed
			sh.Status = config.StatusRunning
			if st, _, ok := e.f.gateShedState(sh); !ok || st != config.GateStateDown {
				t.Errorf("gate while stored: %q %v", st, ok)
			}
			if st, _, ok := e.f.fenceShedState(sh); !ok || st != config.FenceStateClosed {
				t.Errorf("fence while stored: %q %v", st, ok)
			}
			// Stored, not applied yet (as the holder answers no_child): a
			// refresh changes nothing.
			gen := conn.states[len(conn.states)-1].Generation
			if s, _ := conn.Status(e.ctx); s.StoredGeneration != gen || s.AppliedGeneration == gen {
				t.Fatalf("the holder's status after no_child: stored %d applied %d, want %d stored only", s.StoredGeneration, s.AppliedGeneration, gen)
			}
			e.f.retry(e.ctx)
			if st, _, _ := e.f.fenceShedState(sh); st != config.FenceStateClosed {
				t.Errorf("fence before the holder applied: %q", st)
			}
			// The holder restarts its child and applies the stored state.
			conn.mu.Lock()
			conn.setStateErr, conn.applied, conn.inactive = nil, conn.stored, !active
			conn.mu.Unlock()
			e.f.retry(e.ctx)
			gate, fenceSt := config.GateStateLoaded, config.FenceStateOpen
			if !active {
				gate, fenceSt = config.GateStateDown, config.FenceStateClosed
			}
			if st, _, ok := e.f.gateShedState(sh); !ok || st != gate {
				t.Errorf("gate after the holder applied: %q %v, want %q", st, ok, gate)
			}
			if st, _, ok := e.f.fenceShedState(sh); !ok || st != fenceSt {
				t.Errorf("fence after the holder applied: %q %v, want %q", st, ok, fenceSt)
			}
		})
	}
}

// A record that is not a regular file (a FIFO) is never opened: it is
// reported unreadable for its key, and the other records are still read.
func TestFenceRecordFIFO(t *testing.T) {
	dir := t.TempDir()
	r := &fenceRecord{Name: "box", CreatedAt: fenceT0, Credential: strings.Repeat("ab", helper.CredentialSize)}
	r2 := &fenceRecord{Name: "other", CreatedAt: fenceT0, Credential: strings.Repeat("cd", helper.CredentialSize)}
	if err := writeFenceRecord(dir, r2); err != nil {
		t.Fatal(err)
	}
	fifo := fenceRecordPath(dir, r.key())
	if err := syscall.Mkfifo(fifo, 0o600); err != nil {
		t.Fatal(err)
	}
	done := make(chan struct{})
	var recs []*fenceRecord
	var bad map[string]error
	var err, rerr error
	go func() {
		defer close(done)
		recs, bad, err = listFenceRecords(dir)
		_, rerr = readFenceRecord(fifo)
	}()
	select {
	case <-done:
	case <-time.After(2 * time.Second):
		t.Fatal("the FIFO was opened (the read blocked)")
	}
	if err != nil || len(recs) != 1 || recs[0].Name != "other" || bad[r.key()] == nil {
		t.Errorf("list: %v %v %v", recs, bad, err)
	}
	if rerr == nil || !strings.Contains(rerr.Error(), "not a regular file") {
		t.Errorf("read of the FIFO: %v", rerr)
	}
}

// A rescan reads each record again under its shed's lifecycle lock: one
// torn down since it was listed leaves no entry (a start goes through),
// one whose lock is busy stays blocked until a later scan, which adopts it.
func TestFenceRescanRevalidates(t *testing.T) {
	t.Run("torn down meanwhile", func(t *testing.T) {
		e := newFenceEnv(t, nil)
		e.addShed("box", config.NetworkProfileIsolated, fenceT0)
		rec := &fenceRecord{Name: "box", CreatedAt: fenceT0, Credential: strings.Repeat("ab", helper.CredentialSize),
			SocketDir: e.socketDir("box", fenceT0), InstanceDir: e.f.cfg.InstanceDir}
		if err := writeFenceRecord(e.f.cfg.RecordsDir, rec); err != nil {
			t.Fatal(err)
		}
		// The teardown removes the record between the listing and the
		// lock: simulated by the lock seam.
		prev := e.f.tryLock
		e.f.tryLock = func(name string) (func(), bool) {
			_ = removeFenceRecord(e.f.cfg.RecordsDir, rec.key())
			return prev(name)
		}
		e.f.scan(e.ctx, false)
		e.f.tryLock = prev
		if e.entryState("box", fenceT0) != -1 {
			t.Error("an entry from a record torn down")
		}
		if err := e.f.checkNoRecord("box", fenceT0, "start"); err != nil {
			t.Errorf("start after the teardown: %v", err)
		}
	})
	t.Run("lock busy", func(t *testing.T) {
		root := t.TempDir()
		procs := newFakeProcs()
		helpers := newFakeHelpers(procs)
		e1 := newFenceEnvAt(t, root, nil, procs, helpers)
		e1.addShed("box", config.NetworkProfileIsolated, fenceT0)
		vfkit, err := e1.startShed("box")
		if err != nil {
			t.Fatal(err)
		}
		e1.die()
		e2 := newFenceEnvAt(t, root, nil, procs, helpers)
		e2.addShed("box", config.NetworkProfileIsolated, fenceT0)
		e2.setRunning("box", vfkit)
		func() {
			unlock := e2.locks.Acquire("box")
			defer unlock()
			e2.f.scan(e2.ctx, false)
			if err := e2.f.checkNoRecord("box", fenceT0, "start"); !errors.Is(err, config.ErrNetworkEnforcementUnavailableSentinel) {
				t.Errorf("start while the record waits: %v", err)
			}
		}()
		e2.f.retry(e2.ctx)
		waitFor(t, "the adoption", func() bool { return e2.entryState("box", fenceT0) == fenceLive })
		e2.f.mu.Lock()
		left := len(e2.f.unreadable)
		e2.f.mu.Unlock()
		if left != 0 {
			t.Errorf("%d records still blocked", left)
		}
	})
}

// systemHelpers.Adopt never hands back a nil *helper.Client inside a
// non-nil fenceConn: a holder that is gone answers a nil interface.
func TestSystemHelpersAdoptFailureIsNilConn(t *testing.T) {
	procs := newFakeProcs()
	id := helper.Identity{
		SocketDir:  t.TempDir(),
		Credential: make([]byte, helper.CredentialSize),
		PID:        424242,
		StartTime:  1,
		Argv:       []string{"shed-server", "vz-net", "holder"},
	}
	conn, err := systemHelpers{procs: procs}.Adopt(context.Background(), id)
	if err == nil {
		t.Fatal("adopting a holder that does not exist succeeded")
	}
	if conn != nil {
		t.Fatalf("a failed adoption returned a non-nil connection %#v", conn)
	}
	conn, err = systemHelpers{procs: procs}.Adopt(context.Background(), helper.Identity{})
	if err == nil || conn != nil {
		t.Fatalf("an incomplete record: conn %#v, err %v", conn, err)
	}
}

// A resolver change whose push cannot read the shed's metadata (a
// transient failure) stays pending: the watch pushes it once the metadata
// reads, though the resolvers have not changed again.
func TestFenceResolverPushRetriedAfterAMetadataFailure(t *testing.T) {
	e := newFenceEnv(t, nil)
	e.addShed("box", config.NetworkProfileIsolated, fenceT0)
	if _, err := e.startShed("box"); err != nil {
		t.Fatal(err)
	}
	rec, _ := readFenceRecord(e.recordPath("box", fenceT0))
	conn := e.helpers.conn(rec.Holder.PID)
	info := e.f.shedInfo
	var fail atomic.Bool
	e.f.shedInfo = func(name string) (*fenceShed, error) {
		if fail.Load() {
			return nil, errors.New("metadata: input/output error")
		}
		return info(name)
	}
	fail.Store(true)
	e.mu.Lock()
	e.scutil = "DNS configuration\n\nresolver #1\n  nameserver[0] : 203.0.113.9\n"
	e.mu.Unlock()
	e.f.refreshResolvers(e.ctx)
	if n := len(conn.sent()); n != 1 {
		t.Fatalf("pushed %d states with the metadata unreadable", n)
	}
	fail.Store(false)
	e.f.refreshResolvers(e.ctx) // the same list: no change
	e.f.retry(e.ctx)
	s := conn.sent()
	if len(s) != 2 || !slices.Equal(s[1].Upstreams, []string{"203.0.113.9:53"}) {
		t.Fatalf("the pending push was not made: %+v", s)
	}
	e.f.retry(e.ctx)
	if n := len(conn.sent()); n != 2 {
		t.Errorf("pushed again once delivered: %d states", n)
	}
}

// A state that never reached the holder (the call gave up before its
// request was written, the connection still up) is not recorded as
// delivered: it stays pending and the watch sends it; the fence is not
// reported open on the older generation meanwhile.
func TestFenceUndeliveredStateStaysPending(t *testing.T) {
	e := newFenceEnv(t, nil)
	e.addShed("box", config.NetworkProfileIsolated, fenceT0)
	if _, err := e.startShed("box"); err != nil {
		t.Fatal(err)
	}
	rec, _ := readFenceRecord(e.recordPath("box", fenceT0))
	conn := e.helpers.conn(rec.Holder.PID)
	conn.mu.Lock()
	conn.hangState = true // the call gives up on its context, unsent
	conn.mu.Unlock()
	e.mu.Lock()
	e.scutil = "DNS configuration\n\nresolver #1\n  nameserver[0] : 203.0.113.9\n"
	e.mu.Unlock()
	e.f.refreshResolvers(e.ctx)
	e.f.mu.Lock()
	en := e.f.entries[fenceKey("box", fenceT0)]
	pending := en.pushPending
	e.f.mu.Unlock()
	if !pending {
		t.Fatal("an undelivered state was recorded as delivered")
	}
	sh := &config.Shed{Name: "box", CreatedAt: fenceT0, NetworkProfile: config.NetworkProfileIsolated, Status: config.StatusRunning}
	if st, _, ok := e.f.fenceShedState(sh); ok && st == config.FenceStateOpen {
		t.Error("reported open on a generation the server has moved past")
	}
	conn.mu.Lock()
	conn.hangState = false
	conn.mu.Unlock()
	e.f.retry(e.ctx)
	s := conn.sent()
	if len(s) != 2 || !slices.Equal(s[1].Upstreams, []string{"203.0.113.9:53"}) {
		t.Fatalf("the pending state was not sent: %+v", s)
	}
	if st, _, ok := e.f.fenceShedState(sh); !ok || st != config.FenceStateOpen {
		t.Errorf("after delivery: %q %v", st, ok)
	}
}

// A record a rescan reads again (once unreadable, or listed while the
// records directory was not) stays blocked until the rescan holds it under
// its shed's lock: a start in between is refused, never launched over the
// helper the record names.
func TestFenceRescanKeepsTheRecordBlockedUntilHeld(t *testing.T) {
	root := t.TempDir()
	procs := newFakeProcs()
	helpers := newFakeHelpers(procs)
	e1 := newFenceEnvAt(t, root, nil, procs, helpers)
	e1.addShed("box", config.NetworkProfileIsolated, fenceT0)
	vfkit, err := e1.startShed("box")
	if err != nil {
		t.Fatal(err)
	}
	path := e1.recordPath("box", fenceT0)
	good, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	e1.die()
	if err := os.WriteFile(path, []byte("{not json"), 0o600); err != nil {
		t.Fatal(err)
	}
	e2 := newFenceEnvAt(t, root, nil, procs, helpers)
	e2.addShed("box", config.NetworkProfileIsolated, fenceT0)
	e2.setRunning("box", vfkit)
	e2.f.start(e2.ctx)
	if err := os.WriteFile(path, good, 0o600); err != nil {
		t.Fatal(err)
	}
	// Between the rescan's listing and its lock: what a start sees.
	prev := e2.f.tryLock
	var between error
	e2.f.tryLock = func(name string) (func(), bool) {
		between = e2.f.checkNoRecord("box", fenceT0, "start")
		return prev(name)
	}
	e2.f.retry(e2.ctx)
	e2.f.tryLock = prev
	if !errors.Is(between, config.ErrNetworkEnforcementUnavailableSentinel) {
		t.Errorf("a start between the rescan's read and its hold: %v", between)
	}
	waitFor(t, "the adoption", func() bool { return e2.entryState("box", fenceT0) == fenceLive })
	e2.f.mu.Lock()
	left := len(e2.f.unreadable)
	e2.f.mu.Unlock()
	if left != 0 {
		t.Errorf("%d records still blocked once held", left)
	}
}

// A record that cannot be read leaves the incarnation's vfkit the fence's
// (a stop refuses rather than signal a pid checked by its name).
func TestFenceHoldsAnUnreadableRecord(t *testing.T) {
	e := newFenceEnv(t, nil)
	if e.f.holds("box", fenceT0) {
		t.Fatal("holds with no record")
	}
	if err := os.MkdirAll(e.f.cfg.RecordsDir, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(e.recordPath("box", fenceT0), []byte("not a record"), 0o600); err != nil {
		t.Fatal(err)
	}
	e.f.scan(e.ctx, true)
	if !e.f.holds("box", fenceT0) {
		t.Fatal("an unreadable record is not held")
	}
}

// vfkit spawned, its record write failed: the rollback's teardown still
// stops that vfkit by its identity and verifies it gone before it
// releases the launch.
func TestFenceVfkitRecordWriteFailure(t *testing.T) {
	if os.Geteuid() == 0 {
		t.Skip("root writes into a read-only directory")
	}
	e := newFenceEnv(t, nil)
	sh := e.addShed("box", config.NetworkProfileIsolated, fenceT0)
	unlock := e.locks.Acquire("box")
	defer unlock()
	if err := e.f.launch(e.ctx, sh); err != nil {
		t.Fatal(err)
	}
	nic := e.f.nicArg("box", fenceT0, sh.GuestMAC)
	vfkit := e.procs.spawn("vfkit", "--device", nic)
	if err := os.Chmod(e.f.cfg.RecordsDir, 0o500); err != nil {
		t.Fatal(err)
	}
	err := e.f.spawned(e.ctx, "box", fenceT0, vfkit, nic)
	if cerr := os.Chmod(e.f.cfg.RecordsDir, 0o700); cerr != nil {
		t.Fatal(cerr)
	}
	if !errors.Is(err, config.ErrNetworkEnforcementUnavailableSentinel) {
		t.Fatalf("spawned with the record unwritable: %v", err)
	}
	if err := e.f.teardown(e.ctx, "box", fenceT0, false); err != nil {
		t.Fatalf("teardown: %v", err)
	}
	if e.procs.alive(vfkit) || len(e.signalsTo(vfkit)) == 0 {
		t.Errorf("vfkit outlived the rollback (signals %v)", e.signalsTo(vfkit))
	}
}

// A state the holder refuses (bad_request, a stale generation again) is
// not stored: the holder keeps forwarding on its previous state, so the
// shed is P2's error, never closed, and the watch pushes again until a
// state is stored.
func TestFenceRefusedStateIsUnverified(t *testing.T) {
	for _, code := range []string{control.CodeBadRequest, control.CodeStaleGeneration} {
		t.Run(code, func(t *testing.T) {
			e := newFenceEnv(t, nil)
			e.addShed("box", config.NetworkProfileGated, fenceT0)
			if _, err := e.startShed("box"); err != nil {
				t.Fatal(err)
			}
			rec, _ := readFenceRecord(e.recordPath("box", fenceT0))
			conn := e.helpers.conn(rec.Holder.PID)
			conn.mu.Lock()
			conn.setStateErr = &control.Error{Code: code, Message: "refused"}
			conn.mu.Unlock()
			e.f.pushTo(e.ctx, e.f.entries[fenceKey("box", fenceT0)])
			sh := e.sheds["box"].Shed
			sh.Status = config.StatusRunning
			if st, _, ok := e.f.fenceShedState(sh); ok && (st == config.FenceStateClosed || st == config.FenceStateOpen) {
				t.Errorf("fence after a refused state: %q", st)
			}
			if !e.f.unverified("box", fenceT0, true) {
				t.Error("a refused state is not P2's error")
			}
			conn.mu.Lock()
			conn.setStateErr = nil
			conn.mu.Unlock()
			e.f.retry(e.ctx)
			if e.f.unverified("box", fenceT0, true) {
				t.Error("still P2's error once a state is stored")
			}
			if st, _, ok := e.f.fenceShedState(sh); !ok || st != config.FenceStateOpen {
				t.Errorf("fence once stored: %q %v", st, ok)
			}
		})
	}
}

// An adoption whose push of the current state is not delivered leaves the
// shed P2's error (the holder still forwards on an earlier server's
// state) until the watch delivers it.
func TestFenceAdoptionUndeliveredStateIsUnverified(t *testing.T) {
	root := t.TempDir()
	procs := newFakeProcs()
	helpers := newFakeHelpers(procs)
	e1 := newFenceEnvAt(t, root, nil, procs, helpers)
	e1.addShed("box", config.NetworkProfileIsolated, fenceT0)
	vfkit, err := e1.startShed("box")
	if err != nil {
		t.Fatal(err)
	}
	e1.die()
	var conn *fakeConn
	helpers.setAdopt(func(_ context.Context, id helper.Identity) (fenceConn, error) {
		c, err := helpers.adoptLive(id)
		if err != nil {
			return nil, err
		}
		conn = c.(*fakeConn)
		conn.hangState = true // the push gives up on its context, unsent
		return c, nil
	})
	e2 := newFenceEnvAt(t, root, nil, procs, helpers)
	e2.addShed("box", config.NetworkProfileIsolated, fenceT0)
	e2.setRunning("box", vfkit)
	e2.f.start(e2.ctx)
	waitFor(t, "the adoption", func() bool { return e2.entryState("box", fenceT0) == fenceLive })
	if !e2.f.unverified("box", fenceT0, true) {
		t.Fatal("an adoption whose state was not delivered is not P2's error")
	}
	conn.mu.Lock()
	conn.hangState = false
	conn.mu.Unlock()
	// The adoption goes live before it lets go of the shed's lock, and
	// the retry skips a shed whose lock is busy: wait for the lock.
	e2.locks.Acquire("box")()
	e2.f.retry(e2.ctx)
	if e2.f.unverified("box", fenceT0, true) {
		t.Error("still P2's error once the state is delivered")
	}
}

// The watch never reads a live, applied helper's status: a helper that
// is stalled (frozen with its VM on a loaded host, or a simulated sleep)
// would time the read out, drop its connection, and the re-adoption that
// follows would stop its shed (live finding at the PR-review fixes). The
// shed stays live and its connection up across watch passes.
func TestFenceWatchLeavesAStalledLiveHelperAlone(t *testing.T) {
	e := newFenceEnv(t, nil)
	e.addShed("box", config.NetworkProfileGated, fenceT0)
	if _, err := e.startShed("box"); err != nil {
		t.Fatal(err)
	}
	rec, _ := readFenceRecord(e.recordPath("box", fenceT0))
	conn := e.helpers.conn(rec.Holder.PID)
	conn.mu.Lock()
	conn.hangStatus = true
	conn.mu.Unlock()
	before := conn.statusCalls.Load()
	sh := e.sheds["box"].Shed
	sh.Status = config.StatusRunning
	for i := 0; i < 3; i++ {
		e.f.retry(e.ctx)
	}
	if n := conn.statusCalls.Load() - before; n != 0 {
		t.Errorf("the watch read a live helper's status %d times", n)
	}
	if connDead(conn) || e.entryState("box", fenceT0) != fenceLive {
		t.Error("a stalled live helper lost its connection or its entry")
	}
	if st, _, ok := e.f.fenceShedState(sh); !ok || st != config.FenceStateOpen {
		t.Errorf("fence of a stalled live helper: %q %v", st, ok)
	}
	if len(e.stopped) != 0 {
		t.Errorf("the shed was stopped: %v", e.stopped)
	}
}

// A replacement child that does not forward (its policy replay failed) is
// reported from its own status, not from the old child's answer.
func TestFenceReplacementThatDoesNotForwardIsReported(t *testing.T) {
	root := t.TempDir()
	procs := newFakeProcs()
	helpers := newFakeHelpers(procs)
	e1 := newFenceEnvAt(t, root, nil, procs, helpers)
	e1.addShed("box", config.NetworkProfileGated, fenceT0)
	vfkit, err := e1.startShed("box")
	if err != nil {
		t.Fatal(err)
	}
	e1.die()
	helpers.setAdopt(func(_ context.Context, id helper.Identity) (fenceConn, error) {
		c, err := helpers.adoptLive(id)
		if err != nil {
			return nil, err
		}
		conn := c.(*fakeConn)
		conn.build = "older-build"
		var once sync.Once
		conn.onReplace = func() { once.Do(func() { conn.inactive = true }) }
		return c, nil
	})
	e2 := newFenceEnvAt(t, root, nil, procs, helpers)
	e2.addShed("box", config.NetworkProfileGated, fenceT0)
	e2.setRunning("box", vfkit)
	e2.f.start(e2.ctx)
	waitFor(t, "the adoption", func() bool { return e2.entryState("box", fenceT0) == fenceLive })
	sh := e2.sheds["box"].Shed
	sh.Status = config.StatusRunning
	if st, _, ok := e2.f.fenceShedState(sh); ok && st == config.FenceStateOpen {
		t.Error("open on the old child's answer after a replacement that does not forward")
	}
	if st, _, ok := e2.f.gateShedState(sh); ok && st == config.GateStateLoaded {
		t.Error("loaded on the old child's answer after a replacement that does not forward")
	}
}

// Plan 048a F8 (the policy's clean break to version 2): a server of this
// build adopts a holder an older server launched. The holder's stack child
// is replaced, and the new child refuses the holder's stored version 1
// policy, so it runs closed (it never reads the NIC); the holder, of the
// older build, refuses this server's version 2 state. The gated shed stays
// running, closed and unverified (P2's error), never open or loaded, and
// the watch's pushes are refused alike; a stop and start (a holder of this
// build) brings it back. An isolated shed's state carries no policy: its
// adoption is unaffected.
func TestFenceAdoptionAcrossThePolicyVersionIsClosed(t *testing.T) {
	root := t.TempDir()
	procs := newFakeProcs()
	helpers := newFakeHelpers(procs)
	e1 := newFenceEnvAt(t, root, nil, procs, helpers)
	e1.addShed("box", config.NetworkProfileGated, fenceT0)
	e1.addShed("iso", config.NetworkProfileIsolated, fenceT0)
	vfkit, err := e1.startShed("box")
	if err != nil {
		t.Fatal(err)
	}
	isoVfkit, err := e1.startShed("iso")
	if err != nil {
		t.Fatal(err)
	}
	rec, _ := readFenceRecord(e1.recordPath("box", fenceT0))
	e1.die()
	const childRefusal = "stack child applied generation 1 closed: shed state: policy: version 1, this gate reads 2"
	var conn, isoConn *fakeConn
	helpers.setAdopt(func(_ context.Context, id helper.Identity) (fenceConn, error) {
		c, err := helpers.adoptLive(id)
		if err != nil {
			return nil, err
		}
		fc := c.(*fakeConn)
		fc.build = "older-build"
		// The older holder's parser: a state with a policy of this
		// build's version is refused, one with none is not.
		fc.refuse = func(st helper.ShedState) error {
			if len(st.Policy) > 0 {
				return &control.Error{Code: control.CodeBadRequest, Message: "shed state: policy: version 2, this gate reads 1"}
			}
			return nil
		}
		if id.PID == rec.Holder.PID {
			conn = fc
			fc.onReplace = func() { fc.inactive, fc.childErr = true, childRefusal }
		} else {
			isoConn = fc
		}
		return c, nil
	})
	e2 := newFenceEnvAt(t, root, nil, procs, helpers)
	e2.addShed("box", config.NetworkProfileGated, fenceT0)
	e2.addShed("iso", config.NetworkProfileIsolated, fenceT0)
	e2.setRunning("box", vfkit)
	e2.setRunning("iso", isoVfkit)
	e2.f.start(e2.ctx)
	waitFor(t, "the adoptions", func() bool {
		return e2.entryState("box", fenceT0) == fenceLive && e2.entryState("iso", fenceT0) == fenceLive
	})
	sh := e2.sheds["box"].Shed
	check := func(when string) {
		t.Helper()
		if !e2.f.unverified("box", fenceT0, true) {
			t.Errorf("%s: the gated shed is not P2's error", when)
		}
		if st, _, ok := e2.f.fenceShedState(sh); ok && st == config.FenceStateOpen {
			t.Errorf("%s: fence open", when)
		}
		if st, why, ok := e2.f.gateShedState(sh); ok && st == config.GateStateLoaded {
			t.Errorf("%s: gate loaded (%s)", when, why)
		}
		conn.mu.Lock()
		stored, active := conn.stored, !conn.inactive
		conn.mu.Unlock()
		if stored != 1 || active {
			t.Errorf("%s: the holder stored generation %d, forwarding %v", when, stored, active)
		}
	}
	check("adopted")
	// `shed network show`: the gate refused, with the child's reason.
	if gs, why, ok := e2.f.gateShedState(sh); !ok || gs != config.GateStateRefused || why != childRefusal {
		t.Errorf("gate %q %q %v", gs, why, ok)
	}
	sent := conn.sent()
	if len(sent) == 0 || sent[len(sent)-1].Mode != helper.ModeGated || !strings.Contains(string(sent[len(sent)-1].Policy), `"version":2`) {
		t.Fatalf("the adoption pushed no version 2 state: %+v", sent)
	}
	if !e2.logged("the current state did not apply on adoption") {
		t.Error("the refused push was not logged")
	}
	e2.locks.Acquire("box")()
	e2.f.retry(e2.ctx)
	check("after the watch's push")
	if len(conn.sent()) <= len(sent) {
		t.Error("the watch did not push again")
	}
	e2.mu.Lock()
	stopped := slices.Clone(e2.stopped)
	e2.mu.Unlock()
	if len(stopped) != 0 {
		t.Errorf("stopped: %v", stopped)
	}
	// The isolated shed: no policy, adopted and verified.
	isoSh := e2.sheds["iso"].Shed
	isoConn.mu.Lock()
	isoReplaced := len(isoConn.replaced)
	isoConn.mu.Unlock()
	if e2.f.unverified("iso", fenceT0, true) || isoReplaced != 1 {
		t.Errorf("isolated shed unverified or not replaced (%d)", isoReplaced)
	}
	if st, _, ok := e2.f.fenceShedState(isoSh); !ok || st != config.FenceStateOpen {
		t.Errorf("isolated fence %q %v", st, ok)
	}
	// A stop and start: a holder of this build takes version 2.
	unlock := e2.locks.Acquire("box")
	err = e2.f.teardown(e2.ctx, "box", fenceT0, true)
	unlock()
	if err != nil {
		t.Fatal(err)
	}
	e2.setRunning("box", 0)
	if _, err := e2.startShed("box"); err != nil {
		t.Fatal(err)
	}
	sh = e2.sheds["box"].Shed
	if e2.f.unverified("box", fenceT0, true) {
		t.Error("unverified after a stop and start")
	}
	if st, _, ok := e2.f.gateShedState(sh); !ok || st != config.GateStateLoaded {
		t.Errorf("gate after a stop and start: %q %v", st, ok)
	}
}

// Plan 045 G16 (C2 final F3, round 3 item 5): an adoption whose stack
// child is of another build replaces it before giving it anything. While a
// child of another build may still forward (a bad path, a stopping holder,
// the old child not verified gone, or the new child of another build
// still), the child is given no state, the entry never goes live, and the
// shed is stopped as a helper that cannot be verified is.
func TestFenceRefusedReplacementStopsTheShed(t *testing.T) {
	for _, tt := range []struct {
		name      string
		code      string
		wrongKind bool
	}{
		{"bad path, before the retirement", control.CodeBadRequest, false},
		{"stopping holder", helper.CodeStopping, false},
		{"old child not verified gone", control.CodeInternal, false},
		{"replaced by another build still", "", true},
	} {
		t.Run(tt.name, func(t *testing.T) {
			root := t.TempDir()
			procs := newFakeProcs()
			helpers := newFakeHelpers(procs)
			e1 := newFenceEnvAt(t, root, nil, procs, helpers)
			e1.addShed("box", config.NetworkProfileGated, fenceT0)
			vfkit, err := e1.startShed("box")
			if err != nil {
				t.Fatal(err)
			}
			rec, _ := readFenceRecord(e1.recordPath("box", fenceT0))
			e1.die()
			var conn *fakeConn
			var sentBefore int
			helpers.setAdopt(func(_ context.Context, id helper.Identity) (fenceConn, error) {
				c, err := helpers.adoptLive(id)
				if err != nil {
					return nil, err
				}
				conn = c.(*fakeConn)
				conn.build = "older-build"
				sentBefore = len(conn.sent())
				if tt.wrongKind {
					conn.onReplace = func() { conn.build = "older-build" }
				} else {
					conn.replaceErr = &control.Error{Code: tt.code, Message: "refused"}
				}
				return c, nil
			})
			e2 := newFenceEnvAt(t, root, nil, procs, helpers)
			e2.addShed("box", config.NetworkProfileGated, fenceT0)
			e2.setRunning("box", vfkit)
			e2.f.start(e2.ctx)
			waitFor(t, "the stop", func() bool { return e2.entryState("box", fenceT0) == -1 })
			if procs.alive(vfkit) || procs.alive(rec.Holder.PID) || exists(e2.recordPath("box", fenceT0)) {
				t.Error("vfkit, the holder or the record outlived the stop")
			}
			e2.mu.Lock()
			stopped := slices.Clone(e2.stopped)
			e2.mu.Unlock()
			if len(stopped) != 1 {
				t.Errorf("the shed was not recorded stopped: %v", stopped)
			}
			if got := conn.sent(); len(got) != sentBefore {
				t.Errorf("a child of another build was given %d states", len(got)-sentBefore)
			}
			conn.mu.Lock()
			replaced := len(conn.replaced)
			conn.mu.Unlock()
			if replaced != 1 {
				t.Errorf("replacements %d", replaced)
			}
		})
	}
}

// Plan 045 round 3 item 5 (plan 044 V6), round 4 item 6, round 5 items 6
// and 7: a replacement that retired the old child but whose new one did
// not start (child_failed) leaves no child of another build. The current
// state is stored for the child the holder's restart brings up, and the
// adoption waits for it, launchTimeout at most: when a child of this build
// applies the state the shed keeps running and forwards. It is stopped, as
// on the other failed outcomes, when none does (with the holder's reason),
// when the holder refuses the state (bad_request: never stored), and when
// the child that applies it is of another build (the executable at the
// child path changed; its build logged).
func TestFenceRetiredReplacement(t *testing.T) {
	for _, tt := range []struct {
		name    string
		refuse  bool   // the holder refuses every state (bad_request)
		restart string // the build of the child the holder's restart brings up ("": none)
		stopLog string // logged when the shed is stopped ("": it keeps running)
	}{
		{"the restart applies", false, "this-build", ""},
		{"no child of this build starts", false, "", "exec format error"},
		{"the holder refuses the state", true, "", "did not take the current state"},
		{"a child of another build applies it", false, "another-build", `build "another-build"`},
	} {
		t.Run(tt.name, func(t *testing.T) {
			root := t.TempDir()
			procs := newFakeProcs()
			helpers := newFakeHelpers(procs)
			e1 := newFenceEnvAt(t, root, nil, procs, helpers)
			e1.addShed("box", config.NetworkProfileGated, fenceT0)
			vfkit, err := e1.startShed("box")
			if err != nil {
				t.Fatal(err)
			}
			rec, _ := readFenceRecord(e1.recordPath("box", fenceT0))
			e1.die()
			var conn *fakeConn
			var sentBefore int
			helpers.setAdopt(func(_ context.Context, id helper.Identity) (fenceConn, error) {
				c, err := helpers.adoptLive(id)
				if err != nil {
					return nil, err
				}
				conn = c.(*fakeConn)
				conn.build = "older-build"
				sentBefore = len(conn.sent())
				conn.replaceErr = &control.Error{Code: helper.CodeChildFailed, Message: "a stack child did not start"}
				conn.replaceRetires = true
				// No child runs until the holder's restart: a state is
				// stored, not applied (or refused). Under the connection's
				// lock.
				conn.onReplace = func() {
					conn.setStateErr = &control.Error{Code: helper.CodeNoChild, Message: "no child"}
					if tt.refuse {
						conn.setStateErr = &control.Error{Code: control.CodeBadRequest, Message: "unknown field"}
					}
					conn.childErr = "the stack child exited: exec format error"
					if tt.restart == "" {
						return
					}
					storedAt := conn.stored
					go func() {
						// The holder's restart, while the adoption waits: a
						// child applies the stored state.
						for {
							time.Sleep(20 * time.Millisecond)
							conn.mu.Lock()
							if conn.stored > storedAt {
								conn.setStateErr, conn.childErr = nil, ""
								conn.build = tt.restart
								conn.child = procs.spawn("shed-server", "vz-net", "stack")
								conn.applied = conn.stored
								conn.mu.Unlock()
								return
							}
							conn.mu.Unlock()
						}
					}()
				}
				return c, nil
			})
			e2 := newFenceEnvAt(t, root, nil, procs, helpers)
			e2.addShed("box", config.NetworkProfileGated, fenceT0)
			e2.setRunning("box", vfkit)
			e2.f.start(e2.ctx)
			if tt.stopLog != "" {
				waitFor(t, "the stop", func() bool { return e2.entryState("box", fenceT0) == -1 })
				if procs.alive(vfkit) || procs.alive(rec.Holder.PID) || exists(e2.recordPath("box", fenceT0)) {
					t.Error("vfkit, the holder or the record outlived the stop")
				}
				e2.mu.Lock()
				stopped := slices.Clone(e2.stopped)
				e2.mu.Unlock()
				if len(stopped) != 1 {
					t.Errorf("the shed was not recorded stopped: %v", stopped)
				}
				if !e2.logged(tt.stopLog) || !e2.logged(": the shed is stopped") {
					t.Errorf("the stop or its reason (%q) was not logged", tt.stopLog)
				}
				return
			}
			waitFor(t, "the adoption", func() bool { return e2.entryState("box", fenceT0) == fenceLive })
			if !procs.alive(vfkit) {
				t.Fatal("the VM was stopped although a child of this build applied the state")
			}
			e2.mu.Lock()
			stopped := slices.Clone(e2.stopped)
			e2.mu.Unlock()
			if len(stopped) != 0 {
				t.Fatalf("the shed was recorded stopped: %v", stopped)
			}
			if got := conn.sent(); len(got) != sentBefore+1 {
				t.Fatalf("states stored after the retirement: %d, want 1", len(got)-sentBefore)
			}
			sh := e2.sheds["box"].Shed
			sh.Status = config.StatusRunning
			if st, _, ok := e2.f.fenceShedState(sh); !ok || st != config.FenceStateOpen {
				t.Errorf("fence after the restarted child applied the state: %q %v", st, ok)
			}
		})
	}
}

// Plan 045 round 5 item 5: a server stop during the wait for a retired
// replacement's restart (or during any adoption) stops nothing of the
// shed: no signal reaches its VM or helper, and its record is kept for the
// next server to adopt.
func TestFenceRetiredWaitAtTheServerStop(t *testing.T) {
	root := t.TempDir()
	procs := newFakeProcs()
	helpers := newFakeHelpers(procs)
	e1 := newFenceEnvAt(t, root, nil, procs, helpers)
	e1.addShed("box", config.NetworkProfileGated, fenceT0)
	vfkit, err := e1.startShed("box")
	if err != nil {
		t.Fatal(err)
	}
	rec, _ := readFenceRecord(e1.recordPath("box", fenceT0))
	e1.die()
	replaced := make(chan struct{})
	helpers.setAdopt(func(_ context.Context, id helper.Identity) (fenceConn, error) {
		c, err := helpers.adoptLive(id)
		if err != nil {
			return nil, err
		}
		conn := c.(*fakeConn)
		conn.build = "older-build"
		conn.replaceErr = &control.Error{Code: helper.CodeChildFailed, Message: "a stack child did not start"}
		conn.replaceRetires = true
		conn.onReplace = func() {
			conn.setStateErr = &control.Error{Code: helper.CodeNoChild, Message: "no child"}
			close(replaced)
		}
		return c, nil
	})
	e2 := newFenceEnvAt(t, root, nil, procs, helpers)
	e2.f.launchTimeout = 5 * time.Second // the wait the stop interrupts
	e2.addShed("box", config.NetworkProfileGated, fenceT0)
	e2.setRunning("box", vfkit)
	e2.f.start(e2.ctx)
	<-replaced
	time.Sleep(100 * time.Millisecond) // in the wait now
	e2.cancel()                        // the server stops
	waitFor(t, "the adoption to end", func() bool {
		return e2.logged("left to the next server") || e2.logged(": the shed is stopped")
	})
	time.Sleep(100 * time.Millisecond)
	if sig := e2.signalsTo(vfkit); len(sig) != 0 || !procs.alive(vfkit) {
		t.Fatalf("the server's stop signalled the VM: %v (alive %v)", sig, procs.alive(vfkit))
	}
	if !procs.alive(rec.Holder.PID) || !exists(e2.recordPath("box", fenceT0)) {
		t.Fatal("the helper or its record did not outlive the server's stop")
	}
	if e2.logged(": the shed is stopped") {
		e2.mu.Lock()
		t.Fatalf("a stop was logged: %q", e2.logs)
	}
}

// Plan 045 round 3 item 5: a connection that ends before the replacement
// is asked for changed nothing at the holder: the entry is adopted again
// (here the holder answers, and its child is replaced then), never torn
// down for it.
func TestFenceReplacementNotAskedIsAdoptedAgain(t *testing.T) {
	root := t.TempDir()
	procs := newFakeProcs()
	helpers := newFakeHelpers(procs)
	e1 := newFenceEnvAt(t, root, nil, procs, helpers)
	e1.addShed("box", config.NetworkProfileGated, fenceT0)
	vfkit, err := e1.startShed("box")
	if err != nil {
		t.Fatal(err)
	}
	e1.die()
	var mu sync.Mutex
	var conns []*fakeConn
	helpers.setAdopt(func(_ context.Context, id helper.Identity) (fenceConn, error) {
		c, err := helpers.adoptLive(id)
		if err != nil {
			return nil, err
		}
		conn := c.(*fakeConn)
		conn.build = "older-build"
		mu.Lock()
		conn.deadAfterStatus = len(conns) == 0
		conns = append(conns, conn)
		mu.Unlock()
		return c, nil
	})
	e2 := newFenceEnvAt(t, root, nil, procs, helpers)
	e2.addShed("box", config.NetworkProfileGated, fenceT0)
	e2.setRunning("box", vfkit)
	e2.f.start(e2.ctx)
	waitFor(t, "the second adoption", func() bool {
		mu.Lock()
		defer mu.Unlock()
		if len(conns) < 2 {
			return false
		}
		conns[1].mu.Lock()
		defer conns[1].mu.Unlock()
		return len(conns[1].replaced) == 1 && len(conns[1].states) > 0
	})
	waitFor(t, "the entry live", func() bool { return e2.entryState("box", fenceT0) == fenceLive })
	if !procs.alive(vfkit) {
		t.Fatal("the VM was stopped")
	}
	e2.mu.Lock()
	stopped := slices.Clone(e2.stopped)
	e2.mu.Unlock()
	if len(stopped) != 0 {
		t.Fatalf("the shed was recorded stopped: %v", stopped)
	}
	mu.Lock()
	first := conns[0]
	mu.Unlock()
	first.mu.Lock()
	defer first.mu.Unlock()
	if len(first.replaced) != 0 || len(first.states) != 0 {
		t.Errorf("the ended connection was asked %d replacement(s) and given %d state(s)", len(first.replaced), len(first.states))
	}
}

// A stored state a child later applied closed keeps the holder's reason
// (its status's child_error) through the watch's read: refused with the
// cause, not down with "has not applied".
func TestFenceStoredStateAppliedClosedKeepsItsCause(t *testing.T) {
	e := newFenceEnv(t, nil)
	e.addShed("box", config.NetworkProfileGated, fenceT0)
	if _, err := e.startShed("box"); err != nil {
		t.Fatal(err)
	}
	rec, _ := readFenceRecord(e.recordPath("box", fenceT0))
	conn := e.helpers.conn(rec.Holder.PID)
	conn.mu.Lock()
	conn.setStateErr = &control.Error{Code: helper.CodeNoChild, Message: "no child"}
	conn.mu.Unlock()
	e.f.pushTo(e.ctx, e.f.entries[fenceKey("box", fenceT0)])
	const why = "stack child 7 applied generation 3 closed: open the audit file: permission denied"
	conn.mu.Lock()
	conn.setStateErr, conn.applied, conn.inactive, conn.childErr = nil, conn.stored, true, why
	conn.mu.Unlock()
	sh := e.sheds["box"].Shed
	sh.Status = config.StatusRunning
	for pass := range 2 {
		e.f.retry(e.ctx)
		if st, reason, ok := e.f.gateShedState(sh); !ok || st != config.GateStateRefused || reason != why {
			t.Errorf("pass %d: gate %q %q %v, want refused with the holder's reason", pass, st, reason, ok)
		}
		if st, _, ok := e.f.fenceShedState(sh); !ok || st != config.FenceStateClosed {
			t.Errorf("pass %d: fence %q %v", pass, st, ok)
		}
	}
}

// Round 5 item 5 (general): an adoption whose own call to the helper is cut
// off by the server's stop (the helper not verified) stops nothing either:
// the server's stop is no evidence against the helper.
func TestFenceAdoptionCutOffByTheServerStop(t *testing.T) {
	root := t.TempDir()
	procs := newFakeProcs()
	helpers := newFakeHelpers(procs)
	e1 := newFenceEnvAt(t, root, nil, procs, helpers)
	e1.addShed("box", config.NetworkProfileGated, fenceT0)
	vfkit, err := e1.startShed("box")
	if err != nil {
		t.Fatal(err)
	}
	rec, _ := readFenceRecord(e1.recordPath("box", fenceT0))
	e1.die()
	e2 := newFenceEnvAt(t, root, nil, procs, helpers)
	helpers.setAdopt(func(ctx context.Context, _ helper.Identity) (fenceConn, error) {
		e2.cancel() // the server stops during the adoption's call
		<-ctx.Done()
		return nil, ctx.Err()
	})
	e2.addShed("box", config.NetworkProfileGated, fenceT0)
	e2.setRunning("box", vfkit)
	e2.f.start(e2.ctx)
	waitFor(t, "the adoption to end", func() bool {
		return e2.logged("left to the next server") || e2.logged(": the shed is stopped") || e2.logged("both are stopped")
	})
	time.Sleep(100 * time.Millisecond)
	if sig := e2.signalsTo(vfkit); len(sig) != 0 || !procs.alive(vfkit) {
		t.Fatalf("the server's stop signalled the VM: %v (alive %v)", sig, procs.alive(vfkit))
	}
	if !procs.alive(rec.Holder.PID) || !exists(e2.recordPath("box", fenceT0)) {
		t.Fatal("the helper or its record did not outlive the server's stop")
	}
}

// TestFenceStartReportsAdoptionEnd (plan 048 S-2): start's channel is
// closed once every adoption it began has ended, so the gate credentials'
// refresh timer scans first after them: at once with no record; with one,
// not while its adoption waits for the shed's lock, and by then the helper
// is adopted.
func TestFenceStartReportsAdoptionEnd(t *testing.T) {
	waitClosed := func(t *testing.T, ch <-chan struct{}) {
		t.Helper()
		select {
		case <-ch:
		case <-time.After(2 * time.Second):
			t.Fatal("start's channel was not closed")
		}
	}
	t.Run("no record", func(t *testing.T) {
		e := newFenceEnv(t, nil)
		waitClosed(t, e.f.start(e.ctx))
	})
	t.Run("one adoption", func(t *testing.T) {
		root := t.TempDir()
		procs := newFakeProcs()
		helpers := newFakeHelpers(procs)
		e1 := newFenceEnvAt(t, root, nil, procs, helpers)
		e1.addShed("box", config.NetworkProfileIsolated, fenceT0)
		vfkit, err := e1.startShed("box")
		if err != nil {
			t.Fatal(err)
		}
		e1.die()
		e := newFenceEnvAt(t, root, nil, procs, helpers)
		e.addShed("box", config.NetworkProfileIsolated, fenceT0)
		e.setRunning("box", vfkit)
		unlock := e.locks.Acquire("box")
		ch := e.f.start(e.ctx)
		time.Sleep(50 * time.Millisecond)
		select {
		case <-ch:
			unlock()
			t.Fatal("start's channel was closed while an adoption waited")
		default:
		}
		unlock()
		waitClosed(t, ch)
		if got := e.entryState("box", fenceT0); got != fenceLive {
			t.Fatalf("the entry is %v when start's channel closed", got)
		}
	})
}
