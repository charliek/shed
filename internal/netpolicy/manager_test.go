package netpolicy

import (
	"context"
	"errors"
	"fmt"
	"os/exec"
	"regexp"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/charliek/shed/internal/config"
)

// fakeExit is what the fake returns for an nft that ran and failed (a missing
// table on `list`).
type fakeExit struct{}

func (fakeExit) Error() string { return "exit status 1" }
func (fakeExit) ExitCode() int { return 1 }

type fakeCall struct {
	args  []string
	stdin string
}

// fakeRunner records every call. It keeps the "kernel" state of this
// server's tables: applying a full script installs them, the teardown script
// removes them, a stateless list answers with the table's part of the last
// script, and a JSON list of addr4 answers with its TAPs.
type fakeRunner struct {
	mu        sync.Mutex
	calls     []fakeCall
	missing   bool  // nft is not installed
	applyErr  error // returned by -f
	installed bool
	script    string            // the last script installed
	tamper    map[string]string // family -> listing that replaces the real one
	kernelSet []string          // addr4 TAPs when no script was installed
	listErr   error             // returned by every list
	delay     time.Duration     // every call waits this long (or until ctx ends)
	// applyDelay: every apply (-f) waits this long (or until ctx ends).
	applyDelay time.Duration
	// listFailsAfterApply: every listing fails once something was applied.
	listFailsAfterApply bool
	applied             int
	// absent: families whose table is gone (the other stays); cleared by
	// an apply.
	absent map[string]bool
	// listFailure: every listing fails with this diagnostic (an nft that
	// ran and exited non-zero for another reason than absence).
	listFailure string
}

func (f *fakeRunner) Available() bool { return !f.missing }

// tableText is family's table in script (from its "table <family>" line to
// the next blank line or the end).
func tableText(script, family string) string {
	i := strings.Index(script, "\ntable "+family+" ")
	if i < 0 {
		return ""
	}
	rest := script[i+1:]
	if j := strings.Index(rest, "\n\n"); j >= 0 {
		rest = rest[:j+1]
	}
	return rest
}

var addr4Elem = regexp.MustCompile(`"([A-Za-z0-9_.-]+)" \. [0-9a-f:]+ \. [0-9.]+`)

func (f *fakeRunner) Run(ctx context.Context, stdin string, args ...string) ([]byte, error) {
	f.mu.Lock()
	f.calls = append(f.calls, fakeCall{args: args, stdin: stdin})
	delay := f.delay
	if len(args) > 0 && args[0] == "-f" && f.applyDelay > 0 {
		delay = f.applyDelay
	}
	f.mu.Unlock()
	if delay > 0 {
		select {
		case <-time.After(delay):
		case <-ctx.Done():
			return nil, fakeExit{}
		}
	}
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.missing {
		return nil, exec.ErrNotFound
	}
	if len(args) > 1 && args[1] == "list" {
		if f.listErr != nil {
			return nil, f.listErr
		}
		if f.listFailsAfterApply && f.applied > 0 {
			return nil, errors.New("cannot run")
		}
		if f.listFailure != "" {
			return []byte(f.listFailure), fakeExit{}
		}
		if args[0] == "-j" {
			if f.absent["bridge"] {
				return []byte("Error: No such file or directory"), fakeExit{}
			}
			taps := f.kernelSet
			if f.installed && f.script != "" {
				taps = nil
				for _, m := range addr4Elem.FindAllStringSubmatch(tableText(f.script, "bridge"), -1) {
					taps = append(taps, m[1])
				}
			}
			if !f.installed && len(f.kernelSet) == 0 {
				return []byte("Error: No such file or directory"), fakeExit{}
			}
			var elems []string
			for _, t := range taps {
				elems = append(elems, fmt.Sprintf(`{"concat":[%q,"02:fc:00:00:00:02","172.30.0.9"]}`, t))
			}
			return []byte(`{"nftables":[{"metainfo":{"version":"1.0.9"}},{"set":{"family":"bridge","name":"addr4","elem":[` + strings.Join(elems, ",") + `]}}]}`), nil
		}
		family := args[3]
		if !f.installed || f.absent[family] {
			return []byte("Error: No such file or directory"), fakeExit{}
		}
		if t, ok := f.tamper[family]; ok {
			return []byte(t), nil
		}
		if text := tableText(f.script, family); text != "" {
			return []byte(text), nil
		}
		return []byte("table " + family), nil
	}
	if f.applyErr != nil {
		return []byte("Error: boom"), f.applyErr
	}
	f.applied++
	f.installed = strings.Contains(stdin, "{")
	f.tamper = nil
	f.absent = nil
	if f.installed {
		f.script = stdin
	} else {
		f.script = ""
	}
	return nil, nil
}

func (f *fakeRunner) applies() []string {
	f.mu.Lock()
	defer f.mu.Unlock()
	var out []string
	for _, c := range f.calls {
		if len(c.args) > 0 && c.args[0] == "-f" {
			out = append(out, c.stdin)
		}
	}
	return out
}

func (f *fakeRunner) lastApply(t *testing.T) string {
	t.Helper()
	a := f.applies()
	if len(a) == 0 {
		t.Fatal("no apply")
	}
	return a[len(a)-1]
}

func (f *fakeRunner) count() int {
	f.mu.Lock()
	defer f.mu.Unlock()
	return len(f.calls)
}

func guarded(name, tap, ip string) Shed {
	return Shed{Name: name, TAP: tap, MAC: "02:fc:00:00:00:02", IP: ip, Profile: Isolated}
}

func TestManagerEveryChangeAppliesTheWholeSet(t *testing.T) {
	f := &fakeRunner{}
	m := NewManager(testConfig(), f, Open)
	ctx := context.Background()

	if m.Needed() {
		t.Fatal("needed with nothing guarded and an open default")
	}
	if err := m.Upsert(ctx, guarded("a", "shed-tap-0", "172.30.0.2")); err != nil {
		t.Fatal(err)
	}
	if err := m.Upsert(ctx, guarded("b", "shed-tap-1", "172.30.0.3")); err != nil {
		t.Fatal(err)
	}
	last := f.lastApply(t)
	// The second apply carries both sheds and replaces both tables.
	for _, want := range []string{"172.30.0.2", "172.30.0.3", "delete table bridge shed_mini3_dev", "delete table inet shed_mini3_dev"} {
		if !strings.Contains(last, want) {
			t.Errorf("second apply lacks %q", want)
		}
	}
	if !m.Needed() || !m.IsGuarded("a") {
		t.Error("state")
	}

	// Ports: 9P lands in host_allow; unchanged ports apply nothing.
	if err := m.SetP9Ports(ctx, "a", []uint16{41003, 41001}); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(f.lastApply(t), "172.30.0.2 . 41001, 172.30.0.2 . 41003") {
		t.Errorf("9P ports not in host_allow:\n%s", f.lastApply(t))
	}
	n := len(f.applies())
	if err := m.SetP9Ports(ctx, "a", []uint16{41001, 41003}); err != nil {
		t.Fatal(err)
	}
	if len(f.applies()) != n {
		t.Error("an unchanged port set re-applied")
	}
	if err := m.SetP9Ports(ctx, "a", nil); err != nil {
		t.Fatal(err)
	}
	if strings.Contains(f.lastApply(t), "41001") || strings.Contains(f.lastApply(t), "41003") {
		t.Error("closing the 9P servers should drop their ports")
	}

	// An open shed's ports change nothing at all.
	n = f.count()
	if err := m.SetP9Ports(ctx, "open-one", []uint16{1}); err != nil {
		t.Fatal(err)
	}
	if err := m.Remove(ctx, "open-one"); err != nil {
		t.Fatal(err)
	}
	if err := m.Upsert(ctx, Shed{Name: "open-one", Profile: Open}); err != nil {
		t.Fatal(err)
	}
	if f.count() != n {
		t.Errorf("open shed caused %d nft calls", f.count()-n)
	}

	// Removing the last guarded shed with an open default deletes the tables.
	if err := m.Remove(ctx, "a"); err != nil {
		t.Fatal(err)
	}
	if strings.Contains(f.lastApply(t), "172.30.0.2") {
		t.Error("removed shed still applied")
	}
	if err := m.Remove(ctx, "b"); err != nil {
		t.Fatal(err)
	}
	if got := f.lastApply(t); got != RenderTeardown("mini3-dev") {
		t.Errorf("last apply = %q, want the teardown", got)
	}
	if m.Needed() {
		t.Error("still needed")
	}
}

func TestManagerErrorsCarryTheSentinel(t *testing.T) {
	f := &fakeRunner{applyErr: errors.New("exit status 1")}
	m := NewManager(testConfig(), f, Open)
	err := m.Upsert(context.Background(), guarded("a", "shed-tap-0", "172.30.0.2"))
	if !errors.Is(err, config.ErrNetworkEnforcementUnavailableSentinel) {
		t.Fatalf("err = %v, want the enforcement sentinel", err)
	}
	// The desired state keeps the shed, so a later apply installs it.
	if !m.IsGuarded("a") {
		t.Error("failed apply dropped the shed from the desired state")
	}
	f.applyErr = nil
	if err := m.Reapply(context.Background()); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(f.lastApply(t), "172.30.0.2") {
		t.Error("reapply lacks the shed")
	}

	bad := NewManager(Config{ServerName: "x", Bridge: "br0", Gateway: "nope"}, &fakeRunner{}, Isolated)
	if err := bad.Reapply(context.Background()); !errors.Is(err, config.ErrNetworkEnforcementUnavailableSentinel) {
		t.Errorf("render error = %v, want the sentinel", err)
	}
}

func TestManagerMissingNFT(t *testing.T) {
	ctx := context.Background()

	// An open-only server with no nft makes no calls at all.
	f := &fakeRunner{missing: true}
	m := NewManager(testConfig(), f, Open)
	if err := m.Rebuild(ctx, []Shed{{Name: "o", Profile: Open}}); err != nil {
		t.Fatalf("open-only rebuild: %v", err)
	}
	if err := m.Teardown(ctx); err != nil {
		t.Fatalf("teardown: %v", err)
	}
	if f.count() != 0 {
		t.Errorf("open-only server with no nft made %d calls", f.count())
	}

	// A guarded shed needs nft: the error carries the sentinel.
	err := m.Upsert(ctx, guarded("a", "shed-tap-0", "172.30.0.2"))
	if !errors.Is(err, config.ErrNetworkEnforcementUnavailableSentinel) || !strings.Contains(err.Error(), "nft is not installed") {
		t.Errorf("err = %v", err)
	}
	// So does a non-open default with nothing guarded yet.
	m2 := NewManager(testConfig(), &fakeRunner{missing: true}, Isolated)
	if err := m2.Rebuild(ctx, nil); !errors.Is(err, config.ErrNetworkEnforcementUnavailableSentinel) {
		t.Errorf("isolated default without nft: %v", err)
	}
	if _, err := m2.Present(ctx); err == nil {
		t.Error("Present without nft should be an error")
	}
}

// EachGuarded walks the entries in name order and holds the lock while fn
// runs, so a Remove (a delete, which removes the entry before the TAP) waits
// for the walk: the TAP fn acts on cannot be deleted and reused meanwhile.
func TestManagerEachGuardedHoldsTheLock(t *testing.T) {
	ctx := context.Background()
	m := NewManager(testConfig(), &fakeRunner{}, Open)
	for _, s := range []Shed{guarded("b", "shed-tap-1", "172.30.0.3"), guarded("a", "shed-tap-0", "172.30.0.2")} {
		if err := m.Upsert(ctx, s); err != nil {
			t.Fatal(err)
		}
	}
	removed := make(chan struct{})
	var seen []string
	m.EachGuarded(func(s Shed) {
		seen = append(seen, s.Name+"="+s.TAP)
		if s.Name != "a" {
			return
		}
		go func() {
			_ = m.Remove(ctx, "a")
			close(removed)
		}()
		select {
		case <-removed:
			t.Error("Remove finished while EachGuarded was acting on the entry")
		case <-time.After(50 * time.Millisecond):
		}
	})
	<-removed
	if got := strings.Join(seen, ","); got != "a=shed-tap-0,b=shed-tap-1" {
		t.Errorf("walk = %q, want both entries in name order", got)
	}
	if m.IsGuarded("a") {
		t.Error("a is still guarded after Remove")
	}
}

func TestManagerRebuild(t *testing.T) {
	ctx := context.Background()

	// Guarded sheds (a stopped one is no different) are applied.
	f := &fakeRunner{}
	m := NewManager(testConfig(), f, Open)
	if err := m.Rebuild(ctx, []Shed{guarded("a", "shed-tap-0", "172.30.0.2"), {Name: "o", Profile: Open}}); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(f.lastApply(t), "172.30.0.2") || !f.installed {
		t.Error("rebuild did not apply")
	}
	ok, err := m.Present(ctx)
	if err != nil || !ok {
		t.Errorf("Present = %v, %v", ok, err)
	}

	// Nothing needed and stale tables present: they are deleted.
	if err := m.Rebuild(ctx, nil); err != nil {
		t.Fatal(err)
	}
	if f.lastApply(t) != RenderTeardown("mini3-dev") || f.installed {
		t.Error("stale tables not deleted")
	}

	// Nothing needed and nothing present: only reads.
	n := len(f.applies())
	if err := m.Rebuild(ctx, nil); err != nil {
		t.Fatal(err)
	}
	if len(f.applies()) != n {
		t.Error("rebuild with nothing to do applied")
	}

	// Nothing needed and the presence check fails: the stale-table
	// cleanup is pending, and the watch retries it once nft answers.
	if err := m.Rebuild(ctx, []Shed{guarded("a", "shed-tap-0", "172.30.0.2")}); err != nil {
		t.Fatal(err)
	}
	f.listErr = errors.New("cannot run")
	if err := m.Rebuild(ctx, nil); err == nil {
		t.Fatal("rebuild with a failing presence check succeeded")
	}
	if !m.Pending() || !f.installed {
		t.Fatalf("pending %v, installed %v", m.Pending(), f.installed)
	}
	f.listErr = nil
	if _, err := m.Check(ctx, SlowCheckLimit); err != nil {
		t.Fatal(err)
	}
	if m.Pending() || f.installed {
		t.Errorf("stale tables not cleaned up by the watch (pending %v, installed %v)", m.Pending(), f.installed)
	}

	// An isolated default needs the tables with no guarded shed.
	f2 := &fakeRunner{}
	m2 := NewManager(testConfig(), f2, Isolated)
	if !m2.Needed() {
		t.Error("isolated default not needed")
	}
	if err := m2.Rebuild(ctx, nil); err != nil {
		t.Fatal(err)
	}
	if !f2.installed {
		t.Error("isolated default did not install the tables")
	}
}

// A failed apply is a transaction that did not commit: the old tables stay,
// so their presence proves nothing. Pending says so until an apply succeeds,
// and Reapply retries even with both tables present (a removed allowance, a
// pending teardown).
func TestManagerPendingAfterFailedApply(t *testing.T) {
	ctx := context.Background()
	f := &fakeRunner{}
	m := NewManager(testConfig(), f, Open)
	a, b := guarded("a", "shed-tap-0", "172.30.0.2"), guarded("b", "shed-tap-1", "172.30.0.3")
	a.P9Ports = []uint16{40001}
	if err := m.Upsert(ctx, a); err != nil {
		t.Fatal(err)
	}
	if err := m.Upsert(ctx, b); err != nil {
		t.Fatal(err)
	}
	if m.Pending() {
		t.Fatal("pending after successful applies")
	}

	// Removing an allowance fails: the old (more permissive) tables stay.
	f.applyErr = errors.New("exit status 1")
	if err := m.SetP9Ports(ctx, "a", nil); err == nil {
		t.Fatal("SetP9Ports with failing nft succeeded")
	}
	if ok, err := m.Present(ctx); err != nil || !ok {
		t.Fatalf("fixture: old tables gone (%v, %v)", ok, err)
	}
	if !m.Pending() {
		t.Error("not pending after a failed apply with the old tables present")
	}
	if err := m.Reapply(ctx); err == nil || !m.Pending() {
		t.Errorf("Reapply with failing nft = %v, pending %v", err, m.Pending())
	}
	f.applyErr = nil
	if err := m.Reapply(ctx); err != nil {
		t.Fatal(err)
	}
	if m.Pending() || strings.Contains(f.lastApply(t), "40001") {
		t.Errorf("Reapply did not install the narrowed state (pending %v)", m.Pending())
	}

	// The guarded set empties while teardown fails: the stale tables are
	// retried although nothing is needed any more.
	if err := m.Remove(ctx, "a"); err != nil {
		t.Fatal(err)
	}
	f.applyErr = errors.New("exit status 1")
	if err := m.Remove(ctx, "b"); err == nil {
		t.Fatal("Remove with failing teardown succeeded")
	}
	if m.Needed() || !m.Pending() || !f.installed {
		t.Fatalf("needed %v, pending %v, installed %v", m.Needed(), m.Pending(), f.installed)
	}
	f.applyErr = nil
	if err := m.Reapply(ctx); err != nil {
		t.Fatal(err)
	}
	if m.Pending() || f.installed || f.lastApply(t) != RenderTeardown("mini3-dev") {
		t.Errorf("pending teardown not retried (pending %v, installed %v)", m.Pending(), f.installed)
	}
	n := f.count()
	if err := m.Reapply(ctx); err != nil || f.count() != n {
		t.Errorf("Reapply with nothing needed or pending = %v, %d calls", err, f.count()-n)
	}
}

func TestManagerTeardownTouchesOnlyItsTables(t *testing.T) {
	f := &fakeRunner{}
	m := NewManager(testConfig(), f, Open)
	if err := m.Teardown(context.Background()); err != nil {
		t.Fatal(err)
	}
	got := f.lastApply(t)
	for _, line := range strings.Split(strings.TrimSpace(got), "\n") {
		if !strings.HasSuffix(line, " shed_mini3_dev") {
			t.Errorf("teardown line %q is not about this server's tables", line)
		}
	}
}

func TestExecRunnerArgs(t *testing.T) {
	// The prefix is placed before the nft arguments, and stdin reaches the
	// process (cat echoes it back).
	r := ExecRunner{Bin: "sh", Prefix: []string{"-c", `printf '%s|' "$@"; cat`, "sh"}}
	if !r.Available() {
		t.Skip("no sh")
	}
	out, err := r.Run(context.Background(), "script", "-f", "-")
	if err != nil {
		t.Fatal(err)
	}
	if string(out) != "-f|-|script" {
		t.Errorf("out = %q", out)
	}
	if (ExecRunner{Bin: "/no/such/nft-binary"}).Available() {
		t.Error("missing binary reported available")
	}
}

func closedShed(name, tap, ip string) Shed {
	return Shed{Name: name, TAP: tap, MAC: "02:fc:00:00:00:03", IP: ip, Profile: None}
}

// The watch compares contents with what was applied: an unchanged kernel is
// left alone, and a missing table, a changed table and a lost reference
// are each reapplied.
func TestManagerCheckComparesContents(t *testing.T) {
	ctx := context.Background()
	f := &fakeRunner{}
	m := NewManager(testConfig(), f, Open)
	if err := m.Upsert(ctx, closedShed("v", "shed-tap-0", "172.30.0.2")); err != nil {
		t.Fatal(err)
	}
	if !m.FastWatch() {
		t.Error("a none shed should make the watch fast")
	}
	n := len(f.applies())
	if repaired, err := m.Check(ctx, FastCheckLimit); repaired != "" || err != nil || len(f.applies()) != n {
		t.Fatalf("unchanged check = %q, %v", repaired, err)
	}
	for _, tc := range []struct {
		name   string
		tamper func()
		want   string
	}{
		{"inet deleted", func() { f.absent = map[string]bool{"inet": true} }, "table inet shed_mini3_dev is missing"},
		{"bridge deleted", func() { f.absent = map[string]bool{"bridge": true} }, "table bridge shed_mini3_dev is missing"},
		{"set element removed", func() {
			f.tamper = map[string]string{"inet": strings.Replace(tableText(f.script, "inet"), "elements = { 172.30.0.2 }", "", 1)}
		}, "table inet shed_mini3_dev differs"},
		{"bridge chain flushed", func() {
			f.tamper = map[string]string{"bridge": strings.Replace(tableText(f.script, "bridge"), "iifname @guarded_ports drop", "", 1)}
		}, "table bridge shed_mini3_dev differs"},
	} {
		f.mu.Lock()
		tc.tamper()
		f.mu.Unlock()
		n := len(f.applies())
		repaired, err := m.Check(ctx, FastCheckLimit)
		if err != nil || !strings.Contains(repaired, tc.want) || len(f.applies()) != n+1 {
			t.Errorf("%s: repaired %q, %v, %d applies", tc.name, repaired, err, len(f.applies())-n)
		}
		if !f.installed || f.tamper != nil || f.absent != nil {
			t.Errorf("%s: not repaired", tc.name)
		}
	}
	// An isolated-only state uses the slow interval.
	if err := m.Remove(ctx, "v"); err != nil {
		t.Fatal(err)
	}
	if err := m.Upsert(ctx, guarded("a", "shed-tap-1", "172.30.0.3")); err != nil {
		t.Fatal(err)
	}
	if m.FastWatch() {
		t.Error("an isolated-only state should not make the watch fast")
	}
	// A listing that failed after an apply leaves no reference: the next
	// check reapplies.
	f.listErr = errors.New("cannot run")
	if err := m.Upsert(ctx, guarded("b", "shed-tap-2", "172.30.0.4")); err != nil {
		t.Fatalf("an apply whose listing failed must not fail: %v", err)
	}
	f.listErr = nil
	n = len(f.applies())
	if repaired, err := m.Check(ctx, FastCheckLimit); err != nil || repaired == "" || len(f.applies()) != n+1 {
		t.Errorf("no reference: repaired %q, %v", repaired, err)
	}
}

// blockingRunner blocks every apply until release is closed.
type blockingRunner struct {
	*fakeRunner
	release chan struct{}
	started chan struct{}
	once    sync.Once
}

func (b *blockingRunner) Run(ctx context.Context, stdin string, args ...string) ([]byte, error) {
	if len(args) > 0 && args[0] == "-f" {
		b.once.Do(func() { close(b.started) })
		select {
		case <-b.release:
		case <-ctx.Done():
			return nil, fakeExit{}
		}
	}
	return b.fakeRunner.Run(ctx, stdin, args...)
}

// The watch is not starved by an ordinary apply that hangs: it gives up
// within its limit with an error (the caller sets the TAPs down), and the
// state stays readable meanwhile (EachGuarded does not wait for the apply).
func TestManagerCheckIsNotStarvedByASlowApply(t *testing.T) {
	ctx := context.Background()
	inner := &fakeRunner{}
	m := NewManager(testConfig(), inner, Open)
	if err := m.Upsert(ctx, closedShed("v", "shed-tap-0", "172.30.0.2")); err != nil {
		t.Fatal(err)
	}
	b := &blockingRunner{fakeRunner: inner, release: make(chan struct{}), started: make(chan struct{})}
	m.runner = b
	done := make(chan error, 1)
	go func() { done <- m.Upsert(ctx, closedShed("w", "shed-tap-1", "172.30.0.3")) }()
	<-b.started

	start := time.Now()
	_, err := m.Check(ctx, 100*time.Millisecond)
	if !errors.Is(err, config.ErrNetworkEnforcementUnavailableSentinel) {
		t.Errorf("check under a hung apply = %v, want an error", err)
	}
	if d := time.Since(start); d > time.Second {
		t.Errorf("check waited %s for the apply", d)
	}
	walked := make(chan struct{})
	go func() {
		m.EachGuarded(func(Shed) {})
		close(walked)
	}()
	select {
	case <-walked:
	case <-time.After(time.Second):
		t.Error("EachGuarded waited for the apply")
	}
	close(b.release)
	if err := <-done; err != nil {
		t.Fatal(err)
	}
	if repaired, err := m.Check(ctx, FastCheckLimit); repaired != "" || err != nil {
		t.Errorf("after the apply: %q, %v", repaired, err)
	}
}

// The fast reapply is bounded too: the listing reports the missing table at
// once, the reapply that does not answer is an error within the limit, and
// the state stays pending.
func TestManagerFastReapplyIsBounded(t *testing.T) {
	ctx := context.Background()
	f := &fakeRunner{}
	m := NewManager(testConfig(), f, Open)
	if err := m.Upsert(ctx, closedShed("v", "shed-tap-0", "172.30.0.2")); err != nil {
		t.Fatal(err)
	}
	f.mu.Lock()
	f.installed = false
	f.applyDelay = time.Hour
	f.mu.Unlock()
	n := len(f.applies())
	start := time.Now()
	repaired, err := m.Check(ctx, 50*time.Millisecond)
	if d := time.Since(start); d > time.Second {
		t.Errorf("check took %s", d)
	}
	if !strings.Contains(repaired, "missing") {
		t.Errorf("repaired = %q, want the missing table found by the listing", repaired)
	}
	if len(f.applies()) != n+1 {
		t.Errorf("%d reapplies attempted, want 1", len(f.applies())-n)
	}
	if !errors.Is(err, config.ErrNetworkEnforcementUnavailableSentinel) {
		t.Errorf("a hung reapply = %v, want an enforcement error", err)
	}
	if !m.Pending() {
		t.Error("a reapply that timed out is not pending")
	}
}

// A listing that lacks part of what was just applied (a reload between the
// apply and the listing) is not recorded as the reference: the apply fails
// and stays pending, and the watch reapplies.
func TestManagerApplyVerifiesTheListing(t *testing.T) {
	ctx := context.Background()
	f := &fakeRunner{}
	m := NewManager(testConfig(), f, Open)
	if err := m.Upsert(ctx, closedShed("v", "shed-tap-0", "172.30.0.2")); err != nil {
		t.Fatal(err)
	}
	// Every listing now lacks an element of closed4, as if removed right
	// after the apply.
	r := &tamperAfterApply{fakeRunner: f, family: "inet", from: "elements = { 172.30.0.2 }\n\t}\n\tchain input", to: "\t}\n\tchain input"}
	m.runner = r
	err := m.Upsert(ctx, guarded("a", "shed-tap-1", "172.30.0.3"))
	if !errors.Is(err, config.ErrNetworkEnforcementUnavailableSentinel) || !strings.Contains(err.Error(), "closed4") {
		t.Fatalf("apply whose listing lacks an element = %v", err)
	}
	if !m.Pending() {
		t.Error("not pending")
	}
	// The watch reapplies; with an honest listing the reference is
	// recorded and the next check is quiet.
	m.runner = f
	if repaired, err := m.Check(ctx, FastCheckLimit); err != nil || repaired == "" {
		t.Errorf("check after the failed verification = %q, %v", repaired, err)
	}
	if repaired, err := m.Check(ctx, FastCheckLimit); err != nil || repaired != "" {
		t.Errorf("quiet check = %q, %v", repaired, err)
	}
}

// tamperAfterApply rewrites every listing of one table, as a reload that
// changes the table right after each apply would.
type tamperAfterApply struct {
	*fakeRunner
	family, from, to string
}

func (r *tamperAfterApply) Run(ctx context.Context, stdin string, args ...string) ([]byte, error) {
	out, err := r.fakeRunner.Run(ctx, stdin, args...)
	if err == nil && len(args) > 3 && args[1] == "list" && args[3] == r.family {
		out = []byte(strings.Replace(string(out), r.from, r.to, 1))
	}
	return out, err
}

// Hold keeps present tables as they are, reports the kernel's addr4 TAPs,
// and refuses every change of a guarded shed until a complete Rebuild.
func TestManagerHold(t *testing.T) {
	ctx := context.Background()
	kept, err := Render(testConfig(), []Shed{guarded("a", "shed-tap-0", "172.30.0.2"), closedShed("x", "shed-tap-7", "172.30.0.9")})
	if err != nil {
		t.Fatal(err)
	}
	f := &fakeRunner{installed: true, script: kept}
	m := NewManager(testConfig(), f, Open)
	res, err := m.Hold(ctx, []Shed{guarded("a", "shed-tap-0", "172.30.0.2"), {Name: "o", Profile: Open}}, "shed x could not be read")
	if err != nil {
		t.Fatal(err)
	}
	if !res.TablesKept || res.Applied || strings.Join(res.KernelTAPs, ",") != "shed-tap-0,shed-tap-7" || len(res.Unverified) != 0 {
		t.Errorf("result = %+v", res)
	}
	if len(f.applies()) != 0 {
		t.Fatal("applied while holding present tables")
	}
	if got := strings.Join(m.HeldTAPs(), ","); got != "shed-tap-0,shed-tap-7" {
		t.Errorf("held TAPs = %q", got)
	}
	for name, err := range map[string]error{
		"upsert":  m.Upsert(ctx, guarded("b", "shed-tap-1", "172.30.0.3")),
		"remove":  m.Remove(ctx, "a"),
		"9P":      m.SetP9Ports(ctx, "a", []uint16{1}),
		"reapply": m.Reapply(ctx),
	} {
		if !errors.Is(err, config.ErrNetworkEnforcementUnavailableSentinel) || !strings.Contains(err.Error(), "shed x could not be read") {
			t.Errorf("%s while held = %v", name, err)
		}
	}
	// An open shed is unaffected.
	if err := m.Upsert(ctx, Shed{Name: "o2", Profile: Open}); err != nil {
		t.Errorf("open upsert while held = %v", err)
	}
	if len(f.applies()) != 0 {
		t.Fatal("applied while held")
	}
	// Unchanged tables: the check is quiet; changed: ErrHeldTablesChanged.
	if _, err := m.Check(ctx, FastCheckLimit); err != nil {
		t.Errorf("quiet held check = %v", err)
	}
	f.installed = false
	if _, err := m.Check(ctx, FastCheckLimit); !errors.Is(err, ErrHeldTablesChanged) {
		t.Errorf("held check with the tables gone = %v", err)
	}
	if len(f.applies()) != 0 {
		t.Fatal("reapplied while held")
	}
	// A complete rebuild ends the hold and applies.
	if err := m.Rebuild(ctx, []Shed{guarded("a", "shed-tap-0", "172.30.0.2")}); err != nil {
		t.Fatal(err)
	}
	if m.Held() != "" || !f.installed || len(f.applies()) != 1 {
		t.Errorf("held %q, installed %v, %d applies", m.Held(), f.installed, len(f.applies()))
	}
	if err := m.Upsert(ctx, guarded("b", "shed-tap-1", "172.30.0.3")); err != nil {
		t.Errorf("upsert after the hold = %v", err)
	}
}

// Kept tables are not taken on trust: a readable guarded shed whose rules
// they do not all hold (an element removed, a chain flushed) is reported
// Unverified, the tables are still kept, and a shed they hold in full is
// not.
func TestManagerHoldReportsUnverifiedSheds(t *testing.T) {
	ctx := context.Background()
	a, b := guarded("a", "shed-tap-0", "172.30.0.2"), closedShed("b", "shed-tap-1", "172.30.0.3")
	kept, err := Render(testConfig(), []Shed{a, b})
	if err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		name, family, from, to string
		want                   string
	}{
		{"guarded4 element", "inet", "elements = { 172.30.0.2, 172.30.0.3 }\n\t}\n\tset host_allow", "elements = { 172.30.0.3 }\n\t}\n\tset host_allow", "shed-tap-0"},
		{"closed4 element", "inet", "\tset closed4 {\n\t\ttype ipv4_addr\n\t\telements = { 172.30.0.3 }\n", "\tset closed4 {\n\t\ttype ipv4_addr\n", "shed-tap-1"},
		{"closed_in flushed", "inet", "\t\tip daddr 172.30.0.1 ip saddr . tcp dport @host_allow accept\n\t\tmeta l4proto tcp reject with tcp reset\n\t\treject with icmpx admin-prohibited\n\t}\n\tchain guarded_in", "\t}\n\tchain guarded_in", "shed-tap-1"},
		{"bridge chain flushed", "bridge", "\t\tiifname @guarded_ports drop\n\t\toifname @guarded_ports drop\n", "", "shed-tap-0,shed-tap-1"},
	} {
		f := &fakeRunner{installed: true, script: kept}
		text := tableText(kept, tc.family)
		tampered := strings.Replace(text, tc.from, tc.to, 1)
		if tampered == text {
			t.Fatalf("%s: fixture does not match:\n%s", tc.name, text)
		}
		f.tamper = map[string]string{tc.family: tampered}
		m := NewManager(testConfig(), f, Open)
		res, err := m.Hold(ctx, []Shed{a, b}, "x")
		if err != nil {
			t.Fatalf("%s: %v", tc.name, err)
		}
		if !res.TablesKept || len(f.applies()) != 0 {
			t.Errorf("%s: tables not kept: %+v", tc.name, res)
		}
		if got := strings.Join(res.Unverified, ","); got != tc.want {
			t.Errorf("%s: unverified = %q, want %q", tc.name, got, tc.want)
		}
	}
}

// Held with absent tables: the readable rules applied but not listed and
// verified afterwards are an error (the caller raises nothing), and with no
// reference the held check cannot vouch for the TAPs.
func TestManagerHoldUnverifiedApply(t *testing.T) {
	ctx := context.Background()
	f := &fakeRunner{listFailsAfterApply: true}
	m := NewManager(testConfig(), f, Open)
	res, err := m.Hold(ctx, []Shed{closedShed("v", "shed-tap-0", "172.30.0.2")}, "x")
	if !errors.Is(err, config.ErrNetworkEnforcementUnavailableSentinel) || res.Applied {
		t.Fatalf("hold = %+v, %v; want an error and nothing reported applied", res, err)
	}
	f.mu.Lock()
	f.listFailsAfterApply = false
	f.mu.Unlock()
	if _, err := m.Check(ctx, FastCheckLimit); !errors.Is(err, ErrHeldTablesChanged) {
		t.Errorf("held check with no reference = %v, want the TAPs cut off", err)
	}
	if len(f.applies()) != 1 {
		t.Errorf("%d applies: reapplied while held", len(f.applies()))
	}
	// Held with nothing to protect (no readable guarded shed, no kernel
	// TAP): the check is quiet.
	m2 := NewManager(testConfig(), &fakeRunner{}, Open)
	if _, err := m2.Hold(ctx, nil, "x"); err != nil {
		t.Fatal(err)
	}
	if _, err := m2.Check(ctx, FastCheckLimit); err != nil {
		t.Errorf("held check with nothing to protect = %v", err)
	}
}

// A failed listing at start (no readable shed at all) holds with nothing
// rendered: present tables are kept, never emptied or deleted.
func TestManagerHoldWithNothingReadableKeepsTheTables(t *testing.T) {
	ctx := context.Background()
	f := &fakeRunner{installed: true}
	m := NewManager(testConfig(), f, Open)
	if _, err := m.Hold(ctx, nil, "the sheds could not be listed"); err != nil {
		t.Fatal(err)
	}
	if len(f.applies()) != 0 || !f.installed {
		t.Errorf("%d applies, installed %v", len(f.applies()), f.installed)
	}
	// Absent tables and nothing readable: nothing to apply.
	f2 := &fakeRunner{}
	m2 := NewManager(testConfig(), f2, Open)
	res, err := m2.Hold(ctx, nil, "x")
	if err != nil || res.Applied || res.TablesKept || len(f2.applies()) != 0 {
		t.Errorf("absent, nothing readable: %+v, %v, %d applies", res, err, len(f2.applies()))
	}
	// Absent tables with readable guarded sheds: applied.
	f3 := &fakeRunner{}
	m3 := NewManager(testConfig(), f3, Open)
	res, err = m3.Hold(ctx, []Shed{closedShed("v", "shed-tap-0", "172.30.0.2")}, "x")
	if err != nil || !res.Applied || !f3.installed || m3.Held() == "" {
		t.Errorf("absent, readable: %+v, %v", res, err)
	}
}

func TestParseAddr4TAPs(t *testing.T) {
	data := []byte(`{"nftables":[{"metainfo":{"version":"1.0.9","json_schema_version":1}},
{"set":{"family":"bridge","name":"addr4","table":"shed_x","type":["ifname","ether_addr","ipv4_addr"],"handle":4,
"elem":[{"concat":["shed-tap-2","02:fc:00:00:02:5a","172.30.0.4"]},
{"elem":{"val":{"concat":["shed-tap-0","02:fc:00:00:02:58","172.30.0.2"]},"comment":"x"}},
{"concat":["shed-tap-2","02:fc:00:00:02:5a","172.30.0.4"]}]}}]}`)
	got, err := ParseAddr4TAPs(data)
	if err != nil || strings.Join(got, ",") != "shed-tap-0,shed-tap-2" {
		t.Errorf("= %v, %v", got, err)
	}
	empty, err := ParseAddr4TAPs([]byte(`{"nftables":[{"set":{"family":"bridge","name":"addr4"}}]}`))
	if err != nil || len(empty) != 0 {
		t.Errorf("empty set = %v, %v", empty, err)
	}
	for _, bad := range []string{`nope`, `{"nftables":[{"set":{"elem":[{"concat":[]}]}}]}`, `{"nftables":[{"set":{"elem":[{"concat":["x\" accept;","m","i"]}]}}]}`} {
		if _, err := ParseAddr4TAPs([]byte(bad)); err == nil {
			t.Errorf("%s parsed", bad)
		}
	}
}

// Only nft's own "does not exist" diagnostic is absence; any other failure
// of a listing leaves the kernel's state unknown.
func TestIsAbsent(t *testing.T) {
	for _, tc := range []struct {
		out  string
		err  error
		want bool
	}{
		{"Error: No such file or directory\nlist table inet x\n                   ^", fakeExit{}, true},
		{"Error: Could not process rule: No such file or directory", fakeExit{}, true},
		{"Error: table 'x' does not exist", fakeExit{}, true},
		{"netlink: Error: cannot open socket", fakeExit{}, false},
		{"Error: Could not process rule: Operation not permitted", fakeExit{}, false},
		{"", fakeExit{}, false},
		{"No such file or directory", errors.New("exec: nft: not started"), false},
	} {
		if got := isAbsent([]byte(tc.out), tc.err); got != tc.want {
			t.Errorf("isAbsent(%q, %v) = %v, want %v", tc.out, tc.err, got, tc.want)
		}
	}
}

// A listing that fails for another reason than absence is an error carrying
// nft's diagnostic: a hold decides nothing from it (nothing applied), and a
// rebuild that needs nothing leaves the stale-table cleanup pending.
func TestManagerListingFailureIsNotAbsence(t *testing.T) {
	ctx := context.Background()
	f := &fakeRunner{listFailure: "netlink: Error: cannot open socket"}
	m := NewManager(testConfig(), f, Open)
	_, err := m.Hold(ctx, []Shed{closedShed("v", "shed-tap-0", "172.30.0.2")}, "x")
	if !errors.Is(err, config.ErrNetworkEnforcementUnavailableSentinel) || !strings.Contains(err.Error(), "cannot open socket") {
		t.Errorf("hold over an unknown kernel = %v, want the error with nft's diagnostic", err)
	}
	if len(f.applies()) != 0 {
		t.Errorf("%d applies from an unknown state", len(f.applies()))
	}

	f2 := &fakeRunner{listFailure: "Error: Could not process rule: Operation not permitted"}
	m2 := NewManager(testConfig(), f2, Open)
	if err := m2.Rebuild(ctx, nil); err == nil || !strings.Contains(err.Error(), "Operation not permitted") {
		t.Errorf("rebuild with a failing presence check = %v", err)
	}
	if !m2.Pending() {
		t.Error("cleanup not pending after a failed presence check")
	}
}

// A table that is gone in the listing right after an apply fails the apply
// (pending, so the watch reapplies), unlike a listing that could not run.
func TestManagerApplyFailsWhenATableIsGoneAfterwards(t *testing.T) {
	ctx := context.Background()
	f := &fakeRunner{}
	m := NewManager(testConfig(), &goneAfterApply{fakeRunner: f, family: "inet"}, Open)
	err := m.Upsert(ctx, closedShed("v", "shed-tap-0", "172.30.0.2"))
	if !errors.Is(err, config.ErrNetworkEnforcementUnavailableSentinel) || !strings.Contains(err.Error(), "table inet shed_mini3_dev is missing") {
		t.Fatalf("apply whose inet table is gone afterwards = %v", err)
	}
	if !m.Pending() || m.Verified() {
		t.Errorf("pending %v, verified %v", m.Pending(), m.Verified())
	}
	m.runner = f
	if repaired, err := m.Check(ctx, FastCheckLimit); err != nil || repaired == "" || !m.Verified() {
		t.Errorf("watch after the failed apply = %q, %v (verified %v)", repaired, err, m.Verified())
	}
}

// goneAfterApply answers every listing of one table with nft's absence, as
// a reload that deletes it right after each apply would.
type goneAfterApply struct {
	*fakeRunner
	family string
}

func (r *goneAfterApply) Run(ctx context.Context, stdin string, args ...string) ([]byte, error) {
	if len(args) > 3 && args[1] == "list" && args[3] == r.family {
		r.mu.Lock()
		r.calls = append(r.calls, fakeCall{args: args})
		r.mu.Unlock()
		return []byte("Error: No such file or directory"), fakeExit{}
	}
	return r.fakeRunner.Run(ctx, stdin, args...)
}

// One table survived the server's start: it is kept (nothing is applied,
// which would replace it), every readable guarded shed is Unverified, and the
// held check accepts the other table staying absent but not the kept one
// changing or the absent one appearing.
func TestManagerHoldKeepsASurvivingTable(t *testing.T) {
	ctx := context.Background()
	a := closedShed("v", "shed-tap-0", "172.30.0.2")
	kept, err := Render(testConfig(), []Shed{a, guarded("x", "shed-tap-7", "172.30.0.9")})
	if err != nil {
		t.Fatal(err)
	}
	for _, gone := range []string{"bridge", "inet"} {
		f := &fakeRunner{installed: true, script: kept, absent: map[string]bool{gone: true}}
		m := NewManager(testConfig(), f, Open)
		res, err := m.Hold(ctx, []Shed{a}, "x")
		if err != nil {
			t.Fatalf("%s gone: %v", gone, err)
		}
		if !res.TablesKept || res.Applied || len(f.applies()) != 0 {
			t.Errorf("%s gone: %+v, %d applies; want the surviving table kept", gone, res, len(f.applies()))
		}
		if got := strings.Join(res.Unverified, ","); got != "shed-tap-0" {
			t.Errorf("%s gone: unverified = %q", gone, got)
		}
		if _, err := m.Check(ctx, FastCheckLimit); err != nil {
			t.Errorf("%s gone: quiet held check = %v", gone, err)
		}
		f.mu.Lock()
		f.absent = nil
		f.mu.Unlock()
		if _, err := m.Check(ctx, FastCheckLimit); !errors.Is(err, ErrHeldTablesChanged) || !strings.Contains(err.Error(), "appeared") {
			t.Errorf("%s gone: the absent table appearing = %v", gone, err)
		}
		f.mu.Lock()
		f.absent = map[string]bool{gone: true}
		other := map[string]string{"bridge": "inet", "inet": "bridge"}[gone]
		f.tamper = map[string]string{other: "table " + other + " shed_mini3_dev {\n}\n"}
		f.mu.Unlock()
		if _, err := m.Check(ctx, FastCheckLimit); !errors.Is(err, ErrHeldTablesChanged) || !strings.Contains(err.Error(), "differs") {
			t.Errorf("%s gone: the kept table changing = %v", gone, err)
		}
		if len(f.applies()) != 0 {
			t.Errorf("%s gone: reapplied while held", gone)
		}
	}
}
