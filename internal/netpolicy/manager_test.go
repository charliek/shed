package netpolicy

import (
	"context"
	"errors"
	"fmt"
	"net/netip"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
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
// removes them, and a stateless list answers with the table's part of the
// last script.
type fakeRunner struct {
	mu        sync.Mutex
	calls     []fakeCall
	missing   bool  // nft is not installed
	applyErr  error // returned by -f
	installed bool
	script    string            // the last script installed
	tamper    map[string]string // family -> listing that replaces the real one
	listErr   error             // returned by every list
	delay     time.Duration     // every call waits this long (or until ctx ends)
	// applyDelay: every apply (-f) waits this long (or until ctx ends).
	applyDelay time.Duration
	// listDelay: every listing waits this long (or until ctx ends).
	listDelay time.Duration
	// loseAfterApply: families whose table is gone right after each apply
	// (a firewall reload between the apply and its listing).
	loseAfterApply []string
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

func (f *fakeRunner) Run(ctx context.Context, stdin string, args ...string) ([]byte, error) {
	f.mu.Lock()
	f.calls = append(f.calls, fakeCall{args: args, stdin: stdin})
	delay := f.delay
	if len(args) > 0 && args[0] == "-f" && f.applyDelay > 0 {
		delay = f.applyDelay
	}
	if len(args) > 1 && args[1] == "list" && f.listDelay > 0 {
		delay = f.listDelay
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
	if isSetEdit(stdin) {
		// A held Manager's reset of the granting sets: the kept tables
		// stay, with those sets' elements replaced.
		f.script = editSets(f.script, stdin)
		for family, t := range f.tamper {
			f.tamper[family] = editSets(t, stdin)
		}
		return nil, nil
	}
	f.applied++
	f.installed = strings.Contains(stdin, "{")
	f.tamper = nil
	f.absent = nil
	for _, family := range f.loseAfterApply {
		if f.absent == nil {
			f.absent = map[string]bool{}
		}
		f.absent[family] = true
	}
	if f.installed {
		f.script = stdin
	} else {
		f.script = ""
	}
	return nil, nil
}

// applies are the rule sets applied (every -f but a held set edit).
func (f *fakeRunner) applies() []string {
	f.mu.Lock()
	defer f.mu.Unlock()
	var out []string
	for _, c := range f.calls {
		if len(c.args) > 0 && c.args[0] == "-f" && !isSetEdit(c.stdin) {
			out = append(out, c.stdin)
		}
	}
	return out
}

// edits are the held set edits run.
func (f *fakeRunner) edits() []string {
	f.mu.Lock()
	defer f.mu.Unlock()
	var out []string
	for _, c := range f.calls {
		if len(c.args) > 0 && c.args[0] == "-f" && isSetEdit(c.stdin) {
			out = append(out, c.stdin)
		}
	}
	return out
}

// isSetEdit reports whether an nft script is a held Manager's reset of
// some sets' elements rather than a rule set.
func isSetEdit(script string) bool { return strings.HasPrefix(script, "flush set ") }

// editSets applies a set edit ("flush set <family> <t> <set>" and "add
// element <family> <t> <set> { ... }" lines) to the tables of text, as the
// kernel would: each named set's elements are replaced.
func editSets(text, edit string) string {
	type key struct{ family, name string }
	elems := map[key]string{}
	var order []key
	for _, line := range strings.Split(strings.TrimSpace(edit), "\n") {
		f := strings.Fields(line)
		switch {
		case len(f) >= 5 && f[0] == "flush" && f[1] == "set":
			k := key{f[2], f[4]}
			order = append(order, k)
			elems[k] = ""
		case len(f) >= 6 && f[0] == "add" && f[1] == "element":
			i := strings.Index(line, "{")
			elems[key{f[2], f[4]}] = strings.TrimSpace(strings.TrimSuffix(strings.TrimSpace(line[i+1:]), "}"))
		}
	}
	for _, k := range order {
		i := strings.Index(text, "table "+k.family+" ")
		if i < 0 {
			continue
		}
		start := strings.Index(text[i:], "\tset "+k.name+" {\n")
		if start < 0 {
			continue
		}
		start += i
		end := strings.Index(text[start:], "\n\t}\n")
		if end < 0 {
			continue
		}
		end += start
		var kept []string
		inElems := false
		for _, l := range strings.Split(text[start:end], "\n") {
			switch {
			case strings.Contains(l, "elements = {"):
				inElems = !strings.Contains(l, "}")
			case inElems:
				inElems = !strings.Contains(l, "}")
			default:
				kept = append(kept, l)
			}
		}
		block := strings.Join(kept, "\n")
		if elems[k] != "" {
			block += "\n\t\telements = { " + elems[k] + " }"
		}
		text = text[:start] + block + text[end:]
	}
	return text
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

// openShed is an open shed whose MAC ends in its address's last byte.
func openShed(name, tap, ip string) Shed {
	last := ip[strings.LastIndex(ip, ".")+1:]
	n := 0
	for _, c := range last {
		n = n*10 + int(c-'0')
	}
	return Shed{Name: name, TAP: tap, MAC: fmt.Sprintf("02:fc:00:00:00:%02x", n), IP: ip, Profile: Open}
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

	// An open shed's ports change nothing at all, and neither does the
	// removal of one with no entry.
	n = f.count()
	if err := m.SetP9Ports(ctx, "open-one", []uint16{1}); err != nil {
		t.Fatal(err)
	}
	if err := m.Remove(ctx, "open-one"); err != nil {
		t.Fatal(err)
	}
	if f.count() != n {
		t.Errorf("open shed with no entry caused %d nft calls", f.count()-n)
	}
	// An open shed's entry is its address binding: one apply, which binds
	// it and keeps every guarded shed's rules; its 9P ports are never
	// rendered.
	if err := m.Upsert(ctx, openShed("open-one", "shed-tap-5", "172.30.0.7")); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(f.lastApply(t), `"shed-tap-5" . 02:fc:00:00:00:07 . 172.30.0.7`) || !strings.Contains(f.lastApply(t), "172.30.0.2") {
		t.Errorf("open shed's binding not applied with the guarded sheds:\n%s", f.lastApply(t))
	}
	if m.IsGuarded("open-one") || m.OpenBinding("open-one") != nil {
		t.Errorf("open shed: guarded %v, binding %v", m.IsGuarded("open-one"), m.OpenBinding("open-one"))
	}
	// Its 9P ports change nothing; an unchanged upsert (a start) applies
	// again all the same: no start takes an earlier apply on trust.
	n = f.count()
	if err := m.SetP9Ports(ctx, "open-one", []uint16{1}); err != nil {
		t.Fatal(err)
	}
	if f.count() != n {
		t.Errorf("an open shed's 9P ports caused %d nft calls", f.count()-n)
	}
	applies := len(f.applies())
	if err := m.Upsert(ctx, openShed("open-one", "shed-tap-5", "172.30.0.7")); err != nil {
		t.Fatal(err)
	}
	if len(f.applies()) != applies+1 {
		t.Errorf("an unchanged open binding's upsert made %d applies, want 1", len(f.applies())-applies)
	}
	if err := m.Remove(ctx, "open-one"); err != nil {
		t.Fatal(err)
	}
	if strings.Contains(f.lastApply(t), "172.30.0.7") || m.OpenBinding("open-one") == nil {
		t.Errorf("removed open shed still bound:\n%s", f.lastApply(t))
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

// CodeRabbit (PR 544): the listing of a whole rule set just applied must hold
// nothing more in a set than the script gave it. An extra tuple in the open
// sheds' binding (letting o's TAP claim another address), or an extra
// address in a guarded set, beside every element applied, fails the apply:
// it stays pending, is not recorded as the reference, and no binding is
// vouched for on it. The control: the honest listing is recorded.
func TestManagerApplyRefusesExtraSetElements(t *testing.T) {
	ctx := context.Background()
	o, a := openShed("o", "shed-tap-1", "172.30.0.3"), guarded("a", "shed-tap-0", "172.30.0.2")
	for _, tc := range []struct{ name, family, from, to, want string }{
		{"open binding tuple", "bridge", `"shed-tap-1" . 02:fc:00:00:00:03 . 172.30.0.3`, `"shed-tap-1" . 02:fc:00:00:00:03 . 172.30.0.3, "shed-tap-1" . 02:fc:00:00:00:03 . 172.30.0.9`, `set open_addr4 holds "shed-tap-1" . 02:fc:00:00:00:03 . 172.30.0.9`},
		{"open port and MAC", "bridge", `"shed-tap-1" . 02:fc:00:00:00:03 }`, `"shed-tap-1" . 02:fc:00:00:00:03, "shed-tap-1" . 02:fc:00:00:00:09 }`, "set open_port_mac holds"},
		{"guarded address", "bridge", `"shed-tap-0" . 02:fc:00:00:00:02 . 172.30.0.2`, `"shed-tap-0" . 02:fc:00:00:00:02 . 172.30.0.2, "shed-tap-0" . 02:fc:00:00:00:02 . 172.30.0.9`, "set addr4 holds"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			f := &fakeRunner{}
			m := NewManager(testConfig(), f, Open)
			if err := m.Rebuild(ctx, []Shed{a, o}); err != nil {
				t.Fatal(err)
			}
			if !strings.Contains(tableText(f.script, tc.family), tc.from) {
				t.Fatalf("fixture does not match:\n%s", tableText(f.script, tc.family))
			}
			// Control: the honest listing verifies.
			if _, err := m.VerifyOpenBinding(ctx, "o"); err != nil {
				t.Fatalf("control: %v", err)
			}
			m.runner = &tamperAfterApply{fakeRunner: f, family: tc.family, from: tc.from, to: tc.to}
			err := m.Rebuild(ctx, []Shed{a, o})
			if !errors.Is(err, config.ErrNetworkEnforcementUnavailableSentinel) || !strings.Contains(err.Error(), tc.want) {
				t.Fatalf("apply whose listing holds an extra element = %v, want %q", err, tc.want)
			}
			if !m.Pending() {
				t.Error("not pending")
			}
			if _, err := m.VerifyOpenBinding(ctx, "o"); err == nil {
				t.Error("a binding was vouched for on a listing with an extra element")
			}
		})
	}
}

// CodeRabbit (PR 544): an open shed's binding is not vouched for on tables
// whose prerouting chain selects another bridge (every frame of this one
// accepted before any check), however many rules they have: neither by the
// single-shed check of a listing nor by VerifyOpenBinding, whose apply again
// is listed that way. The control: the same listing on this bridge verifies.
func TestManagerVerifyOpenBindingChecksTheBridge(t *testing.T) {
	ctx := context.Background()
	o := openShed("o", "shed-tap-1", "172.30.0.3")
	f := &fakeRunner{}
	m := NewManager(testConfig(), f, Open)
	if err := m.Rebuild(ctx, []Shed{o}); err != nil {
		t.Fatal(err)
	}
	const from, to = `meta ibrname != "shed-br0" accept`, `meta ibrname != "other-br0" accept`
	ref := reference{bridge: tableText(f.script, "bridge"), inet: tableText(f.script, "inet")}
	if what := verifyShed(testConfig(), o, ref, countRules); what != "" {
		t.Fatalf("control: %s", what)
	}
	other := ref
	other.bridge = strings.Replace(ref.bridge, from, to, 1)
	if other.bridge == ref.bridge {
		t.Fatal("fixture does not match")
	}
	if what := verifyShed(testConfig(), o, other, countRules); !strings.Contains(what, "chain pre rule 1 is") {
		t.Errorf("single-shed check of tables on another bridge = %q", what)
	}
	m.runner = &tamperAfterApply{fakeRunner: f, family: "bridge", from: from, to: to}
	f.mu.Lock()
	f.installed = false
	f.mu.Unlock()
	if _, err := m.VerifyOpenBinding(ctx, "o"); err == nil || !strings.Contains(err.Error(), "chain pre rule 1 is") {
		t.Errorf("VerifyOpenBinding over tables applied again on another bridge = %v", err)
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

// Hold keeps present tables as they are, holds the readable guarded sheds'
// TAPs (the unreadable shed's entries in the kept tables are not trusted to
// name anything: the caller finds its VM by process ownership), and refuses
// every change of a guarded shed until a complete Rebuild.
func TestManagerHold(t *testing.T) {
	ctx := context.Background()
	kept, err := Render(testConfig(), []Shed{guarded("a", "shed-tap-0", "172.30.0.2"), closedShed("x", "shed-tap-7", "172.30.0.9")})
	if err != nil {
		t.Fatal(err)
	}
	f := &fakeRunner{installed: true, script: kept}
	m := NewManager(testConfig(), f, Open)
	res, err := m.Hold(ctx, []Shed{guarded("a", "shed-tap-0", "172.30.0.2"), openShed("o", "shed-tap-6", "172.30.0.8")}, "shed x could not be read")
	if err != nil {
		t.Fatal(err)
	}
	if !res.TablesKept || res.Applied || len(res.Unverified) != 0 {
		t.Errorf("result = %+v", res)
	}
	if len(f.applies()) != 0 {
		t.Fatal("applied while holding present tables")
	}
	// x's TAP is in the kept tables though no readable record names it: it
	// is held too (the verified fence's TAPs are the fallback).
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
	// An open shed's binding is not applied while held either: its upsert
	// is refused (the shed runs, with no host directory), and it is not
	// bound; its removal applies nothing.
	if err := m.Upsert(ctx, openShed("o2", "shed-tap-5", "172.30.0.7")); !errors.Is(err, config.ErrNetworkEnforcementUnavailableSentinel) {
		t.Errorf("open upsert while held = %v", err)
	}
	if err := m.OpenBinding("o"); err == nil || !strings.Contains(err.Error(), "held") {
		t.Errorf("open binding while held = %v", err)
	}
	if err := m.Remove(ctx, "o"); err != nil {
		t.Errorf("open remove while held = %v", err)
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
// not. A chain every shed depends on (closed_in, with a closed shed in the
// set, is in every shed's rule set) fails them all.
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
		{"closed_in flushed", "inet", "\t\tip daddr 172.30.0.1 ip saddr . tcp dport @host_allow accept\n\t\tmeta l4proto tcp reject with tcp reset\n\t\treject with icmpx admin-prohibited\n\t}\n\tchain guarded_in", "\t}\n\tchain guarded_in", "shed-tap-0,shed-tap-1"},
		// Same rule counts, a rule not the current one: the TAP drop
		// replaced (as in a table from before it, padded by another
		// shed's rule), and to_closed's final drop made an accept.
		{"TAP drop replaced", "inet", "\t\tiifname @guarded_ports drop\n\t\tiifname != \"shed-br0\" ip saddr @guarded4 drop\n\t\tiifname \"shed-br0\" ip saddr @closed4", "\t\tiifname \"shed-br0\" ip saddr @guarded4 accept\n\t\tiifname != \"shed-br0\" ip saddr @guarded4 drop\n\t\tiifname \"shed-br0\" ip saddr @closed4", "shed-tap-0,shed-tap-1"},
		{"to_closed drop made an accept", "bridge", "admin-prohibited accept\n\t\tdrop\n", "admin-prohibited accept\n\t\taccept\n", "shed-tap-0,shed-tap-1"},
		{"guarded_in drop made an accept", "inet", "\t\tip daddr 172.30.0.1 ip saddr . tcp dport @host_allow accept\n\t\tdrop\n", "\t\tip daddr 172.30.0.1 ip saddr . tcp dport @host_allow accept\n\t\taccept\n", "shed-tap-0,shed-tap-1"},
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

// Re-review finding 5: a surviving table from before the TAP ingress drop
// (bcaa14a8's mixed rule set, with none sheds in it) is kept while held, but
// cannot vouch for a readable isolated shed when the none records cannot be
// read: its TAP is reported Unverified (the caller sets it down), although
// the old chains have as many rules as a current set for it would.
func TestManagerHoldRefusesAPreFixTable(t *testing.T) {
	ctx := context.Background()
	data, err := os.ReadFile(filepath.Join("testdata", "prefix_mixed_closed.nft"))
	if err != nil {
		t.Fatal(err)
	}
	cfg := testConfig()
	cfg.AllowCIDRs = []string{"192.168.77.5/24", "10.20.0.0/16"}
	f := &fakeRunner{installed: true, script: string(data)}
	m := NewManager(cfg, f, Open)
	web := closedSheds()[0] // isolated, on shed-tap-2; the none sheds are unreadable
	if web.Profile != Isolated {
		t.Fatal("fixture: closedSheds()[0] is not the isolated shed")
	}
	res, err := m.Hold(ctx, []Shed{web}, "sheds vault and agent could not be read")
	if err != nil {
		t.Fatal(err)
	}
	if !res.TablesKept || len(f.applies()) != 0 {
		t.Errorf("the pre-fix tables were not kept: %+v", res)
	}
	if got := strings.Join(res.Unverified, ","); got != "shed-tap-2" {
		t.Errorf("unverified = %q, want the isolated shed's TAP", got)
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
	kept, err := Render(testConfig(), []Shed{guarded("a", "shed-tap-0", "172.30.0.2")})
	if err != nil {
		t.Fatal(err)
	}
	f := &fakeRunner{installed: true, script: kept}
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

// A hold that keeps the tables replaces the elements of the sets that only
// grant access (host_allow and allow4) with what is true now: the 9P ports
// registered now (none after a restart) and the configured allow_cidrs. A
// port a gone listener held is no longer allowed, so the kernel giving it
// to another shed's listener grants nothing. The reference the watch
// compares with is the listing after the reset.
func TestManagerHoldResetsGrantingSets(t *testing.T) {
	ctx := context.Background()
	old := testConfig()
	old.AllowCIDRs = []string{"10.0.0.0/8"}
	a := guarded("a", "shed-tap-0", "172.30.0.2")
	a.P9Ports = []uint16{41003}
	lost := closedShed("x", "shed-tap-7", "172.30.0.9")
	lost.P9Ports = []uint16{41005}
	kept, err := Render(old, []Shed{a, lost})
	if err != nil {
		t.Fatal(err)
	}
	now := testConfig()
	now.AllowCIDRs = []string{"192.168.77.0/24"}
	for _, tc := range []struct {
		name  string
		ports []uint16
		want  string
	}{
		{"after a restart: no listener", nil, ""},
		{"a listener registered now", []uint16{7002}, "172.30.0.2 . 7002"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			f := &fakeRunner{installed: true, script: kept}
			m := NewManager(now, f, Open)
			readable := a
			readable.P9Ports = tc.ports
			res, err := m.Hold(ctx, []Shed{readable}, "shed x could not be read")
			if err != nil {
				t.Fatal(err)
			}
			if !res.TablesKept || len(f.applies()) != 0 || len(f.edits()) != 1 {
				t.Fatalf("result %+v, %d applies, %d edits; want the tables kept and one set edit", res, len(f.applies()), len(f.edits()))
			}
			if len(res.Unverified) != 0 {
				t.Errorf("unverified = %v after the reset", res.Unverified)
			}
			inet, _ := parseTable(tableText(f.script, "inet"), "inet", m.TableName())
			if got := strings.Join(inet.sets["host_allow"].elems, ","); got != tc.want {
				t.Errorf("host_allow = %q, want %q", got, tc.want)
			}
			if got := strings.Join(inet.sets["allow4"].elems, ","); got != "192.168.77.0/24" {
				t.Errorf("allow4 = %q, want the configured allow_cidrs", got)
			}
			// What restricts is kept: the lost shed's address stays in
			// closed4 and guarded4, and its TAP in the bridge table.
			if got := strings.Join(inet.sets["closed4"].elems, ","); got != "172.30.0.9" {
				t.Errorf("closed4 = %q", got)
			}
			if !strings.Contains(tableText(f.script, "bridge"), `"shed-tap-7"`) {
				t.Error("the lost shed's TAP left the bridge table")
			}
			// The watch compares with the listing after the reset.
			if _, err := m.Check(ctx, FastCheckLimit); err != nil {
				t.Errorf("quiet held check after the reset = %v", err)
			}
		})
	}
	// A reset the listing does not show is an error (the caller sets the
	// held TAPs down).
	f := &fakeRunner{installed: true, script: kept}
	m := NewManager(now, &ignoreEdits{fakeRunner: f}, Open)
	if _, err := m.Hold(ctx, []Shed{a}, "x"); !errors.Is(err, config.ErrNetworkEnforcementUnavailableSentinel) || !strings.Contains(err.Error(), "does not hold exactly") {
		t.Errorf("hold whose reset did not take = %v", err)
	}
}

// ignoreEdits accepts a set edit without doing it.
type ignoreEdits struct{ *fakeRunner }

func (r *ignoreEdits) Run(ctx context.Context, stdin string, args ...string) ([]byte, error) {
	if isSetEdit(stdin) {
		return nil, nil
	}
	return r.fakeRunner.Run(ctx, stdin, args...)
}

// The watch's held rebuild (EndHold) runs within the watch's repair limit,
// not an ordinary apply's: an apply that stalls gives up within the limit,
// and the Manager stays held, with nothing to vouch for its TAPs (every one
// the complete state guards is among HeldTAPs). The next try that applies
// ends the hold.
func TestManagerEndHoldIsBounded(t *testing.T) {
	ctx := context.Background()
	a := guarded("a", "shed-tap-0", "172.30.0.2")
	b := closedShed("b", "shed-tap-1", "172.30.0.3")
	kept, err := Render(testConfig(), []Shed{a, b})
	if err != nil {
		t.Fatal(err)
	}
	f := &fakeRunner{installed: true, script: kept}
	m := NewManager(testConfig(), f, Open)
	if _, err := m.Hold(ctx, []Shed{a}, "shed b could not be read"); err != nil {
		t.Fatal(err)
	}
	f.mu.Lock()
	f.applyDelay = time.Hour
	f.mu.Unlock()
	const limit = 200 * time.Millisecond
	start := time.Now()
	err = m.EndHold(ctx, []Shed{a, b}, limit)
	took := time.Since(start)
	if !errors.Is(err, config.ErrNetworkEnforcementUnavailableSentinel) {
		t.Fatalf("stalled held rebuild = %v", err)
	}
	if took > 3*limit {
		t.Errorf("the stalled held rebuild took %s, want about %s", took, limit)
	}
	if held := m.Held(); held != "shed b could not be read" {
		t.Errorf("held = %q, want the hold kept", held)
	}
	if got := strings.Join(m.HeldTAPs(), ","); got != "shed-tap-0,shed-tap-1" {
		t.Errorf("held TAPs = %q, want every TAP of the complete state", got)
	}
	if _, err := m.Check(ctx, FastCheckLimit); !errors.Is(err, ErrHeldTablesChanged) {
		t.Errorf("held check after the failed rebuild = %v, want the TAPs cut off", err)
	}
	for name, err := range map[string]error{
		"upsert": m.Upsert(ctx, guarded("c", "shed-tap-2", "172.30.0.4")),
		"remove": m.Remove(ctx, "a"),
	} {
		if !errors.Is(err, config.ErrNetworkEnforcementUnavailableSentinel) {
			t.Errorf("%s after the failed held rebuild = %v", name, err)
		}
	}
	f.mu.Lock()
	f.applyDelay = 0
	f.mu.Unlock()
	if err := m.EndHold(ctx, []Shed{a, b}, limit); err != nil {
		t.Fatalf("held rebuild = %v", err)
	}
	if m.Held() != "" || !m.Verified() {
		t.Errorf("held %q, verified %v after the rebuild applied", m.Held(), m.Verified())
	}
	// A slot held by a stalled apply is not waited for past the limit.
	m2 := NewManager(testConfig(), &fakeRunner{}, Open)
	m2.acquire()
	start = time.Now()
	if err := m2.EndHold(ctx, nil, limit); err == nil || time.Since(start) > 3*limit {
		t.Errorf("held rebuild behind a stalled apply = %v after %s", err, time.Since(start))
	}
	m2.release()
}

// Re-review finding 4: the hold stays visible through the whole recovery
// (apply and the listing that verifies it), so no guarded change passes
// admission while it runs; the recovery has one deadline; and a recovery
// whose apply succeeded but whose listing failed, ran out of time or found a
// table gone is a failed one (still held, TAPs held, no reference).
func TestManagerEndHoldKeepsTheHoldUntilVerified(t *testing.T) {
	ctx := context.Background()
	a := guarded("a", "shed-tap-0", "172.30.0.2")
	b := closedShed("b", "shed-tap-1", "172.30.0.3")
	const limit = 300 * time.Millisecond
	setup := func(t *testing.T) (*fakeRunner, *Manager) {
		t.Helper()
		kept, err := Render(testConfig(), []Shed{a, b})
		if err != nil {
			t.Fatal(err)
		}
		f := &fakeRunner{installed: true, script: kept}
		m := NewManager(testConfig(), f, Open)
		if _, err := m.Hold(ctx, []Shed{a}, "shed b could not be read"); err != nil {
			t.Fatal(err)
		}
		return f, m
	}
	failed := func(t *testing.T, f *fakeRunner, m *Manager, err error) {
		t.Helper()
		if !errors.Is(err, config.ErrNetworkEnforcementUnavailableSentinel) {
			t.Fatalf("recovery = %v, want it failed", err)
		}
		if m.Held() == "" || m.Verified() {
			t.Errorf("held %q, verified %v: the failed recovery released the hold", m.Held(), m.Verified())
		}
		if got := strings.Join(m.HeldTAPs(), ","); got != "shed-tap-0,shed-tap-1" {
			t.Errorf("held TAPs = %q", got)
		}
		f.mu.Lock()
		f.listDelay, f.loseAfterApply = 0, nil
		f.mu.Unlock()
		if _, err := m.Check(ctx, FastCheckLimit); !errors.Is(err, ErrHeldTablesChanged) {
			t.Errorf("held check after the failed recovery = %v, want the TAPs cut off", err)
		}
		if err := m.Upsert(ctx, guarded("c", "shed-tap-2", "172.30.0.4")); !errors.Is(err, config.ErrNetworkEnforcementUnavailableSentinel) {
			t.Errorf("upsert after the failed recovery = %v", err)
		}
	}

	t.Run("a guarded start during a stalled recovery is refused", func(t *testing.T) {
		f, m := setup(t)
		f.mu.Lock()
		f.applyDelay = time.Hour
		f.mu.Unlock()
		done := make(chan error, 1)
		go func() { done <- m.EndHold(ctx, []Shed{a, b}, limit) }()
		// Wait until the recovery's apply is running.
		for deadline := time.Now().Add(limit); len(f.applies()) == 0 && time.Now().Before(deadline); {
			time.Sleep(time.Millisecond)
		}
		if len(f.applies()) == 0 {
			t.Fatal("the recovery's apply never ran")
		}
		start := time.Now()
		err := m.Upsert(ctx, guarded("c", "shed-tap-2", "172.30.0.4"))
		if !errors.Is(err, config.ErrNetworkEnforcementUnavailableSentinel) {
			t.Errorf("guarded upsert during the recovery = %v, want it refused (503)", err)
		}
		if took := time.Since(start); took > limit/2 {
			t.Errorf("the refusal waited %s for the recovery", took)
		}
		if err := m.SetP9Ports(ctx, "a", []uint16{9}); !errors.Is(err, config.ErrNetworkEnforcementUnavailableSentinel) {
			t.Errorf("9P change during the recovery = %v", err)
		}
		failed(t, f, m, <-done)
		if n := len(f.applies()); n != 1 {
			t.Errorf("%d applies: a refused change was applied after the failed recovery", n)
		}
	})

	t.Run("a listing timeout after a successful apply", func(t *testing.T) {
		f, m := setup(t)
		f.mu.Lock()
		f.listDelay = time.Hour
		f.mu.Unlock()
		start := time.Now()
		err := m.EndHold(ctx, []Shed{a, b}, limit)
		if took := time.Since(start); took > 3*limit {
			t.Errorf("the recovery took %s, want about %s", took, limit)
		}
		f.mu.Lock()
		applied := f.applied
		f.mu.Unlock()
		if applied != 1 {
			t.Fatalf("%d applies, want the recovery's apply to have succeeded", applied)
		}
		failed(t, f, m, err)
	})

	t.Run("one deadline for apply and listing", func(t *testing.T) {
		f, m := setup(t)
		// Each alone fits in the limit; together they do not.
		f.mu.Lock()
		f.applyDelay, f.listDelay = limit*2/3, limit*2/3
		f.mu.Unlock()
		start := time.Now()
		err := m.EndHold(ctx, []Shed{a, b}, limit)
		if took := time.Since(start); took > limit+limit/2 {
			t.Errorf("the recovery took %s, want at most about %s", took, limit)
		}
		failed(t, f, m, err)
	})

	t.Run("a table lost during the recovery", func(t *testing.T) {
		f, m := setup(t)
		f.mu.Lock()
		f.loseAfterApply = []string{"inet"}
		f.mu.Unlock()
		failed(t, f, m, m.EndHold(ctx, []Shed{a, b}, limit))
	})

	t.Run("a recovery that verifies ends the hold", func(t *testing.T) {
		f, m := setup(t)
		if err := m.EndHold(ctx, []Shed{a, b}, limit); err != nil {
			t.Fatal(err)
		}
		if m.Held() != "" || !m.Verified() || len(f.applies()) != 1 {
			t.Errorf("held %q, verified %v, %d applies", m.Held(), m.Verified(), len(f.applies()))
		}
	})
}

// Changed is signalled when the guarded sheds or the hold change.
func TestManagerChanged(t *testing.T) {
	ctx := context.Background()
	m := NewManager(testConfig(), &fakeRunner{}, Open)
	drained := func() bool {
		select {
		case <-m.Changed():
			return true
		default:
			return false
		}
	}
	for _, c := range []struct {
		name   string
		change func()
	}{
		{"upsert", func() { _ = m.Upsert(ctx, closedShed("v", "shed-tap-0", "172.30.0.2")) }},
		{"remove", func() { _ = m.Remove(ctx, "v") }},
		{"rebuild", func() { _ = m.Rebuild(ctx, nil) }},
		{"hold", func() { _, _ = m.Hold(ctx, nil, "x") }},
		{"endhold", func() { _ = m.EndHold(ctx, nil, time.Second) }},
	} {
		drained()
		c.change()
		if !drained() {
			t.Errorf("%s did not signal Changed", c.name)
		}
	}
	// An open shed's upsert changes nothing guarded and runs nothing.
	drained()
	_ = m.Upsert(ctx, Shed{Name: "o", Profile: Open})
	if drained() {
		t.Error("an open upsert signalled Changed")
	}
}

// A gated shed is watched like a none shed (M2, R6): the watch runs every
// second while one exists, and a flushed redirect, a removed gated element
// or a deleted table is reapplied.
func TestManagerGatedShedIsWatchedFast(t *testing.T) {
	ctx := context.Background()
	f := &fakeRunner{}
	m := NewManager(labConfig(), f, Open)
	g := Shed{Name: "g", TAP: "shed-tap-0", MAC: "02:fc:00:00:00:03", IP: "172.30.0.2", Profile: Gated}
	if err := m.Upsert(ctx, g); err != nil {
		t.Fatal(err)
	}
	if !m.FastWatch() || !m.Verified() {
		t.Fatalf("FastWatch %v, Verified %v; want both", m.FastWatch(), m.Verified())
	}
	if !strings.Contains(f.script, "jump to_gate") {
		t.Fatalf("the applied script has no redirect:\n%s", f.script)
	}
	for _, tc := range []struct {
		name   string
		tamper func()
		want   string
	}{
		{"inet deleted", func() { f.absent = map[string]bool{"inet": true} }, "table inet shed_lab_dev is missing"},
		{"redirect flushed", func() {
			f.tamper = map[string]string{"inet": strings.Replace(tableText(f.script, "inet"), "\t\tmeta l4proto tcp ct mark set ct mark & 0xf4ffffff | 0x04000000 dnat ip to 172.30.0.1:15000\n", "", 1)}
		}, "table inet shed_lab_dev differs"},
		{"gated port removed", func() {
			f.tamper = map[string]string{"bridge": strings.Replace(tableText(f.script, "bridge"), "\tset gated_ports {\n\t\ttype ifname\n\t\telements = { \"shed-tap-0\" }\n", "\tset gated_ports {\n\t\ttype ifname\n", 1)}
		}, "table bridge shed_lab_dev differs"},
	} {
		f.mu.Lock()
		tc.tamper()
		f.mu.Unlock()
		n := len(f.applies())
		repaired, err := m.Check(ctx, FastCheckLimit)
		if err != nil || !strings.Contains(repaired, tc.want) || len(f.applies()) != n+1 {
			t.Errorf("%s: repaired %q, %v, %d applies", tc.name, repaired, err, len(f.applies())-n)
		}
	}
	if err := m.Remove(ctx, "g"); err != nil {
		t.Fatal(err)
	}
	if m.FastWatch() {
		t.Error("the watch stays fast after the last gated shed went")
	}
}

// Two servers whose names give the same table name: the first holds the
// claim on it; the second touches no table (no apply, no repair, no
// teardown, no listing) and refuses every guarded change with 503, naming
// the table and its holder.
func TestManagerWithoutTheClaimTouchesNoTable(t *testing.T) {
	if runtime.GOOS != "linux" {
		t.Skip("the claim is Linux's")
	}
	ctx := context.Background()
	dir := filepath.Join(t.TempDir(), "locks")
	first := NewManager(Config{ServerName: "lab-dev", Bridge: "shed-br0", Gateway: "172.30.0.1"}, &fakeRunner{}, Open)
	if err := first.Claim(dir); err != nil {
		t.Fatalf("first claim: %v", err)
	}
	f := &fakeRunner{}
	second := NewManager(Config{ServerName: "lab_dev", Bridge: "shed-br0", Gateway: "172.30.0.1"}, f, Isolated)
	err := second.Claim(dir)
	if !errors.Is(err, ErrClaimed) || !strings.Contains(err.Error(), "shed_lab_dev") || !strings.Contains(err.Error(), `server "lab-dev"`) {
		t.Fatalf("second claim = %v, want the table and its holder", err)
	}
	if err := second.Rebuild(ctx, nil); !errors.Is(err, config.ErrNetworkEnforcementUnavailableSentinel) || !strings.Contains(err.Error(), "shed_lab_dev") {
		t.Errorf("rebuild with an isolated default = %v, want 503 naming the table", err)
	}
	if err := second.Upsert(ctx, guarded("a", "shed-tap-0", "172.30.0.2")); !errors.Is(err, config.ErrNetworkEnforcementUnavailableSentinel) {
		t.Errorf("upsert = %v, want 503", err)
	}
	if _, err := second.Check(ctx, FastCheckLimit); !errors.Is(err, config.ErrNetworkEnforcementUnavailableSentinel) {
		t.Errorf("check = %v, want 503", err)
	}
	if err := second.Teardown(ctx); err != nil {
		t.Errorf("teardown = %v", err)
	}
	if _, err := second.Hold(ctx, []Shed{guarded("a", "shed-tap-0", "172.30.0.2")}, "test"); !errors.Is(err, config.ErrNetworkEnforcementUnavailableSentinel) {
		t.Errorf("hold = %v, want 503", err)
	}
	if f.count() != 0 {
		t.Errorf("the server without the claim ran nft %d times: %v", f.count(), f.calls)
	}
	// Once the first lets it go, a server of that table name may take it.
	first.ReleaseClaim()
	if err := second.Claim(dir); err != nil || second.Unclaimed() != "" {
		t.Errorf("claim after the release = %v", err)
	}
}

// The claim's directory must be the user's own and writable by no one else.
func TestClaimRefusesAnUnsafeDirectory(t *testing.T) {
	if runtime.GOOS != "linux" {
		t.Skip("the claim is Linux's")
	}
	dir := filepath.Join(t.TempDir(), "locks")
	if err := os.Mkdir(dir, 0o777); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(dir, 0o777); err != nil {
		t.Fatal(err)
	}
	if _, err := ClaimTables(dir, "shed_x", "x"); err == nil || errors.Is(err, ErrClaimed) {
		t.Errorf("claim in a world-writable directory = %v, want refused", err)
	}
	link := filepath.Join(t.TempDir(), "link")
	if err := os.Symlink(t.TempDir(), link); err != nil {
		t.Fatal(err)
	}
	if _, err := ClaimTables(link, "shed_x", "x"); err == nil {
		t.Error("claim through a symlinked directory accepted")
	}
}

// The kept tables' TAPs are held from the listing as found: a reset of the
// granting sets that fails (or a listing after it) still leaves them held.
func TestManagerHoldKeepsTheFenceTAPsWhenTheResetFails(t *testing.T) {
	ctx := context.Background()
	kept, err := Render(testConfig(), []Shed{guarded("a", "shed-tap-0", "172.30.0.2"), closedShed("x", "shed-tap-7", "172.30.0.9")})
	if err != nil {
		t.Fatal(err)
	}
	f := &fakeRunner{installed: true, script: kept, applyErr: errors.New("nft: reset refused")}
	m := NewManager(testConfig(), f, Open)
	if _, err := m.Hold(ctx, []Shed{guarded("a", "shed-tap-0", "172.30.0.2")}, "shed x could not be read"); err == nil {
		t.Fatal("Hold with a failing reset = nil")
	}
	if got := strings.Join(m.HeldTAPs(), ","); got != "shed-tap-0,shed-tap-7" {
		t.Errorf("held TAPs after a failed reset = %q, want x's TAP among them", got)
	}
	if got := strings.Join(m.FenceTAPs(), ","); got != "shed-tap-0,shed-tap-7" {
		t.Errorf("fence TAPs after a failed reset = %q", got)
	}
}

// Tables another server owns (its identity in the owner file beside the
// claim) are not this server's to touch while they exist, even with the
// claim free (that server stopped; its VMs may still run): the claim is
// refused, naming both identities and the fix, and no table is touched.
// Once the tables are gone, the claim is taken and the owner rewritten.
func TestManagerRefusesTablesAnotherServerOwns(t *testing.T) {
	if runtime.GOOS != "linux" {
		t.Skip("the claim is Linux's")
	}
	ctx := context.Background()
	dir := filepath.Join(t.TempDir(), "locks")
	first := NewManager(Config{ServerName: "lab-dev", Owner: "aaaaaaaaaaaaaaaa"}, &fakeRunner{}, Open)
	if err := first.Claim(dir); err != nil {
		t.Fatal(err)
	}
	first.ReleaseClaim() // the first server stops; its tables stay
	if got, _ := readOwner(dir, "shed_lab_dev"); got != "aaaaaaaaaaaaaaaa" {
		t.Fatalf("owner after the first claim = %q", got)
	}
	kept, err := Render(Config{ServerName: "lab_dev", Bridge: "shed-br0", Gateway: "172.30.0.1"}, []Shed{guarded("a", "shed-tap-0", "172.30.0.2")})
	if err != nil {
		t.Fatal(err)
	}
	f := &fakeRunner{installed: true, script: kept}
	second := NewManager(Config{ServerName: "lab_dev", Bridge: "shed-br0", Gateway: "172.30.0.1", Owner: "bbbbbbbbbbbbbbbb"}, f, Isolated)
	err = second.Claim(dir)
	var owned *OwnedError
	if !errors.As(err, &owned) || !errors.Is(err, ErrClaimed) {
		t.Fatalf("claim of tables another server owns = %v", err)
	}
	for _, want := range []string{"aaaaaaaaaaaaaaaa", "bbbbbbbbbbbbbbbb", "shed-server network teardown --config", "shed_lab_dev.owner"} {
		if !strings.Contains(err.Error(), want) {
			t.Errorf("refusal %q does not say %q", err, want)
		}
	}
	if err := second.Rebuild(ctx, []Shed{guarded("b", "shed-tap-1", "172.30.0.3")}); !errors.Is(err, config.ErrNetworkEnforcementUnavailableSentinel) {
		t.Errorf("rebuild = %v, want 503", err)
	}
	for _, c := range f.calls {
		if c.args[0] == "-f" {
			t.Errorf("a table was changed: %v", c.args)
		}
	}
	if got, _ := readOwner(dir, "shed_lab_dev"); got != "aaaaaaaaaaaaaaaa" {
		t.Errorf("the owner was rewritten to %q", got)
	}
	// A teardown's --force takes them.
	third := NewManager(Config{ServerName: "lab_dev", Owner: "bbbbbbbbbbbbbbbb"}, f, Open)
	if err := third.ClaimOverriding(dir); err != nil {
		t.Fatalf("claim overriding = %v", err)
	}
	third.ReleaseClaim()
	// Gone tables are nobody's: the claim is taken and the owner is this
	// server.
	if err := writeOwner(dir, "shed_lab_dev", "aaaaaaaaaaaaaaaa"); err != nil {
		t.Fatal(err)
	}
	gone := &fakeRunner{}
	fourth := NewManager(Config{ServerName: "lab_dev", Owner: "bbbbbbbbbbbbbbbb"}, gone, Open)
	if err := fourth.Claim(dir); err != nil {
		t.Fatalf("claim with the tables gone = %v", err)
	}
	if got, _ := readOwner(dir, "shed_lab_dev"); got != "bbbbbbbbbbbbbbbb" {
		t.Errorf("owner after the claim = %q", got)
	}
}

func TestOwnerIdentity(t *testing.T) {
	a, b := OwnerIdentity("/var/lib/shed-a"), OwnerIdentity("/var/lib/shed-b")
	if len(a) != 16 || a == b || OwnerIdentity("/var/lib/shed-a/") != a {
		t.Errorf("identities %q %q", a, b)
	}
}

// A server with open sheds only (and an open default) installs its tables:
// every open shed's address is bound. Each open shed's create and delete
// re-applies the whole set, and the last one's removal deletes the tables.
func TestManagerOpenOnlyServerBindsItsSheds(t *testing.T) {
	f := &fakeRunner{}
	m := NewManager(testConfig(), f, Open)
	ctx := context.Background()
	a, b := openShed("a", "shed-tap-0", "172.30.0.2"), openShed("b", "shed-tap-1", "172.30.0.3")
	if err := m.Rebuild(ctx, []Shed{a, b}); err != nil {
		t.Fatal(err)
	}
	if !m.Needed() || !f.installed || len(m.Guarded()) != 0 {
		t.Fatalf("open-only rebuild: needed %v, installed %v, guarded %v", m.Needed(), f.installed, m.Guarded())
	}
	for _, s := range []Shed{a, b} {
		if err := m.OpenBinding(s.Name); err != nil {
			t.Errorf("binding of %s = %v", s.Name, err)
		}
		if !strings.Contains(f.lastApply(t), fmt.Sprintf("%q . %s . %s", s.TAP, s.MAC, s.IP)) {
			t.Errorf("%s not bound:\n%s", s.Name, f.lastApply(t))
		}
	}
	if err := m.OpenBinding("c"); err == nil {
		t.Error("a shed with no entry is bound")
	}
	if repaired, err := m.Check(ctx, SlowCheckLimit); repaired != "" || err != nil {
		t.Errorf("quiet check = %q, %v", repaired, err)
	}
	// A deleted table is repaired by the watch, as a guarded shed's is.
	f.absent = map[string]bool{"bridge": true}
	if repaired, err := m.Check(ctx, SlowCheckLimit); repaired == "" || err != nil {
		t.Errorf("check with the bridge table gone = %q, %v", repaired, err)
	}
	c := openShed("c", "shed-tap-2", "172.30.0.4")
	if err := m.Upsert(ctx, c); err != nil {
		t.Fatal(err)
	}
	if err := m.OpenBinding("c"); err != nil || !strings.Contains(f.lastApply(t), "172.30.0.4") {
		t.Errorf("upsert of an open shed: binding %v\n%s", err, f.lastApply(t))
	}
	for _, name := range []string{"a", "c"} {
		if err := m.Remove(ctx, name); err != nil {
			t.Fatal(err)
		}
	}
	if strings.Contains(f.lastApply(t), "172.30.0.2") || !strings.Contains(f.lastApply(t), "172.30.0.3") || m.OpenBinding("a") == nil {
		t.Errorf("after removing a and c:\n%s", f.lastApply(t))
	}
	if err := m.Remove(ctx, "b"); err != nil {
		t.Fatal(err)
	}
	if got := f.lastApply(t); got != RenderTeardown(testConfig().ServerName) || f.installed || m.Needed() {
		t.Errorf("last apply = %q (installed %v), want the teardown", got, f.installed)
	}
}

// When an open shed's binding cannot be applied (no nft, an apply that
// fails, a listing that cannot vouch for it), OpenBinding says why, and the
// next successful apply binds it. A server whose tables hold open bindings
// only is quiet about nft missing (nothing to repair, nothing to set down);
// one with a guarded shed is not.
func TestManagerOpenBindingMissing(t *testing.T) {
	ctx := context.Background()
	o := openShed("o", "shed-tap-0", "172.30.0.2")

	t.Run("no nft", func(t *testing.T) {
		f := &fakeRunner{missing: true}
		m := NewManager(testConfig(), f, Open)
		err := m.Rebuild(ctx, []Shed{o})
		if !errors.Is(err, config.ErrNetworkEnforcementUnavailableSentinel) || !strings.Contains(err.Error(), "nft is not installed") {
			t.Errorf("rebuild without nft = %v", err)
		}
		for name, err := range map[string]error{"binding": m.OpenBinding("o"), "available": m.BindingsAvailable()} {
			if err == nil || !strings.Contains(err.Error(), "nft is not installed") {
				t.Errorf("%s without nft = %v", name, err)
			}
		}
		if repaired, err := m.Check(ctx, SlowCheckLimit); repaired != "" || err != nil {
			t.Errorf("open-only check without nft = %q, %v; want quiet", repaired, err)
		}
		if err := m.Remove(ctx, "o"); err != nil {
			t.Errorf("open remove without nft = %v", err)
		}
		if f.count() != 0 {
			t.Errorf("%d nft calls without nft", f.count())
		}
		// Control: with a guarded shed, the same check is an error.
		g := NewManager(testConfig(), &fakeRunner{missing: true}, Open)
		_ = g.Rebuild(ctx, []Shed{o, guarded("a", "shed-tap-1", "172.30.0.3")})
		if _, err := g.Check(ctx, SlowCheckLimit); !errors.Is(err, config.ErrNetworkEnforcementUnavailableSentinel) {
			t.Errorf("check without nft and a guarded shed = %v, want the enforcement error", err)
		}
	})

	t.Run("apply fails", func(t *testing.T) {
		f := &fakeRunner{applyErr: errors.New("exit status 1")}
		m := NewManager(testConfig(), f, Open)
		if err := m.Upsert(ctx, o); !errors.Is(err, config.ErrNetworkEnforcementUnavailableSentinel) {
			t.Errorf("upsert with a failing nft = %v", err)
		}
		if err := m.OpenBinding("o"); err == nil || !strings.Contains(err.Error(), "boom") {
			t.Errorf("binding after a failed apply = %v, want nft's error", err)
		}
		// The watch repairs it, and then it is bound.
		f.applyErr = nil
		if repaired, err := m.Check(ctx, SlowCheckLimit); repaired == "" || err != nil {
			t.Errorf("repair = %q, %v", repaired, err)
		}
		if err := m.OpenBinding("o"); err != nil {
			t.Errorf("binding after the repair = %v", err)
		}
		// A later failed apply (another shed's) unbinds it until a success:
		// the kernel may hold an older rule set.
		f.applyErr = errors.New("exit status 1")
		_ = m.Upsert(ctx, openShed("p", "shed-tap-1", "172.30.0.3"))
		if err := m.OpenBinding("o"); err == nil {
			t.Error("bound after a failed apply")
		}
	})

	t.Run("listing cannot vouch", func(t *testing.T) {
		f := &fakeRunner{listFailsAfterApply: true}
		m := NewManager(testConfig(), f, Open)
		if err := m.Upsert(ctx, o); err != nil {
			t.Fatal(err)
		}
		if err := m.OpenBinding("o"); err == nil || !strings.Contains(err.Error(), "could not be listed") {
			t.Errorf("binding with no listing = %v", err)
		}
	})

	t.Run("another server's table name", func(t *testing.T) {
		m := NewManager(testConfig(), &fakeRunner{}, Open)
		m.mu.Lock()
		m.unclaimed = "another server holds table " + testTable
		m.mu.Unlock()
		_ = m.Upsert(ctx, o)
		if err := m.OpenBinding("o"); err == nil || !strings.Contains(err.Error(), "another server") {
			t.Errorf("binding while unclaimed = %v", err)
		}
	})
}

// An open shed whose record cannot be rendered (a TAP, MAC or address that
// is not one) gets no binding, and does not stop the guarded sheds' rules
// (or the other open sheds' bindings) from applying.
func TestManagerInvalidOpenShedDoesNotBlockTheRest(t *testing.T) {
	f := &fakeRunner{}
	m := NewManager(testConfig(), f, Open)
	ctx := context.Background()
	bad := Shed{Name: "bad", TAP: `x" accept;`, MAC: "02:fc:00:00:00:09", IP: "172.30.0.9", Profile: Open}
	if err := m.Rebuild(ctx, []Shed{guarded("a", "shed-tap-0", "172.30.0.2"), openShed("o", "shed-tap-1", "172.30.0.3"), bad}); err != nil {
		t.Fatalf("rebuild with an invalid open shed = %v", err)
	}
	if !strings.Contains(f.lastApply(t), "172.30.0.2") || m.OpenBinding("o") != nil {
		t.Errorf("the rest did not apply:\n%s", f.lastApply(t))
	}
	if m.OpenBinding("bad") == nil || strings.Contains(f.lastApply(t), "172.30.0.9") {
		t.Error("an invalid open shed is bound")
	}
	if err := m.Upsert(ctx, bad); !errors.Is(err, config.ErrNetworkEnforcementUnavailableSentinel) {
		t.Errorf("upsert of an invalid open shed = %v", err)
	}
	if !strings.Contains(f.lastApply(t), "172.30.0.2") {
		t.Error("the refused upsert changed the applied set")
	}
}

// Tables kept at a held start that bind open sheds still vouch for each
// readable guarded shed (verifyKeptShed renders the open rules when the
// kept bridge table has the open sets), and for one with no open shed in
// the readable records.
func TestManagerHoldOverTablesWithOpenBindings(t *testing.T) {
	ctx := context.Background()
	sheds := []Shed{guarded("a", "shed-tap-0", "172.30.0.2"), openShed("o", "shed-tap-1", "172.30.0.3")}
	kept, err := Render(testConfig(), sheds)
	if err != nil {
		t.Fatal(err)
	}
	for name, readable := range map[string][]Shed{"with the open shed": sheds, "guarded only": sheds[:1]} {
		f := &fakeRunner{installed: true, script: kept}
		m := NewManager(testConfig(), f, Open)
		res, err := m.Hold(ctx, readable, "a test hold")
		if err != nil || !res.TablesKept || len(res.Unverified) != 0 {
			t.Errorf("%s: hold = %+v, %v; want kept with every guarded shed verified", name, res, err)
		}
		// The open shed's TAP is not among those set down when the held
		// tables change.
		if got := strings.Join(m.HeldTAPs(), ","); got != "shed-tap-0" {
			t.Errorf("%s: held TAPs = %q", name, got)
		}
	}
	// Control: a kept table whose open rules are not the current ones (here,
	// its from_open lacks the MAC check) does not vouch for a guarded shed.
	stale := strings.Replace(kept, "\t\tether type ip6 iifname . ether saddr @open_port_mac accept\n", "", 1)
	if stale == kept {
		t.Fatal("control: nothing replaced")
	}
	m := NewManager(testConfig(), &fakeRunner{installed: true, script: stale}, Open)
	if res, _ := m.Hold(ctx, sheds, "a test hold"); len(res.Unverified) != 1 {
		t.Errorf("hold over stale open rules = %+v, want the guarded shed unverified", res)
	}
}

// ProbeBindings (shed-server doctor's line) reads the host as it is: no nft,
// the table absent, applied with open sheds bound or with none, and a
// listing that fails another way. A table that is there but does not bind
// as this server renders it is a Problem: a chain missing, flushed or
// unhooked, a rule of the binding's chains changed in place (made
// permissive, its bridge changed, moved), and an expected open shed's TAP,
// MAC or address missing from any set that holds it. Each has its control:
// the complete table has none, with a gated shed in it too. It never
// applies anything.
func TestProbeBindings(t *testing.T) {
	ctx := context.Background()
	cfg := withGate(testConfig())
	o, p := openShed("o", "shed-tap-1", "172.30.0.3"), openShed("p", "shed-tap-2", "172.30.0.4")
	if pr := ProbeBindings(ctx, &fakeRunner{missing: true}, cfg, nil); pr.NFT || pr.Present {
		t.Errorf("no nft = %+v", pr)
	}
	if pr := ProbeBindings(ctx, &fakeRunner{}, cfg, nil); !pr.NFT || pr.Present || pr.Err != nil {
		t.Errorf("absent = %+v", pr)
	}
	gatedShed := Shed{Name: "g", TAP: "shed-tap-5", MAC: "02:fc:00:00:00:07", IP: "172.30.0.7", Profile: Gated}
	script, err := Render(cfg, []Shed{guarded("a", "shed-tap-0", "172.30.0.2"), gatedShed, o, p})
	if err != nil {
		t.Fatal(err)
	}
	f := &fakeRunner{installed: true, script: script}
	if pr := ProbeBindings(ctx, f, cfg, []Shed{o, p}); !pr.Present || strings.Join(pr.OpenTAPs, ",") != "shed-tap-1,shed-tap-2" || pr.Err != nil || pr.Problem != "" {
		t.Errorf("applied (control) = %+v", pr)
	}
	guardedOnly, err := Render(cfg, []Shed{guarded("a", "shed-tap-0", "172.30.0.2")})
	if err != nil {
		t.Fatal(err)
	}
	if pr := ProbeBindings(ctx, &fakeRunner{installed: true, script: guardedOnly}, cfg, nil); !pr.Present || len(pr.OpenTAPs) != 0 || pr.Problem != "" {
		t.Errorf("applied with no open shed (control) = %+v", pr)
	}
	// A running open shed the table does not bind (a table from before
	// open sheds were bound, or one flushed of its open rules).
	if pr := ProbeBindings(ctx, &fakeRunner{installed: true, script: guardedOnly}, cfg, []Shed{o}); pr.Problem == "" {
		t.Errorf("guarded-only table with a running open shed = %+v", pr)
	}
	q := openShed("q", "shed-tap-3", "172.30.0.5")
	if pr := ProbeBindings(ctx, f, cfg, []Shed{o, q}); !strings.Contains(pr.Problem, `set open_addr4 lacks "shed-tap-3" . 02:fc:00:00:00:05 . 172.30.0.5`) {
		t.Errorf("a running open shed missing from the table = %+v", pr)
	}
	// Rendered for another bridge, the same tables do not bind this one's.
	other := cfg
	other.Bridge = "other-br0"
	if pr := ProbeBindings(ctx, f, other, []Shed{o, p}); !strings.Contains(pr.Problem, "rule 1 is") || !strings.Contains(pr.Problem, "other-br0") {
		t.Errorf("tables of another bridge = %+v", pr)
	}
	for _, tc := range []struct{ name, family, from, to, want string }{
		{"pre unhooked", "bridge", "\t\ttype filter hook prerouting priority filter; policy accept;\n\t\tmeta ibrname", "\t\tmeta ibrname", "chain pre is not hooked"},
		{"pre for another bridge", "bridge", `meta ibrname != "shed-br0" accept`, `meta ibrname != "other-br0" accept`, "chain pre rule 1 is"},
		{"no VLAN drop", "bridge", "\t\tether type { 8021q, 8021ad } drop\n", "", "chain pre has"},
		{"from_open flushed", "bridge", "\tchain from_open {\n\t\tether type arp jump verify_open_arp\n\t\tether type ip jump verify_open_ip\n\t\tether type ip6 iifname . ether saddr @open_port_mac accept\n\t\tdrop\n", "\tchain from_open {\n", "chain from_open has 0 rules"},
		{"verify_open_ip made permissive", "bridge", "\t\tiifname . ether saddr . ip saddr @open_addr4 accept\n", "\t\taccept\n", "chain verify_open_ip rule 1 is"},
		{"verify_open_arp without the sender MAC check", "bridge", " iifname . arp saddr ether . arp saddr ip @open_addr4 accept", " accept", "chain verify_open_arp rule 1 is"},
		{"no jump to from_open", "bridge", "\t\tiifname @open_ports jump from_open\n", "", "chain pre has"},
		{"other-port drops swapped for accepts", "bridge", "\t\tether type ip ip saddr @open_ip4 drop\n", "\t\tether type ip ip saddr @open_ip4 accept\n", "chain pre rule 10 is"},
		{"egress for another bridge", "bridge", `meta obrname "shed-br0" jump to_open`, `meta obrname "other-br0" jump to_open`, "chain post rule 1 is"},
		{"to_open made an accept", "bridge", "\t\t" + openDeliverMAC + "\n", "\t\taccept\n", "chain to_open rule 1 is"},
		{"post unhooked", "bridge", "\t\ttype filter hook postrouting priority filter; policy accept;\n\t\tmeta obrname", "\t\tmeta obrname", "chain post is not hooked"},
		{"inet input unhooked", "inet", "\tchain input {\n\t\ttype filter hook input priority filter; policy accept;\n", "\tchain input {\n", "chain input is not hooked"},
		{"inet open TAP drop gone", "inet", "\t\tiifname @open_ports drop\n\t\tiifname != \"shed-br0\" ip saddr @guarded4 drop\n\t\tiifname != \"shed-br0\" ip saddr @open4 drop\n\t\tiifname \"shed-br0\" ip saddr @gated4 jump gated_in", "\t\tiifname != \"shed-br0\" ip saddr @guarded4 drop\n\t\tiifname != \"shed-br0\" ip saddr @open4 drop\n\t\tiifname \"shed-br0\" ip saddr @gated4 jump gated_in", "chain input has"},
		{"inet foreign drop for another bridge", "inet", `iifname != "shed-br0" ip saddr @open4 drop`, `iifname != "other-br0" ip saddr @open4 drop`, "chain input rule 4 is"},
		{"tuple gone", "bridge", `"shed-tap-1" . 02:fc:00:00:00:03 . 172.30.0.3, `, "", `set open_addr4 lacks "shed-tap-1"`},
		{"MAC gone", "bridge", "02:fc:00:00:00:03, ", "", "set open_macs lacks 02:fc:00:00:00:03"},
		{"inet address gone", "inet", "\tset open4 {\n\t\ttype ipv4_addr\n\t\telements = { 172.30.0.3, 172.30.0.4 }", "\tset open4 {\n\t\ttype ipv4_addr\n\t\telements = { 172.30.0.4 }", "set open4 lacks 172.30.0.3"},
	} {
		text := tableText(script, tc.family)
		tampered := strings.Replace(text, tc.from, tc.to, 1)
		if tampered == text {
			t.Fatalf("%s: fixture does not match:\n%s", tc.name, text)
		}
		pr := ProbeBindings(ctx, &fakeRunner{installed: true, script: script, tamper: map[string]string{tc.family: tampered}}, cfg, []Shed{o, p})
		if !strings.Contains(pr.Problem, tc.want) {
			t.Errorf("%s: problem %q, want %q", tc.name, pr.Problem, tc.want)
		}
	}
	if pr := ProbeBindings(ctx, &fakeRunner{installed: true, script: script, absent: map[string]bool{"inet": true}}, cfg, []Shed{o}); !strings.Contains(pr.Problem, "table inet "+TableName(cfg.ServerName)+" is missing") {
		t.Errorf("inet table gone = %+v", pr)
	}
	if pr := ProbeBindings(ctx, &fakeRunner{listFailure: "Error: Operation not permitted"}, cfg, nil); !pr.NFT || pr.Present || pr.Err == nil {
		t.Errorf("listing refused = %+v", pr)
	}
	if len(f.applies()) != 0 {
		t.Error("the probe applied a rule set")
	}
}

// Losing nft at runtime (ruling 1): once an open shed's binding was applied
// and verified, a check that cannot verify it (nft gone) is an error on
// every tick, wrapping ErrBindingsUnverifiable, each numbered as a loss
// (LostAt); when nft is back the check applies the tables again and is
// quiet. The control: a server that never had a binding (nft missing from
// its start) is quiet.
func TestManagerCheckAfterNFTIsLost(t *testing.T) {
	ctx := context.Background()
	o := openShed("o", "shed-tap-1", "172.30.0.3")
	f := &fakeRunner{}
	m := NewManager(testConfig(), f, Open)
	if err := m.Rebuild(ctx, []Shed{o}); err != nil {
		t.Fatal(err)
	}
	at, err := m.VerifyOpenBinding(ctx, "o")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := m.Check(ctx, SlowCheckLimit); err != nil || m.LostAt() != 0 {
		t.Fatalf("check with nft = %v (lost at %d)", err, m.LostAt())
	}
	f.mu.Lock()
	f.missing = true
	f.mu.Unlock()
	var last uint64
	for tick := 0; tick < 3; tick++ {
		_, err := m.Check(ctx, SlowCheckLimit)
		if !errors.Is(err, ErrBindingsUnverifiable) || !errors.Is(err, config.ErrNetworkEnforcementUnavailableSentinel) || !strings.Contains(err.Error(), "nft is not installed") {
			t.Fatalf("tick %d with nft gone = %v", tick, err)
		}
		if lost := m.LostAt(); lost <= at || lost <= last {
			t.Fatalf("tick %d: lost at %d, want past the verification (%d) and the last tick (%d)", tick, lost, at, last)
		}
		last = m.LostAt()
	}
	f.mu.Lock()
	f.missing = false
	f.mu.Unlock()
	n := len(f.applies())
	if repaired, err := m.Check(ctx, SlowCheckLimit); err != nil || repaired == "" || len(f.applies()) != n+1 {
		t.Errorf("check with nft back = %q, %v (%d applies)", repaired, err, len(f.applies())-n)
	}
	if again, err := m.VerifyOpenBinding(ctx, "o"); err != nil || again <= m.LostAt() {
		t.Errorf("verification after the repair = %d, %v; want one numbered after the loss (%d)", again, err, m.LostAt())
	}

	// Control: never bound (nft missing from the start): quiet.
	never := NewManager(testConfig(), &fakeRunner{missing: true}, Open)
	_ = never.Rebuild(ctx, []Shed{o})
	for tick := 0; tick < 2; tick++ {
		if _, err := never.Check(ctx, SlowCheckLimit); err != nil || never.LostAt() != 0 {
			t.Errorf("never-bound tick %d = %v (lost at %d)", tick, err, never.LostAt())
		}
	}
}

// loseDuringList records a loss of the bindings (MarkLost, as the bridge
// watch does, outside the apply slot) while a listing of family is read:
// the one after skip others.
type loseDuringList struct {
	*fakeRunner
	m      *Manager
	family string
	skip   int
	lost   uint64
}

func (r *loseDuringList) Run(ctx context.Context, stdin string, args ...string) ([]byte, error) {
	out, err := r.fakeRunner.Run(ctx, stdin, args...)
	if r.lost == 0 && len(args) > 3 && args[1] == "list" && args[3] == r.family {
		if r.skip == 0 {
			r.lost = r.m.MarkLost()
		}
		r.skip--
	}
	return out, err
}

// CodeRabbit (PR 544): a loss recorded while VerifyOpenBinding reads the
// kernel (on the listing of a binding in force, and on the listing after an
// apply again) outdates its answer: the answer is numbered before the read,
// so LostAt is past it. The control: a loss recorded before the call is
// before its answer.
func TestManagerVerifyOpenBindingLossDuringTheRead(t *testing.T) {
	ctx := context.Background()
	o := openShed("o", "shed-tap-1", "172.30.0.3")
	for _, tc := range []struct {
		name   string
		damage bool // the tables deleted first: the read is after an apply again
	}{
		{"binding in force", false},
		{"applied again", true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			f := &fakeRunner{}
			m := NewManager(testConfig(), f, Open)
			if err := m.Rebuild(ctx, []Shed{o}); err != nil {
				t.Fatal(err)
			}
			if tc.damage {
				f.mu.Lock()
				f.installed = false
				f.mu.Unlock()
			}
			// Applied again: the loss lands on the listing after the
			// apply, not on the first read that found the tables gone.
			r := &loseDuringList{fakeRunner: f, m: m, family: "bridge", skip: map[bool]int{true: 1}[tc.damage]}
			m.runner = r
			at, err := m.VerifyOpenBinding(ctx, "o")
			if err != nil {
				t.Fatal(err)
			}
			if r.lost == 0 || tc.damage && len(f.applies()) != 2 {
				t.Fatalf("no loss during the read, or no apply again (%d applies): the test's premise", len(f.applies()))
			}
			if m.LostAt() <= at {
				t.Errorf("verification %d, loss during its read %d: the loss does not outdate it", at, m.LostAt())
			}
		})
	}
	t.Run("loss before the call (control)", func(t *testing.T) {
		m := NewManager(testConfig(), &fakeRunner{}, Open)
		if err := m.Rebuild(ctx, []Shed{o}); err != nil {
			t.Fatal(err)
		}
		lost := m.MarkLost()
		at, err := m.VerifyOpenBinding(ctx, "o")
		if err != nil || at <= lost {
			t.Errorf("verification after the loss = %d, %v; want one numbered past it (%d)", at, err, lost)
		}
	})
}

// VerifyOpenBinding reads the kernel at every call: a table that is what the
// last apply left vouches for the shed with no apply (the control); one that
// was deleted, flushed or edited since is applied again and verified; one
// that cannot be applied again is a refusal, as are a shed with no binding,
// the rules held and no nft. A Manager's record of an earlier apply is never
// taken for the kernel's state.
func TestManagerVerifyOpenBinding(t *testing.T) {
	ctx := context.Background()
	a, o := guarded("a", "shed-tap-0", "172.30.0.2"), openShed("o", "shed-tap-1", "172.30.0.3")
	setup := func(t *testing.T) (*fakeRunner, *Manager) {
		t.Helper()
		f := &fakeRunner{}
		m := NewManager(testConfig(), f, Open)
		if err := m.Rebuild(ctx, []Shed{a, o}); err != nil {
			t.Fatal(err)
		}
		return f, m
	}
	t.Run("in force: no apply (control)", func(t *testing.T) {
		f, m := setup(t)
		n := len(f.applies())
		if _, err := m.VerifyOpenBinding(ctx, "o"); err != nil {
			t.Fatalf("verify = %v", err)
		}
		if len(f.applies()) != n {
			t.Errorf("a binding in force was applied again")
		}
	})
	for _, tc := range []struct {
		name   string
		damage func(f *fakeRunner)
	}{
		{"tables deleted", func(f *fakeRunner) { f.installed = false }},
		{"bridge table deleted", func(f *fakeRunner) { f.absent = map[string]bool{"bridge": true} }},
		{"from_open flushed", func(f *fakeRunner) {
			f.tamper = map[string]string{"bridge": strings.Replace(tableText(f.script, "bridge"), "\t\tether type ip6 iifname . ether saddr @open_port_mac accept\n", "", 1)}
		}},
		{"tuple removed", func(f *fakeRunner) {
			f.tamper = map[string]string{"bridge": strings.Replace(tableText(f.script, "bridge"), `elements = { "shed-tap-1" . 02:fc:00:00:00:03 . 172.30.0.3 }`, "", 1)}
		}},
	} {
		t.Run(tc.name+": applied again", func(t *testing.T) {
			f, m := setup(t)
			// The record still says in force: only the kernel says otherwise.
			if err := m.OpenBinding("o"); err != nil {
				t.Fatal(err)
			}
			f.mu.Lock()
			tc.damage(f)
			f.mu.Unlock()
			n := len(f.applies())
			if _, err := m.VerifyOpenBinding(ctx, "o"); err != nil {
				t.Fatalf("verify = %v", err)
			}
			if len(f.applies()) != n+1 || !strings.Contains(f.lastApply(t), `"shed-tap-1" . 02:fc:00:00:00:03 . 172.30.0.3`) {
				t.Errorf("not applied again with the binding (%d applies)", len(f.applies())-n)
			}
		})
		t.Run(tc.name+": cannot be applied again", func(t *testing.T) {
			f, m := setup(t)
			f.mu.Lock()
			tc.damage(f)
			f.applyErr = errors.New("exit status 1")
			f.mu.Unlock()
			if _, err := m.VerifyOpenBinding(ctx, "o"); err == nil {
				t.Fatal("a lost binding that could not be applied again was vouched for")
			}
		})
	}
	t.Run("applied again but still lacking it", func(t *testing.T) {
		f, m := setup(t)
		f.mu.Lock()
		f.installed = false
		f.loseAfterApply = []string{"bridge"}
		f.mu.Unlock()
		if _, err := m.VerifyOpenBinding(ctx, "o"); err == nil {
			t.Fatal("a table gone right after the apply was vouched for")
		}
	})
	t.Run("no binding, held, no nft", func(t *testing.T) {
		_, m := setup(t)
		if _, err := m.VerifyOpenBinding(ctx, "nobody"); err == nil || !strings.Contains(err.Error(), "no address binding") {
			t.Errorf("unknown shed = %v", err)
		}
		if _, err := m.Hold(ctx, []Shed{a, o}, "a test hold"); err != nil {
			t.Fatal(err)
		}
		if _, err := m.VerifyOpenBinding(ctx, "o"); err == nil || !strings.Contains(err.Error(), "held") {
			t.Errorf("held = %v", err)
		}
		gone := NewManager(testConfig(), &fakeRunner{missing: true}, Open)
		if _, err := gone.VerifyOpenBinding(ctx, "o"); err == nil || !strings.Contains(err.Error(), "nft is not installed") {
			t.Errorf("no nft = %v", err)
		}
	})
	// Neon 3: the gate's resolvers changed (SetGateUpstreams) after the
	// apply and before the Reapply that renders them: the live tables are
	// what that apply left, and are verified against the configuration it
	// rendered, not refused. The control: against the new configuration
	// the same listing does not verify.
	t.Run("resolvers changed since the apply: verified as applied", func(t *testing.T) {
		g := Shed{Name: "g", TAP: "shed-tap-5", MAC: "02:fc:00:00:00:07", IP: "172.30.0.7", Profile: Gated}
		f := &fakeRunner{}
		m := NewManager(withGate(testConfig()), f, Open)
		if err := m.Rebuild(ctx, []Shed{g, o}); err != nil {
			t.Fatal(err)
		}
		m.SetGateUpstreams([]netip.AddrPort{netip.MustParseAddrPort("192.0.2.53:53")})
		n := len(f.applies())
		if _, err := m.VerifyOpenBinding(ctx, "o"); err != nil || len(f.applies()) != n {
			t.Errorf("verify = %v with %d applies; want verified as applied, none", err, len(f.applies())-n)
		}
		f.mu.Lock()
		live := reference{bridge: tableText(f.script, "bridge"), inet: tableText(f.script, "inet")}
		f.mu.Unlock()
		if verifyShed(m.config(), o, live, countRules) == "" {
			t.Error("control: the listing verifies against the changed configuration too, so the case proves nothing")
		}
	})
	// Neon 3: a listing that is what the last apply left but does not
	// verify (here: its recorded configuration renders otherwise) is
	// applied again, then verified, not refused.
	t.Run("listing as applied but not verifying: applied again", func(t *testing.T) {
		f, m := setup(t)
		m.mu.Lock()
		m.refCfg.Bridge = "other-br0"
		m.mu.Unlock()
		n := len(f.applies())
		if _, err := m.VerifyOpenBinding(ctx, "o"); err != nil || len(f.applies()) != n+1 {
			t.Errorf("verify = %v with %d applies; want applied again once and verified", err, len(f.applies())-n)
		}
	})
	t.Run("each verification is numbered after the last loss", func(t *testing.T) {
		_, m := setup(t)
		a1, err := m.VerifyOpenBinding(ctx, "o")
		if err != nil {
			t.Fatal(err)
		}
		lost := m.MarkLost()
		a2, err := m.VerifyOpenBinding(ctx, "o")
		if err != nil || a1 >= lost || lost >= a2 || m.LostAt() != lost {
			t.Errorf("verification %d, loss %d, verification %d (%v); want them in that order", a1, lost, a2, err)
		}
	})
	t.Run("open names", func(t *testing.T) {
		_, m := setup(t)
		if got := strings.Join(m.OpenNames(), ","); got != "o" {
			t.Errorf("open names = %q", got)
		}
	})
}
