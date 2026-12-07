//go:build linux

package supervisor

import (
	"context"
	"errors"
	"fmt"
	"net/netip"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/charliek/shed/internal/config"
	"github.com/charliek/shed/internal/gate"
	"github.com/charliek/shed/internal/gate/control"
	"github.com/charliek/shed/internal/gate/policy"
)

const testValue = gate.Secret("sentinel-gate-value-0123456789")

// Plan 045 G10, P2: every push carries what Attach gives for each shed. A
// gate restarted while the server lives is given, on its replay, the
// values while they are loaded and "keep" while they are unknown; after a
// push that asked to keep, OnHeld is told the names the gate holds (none,
// for a new gate), which is how the server asks for a refresh.
func TestPushesCarryGateCredentials(t *testing.T) {
	w := newFakeWorld(t)
	cfg := w.config()
	var mu sync.Mutex
	loaded := true
	var held [][]string
	cred := []policy.Credential{{Name: "github", Placeholder: "shedgate_" + strings.Repeat("a", 32),
		Rules: []policy.CredentialRule{{Host: "api.example.test", Header: "Authorization", Scheme: policy.SchemeBearer}}}}
	cfg.Attach = func(sh *config.Shed) *control.ShedGate {
		mu.Lock()
		defer mu.Unlock()
		if sh.Name != "alpha" {
			return nil
		}
		g := &control.ShedGate{Credentials: cred}
		if loaded {
			g.Values = &gate.CredentialSet{Values: []gate.CredentialValue{{Name: "github", Value: testValue}}}
		} else {
			g.Values = &gate.CredentialSet{Keep: true}
		}
		return g
	}
	cfg.OnHeld = func(sh *config.Shed, names []string) {
		mu.Lock()
		held = append(held, names)
		mu.Unlock()
	}
	s := w.newSup(cfg)
	ctx := context.Background()
	if err := s.Add(ctx, addrA, shed("alpha")); err != nil {
		t.Fatal(err)
	}
	if err := s.Add(ctx, addrB, shed("bravo")); err != nil {
		t.Fatal(err)
	}
	first := w.current()
	values := func(be *fakeBackend) *gate.CredentialSet {
		be.mu.Lock()
		defer be.mu.Unlock()
		return be.sheds[addrA].Credentials
	}
	if v := values(first.be); v == nil || v.Keep || len(v.Values) != 1 || v.Values[0].Value != testValue {
		t.Fatalf("the gate was given %v", v)
	}
	first.be.mu.Lock()
	other := first.be.sheds[addrB]
	first.be.mu.Unlock()
	if other.Credentials != nil {
		t.Fatal("bravo was given alpha's values")
	}

	// The gate dies while the server lives: its replay carries the set.
	w.kill(first)
	eventually(t, "a new gate holding the state", func() bool {
		cur := w.current()
		return cur != first && s.Open() && strings.Join(cur.be.names(), ",") == "alpha,bravo"
	})
	if v := values(w.current().be); v == nil || v.Keep || len(v.Values) != 1 {
		t.Fatalf("the replay while loaded carries %v", v)
	}

	// Unknown values (as after a server restart): the replay asks to keep,
	// and OnHeld is told what the new gate holds: nothing.
	mu.Lock()
	loaded = false
	mu.Unlock()
	second := w.current()
	w.kill(second)
	eventually(t, "a third gate holding the state", func() bool {
		cur := w.current()
		return cur != second && s.Open() && strings.Join(cur.be.names(), ",") == "alpha,bravo"
	})
	if v := values(w.current().be); v == nil || !v.Keep {
		t.Fatalf("the replay while unknown carries %v", v)
	}
	eventually(t, "OnHeld after a push that asked to keep", func() bool {
		mu.Lock()
		defer mu.Unlock()
		return len(held) > 0
	})
	mu.Lock()
	last := held[len(held)-1]
	mu.Unlock()
	if len(last) != 0 {
		t.Fatalf("a new gate reported holding %v", last)
	}
	// No value in any log line.
	w.mu.Lock()
	logs := strings.Join(w.logs, "\n")
	w.mu.Unlock()
	if strings.Contains(logs, string(testValue)) {
		t.Fatal("a value in the log")
	}
}

// Plan 045 round 3 item 7: after an acknowledged push, OnPushed is told
// what Attach gave each shed whose state carried a list of values (never
// keep), on the first push and on a restarted gate's replay alike, so a
// push of them that failed before no longer counts.
func TestOnPushedAfterAcknowledgedValues(t *testing.T) {
	w := newFakeWorld(t)
	cfg := w.config()
	var mu sync.Mutex
	var pushed []string
	cfg.Attach = func(sh *config.Shed) *control.ShedGate {
		switch sh.Name {
		case "alpha":
			return &control.ShedGate{Values: &gate.CredentialSet{Values: []gate.CredentialValue{{Name: "github", Value: testValue}}}, Seq: 5}
		case "bravo":
			return &control.ShedGate{Values: &gate.CredentialSet{Keep: true}, Seq: 9}
		}
		return nil
	}
	cfg.OnPushed = func(sh *config.Shed, g *control.ShedGate) {
		mu.Lock()
		pushed = append(pushed, sh.Name)
		mu.Unlock()
		if g.Seq != 5 {
			t.Errorf("OnPushed for %s with seq %d", sh.Name, g.Seq)
		}
	}
	got := func() []string {
		mu.Lock()
		defer mu.Unlock()
		return append([]string(nil), pushed...)
	}
	s := w.newSup(cfg)
	ctx := context.Background()
	if err := s.Add(ctx, addrA, shed("alpha")); err != nil {
		t.Fatal(err)
	}
	if err := s.Add(ctx, addrB, shed("bravo")); err != nil {
		t.Fatal(err)
	}
	if p := strings.Join(got(), ","); p != "alpha,alpha" {
		t.Fatalf("OnPushed after two pushes: %q", p)
	}
	first := w.current()
	w.kill(first)
	eventually(t, "the replay's OnPushed", func() bool { return len(got()) == 3 })
	if p := strings.Join(got(), ","); p != "alpha,alpha,alpha" {
		t.Fatalf("OnPushed after the replay: %q", p)
	}
}

// Plan 045 round 3 item 3 (plan 043 Q2: the gate outlives the server): once
// the supervisor is closed, Remove refuses (503, the address kept) and
// never pushes or stops the gate.
func TestRemoveAfterCloseLeavesTheGate(t *testing.T) {
	w := newFakeWorld(t)
	s := w.newSup(w.config())
	ctx := context.Background()
	if err := s.Add(ctx, addrA, shed("alpha")); err != nil {
		t.Fatal(err)
	}
	g := w.current()
	s.Close()
	err := s.Remove(ctx, addrA)
	if !errors.Is(err, config.ErrNetworkEnforcementUnavailableSentinel) {
		t.Fatalf("Remove after Close = %v, want 503", err)
	}
	if _, signals := w.count(); len(signals) != 0 {
		t.Errorf("the gate was signalled: %v", signals)
	}
	select {
	case <-g.exited:
		t.Error("the gate exited")
	default:
	}
	if names := strings.Join(g.be.names(), ","); names != "alpha" {
		t.Errorf("the gate holds %q after Remove on a closed supervisor", names)
	}
}

// Plan 045 round 4 item 2 (plan 043 Q2): a caller's cancel never becomes
// a gate failure. An Add whose context is cancelled once the push is
// acknowledged (in OnPushed, before the status read for a keep shed)
// returns nil and leaves the gate running; an Add with a context already
// cancelled pushes all the same.
func TestCancelledCallerLeavesTheGate(t *testing.T) {
	w := newFakeWorld(t)
	cfg := w.config()
	cfg.Attach = func(sh *config.Shed) *control.ShedGate {
		if sh.Name == "bravo" {
			return &control.ShedGate{Values: &gate.CredentialSet{Keep: true}}
		}
		return &control.ShedGate{Values: &gate.CredentialSet{Values: []gate.CredentialValue{{Name: "github", Value: testValue}}}, Seq: 1}
	}
	ctx, cancel := context.WithCancel(context.Background())
	cfg.OnPushed = func(*config.Shed, *control.ShedGate) { cancel() }
	s := w.newSup(cfg)
	if err := s.Add(context.Background(), addrB, shed("bravo")); err != nil {
		t.Fatal(err)
	}
	g := w.current()
	if err := s.Add(ctx, addrA, shed("alpha")); err != nil {
		t.Fatalf("Add whose caller cancelled after the ack = %v", err)
	}
	dead, deadCancel := context.WithCancel(context.Background())
	deadCancel()
	if err := s.Add(dead, netip.MustParseAddr("172.30.0.9"), shed("charlie")); err != nil {
		t.Fatalf("Add with a cancelled context = %v", err)
	}
	time.Sleep(100 * time.Millisecond) // a connection ended would fail the gate by now
	if _, signals := w.count(); len(signals) != 0 {
		t.Errorf("the gate was signalled: %v", signals)
	}
	if w.current() != g || !s.Open() {
		t.Error("the gate was replaced or the gated sheds closed")
	}
	select {
	case <-g.exited:
		t.Error("the gate exited")
	default:
	}
	if w.logged("could not be read") {
		t.Error("the status read after the push failed")
	}
}

// Plan 045 round 4 item 7: Replace and SetExtraArgs, like Add, Hold and
// Remove, change nothing once the supervisor is closed: Replace is 503, and
// new resolvers never restart the gate.
func TestReplaceAndSetExtraArgsAfterClose(t *testing.T) {
	w := newFakeWorld(t)
	s := w.newSup(w.config())
	ctx := context.Background()
	if err := s.Add(ctx, addrA, shed("alpha")); err != nil {
		t.Fatal(err)
	}
	g := w.current()
	s.Close()
	if err := s.Replace(ctx, nil); !errors.Is(err, config.ErrNetworkEnforcementUnavailableSentinel) {
		t.Fatalf("Replace after Close = %v, want 503", err)
	}
	s.SetExtraArgs([]string{"--upstream", "192.0.2.53:53"})
	if _, signals := w.count(); len(signals) != 0 {
		t.Errorf("the gate was signalled: %v", signals)
	}
	select {
	case <-g.exited:
		t.Error("the gate exited")
	default:
	}
	if names := strings.Join(g.be.names(), ","); names != "alpha" {
		t.Errorf("the gate holds %q", names)
	}
}

// Plan 045 round 4 item 4 (FC side): a shed the gate refused (its policy
// not loaded) holds none of the values its state carried: OnPushed is not
// told of it, while a shed loaded in the same push is.
func TestOnPushedNotForARefusedShed(t *testing.T) {
	w := newFakeWorld(t)
	w.be = func() *fakeBackend {
		return &fakeBackend{refuse: map[netip.Addr]string{addrA: "policy: refused"}}
	}
	cfg := w.config()
	cfg.Attach = func(sh *config.Shed) *control.ShedGate {
		return &control.ShedGate{Values: &gate.CredentialSet{Values: []gate.CredentialValue{{Name: "github", Value: testValue}}}, Seq: 2}
	}
	var mu sync.Mutex
	var pushed []string
	cfg.OnPushed = func(sh *config.Shed, _ *control.ShedGate) {
		mu.Lock()
		pushed = append(pushed, sh.Name)
		mu.Unlock()
	}
	s := w.newSup(cfg)
	ctx := context.Background()
	if err := s.Add(ctx, addrA, shed("alpha")); err != nil {
		t.Fatal(err)
	}
	if err := s.Add(ctx, addrB, shed("bravo")); err != nil {
		t.Fatal(err)
	}
	mu.Lock()
	defer mu.Unlock()
	if p := strings.Join(pushed, ","); p != "bravo" {
		t.Fatalf("OnPushed for %q, want bravo alone", p)
	}
}

// Plan 045 round 5 item 8: a caller's deadline no longer bounds a call
// to the gate (only its steps' own limits do), so Close is bounded itself:
// from its start no call starts work (an Add refuses at once, without
// waiting for the lock), and a call under way is waited for CloseWait at
// most; past it Close returns with the gate running and its connection
// open, and the call under way ends as it would have.
func TestCloseIsBoundedByACallUnderWay(t *testing.T) {
	w := newFakeWorld(t)
	cfg := w.config()
	cfg.AckTimeout = 3 * time.Second
	cfg.CloseWait = 200 * time.Millisecond
	s := w.newSup(cfg)
	if err := s.Add(context.Background(), addrA, shed("alpha")); err != nil {
		t.Fatal(err)
	}
	g := w.current()
	block := make(chan struct{})
	g.be.mu.Lock()
	g.be.block = block
	g.be.mu.Unlock()
	ctx, cancel := context.WithTimeout(context.Background(), 100*time.Millisecond)
	defer cancel()
	added := make(chan error, 1)
	go func() { added <- s.Add(ctx, netip.MustParseAddr("172.30.0.7"), shed("charlie")) }()
	eventually(t, "the push under way", func() bool {
		if s.mu.TryLock() {
			s.mu.Unlock()
			return false
		}
		return true
	})
	start := time.Now()
	s.Close()
	if d := time.Since(start); d > 2*time.Second {
		t.Fatalf("Close took %s with CloseWait 200ms", d)
	}
	if !w.logged("still under way") {
		t.Error("the bounded wait was not logged")
	}
	refused := make(chan error, 1)
	go func() { refused <- s.Add(context.Background(), netip.MustParseAddr("172.30.0.8"), shed("delta")) }()
	select {
	case err := <-refused:
		if !errors.Is(err, config.ErrNetworkEnforcementUnavailableSentinel) {
			t.Fatalf("Add after Close = %v, want 503", err)
		}
	case <-time.After(time.Second):
		t.Fatal("an Add after Close waited for the call under way")
	}
	close(block)
	if err := <-added; err != nil {
		t.Fatalf("the Add under way (its deadline long past) = %v", err)
	}
	if _, signals := w.count(); len(signals) != 0 {
		t.Errorf("the gate was signalled: %v", signals)
	}
	select {
	case <-g.exited:
		t.Error("the gate exited")
	default:
	}
}

// Branch re-review G1 (FC side): a state that withheld a shed's gate
// credentials is reported (OnPushed, Withheld) only once the gate
// acknowledged it, and not for a shed the gate refused (whose old state
// the server cannot count as gone by that push).
func TestOnPushedForAcknowledgedWithholding(t *testing.T) {
	w := newFakeWorld(t)
	w.be = func() *fakeBackend {
		return &fakeBackend{refuse: map[netip.Addr]string{addrA: "policy: refused"}}
	}
	cfg := w.config()
	cfg.Attach = func(sh *config.Shed) *control.ShedGate {
		return &control.ShedGate{Withheld: true}
	}
	var mu sync.Mutex
	var pushed []string
	cfg.OnPushed = func(sh *config.Shed, g *control.ShedGate) {
		mu.Lock()
		pushed = append(pushed, fmt.Sprintf("%s:%v", sh.Name, g.Withheld))
		mu.Unlock()
	}
	s := w.newSup(cfg)
	ctx := context.Background()
	if err := s.Add(ctx, addrA, shed("alpha")); err != nil {
		t.Fatal(err)
	}
	if err := s.Add(ctx, addrB, shed("bravo")); err != nil {
		t.Fatal(err)
	}
	mu.Lock()
	defer mu.Unlock()
	if p := strings.Join(pushed, ","); p != "bravo:true" {
		t.Fatalf("OnPushed for %q, want bravo:true alone", p)
	}
}
