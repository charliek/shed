//go:build linux

package supervisor

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/netip"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/charliek/shed/internal/config"
	"github.com/charliek/shed/internal/gate"
	"github.com/charliek/shed/internal/gate/control"
	"github.com/charliek/shed/internal/netrules"
)

// The re-push of plan 047 §3.3.8: Repush, the sheds left out when the
// organization's rule sets do not fit, and the generation each push
// reports (ruling B5).

// genCatalog is the config's catalog with a fan-out generation the test
// sets: every snapshot carries the generation current when it is taken.
type genCatalog struct {
	cfg *config.ServerConfig
	gen atomic.Uint64
}

func (c *genCatalog) Snapshot() *netrules.Snapshot {
	s := netrules.Static(c.cfg).Snapshot()
	s.Gen = c.gen.Load()
	return s
}

// repushBuild is a BuildState whose policies carry a version the test
// sets (a change of the rules), and whose state is too large when big is
// set and it holds a shed that names organization rule sets, or when huge
// is set and it holds any shed.
type repushBuild struct {
	version   atomic.Int64
	big, huge atomic.Bool
}

func (rb *repushBuild) build(_ *netrules.Snapshot, id, gen uint64, sheds []control.StateShed) (*control.BuiltState, error) {
	org := slices.ContainsFunc(sheds, func(s control.StateShed) bool { return len(s.Shed.NetworkRulesOrganization) > 0 })
	if (rb.big.Load() && org) || (rb.huge.Load() && len(sheds) > 0) {
		return nil, &control.StateTooLargeError{Bytes: 99, Limit: 10, Sheds: len(sheds)}
	}
	p := &control.SetStateParams{Generation: gen, Sheds: map[netip.Addr]gate.ShedState{}}
	for _, s := range sheds {
		p.Sheds[s.Addr] = gate.ShedState{
			Identity: gate.ShedIdentity{Name: s.Shed.Name, CreatedAt: s.Shed.CreatedAt},
			Policy:   json.RawMessage(fmt.Sprintf(`{"version":1,"mode":"gated","audit":false,"allow":[],"sets":["v%d"]}`, rb.version.Load())),
		}
	}
	msg, err := control.EncodeSetState(id, p)
	if err != nil {
		return nil, err
	}
	return &control.BuiltState{Message: msg, Params: p, Missing: map[netip.Addr][]string{}, Unresolved: map[netip.Addr]error{}}, nil
}

// report is one call of Config.Applied: the generation, and whether the
// gate held the server's state then.
type report struct {
	gen  uint64
	open bool
}

// reports records Config.Applied's calls.
type reports struct {
	mu  sync.Mutex
	sup atomic.Pointer[Supervisor]
	got []report
}

func (r *reports) applied(gen uint64) {
	open := false
	if s := r.sup.Load(); s != nil {
		open = s.Open()
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	r.got = append(r.got, report{gen, open})
}

func (r *reports) list() []report {
	r.mu.Lock()
	defer r.mu.Unlock()
	return slices.Clone(r.got)
}

func (r *reports) has(want report) bool { return slices.Contains(r.list(), want) }

// repushWorld is a supervisor of the fake world with the catalog, the
// build and the reports above.
type repushWorld struct {
	w   *fakeWorld
	cat *genCatalog
	rb  *repushBuild
	rec *reports
	s   *Supervisor
}

func newRepushWorld(t *testing.T, opts ...func(*Config)) *repushWorld {
	t.Helper()
	w := newFakeWorld(t)
	cfg := w.config()
	rw := &repushWorld{w: w, cat: &genCatalog{cfg: &config.ServerConfig{Name: testServer}}, rb: &repushBuild{}, rec: &reports{}}
	rw.cat.gen.Store(1)
	cfg.Rules = rw.cat
	cfg.BuildState = rw.rb.build
	cfg.Applied = rw.rec.applied
	for _, o := range opts {
		o(&cfg)
	}
	rw.s = w.newSup(cfg)
	rw.rec.sup.Store(rw.s)
	return rw
}

// sends is how many states the gate applied.
func sends(fg *fakeGate) int {
	fg.be.mu.Lock()
	defer fg.be.mu.Unlock()
	return len(fg.be.applied)
}

// orgShed is a gated shed that names an organization rule set.
func orgShed(name string) *config.Shed {
	sh := shed(name)
	sh.NetworkRulesOrganization = []string{"team"}
	return sh
}

// A re-push sends nothing when the state it builds is the one the gate
// acknowledged last, and reports the snapshot's generation; a changed
// state is sent, and its acknowledgement reports its generation.
func TestRepushSkipsAnEqualState(t *testing.T) {
	// rules is a change of the rules: the generation and the policies'
	// version.
	type rules struct {
		gen     uint64
		version int64
	}
	for _, tt := range []struct {
		name string
		// prior are the re-pushes before the one measured.
		prior     []rules
		repush    rules
		wantSends int
	}{
		{"the same state is not sent", nil, rules{2, 0}, 0},
		{"a changed state is sent", nil, rules{2, 1}, 1},
		{"the changed state again is not sent", []rules{{2, 1}}, rules{3, 1}, 0},
	} {
		t.Run(tt.name, func(t *testing.T) {
			rw := newRepushWorld(t)
			ctx := context.Background()
			if err := rw.s.Add(ctx, addrA, shed("alpha")); err != nil {
				t.Fatal(err)
			}
			fg := rw.w.current()
			if !rw.rec.has(report{1, true}) {
				t.Fatalf("the Add's push reported %v, want generation 1", rw.rec.list())
			}
			for _, r := range append(slices.Clone(tt.prior), tt.repush) {
				rw.cat.gen.Store(r.gen)
				rw.rb.version.Store(r.version)
				before := sends(fg)
				rw.s.Repush(ctx)
				if r != tt.repush {
					continue
				}
				if got := sends(fg) - before; got != tt.wantSends {
					t.Errorf("the re-push sent %d states, want %d", got, tt.wantSends)
				}
			}
			got := rw.rec.list()
			if last := got[len(got)-1]; last != (report{tt.repush.gen, true}) {
				t.Errorf("last report %v, want generation %d with the gate open (all %v)", last, tt.repush.gen, got)
			}
			if st, _ := rw.s.ShedState(addrA, shed("alpha")); st != StateLoaded {
				t.Errorf("alpha's state %q", st)
			}
		})
	}
}

// When the state is too large, a re-push leaves out the sheds that name
// organization rule sets (closed, and said so) and pushes the rest; the
// gate is not failed. Later pushes keep them out until the whole state
// fits again. An Add makes no new exclusion: an added shed that names
// organization rule sets and does not fit is refused, whether or not other
// sheds are left out. A state still too large without them fails the gate
// as today.
func TestRepushLeavesOutOrganizationShedsWhenTooLarge(t *testing.T) {
	ctx := context.Background()
	addrC := netip.MustParseAddr("172.30.0.7")
	excluded := StateDown + ": " + ReasonOrganizationTooLarge
	loaded := StateLoaded + ": "
	// start is alpha, which names an organization rule set, and bravo,
	// which does not.
	start := func(t *testing.T) (*repushWorld, *fakeGate) {
		rw := newRepushWorld(t)
		if err := rw.s.Add(ctx, addrA, orgShed("alpha")); err != nil {
			t.Fatal(err)
		}
		if err := rw.s.Add(ctx, addrB, shed("bravo")); err != nil {
			t.Fatal(err)
		}
		return rw, rw.w.current()
	}
	// tooLarge: the organization's sets no longer fit, and a re-push of
	// generation 2 leaves alpha out.
	tooLarge := func(t *testing.T, rw *repushWorld) {
		rw.rb.big.Store(true)
		rw.cat.gen.Store(2)
		rw.s.Repush(ctx)
	}
	add := func(sh *config.Shed) func(t *testing.T, rw *repushWorld) {
		return func(t *testing.T, rw *repushWorld) {
			if err := rw.s.Add(ctx, addrC, sh); err != nil {
				t.Fatalf("Add(%s) = %v", sh.Name, err)
			}
		}
	}
	refused := func(addr netip.Addr, sh *config.Shed) func(t *testing.T, rw *repushWorld) {
		return func(t *testing.T, rw *repushWorld) {
			if err := rw.s.Add(ctx, addr, sh); !errors.Is(err, config.ErrNetworkEnforcementUnavailableSentinel) {
				t.Fatalf("Add(%s) = %v, want it refused (503)", sh.Name, err)
			}
		}
	}
	// alphaAgain is a new incarnation of alpha at its address.
	alphaAgain := orgShed("alpha")
	alphaAgain.CreatedAt = alphaAgain.CreatedAt.Add(time.Hour)
	states := func(rw *repushWorld) map[string]string {
		out := map[string]string{}
		for _, c := range []struct {
			addr netip.Addr
			sh   *config.Shed
		}{{addrA, orgShed("alpha")}, {addrB, shed("bravo")}, {addrC, shed("charlie")}} {
			st, why := rw.s.ShedState(c.addr, c.sh)
			if st != "" {
				out[c.sh.Name] = st + ": " + why
			}
		}
		return out
	}
	for _, tt := range []struct {
		name  string
		setup []func(t *testing.T, rw *repushWorld)
		step  func(t *testing.T, rw *repushWorld)
		names string
		want  map[string]string
		// logged is how many times a left-out shed was logged.
		logged int
	}{
		{
			name:   "the organization's sets no longer fit",
			step:   tooLarge,
			names:  "bravo",
			want:   map[string]string{"alpha": excluded, "bravo": loaded},
			logged: 1,
		},
		{
			name:   "an Add of a plain shed keeps the shed left out",
			setup:  []func(*testing.T, *repushWorld){tooLarge},
			step:   add(shed("charlie")),
			names:  "bravo,charlie",
			want:   map[string]string{"alpha": excluded, "bravo": loaded, "charlie": loaded},
			logged: 1,
		},
		{
			name:   "an Add of an organization shed that does not fit is refused while one is left out",
			setup:  []func(*testing.T, *repushWorld){tooLarge},
			step:   refused(addrC, orgShed("charlie")),
			names:  "bravo",
			want:   map[string]string{"alpha": excluded, "bravo": loaded},
			logged: 1,
		},
		{
			name:   "an Add of a new incarnation of the left-out shed that does not fit is refused",
			setup:  []func(*testing.T, *repushWorld){tooLarge},
			step:   refused(addrA, alphaAgain),
			names:  "bravo",
			want:   map[string]string{"alpha": excluded, "bravo": loaded},
			logged: 1,
		},
		{
			name: "an Add of an organization shed that does not fit is refused with none left out",
			setup: []func(*testing.T, *repushWorld){func(t *testing.T, rw *repushWorld) {
				if err := rw.s.Remove(ctx, addrA); err != nil {
					t.Fatal(err)
				}
				rw.rb.big.Store(true)
			}},
			step:  refused(addrC, orgShed("charlie")),
			names: "bravo",
			want:  map[string]string{"bravo": loaded},
		},
		{
			name:  "the whole state fits again",
			setup: []func(*testing.T, *repushWorld){tooLarge, add(shed("charlie"))},
			step: func(t *testing.T, rw *repushWorld) {
				rw.rb.big.Store(false)
				rw.cat.gen.Store(3)
				rw.s.Repush(ctx)
			},
			names:  "alpha,bravo,charlie",
			want:   map[string]string{"alpha": loaded, "bravo": loaded, "charlie": loaded},
			logged: 1,
		},
	} {
		t.Run(tt.name, func(t *testing.T) {
			rw, fg := start(t)
			for _, f := range tt.setup {
				f(t, rw)
			}
			tt.step(t, rw)
			if got := strings.Join(fg.be.names(), ","); got != tt.names {
				t.Errorf("the gate holds %s, want %s", got, tt.names)
			}
			if got := states(rw); fmt.Sprint(got) != fmt.Sprint(tt.want) {
				t.Errorf("states %v, want %v", got, tt.want)
			}
			if !rw.s.Open() || !rw.s.Running() {
				t.Errorf("open = %v, running = %v: the gate was failed", rw.s.Open(), rw.s.Running())
			}
			got := rw.rec.list()
			if last := got[len(got)-1]; last != (report{rw.cat.gen.Load(), true}) {
				t.Errorf("last report %v, want generation %d with the gate open", last, rw.cat.gen.Load())
			}
			rw.w.mu.Lock()
			closed := len(rw.w.closedWhy)
			rw.w.mu.Unlock()
			if closed != 0 {
				t.Errorf("the gated sheds were closed %d times while sheds were left out", closed)
			}
			if n := rw.w.countLogged(ReasonOrganizationTooLarge); n != tt.logged {
				t.Errorf("a left-out shed was logged %d times, want %d", n, tt.logged)
			}
		})
	}

	t.Run("still too large without them fails the gate", func(t *testing.T) {
		rw, fg := start(t)
		tooLarge(t, rw)
		rw.rb.huge.Store(true)
		rw.cat.gen.Store(4)
		rw.s.Repush(ctx)
		if rw.s.Open() || rw.s.Running() {
			t.Errorf("open = %v, running = %v after a state too large", rw.s.Open(), rw.s.Running())
		}
		select {
		case <-fg.exited:
		default:
			t.Error("the gate was not stopped")
		}
		rw.w.mu.Lock()
		closed := len(rw.w.closedWhy)
		rw.w.mu.Unlock()
		if closed == 0 {
			t.Error("the gated sheds were not closed")
		}
		// Verifiably stopped: every gated shed has no network.
		if !rw.rec.has(report{4, false}) {
			t.Errorf("reports %v, want generation 4 once the gate was stopped", rw.rec.list())
		}
	})
}

// blockGate makes the gate's next states wait until release is called.
func blockGate(fg *fakeGate) (release func()) {
	ch := make(chan struct{})
	fg.be.mu.Lock()
	fg.be.block = ch
	fg.be.mu.Unlock()
	var once sync.Once
	return func() { once.Do(func() { close(ch) }) }
}

// A re-push the gate does not acknowledge fails the gate (closed, stopped,
// restarted), as any push. The generation is reported only once the stop
// is verified; with a stop that cannot be verified nothing is reported,
// until the restarter's push, which reports the generation it was built
// from.
func TestRepushNotAcknowledgedFails(t *testing.T) {
	for _, tt := range []struct {
		name       string
		unverified bool
	}{
		{"the stop is verified", false},
		{"the stop is not verified", true},
	} {
		t.Run(tt.name, func(t *testing.T) {
			rw := newRepushWorld(t)
			ctx := context.Background()
			if err := rw.s.Add(ctx, addrA, shed("alpha")); err != nil {
				t.Fatal(err)
			}
			fg := rw.w.current()
			release := blockGate(fg)
			defer release()
			if tt.unverified {
				rw.w.mu.Lock()
				rw.w.signalErr = errors.New("operation not permitted")
				rw.w.mu.Unlock()
			}
			rw.rb.version.Store(1)
			rw.cat.gen.Store(2)
			rw.s.Repush(ctx)
			rw.w.mu.Lock()
			closed := len(rw.w.closedWhy)
			rw.w.mu.Unlock()
			if closed == 0 || rw.s.Open() {
				t.Fatalf("closed %d times, open = %v: the gate was not failed", closed, rw.s.Open())
			}
			if tt.unverified {
				// Whatever the restarter retries meanwhile, a gate whose
				// stop is not verified reports nothing.
				time.Sleep(200 * time.Millisecond)
				for _, r := range rw.rec.list() {
					if r.gen == 2 {
						t.Fatalf("generation 2 reported (%v) while the failed gate's stop is not verified", rw.rec.list())
					}
				}
				// The newest generation before the gate comes back.
				rw.cat.gen.Store(3)
				rw.w.mu.Lock()
				rw.w.signalErr = nil
				rw.w.mu.Unlock()
			} else if !rw.rec.has(report{2, false}) {
				t.Fatalf("reports %v, want generation 2 once the gate was verifiably stopped", rw.rec.list())
			}
			// The restarter's push is acknowledged and reports the
			// generation it was built from.
			want := rw.cat.gen.Load()
			eventually(t, "the restarter's push reports its generation", func() bool { return rw.rec.has(report{want, true}) })
			if fg2 := rw.w.current(); fg2 == fg || strings.Join(fg2.be.names(), ",") != "alpha" {
				t.Errorf("after the restart the gate holds %v", fg2.be.names())
			}
		})
	}
}

// A re-push reads the sheds under the supervisor's lock, not when it is
// queued: one queued before a removal never puts the removed shed back,
// and one queued before a shed's new incarnation pushes that one, never
// the earlier one.
func TestRepushReadsTheShedsUnderTheLock(t *testing.T) {
	ctx := context.Background()
	again := shed("alpha")
	again.CreatedAt = again.CreatedAt.Add(time.Hour)
	for _, tt := range []struct {
		name string
		// change runs while the re-push is queued, before it takes the
		// lock.
		change func(t *testing.T, rw *repushWorld)
		// names are the sheds the gate holds after, and alphaCreated the
		// creation time of the alpha it holds (zero: none).
		names        string
		alphaCreated time.Time
	}{
		{
			name: "a removal is not undone",
			change: func(t *testing.T, rw *repushWorld) {
				if err := rw.s.Remove(ctx, addrA); err != nil {
					t.Fatal(err)
				}
			},
			names: "bravo",
		},
		{
			name: "a new incarnation is pushed, not the earlier one",
			change: func(t *testing.T, rw *repushWorld) {
				if err := rw.s.Add(ctx, addrA, again); err != nil {
					t.Fatal(err)
				}
			},
			names:        "alpha,bravo",
			alphaCreated: again.CreatedAt,
		},
	} {
		t.Run(tt.name, func(t *testing.T) {
			queued := make(chan struct{})
			proceed := make(chan struct{})
			rw := newRepushWorld(t, func(cfg *Config) {
				cfg.repushQueued = func() {
					close(queued)
					<-proceed
				}
			})
			if err := rw.s.Add(ctx, addrA, shed("alpha")); err != nil {
				t.Fatal(err)
			}
			if err := rw.s.Add(ctx, addrB, shed("bravo")); err != nil {
				t.Fatal(err)
			}
			fg := rw.w.current()
			rw.rb.version.Store(1)
			rw.cat.gen.Store(2)
			repushed := make(chan struct{})
			go func() {
				rw.s.Repush(ctx)
				close(repushed)
			}()
			<-queued
			tt.change(t, rw)
			close(proceed)
			<-repushed
			if got := strings.Join(fg.be.names(), ","); got != tt.names {
				t.Errorf("the gate holds %s after the change and the re-push, want %s", got, tt.names)
			}
			fg.be.mu.Lock()
			st, ok := fg.be.sheds[addrA]
			fg.be.mu.Unlock()
			if ok && !st.Identity.CreatedAt.Equal(tt.alphaCreated) {
				t.Errorf("the gate holds alpha created %s, want %s", st.Identity.CreatedAt, tt.alphaCreated)
			}
			if s, _ := rw.s.ShedState(addrA, shed("alpha")); s != "" {
				t.Errorf("the earlier incarnation has state %q", s)
			}
			if !rw.rec.has(report{2, true}) {
				t.Errorf("reports %v, want generation 2", rw.rec.list())
			}
		})
	}
}

// A generation fanned out while an earlier gate of this server is
// unresolved is not reported then; once the restarter resolves it, with no
// gated shed to push, it is (no gate of this server runs, verifiably).
func TestRepushReportsOnceAnEarlierGateIsResolved(t *testing.T) {
	for _, tt := range []struct {
		name string
		// userFails: the gate user cannot be resolved (the search for an
		// earlier gate is unverified); otherwise an earlier gate runs that
		// cannot be stopped.
		userFails bool
	}{
		{"an earlier gate that could not be stopped", false},
		{"a search that could not be verified", true},
	} {
		t.Run(tt.name, func(t *testing.T) {
			var userFails atomic.Bool
			userFails.Store(tt.userFails)
			rw := newRepushWorld(t, func(cfg *Config) {
				cfg.LookupUser = func(string) (uint32, uint32, error) {
					if userFails.Load() {
						return 0, 0, errors.New("no such user")
					}
					return uint32(os.Getuid()), uint32(os.Getgid()), nil
				}
			})
			ctx := context.Background()
			cfg := rw.w.config()
			if err := os.MkdirAll(filepath.Dir(cfg.RecordPath), 0o755); err != nil {
				t.Fatal(err)
			}
			if err := os.WriteFile(cfg.RecordPath, []byte("{not a record"), 0o600); err != nil {
				t.Fatal(err)
			}
			if !tt.userFails {
				rw.w.writeProc(6363, 60, gateArgv(cfg.SocketPath), uint32(os.Getuid()))
				rw.w.mu.Lock()
				rw.w.signalErr = errors.New("operation not permitted")
				rw.w.mu.Unlock()
			}
			if err := rw.s.Adopt(ctx); err == nil {
				t.Fatal("Adopt = nil with an earlier gate unresolved")
			}
			// Generation 1 is fanned out: nothing is reported while the
			// earlier gate may hold any state.
			rw.s.Repush(ctx)
			time.Sleep(100 * time.Millisecond)
			if got := rw.rec.list(); got != nil {
				t.Fatalf("reports %v while an earlier gate is unresolved", got)
			}
			userFails.Store(false)
			rw.w.mu.Lock()
			rw.w.signalErr = nil
			rw.w.mu.Unlock()
			eventually(t, "generation 1 reported once the earlier gate is resolved", func() bool { return rw.rec.has(report{1, false}) })
			if n, _ := rw.w.count(); n != 0 {
				t.Errorf("%d gates started with no gated shed", n)
			}
		})
	}
}

// A re-push does nothing once the server is stopping, and with no gated
// shed it reports the generation without starting a gate.
func TestRepushIdle(t *testing.T) {
	for _, tt := range []struct {
		name   string
		closed bool
		want   []report
	}{
		{"no gated shed runs", false, []report{{5, false}}},
		{"the server is stopping", true, nil},
	} {
		t.Run(tt.name, func(t *testing.T) {
			rw := newRepushWorld(t)
			rw.cat.gen.Store(5)
			if tt.closed {
				rw.s.Close()
			}
			rw.s.Repush(context.Background())
			if n, _ := rw.w.count(); n != 0 {
				t.Errorf("%d gates started", n)
			}
			if got := rw.rec.list(); fmt.Sprint(got) != fmt.Sprint(tt.want) {
				t.Errorf("reports %v, want %v", got, tt.want)
			}
		})
	}
}
