package main

import (
	"fmt"
	"path/filepath"
	"slices"
	"sync"
	"testing"
	"time"

	"github.com/charliek/shed/internal/backend"
	"github.com/charliek/shed/internal/directory"
	"github.com/charliek/shed/internal/sshd"
)

// The fan-out of a change of the rules to the backends (plan 047 §3.3.8,
// §3.3.11): when it fires (ruling B3), and when a generation is in force
// (ruling B5).

// fakeRulesRuntime numbers the generations and records which ones are told
// as acknowledged; RulesApplied drops all but the newest, as the runtime
// does, and the generations in refuse (rules no longer held trusted).
type fakeRulesRuntime struct {
	mu      sync.Mutex
	gen     uint64
	applied []uint64
	refuse  []uint64
}

func (r *fakeRulesRuntime) NextRulesGeneration(directory.Publication) uint64 {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.gen++
	return r.gen
}

func (r *fakeRulesRuntime) RulesApplied(gen uint64) bool {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.applied = append(r.applied, gen)
	return gen == r.gen && !slices.Contains(r.refuse, gen)
}

func (r *fakeRulesRuntime) appliedList() []uint64 {
	r.mu.Lock()
	defer r.mu.Unlock()
	return slices.Clone(r.applied)
}

// fakeRepusher is a backend that records each RulesChanged, and runs
// onChanged (when set) inside it.
type fakeRepusher struct {
	mu        sync.Mutex
	gens      []uint64
	onChanged func(gen uint64)
}

func (f *fakeRepusher) RulesChanged(gen uint64) {
	f.mu.Lock()
	f.gens = append(f.gens, gen)
	hook := f.onChanged
	f.mu.Unlock()
	if hook != nil {
		hook(gen)
	}
}

func (f *fakeRepusher) list() []uint64 {
	f.mu.Lock()
	defer f.mu.Unlock()
	return slices.Clone(f.gens)
}

// notRepusher is a backend that pushes no rules (as the remote one).
type notRepusher struct{}

// A publication fans out when the rules' identity (trusted, the member's
// digest, has received, the marker) differs from the last one's, and the
// first one always: never on a change of the revision or the users alone.
func TestRulesFanoutFiresOnAnIdentityChange(t *testing.T) {
	digest := [32]byte{1}
	other := [32]byte{2}
	trusted := directory.Publication{Trusted: true}
	received := directory.Publication{Trusted: true, RulesReceived: true}
	member := directory.Publication{Trusted: true, RulesReceived: true, RulesDigest: digest, RulesRevision: 4}
	marker := directory.Publication{RulesReceived: true, RulesMarker: true}
	for _, tt := range []struct {
		name string
		// before are the publications fanned out earlier.
		before []directory.Publication
		p      directory.Publication
		fires  bool
	}{
		{"the first publication", nil, trusted, true},
		{"the same identity", []directory.Publication{trusted}, directory.Publication{Trusted: true, Has: func(string) bool { return true }}, false},
		{"rules received with no set named (B3)", []directory.Publication{trusted}, received, true},
		{"a member arrives", []directory.Publication{received}, member, true},
		{"the revision alone", []directory.Publication{member}, directory.Publication{Trusted: true, RulesReceived: true, RulesDigest: digest, RulesRevision: 5}, false},
		{"another member", []directory.Publication{member}, directory.Publication{Trusted: true, RulesReceived: true, RulesDigest: other, RulesRevision: 5}, true},
		{"the trust time ends", []directory.Publication{received}, directory.Publication{RulesReceived: true}, true},
		{"the marker", []directory.Publication{{RulesReceived: true}}, marker, true},
		{"the marker again", []directory.Publication{marker}, marker, false},
	} {
		t.Run(tt.name, func(t *testing.T) {
			rt := &fakeRulesRuntime{}
			f := newRulesFanout(rt)
			be := &fakeRepusher{}
			f.slot().attach(be)
			for _, p := range tt.before {
				f.published(p)
			}
			before := len(be.list())
			if before != len(tt.before) {
				t.Fatalf("RulesChanged %v for the earlier publications %d", be.list(), len(tt.before))
			}
			f.published(tt.p)
			got := be.list()
			if fired := len(got) > before; fired != tt.fires {
				t.Fatalf("fired = %v, want %v (calls %v)", fired, tt.fires, got)
			}
			if tt.fires && got[len(got)-1] != rt.gen {
				t.Errorf("RulesChanged(%d), want the new generation %d", got[len(got)-1], rt.gen)
			}
		})
	}
}

// The newest generation is in force only once every backend that pushes
// rules has reported it; a report of an older one is dropped; a backend
// that pushes none counts at once; the runtime is told once. A generation
// the runtime refuses stays unsettled: it is not told again, and the next
// publication, even with the same identity, starts a new one.
func TestRulesFanoutInForceAfterEveryBackend(t *testing.T) {
	for _, tt := range []struct {
		name string
		// backends: "push" for a RulesRepusher, "none" for one that is not.
		backends []string
		// refuse are the generations the runtime refuses.
		refuse []uint64
		// steps: publish a new identity ("pub"), publish the last identity
		// again ("same"), or a report "<backend index>:<gen>".
		steps []string
		want  []uint64
		// changed are the RulesChanged calls the first backend gets (nil:
		// not checked).
		changed []uint64
	}{
		{"a backend that pushes nothing acknowledges at once", []string{"none"}, nil, []string{"pub", "pub"}, []uint64{1, 2}, nil},
		{"one backend", []string{"push", "none"}, nil, []string{"pub", "0:1", "0:1"}, []uint64{1}, nil},
		{"every backend must report", []string{"push", "push"}, nil, []string{"pub", "0:1"}, nil, nil},
		{"both report", []string{"push", "push"}, nil, []string{"pub", "0:1", "1:1"}, []uint64{1}, nil},
		{"an older generation's completion is dropped", []string{"push", "push"}, nil,
			[]string{"pub", "pub", "0:1", "1:1", "0:2", "1:1"}, nil, nil},
		{"the newest once both report it", []string{"push", "push"}, nil,
			[]string{"pub", "pub", "0:1", "1:1", "0:2", "1:2"}, []uint64{2}, nil},
		{"a later generation covers an earlier one", []string{"push", "push"}, nil,
			[]string{"pub", "0:3", "1:1"}, []uint64{1}, nil},
		{"a taken generation: the same identity starts none", []string{"push"}, nil,
			[]string{"pub", "0:1", "same"}, []uint64{1}, []uint64{1}},
		{"a refused generation is told once", []string{"push"}, []uint64{1},
			[]string{"pub", "0:1", "0:1"}, []uint64{1}, []uint64{1}},
		{"a refused generation: the same identity starts a new one", []string{"push"}, []uint64{1},
			[]string{"pub", "0:1", "same", "0:2"}, []uint64{1, 2}, []uint64{1, 2}},
		{"a refused generation with no backend to push", []string{"none"}, []uint64{1},
			[]string{"pub", "same"}, []uint64{1, 2}, nil},
	} {
		t.Run(tt.name, func(t *testing.T) {
			rt := &fakeRulesRuntime{refuse: tt.refuse}
			f := newRulesFanout(rt)
			var slots []*rulesSlot
			var first *fakeRepusher
			for i, kind := range tt.backends {
				s := f.slot()
				if kind == "push" {
					be := &fakeRepusher{}
					if i == 0 {
						first = be
					}
					s.attach(be)
				} else {
					s.attach(notRepusher{})
				}
				slots = append(slots, s)
			}
			n := 0
			for _, step := range tt.steps {
				switch step {
				case "pub", "same":
					if step == "pub" {
						n++
					}
					// Each "pub" changes the identity.
					f.published(directory.Publication{Trusted: true, RulesReceived: true, RulesDigest: [32]byte{byte(n)}})
					continue
				}
				var i int
				var gen uint64
				if _, err := fmt.Sscanf(step, "%d:%d", &i, &gen); err != nil {
					t.Fatal(err)
				}
				slots[i].applied(gen)
			}
			if got := rt.appliedList(); !slices.Equal(got, tt.want) {
				t.Errorf("RulesApplied calls %v, want %v", got, tt.want)
			}
			if tt.changed != nil {
				if got := first.list(); !slices.Equal(got, tt.changed) {
					t.Errorf("RulesChanged calls %v, want %v", got, tt.changed)
				}
			}
		})
	}
}

// The publication hook never waits on a backend: RulesChanged is called
// with no lock of the fan-out held (a backend that reports at once, inside
// it, does not deadlock), and the hook returns while a backend's work is
// still to come.
func TestRulesFanoutNeverBlocks(t *testing.T) {
	for _, tt := range []struct {
		name string
		// inside: each backend reports inside its RulesChanged (otherwise
		// its work is still to come when the hook returns).
		inside []bool
		want   []uint64
	}{
		{"a backend that reports inside RulesChanged", []bool{true}, []uint64{1}},
		{"one reports inside, the other's work is still to come", []bool{true, false}, nil},
	} {
		t.Run(tt.name, func(t *testing.T) {
			rt := &fakeRulesRuntime{}
			f := newRulesFanout(rt)
			var bes []*fakeRepusher
			for _, inside := range tt.inside {
				s := f.slot()
				be := &fakeRepusher{}
				if inside {
					be.onChanged = func(gen uint64) { s.applied(gen) }
				}
				s.attach(be)
				bes = append(bes, be)
			}
			done := make(chan struct{})
			go func() {
				f.published(directory.Publication{Trusted: true})
				close(done)
			}()
			select {
			case <-done:
			case <-time.After(5 * time.Second):
				t.Fatal("the publication hook blocked")
			}
			if got := rt.appliedList(); !slices.Equal(got, tt.want) {
				t.Errorf("RulesApplied %v, want %v", got, tt.want)
			}
			for i, be := range bes {
				if got := be.list(); !slices.Equal(got, []uint64{1}) {
					t.Errorf("backend %d: RulesChanged calls %v, want generation 1", i, got)
				}
			}
		})
	}
}

// A server with no account service fans out nothing.
func TestRulesFanoutStandalone(t *testing.T) {
	for _, tt := range []struct {
		name string
		run  func(f *rulesFanout, s *rulesSlot)
	}{
		{"a publication", func(f *rulesFanout, _ *rulesSlot) {
			f.published(directory.Publication{Trusted: true, RulesReceived: true})
		}},
		{"a backend's report", func(_ *rulesFanout, s *rulesSlot) { s.applied(3) }},
	} {
		t.Run(tt.name, func(t *testing.T) {
			f := newRulesFanout(nil)
			s := f.slot()
			be := &fakeRepusher{}
			s.attach(be)
			tt.run(f, s)
			if got := be.list(); got != nil {
				t.Errorf("RulesChanged %v on a server with no account service", got)
			}
		})
	}
	t.Run("no fan-out", func(t *testing.T) {
		var none *rulesFanout
		none.published(directory.Publication{})
	})
}

// shed-server's publication hook is wired to the fan-out against the real
// directory runtime: a publication of a trusted list starts generation 1
// and asks the backend to push again; another list with the same rules'
// identity does not.
func TestPublicationHookFansOutRules(t *testing.T) {
	for _, tt := range []struct {
		name string
		// lists are the users of each list installed, in turn.
		lists [][]string
		want  []uint64
	}{
		{"the first trusted list", [][]string{{"alice"}}, []uint64{1}},
		{"another list with the same rules", [][]string{{"alice"}, {"alice", "bob"}}, []uint64{1}},
	} {
		t.Run(tt.name, func(t *testing.T) {
			adminLine, _ := wiringKey(t)
			cfg := loadWiringConfig(t, "auth:\n  mode: mtls\n  users:\n    ops:\n      admin: true\n      keys:\n"+
				"        - {key: \""+adminLine+"\", label: laptop}\n"+
				"  directory:\n    url: https://accounts.example.test\n    organization: example\n")
			rt, err := newDirectoryUsers(cfg, t.TempDir())
			if err != nil {
				t.Fatal(err)
			}
			sshServer, err := sshd.NewServer(backend.NewGuard(newListOnlyBackend()), filepath.Join(t.TempDir(), "host_key"), "127.0.0.1:0", nil, sshKeyAuth(rt))
			if err != nil {
				t.Fatal(err)
			}
			fan := newRulesFanout(rt)
			be := &fakeRepusher{}
			fan.slot().attach(be)
			onPublication(rt, sshServer, nil, fan)
			for i, names := range tt.lists {
				installWiringList(t, rt, uint64(i+1), names...)
			}
			if got := be.list(); !slices.Equal(got, tt.want) {
				t.Errorf("RulesChanged %v, want %v", got, tt.want)
			}
		})
	}
}
