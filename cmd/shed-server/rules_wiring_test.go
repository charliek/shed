package main

import (
	"bytes"
	"context"
	"crypto/tls"
	"encoding/json"
	"fmt"
	"go/ast"
	"go/parser"
	"go/token"
	"net/http"
	"net/netip"
	"os"
	"path/filepath"
	"reflect"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/charliek/shed/internal/backend"
	"github.com/charliek/shed/internal/config"
	"github.com/charliek/shed/internal/directory"
	"github.com/charliek/shed/internal/gate/control"
	"github.com/charliek/shed/internal/netrules"
	"github.com/charliek/shed/internal/sshd"
	"github.com/charliek/shed/internal/users"
)

// The rules from the account service, wired as serve wires them (plan 047
// §3.2.3, §3.3.1, §3.3.8, A1, B6): a server linked to an account service
// states the rules version it enforces, and every path that enforces the
// rules reads the one catalog that carries them; a standalone server states
// nothing and reads the config's alone. The tests run the production pieces
// end to end against the reference service, in-process: the runtime
// (newUserLookup, which states the version), the catalog and the fan-out
// (serverRules), the guard, the real API (mtls), the publication hook
// (onPublication), and a backend that does what the Firecracker one does
// with the rules (wiredBackend), so a hook that is not connected fails a
// case: a create, a start and an assign through the API, and a
// publication that reaches the gate's state.

// wiringHost is the host the organization's rule set "team" allows, and
// laterHost the one its next revision allows instead.
const (
	wiringHost = "api.example.test"
	laterHost  = "later.example.test"
)

// wiringMember is a member of version 1 at revision rev: the rule set
// "team" allowing host, and people's settings: gated (the default, with
// "team") or none.
func wiringMember(rev uint64, host string) string {
	return fmt.Sprintf(`{"version":1,"revision":%d,"rule_sets":{"team":{"allow":[{"host":%q}]}},`+
		`"people":{"default_mode":"gated","modes":["gated","none"],"default_rule_sets":["team"]}}`, rev, host)
}

// wiredPush is one state wiredBackend built for the gate: the generation
// and the published revision of the snapshot it was built from, and the
// state.
type wiredPush struct {
	gen   uint64
	rev   uint64
	state *control.BuiltState
}

// wiredBackend is a backend that does with the rules what the Firecracker
// one does (internal/firecracker, the gate supervisor): it is built with
// the server's catalog and its slot's report, a create stores the rule-set
// names the request resolved to, and each RulesChanged builds the gate's
// state for its running gated sheds from one snapshot of that catalog
// (control.BuildSetState, as the supervisor does), then reports the
// snapshot's generation as acknowledged, in its own goroutine. With hold
// set, a push is built but not acknowledged until release. Every call it
// does not implement panics (the embedded nil Backend).
type wiredBackend struct {
	backend.Backend
	cfg     *config.ServerConfig
	rules   netrules.Catalog
	applied backend.RulesApplied

	mu      sync.Mutex
	sheds   map[string]*config.Shed
	calls   []string
	hold    bool
	held    []uint64
	pushes  chan wiredPush
	created []config.CreateShedRequest
}

func newWiredBackend(cfg *config.ServerConfig, rules netrules.Catalog, applied backend.RulesApplied) *wiredBackend {
	return &wiredBackend{cfg: cfg, rules: rules, applied: applied, sheds: map[string]*config.Shed{}, pushes: make(chan wiredPush, 16)}
}

func (b *wiredBackend) Type() backend.Type { return backend.TypeFirecracker }

// SupportsNetworkProfile: every mode, as the Firecracker backend with a
// gate.
func (b *wiredBackend) SupportsNetworkProfile(profile string) bool {
	return config.ValidNetworkProfile(profile)
}

func (b *wiredBackend) Close() error { return nil }

// put adds a shed as it is stored.
func (b *wiredBackend) put(sh config.Shed) {
	b.mu.Lock()
	defer b.mu.Unlock()
	if sh.CreatedAt.IsZero() {
		sh.CreatedAt = time.Now().UTC().Truncate(time.Second)
	}
	b.sheds[sh.Name] = &sh
}

func (b *wiredBackend) record(call string) {
	b.calls = append(b.calls, call)
}

// called reports whether the backend was asked call.
func (b *wiredBackend) called(call string) bool {
	b.mu.Lock()
	defer b.mu.Unlock()
	return slices.Contains(b.calls, call)
}

func (b *wiredBackend) CreateShed(_ context.Context, req config.CreateShedRequest) (*config.Shed, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	b.record("CreateShed " + req.Name)
	if _, ok := b.sheds[req.Name]; ok {
		return nil, fmt.Errorf("%w: %s", config.ErrShedAlreadyExistsSentinel, req.Name)
	}
	b.created = append(b.created, req)
	sh := &config.Shed{
		Name: req.Name, ID: req.ID, Owner: req.Owner, User: req.User, UserOrigin: b.cfg.UserOrigin(req.User),
		CreatedAt: time.Now().UTC().Truncate(time.Second), Status: config.StatusStopped,
		NetworkProfile: req.Network, NetworkRules: req.NetworkRules, NetworkRulesOrganization: req.NetworkRulesOrganization,
		Mounts: req.ResolvedMounts,
	}
	b.sheds[req.Name] = sh
	c := *sh
	return &c, nil
}

func (b *wiredBackend) GetShed(_ context.Context, name string) (*config.Shed, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	sh, ok := b.sheds[name]
	if !ok {
		return nil, fmt.Errorf("%w: %s", config.ErrShedNotFoundSentinel, name)
	}
	c := *sh
	return &c, nil
}

func (b *wiredBackend) ListSheds(context.Context) ([]config.Shed, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	var out []config.Shed
	for _, sh := range b.sheds {
		out = append(out, *sh)
	}
	return out, nil
}

func (b *wiredBackend) StartShed(_ context.Context, name string) (*config.Shed, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	b.record("StartShed " + name)
	sh, ok := b.sheds[name]
	if !ok {
		return nil, fmt.Errorf("%w: %s", config.ErrShedNotFoundSentinel, name)
	}
	sh.Status = config.StatusRunning
	c := *sh
	return &c, nil
}

func (b *wiredBackend) AssignUser(_ context.Context, name string, req config.AssignShedRequest) (*config.Shed, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	b.record("AssignUser " + name)
	sh, ok := b.sheds[name]
	if !ok {
		return nil, fmt.Errorf("%w: %s", config.ErrShedNotFoundSentinel, name)
	}
	sh.User, sh.UserOrigin = req.User, b.cfg.UserOrigin(req.User)
	c := *sh
	return &c, nil
}

// RulesChanged is backend.RulesRepusher's: the push runs in its own
// goroutine, never under the caller's locks.
func (b *wiredBackend) RulesChanged(gen uint64) {
	b.mu.Lock()
	b.record(fmt.Sprintf("RulesChanged %d", gen))
	hold := b.hold
	if hold {
		b.held = append(b.held, gen)
	}
	b.mu.Unlock()
	if !hold {
		go b.push()
	}
}

// release acknowledges the pushes held, as one push, and acknowledges
// those that come after at once.
func (b *wiredBackend) release() {
	b.mu.Lock()
	b.hold = false
	n := len(b.held)
	b.held = nil
	b.mu.Unlock()
	if n > 0 {
		b.push()
	}
}

// push builds the gate's state of the running gated sheds from one
// snapshot of the catalog and reports its generation acknowledged.
func (b *wiredBackend) push() {
	snap := b.rules.Snapshot()
	b.mu.Lock()
	var sheds []control.StateShed
	i := 0
	for _, name := range sortedKeys(b.sheds) {
		sh := b.sheds[name]
		if sh.Status != config.StatusRunning || config.EffectiveNetworkProfile(sh.NetworkProfile) != config.NetworkProfileGated {
			continue
		}
		i++
		c := *sh
		sheds = append(sheds, control.StateShed{Addr: netip.AddrFrom4([4]byte{172, 30, 0, byte(1 + i)}), Shed: &c})
	}
	b.mu.Unlock()
	st, err := control.BuildSetState(snap, 1, snap.Gen+1, sheds)
	if err != nil {
		panic(err)
	}
	b.pushes <- wiredPush{gen: snap.Gen, rev: snap.Revision, state: st}
	b.applied(snap.Gen)
}

func sortedKeys[V any](m map[string]V) []string {
	out := make([]string, 0, len(m))
	for k := range m {
		out = append(out, k)
	}
	slices.Sort(out)
	return out
}

// nextPush is the next state the backend built for the gate.
func (b *wiredBackend) nextPush(t *testing.T) wiredPush {
	t.Helper()
	select {
	case p := <-b.pushes:
		return p
	case <-time.After(10 * time.Second):
		t.Fatal("the backend was not asked to push the rules again")
		return wiredPush{}
	}
}

// hostsFor are the hosts the gate's state allows the shed name.
func hostsFor(t *testing.T, st *control.BuiltState, name string) []string {
	t.Helper()
	for _, s := range st.Params.Sheds {
		if s.Identity.Name != name {
			continue
		}
		var pol struct {
			Allow []struct {
				Host string `json:"host"`
			} `json:"allow"`
		}
		if err := json.Unmarshal(s.Policy, &pol); err != nil {
			t.Fatal(err)
		}
		var hosts []string
		for _, e := range pol.Allow {
			hosts = append(hosts, e.Host)
		}
		return hosts
	}
	t.Fatalf("the gate's state carries no shed %s", name)
	return nil
}

// apiJSON sends method path with id's certificate and body as JSON, and
// returns the status and the error code of a refusal.
func (s *e2eServer) apiJSON(id *e2eIdentity, method, path string, body any) (int, string) {
	s.t.Helper()
	raw, err := json.Marshal(body)
	if err != nil {
		s.t.Fatal(err)
	}
	hc := e2eHTTPClient(id)
	req, err := http.NewRequest(method, s.apiURL+path, bytes.NewReader(raw))
	if err != nil {
		s.t.Fatal(err)
	}
	req.Header.Set("Content-Type", "application/json")
	resp, err := hc.Do(req)
	if err != nil {
		s.t.Fatalf("%s %s: %v", method, path, err)
	}
	defer resp.Body.Close()
	var apiErr config.APIError
	_ = json.NewDecoder(resp.Body).Decode(&apiErr)
	return resp.StatusCode, apiErr.Error.Code
}

// wiringWorld is a linked server with the wired backend: ops its local
// admin, ada a person the service lists, both enrolled, and the service
// publishing wiringMember(7, wiringHost) from before the server's first
// pull, so the first publication the backend is asked to push is revision
// 7's (never a rules-free one before it).
type wiringWorld struct {
	s        *e2eServer
	be       *wiredBackend
	ops, ada *e2eIdentity
	held     []interface{ Close() error }
}

// startWiring starts the world; with hold set, the backend holds its
// acknowledgements until release.
func startWiring(t *testing.T, hold bool) *wiringWorld {
	t.Helper()
	opsSigner, opsLine := e2eKey(t)
	adaSigner, adaLine := e2eKey(t)
	w := &wiringWorld{
		ops: &e2eIdentity{name: "ops", signer: opsSigner, line: opsLine},
		ada: &e2eIdentity{name: "ada", signer: adaSigner, line: adaLine},
	}
	w.s, _ = startE2EServerWith(t, w.ops, func(cfg *config.ServerConfig, rules netrules.Catalog, applied backend.RulesApplied) backend.Backend {
		w.be = newWiredBackend(cfg, rules, applied)
		w.be.hold = hold
		return w.be
	}, func(s *e2eServer) {
		s.listUsers(map[*e2eIdentity]bool{w.ada: false})
		s.writeControl("rules-member.json", wiringMember(7, wiringHost))
	})
	t.Cleanup(func() {
		for _, c := range w.held {
			_ = c.Close()
		}
	})
	w.held = append(w.held, w.s.enrol(w.ops))
	w.s.refresh(w.ops)
	w.held = append(w.held, w.s.enrol(w.ada))
	return w
}

// stated is the rules headers of the next pull (the local admin's refresh).
func (w *wiringWorld) stated(t *testing.T) rulesHeaders {
	t.Helper()
	w.s.refresh(w.ops)
	h, ok := w.s.recorder.lastStated()
	if !ok {
		t.Fatal("no directory request was recorded")
	}
	return h
}

// TestStatedRulesVersionMatchesEnforcement: a server linked to an account
// service states rules version netrules.StatedVersion on every pull, and
// enforces what it accepts through the one catalog: a person's create gets
// the organization's default mode and rule sets (and a mode outside them is
// refused), a start and an assignment outside the settings are refused,
// the published set reaches the gate's state through the fan-out, and the
// in-force revision the next pull states advances only once the backend
// acknowledged it. A standalone server states nothing, and its catalog is
// the config's alone (netrules.Static).
func TestStatedRulesVersionMatchesEnforcement(t *testing.T) {
	for _, tc := range []struct {
		name string
		run  func(*testing.T)
	}{
		{"linked", statedLinked},
		{"standalone", statedStandalone},
	} {
		t.Run(tc.name, tc.run)
	}
}

// statedLinked: the linked server of TestStatedRulesVersionMatchesEnforcement.
func statedLinked(t *testing.T) {
	w := startWiring(t, true)
	s, be := w.s, w.be

	// The version stated, on every pull, and what it accepted.
	h := w.stated(t)
	if h.version != fmt.Sprint(netrules.StatedVersion) || h.accepted != "7" || h.inForce != "0" {
		t.Fatalf("a pull states %+v, want version %d, accepted 7, in force 0 (nothing acknowledged yet)", h, netrules.StatedVersion)
	}
	if st := s.rt.Status().Rules; st.StatedVersion != netrules.StatedVersion || st.RevisionAccepted != 7 || st.RevisionInForce != 0 {
		t.Fatalf("rules status %+v", st)
	}

	// A create: the organization's settings for people, through the
	// API's catalog. A mode outside them is refused before the backend.
	if code, ecode := s.apiJSON(w.ada, http.MethodPost, "/api/sheds", map[string]any{"name": "loose", "network": "open"}); code != http.StatusForbidden || ecode != config.ErrNetworkModeNotAllowed {
		t.Fatalf("a person's open create: HTTP %d %s, want 403 %s", code, ecode, config.ErrNetworkModeNotAllowed)
	}
	if be.called("CreateShed loose") {
		t.Fatal("a create outside the settings reached the backend")
	}
	if code, ecode := s.apiJSON(w.ada, http.MethodPost, "/api/sheds", map[string]any{"name": "box"}); code != http.StatusCreated {
		t.Fatalf("a person's create with no mode: HTTP %d %s", code, ecode)
	}
	sh, err := be.GetShed(context.Background(), "box")
	if err != nil {
		t.Fatal(err)
	}
	if sh.NetworkProfile != config.NetworkProfileGated || !slices.Equal(sh.NetworkRulesOrganization, []string{"team"}) || len(sh.NetworkRules) != 0 {
		t.Fatalf("the shed was created %s with %v and the organization's %v, want gated with the organization's [team]", sh.NetworkProfile, sh.NetworkRules, sh.NetworkRulesOrganization)
	}

	// A start, through the guard's catalog: inside the settings it
	// reaches the backend; outside them it does not.
	if code, ecode := s.apiJSON(w.ada, http.MethodPost, "/api/sheds/box/start", nil); code != http.StatusOK {
		t.Fatalf("start of the gated shed: HTTP %d %s", code, ecode)
	}
	be.put(config.Shed{Name: "old", User: "ada", UserOrigin: be.cfg.UserOrigin("ada"), Status: config.StatusStopped, NetworkProfile: config.NetworkProfileOpen, Mounts: config.SelectedMounts(nil)})
	if code, ecode := s.apiJSON(w.ada, http.MethodPost, "/api/sheds/old/start", nil); code != http.StatusConflict || ecode != config.ErrNetworkOutsideSettings {
		t.Fatalf("start of an open shed outside the settings: HTTP %d %s, want 409 %s", code, ecode, config.ErrNetworkOutsideSettings)
	}
	if be.called("StartShed old") {
		t.Fatal("a start outside the settings reached the backend")
	}

	// An assignment, through the guard's catalog.
	be.put(config.Shed{Name: "spare", Status: config.StatusStopped, NetworkProfile: config.NetworkProfileOpen, Mounts: config.SelectedMounts(nil)})
	be.put(config.Shed{Name: "quiet", Status: config.StatusStopped, NetworkProfile: config.NetworkProfileNone, Mounts: config.SelectedMounts(nil)})
	if code, ecode := s.apiJSON(w.ops, http.MethodPost, "/api/sheds/spare/assign", map[string]string{"user": "ada"}); code != http.StatusConflict || ecode != config.ErrNetworkOutsideSettings {
		t.Fatalf("assigning an open shed to a person: HTTP %d %s, want 409 %s", code, ecode, config.ErrNetworkOutsideSettings)
	}
	if be.called("AssignUser spare") {
		t.Fatal("an assignment outside the settings reached the backend")
	}
	if code, ecode := s.apiJSON(w.ops, http.MethodPost, "/api/sheds/quiet/assign", map[string]string{"user": "ada"}); code != http.StatusOK {
		t.Fatalf("assigning a shed with no network to a person: HTTP %d %s", code, ecode)
	}

	// The publication: the backend was asked to push again, and has
	// not acknowledged; the in-force revision has not moved.
	if !be.called("RulesChanged 1") {
		t.Fatalf("the publication did not reach the backend: %v", be.calls)
	}
	if h := w.stated(t); h.inForce != "0" {
		t.Fatalf("in force %s before the backend acknowledged", h.inForce)
	}
	// The push: the published set reaches the gate's state through the
	// catalog the backend was built with, at the publication's
	// generation; once acknowledged, revision 7 is in force.
	be.release()
	p := be.nextPush(t)
	if p.gen != 1 || p.rev != 7 {
		t.Fatalf("the push was built from generation %d, revision %d, want 1 and 7", p.gen, p.rev)
	}
	if got := hostsFor(t, p.state, "box"); !slices.Equal(got, []string{wiringHost}) {
		t.Fatalf("the gate's state allows box %v, want [%s]", got, wiringHost)
	}
	waitInForce(t, s.rt, 7)
	if h := w.stated(t); h.version != fmt.Sprint(netrules.StatedVersion) || h.accepted != "7" || h.inForce != "7" {
		t.Fatalf("after the acknowledgement a pull states %+v, want version %d, 7 and 7", h, netrules.StatedVersion)
	}
}

// statedStandalone: the standalone server of
// TestStatedRulesVersionMatchesEnforcement.
func statedStandalone(t *testing.T) {
	line, _ := wiringKey(t)
	cfg := loadWiringConfig(t, "auth:\n  mode: mtls\n  users:\n    ops:\n      admin: true\n      keys:\n        - {key: \""+line+"\", label: laptop}\n")
	if cfg.DirectoryConfigured() {
		t.Fatal("the standalone config names an account service")
	}
	lookup, err := newUserLookup(context.Background(), cfg, t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	if _, ok := lookup.(*directory.Runtime); ok {
		t.Fatal("a standalone server has a directory runtime: it would pull, stating a version")
	}
	rules, fan, slot := serverRules(cfg, nil)
	if got, want := reflect.TypeOf(rules), reflect.TypeOf(netrules.Static(cfg)); got != want {
		t.Fatalf("a standalone server's catalog is %v, want the config's alone (%v)", got, want)
	}
	if snap := rules.Snapshot(); !snap.Trusted || snap.Received || snap.Gen != 0 {
		t.Fatalf("a standalone server's snapshot %+v", snap)
	}
	be := &fakeRepusher{}
	slot.attach(be)
	fan.published(directory.Publication{Trusted: true, RulesReceived: true})
	if got := be.list(); got != nil {
		t.Fatalf("a standalone server fanned out %v", got)
	}
}

// waitInForce waits for the runtime's in-force revision to be rev.
func waitInForce(t *testing.T, rt *directory.Runtime, rev uint64) {
	t.Helper()
	deadline := time.Now().Add(10 * time.Second)
	for {
		st := rt.Status().Rules
		if st.RevisionInForce == rev {
			return
		}
		if time.Now().After(deadline) {
			t.Fatalf("in force %d, want %d (status %+v)", st.RevisionInForce, rev, st)
		}
		time.Sleep(10 * time.Millisecond)
	}
}

// TestRulesInForceEndToEnd: the in-force revision end to end, with the
// real runtime, the fan-out and a backend that acknowledges, as one ordered
// scenario: each good pull installs the list with the rules it accepted, a
// new revision reaches the gate's state of a running gated shed and is in
// force once acknowledged, and a pull whose rules are refused (a lower
// revision) is refused whole: neither its list nor its rules are
// installed (a user it adds is not), no new generation, the gate keeps the
// newer state, and the in-force revision stays. The next good pull
// installs what it brings (the control).
func TestRulesInForceEndToEnd(t *testing.T) {
	w := startWiring(t, false)
	s, be := w.s, w.be
	bea := func() *e2eIdentity {
		signer, line := e2eKey(t)
		return &e2eIdentity{name: "bea", signer: signer, line: line}
	}()
	var kept []string
	steps := []struct {
		name string
		run  func(*testing.T)
	}{
		{"revision 7 pushed and in force", func(t *testing.T) {
			first := be.nextPush(t) // revision 7, no running shed yet
			if first.gen != 1 || first.rev != 7 {
				t.Fatalf("the first push was built from generation %d, revision %d, want 1 and 7", first.gen, first.rev)
			}
			waitInForce(t, s.rt, 7)
			if code, ecode := s.apiJSON(w.ada, http.MethodPost, "/api/sheds", map[string]any{"name": "box"}); code != http.StatusCreated {
				t.Fatalf("create: HTTP %d %s", code, ecode)
			}
			if code, ecode := s.apiJSON(w.ada, http.MethodPost, "/api/sheds/box/start", nil); code != http.StatusOK {
				t.Fatalf("start: HTTP %d %s", code, ecode)
			}
		}},
		{"revision 8 pushed and in force", func(t *testing.T) {
			// Revision 8 allows another host: generation 2, pushed, in force.
			s.writeControl("rules-member.json", wiringMember(8, laterHost))
			if h := w.stated(t); h.accepted != "7" || h.inForce != "7" {
				t.Fatalf("the pull that brought revision 8 states %+v, want 7 and 7", h)
			}
			p := be.nextPush(t)
			if p.gen != 2 || p.rev != 8 {
				t.Fatalf("revision 8 was pushed from generation %d, revision %d, want 2 and 8", p.gen, p.rev)
			}
			if got := hostsFor(t, p.state, "box"); !slices.Equal(got, []string{laterHost}) {
				t.Fatalf("after revision 8 the gate's state allows box %v, want [%s]", got, laterHost)
			}
			waitInForce(t, s.rt, 8)
			if h := w.stated(t); h.accepted != "8" || h.inForce != "8" {
				t.Fatalf("after the acknowledgement a pull states %+v, want 8 and 8", h)
			}
			kept = userNames(s.rt.Users())
		}},
		{"revision 6 refused whole", func(t *testing.T) {
			// A lower revision, with a user added: the pull is refused
			// before anything is written or installed: bea is not a user,
			// the list is the one before, nothing is pushed, 8 stays.
			s.listUsers(map[*e2eIdentity]bool{w.ada: false, bea: false})
			s.writeControl("rules-member.json", wiringMember(6, wiringHost))
			h := w.stated(t)
			if st := s.rt.Status().Rules; st.Refused != "rules_refused:revision" || st.RevisionAccepted != 8 || st.RevisionInForce != 8 || st.Revision != 8 {
				t.Fatalf("after a lower revision: status %+v", st)
			}
			if h.accepted != "8" || h.inForce != "8" {
				t.Fatalf("the refused pull stated %+v, want 8 and 8", h)
			}
			if _, ok := s.rt.User("bea"); ok {
				t.Fatal("the refused pull installed its list: bea is a user")
			}
			if got := userNames(s.rt.Users()); !slices.Equal(got, kept) {
				t.Fatalf("the users after the refused pull are %v, want the list before it %v", got, kept)
			}
			select {
			case p := <-be.pushes:
				t.Fatalf("a refused revision was pushed (generation %d, revision %d)", p.gen, p.rev)
			case <-time.After(200 * time.Millisecond):
			}
			if got := s.rules.Snapshot(); got.Gen != 2 {
				t.Fatalf("the catalog is at generation %d after a refused pull, want 2", got.Gen)
			}
		}},
		{"the next good pull installs its list", func(t *testing.T) {
			// The control: the same users with revision 8 again are
			// installed, so the refusal above, not the list, kept bea out.
			s.writeControl("rules-member.json", wiringMember(8, laterHost))
			w.stated(t)
			if _, ok := s.rt.User("bea"); !ok {
				t.Fatalf("a good pull did not install its list: the users are %v", userNames(s.rt.Users()))
			}
			if st := s.rt.Status().Rules; st.Refused != "" || st.RevisionInForce != 8 {
				t.Fatalf("after the good pull: status %+v", st)
			}
		}},
	}
	for _, st := range steps {
		if !t.Run(st.name, st.run) {
			t.FailNow()
		}
	}
}

// restarted is the directory part of a server restarted over the state
// directory of an e2eServer: its runtime, its catalog and its backend.
type restarted struct {
	rt    *directory.Runtime
	rules netrules.Catalog
	be    *wiredBackend
}

// restart stops s's runtime and starts the server's directory part again
// over the same state directory and the same service, as a restarted serve
// does: newUserLookup (whose Load publishes the kept copy), serverRules,
// the wired backend holding the sheds of be (they outlive a restart), with
// hold set as given, attached to the fan-out, the publication hook
// (onPublication) on an SSH server built as serve builds it, then the
// pulls (StartRefresh: the first runs at once).
func (s *e2eServer) restart(t *testing.T, be *wiredBackend, hold bool) *restarted {
	t.Helper()
	s.stop()
	// Wait for a pull already writing the kept copy: the fence, then the
	// copy lock (a later good() discards its answer).
	if err := s.rt.CheckTrustAtStop(context.Background()); err != nil {
		t.Logf("the old runtime at stop: %v", err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	t.Cleanup(cancel)
	lookup, err := newUserLookup(ctx, s.cfg, serverStateDir(s.cfg))
	if err != nil {
		t.Fatal(err)
	}
	r := &restarted{rt: lookup.(*directory.Runtime)}
	rules, fan, slot := serverRules(s.cfg, r.rt)
	r.rules = rules
	r.be = newWiredBackend(s.cfg, rules, slot.applied)
	r.be.hold = hold
	sheds, err := be.ListSheds(ctx)
	if err != nil {
		t.Fatal(err)
	}
	for _, sh := range sheds {
		r.be.put(sh)
	}
	if err := slot.attach(r.be); err != nil {
		t.Fatal(err)
	}
	sshServer, err := sshd.NewServer(backend.NewGuard(r.be), filepath.Join(serverStateDir(s.cfg), "host_key"), "127.0.0.1:0", nil, sshKeyAuth(lookup))
	if err != nil {
		t.Fatal(err)
	}
	onPublication(r.rt, sshServer, nil, fan)
	lookup.StartRefresh(ctx)
	return r
}

// TestRulesInForceAfterARestartWithRefusedPulls (live case V13): a server
// that holds revision 7 in force restarts, and every pull after the
// restart is refused (the service answers rules of version 0, below the
// accepted revision). The kept copy's rules, which the server enforces
// from its start, start a generation at once: the restarted backend is
// asked to push them, the revision in force stays 0 until it acknowledges
// (never stated before the push), and is 7 once it did, with no good pull;
// the refused pulls then state 7 in force. A good pull of the same rules
// afterwards starts no second generation.
func TestRulesInForceAfterARestartWithRefusedPulls(t *testing.T) {
	for _, tt := range []struct{ name string }{
		{"a kept revision reaches in force after a restart, with no good pull"},
	} {
		t.Run(tt.name, func(t *testing.T) {
			w := startWiring(t, false)
			s := w.s
			if p := w.be.nextPush(t); p.gen != 1 || p.rev != 7 {
				t.Fatalf("the first push was built from generation %d, revision %d, want 1 and 7", p.gen, p.rev)
			}
			waitInForce(t, s.rt, 7)
			if code, ecode := s.apiJSON(w.ada, http.MethodPost, "/api/sheds", map[string]any{"name": "box"}); code != http.StatusCreated {
				t.Fatalf("create: HTTP %d %s", code, ecode)
			}
			if code, ecode := s.apiJSON(w.ada, http.MethodPost, "/api/sheds/box/start", nil); code != http.StatusOK {
				t.Fatalf("start: HTTP %d %s", code, ecode)
			}

			// The restart, with every pull refused from then on; the backend
			// holds its acknowledgement.
			s.writeControl("rules-member.json", `{"version":0}`)
			r := s.restart(t, w.be, true)
			if !r.be.called("RulesChanged 1") {
				t.Fatalf("the restarted backend was not asked to push the kept rules: %v", r.be.calls)
			}
			refused := func(t *testing.T) directory.RulesStatus {
				t.Helper()
				deadline := time.Now().Add(10 * time.Second)
				for {
					st := r.rt.Status().Rules
					if st.Refused == "rules_refused:revision" {
						return st
					}
					if time.Now().After(deadline) {
						t.Fatalf("the pull after the restart was not refused: status %+v", st)
					}
					time.Sleep(10 * time.Millisecond)
				}
			}
			if st := refused(t); st.RevisionAccepted != 7 || st.RevisionInForce != 0 {
				t.Fatalf("after the restart, before the backend acknowledged: status %+v, want accepted 7, in force 0", st)
			}
			if h, _ := s.recorder.lastStated(); h.accepted != "7" || h.inForce != "0" {
				t.Fatalf("the refused pull before the acknowledgement stated %+v, want 7 and 0", h)
			}

			// The acknowledgement: the push carries the kept rules to the running
			// gated shed, and revision 7 is in force with no good pull.
			r.be.release()
			p := r.be.nextPush(t)
			if p.gen != 1 || p.rev != 7 {
				t.Fatalf("the push after the restart was built from generation %d, revision %d, want 1 and 7", p.gen, p.rev)
			}
			if got := hostsFor(t, p.state, "box"); !slices.Equal(got, []string{wiringHost}) {
				t.Fatalf("after the restart the gate's state allows box %v, want [%s]", got, wiringHost)
			}
			waitInForce(t, r.rt, 7)
			if rep, err := r.rt.Refresh(context.Background()); err != nil || rep.Directory.Error == "" {
				t.Fatalf("a pull of rules of version 0 was not refused: %+v, %v", rep.Directory, err)
			}
			if h, _ := s.recorder.lastStated(); h.accepted != "7" || h.inForce != "7" {
				t.Fatalf("a refused pull after the acknowledgement stated %+v, want 7 and 7", h)
			}
			if st := r.rt.Status().Rules; st.Refused != "rules_refused:revision" || st.RevisionAccepted != 7 || st.RevisionInForce != 7 {
				t.Fatalf("after the acknowledgement: status %+v", st)
			}

			// The same rules from a good pull: the same identity, no second
			// generation.
			s.writeControl("rules-member.json", wiringMember(7, wiringHost))
			if rep, err := r.rt.Refresh(context.Background()); err != nil || rep.Directory.Error != "" {
				t.Fatalf("the good pull: %+v, %v", rep.Directory, err)
			}
			if st := r.rt.Status().Rules; st.Refused != "" || st.RevisionInForce != 7 {
				t.Fatalf("after the good pull: status %+v", st)
			}
			if r.be.called("RulesChanged 2") || r.rules.Snapshot().Gen != 1 {
				t.Fatalf("the good pull of the same rules started another generation: %v, generation %d", r.be.calls, r.rules.Snapshot().Gen)
			}
		})
	}
}

// userNames are the names of us, in order.
func userNames(us []users.User) []string {
	out := make([]string, 0, len(us))
	for _, u := range us {
		out = append(out, u.Name)
	}
	return out
}

// TestServeWiresOneCatalog: serve builds the one catalog through
// serverRules and gives that variable to the API, whose guard is the one
// the SSH server uses (api.Server.SetRules reaches the guard it was built
// with), and to each backend it builds, with the slot's report for every
// backend that admits gated sheds (Firecracker and VZ, which re-push a
// change to their running sheds); the backend is attached to the fan-out
// once built, and the publication hook gets the fan-out. Nothing else in
// shed-server builds a catalog of its own (netrules.Static, or a runtime's
// Rules) for production. The behaviour is held by the tests above; this
// holds serve to the same wiring.
//
// At plan 047's S12 the VZ case fails until S7 (the VZ re-push) is merged:
// without the report, a VZ server would acknowledge every generation at
// once and state an in-force revision its running sheds do not hold.
func TestServeWiresOneCatalog(t *testing.T) {
	fset := token.NewFileSet()
	files, err := filepath.Glob("*.go")
	if err != nil {
		t.Fatal(err)
	}
	var serve *ast.FuncDecl
	for _, name := range files {
		if strings.HasSuffix(name, "_test.go") {
			continue
		}
		src, err := os.ReadFile(name)
		if err != nil {
			t.Fatal(err)
		}
		f, err := parser.ParseFile(fset, name, src, 0)
		if err != nil {
			t.Fatal(err)
		}
		for _, d := range f.Decls {
			fn, ok := d.(*ast.FuncDecl)
			if !ok {
				continue
			}
			if fn.Name.Name == "runServe" {
				serve = fn
			}
			ast.Inspect(fn, func(n ast.Node) bool {
				call, ok := n.(*ast.CallExpr)
				if !ok {
					return true
				}
				if name := callName(call); (name == "netrules.Static" || strings.HasSuffix(name, ".Rules") && len(call.Args) == 1) && fn.Name.Name != "serverRules" {
					t.Errorf("%s: %s builds a catalog of its own (%s): take serverRules's", fset.Position(call.Pos()), fn.Name.Name, name)
				}
				return true
			})
		}
	}
	if serve == nil {
		t.Fatal("no runServe")
	}
	var calls []*ast.CallExpr
	var beSet []token.Pos // every assignment to be
	guardSet := 0         // guard := backend.NewGuard(be)
	ast.Inspect(serve, func(n ast.Node) bool {
		switch v := n.(type) {
		case *ast.CallExpr:
			calls = append(calls, v)
		case *ast.AssignStmt:
			for i, l := range v.Lhs {
				switch argName(l) {
				case "be":
					beSet = append(beSet, v.Pos())
				case "guard":
					if i < len(v.Rhs) {
						if c, ok := v.Rhs[i].(*ast.CallExpr); ok && callName(c) == "backend.NewGuard" && len(c.Args) == 1 && argName(c.Args[0]) == "be" {
							guardSet++
						} else {
							guardSet = -1000 // guard is also something else
						}
					}
				}
			}
		}
		return true
	})
	first := func(c *ast.CallExpr) string {
		if len(c.Args) == 0 {
			return ""
		}
		return argName(c.Args[0])
	}
	for _, tc := range []struct {
		want  string
		match func(*ast.CallExpr) bool
	}{
		{"serverRules(cfg, dirRuntime)", func(c *ast.CallExpr) bool {
			return callName(c) == "serverRules" && len(c.Args) == 2 && argName(c.Args[1]) == "dirRuntime"
		}},
		{"apiServer.SetRules(rules)", func(c *ast.CallExpr) bool {
			return callName(c) == "apiServer.SetRules" && len(c.Args) == 1 && argName(c.Args[0]) == "rules"
		}},
		{"api.NewServer(guard, ...)", func(c *ast.CallExpr) bool {
			return callName(c) == "api.NewServer" && first(c) == "guard"
		}},
		{"sshd.NewServer(guard, ...)", func(c *ast.CallExpr) bool {
			return callName(c) == "sshd.NewServer" && first(c) == "guard"
		}},
		{"rulesSlot.attach(be), after every backend is built", func(c *ast.CallExpr) bool {
			if callName(c) != "rulesSlot.attach" || len(c.Args) != 1 || argName(c.Args[0]) != "be" || len(beSet) == 0 {
				return false
			}
			return !slices.ContainsFunc(beSet, func(p token.Pos) bool { return p > c.Pos() })
		}},
		{"onPublication(..., rulesFan)", func(c *ast.CallExpr) bool {
			return callName(c) == "onPublication" && len(c.Args) == 4 && argName(c.Args[3]) == "rulesFan"
		}},
		{"firecracker.NewClient(..., rules, rulesSlot.applied, ...)", func(c *ast.CallExpr) bool {
			return callName(c) == "firecracker.NewClient" && hasArg(c, "rules") && hasArg(c, "rulesSlot.applied")
		}},
		{"vz.NewClient(..., rules, rulesSlot.applied, ...)", func(c *ast.CallExpr) bool {
			return callName(c) == "vz.NewClient" && hasArg(c, "rules") && hasArg(c, "rulesSlot.applied")
		}},
		{"newRemoteBackend(..., rules)", func(c *ast.CallExpr) bool {
			return callName(c) == "newRemoteBackend" && hasArg(c, "rules")
		}},
	} {
		t.Run(tc.want, func(t *testing.T) {
			if !slices.ContainsFunc(calls, tc.match) {
				t.Errorf("runServe does not call %s", tc.want)
			}
		})
	}
	t.Run("a refused attach stops serve", func(t *testing.T) {
		stops := false
		ast.Inspect(serve, func(n ast.Node) bool {
			ifs, ok := n.(*ast.IfStmt)
			if !ok || ifs.Init == nil {
				return true
			}
			as, ok := ifs.Init.(*ast.AssignStmt)
			if !ok || len(as.Rhs) != 1 {
				return true
			}
			c, ok := as.Rhs[0].(*ast.CallExpr)
			if !ok || callName(c) != "rulesSlot.attach" || len(ifs.Body.List) == 0 {
				return true
			}
			if ret, ok := ifs.Body.List[0].(*ast.ReturnStmt); ok && len(ret.Results) == 1 && argName(ret.Results[0]) == "err" {
				stops = true
			}
			return true
		})
		if !stops {
			t.Error("runServe does not return rulesSlot.attach's error (if err := rulesSlot.attach(be); err != nil { return err })")
		}
	})
	t.Run("guard := backend.NewGuard(be), once", func(t *testing.T) {
		if guardSet != 1 {
			t.Errorf("runServe does not set guard once, to backend.NewGuard(be) (%d)", guardSet)
		}
	})
	// No attach of anything but be, and no second slot.
	t.Run("one slot, attached to be only", func(t *testing.T) {
		for _, c := range calls {
			if strings.HasSuffix(callName(c), ".attach") && (callName(c) != "rulesSlot.attach" || first(c) != "be") {
				t.Errorf("%s: %s(%s): only the backend be is attached, to serve's one slot", fset.Position(c.Pos()), callName(c), first(c))
			}
			if strings.HasSuffix(callName(c), ".slot") {
				t.Errorf("%s: a second slot (%s)", fset.Position(c.Pos()), callName(c))
			}
		}
	})
}

// callName is a call's function as written: name or pkg.name (x.y for a
// method on a variable).
func callName(c *ast.CallExpr) string {
	return argName(c.Fun)
}

// argName is an identifier or a selector of one as written, else "".
func argName(e ast.Expr) string {
	switch v := e.(type) {
	case *ast.Ident:
		return v.Name
	case *ast.SelectorExpr:
		if x := argName(v.X); x != "" {
			return x + "." + v.Sel.Name
		}
	}
	return ""
}

func hasArg(c *ast.CallExpr, name string) bool {
	for _, a := range c.Args {
		if argName(a) == name {
			return true
		}
	}
	return false
}

// e2eHTTPClient is a client with id's certificate, on new connections.
func e2eHTTPClient(id *e2eIdentity) *http.Client {
	return &http.Client{Timeout: 30 * time.Second, Transport: &http.Transport{
		DisableKeepAlives: true,
		TLSClientConfig:   &tls.Config{Certificates: []tls.Certificate{id.cert}, InsecureSkipVerify: true, MinVersion: tls.VersionTLS12}, //nolint:gosec // the test pins nothing; the server's check is what is tested
	}}
}

// TestAttachRefusesAGatedBackendThatDoesNotRepush: on a server linked to an
// account service, a Firecracker or VZ backend that is not a
// backend.RulesRepusher is refused when attached (serve then does not
// start): acknowledged at once, it would let the server state a revision
// in force that its running sheds do not hold. The remote backend, and any
// backend of a standalone server, may acknowledge at once (§3.3.10).
func TestAttachRefusesAGatedBackendThatDoesNotRepush(t *testing.T) {
	for _, tc := range []struct {
		name      string
		backend   string
		linked    bool
		repushes  bool
		wantError bool
	}{
		{"linked firecracker, repushes", config.BackendFirecracker, true, true, false},
		{"linked firecracker, does not repush", config.BackendFirecracker, true, false, true},
		{"linked vz, repushes", config.BackendVZ, true, true, false},
		{"linked vz, does not repush", config.BackendVZ, true, false, true},
		{"linked remote, does not repush", config.BackendRemote, true, false, false},
		{"standalone firecracker, does not repush", config.BackendFirecracker, false, false, false},
		{"standalone vz, does not repush", config.BackendVZ, false, false, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			cfg := &config.ServerConfig{DefaultBackend: tc.backend}
			var dir *directory.Runtime
			if tc.linked {
				dir = &directory.Runtime{}
			}
			_, _, slot := serverRules(cfg, dir)
			var be any = notRepusher{}
			if tc.repushes {
				be = &fakeRepusher{}
			}
			err := slot.attach(be)
			if (err != nil) != tc.wantError {
				t.Fatalf("attach: %v, want an error: %v", err, tc.wantError)
			}
			if err != nil && !strings.Contains(err.Error(), tc.backend) {
				t.Fatalf("the refusal does not name the backend: %v", err)
			}
			if got := slot.repusher != nil; got != (tc.repushes && err == nil) {
				t.Fatalf("attached a repusher: %v", got)
			}
		})
	}
}
