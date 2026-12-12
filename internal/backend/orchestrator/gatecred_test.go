package orchestrator

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/charliek/shed/internal/config"
	"github.com/charliek/shed/internal/delivery"
	"github.com/charliek/shed/internal/delivery/deliverytest"
	"github.com/charliek/shed/internal/gate/policy"
	"github.com/charliek/shed/internal/gatecred"
	"github.com/charliek/shed/internal/gatecred/lifecycle"
	"github.com/charliek/shed/internal/lockmap"
	"github.com/charliek/shed/internal/netrules"
)

// Stage 1's gate seam (plan 045 C3): an accepted answer's gate credentials
// replace the shed's metadata; a gated shed's values reach the store and
// its gate before anything is written or cloned; any other shed keeps no
// value; placeholders are stable per incarnation and name.

const (
	gateToken = "ghp_FixtureTokenNotACredential0001"
	gateKey   = "sk-fixture-model-key-not-a-key-0001"
)

// orderAgent is an agent that logs each write in a shared log.
type orderAgent struct {
	*deliverytest.Agent
	log *eventLog
}

func (a orderAgent) Run(ctx context.Context, argv []string, stdin io.Reader, stdout io.Writer, max int) (int, error) {
	a.log.add("write")
	return a.Agent.Run(ctx, argv, stdin, stdout, max)
}

type eventLog struct {
	mu     sync.Mutex
	events []string
}

func (l *eventLog) add(e string) {
	l.mu.Lock()
	defer l.mu.Unlock()
	l.events = append(l.events, e)
}

func (l *eventLog) list() []string {
	l.mu.Lock()
	defer l.mu.Unlock()
	return slices.Clone(l.events)
}

// gateAnswer answers with the token in a file (twice) and the key as an env
// value, and both as gate credentials; extra adds a third credential.
func gateAnswer(extra bool) func(req *delivery.Request) []byte {
	return func(req *delivery.Request) []byte {
		gate := []deliverytest.GateCred{
			{Name: "github", Value: gateToken, Rules: []deliverytest.GateRule{{Host: "api.git.example.test", Header: "Authorization", Scheme: "bearer"}}},
			{Name: "model-key", Value: gateKey, Rules: []deliverytest.GateRule{{Host: "api.model.example.test", Header: "x-api-key", Scheme: "raw"}}},
		}
		if extra {
			gate = append(gate, deliverytest.GateCred{Name: "other", Value: "fixture-other-value-0001", Rules: []deliverytest.GateRule{{Host: "other.example.test", Header: "Authorization", Scheme: "bearer"}}})
		}
		return deliverytest.GateAnswerOf(req.ID,
			[]deliverytest.FileItem{{Name: "github", Provider: "github", Stage: 1, Base: delivery.BaseHome, Path: ".config/gh/hosts.yml", Mode: "0600",
				Content: []byte("oauth_token: " + gateToken + "\nagain: " + gateToken + "\n")}},
			[]deliverytest.EnvItem{{Name: "model", Provider: "api-keys", Variable: "EXAMPLE_MODEL_KEY", Value: gateKey}},
			nil, gate)
	}
}

// gateFixture is a running shed of alice's with the given network
// profile, a v3 machine source answering with answer, a store, and a seam
// that logs.
type gateFixture struct {
	f     *fakeLocal
	svc   *delivery.Service
	src   *deliverytest.Source
	store *gatecred.Store
	// dir is the shed's instance directory (the store's files).
	dir   string
	agent *deliverytest.Agent
	log   *eventLog
	// ensureErr, when set, fails the seam.
	ensureErr error
	// atEnsure is the store's values when the seam ran; removes is what
	// each run of the seam was told.
	atEnsure []gatecred.Value
	removes  []bool
}

func newGateFixture(t *testing.T, profile string, answer func(*delivery.Request) []byte) *gateFixture {
	t.Helper()
	g := &gateFixture{log: &eventLog{}, agent: deliverytest.NewAgent()}
	dir := t.TempDir()
	g.dir = dir
	g.store = gatecred.NewStore(func(string) string { return dir })
	g.src = deliverytest.NewSource()
	g.svc = delivery.NewService(g.src, 10*time.Second)
	g.src.Attach(g.svc)
	g.src.SetVersion("alice", delivery.VersionGate)
	g.src.Set("alice", deliverytest.Answer, answer)
	sh := running()
	sh.User = "alice"
	sh.NetworkProfile = profile
	g.f = &fakeLocal{shed: sh, id: "abc", writer: orderAgent{g.agent, g.log}, gcred: g.store}
	g.f.ensure = func(_ context.Context, removes bool) error {
		g.log.add("ensure")
		g.removes = append(g.removes, removes)
		_, g.atEnsure = g.store.Values(g.inc())
		return g.ensureErr
	}
	return g
}

func (g *gateFixture) inc() gatecred.Incarnation {
	return gatecred.Incarnation{Name: "box", CreatedAt: g.f.shed.CreatedAt}
}

func (g *gateFixture) provision(t *testing.T) error {
	t.Helper()
	var busy lockmap.NamedMutexMap
	_, err := provision(g.f, g.svc, &busy)
	return err
}

// placeholders are the store's placeholders, by name.
func (g *gateFixture) placeholders(t *testing.T) map[string]string {
	t.Helper()
	owner, metas, err := g.store.Credentials(g.inc())
	if err != nil {
		t.Fatal(err)
	}
	if owner != (gatecred.Owner{User: "alice", Origin: delivery.OriginLocal}) {
		t.Fatalf("owner %+v", owner)
	}
	out := map[string]string{}
	for _, m := range metas {
		if !policy.ValidPlaceholder(m.Placeholder) {
			t.Fatalf("placeholder %q", m.Placeholder)
		}
		out[m.Name] = m.Placeholder
	}
	return out
}

func valueNames(vs []gatecred.Value) []string {
	var out []string
	for _, v := range vs {
		out = append(out, v.Name+"="+string(v.Value))
	}
	return out
}

// TestGateSeamGated: a gated shed's values reach the store and the gate
// (EnsureTermination) before stage 1 writes, and the items written hold the
// placeholders, never the values.
func TestGateSeamGated(t *testing.T) {
	g := newGateFixture(t, config.NetworkProfileGated, gateAnswer(false))
	if err := g.provision(t); err != nil {
		t.Fatal(err)
	}
	if ev := g.log.list(); len(ev) < 2 || ev[0] != "ensure" || ev[1] != "write" {
		t.Fatalf("order %v: the gate must hold the values before stage 1 writes", ev)
	}
	if got := valueNames(g.atEnsure); !slices.Equal(got, []string{"github=" + gateToken, "model-key=" + gateKey}) {
		t.Fatalf("values at the seam %v", len(got))
	}
	ph := g.placeholders(t)
	if len(ph) != 2 || ph["github"] == ph["model-key"] {
		t.Fatalf("placeholders %v", ph)
	}
	if g.agent.Wrote(gateToken) || g.agent.Wrote(gateKey) || !g.agent.Wrote(ph["github"]) || !g.agent.Wrote(ph["model-key"]) {
		t.Fatal("the writer was given a value, or not the placeholders")
	}
	if w := g.agent.Writes(); len(w) == 0 || strings.Count(string(w[0].Files[0].Content), ph["github"]) != 2 {
		t.Fatalf("every occurrence is replaced: %d writes", len(w))
	}
	if g.f.rec == nil || g.f.rec.Steps.Stage1.State != delivery.StepDone {
		t.Fatalf("record %+v", g.f.rec)
	}
}

// TestGateSeamNotGated (O2, G11, P18(e)): for an open, isolated or none
// shed, the values never reach the store or the gate; the metadata holds
// the credentials (placeholder only) and the items their placeholders.
func TestGateSeamNotGated(t *testing.T) {
	for _, profile := range []string{config.NetworkProfileOpen, config.NetworkProfileIsolated, config.NetworkProfileNone} {
		t.Run(profile, func(t *testing.T) {
			g := newGateFixture(t, profile, gateAnswer(false))
			if err := g.provision(t); err != nil {
				t.Fatal(err)
			}
			if ev := g.log.list(); slices.Contains(ev, "ensure") {
				t.Fatalf("the gate seam ran for a %s shed: %v", profile, ev)
			}
			if loaded, vs := g.store.Values(g.inc()); loaded || len(vs) != 0 {
				t.Fatalf("the store holds values: loaded %v, %d", loaded, len(vs))
			}
			ph := g.placeholders(t)
			if len(ph) != 2 || g.agent.Wrote(gateToken) || g.agent.Wrote(gateKey) || !g.agent.Wrote(ph["github"]) {
				t.Fatalf("placeholders %v", ph)
			}
		})
	}
}

// TestGateSeamPlaceholdersStable: a second provision keeps each name's
// placeholder; a new name gets a new one; a name the answer drops is gone.
func TestGateSeamPlaceholdersStable(t *testing.T) {
	g := newGateFixture(t, config.NetworkProfileGated, gateAnswer(false))
	if err := g.provision(t); err != nil {
		t.Fatal(err)
	}
	first := g.placeholders(t)
	g.src.Set("alice", deliverytest.Answer, gateAnswer(true))
	if err := g.provision(t); err != nil {
		t.Fatal(err)
	}
	second := g.placeholders(t)
	if second["github"] != first["github"] || second["model-key"] != first["model-key"] || second["other"] == "" ||
		second["other"] == first["github"] || second["other"] == first["model-key"] {
		t.Fatalf("first %v, second %v", first, second)
	}
	// An answer with no gate member clears the set (values and metadata).
	g.src.Set("alice", deliverytest.Answer, func(req *delivery.Request) []byte {
		return deliverytest.GateAnswerOf(req.ID, nil, nil, nil, nil)
	})
	if err := g.provision(t); err != nil {
		t.Fatal(err)
	}
	if _, metas, _ := g.store.Credentials(g.inc()); len(metas) != 0 {
		t.Fatalf("metadata after an answer with none: %d", len(metas))
	}
	if loaded, vs := g.store.Values(g.inc()); !loaded || len(vs) != 0 {
		t.Fatalf("values after an answer with none: %v %d", loaded, len(vs))
	}
}

// TestGateSeamPlaceholdersPerIncarnation (P14): a shed made again under the
// name (or from a snapshot, or a fork: another creation time) has none of
// the first's placeholders; nor does another owner.
func TestGateSeamPlaceholdersPerIncarnation(t *testing.T) {
	g := newGateFixture(t, config.NetworkProfileGated, gateAnswer(false))
	if err := g.provision(t); err != nil {
		t.Fatal(err)
	}
	ls, err := g.f.LoadShed(context.Background(), "box", false)
	if err != nil {
		t.Fatal(err)
	}
	if ph := placeholdersOf(ls, "alice"); len(ph) != 2 {
		t.Fatalf("the shed's own placeholders: %v", ph)
	}
	if ph := placeholdersOf(ls, "bob"); ph != nil {
		t.Fatalf("another user is given the placeholders: %v", ph)
	}
	ls.Shed.CreatedAt = ls.Shed.CreatedAt.Add(time.Second)
	if ph := placeholdersOf(ls, "alice"); ph != nil {
		t.Fatalf("another incarnation is given the placeholders: %v", ph)
	}
	ls.GateCredentials = nil
	if ph := placeholdersOf(ls, "alice"); ph != nil {
		t.Fatalf("no store: %v", ph)
	}
}

// TestGateSeamFailureFailsTheStage: a push that fails ends the run before
// stage 1 writes or the clone runs, marks the values unpushed, and saves no
// record of the attempt.
func TestGateSeamFailureFailsTheStage(t *testing.T) {
	g := newGateFixture(t, config.NetworkProfileGated, gateAnswer(false))
	g.ensureErr = errors.New("the gate is not reachable")
	err := g.provision(t)
	if !errors.Is(err, delivery.ErrGateCredentials) {
		t.Fatalf("err = %v", err)
	}
	if strings.Contains(err.Error(), gateToken) || strings.Contains(err.Error(), gateKey) {
		t.Fatal("the error holds a value")
	}
	if len(g.agent.Writes()) != 0 || len(g.f.withheld) != 0 {
		t.Fatalf("%d writes, %d clones after the failed seam", len(g.agent.Writes()), len(g.f.withheld))
	}
	if len(g.f.saved) != 0 {
		t.Fatalf("%d records saved", len(g.f.saved))
	}
	// The values are kept in memory, marked unpushed: the gate never got
	// them.
	st, err := g.store.Snapshot(g.inc())
	if err != nil {
		t.Fatal(err)
	}
	if !st.Loaded || !st.Unpushed {
		t.Fatalf("after the failed seam: loaded %v, unpushed %v", st.Loaded, st.Unpushed)
	}
}

// TestCreateFailsWhenTheGateSeamFails: a create whose gated shed's gate
// credentials cannot be set up fails, with ErrGateCredentials.
func TestCreateFailsWhenTheGateSeamFails(t *testing.T) {
	g := newGateFixture(t, config.NetworkProfileGated, gateAnswer(false))
	g.ensureErr = errors.New("the gate is not reachable")
	b := newMockBackend()
	b.service, b.agent = g.svc, g.agent
	req := config.CreateShedRequest{Name: "box", User: "alice"}
	fl := b.local(req)
	fl.shed.NetworkProfile = config.NetworkProfileGated
	fl.gcred, fl.ensure = g.store, g.f.ensure
	if _, err := createAll(context.Background(), b, req); !errors.Is(err, delivery.ErrGateCredentials) {
		t.Fatalf("create = %v, want ErrGateCredentials", err)
	}
	if len(g.agent.Writes()) != 0 {
		t.Fatal("stage 1 wrote after the failed seam")
	}
}

// TestProvisionRecordsWhoAnswered (plan 048 S0.8, Z5): the record names the
// source whose answer gave the metadata (here alice's bound machine), the
// one the start-up compares with the owner's source then.
func TestProvisionRecordsWhoAnswered(t *testing.T) {
	g := newGateFixture(t, config.NetworkProfileGated, gateAnswer(false))
	if err := g.provision(t); err != nil {
		t.Fatal(err)
	}
	data, err := os.ReadFile(filepath.Join(g.dir, gatecred.FileName))
	if err != nil {
		t.Fatal(err)
	}
	var rec struct {
		Source string `json:"source"`
	}
	if err := json.Unmarshal(data, &rec); err != nil {
		t.Fatal(err)
	}
	if want := gatecred.SourceMachine(deliverytest.Machine.MachineID); rec.Source != want {
		t.Fatalf("the record names %q, want %q", rec.Source, want)
	}
}

// TestProvisionRacingASourceChange (H6b review, grok 3; re-review, sol
// 5): a provision whose request is current when GateCredentials begins,
// with its person's source changing (Unload, which takes no shed lock)
// just before its replace, fails stale and writes nothing: the record
// names the source now chosen with its removal pending, its metadata is
// the earlier delivery's, and no value is loaded.
func TestProvisionRacingASourceChange(t *testing.T) {
	g := newGateFixture(t, config.NetworkProfileGated, gateAnswer(false))
	if err := g.provision(t); err != nil {
		t.Fatal(err)
	}
	g.src.Set("alice", deliverytest.Answer, gateAnswer(true))
	raced := false
	beforeGateReplace = func() {
		raced = true
		if got, errs := g.store.Unload(delivery.OriginLocal, "alice", gatecred.SourceService); len(got) != 1 || len(errs) != 0 {
			t.Errorf("Unload = %v, %v", got, errs)
		}
	}
	t.Cleanup(func() { beforeGateReplace = nil })
	err := g.provision(t)
	if !raced {
		t.Fatal("the race was not run")
	}
	if !errors.Is(err, gatecred.ErrStale) {
		t.Fatalf("the replaced source's provision = %v, want stale", err)
	}
	data, rerr := os.ReadFile(filepath.Join(g.dir, gatecred.FileName))
	if rerr != nil {
		t.Fatal(rerr)
	}
	var rec struct {
		Source         string          `json:"source"`
		RemovalPending bool            `json:"removal_pending"`
		Credentials    []gatecred.Meta `json:"credentials"`
	}
	if err := json.Unmarshal(data, &rec); err != nil {
		t.Fatal(err)
	}
	if rec.Source != gatecred.SourceService || !rec.RemovalPending || len(rec.Credentials) != 2 {
		t.Fatalf("the record after the race: source %q, pending %v, %d credentials (want the earlier delivery's 2)", rec.Source, rec.RemovalPending, len(rec.Credentials))
	}
	if _, v := g.store.Values(g.inc()); len(v) != 0 {
		t.Fatalf("%d values loaded from the replaced source", len(v))
	}
}

// itemsOnly answers with an env item and no gate credentials.
func itemsOnly(req *delivery.Request) []byte {
	return deliverytest.GateAnswerOf(req.ID, nil,
		[]deliverytest.EnvItem{{Name: "model", Provider: "api-keys", Variable: "EXAMPLE_MODEL_KEY", Value: gateKey}}, nil, nil)
}

// managerHost is a lifecycle.Host for a gate fixture's shed: its pushes
// build the shed's state (Attach) and fail with pushErr; its closes are
// counted and fail with closeErr.
type managerHost struct {
	mu                sync.Mutex
	m                 *lifecycle.Manager
	pushes, closes    int
	pushErr, closeErr error
}

func (h *managerHost) Lock(string) func() { return func() {} }
func (h *managerHost) Current(context.Context, gatecred.Incarnation) (*lifecycle.Current, error) {
	return nil, nil
}
func (h *managerHost) Push(_ context.Context, sh *config.Shed) error {
	h.m.Attach(sh)
	h.mu.Lock()
	defer h.mu.Unlock()
	h.pushes++
	return h.pushErr
}
func (h *managerHost) Close(context.Context, *config.Shed) error {
	h.mu.Lock()
	defer h.mu.Unlock()
	h.closes++
	return h.closeErr
}

// withManager wires the fixture's stage-1 seam to a lifecycle manager over
// its store, as the backends do (its EnsureTermination, told removes).
func (g *gateFixture) withManager(t *testing.T) *managerHost {
	t.Helper()
	cfg := &config.ServerConfig{}
	h := &managerHost{}
	m := lifecycle.New(g.store, cfg, netrules.Static(cfg), h, t.Logf)
	h.m = m
	m.SetOrigin(func(string) string { return delivery.OriginLocal })
	m.SetPresence(func(string) (bool, bool) { return true, true })
	g.f.ensure = func(ctx context.Context, removes bool) error {
		g.log.add("ensure")
		g.removes = append(g.removes, removes)
		sh := *g.f.shed
		return m.EnsureTermination(ctx, &lifecycle.Current{Shed: &sh, ID: g.f.id, Origin: delivery.OriginLocal, Agent: g.agent}, removes)
	}
	return h
}

// TestProvisionRemovalNotPushedCloses (plan 048 P1 review, Z6): a
// provision whose answer takes a credential away (here every one) and
// whose push the gate refuses closes the shed at its gate, and the
// provision fails before stage 1 writes; with the close refused too, the
// provision fails with both. One that only keeps or adds values keeps the
// failed push's not_pushed and closes nothing.
func TestProvisionRemovalNotPushedCloses(t *testing.T) {
	for _, tc := range []struct {
		name     string
		answer   func(*delivery.Request) []byte
		closeErr error
		removes  bool
		closes   int
	}{
		{name: "removed, closed", answer: itemsOnly, removes: true, closes: 1},
		{name: "removed, close refused", answer: itemsOnly, closeErr: errors.New("close refused"), removes: true, closes: 1},
		{name: "kept", answer: gateAnswer(false)},
		{name: "added", answer: gateAnswer(true)},
	} {
		t.Run(tc.name, func(t *testing.T) {
			g := newGateFixture(t, config.NetworkProfileGated, gateAnswer(false))
			if err := g.provision(t); err != nil {
				t.Fatal(err)
			}
			h := g.withManager(t)
			h.pushErr, h.closeErr = errors.New("the gate refused"), tc.closeErr
			g.src.Set("alice", deliverytest.Answer, tc.answer)
			writes := len(g.agent.Writes())
			err := g.provision(t)
			if !errors.Is(err, delivery.ErrGateCredentials) {
				t.Fatalf("provision = %v, want ErrGateCredentials", err)
			}
			if got := g.removes[len(g.removes)-1]; got != tc.removes {
				t.Fatalf("the seam was told removes %v, want %v", got, tc.removes)
			}
			if h.closes != tc.closes {
				t.Fatalf("closes %d, want %d", h.closes, tc.closes)
			}
			if tc.closeErr != nil && !errors.Is(err, tc.closeErr) {
				t.Fatalf("provision = %v, want the refused close in it", err)
			}
			if tc.closes > 0 && tc.closeErr == nil && !strings.Contains(err.Error(), "closed at its gate") {
				t.Fatalf("provision = %v, want it to say the shed was closed", err)
			}
			if n := len(g.agent.Writes()); n != writes {
				t.Fatalf("%d writes after the failed seam", n-writes)
			}
		})
	}
}

// TestProvisionWithNoGateCredentialsRacingABind (plan 048 P1 review): a
// gated shed with no gate credentials, a provision out to its person's
// source, and the person binding another source meanwhile (Unload): the
// answer, with items and no gate credentials, is from the source replaced
// and writes nothing, its items included.
func TestProvisionWithNoGateCredentialsRacingABind(t *testing.T) {
	var g *gateFixture
	unloaded := false
	g = newGateFixture(t, config.NetworkProfileGated, func(req *delivery.Request) []byte {
		// The answer is in hand; the bind commits before it is applied.
		g.store.Unload(delivery.OriginLocal, "alice", gatecred.SourceService)
		unloaded = true
		return itemsOnly(req)
	})
	err := g.provision(t)
	if !unloaded {
		t.Fatal("the bind was not run")
	}
	if !errors.Is(err, gatecred.ErrStale) || !errors.Is(err, delivery.ErrGateCredentials) {
		t.Fatalf("the replaced source's provision = %v, want stale", err)
	}
	if n := len(g.agent.Writes()); n != 0 {
		t.Fatalf("%d writes from the replaced source's answer", n)
	}
	if _, err := os.Stat(filepath.Join(g.dir, gatecred.FileName)); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("a gate record for a shed that never had one: %v", err)
	}
	// Without the bind, the same answer is written.
	g.src.Set("alice", deliverytest.Answer, itemsOnly)
	if err := g.provision(t); err != nil {
		t.Fatal(err)
	}
	if len(g.agent.Writes()) == 0 {
		t.Fatal("the current source's answer was not written")
	}
}
