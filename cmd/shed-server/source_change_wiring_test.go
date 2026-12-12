package main

import (
	"context"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/charliek/shed/internal/config"
	"github.com/charliek/shed/internal/delivery"
	"github.com/charliek/shed/internal/gate/policy"
	"github.com/charliek/shed/internal/gatecred"
	"github.com/charliek/shed/internal/gatecred/lifecycle"
	"github.com/charliek/shed/internal/netrules"
	"github.com/charliek/shed/internal/plugin"
	"github.com/charliek/shed/internal/source"
	"github.com/charliek/shed/internal/source/fake"
)

// Plan 048 A10, Z5: wireSourceChange tells the gate-credential manager of
// a person's bind and unbind through the registry, and the store has
// unloaded the person's values and written each record's source by the
// time Move or UnbindIf returns (so before the route answers). A nil
// manager (the remote backend) is skipped.
func TestWireSourceChange(t *testing.T) {
	wireSourceChange(plugin.NewRegistry(), nil)
	sh := &config.Shed{Name: "box", CreatedAt: time.Date(2026, 12, 1, 0, 0, 0, 0, time.UTC), User: "alice",
		NetworkProfile: config.NetworkProfileGated, NetworkRules: []string{"apis"}, Status: config.StatusRunning}
	cfg := &config.ServerConfig{Network: &config.NetworkConfig{RuleSets: map[string]config.RuleSetConfig{
		"apis": {Allow: []config.RuleEntryConfig{{Host: "api.example.test"}}},
	}}}
	dir := t.TempDir()
	store := gatecred.NewStore(func(string) string { return dir })
	inc := lifecycle.Inc(sh)
	if err := store.Replace(inc, gatecred.Owner{User: "alice", Origin: delivery.OriginDirectory}, gatecred.SourceService, []gatecred.Meta{{
		Name: "github", Placeholder: "shedgate_" + strings.Repeat("a", 32),
		Rules: []policy.CredentialRule{{Host: "api.example.test", Header: "Authorization", Scheme: policy.SchemeBearer}},
	}}); err != nil {
		t.Fatal(err)
	}
	store.Boot(inc, false)
	host := &ackingHost{runningHost: runningHost{sh: sh}}
	m := lifecycle.New(store, cfg, netrules.Static(cfg), host, nil)
	host.m = m
	t.Cleanup(m.Close)
	// As the server sets them: alice is a person on a trusted list.
	m.SetOrigin(func(string) string { return delivery.OriginDirectory })
	m.SetPresence(func(string) (bool, bool) { return true, true })

	reg := plugin.NewRegistry()
	reg.SetBindings(fake.New(source.Options{}))
	reg.SetSourcePolicy(func(string) string { return delivery.PolicyServiceOrMachine })
	wireSourceChange(reg, m)
	machine := source.Machine{ID: strings.Repeat("1", 32), Name: "laptop"}
	ctx := context.Background()
	if _, err := reg.SubscribeDelivery(ctx, "alice", machine, ""); err != plugin.ErrSourceIsService {
		t.Fatalf("set-up: %v", err)
	}
	// In order: the bind, then the unbind, each from values held, and each
	// one's background work over before the next.
	for _, step := range []struct {
		name   string
		change func() error
		want   string
	}{
		{"the bind", func() error {
			_, err := reg.Move(ctx, "alice", machine.ID, "user alice")
			return err
		}, gatecred.SourceMachine(machine.ID)},
		{"the unbind", func() error {
			res, err := reg.Unbind(ctx, "alice", "user alice")
			if err == nil && !res.Unbound {
				return errors.New("nothing was unbound")
			}
			return err
		}, gatecred.SourceService},
	} {
		t.Run(step.name, func(t *testing.T) {
			store.Load(inc, store.Begin(inc), []gatecred.Value{{Name: "github", Value: "fixture-gate-value-0123456789"}})
			if err := step.change(); err != nil {
				t.Fatal(err)
			}
			loaded, values := store.Values(inc)
			st, _ := store.Snapshot(inc)
			if !loaded || len(values) != 0 || !st.Offline {
				t.Fatalf("returned with the values loaded %v, %d of them, offline %v", loaded, len(values), st.Offline)
			}
			if got := recordSourceOf(t, dir); got != step.want {
				t.Fatalf("the record names %q, want %q", got, step.want)
			}
			m.Wait()
		})
	}
}

// countingRequester records the requests for values it is given; each
// ends as answered, with nothing to apply (no retries).
type countingRequester struct {
	mu   sync.Mutex
	reqs []gatecred.ValuesRequest
}

func (r *countingRequester) Periodic(string, string) bool { return false }
func (r *countingRequester) RequestValues(_ context.Context, req gatecred.ValuesRequest) error {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.reqs = append(r.reqs, req)
	return nil
}
func (r *countingRequester) count() int {
	r.mu.Lock()
	defer r.mu.Unlock()
	return len(r.reqs)
}

// Plan 048 P1 review, CodeRabbit 1: through wireSourceChange, a version 3
// delivery stream of the user's machine asks again for the values of a
// running gated shed whose last request found no source; a version 2
// stream asks nothing. A nil manager is skipped.
func TestWireDeliveryConnected(t *testing.T) {
	sh := &config.Shed{Name: "box", CreatedAt: time.Date(2026, 12, 1, 0, 0, 0, 0, time.UTC), User: "alice",
		NetworkProfile: config.NetworkProfileGated, NetworkRules: []string{"apis"}, Status: config.StatusRunning}
	cfg := &config.ServerConfig{Network: &config.NetworkConfig{RuleSets: map[string]config.RuleSetConfig{
		"apis": {Allow: []config.RuleEntryConfig{{Host: "api.example.test"}}},
	}}}
	dir := t.TempDir()
	store := gatecred.NewStore(func(string) string { return dir })
	inc := lifecycle.Inc(sh)
	if err := store.Replace(inc, gatecred.Owner{User: "alice", Origin: delivery.OriginLocal}, "", []gatecred.Meta{{
		Name: "github", Placeholder: "shedgate_" + strings.Repeat("a", 32),
		Rules: []policy.CredentialRule{{Host: "api.example.test", Header: "Authorization", Scheme: policy.SchemeBearer}},
	}}); err != nil {
		t.Fatal(err)
	}
	store.Boot(inc, false)
	store.Failed(inc, store.Begin(inc)) // its start found no source
	m := lifecycle.New(store, cfg, netrules.Static(cfg), runningHost{sh: sh}, nil)
	t.Cleanup(m.Close)
	m.SetOrigin(func(string) string { return delivery.OriginLocal })
	req := &countingRequester{}
	m.SetRequester(req)

	reg := plugin.NewRegistry()
	reg.SetBindings(fake.New(source.Options{}))
	reg.SetSourcePolicy(func(string) string { return delivery.PolicyMachine })
	wireSourceChange(reg, m)
	ctx := context.Background()
	for _, c := range []struct {
		name    string
		version int
		asked   int
	}{
		{"version 2", delivery.Version, 0},
		{"version 3", delivery.VersionGate, 1},
	} {
		t.Run(c.name, func(t *testing.T) {
			before := req.count()
			st, err := reg.SubscribeDeliveryVersion(ctx, "alice", source.Machine{ID: strings.Repeat("1", 32), Name: "laptop"}, "", c.version)
			if err != nil {
				t.Fatal(err)
			}
			m.Wait()
			reg.UnregisterDelivery(st)
			if n := req.count() - before; n != c.asked {
				t.Fatalf("%d request(s), want %d", n, c.asked)
			}
		})
	}
}

// ackingHost is runningHost whose gate acknowledges each push as the
// backends report it (Manager.Pushed), which ends a source change's
// removal.
type ackingHost struct {
	runningHost
	m *lifecycle.Manager
}

func (h *ackingHost) Push(_ context.Context, sh *config.Shed) error {
	h.m.Pushed(sh, h.m.Attach(sh))
	return nil
}

// recordSourceOf is the source the gate record in dir names.
func recordSourceOf(t *testing.T, dir string) string {
	t.Helper()
	data, err := os.ReadFile(filepath.Join(dir, gatecred.FileName))
	if err != nil {
		t.Fatal(err)
	}
	var rec struct {
		Source string `json:"source"`
	}
	if err := json.Unmarshal(data, &rec); err != nil {
		t.Fatal(err)
	}
	return rec.Source
}
