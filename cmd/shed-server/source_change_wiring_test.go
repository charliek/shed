package main

import (
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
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
	store.Load(inc, store.Begin(inc), []gatecred.Value{{Name: "github", Value: "fixture-gate-value-0123456789"}})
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
	unloaded := func(what, want string) {
		t.Helper()
		loaded, values := store.Values(inc)
		st, _ := store.Snapshot(inc)
		if !loaded || len(values) != 0 || !st.Offline {
			t.Fatalf("%s: returned with the values loaded %v, %d of them, offline %v", what, loaded, len(values), st.Offline)
		}
		if got := recordSourceOf(t, dir); got != want {
			t.Fatalf("%s: the record names %q, want %q", what, got, want)
		}
	}
	if _, err := reg.Move(ctx, "alice", machine.ID, "user alice"); err != nil {
		t.Fatal(err)
	}
	unloaded("the bind", gatecred.SourceMachine(machine.ID))
	m.Wait()
	store.Load(inc, store.Begin(inc), []gatecred.Value{{Name: "github", Value: "fixture-gate-value-0123456789"}})
	if res, err := reg.Unbind(ctx, "alice", "user alice"); err != nil || !res.Unbound {
		t.Fatalf("Unbind = %+v, %v", res, err)
	}
	unloaded("the unbind", gatecred.SourceService)
	m.Wait()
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
