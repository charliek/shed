package main

import (
	"context"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/charliek/shed/internal/config"
	"github.com/charliek/shed/internal/delivery"
	"github.com/charliek/shed/internal/delivery/deliverytest"
	"github.com/charliek/shed/internal/gate/policy"
	"github.com/charliek/shed/internal/gatecred"
	"github.com/charliek/shed/internal/gatecred/lifecycle"
	"github.com/charliek/shed/internal/netrules"
)

// runningHost is a backend whose one shed is running, gated, and the
// shed's user's own: a refresh can be asked for and applied.
type runningHost struct{ sh *config.Shed }

func (h runningHost) Lock(string) func() { return func() {} }
func (h runningHost) Current(_ context.Context, inc gatecred.Incarnation) (*lifecycle.Current, error) {
	if inc != lifecycle.Inc(h.sh) {
		return nil, nil
	}
	return &lifecycle.Current{Shed: h.sh, ID: "boxid", Origin: delivery.OriginLocal}, nil
}
func (h runningHost) Push(context.Context, *config.Shed) error  { return nil }
func (h runningHost) Close(context.Context, *config.Shed) error { return nil }

// Plan 045 C3: wireGateValues gives the manager delivery's requester. The
// gate reporting it holds no value for the shed's credential (Held) makes
// the manager ask for a refresh; through the wiring, that request reaches
// the user's machine source on its version 3 stream, names the shed as
// shed() reads it, and its answer's value is applied. A manager not wired
// asks nobody. A nil manager (the remote backend) is skipped.
func TestWireGateValues(t *testing.T) {
	wireGateValues(nil, nil, nil)
	const value = "fixture-gate-value-0123456789"
	sh := &config.Shed{Name: "box", CreatedAt: time.Date(2026, 12, 1, 0, 0, 0, 0, time.UTC), User: "alice",
		NetworkProfile: config.NetworkProfileGated, NetworkRules: []string{"apis"}, Status: config.StatusRunning}
	cfg := &config.ServerConfig{Network: &config.NetworkConfig{RuleSets: map[string]config.RuleSetConfig{
		"apis": {Allow: []config.RuleEntryConfig{{Host: "api.example.test"}}},
	}}}
	manager := func(t *testing.T) *lifecycle.Manager {
		dir := t.TempDir()
		store := gatecred.NewStore(func(string) string { return dir })
		if err := store.Replace(lifecycle.Inc(sh), gatecred.Owner{User: "alice", Origin: delivery.OriginLocal}, "", []gatecred.Meta{{
			Name: "github", Placeholder: "shedgate_" + strings.Repeat("a", 32),
			Rules: []policy.CredentialRule{{Host: "api.example.test", Header: "Authorization", Scheme: policy.SchemeBearer}},
		}}); err != nil {
			t.Fatal(err)
		}
		m := lifecycle.New(store, cfg, netrules.Static(cfg), runningHost{sh: sh}, nil)
		t.Cleanup(m.Close)
		m.SetOrigin(func(string) string { return delivery.OriginLocal })
		return m
	}
	source := func() (*deliverytest.Source, *delivery.Service) {
		src := deliverytest.NewSource()
		svc := delivery.NewService(src, 5*time.Second)
		src.Attach(svc)
		src.SetVersion("alice", delivery.VersionGate)
		src.Set("alice", deliverytest.Answer, func(req *delivery.Request) []byte {
			return deliverytest.GateAnswerOf(req.ID, nil, nil, nil, []deliverytest.GateCred{{Name: "github", Value: value,
				Rules: []deliverytest.GateRule{{Host: "api.example.test", Header: "Authorization", Scheme: "bearer"}}}})
		})
		return src, svc
	}
	// applied is the value the manager holds for the credential, once an
	// answer's values were applied.
	applied := func(m *lifecycle.Manager) string {
		loaded, values := m.Store().Values(lifecycle.Inc(sh))
		if !loaded || len(values) != 1 || values[0].Name != "github" {
			return ""
		}
		return string(values[0].Value)
	}

	t.Run("wired", func(t *testing.T) {
		m := manager(t)
		src, svc := source()
		var asked []string
		wireGateValues(m, svc, func(name string) (delivery.RequestShed, error) {
			asked = append(asked, name)
			return delivery.RequestShed{Name: name, ID: "boxid", Backend: delivery.BackendFirecracker, ProjectDir: "/home/shed/box"}, nil
		})
		m.Held(sh, nil)
		m.Wait()
		reqs := src.Requests()
		if len(reqs) != 1 || reqs[0].Reason != delivery.ReasonRefresh || reqs[0].User != "alice" || reqs[0].Shed.Name != "box" || reqs[0].Version != delivery.VersionGate {
			t.Fatalf("requests at the source: %+v", reqs)
		}
		if len(asked) != 1 || asked[0] != "box" {
			t.Fatalf("shed read for %q", asked)
		}
		if applied(m) != value {
			t.Fatal("the answer's value was not applied")
		}
	})
	t.Run("not wired", func(t *testing.T) {
		m := manager(t)
		src, _ := source()
		m.Held(sh, nil)
		m.Wait()
		if n := len(src.Requests()); n != 0 {
			t.Fatalf("%d requests at the source without the wiring", n)
		}
		if applied(m) != "" {
			t.Fatal("a value applied without the wiring")
		}
	})
}

// The switch is off unless the config says so: nothing is logged.
func TestDeliveryTestSwitchOff(t *testing.T) {
	var lines []string
	if err := applyDeliveryTestSwitch(false, func(f string, a ...any) { lines = append(lines, fmt.Sprintf(f, a...)) }); err != nil || len(lines) != 0 {
		t.Fatalf("err %v, lines %q", err, lines)
	}
}

// fakeGatedClient is a Firecracker or VZ client as wireBackend reads it.
type fakeGatedClient struct {
	svc   *delivery.Service
	m     *lifecycle.Manager
	asked []string
}

func (c *fakeGatedClient) SetDelivery(s *delivery.Service)     { c.svc = s }
func (c *fakeGatedClient) GateCredentials() *lifecycle.Manager { return c.m }
func (c *fakeGatedClient) RequestShedOf(name string) (delivery.RequestShed, error) {
	c.asked = append(c.asked, name)
	return delivery.RequestShed{Name: name, ID: "boxid", Backend: delivery.BackendFirecracker, ProjectDir: "/home/shed/box"}, nil
}

// TestWireBackend (C3 review round 2, item 8): runServe wires each
// Firecracker or VZ client through wireBackend, which gives it the
// delivery service, and gives its manager the owner check (a push carries
// the shed's gate credentials) and the start and refresh requests (the
// gate's report reaches the user's source, naming the shed as the client
// reads it). Each of the three is needed: leaving one out fails here.
func TestWireBackend(t *testing.T) {
	if m := wireBackend(&fakeGatedClient{}, delivery.NewService(deliverytest.NewSource(), time.Second), nil); m != nil {
		t.Fatal("a client without a manager")
	}
	const value = "fixture-gate-value-0123456789"
	sh := &config.Shed{Name: "box", CreatedAt: time.Date(2026, 12, 1, 0, 0, 0, 0, time.UTC), User: "alice",
		NetworkProfile: config.NetworkProfileGated, NetworkRules: []string{"apis"}, Status: config.StatusRunning}
	cfg := &config.ServerConfig{Network: &config.NetworkConfig{RuleSets: map[string]config.RuleSetConfig{
		"apis": {Allow: []config.RuleEntryConfig{{Host: "api.example.test"}}},
	}}}
	dir := t.TempDir()
	store := gatecred.NewStore(func(string) string { return dir })
	if err := store.Replace(lifecycle.Inc(sh), gatecred.Owner{User: "alice", Origin: delivery.OriginLocal}, "", []gatecred.Meta{{
		Name: "github", Placeholder: "shedgate_" + strings.Repeat("a", 32),
		Rules: []policy.CredentialRule{{Host: "api.example.test", Header: "Authorization", Scheme: policy.SchemeBearer}},
	}}); err != nil {
		t.Fatal(err)
	}
	m := lifecycle.New(store, cfg, netrules.Static(cfg), runningHost{sh: sh}, nil)
	defer m.Close()
	src := deliverytest.NewSource()
	svc := delivery.NewService(src, 5*time.Second)
	src.Attach(svc)
	src.SetVersion("alice", delivery.VersionGate)
	src.Set("alice", deliverytest.Answer, func(req *delivery.Request) []byte {
		return deliverytest.GateAnswerOf(req.ID, nil, nil, nil, []deliverytest.GateCred{{Name: "github", Value: value,
			Rules: []deliverytest.GateRule{{Host: "api.example.test", Header: "Authorization", Scheme: "bearer"}}}})
	})
	c := &fakeGatedClient{m: m}
	if got := wireBackend(c, svc, nil); got != m {
		t.Fatal("wireBackend did not return the client's manager")
	}
	if c.svc != svc {
		t.Fatal("the client has no delivery service")
	}
	if g := m.Attach(sh); g == nil || len(g.Credentials) != 1 {
		t.Fatalf("no owner check: the push carries %+v", g)
	}
	m.Held(sh, nil)
	m.Wait()
	if reqs := src.Requests(); len(reqs) != 1 || reqs[0].Reason != delivery.ReasonRefresh || len(c.asked) != 1 || c.asked[0] != "box" {
		t.Fatalf("no start and refresh requests: %d at the source, shed read for %q", len(reqs), c.asked)
	}
	if loaded, values := m.Store().Values(lifecycle.Inc(sh)); !loaded || len(values) != 1 || string(values[0].Value) != value {
		t.Fatal("the answer's value was not applied")
	}
}

// manyHost is a backend of many running gated sheds, each its user's own.
type manyHost struct{ sheds map[string]*config.Shed }

func (h manyHost) Lock(string) func() { return func() {} }
func (h manyHost) Current(_ context.Context, inc gatecred.Incarnation) (*lifecycle.Current, error) {
	sh := h.sheds[inc.Name]
	if sh == nil || inc != lifecycle.Inc(sh) {
		return nil, nil
	}
	return &lifecycle.Current{Shed: sh, ID: "boxid" + sh.Name[3:], Origin: delivery.OriginLocal}, nil
}
func (h manyHost) Push(context.Context, *config.Shed) error  { return nil }
func (h manyHost) Close(context.Context, *config.Shed) error { return nil }

// TestRefreshBurstLoadsEveryShed (C3 review round 3, item 4): after a
// restart the gate reports every running gated shed at once, and each
// sends a refresh. With a source that answers each in 50 ms, every shed's
// values load from its one request, beyond twice the user's slots: a
// request waits for a slot instead of failing (which used up its retries
// and left sheds beyond 16 missing, as source_offline).
func TestRefreshBurstLoadsEveryShed(t *testing.T) {
	const n = 17
	old := lifecycle.RetryDelays
	lifecycle.RetryDelays = []time.Duration{300 * time.Millisecond, 300 * time.Millisecond, 300 * time.Millisecond}
	t.Cleanup(func() { lifecycle.RetryDelays = old })
	const value = "fixture-gate-value-0123456789"
	cfg := &config.ServerConfig{Network: &config.NetworkConfig{RuleSets: map[string]config.RuleSetConfig{
		"apis": {Allow: []config.RuleEntryConfig{{Host: "api.example.test"}}},
	}}}
	dir := t.TempDir()
	store := gatecred.NewStore(func(name string) string { return filepath.Join(dir, name) })
	sheds := map[string]*config.Shed{}
	for i := 0; i < n; i++ {
		name := fmt.Sprintf("box%d", i)
		sh := &config.Shed{Name: name, CreatedAt: time.Date(2026, 12, 1, 0, 0, i, 0, time.UTC), User: "alice",
			NetworkProfile: config.NetworkProfileGated, NetworkRules: []string{"apis"}, Status: config.StatusRunning}
		sheds[name] = sh
		if err := os.MkdirAll(filepath.Join(dir, name), 0o700); err != nil {
			t.Fatal(err)
		}
		if err := store.Replace(lifecycle.Inc(sh), gatecred.Owner{User: "alice", Origin: delivery.OriginLocal}, "", []gatecred.Meta{{
			Name: "github", Placeholder: "shedgate_" + strings.Repeat("a", 32),
			Rules: []policy.CredentialRule{{Host: "api.example.test", Header: "Authorization", Scheme: policy.SchemeBearer}},
		}}); err != nil {
			t.Fatal(err)
		}
	}
	m := lifecycle.New(store, cfg, netrules.Static(cfg), manyHost{sheds: sheds}, nil)
	defer m.Close()
	m.SetOrigin(func(string) string { return delivery.OriginLocal })
	src := deliverytest.NewSource()
	svc := delivery.NewService(src, 5*time.Second)
	src.Attach(svc)
	src.SetVersion("alice", delivery.VersionGate)
	src.Set("alice", deliverytest.Answer, func(req *delivery.Request) []byte {
		time.Sleep(50 * time.Millisecond)
		return deliverytest.GateAnswerOf(req.ID, nil, nil, nil, []deliverytest.GateCred{{Name: "github", Value: value,
			Rules: []deliverytest.GateRule{{Host: "api.example.test", Header: "Authorization", Scheme: "bearer"}}}})
	})
	wireGateValues(m, svc, func(name string) (delivery.RequestShed, error) {
		return delivery.RequestShed{Name: name, ID: "boxid" + name[3:], Backend: delivery.BackendFirecracker, ProjectDir: "/home/shed/" + name}, nil
	})
	for i := 0; i < n; i++ {
		m.Held(sheds[fmt.Sprintf("box%d", i)], nil)
	}
	m.Wait()
	for i := 0; i < n; i++ {
		sh := sheds[fmt.Sprintf("box%d", i)]
		if loaded, _ := m.Store().Values(lifecycle.Inc(sh)); !loaded {
			t.Errorf("%s: no values (%+v)", sh.Name, m.Lines(sh))
		}
	}
	if got := len(src.Requests()); got != n {
		t.Fatalf("%d requests at the source, want %d (one per shed)", got, n)
	}
}

// TestStartGateRefresh (plan 048 P-i, rule 1): only a server linked to an
// account service with a gate backend starts the refresh timer; a
// standalone server, and a backend without a gate (nil manager), start
// none.
func TestStartGateRefresh(t *testing.T) {
	newManager := func(cfg *config.ServerConfig) *lifecycle.Manager {
		dir := t.TempDir()
		m := lifecycle.New(gatecred.NewStore(func(string) string { return dir }), cfg, netrules.Static(cfg), nopGateHost{}, nil)
		t.Cleanup(m.Close)
		return m
	}
	never := make(chan struct{})
	standalone := &config.ServerConfig{}
	linked := &config.ServerConfig{Auth: &config.AuthConfig{Directory: &config.DirectoryConfig{URL: "https://accounts.example.test"}}}
	for _, c := range []struct {
		name    string
		cfg     *config.ServerConfig
		manager bool
		want    bool
	}{
		{"a standalone server", standalone, true, false},
		{"a backend without a gate", linked, false, false},
		{"a linked server with a gate", linked, true, true},
	} {
		t.Run(c.name, func(t *testing.T) {
			var m *lifecycle.Manager
			if c.manager {
				m = newManager(c.cfg)
			}
			if got := startGateRefresh(c.cfg, m, never); got != c.want {
				t.Errorf("startGateRefresh = %v, want %v", got, c.want)
			}
		})
	}
}
