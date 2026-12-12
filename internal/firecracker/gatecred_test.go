//go:build linux

package firecracker

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/charliek/shed/internal/backend"
	"github.com/charliek/shed/internal/config"
	"github.com/charliek/shed/internal/delivery"
	"github.com/charliek/shed/internal/gate/policy"
	"github.com/charliek/shed/internal/gatecred"
	"github.com/charliek/shed/internal/netpolicy"
	"github.com/charliek/shed/internal/netrules"
)

// gcredClient is a client with a fake gate and a fence, whose server has a
// rule set with a paths rule (it terminates) and one without.
func gcredClient(t *testing.T) (*Client, *fakeGate, *config.FirecrackerConfig) {
	t.Helper()
	c, cfg := newP9TeardownClient(t)
	_, _ = withFakeNetpol(c, netpolicy.Open)
	c.serverCfg = &config.ServerConfig{Network: &config.NetworkConfig{RuleSets: map[string]config.RuleSetConfig{
		"apis":  {Allow: []config.RuleEntryConfig{{Host: "api.example.test"}}},
		"paths": {Allow: []config.RuleEntryConfig{{Host: "docs.example.test", Paths: []string{"/v1/*"}}}},
	}}}
	c.rules = netrules.Static(c.serverCfg)
	c.gcred = newGateCredentials(c)
	g := &fakeGate{}
	c.gate = g
	return c, g, cfg
}

func gcredFiles(t *testing.T, cfg *config.FirecrackerConfig, name string) (meta, key bool) {
	t.Helper()
	_, err := os.Stat(filepath.Join(InstanceDir(cfg.InstanceDir, name), gatecred.FileName))
	meta = err == nil
	fi, err := os.Stat(filepath.Join(InstanceDir(cfg.InstanceDir, name), gatecred.KeyFileName))
	if err == nil && fi.Mode().Perm() != 0o600 {
		t.Fatalf("key file mode %v", fi.Mode())
	}
	return meta, err == nil
}

// Plan 045 G5: a gated shed's CA is made only when its policy terminates,
// before the push that starts it, in its own 0600 file; an open, isolated
// or none shed, or a gated one whose rule sets do not terminate, gets none.
// The CA is never in the shed's metadata.json or API record, and goes with
// the shed at delete.
func TestGateCAOnlyWhenTerminating(t *testing.T) {
	c, _, cfg := gcredClient(t)
	ctx := context.Background()
	for i, tc := range []struct {
		name, mode string
		rules      []string
		want       bool
	}{
		{"open", "open", nil, false},
		{"iso", "isolated", nil, false},
		{"none", "none", nil, false},
		{"plain", "gated", []string{"apis"}, false},
		{"term", "gated", []string{"paths"}, true},
	} {
		meta := writeNetInstance(t, cfg.InstanceDir, tc.name, config.StatusStopped, tc.mode, i)
		meta.NetworkRules = tc.rules
		if err := meta.Save(cfg.InstanceDir); err != nil {
			t.Fatal(err)
		}
		if err := c.gateAdd(ctx, meta, true); err != nil {
			t.Fatalf("%s: %v", tc.name, err)
		}
		_, key := gcredFiles(t, cfg, tc.name)
		if key != tc.want {
			t.Errorf("%s: CA key file %v, want %v", tc.name, key, tc.want)
		}
	}
	meta, err := LoadMetadata(cfg.InstanceDir, "term")
	if err != nil {
		t.Fatal(err)
	}
	raw, _ := os.ReadFile(MetadataPath(cfg.InstanceDir, "term"))
	rec, _ := json.Marshal(metadataToShed(meta))
	for _, b := range [][]byte{raw, rec} {
		if strings.Contains(string(b), "CERTIFICATE") || strings.Contains(string(b), "PRIVATE KEY") {
			t.Fatal("the CA in the metadata or the API record")
		}
	}
	if err := c.DeleteShed(ctx, "term"); err != nil {
		t.Fatal(err)
	}
	if m, k := gcredFiles(t, cfg, "term"); m || k {
		t.Fatal("the CA outlived the shed")
	}
}

// gcredAssignable is a running gated shed with no user, holding a gate
// credential and its value.
func gcredAssignable(t *testing.T, c *Client, cfg *config.FirecrackerConfig) *Metadata {
	t.Helper()
	meta := writeNetInstance(t, cfg.InstanceDir, "box", config.StatusRunning, "gated", 0)
	meta.NetworkRules = []string{"apis"}
	meta.UserOrigin = delivery.OriginLocal
	if err := meta.Save(cfg.InstanceDir); err != nil {
		t.Fatal(err)
	}
	inc := incOf(meta)
	if err := c.gcred.Store().Replace(inc, gatecred.Owner{Origin: delivery.OriginLocal}, "", []gatecred.Meta{{
		Name: "github", Placeholder: "shedgate_" + strings.Repeat("a", 32),
		Rules: []policy.CredentialRule{{Host: "api.example.test", Header: "Authorization", Scheme: policy.SchemeBearer}},
	}}); err != nil {
		t.Fatal(err)
	}
	seq := c.gcred.Store().Begin(inc)
	c.gcred.Store().Load(inc, seq, []gatecred.Value{{Name: "github", Value: "v"}})
	if lines := c.GateCredentialLines(metadataToShed(meta)); len(lines) != 1 {
		t.Fatalf("lines %+v", lines)
	}
	return meta
}

// Plan 045 P13: `shed assign` clears a shed's gate credentials, and a
// running gated shed's state is pushed without them before the new user is
// saved.
func TestAssignClearsGateCredentials(t *testing.T) {
	c, g, cfg := gcredClient(t)
	ctx := context.Background()
	meta := gcredAssignable(t, c, cfg)
	if _, err := c.AssignUser(ctx, "box", config.AssignShedRequest{User: "bob", AllowHostResources: true}); err != nil {
		t.Fatal(err)
	}
	if _, m, _ := c.gcred.Store().Credentials(incOf(meta)); len(m) != 0 {
		t.Fatal("credentials kept after an assign")
	}
	if loaded, v := c.gcred.Store().Values(incOf(meta)); !loaded || len(v) != 0 {
		t.Fatal("values kept after an assign")
	}
	calls := g.callList()
	if len(calls) == 0 || !strings.HasPrefix(calls[len(calls)-1], "add ") {
		t.Fatalf("no push after the clear: %v", calls)
	}
}

// Plan 045 P13 (C5 round 3): values the store holds at the moment of the
// assign are gone after it, both when a gate runs (the state pushed to it
// carries none) and when none does (only the assign's own clear can remove
// them: nothing else runs). Removing the assign's clear
// (Client.clearGateCredentials in AssignUser) fails both cases.
func TestAssignClearsValuesHeldAtTheAssign(t *testing.T) {
	for _, withGate := range []bool{true, false} {
		t.Run(fmt.Sprintf("gate=%v", withGate), func(t *testing.T) {
			c, g, cfg := gcredClient(t)
			ctx := context.Background()
			meta := gcredAssignable(t, c, cfg)
			if !withGate {
				c.gate = nil
			}
			pushed := -1
			g.onAdd = func(netip.Addr) {
				_, m, _ := c.gcred.Store().Credentials(incOf(meta))
				_, v := c.gcred.Store().Values(incOf(meta))
				pushed = len(m) + len(v)
			}
			// Seeded immediately before the assign: a fresh load over
			// the one the helper made.
			inc := incOf(meta)
			seq := c.gcred.Store().Begin(inc)
			c.gcred.Store().Load(inc, seq, []gatecred.Value{{Name: "github", Value: "held-at-the-assign"}})
			if loaded, v := c.gcred.Store().Values(inc); !loaded || len(v) != 1 {
				t.Fatalf("the seed did not hold: loaded=%v values=%d", loaded, len(v))
			}
			if _, err := c.AssignUser(ctx, "box", config.AssignShedRequest{User: "bob", AllowHostResources: true}); err != nil {
				t.Fatal(err)
			}
			if _, m, _ := c.gcred.Store().Credentials(inc); len(m) != 0 {
				t.Fatalf("%d credential(s) kept after the assign", len(m))
			}
			if _, v := c.gcred.Store().Values(inc); len(v) != 0 {
				t.Fatalf("%d value(s) kept after the assign", len(v))
			}
			if lines := c.GateCredentialLines(metadataToShed(meta)); len(lines) != 0 {
				t.Fatalf("lines after the assign: %+v", lines)
			}
			switch {
			case withGate && pushed != 0:
				t.Fatalf("the state pushed to the gate held %d credential(s) or value(s) (-1: no push)", pushed)
			case !withGate && len(g.callList()) != 0:
				t.Fatalf("a gate was called with none running: %v", g.callList())
			}
		})
	}
}

// Plan 045 P13 fails closed: when the gate does not take the state without
// the old credentials, the shed is removed from the gate and the assign
// fails, its user unchanged; when the removal fails too, the assign fails
// all the same.
func TestAssignFailedPushClosesTheShed(t *testing.T) {
	for _, rmFails := range []bool{false, true} {
		t.Run(fmt.Sprintf("remove fails=%v", rmFails), func(t *testing.T) {
			c, g, cfg := gcredClient(t)
			ctx := context.Background()
			meta := gcredAssignable(t, c, cfg)
			g.addErr = errors.New("the state cannot be sent")
			if rmFails {
				g.rmErr = errors.New("the gate cannot be stopped")
			}
			if _, err := c.AssignUser(ctx, "box", config.AssignShedRequest{User: "bob", AllowHostResources: true}); err == nil {
				t.Fatal("the assign succeeded with the old credentials at the gate")
			}
			calls := g.callList()
			if len(calls) < 2 || !strings.HasPrefix(calls[len(calls)-2], "add ") || !strings.HasPrefix(calls[len(calls)-1], "remove ") {
				t.Fatalf("calls %v", calls)
			}
			after, err := LoadMetadata(cfg.InstanceDir, "box")
			if err != nil || after.User != "" {
				t.Fatalf("user %q saved (%v)", after.User, err)
			}
			if loaded, v := c.gcred.Store().Values(incOf(meta)); !loaded || len(v) != 0 {
				t.Fatal("values kept")
			}
		})
	}
}

// C6 round 2, item 5: on Firecracker a gated shed's start by a script key
// saves its not_asked mark before its boot is published: before its
// policy reaches the gate and its VM starts (StartVM's guard), so before
// the metadata says running. A mark that cannot be saved fails the start
// there: nothing reaches the gate, and the shed stays stopped. (VZ's start
// makes the same call before its helper's first state, in
// prepareGateBoot; its backend builds on darwin only, so it has no test
// here.)
func TestStartMarkPrecedesPublication(t *testing.T) {
	c, g, cfg := gcredClient(t)
	meta := writeNetInstance(t, cfg.InstanceDir, "box", config.StatusStopped, "gated", 0)
	meta.NetworkRules = []string{"apis"}
	meta.User = "alice"
	meta.UserOrigin = delivery.OriginLocal
	if err := meta.Save(cfg.InstanceDir); err != nil {
		t.Fatal(err)
	}
	inc := incOf(meta)
	store := c.gcred.Store()
	if err := store.Replace(inc, gatecred.Owner{User: "alice", Origin: delivery.OriginLocal}, "", []gatecred.Meta{{
		Name: "github", Placeholder: "shedgate_" + strings.Repeat("a", 32),
		Rules: []policy.CredentialRule{{Host: "api.example.test", Header: "Authorization", Scheme: policy.SchemeBearer}},
	}}); err != nil {
		t.Fatal(err)
	}
	script := backend.WithPrincipal(context.Background(), backend.Principal{Kind: backend.PrincipalUser, User: "alice", Script: true})
	onDisk := func() gatecred.State {
		t.Helper()
		st, err := gatecred.NewStore(func(name string) string { return InstanceDir(cfg.InstanceDir, name) }).Snapshot(inc)
		if err != nil {
			t.Fatal(err)
		}
		return st
	}
	status := func() string {
		t.Helper()
		m, err := LoadMetadata(cfg.InstanceDir, "box")
		if err != nil {
			t.Fatal(err)
		}
		return m.Status
	}

	// The mark cannot be saved (an injected fault: root too): the start
	// fails before the gate is asked, and the shed stays stopped.
	store.SetWriteFault(func(string) error { return errors.New("injected write failure") })
	_, err := c.StartShed(script, "box")
	store.SetWriteFault(nil)
	if err == nil || !strings.Contains(err.Error(), "could not be saved") {
		t.Fatalf("start with the mark unwritable: %v", err)
	}
	for _, call := range g.callList() {
		if strings.HasPrefix(call, "add ") {
			t.Fatalf("the gate was given the shed: %v", g.callList())
		}
	}
	if st := onDisk(); st.NotAsked {
		t.Fatal("the mark is on disk")
	}
	if s := status(); s != config.StatusStopped {
		t.Fatalf("status %q", s)
	}

	// Saved: on disk by the time the gate is given the shed, while the
	// metadata still says stopped. (The VM itself cannot start in a unit
	// test; the start fails after the gate's add, and unwinds.)
	var markAtAdd *bool
	var statusAtAdd string
	g.onAdd = func(netip.Addr) {
		m := onDisk().NotAsked
		markAtAdd = &m
		statusAtAdd = status()
	}
	_, _ = c.StartShed(script, "box")
	if markAtAdd == nil {
		t.Fatalf("the gate was not given the shed: %v", g.callList())
	}
	if !*markAtAdd || statusAtAdd == config.StatusRunning {
		t.Fatalf("at the gate's add: mark on disk %v, status %q", *markAtAdd, statusAtAdd)
	}
}

// Branch review (neon #10): a create that fails after its delivery loaded
// gate values keeps none of them in the server's memory: the rollback
// forgets the shed's gate credentials before its instance dir goes.
func TestFailedCreateForgetsItsGateValues(t *testing.T) {
	c, _, cfg := gcredClient(t)
	ctx := context.Background()
	cleanup := backend.NewCleanup()
	unlock := c.acquireCreateLock("box")
	h, err := (&fcCreator{c: c}).BuildAndPersistMetadata(ctx, config.CreateShedRequest{Name: "box", User: "alice", Network: "gated"},
		&fcPreFlight{cpus: 2, memoryMB: 512}, fcUpper{path: filepath.Join(t.TempDir(), "upper.ext4")},
		fcNet{cid: 101, ipAddress: "172.30.0.3", tapDevice: "fc-tap-1", profile: "gated"}, cleanup)
	unlock()
	if err != nil {
		t.Fatal(err)
	}
	inc := incOf(h.(*fcMetaHandle).meta)
	if err := c.gcred.Store().Replace(inc, gatecred.Owner{User: "alice", Origin: delivery.OriginLocal}, "", []gatecred.Meta{{
		Name: "github", Placeholder: "shedgate_" + strings.Repeat("a", 32),
		Rules: []policy.CredentialRule{{Host: "api.example.test", Header: "Authorization", Scheme: policy.SchemeBearer}},
	}}); err != nil {
		t.Fatal(err)
	}
	seq := c.gcred.Store().Begin(inc)
	c.gcred.Store().Load(inc, seq, []gatecred.Value{{Name: "github", Value: "held-by-a-failed-create"}})
	if loaded, v := c.gcred.Store().Values(inc); !loaded || len(v) != 1 {
		t.Fatalf("the seed did not hold: loaded=%v values=%d", loaded, len(v))
	}
	cleanup.Run()
	if _, err := os.Stat(InstanceDir(cfg.InstanceDir, "box")); !os.IsNotExist(err) {
		t.Fatalf("the instance dir outlived the rollback: %v", err)
	}
	if _, v := c.gcred.Store().Values(inc); len(v) != 0 {
		t.Fatalf("%d gate value(s) outlived the failed create", len(v))
	}
}

// Branch re-review G2: after an assign is saved, the gate's supervisor is
// given the shed's saved record (the new user's), so a push it builds for
// another shed never checks the new owner's credentials against the old
// record.
func TestAssignGivesTheGateTheSavedRecord(t *testing.T) {
	c, g, cfg := gcredClient(t)
	meta := gcredAssignable(t, c, cfg)
	if _, err := c.AssignUser(context.Background(), "box", config.AssignShedRequest{User: "bob", AllowHostResources: true}); err != nil {
		t.Fatal(err)
	}
	addr, ok := gateAddrOf(meta.IPAddress)
	if !ok {
		t.Fatal("no address")
	}
	g.mu.Lock()
	last := g.added[addr]
	g.mu.Unlock()
	if last == nil || last.User != "bob" {
		t.Fatalf("the gate's last record of the shed: %+v, want bob's", last)
	}
}
