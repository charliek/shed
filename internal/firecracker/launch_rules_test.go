//go:build linux

package firecracker

import (
	"context"
	"errors"
	"net/netip"
	"slices"
	"testing"

	"github.com/charliek/shed/internal/backend"
	"github.com/charliek/shed/internal/config"
	"github.com/charliek/shed/internal/delivery"
	"github.com/charliek/shed/internal/netpolicy"
	"github.com/charliek/shed/internal/netrules"
	"github.com/charliek/shed/internal/netrules/netrulestest"
)

// Plan 047 §3.3.6, ruling B2, on Firecracker: under the lifecycle lock,
// after the gate is set up and immediately before the VM process starts,
// the shed is admitted again on a fresh snapshot; a refusal unwinds through
// the cleanup stack, the gate's removal included. The server is linked to
// an account service: root is its local admin, alice a person.

func fcRulesCatalog(l netrules.Layer) *netrulestest.Catalog {
	return netrulestest.New(&config.ServerConfig{Auth: &config.AuthConfig{
		Users:     map[string]config.UserConfig{"root": {Admin: true}},
		Directory: &config.DirectoryConfig{},
	}}, l)
}

// gatedForNone lets people have none sheds only.
var gatedForNone = netrules.People{Modes: []string{config.NetworkProfileNone}, DefaultMode: config.NetworkProfileNone}

func alices(meta *Metadata) *Metadata {
	meta.User, meta.UserOrigin = "alice", delivery.OriginDirectory
	return meta
}

// TestFCCreateRecheckedAtLaunch: the settings turn while a person's gated
// create is set up at the gate: the create is refused at the recheck with
// the settings' own error, no VM process is started, and the unwind takes
// the shed from the gate.
func TestFCCreateRecheckedAtLaunch(t *testing.T) {
	for _, tc := range []struct {
		name string
		turn netrules.Layer
		want error
	}{
		{"the trust ends", netrulestest.Untrusted(), config.ErrNetworkSettingsUnknownSentinel},
		{"outside the settings", netrulestest.Known(gatedForNone), config.ErrNetworkModeNotAllowedSentinel},
	} {
		t.Run(tc.name, func(t *testing.T) {
			c, _ := newP9TeardownClient(t)
			_, _ = withFakeNetpol(c, netpolicy.Open)
			g := &fakeGate{}
			c.gate = g
			cat := fcRulesCatalog(netrulestest.NothingReceived())
			c.rules = cat
			meta := alices(&Metadata{Name: "new1", TAPDevice: "fc-tap-3", IPAddress: "172.30.0.5", CID: 103, NetworkProfile: "gated"})
			if err := c.closeStartingGatedTAP(meta); err != nil {
				t.Fatal(err)
			}
			cleanup := backend.NewCleanup()
			if err := c.guardNewShed(context.Background(), meta.Name, netpolicy.Gated, meta.TAPDevice, meta.CID, meta.IPAddress, cleanup); err != nil {
				t.Fatal(err)
			}
			g.onAdd = func(netip.Addr) { cat.Set(tc.turn) }
			_, err := (&fcCreator{c: c}).StartVM(context.Background(), &fcMetaHandle{meta: meta}, nil, nil, cleanup)
			if !errors.Is(err, tc.want) {
				t.Fatalf("create = %v, want %v at the launch", err, tc.want)
			}
			if meta.PID != 0 {
				t.Errorf("a VM process was started (pid %d)", meta.PID)
			}
			cleanup.Run()
			if got := g.callList(); !slices.Equal(got, []string{"add " + meta.IPAddress + " new1", "remove " + meta.IPAddress}) {
				t.Errorf("gate calls %v, want the add then its removal", got)
			}
		})
	}
}

// TestFCStartRecheckedAtLaunch: the settings turn while a person's gated
// start is set up at the gate (refused, unwound from the gate, no VM
// process); a person's open shed is refused before its VM with no gate
// work; a local admin's is not refused.
func TestFCStartRecheckedAtLaunch(t *testing.T) {
	for _, tc := range []struct {
		name  string
		mode  string
		user  string
		layer netrules.Layer
		turn  *netrules.Layer // at the gate's add, when set
		want  error
		gate  []string // the gate calls, after the unwind
	}{
		{"gated, the settings turn at the gate", "gated", "alice", netrulestest.NothingReceived(), &[]netrules.Layer{netrulestest.Known(gatedForNone)}[0],
			config.ErrNetworkOutsideSettingsSentinel, []string{"add 172.30.0.2 s", "remove 172.30.0.2"}},
		{"open, outside the settings", "open", "alice", netrulestest.Known(gatedForNone), nil, config.ErrNetworkOutsideSettingsSentinel, nil},
		{"open, settings not known", "open", "alice", netrulestest.Untrusted(), nil, config.ErrNetworkSettingsUnknownSentinel, nil},
	} {
		t.Run(tc.name, func(t *testing.T) {
			c, cfg := newP9TeardownClient(t)
			_, _ = withFakeNetpol(c, netpolicy.Open)
			g := &fakeGate{}
			c.gate = g
			cat := fcRulesCatalog(tc.layer)
			c.rules = cat
			meta := alices(writeNetInstance(t, cfg.InstanceDir, "s", config.StatusStopped, tc.mode, 0))
			if tc.turn != nil {
				g.onAdd = func(netip.Addr) { cat.Set(*tc.turn) }
			}
			cleanup := backend.NewCleanup()
			_, err := (&fcStarter{c: c}).StartVM(context.Background(), &fcMetaHandle{meta: meta}, cleanup)
			if !errors.Is(err, tc.want) {
				t.Fatalf("start = %v, want %v at the launch", err, tc.want)
			}
			if meta.PID != 0 {
				t.Errorf("a VM process was started (pid %d)", meta.PID)
			}
			cleanup.Run()
			if got := g.callList(); !slices.Equal(got, tc.gate) {
				t.Errorf("gate calls %v, want %v", got, tc.gate)
			}
		})
	}
}

// TestFCLocalAdminLaunchNotRechecked: a local admin's shed is admitted at
// the launch whatever the settings.
func TestFCLocalAdminLaunchNotRechecked(t *testing.T) {
	for _, tc := range []struct {
		name  string
		layer netrules.Layer
	}{
		{"outside the settings", netrulestest.Known(gatedForNone)},
		{"settings not known", netrulestest.Untrusted()},
	} {
		t.Run(tc.name, func(t *testing.T) {
			c, cfg := newP9TeardownClient(t)
			c.rules = fcRulesCatalog(tc.layer)
			meta := writeNetInstance(t, cfg.InstanceDir, "plain", config.StatusStopped, "open", 0)
			meta.User, meta.UserOrigin = "root", delivery.OriginLocal
			if err := c.admitLaunch(meta, netrules.ActionStart); err != nil {
				t.Errorf("a local admin's start refused: %v", err)
			}
		})
	}
}

// TestFCAssignRechecked: under the lock, a running gated shed is not given
// to a person on a server that has received published rules (ruling B4),
// and a stopped one outside the settings is not either; nothing is
// written. A shed this process holds a VM for is running, even when its
// stored status is an obsolete "stopped". Given to a local admin it is.
func TestFCAssignRechecked(t *testing.T) {
	for _, tc := range []struct {
		name           string
		layer          netrules.Layer
		status, mode   string
		heldVM         bool
		target         string
		want           error
		wantAssignedTo string
	}{
		{"a running gated shed to a person", netrulestest.Known(netrules.People{}), config.StatusRunning, "gated", false, "alice", config.ErrShedNotStoppedSentinel, ""},
		{"a gated shed stored stopped, its VM held, to a person", netrulestest.Known(netrules.People{}), config.StatusStopped, "gated", true, "alice", config.ErrShedNotStoppedSentinel, ""},
		{"a stopped gated shed, no VM held, to a person", netrulestest.Known(netrules.People{}), config.StatusStopped, "gated", false, "alice", nil, "alice"},
		{"a stopped open shed to a person outside the settings", netrulestest.Known(gatedForNone), config.StatusStopped, "open", false, "alice", config.ErrNetworkOutsideSettingsSentinel, ""},
		{"a stopped shed to a person, settings not known", netrulestest.Untrusted(), config.StatusStopped, "open", false, "alice", config.ErrNetworkSettingsUnknownSentinel, ""},
		{"a stopped open shed to a local admin", netrulestest.Known(gatedForNone), config.StatusStopped, "open", false, "root", nil, "root"},
		{"a stopped open shed to a person, nothing received", netrulestest.NothingReceived(), config.StatusStopped, "open", false, "alice", nil, "alice"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			c, cfg := newP9TeardownClient(t)
			c.rules = fcRulesCatalog(tc.layer)
			meta := testMetadata("box")
			meta.Status, meta.NetworkProfile = tc.status, tc.mode
			meta.MountSelection = config.SelectedMounts(nil)
			if err := meta.Save(cfg.InstanceDir); err != nil {
				t.Fatal(err)
			}
			if tc.heldVM {
				c.mu.Lock()
				c.vms["box"] = &VM{meta: meta, cfg: cfg}
				c.mu.Unlock()
			}
			_, err := c.AssignUser(context.Background(), "box", config.AssignShedRequest{User: tc.target})
			if tc.want == nil && err != nil || tc.want != nil && !errors.Is(err, tc.want) {
				t.Fatalf("assign = %v, want %v", err, tc.want)
			}
			stored, lerr := LoadMetadata(cfg.InstanceDir, "box")
			if lerr != nil {
				t.Fatal(lerr)
			}
			if stored.User != tc.wantAssignedTo {
				t.Errorf("stored user %q, want %q", stored.User, tc.wantAssignedTo)
			}
		})
	}
}

// TestFCAssignPushesAHeldVMsRecord: a gated shed whose stored status is an
// obsolete "stopped" while this process holds its VM is running: once
// assigned (to a local admin, admitted), the gate is given its new record.
func TestFCAssignPushesAHeldVMsRecord(t *testing.T) {
	for _, tc := range []struct {
		name   string
		heldVM bool
		pushed bool
	}{
		{"its VM held", true, true},
		{"no VM held", false, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			c, g, cfg := gcredClient(t)
			c.rules = fcRulesCatalog(netrulestest.Known(netrules.People{}))
			meta := writeNetInstance(t, cfg.InstanceDir, "box", config.StatusStopped, "gated", 0)
			meta.MountSelection = config.SelectedMounts(nil)
			if err := meta.Save(cfg.InstanceDir); err != nil {
				t.Fatal(err)
			}
			if tc.heldVM {
				c.mu.Lock()
				c.vms["box"] = &VM{meta: meta, cfg: cfg}
				c.mu.Unlock()
			}
			if _, err := c.AssignUser(context.Background(), "box", config.AssignShedRequest{User: "root"}); err != nil {
				t.Fatal(err)
			}
			addr := netip.MustParseAddr(meta.IPAddress)
			g.mu.Lock()
			got := g.added[addr]
			g.mu.Unlock()
			if pushed := got != nil && got.User == "root"; pushed != tc.pushed {
				t.Errorf("the gate was given the assigned record: %v, want %v (%+v)", pushed, tc.pushed, got)
			}
		})
	}
}
