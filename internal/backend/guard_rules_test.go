package backend

import (
	"context"
	"errors"
	"fmt"
	"slices"
	"strings"
	"testing"

	"github.com/charliek/shed/internal/config"
	"github.com/charliek/shed/internal/delivery"
	"github.com/charliek/shed/internal/netrules"
	"github.com/charliek/shed/internal/netrules/netrulestest"
)

// Plan 047 §3.3.6 at the guard: a start and an assignment are admitted
// against the organization's settings (netrules.Admit, AdmitAssign) on a
// fresh snapshot of the catalog, between the bind and the backend; the
// report step says when a shed is outside them. The server is linked to an
// account service: root is its local admin, every other user a person.

func rulesConfig() *config.ServerConfig {
	return &config.ServerConfig{Auth: &config.AuthConfig{
		Users:     map[string]config.UserConfig{"root": {Admin: true}},
		Directory: &config.DirectoryConfig{},
	}}
}

// gatedOnly is the organization's settings for people: gated sheds only.
var gatedOnly = netrules.People{Modes: []string{config.NetworkProfileGated}, DefaultMode: config.NetworkProfileGated}

// startAware answers a start of a running shed as the backends do (409
// SHED_ALREADY_RUNNING), without recording it.
type startAware struct{ *recBackend }

func (b startAware) StartShed(ctx context.Context, name string) (*config.Shed, error) {
	if sh, err := b.checked(ctx, name); err == nil && sh.Status == config.StatusRunning {
		return nil, fmt.Errorf("%w: %s", config.ErrShedAlreadyRunningSentinel, name)
	}
	return b.recBackend.StartShed(ctx, name)
}

// noAssign is a backend with no assign, as the remote one: 501.
type noAssign struct{ startAware }

func (noAssign) Capabilities() Capabilities { return RemoteCapabilities() }

func (noAssign) AssignUser(context.Context, string, config.AssignShedRequest) (*config.Shed, error) {
	return nil, fmt.Errorf("%w: assign on the remote backend", config.ErrFeatureUnsupportedSentinel)
}

// rulesFixture: alice's stopped open shed "box" and running open shed
// "run", root's stopped open shed "admin", a stopped open shed with no user
// "legacy", a running gated shed with no user "rg", a running open shed
// with no user "ro", bob's running gated shed "bobs" and a service client's
// running gated shed "svc", over a guard reading cat (none when l is nil).
// With remote set the backend has no assign.
func rulesFixture(l *netrules.Layer, remote bool) (*recBackend, *Guard, *netrulestest.Catalog) {
	b := newRecBackend()
	none := config.SelectedMounts(nil)
	b.put(config.Shed{Name: "box", User: "alice", UserOrigin: delivery.OriginDirectory, CreatedAt: t0, Status: config.StatusStopped, NetworkProfile: config.NetworkProfileOpen})
	b.put(config.Shed{Name: "run", User: "alice", UserOrigin: delivery.OriginDirectory, CreatedAt: t0, Status: config.StatusRunning, NetworkProfile: config.NetworkProfileOpen})
	b.put(config.Shed{Name: "admin", User: "root", UserOrigin: delivery.OriginLocal, CreatedAt: t0, Status: config.StatusStopped, NetworkProfile: config.NetworkProfileOpen})
	b.put(config.Shed{Name: "legacy", CreatedAt: t0, Status: config.StatusStopped, NetworkProfile: config.NetworkProfileOpen, Mounts: none})
	b.put(config.Shed{Name: "rg", CreatedAt: t0, Status: config.StatusRunning, NetworkProfile: config.NetworkProfileGated, Mounts: none})
	b.put(config.Shed{Name: "ro", CreatedAt: t0, Status: config.StatusRunning, NetworkProfile: config.NetworkProfileOpen, Mounts: none})
	b.put(config.Shed{Name: "bobs", User: "bob", UserOrigin: delivery.OriginDirectory, CreatedAt: t0, Status: config.StatusRunning, NetworkProfile: config.NetworkProfileGated, Mounts: none})
	b.put(config.Shed{Name: "svc", Owner: "ci", CreatedAt: t0, Status: config.StatusRunning, NetworkProfile: config.NetworkProfileGated, Mounts: none})
	var inner Backend = startAware{b}
	if remote {
		inner = noAssign{startAware{b}}
	}
	g := NewGuard(inner)
	if l == nil {
		return b, g, nil
	}
	cat := netrulestest.New(rulesConfig(), *l)
	g.SetRules(cat)
	return b, g, cat
}

func layer(l netrules.Layer) *netrules.Layer { return &l }

// TestGuardStartAdmitted: a person's start of a stopped shed outside the
// settings, or with the settings not known, never reaches the backend;
// inside them, with nothing received, or for a local admin's shed it does.
// A running shed is not admitted here: it gets the backend's own answer
// (409 SHED_ALREADY_RUNNING). The admission reads a snapshot taken after
// the bind: settings that change while the shed is looked up are the ones
// it decides on.
func TestGuardStartAdmitted(t *testing.T) {
	for _, tc := range []struct {
		name  string
		layer netrules.Layer
		turn  *netrules.Layer // the settings after the lookup, when set
		p     Principal
		shed  string
		want  error
		acted bool
	}{
		{"a person's open shed, gated only", netrulestest.Known(gatedOnly), nil, alice, "box", config.ErrNetworkOutsideSettingsSentinel, false},
		{"a person's shed, not trusted", netrulestest.Untrusted(), nil, alice, "box", config.ErrNetworkSettingsUnknownSentinel, false},
		{"a person's shed, the marker", netrulestest.Marker(), nil, alice, "box", config.ErrNetworkSettingsUnknownSentinel, false},
		{"a person's shed, nothing received", netrulestest.NothingReceived(), nil, alice, "box", nil, true},
		{"a person's shed, any mode", netrulestest.Known(netrules.People{}), nil, alice, "box", nil, true},
		{"a local admin's open shed, gated only", netrulestest.Known(gatedOnly), nil, root, "admin", nil, true},
		{"a local admin's shed, not trusted", netrulestest.Untrusted(), nil, root, "admin", nil, true},
		{"a person's running shed, gated only", netrulestest.Known(gatedOnly), nil, alice, "run", config.ErrShedAlreadyRunningSentinel, false},
		{"a person's running shed, not trusted", netrulestest.Untrusted(), nil, alice, "run", config.ErrShedAlreadyRunningSentinel, false},
		{"the settings turn unknown after the lookup", netrulestest.NothingReceived(), layer(netrulestest.Untrusted()), alice, "box", config.ErrNetworkSettingsUnknownSentinel, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			b, g, cat := rulesFixture(&tc.layer, false)
			if tc.turn != nil {
				g.SetBeforeAct(func(op, _ string) {
					if op == "StartShed" {
						cat.Set(*tc.turn)
					}
				})
			}
			_, err := g.StartShed(as(tc.p), tc.shed)
			if tc.want == nil && err != nil || tc.want != nil && !errors.Is(err, tc.want) {
				t.Fatalf("start = %v, want %v", err, tc.want)
			}
			if got := b.acted(); slices.Equal(got, []string{"StartShed"}) != tc.acted || !tc.acted && len(got) != 0 {
				t.Errorf("backend %v, want started %v", got, tc.acted)
			}
		})
	}
}

// TestGuardResetNotChecked: reset is not a start (the start after it is),
// so it reaches the backend outside the settings, or with them not known.
func TestGuardResetNotChecked(t *testing.T) {
	for _, tc := range []struct {
		name  string
		layer netrules.Layer
	}{
		{"outside the settings", netrulestest.Known(gatedOnly)},
		{"settings not known", netrulestest.Untrusted()},
	} {
		t.Run(tc.name, func(t *testing.T) {
			b, g, _ := rulesFixture(&tc.layer, false)
			if _, err := g.ResetShed(as(alice), "box"); err != nil || !slices.Equal(b.acted(), []string{"ResetShed"}) {
				t.Errorf("reset = %v, backend %v", err, b.acted())
			}
		})
	}
}

// TestGuardAssignAdmitted: an assignment is decided for its target, once
// the backend's own refusals have had their say: a shed already someone's
// or a service client's is SHED_ASSIGNED, and a backend with no assign
// (remote) answers 501, whatever the settings. A running gated shed is not
// given to a person on a server that has received published rules (409
// SHED_NOT_STOPPED, ruling B4), and is as today on one that has not; a
// running shed in another mode and a stopped one go through the decision
// table; a local admin is never refused.
func TestGuardAssignAdmitted(t *testing.T) {
	for _, tc := range []struct {
		name   string
		layer  netrules.Layer
		remote bool
		shed   string
		target string
		want   error
	}{
		{"a running gated shed to a person", netrulestest.Known(gatedOnly), false, "rg", "bob", config.ErrShedNotStoppedSentinel},
		{"a running gated shed to a person, any mode", netrulestest.Known(netrules.People{}), false, "rg", "bob", config.ErrShedNotStoppedSentinel},
		{"a running gated shed to a person, the marker", netrulestest.Marker(), false, "rg", "bob", config.ErrShedNotStoppedSentinel},
		{"a running gated shed to a person, nothing received", netrulestest.NothingReceived(), false, "rg", "bob", nil},
		{"a running gated shed to a local admin", netrulestest.Known(gatedOnly), false, "rg", "root", nil},
		{"a running open shed to a person, gated only", netrulestest.Known(gatedOnly), false, "ro", "bob", config.ErrNetworkOutsideSettingsSentinel},
		{"a running open shed to a person, any mode", netrulestest.Known(netrules.People{}), false, "ro", "bob", nil},
		{"a stopped open shed to a person, gated only", netrulestest.Known(gatedOnly), false, "legacy", "bob", config.ErrNetworkOutsideSettingsSentinel},
		{"a stopped shed to a person, not trusted", netrulestest.Untrusted(), false, "legacy", "bob", config.ErrNetworkSettingsUnknownSentinel},
		{"a stopped open shed to a local admin, gated only", netrulestest.Known(gatedOnly), false, "legacy", "root", nil},
		{"bob's running gated shed to alice", netrulestest.Known(gatedOnly), false, "bobs", "alice", config.ErrShedAssignedSentinel},
		{"a service client's running gated shed to alice", netrulestest.Known(gatedOnly), false, "svc", "alice", config.ErrShedAssignedSentinel},
		{"remote: a stopped open shed to a person, gated only", netrulestest.Known(gatedOnly), true, "legacy", "alice", config.ErrFeatureUnsupportedSentinel},
		{"remote: a shed to a person, not trusted", netrulestest.Untrusted(), true, "legacy", "alice", config.ErrFeatureUnsupportedSentinel},
	} {
		t.Run(tc.name, func(t *testing.T) {
			b, g, _ := rulesFixture(&tc.layer, tc.remote)
			_, err := g.AssignUser(as(root), tc.shed, config.AssignShedRequest{User: tc.target})
			if tc.want == nil {
				if err != nil || !slices.Equal(b.acted(), []string{"AssignUser"}) {
					t.Fatalf("assign = %v, backend %v; want assigned", err, b.acted())
				}
				return
			}
			if !errors.Is(err, tc.want) {
				t.Fatalf("assign = %v, want %v", err, tc.want)
			}
			if errors.Is(tc.want, config.ErrShedNotStoppedSentinel) && !strings.Contains(err.Error(), "stop it first, then assign it") {
				t.Errorf("message %q does not say to stop it first", err)
			}
			if got := b.acted(); len(got) != 0 {
				t.Errorf("a refused assignment was made: %v", got)
			}
		})
	}
}

// TestGuardReportsOutsideSettings: a record says network_outside_settings
// for a bound shed outside the settings in force, and only then; a guard
// with no catalog computes none, whatever the record held.
func TestGuardReportsOutsideSettings(t *testing.T) {
	for _, tc := range []struct {
		name  string
		layer *netrules.Layer
		p     Principal
		shed  string
		want  bool
	}{
		{"a person's open shed, gated only", layer(netrulestest.Known(gatedOnly)), alice, "box", true},
		{"a person's open shed, any mode", layer(netrulestest.Known(netrules.People{})), alice, "box", false},
		{"a person's shed, nothing received", layer(netrulestest.NothingReceived()), alice, "box", false},
		{"a person's shed, settings not known", layer(netrulestest.Untrusted()), alice, "box", false},
		{"a local admin's open shed, gated only", layer(netrulestest.Known(gatedOnly)), root, "admin", false},
		{"no catalog, the record holding it", nil, alice, "box", false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			b, g, _ := rulesFixture(tc.layer, false)
			if tc.layer == nil {
				sh := b.sheds["box"]
				sh.NetworkOutsideSettings = true
				b.put(sh)
			}
			sh, err := g.GetShed(as(tc.p), tc.shed)
			if err != nil {
				t.Fatal(err)
			}
			if sh.NetworkOutsideSettings != tc.want {
				t.Errorf("network_outside_settings = %v, want %v", sh.NetworkOutsideSettings, tc.want)
			}
			list, err := g.ListSheds(as(tc.p))
			if err != nil {
				t.Fatal(err)
			}
			for _, row := range list {
				if row.Name == tc.shed && row.NetworkOutsideSettings != tc.want {
					t.Errorf("listed: network_outside_settings = %v, want %v", row.NetworkOutsideSettings, tc.want)
				}
			}
		})
	}
}
