//go:build darwin

package vz

import (
	"errors"
	"testing"

	"github.com/charliek/shed/internal/backend"
	"github.com/charliek/shed/internal/config"
	"github.com/charliek/shed/internal/delivery"
	"github.com/charliek/shed/internal/netrules"
	"github.com/charliek/shed/internal/netrules/netrulestest"
)

// Plan 047 §3.3.6, ruling B2, on VZ: under the lifecycle lock, after a
// restricted shed's helper is set up and immediately before vfkit starts,
// the shed is admitted again on a fresh snapshot; a refusal unwinds through
// the cleanup stack, which tears the helper down. The server is linked to
// an account service: root is its local admin, alice a person.

func vzRulesCatalog(l netrules.Layer) *netrulestest.Catalog {
	return netrulestest.New(&config.ServerConfig{Auth: &config.AuthConfig{
		Users:     map[string]config.UserConfig{"root": {Admin: true}},
		Directory: &config.DirectoryConfig{},
	}}, l)
}

var vzGatedOnly = netrules.People{Modes: []string{config.NetworkProfileGated}, DefaultMode: config.NetworkProfileGated}

// withRules gives the client and its fence one catalog, as NewClient does.
func (e *clientEnv) withRules(cat netrules.Catalog) {
	e.c.rules = cat
	e.f.cfg.Rules = cat
}

func (e *clientEnv) alicesShed(name, mode string) *Metadata {
	e.t.Helper()
	meta := e.writeShed(name, mode)
	meta.User, meta.UserOrigin = "alice", delivery.OriginDirectory
	if err := meta.Save(e.cfg.InstanceDir); err != nil {
		e.t.Fatal(err)
	}
	return meta
}

// TestVZLaunchRecheckedWhileTheHelperIsSetUp: the settings turn while a
// person's restricted shed's helper is launched: the create or start is
// refused at the recheck, vfkit is never started, and the unwind leaves no
// helper, record or socket directory.
func TestVZLaunchRecheckedWhileTheHelperIsSetUp(t *testing.T) {
	if !config.VZFenceInBuild {
		t.Skip("the restricted modes need the VZ network helper (darwin/arm64)")
	}
	for _, tc := range []struct {
		name   string
		mode   string
		create bool
		turn   netrules.Layer
		want   error
	}{
		{"isolated create, the trust ends", config.NetworkProfileIsolated, true, netrulestest.Untrusted(), config.ErrNetworkSettingsUnknownSentinel},
		{"none start, outside the settings", config.NetworkProfileNone, false, netrulestest.Known(vzGatedOnly), config.ErrNetworkOutsideSettingsSentinel},
	} {
		t.Run(tc.name, func(t *testing.T) {
			e := newClientEnv(t, nil)
			cat := vzRulesCatalog(netrulestest.NothingReceived())
			e.withRules(cat)
			meta := e.alicesShed("iso", tc.mode)
			e.helpers.prepare = func(*fakeConn) { cat.Set(tc.turn) }
			cleanup := &backend.Cleanup{}
			_, err := e.c.startVM(e.ctx, meta, CreateVM(meta, e.cfg), cleanup, tc.create)
			if !errors.Is(err, tc.want) {
				t.Fatalf("launch = %v, want %v", err, tc.want)
			}
			if n := e.vfkitStarts.Load(); n != 0 || exists(e.argsFile) {
				t.Errorf("vfkit was started (%d)", n)
			}
			rec, rerr := readFenceRecord(e.recordPath("iso", fenceT0))
			if rerr != nil || rec.Holder == nil {
				t.Fatalf("the helper's record before the unwind: %v", rerr)
			}
			cleanup.Run()
			if e.procs.alive(rec.Holder.PID) || (rec.Child != nil && e.procs.alive(rec.Child.PID)) {
				t.Error("the helper is left running")
			}
			if exists(e.recordPath("iso", fenceT0)) || exists(e.socketDir("iso", fenceT0)) {
				t.Error("a record or socket directory is left")
			}
		})
	}
}

// TestVZOpenLaunchRechecked: a person's open shed outside the settings,
// or with them not known, is refused before vfkit, with no fence work; a
// local admin's is not.
func TestVZOpenLaunchRechecked(t *testing.T) {
	for _, tc := range []struct {
		name  string
		layer netrules.Layer
		want  error
	}{
		{"outside the settings", netrulestest.Known(vzGatedOnly), config.ErrNetworkOutsideSettingsSentinel},
		{"settings not known", netrulestest.Untrusted(), config.ErrNetworkSettingsUnknownSentinel},
	} {
		t.Run(tc.name, func(t *testing.T) {
			e := newClientEnv(t, nil)
			e.withRules(vzRulesCatalog(tc.layer))
			meta := e.alicesShed("plain", config.NetworkProfileOpen)
			cleanup := &backend.Cleanup{}
			_, err := e.c.startVM(e.ctx, meta, CreateVM(meta, e.cfg), cleanup, false)
			if !errors.Is(err, tc.want) {
				t.Fatalf("start = %v, want %v", err, tc.want)
			}
			cleanup.Run()
			if n := e.vfkitStarts.Load(); n != 0 {
				t.Errorf("vfkit was started (%d)", n)
			}
			if got := e.work(); got != noWork {
				t.Errorf("an open shed did fence work: %s", got)
			}
			meta.User, meta.UserOrigin = "root", delivery.OriginLocal
			if err := e.c.admitLaunch(meta, netrules.ActionStart); err != nil {
				t.Errorf("a local admin's start refused: %v", err)
			}
		})
	}
}

// TestVZAssignRechecked: under the lock, a running gated shed is not given
// to a person on a server that has received published rules (ruling B4),
// nor a stopped one outside the settings; nothing is written. A shed this
// process holds a VM for is running, even when its stored status is an
// obsolete "stopped". Given to a local admin it is.
func TestVZAssignRechecked(t *testing.T) {
	for _, tc := range []struct {
		name         string
		layer        netrules.Layer
		status, mode string
		heldVM       bool
		target       string
		want         error
		storedUser   string
	}{
		{"a running gated shed to a person", netrulestest.Known(netrules.People{}), config.StatusRunning, config.NetworkProfileGated, false, "alice", config.ErrShedNotStoppedSentinel, ""},
		{"a gated shed stored stopped, its VM held, to a person", netrulestest.Known(netrules.People{}), config.StatusStopped, config.NetworkProfileGated, true, "alice", config.ErrShedNotStoppedSentinel, ""},
		{"a stopped gated shed, no VM held, to a person", netrulestest.Known(netrules.People{}), config.StatusStopped, config.NetworkProfileGated, false, "alice", nil, "alice"},
		{"a stopped open shed to a person outside the settings", netrulestest.Known(vzGatedOnly), config.StatusStopped, config.NetworkProfileOpen, false, "alice", config.ErrNetworkOutsideSettingsSentinel, ""},
		{"a stopped open shed to a local admin", netrulestest.Known(vzGatedOnly), config.StatusStopped, config.NetworkProfileOpen, false, "root", nil, "root"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			e := newClientEnv(t, nil)
			e.withRules(vzRulesCatalog(tc.layer))
			meta := e.writeShed("box", tc.mode)
			meta.Status = tc.status
			meta.MountSelection = config.SelectedMounts(nil)
			if err := meta.Save(e.cfg.InstanceDir); err != nil {
				t.Fatal(err)
			}
			if tc.heldVM {
				e.c.mu.Lock()
				e.c.vms["box"] = &VM{meta: meta, cfg: e.cfg}
				e.c.mu.Unlock()
			}
			_, err := e.c.AssignUser(e.ctx, "box", config.AssignShedRequest{User: tc.target})
			if tc.want == nil && err != nil || tc.want != nil && !errors.Is(err, tc.want) {
				t.Fatalf("assign = %v, want %v", err, tc.want)
			}
			stored, lerr := LoadMetadata(e.cfg.InstanceDir, "box")
			if lerr != nil {
				t.Fatal(lerr)
			}
			if stored.User != tc.storedUser {
				t.Errorf("stored user %q, want %q", stored.User, tc.storedUser)
			}
		})
	}
}
