//go:build darwin

package vz

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"syscall"
	"testing"

	"github.com/charliek/shed/internal/backend"
	"github.com/charliek/shed/internal/config"
	"github.com/charliek/shed/internal/delivery"
	"github.com/charliek/shed/internal/gate/policy"
	"github.com/charliek/shed/internal/gatecred"
)

// Plan 045 P13 on VZ fails closed: when a running gated shed's helper
// does not take the state without the old gate credentials, assign's
// clear (its first step, before the user is saved) stops the shed (its VM
// killed, its helper stopped) and fails; when the helper takes it, the
// assign goes through and the state carries none of them. The origin is
// wired as shed-server wires it, and a push before the clear carries the
// value, so a clear that pushed before clearing would be seen.
func TestAssignFailedHelperPushStopsTheShed(t *testing.T) {
	for _, fails := range []bool{false, true} {
		name := "taken"
		if fails {
			name = "refused"
		}
		t.Run(name, func(t *testing.T) {
			srv := &config.ServerConfig{Network: &config.NetworkConfig{RuleSets: map[string]config.RuleSetConfig{
				"apis": {Allow: []config.RuleEntryConfig{{Host: "api.example.test"}}},
			}}}
			e := newClientEnv(t, srv)
			e.c.initGateCredentials()
			// As shed-server wires it, before anything is pushed.
			e.c.gcred.SetOrigin(srv.UserOrigin)
			meta := e.writeShed("box", config.NetworkProfileGated)
			meta.NetworkRules = []string{"apis"}
			meta.UserOrigin = delivery.OriginLocal
			if err := meta.Save(e.cfg.InstanceDir); err != nil {
				t.Fatal(err)
			}
			inc := incOf(meta)
			// Running, under the shed's lock as a start and an assign hold
			// it (the watch neither scans nor pushes a locked shed): the
			// helper launched and live, vfkit a fake process.
			unlock := e.c.acquireCreateLock("box")
			locked := true
			defer func() {
				if locked {
					unlock()
				}
			}()
			if err := e.f.launch(e.ctx, &fenceShed{Shed: fenceShedOf(meta), GuestMAC: fenceGuestMAC("box", fenceT0)}); err != nil {
				t.Fatal(err)
			}
			nic := e.f.nicArg("box", fenceT0, fenceGuestMAC("box", fenceT0))
			vfkit := e.procs.spawn("vfkit", "--device", nic)
			if err := e.f.spawned(e.ctx, "box", fenceT0, vfkit, nic); err != nil {
				t.Fatal(err)
			}
			e.f.started("box", fenceT0)
			meta.Status, meta.PID = config.StatusRunning, vfkit
			if err := meta.Save(e.cfg.InstanceDir); err != nil {
				t.Fatal(err)
			}
			// The credential and its value, as a delivery leaves them.
			if err := e.c.gcred.Store().Replace(inc, gatecred.Owner{Origin: delivery.OriginLocal}, "", []gatecred.Meta{{
				Name: "github", Placeholder: "shedgate_" + strings.Repeat("a", 32),
				Rules: []policy.CredentialRule{{Host: "api.example.test", Header: "Authorization", Scheme: policy.SchemeBearer}},
			}}); err != nil {
				t.Fatal(err)
			}
			seq := e.c.gcred.Store().Begin(inc)
			e.c.gcred.Store().Load(inc, seq, []gatecred.Value{{Name: "github", Value: "sentinel-gate-value-0123456789"}})
			rec, err := readFenceRecord(e.recordPath("box", fenceT0))
			if err != nil {
				t.Fatal(err)
			}
			conn := e.helpers.conn(rec.Holder.PID)
			// The precondition: before the clear, a push carries the value.
			if err := e.f.repush(e.ctx, fenceShedOf(meta)); err != nil {
				t.Fatal(err)
			}
			if s := conn.sent(); len(s) == 0 || s[len(s)-1].Credentials == nil || len(s[len(s)-1].Credentials.Values) != 1 ||
				s[len(s)-1].Credentials.Values[0].Value != "sentinel-gate-value-0123456789" {
				t.Fatal("before the clear the helper was not given the value")
			}
			if !fails {
				// assign's first step, under its lock, before the user is
				// saved: the helper takes the state, and nothing is stopped.
				if err := e.c.clearGateCredentials(e.ctx, meta); err != nil {
					t.Fatal(err)
				}
				locked = false
				unlock()
				after, lerr := LoadMetadata(e.cfg.InstanceDir, "box")
				if lerr != nil || after.Status != config.StatusRunning || !e.procs.alive(rec.Holder.PID) {
					t.Fatalf("after the clear: %+v (%v)", after, lerr)
				}
				if loaded, v := e.c.gcred.Store().Values(inc); !loaded || len(v) != 0 {
					t.Fatal("values kept after the clear")
				}
				s := conn.sent()
				last := s[len(s)-1]
				if last.Credentials != nil && (last.Credentials.Keep || len(last.Credentials.Values) != 0) {
					t.Fatalf("the state after the clear carries %+v", last.Credentials)
				}
				return
			}
			conn.mu.Lock()
			conn.setStateErr = errors.New("the helper refused the state")
			conn.mu.Unlock()
			// assign's first step, under its lock, before the user is saved.
			if err := e.c.clearGateCredentials(e.ctx, meta); err == nil {
				t.Fatal("the clear succeeded with the old values at the helper")
			}
			locked = false
			unlock()
			after, err := LoadMetadata(e.cfg.InstanceDir, "box")
			if err != nil || after.User != "" || after.Status != config.StatusStopped {
				t.Fatalf("after the refused clear: %+v (%v)", after, err)
			}
			if loaded, v := e.c.gcred.Store().Values(inc); !loaded || len(v) != 0 {
				t.Fatal("values kept")
			}
			if e.procs.alive(rec.Holder.PID) || e.procs.alive(vfkit) || exists(e.recordPath("box", fenceT0)) {
				t.Fatal("the helper, vfkit or the record outlived the fail-closed stop")
			}
		})
	}
}

// Plan 045 round 3 item 6: Close for a shed whose record cannot be read
// tears down what the fence recorded; when its VM cannot be verified
// stopped (here vfkit ignores every signal), the helper is stopped alone,
// as a stop's fail-closed path does, so nothing forwards.
func TestGateCloseUnreadableRecordStopsTheHelper(t *testing.T) {
	srv := &config.ServerConfig{Network: &config.NetworkConfig{RuleSets: map[string]config.RuleSetConfig{
		"apis": {Allow: []config.RuleEntryConfig{{Host: "api.example.test"}}},
	}}}
	e := newClientEnv(t, srv)
	e.c.initGateCredentials()
	e.c.gcred.SetOrigin(srv.UserOrigin)
	meta := e.writeShed("box", config.NetworkProfileGated)
	meta.NetworkRules = []string{"apis"}
	if err := meta.Save(e.cfg.InstanceDir); err != nil {
		t.Fatal(err)
	}
	unlock := e.c.acquireCreateLock("box")
	defer unlock()
	if err := e.f.launch(e.ctx, &fenceShed{Shed: fenceShedOf(meta), GuestMAC: fenceGuestMAC("box", fenceT0)}); err != nil {
		t.Fatal(err)
	}
	nic := e.f.nicArg("box", fenceT0, fenceGuestMAC("box", fenceT0))
	vfkit := e.procs.spawn("vfkit", "--device", nic)
	if err := e.f.spawned(e.ctx, "box", fenceT0, vfkit, nic); err != nil {
		t.Fatal(err)
	}
	e.f.started("box", fenceT0)
	rec, err := readFenceRecord(e.recordPath("box", fenceT0))
	if err != nil {
		t.Fatal(err)
	}
	// vfkit ignores every signal; the shed's record does not decode.
	e.f.signal = func(int, syscall.Signal) error { return nil }
	if err := os.WriteFile(MetadataPath(e.cfg.InstanceDir, "box"), []byte("{"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := (gcredHost{c: e.c}).Close(e.ctx, fenceShedOf(meta)); err != nil {
		t.Fatalf("Close = %v, want the helper stopped", err)
	}
	if !e.procs.alive(vfkit) {
		t.Fatal("vfkit died: the case is not shown")
	}
	if e.procs.alive(rec.Holder.PID) {
		t.Fatal("the helper outlived the close with the VM still up")
	}
}

// Branch review (neon #10): a create that fails after its delivery loaded
// gate values keeps none of them in the server's memory: the rollback
// forgets the shed's gate credentials before its instance dir goes.
func TestFailedCreateForgetsItsGateValues(t *testing.T) {
	dir := t.TempDir()
	c := newUserTestClient(t, dir)
	c.serverCfg = &config.ServerConfig{}
	c.initGateCredentials()
	cleanup := backend.NewCleanup()
	h, err := (&vzCreator{c: c}).BuildAndPersistMetadata(context.Background(), config.CreateShedRequest{Name: "box", User: "alice"},
		&vzPreFlight{cpus: 2, memoryMB: 512}, vzUpper{path: filepath.Join(t.TempDir(), "upper.img")}, vzNet{}, cleanup)
	if err != nil {
		t.Fatal(err)
	}
	inc := incOf(h.(*vzMetaHandle).meta)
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
	if _, v := c.gcred.Store().Values(inc); len(v) != 0 {
		t.Fatalf("%d gate value(s) outlived the failed create", len(v))
	}
}
