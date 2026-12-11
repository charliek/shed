package sshd

import (
	"bytes"
	"context"
	"strings"
	"testing"
	"time"

	"github.com/charliek/shed/internal/backend"
	"github.com/charliek/shed/internal/config"
	"github.com/charliek/shed/internal/netrules"
	"github.com/charliek/shed/internal/netrules/netrulestest"
)

// TestWakeAdmitsTheStart: both wake paths start a stopped shed through the
// guard, which admits it against the organization's settings (plan 047
// §3.3.6). The catalog expires after the key check and the guard's check,
// between them and the wake's start (ruling B10): the start is refused 503
// NETWORK_SETTINGS_UNKNOWN, the backend's start never runs, and the caller
// is told why.
func TestWakeAdmitsTheStart(t *testing.T) {
	cfg := &config.ServerConfig{Auth: &config.AuthConfig{
		Users:     map[string]config.UserConfig{"root": {Admin: true}},
		Directory: &config.DirectoryConfig{},
	}}
	alice := backend.UserPrincipal("alice", false)
	for _, tc := range []struct {
		name string
		be   func() (backend.Backend, *wakeFakeBackend)
	}{
		{"sync", func() (backend.Backend, *wakeFakeBackend) {
			b := &wakeFakeBackend{status: config.StatusStopped, runningAfter: 0, user: "alice"}
			return b, b
		}},
		{"async", func() (backend.Backend, *wakeFakeBackend) {
			b := &asyncWakeBackend{wakeFakeBackend: wakeFakeBackend{status: config.StatusStopped, runningAfter: -1, user: "alice"}}
			return b, &b.wakeFakeBackend
		}},
	} {
		for _, expire := range []bool{false, true} {
			name := tc.name + ", settings known"
			if expire {
				name = tc.name + ", the trust ends before the wake's start"
			}
			t.Run(name, func(t *testing.T) {
				old, oldAsync := readyTimeout, asyncWakeTimeout
				readyTimeout, asyncWakeTimeout = 2*time.Second, 2*time.Second
				t.Cleanup(func() { readyTimeout, asyncWakeTimeout = old, oldAsync })
				be, fake := tc.be()
				cat := netrulestest.New(cfg, netrulestest.Known(netrules.People{}))
				g := backend.NewGuard(be)
				g.SetRules(cat)
				if expire {
					g.SetBeforeAct(func(op, _ string) {
						if op == "Check" {
							cat.Set(netrulestest.Untrusted())
						}
					})
				}
				s := &Server{backend: g}
				var stderr bytes.Buffer
				_, shed, err := s.ensureRunning(backend.WithPrincipal(context.Background(), alice), "a1", &stderr, true)
				if !expire {
					if err != nil || shed.Status != config.StatusRunning || fake.starts != 1 {
						t.Fatalf("shed %+v err %v starts %d, want started and running", shed, err, fake.starts)
					}
					return
				}
				if err == nil || !strings.Contains(err.Error(), "failed to start shed: "+config.ErrNetworkSettingsUnknownSentinel.Error()) {
					t.Fatalf("wake = %v, want the start refused as settings unknown", err)
				}
				if fake.starts != 0 {
					t.Errorf("the backend's start ran %d times", fake.starts)
				}
			})
		}
	}
}
