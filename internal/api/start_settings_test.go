package api

import (
	"context"
	"net/http"
	"slices"
	"strings"
	"testing"

	"github.com/charliek/shed/internal/backend"
	"github.com/charliek/shed/internal/config"
	"github.com/charliek/shed/internal/delivery"
	"github.com/charliek/shed/internal/netrules"
)

// Plan 047 §3.3.6 at the API's start and assign doors: the guard admits
// them against the organization's settings, and the answers are the
// decision table's codes, plus ruling B4's 409 SHED_NOT_STOPPED.

// assignFake is the client fake with an assignment, as a real backend
// makes it.
type assignFake struct{ *clientFakeBackend }

func (b assignFake) AssignUser(ctx context.Context, name string, req config.AssignShedRequest) (*config.Shed, error) {
	if err := b.beforeLocked(ctx, name); err != nil {
		return nil, err
	}
	b.record("assign " + name + " " + req.User)
	b.mu.Lock()
	sh := b.sheds[name]
	sh.User = req.User
	b.sheds[name] = sh
	b.mu.Unlock()
	return &sh, nil
}

func TestStartAndAssignAgainstTheSettings(t *testing.T) {
	gatedOnly := `{"modes":["gated"],"default_mode":"gated"}`
	none := config.SelectedMounts(nil)
	sheds := []config.Shed{
		{Name: "box", User: "alice", UserOrigin: delivery.OriginDirectory, Status: config.StatusStopped, NetworkProfile: config.NetworkProfileOpen},
		{Name: "mine", User: "root", UserOrigin: delivery.OriginLocal, Status: config.StatusStopped, NetworkProfile: config.NetworkProfileOpen},
		{Name: "rg", Status: config.StatusRunning, NetworkProfile: config.NetworkProfileGated, Mounts: none},
		{Name: "free", Status: config.StatusStopped, NetworkProfile: config.NetworkProfileOpen, Mounts: none},
	}
	alice, root := boundLeaf(cpAliceFP, "alice"), boundLeaf(cpRootFP, "root")
	untrusted := netrules.Linked(peopleConfig(), netrules.Layer{Received: true})
	for _, tc := range []struct {
		name          string
		snap          func(t *testing.T) *netrules.Snapshot
		as            string
		method, path  string
		body          string
		code          int
		errCode, call string
	}{
		{"a person's start outside the settings", func(t *testing.T) *netrules.Snapshot { return listedSnap(acmeMember(t, gatedOnly)) },
			"alice", "POST", "/api/sheds/box/start", "", http.StatusConflict, config.ErrNetworkOutsideSettings, ""},
		{"a person's start, settings not known", func(*testing.T) *netrules.Snapshot { return untrusted },
			"alice", "POST", "/api/sheds/box/start", "", http.StatusServiceUnavailable, config.ErrNetworkSettingsUnknown, ""},
		{"a person's start inside the settings", func(t *testing.T) *netrules.Snapshot { return listedSnap(acmeMember(t, `{}`)) },
			"alice", "POST", "/api/sheds/box/start", "", http.StatusOK, "", "start box"},
		{"a local admin's start is never refused", func(t *testing.T) *netrules.Snapshot { return listedSnap(acmeMember(t, gatedOnly)) },
			"root", "POST", "/api/sheds/mine/start", "", http.StatusOK, "", "start mine"},
		{"a running gated shed to a person", func(t *testing.T) *netrules.Snapshot { return listedSnap(acmeMember(t, `{}`)) },
			"root", "POST", "/api/sheds/rg/assign", `{"user":"alice"}`, http.StatusConflict, config.ErrShedNotStopped, ""},
		{"a stopped open shed to a person outside the settings", func(t *testing.T) *netrules.Snapshot { return listedSnap(acmeMember(t, gatedOnly)) },
			"root", "POST", "/api/sheds/free/assign", `{"user":"alice"}`, http.StatusConflict, config.ErrNetworkOutsideSettings, ""},
		{"a stopped open shed to a person inside the settings", func(t *testing.T) *netrules.Snapshot { return listedSnap(acmeMember(t, `{}`)) },
			"root", "POST", "/api/sheds/free/assign", `{"user":"alice"}`, http.StatusOK, "", "assign free alice"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			cat := &fakeCatalog{}
			cat.set(tc.snap(t))
			fake := newClientFakeBackend(sheds...)
			_, h := peopleServer(t, assignFake{fake}, cat)
			leaf := alice
			if tc.as == "root" {
				leaf = root
			}
			r := do(h, leaf, tc.method, tc.path, tc.body)
			if r.code != tc.code {
				t.Fatalf("%d %s, want %d", r.code, r.body, tc.code)
			}
			if tc.errCode != "" {
				if c := r.errCode(t); c != tc.errCode {
					t.Errorf("code %s, want %s", c, tc.errCode)
				}
				if tc.errCode == config.ErrShedNotStopped && !strings.Contains(r.errMessage(t), "stop it first, then assign it") {
					t.Errorf("message %q", r.errMessage(t))
				}
			}
			var want []string
			if tc.call != "" {
				want = []string{tc.call}
			}
			if got := fake.callsSnapshot(); !slices.Equal(got, want) {
				t.Errorf("the backend saw %v, want %v", got, want)
			}
		})
	}
}

// The API's guard is the one the shared catalog reaches (SetRules), so a
// guard built before the API server admits from the same catalog: a start
// and an assignment through it are decided on that catalog's settings.
func TestSetRulesReachesTheGuard(t *testing.T) {
	for _, tc := range []struct {
		name string
		call func(g *backend.Guard) error
	}{
		{"start", func(g *backend.Guard) error {
			_, err := g.StartShed(backend.WithPrincipal(context.Background(), backend.UserPrincipal("alice", false)), "box")
			return err
		}},
		{"assign", func(g *backend.Guard) error {
			_, err := g.AssignUser(backend.WithPrincipal(context.Background(), backend.UserPrincipal("root", true)), "legacy", config.AssignShedRequest{User: "alice"})
			return err
		}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			fake := assignFake{clientFakeBackend: newClientFakeBackend(
				config.Shed{Name: "box", User: "alice", UserOrigin: delivery.OriginDirectory, Status: config.StatusStopped, NetworkProfile: config.NetworkProfileOpen},
				config.Shed{Name: "legacy", Status: config.StatusStopped, NetworkProfile: config.NetworkProfileOpen, Mounts: config.SelectedMounts(nil)},
			)}
			g := backend.NewGuard(fake)
			cat := &fakeCatalog{}
			cat.set(netrules.Linked(peopleConfig(), netrules.Layer{Received: true}))
			_, _ = peopleServer(t, g, cat)
			if err := tc.call(g); err == nil || !strings.Contains(err.Error(), config.ErrNetworkSettingsUnknownSentinel.Error()) {
				t.Errorf("%s through the shared guard = %v, want settings unknown", tc.name, err)
			}
		})
	}
}
