package main

import (
	"context"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/charliek/shed/internal/backend"
	"github.com/charliek/shed/internal/config"
	"github.com/charliek/shed/internal/delivery"
	"github.com/charliek/shed/internal/directory"
	"github.com/charliek/shed/internal/gate/control"
	"github.com/charliek/shed/internal/gate/policy"
	"github.com/charliek/shed/internal/gatecred"
	"github.com/charliek/shed/internal/gatecred/lifecycle"
	"github.com/charliek/shed/internal/netrules"
	"github.com/charliek/shed/internal/sshd"
)

// nopGateHost is a backend with no running shed.
type nopGateHost struct{}

func (nopGateHost) Lock(string) func() { return func() {} }
func (nopGateHost) Current(context.Context, gatecred.Incarnation) (*lifecycle.Current, error) {
	return nil, nil
}
func (nopGateHost) Push(context.Context, *config.Shed) error  { return nil }
func (nopGateHost) Close(context.Context, *config.Shed) error { return nil }

// oneShedHost is a backend whose one running shed is sh (its pushes and
// closes do nothing).
type oneShedHost struct {
	nopGateHost
	sh *config.Shed
}

func (h oneShedHost) Current(_ context.Context, inc gatecred.Incarnation) (*lifecycle.Current, error) {
	if inc.Name != h.sh.Name || !inc.CreatedAt.Equal(h.sh.CreatedAt) {
		return nil, nil
	}
	cp := *h.sh
	return &lifecycle.Current{Shed: &cp}, nil
}

// Plan 045 A4 (C2 final F1): a manager pushes no gate credentials until
// wireGateCredentials gave it the origin (shed-server calls it right after
// the backend is built, before startup adoption pushes); then a local
// user's credentials, unknown after the restart, are carried with keep.
func TestWireGateCredentials(t *testing.T) {
	dir := t.TempDir()
	store := gatecred.NewStore(func(string) string { return dir })
	sh := &config.Shed{Name: "box", CreatedAt: time.Date(2026, 12, 1, 0, 0, 0, 0, time.UTC), User: "alice",
		NetworkProfile: config.NetworkProfileGated, Status: config.StatusRunning}
	inc := gatecred.Incarnation{Name: sh.Name, CreatedAt: sh.CreatedAt}
	if err := store.Replace(inc, gatecred.Owner{User: "alice", Origin: delivery.OriginLocal}, "", []gatecred.Meta{{
		Name: "github", Placeholder: "shedgate_" + strings.Repeat("a", 32),
		Rules: []policy.CredentialRule{{Host: "api.example.test", Header: "Authorization", Scheme: policy.SchemeBearer}},
	}}); err != nil {
		t.Fatal(err)
	}
	cfg := &config.ServerConfig{}
	m := lifecycle.New(store, cfg, netrules.Static(cfg), nopGateHost{}, nil)
	if g := m.Attach(sh); g != nil && (len(g.Credentials) != 0 || g.Values != nil) {
		t.Fatalf("before the wiring the push carries %+v", g)
	}
	wireGateCredentials(m, cfg.UserOrigin, nil)
	g := m.Attach(sh)
	if g == nil || len(g.Credentials) != 1 || g.Values == nil || !g.Values.Keep {
		t.Fatalf("after the wiring the push carries %+v", g)
	}
	m.Close()
}

// Plan 045 round 3 item 2 (the lead's ruling on P13, A4): on a server
// whose users come from an account service, a list that is not trusted (here
// none kept or pulled at the start) is not a removal: an account-service
// user's gate credentials are withheld from every push and stay on disk;
// once a list that holds the user is installed they are pushed again, and
// a trusted list without the user clears them.
func TestWireGateCredentialsWithholdsUntilTheListIsTrusted(t *testing.T) {
	adminLine, _ := wiringKey(t)
	cfg := loadWiringConfig(t, "auth:\n  mode: mtls\n  users:\n    ops:\n      admin: true\n      keys:\n"+
		"        - {key: \""+adminLine+"\", label: laptop}\n"+
		"  directory:\n    url: https://accounts.example.test\n    organization: example\n")
	rt, err := newDirectoryUsers(cfg, t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	dir := t.TempDir()
	newStore := func() *gatecred.Store { return gatecred.NewStore(func(string) string { return dir }) }
	store := newStore()
	sh := &config.Shed{Name: "box", CreatedAt: time.Date(2026, 12, 1, 0, 0, 0, 0, time.UTC), User: "alice",
		NetworkProfile: config.NetworkProfileGated, Status: config.StatusRunning}
	inc := gatecred.Incarnation{Name: sh.Name, CreatedAt: sh.CreatedAt}
	if err := store.Replace(inc, gatecred.Owner{User: "alice", Origin: delivery.OriginDirectory}, "", []gatecred.Meta{{
		Name: "github", Placeholder: "shedgate_" + strings.Repeat("a", 32),
		Rules: []policy.CredentialRule{{Host: "api.example.test", Header: "Authorization", Scheme: policy.SchemeBearer}},
	}}); err != nil {
		t.Fatal(err)
	}
	// The owner check that finds a removal clears under the shed's lock,
	// on its current record (branch re-review G2): the host has it.
	m := lifecycle.New(store, cfg, netrules.Static(cfg), oneShedHost{sh: sh}, nil)
	defer m.Close()
	wireGateCredentials(m, cfg.UserOrigin, rt)
	onDisk := func() int {
		_, metas, err := newStore().Credentials(inc)
		if err != nil {
			t.Fatal(err)
		}
		return len(metas)
	}
	if g := m.Attach(sh); g != nil && (len(g.Credentials) != 0 || g.Values != nil) {
		t.Fatalf("with no trusted list the push carries %+v", g)
	}
	if n := onDisk(); n != 1 {
		t.Fatalf("with no trusted list the metadata on disk has %d credentials, want 1", n)
	}
	install := func(seq uint64, names ...string) { t.Helper(); installWiringList(t, rt, seq, names...) }
	install(1, "alice", "bob")
	if g := m.Attach(sh); g == nil || len(g.Credentials) != 1 || g.Values == nil || !g.Values.Keep {
		t.Fatalf("with a trusted list that holds the user the push carries %+v", g)
	}
	install(2, "bob")
	if g := m.Attach(sh); g != nil && (len(g.Credentials) != 0 || g.Values != nil) {
		t.Fatalf("with a trusted list without the user the push carries %+v", g)
	}
	m.Wait()
	if n := onDisk(); n != 0 {
		t.Fatalf("a trusted list without the user left %d credentials on disk", n)
	}
}

// installWiringList installs, as pull seq, a trusted list of names.
func installWiringList(t *testing.T, rt *directory.Runtime, seq uint64, names ...string) {
	t.Helper()
	var entries []string
	for _, n := range names {
		line, _ := wiringKey(t)
		entries = append(entries, `{"name":`+strconv.Quote(n)+`,"admin":false,"keys":[{"key":`+strconv.Quote(line)+`,"label":"laptop"}]}`)
	}
	body := `{"contract":1,"organization":"example","version":"` + strings.Repeat("ab", 32) + `","users":[` + strings.Join(entries, ",") + `]}`
	list, err := directory.DecodeList([]byte(body), "example", 0)
	if err != nil {
		t.Fatal(err)
	}
	if ok, err := rt.Install(list, time.Now(), time.Hour, seq); err != nil || !ok {
		t.Fatalf("Install = %v, %v", ok, err)
	}
}

// pushHost is a backend with one running gated shed whose pushes it
// records (what Attach gave each).
type pushHost struct {
	mu     sync.Mutex
	m      *lifecycle.Manager
	sh     *config.Shed
	pushes []*control.ShedGate
}

func (h *pushHost) Lock(string) func() { return func() {} }
func (h *pushHost) Current(_ context.Context, inc gatecred.Incarnation) (*lifecycle.Current, error) {
	if !lifecycle.Inc(h.sh).Same(inc) {
		return nil, nil
	}
	return &lifecycle.Current{Shed: h.sh, ID: "id1", Origin: delivery.OriginDirectory}, nil
}
func (h *pushHost) Push(_ context.Context, sh *config.Shed) error {
	g := h.m.Attach(sh)
	h.mu.Lock()
	defer h.mu.Unlock()
	h.pushes = append(h.pushes, g)
	return nil
}
func (h *pushHost) Close(context.Context, *config.Shed) error { return nil }

// Plan 045 round 4 item 1 (the lead's ruling: push again when the list is
// trusted again): a shed adopted while no list was trusted had its gate
// credentials withheld; the publication of a trusted list that holds its
// user (shed-server's publication hook, onPublication) pushes it again,
// carrying them, with no other push asked for.
func TestTrustedPublicationPushesWithheldAgain(t *testing.T) {
	adminLine, _ := wiringKey(t)
	cfg := loadWiringConfig(t, "auth:\n  mode: mtls\n  users:\n    ops:\n      admin: true\n      keys:\n"+
		"        - {key: \""+adminLine+"\", label: laptop}\n"+
		"  directory:\n    url: https://accounts.example.test\n    organization: example\n")
	rt, err := newDirectoryUsers(cfg, t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	dir := t.TempDir()
	store := gatecred.NewStore(func(string) string { return dir })
	sh := &config.Shed{Name: "box", CreatedAt: time.Date(2026, 12, 1, 0, 0, 0, 0, time.UTC), User: "alice",
		NetworkProfile: config.NetworkProfileGated, Status: config.StatusRunning, IPAddress: "172.30.0.5"}
	if err := store.Replace(lifecycle.Inc(sh), gatecred.Owner{User: "alice", Origin: delivery.OriginDirectory}, "", []gatecred.Meta{{
		Name: "github", Placeholder: "shedgate_" + strings.Repeat("a", 32),
		Rules: []policy.CredentialRule{{Host: "api.example.test", Header: "Authorization", Scheme: policy.SchemeBearer}},
	}}); err != nil {
		t.Fatal(err)
	}
	host := &pushHost{sh: sh}
	m := lifecycle.New(store, cfg, netrules.Static(cfg), host, nil)
	host.m = m
	defer m.Close()
	wireGateCredentials(m, cfg.UserOrigin, rt)
	sshServer, err := sshd.NewServer(backend.NewGuard(newListOnlyBackend()), filepath.Join(t.TempDir(), "host_key"), "127.0.0.1:0", nil, sshKeyAuth(rt))
	if err != nil {
		t.Fatal(err)
	}
	onPublication(rt, sshServer, m, nil)

	// The adoption's push, with no trusted list.
	if err := host.Push(context.Background(), sh); err != nil {
		t.Fatal(err)
	}
	if g := host.pushes[0]; g != nil && (len(g.Credentials) != 0 || g.Values != nil) {
		t.Fatalf("with no trusted list the push carries %+v", g)
	}
	// A pull: a trusted list that holds alice.
	installWiringList(t, rt, 1, "alice")
	m.Wait()
	host.mu.Lock()
	defer host.mu.Unlock()
	if len(host.pushes) != 2 {
		t.Fatalf("%d pushes after the trusted list, want the adoption's and one more", len(host.pushes))
	}
	if g := host.pushes[1]; g == nil || len(g.Credentials) != 1 || g.Values == nil || !g.Values.Keep {
		t.Fatalf("the push after the trusted list carries %+v", g)
	}
}
