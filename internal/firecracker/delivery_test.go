//go:build linux

package firecracker

import (
	"context"
	"errors"
	"testing"

	"github.com/charliek/shed/internal/config"
	"github.com/charliek/shed/internal/delivery"
)

// A shed's id and delivery record on Firecracker: a shed from before
// delivery reports no id and delivery none; the request names a repo shed's
// project directory and a --local-dir shed's base name; provision refuses a
// stopped shed before it touches anything and gives an id-less shed its id.
func TestFirecrackerDeliveryRecord(t *testing.T) {
	old := testMetadata("old")
	if s := metadataToShed(old); s.ID != "" || s.Delivery == nil || s.Delivery.State != delivery.StateNone || s.Delivery.Steps != nil {
		t.Fatalf("a shed from before delivery reports id %q delivery %+v", s.ID, s.Delivery)
	}

	repo := testMetadata("widgets")
	repo.ID = "abcdefghijklmnopqrstuvwxyz"
	repo.Repo = "https://token@git.example.test/example/widgets.git"
	repo.LandingDir = config.HomePath + "/widgets"
	rs := requestShed(repo)
	if rs.ID != repo.ID || rs.Backend != delivery.BackendFirecracker || rs.ProjectDir != "/home/shed/widgets" {
		t.Fatalf("request shed = %+v", rs)
	}
	if rs.Repo == nil || rs.Repo.URL != "https://git.example.test/example/widgets.git" || rs.Repo.Name != "example/widgets" {
		t.Fatalf("request repo = %+v (the URL's credential must not travel)", rs.Repo)
	}

	local := testMetadata("local")
	local.LandingDir = config.HomePath + "/proj"
	local.ProjectMounts = []config.MountConfig{{Source: "/srv/src/proj", Target: config.HomePath + "/proj"}}
	if ls := requestShed(local); ls.LocalDir != "proj" || ls.Repo != nil {
		t.Fatalf("local-dir request shed = %+v", ls)
	}

	dir := t.TempDir()
	stopped := testMetadata("stopped")
	if err := stopped.Save(dir); err != nil {
		t.Fatal(err)
	}
	c := &Client{cfg: &config.FirecrackerConfig{InstanceDir: dir}, serverCfg: &config.ServerConfig{Name: "test"}}
	if _, err := c.ProvisionShed(context.Background(), "stopped"); !errors.Is(err, config.ErrShedNotRunningSentinel) {
		t.Fatalf("provision of a stopped shed: %v", err)
	}
	got, err := LoadMetadata(dir, "stopped")
	if err != nil {
		t.Fatal(err)
	}
	// The refused provision still gave the shed its permanent id: it is
	// minted once, under the lock, and kept.
	if got.ID == "" || !config.ValidShedID(got.ID) || got.Delivery != nil {
		t.Fatalf("after a refused provision: id %q, delivery %+v", got.ID, got.Delivery)
	}
}
