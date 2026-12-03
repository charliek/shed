package main

import (
	"testing"

	"github.com/charliek/shed/internal/config"
	"github.com/charliek/shed/internal/gatepath"
)

// A Firecracker server's config records the way to its gate's directories;
// any other backend records none, so its directories are made as before.
func TestConfigureGatePath(t *testing.T) {
	t.Cleanup(func() { gatepath.Configure() })
	fc := config.DefaultFirecrackerConfig()
	fc.SocketDir = "/run/shed-t/firecracker"
	fc.InstanceDir = "/srv/shed-t/state/firecracker/instances"
	cfg := &config.ServerConfig{DefaultBackend: config.BackendFirecracker, Firecracker: fc}
	configureGatePath(cfg)
	for _, d := range []string{"/srv/shed-t/state/firecracker", "/srv/shed-t/state", "/run/shed-t/firecracker"} {
		if !gatepath.OnPath(d) {
			t.Errorf("%s is on the way to the gate", d)
		}
	}
	if gatepath.OnPath("/srv/shed-t/state/firecracker/instances") {
		t.Error("the instance directory is not on the way")
	}
	configureGatePath(&config.ServerConfig{DefaultBackend: config.BackendVZ})
	if gatepath.OnPath("/srv/shed-t/state") {
		t.Error("another backend left the gate's way recorded")
	}
}
