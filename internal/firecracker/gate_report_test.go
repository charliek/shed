//go:build linux

package firecracker

import (
	"context"
	"errors"
	"fmt"
	"net/netip"
	"path/filepath"
	"strings"
	"testing"

	"github.com/charliek/shed/internal/backend"
	"github.com/charliek/shed/internal/config"
	"github.com/charliek/shed/internal/gate/supervisor"
	"github.com/charliek/shed/internal/netpolicy"
)

// The gate's state for a shed as the network route reports it
// (backend.GateReporter).
func TestGateShedState(t *testing.T) {
	if supervisor.StateLoaded != config.GateStateLoaded || supervisor.StateRefused != config.GateStateRefused || supervisor.StateDown != config.GateStateDown {
		t.Fatal("the supervisor's states are not the API's")
	}
	addr := netip.MustParseAddr("172.30.0.7")
	gated := &config.Shed{Name: "g1", Status: config.StatusRunning, NetworkProfile: config.NetworkProfileGated, IPAddress: addr.String()}
	cfg := config.DefaultFirecrackerConfig()
	cfg.InstanceDir = filepath.Join(t.TempDir(), "state", "instances")
	c := &Client{cfg: cfg}

	// No gate on this server: down.
	if st, reason, ok := c.GateShedState(gated); !ok || st != config.GateStateDown || reason == "" {
		t.Errorf("no gate: %q %q %v", st, reason, ok)
	}
	g := &fakeGate{states: map[netip.Addr][2]string{addr: {supervisor.StateRefused, "bad policy"}}}
	c.gate = g
	if st, reason, ok := c.GateShedState(gated); !ok || st != config.GateStateRefused || reason != "bad policy" {
		t.Errorf("refused: %q %q %v", st, reason, ok)
	}
	g.states[addr] = [2]string{supervisor.StateLoaded, ""}
	if st, _, ok := c.GateShedState(gated); !ok || st != config.GateStateLoaded {
		t.Errorf("loaded: %q %v", st, ok)
	}
	// An address the supervisor does not run: no state.
	other := *gated
	other.IPAddress = "172.30.0.8"
	if st, _, ok := c.GateShedState(&other); ok {
		t.Errorf("unknown address: %q %v", st, ok)
	}
	// Not the gate's: stopped, or not gated.
	stopped := *gated
	stopped.Status = config.StatusStopped
	open := *gated
	open.NetworkProfile = config.NetworkProfileOpen
	for _, sh := range []*config.Shed{&stopped, &open, nil} {
		if _, _, ok := c.GateShedState(sh); ok {
			t.Errorf("%+v is reported", sh)
		}
	}
	if got, want := c.GateAuditPath(nil), filepath.Join(filepath.Dir(cfg.InstanceDir), "gate", "audit.jsonl"); got != want {
		t.Errorf("audit path %q, want %q", got, want)
	}
}

// A guarded create is checked before it streams (backend.NetworkPrechecker)
// as its start checks it later: network rules held refuse every guarded
// mode; a gated one also needs the network policy and a gate that runs and
// holds the state (Hold, released by the caller). Open is not checked.
func TestPrecheckNetwork(t *testing.T) {
	ctx := context.Background()
	c := &Client{cfg: testFirecrackerConfig(filepath.Join(t.TempDir(), "instances"))}
	for _, mode := range []string{config.NetworkProfileOpen, config.NetworkProfileIsolated, config.NetworkProfileNone} {
		release, err := c.PrecheckNetwork(ctx, mode)
		if err != nil {
			t.Errorf("%s: %v", mode, err)
			continue
		}
		release()
	}
	if _, err := c.PrecheckNetwork(ctx, config.NetworkProfileGated); !errors.Is(err, config.ErrNetworkEnforcementUnavailableSentinel) {
		t.Errorf("no network policy: %v", err)
	}
	c.netpol = &netpolicy.Manager{}
	if _, err := c.PrecheckNetwork(ctx, config.NetworkProfileGated); !errors.Is(err, config.ErrNetworkEnforcementUnavailableSentinel) || !strings.Contains(err.Error(), "cannot run") {
		t.Errorf("no gate: %v", err)
	}
	g := &fakeGate{}
	c.gate = g
	release, err := c.PrecheckNetwork(ctx, config.NetworkProfileGated)
	if err != nil || g.holds != 1 {
		t.Fatalf("a gate: %v (holds %d)", err, g.holds)
	}
	release()
	if g.holds != 0 {
		t.Errorf("the hold was not released")
	}
	g.availErr = fmt.Errorf("%w: the gate: shed-gate did not start: bind: address already in use", config.ErrNetworkEnforcementUnavailableSentinel)
	if _, err := c.PrecheckNetwork(ctx, config.NetworkProfileGated); !errors.Is(err, config.ErrNetworkEnforcementUnavailableSentinel) {
		t.Errorf("a gate that cannot start: %v", err)
	}
	g.availErr = nil

	// The network rules held (a shed could not be read at start): every
	// guarded mode is refused, as its entry would be; open is not.
	withFakeNetpol(c, netpolicy.Open)
	_, _ = c.netpol.Hold(ctx, nil, "shed x could not be read")
	for _, mode := range []string{config.NetworkProfileIsolated, config.NetworkProfileNone, config.NetworkProfileGated} {
		if _, err := c.PrecheckNetwork(ctx, mode); !errors.Is(err, config.ErrNetworkEnforcementUnavailableSentinel) || !strings.Contains(err.Error(), "held") {
			t.Errorf("%s while held: %v", mode, err)
		}
	}
	if release, err := c.PrecheckNetwork(ctx, config.NetworkProfileOpen); err != nil {
		t.Errorf("open while held: %v", err)
	} else {
		release()
	}
	var _ backend.NetworkPrechecker = NewBackend(c)
}
