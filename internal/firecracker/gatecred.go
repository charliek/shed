//go:build linux

package firecracker

import (
	"context"
	"errors"
	"fmt"
	"log"
	"net/netip"

	"github.com/charliek/shed/internal/config"
	"github.com/charliek/shed/internal/gate/gatetest"
	"github.com/charliek/shed/internal/gatecred"
	"github.com/charliek/shed/internal/gatecred/lifecycle"
)

// A Firecracker shed's gate credentials and CA (plan 045 C2): the files
// beside its metadata, what each push to the gate carries, the guest
// install and the start's own stage. internal/gatecred/lifecycle holds the
// logic; this is its Host.

// gcredHost is the lifecycle's view of this backend.
type gcredHost struct{ c *Client }

func (h gcredHost) Lock(name string) func() { return h.c.acquireCreateLock(name) }

// Current reads a running shed of inc's incarnation (under its lock).
func (h gcredHost) Current(_ context.Context, inc gatecred.Incarnation) (*lifecycle.Current, error) {
	meta, err := LoadMetadata(h.c.cfg.InstanceDir, inc.Name)
	if err != nil {
		if errors.Is(err, ErrInstanceNotFound) {
			return nil, nil
		}
		return nil, err
	}
	if !meta.CreatedAt.Equal(inc.CreatedAt) || meta.Status != config.StatusRunning {
		return nil, nil
	}
	return currentOf(h.c, meta), nil
}

func currentOf(c *Client, meta *Metadata) *lifecycle.Current {
	return &lifecycle.Current{
		Shed: metadataToShed(meta), ID: meta.ID, Origin: meta.UserOrigin, ResetGen: meta.ResetGen,
		Agent: c.newAgentClient(meta.Name),
	}
}

// Push sends the running gated shed's state to the gate again.
func (h gcredHost) Push(ctx context.Context, sh *config.Shed) error {
	if !isGated(sh.NetworkProfile) {
		return nil
	}
	if h.c.gate == nil {
		return fmt.Errorf("%w: the gate cannot run on this server (see the server log)", config.ErrNetworkEnforcementUnavailableSentinel)
	}
	addr, ok := gateAddrOf(sh.IPAddress)
	if !ok {
		return fmt.Errorf("%w: gated shed %s has no IPv4 address", config.ErrNetworkEnforcementUnavailableSentinel, sh.Name)
	}
	return h.c.gate.Add(ctx, addr, sh)
}

// Close takes a running gated shed from the gate after a push without its
// old user's gate credentials failed (plan 045 P13: fail closed). The gate
// forgets it (a state too large to send left the gate on its last one,
// with the old values; any other failure already stopped the gate): its
// traffic is refused until its next start, or until the gate is started
// again with every running shed's state, which then carries none of the old
// credentials. nil only once the gate acknowledged a state without the
// shed, or is verifiably stopped.
func (h gcredHost) Close(ctx context.Context, sh *config.Shed) error {
	if !isGated(sh.NetworkProfile) || h.c.gate == nil {
		return nil
	}
	addr, ok := gateAddrOf(sh.IPAddress)
	if !ok {
		return nil
	}
	if err := h.c.gate.Remove(ctx, addr); err != nil {
		return err
	}
	log.Printf("ERROR: shed %s: closed at the gate (its old user's gate credentials could not be taken away by a push); it is refused until its next start", sh.Name)
	return nil
}

// newGateCredentials is the client's lifecycle manager.
func newGateCredentials(c *Client) *lifecycle.Manager {
	store := gatecred.NewStore(func(name string) string { return InstanceDir(c.cfg.InstanceDir, name) })
	return lifecycle.New(store, c.serverCfg, c.rules, gcredHost{c: c}, log.Printf)
}

// GateCredentials is the server's gate-credential lifecycle (shed-server
// sets its origin, presence and requester; internal/delivery writes its
// store).
func (c *Client) GateCredentials() *lifecycle.Manager { return c.gcred }

// incOf is meta's incarnation.
func incOf(meta *Metadata) gatecred.Incarnation {
	return gatecred.Incarnation{Name: meta.Name, CreatedAt: meta.CreatedAt}
}

// GateCredentialLines are the shed's gate credentials for its network
// status (backend.GateCredentialReporter).
func (c *Client) GateCredentialLines(sh *config.Shed) []config.ShedGateCredential {
	return c.gcred.Lines(sh)
}

// ensureTermination is a delivery's seam (orchestrator.LocalShed): the
// shed's lock is held. loaded is the shed's metadata as the run's step read
// it: when the record cannot be read again and the delivery took a value
// away (removes), that shed is closed at its gate (plan 048 Z6).
func (c *Client) ensureTermination(name string, loaded *Metadata) func(ctx context.Context, removes bool) error {
	return func(ctx context.Context, removes bool) error {
		meta, err := LoadMetadata(c.cfg.InstanceDir, name)
		if err != nil {
			if removes {
				return c.gcred.RemovalNotPushed(ctx, metadataToShed(loaded), err)
			}
			return err
		}
		if meta.Status != config.StatusRunning {
			return fmt.Errorf("%w: %s", config.ErrShedNotRunningSentinel, name)
		}
		return c.gcred.EnsureTermination(ctx, currentOf(c, meta), removes)
	}
}

// prepareGuestGate is a create's install, after the agent's health and
// before delivery (under the shed's lock): its error fails the create.
func (c *Client) prepareGuestGate(ctx context.Context, meta *Metadata) error {
	if !isGated(meta.NetworkProfile) {
		return nil
	}
	return c.gcred.PrepareGuest(ctx, currentOf(c, meta))
}

// gateAddrOf is a shed's source address at the gate.
func gateAddrOf(ip string) (netip.Addr, bool) {
	a, err := netip.ParseAddr(ip)
	if err != nil || !a.Is4() {
		return netip.Addr{}, false
	}
	return a, true
}

// gateTestEnv is the gate's gatetest settings (plan 045 G16): only a
// gatetest build loads any.
func gateTestEnv(cfg *config.ServerConfig) []string {
	env, err := gatetest.Env(cfg.GateTest())
	if err != nil {
		log.Printf("Warning: gate: network.gate.test: %v", err)
		return nil
	}
	return env
}

// clearGateCredentials removes the shed's gate credentials for `shed
// assign` (plan 045 P13), under its lock and before the new user is saved:
// the new user's delivery brings their own. A running gated shed's state
// is pushed without them; when the gate does not take it, the shed is
// taken from the gate and the error fails the assign (fail closed).
func (c *Client) clearGateCredentials(ctx context.Context, meta *Metadata) error {
	sh := metadataToShed(meta)
	if c.gate == nil {
		// No gate runs here, so none holds the shed: only the files.
		sh.Status = config.StatusStopped
	}
	if err := c.gcred.ClearOwner(ctx, sh); err != nil {
		return fmt.Errorf("assign %s: %w", meta.Name, err)
	}
	return nil
}
