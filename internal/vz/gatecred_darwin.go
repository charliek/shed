//go:build darwin

package vz

import (
	"context"
	"errors"
	"fmt"
	"log"
	"time"

	"github.com/charliek/shed/internal/config"
	"github.com/charliek/shed/internal/gate/gatetest"
	"github.com/charliek/shed/internal/gatecred"
	"github.com/charliek/shed/internal/gatecred/lifecycle"
)

// A VZ shed's gate credentials and CA (plan 045 C2): the files beside its
// metadata, what each state its helper is given carries, the guest install
// and the start's own stage. internal/gatecred/lifecycle holds the logic;
// this is its Host.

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
	return h.c.currentOf(meta), nil
}

func (c *Client) currentOf(meta *Metadata) *lifecycle.Current {
	return &lifecycle.Current{
		Shed: fenceShedOf(meta), ID: meta.ID, Origin: meta.UserOrigin, ResetGen: meta.ResetGen,
		Agent: c.newAgentClient(meta.Name),
	}
}

// fenceShedOf is meta's shed as the fence reads it: its stored mode as
// stored.
func fenceShedOf(meta *Metadata) *config.Shed {
	sh := metadataToShed(meta, "")
	sh.NetworkProfile = config.EffectiveNetworkProfile(meta.NetworkProfile)
	return sh
}

// Push gives the running gated shed's helper its state again.
func (h gcredHost) Push(ctx context.Context, sh *config.Shed) error {
	if config.EffectiveNetworkProfile(sh.NetworkProfile) != config.NetworkProfileGated {
		return nil
	}
	return h.c.fence.repush(ctx, sh)
}

// Close stops a running gated shed whose helper did not take a state
// without its old user's gate credentials (plan 045 P13: fail closed): its
// helper is given none's state first if it takes it (it then forwards
// nothing), its VM is killed (its buffers flushed first) and its helper
// stopped, so nothing forwards with the old values. Under the shed's lock.
// The shed stays, stopped; its next start asks for its own user's values.
// A record that cannot be read stops the VM and helper the fence recorded;
// when the VM cannot be verified stopped, the helper is stopped alone, as
// a stop's is.
func (h gcredHost) Close(ctx context.Context, sh *config.Shed) error {
	meta, err := LoadMetadata(h.c.cfg.InstanceDir, sh.Name)
	if err != nil {
		if errors.Is(err, ErrInstanceNotFound) {
			return nil
		}
		terr := h.c.fence.teardown(ctx, sh.Name, sh.CreatedAt, false)
		if terr == nil {
			log.Printf("ERROR: shed %s: its record cannot be read (%v): its VM and network helper are stopped", sh.Name, err)
			return nil
		}
		if herr := h.c.fence.closeHelper(ctx, sh.Name, sh.CreatedAt); herr != nil {
			return errors.Join(
				fmt.Errorf("its record cannot be read (%v), and its VM and network helper were not stopped: %w", err, terr),
				fmt.Errorf("its network helper could not be stopped alone either: %w", herr))
		}
		log.Printf("ERROR: shed %s: its record cannot be read (%v), and its VM was not stopped (%v): its network helper is stopped, so nothing forwards", sh.Name, err, terr)
		return nil
	}
	if !meta.CreatedAt.Equal(sh.CreatedAt) || meta.Status != config.StatusRunning {
		return nil
	}
	if qerr := h.c.fence.quarantine(ctx, fenceShedOf(meta)); qerr != nil {
		log.Printf("Warning: shed %s: its network helper did not take none's state before the stop: %v", sh.Name, qerr)
	}
	h.c.deliverySvc.EndShed(meta.Name, meta.ID)
	if _, err := h.c.stopShedLocked(ctx, meta, stopClose); err != nil {
		return err
	}
	log.Printf("ERROR: shed %s: stopped (its network helper would not take its state without its old user's gate credentials)", sh.Name)
	return nil
}

// initGateCredentials gives the client its lifecycle manager, and the
// fence its seams (called after initFence).
func (c *Client) initGateCredentials() {
	store := gatecred.NewStore(func(name string) string { return InstanceDir(c.cfg.InstanceDir, name) })
	c.gcred = lifecycle.New(store, c.serverCfg, c.rules, gcredHost{c: c}, log.Printf)
	if c.fence == nil {
		return
	}
	c.fence.gateAttach = c.gcred.Attach
	c.fence.gateHeld = c.gcred.Held
	c.fence.gatePushed = c.gcred.Pushed
	c.fence.gateGone = func(name string, created time.Time) {
		c.gcred.Drop(gatecred.Incarnation{Name: name, CreatedAt: created})
	}
	env, err := gatetest.Env(c.serverCfg.GateTest())
	if err != nil {
		log.Printf("Warning: vz-net: network.gate.test: %v", err)
	}
	c.fence.gateEnv = env
}

// GateCredentials is the server's gate-credential lifecycle (shed-server
// sets its origin, presence and requester; internal/delivery writes its
// store).
func (c *Client) GateCredentials() *lifecycle.Manager { return c.gcred }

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
				return c.gcred.RemovalNotPushed(ctx, fenceShedOf(loaded), err)
			}
			return err
		}
		if meta.Status != config.StatusRunning {
			return fmt.Errorf("%w: %s", config.ErrShedNotRunningSentinel, name)
		}
		return c.gcred.EnsureTermination(ctx, c.currentOf(meta), removes)
	}
}

// prepareGateBoot readies a gated shed's gate state before its helper's
// first state (under its lock): see lifecycle.Manager.Prepare. A create
// fails on a CA that cannot be made; a start warns. A start first records
// whether it asks for the values (StartMark, before its boot is
// published): one by a script key or a service client that cannot record
// that it asks for none fails.
func (c *Client) prepareGateBoot(ctx context.Context, meta *Metadata, create bool) error {
	if config.EffectiveNetworkProfile(meta.NetworkProfile) != config.NetworkProfileGated {
		return nil
	}
	if !create {
		if err := c.gcred.StartMark(ctx, fenceShedOf(meta)); err != nil {
			return fmt.Errorf("start %s: %w", meta.Name, err)
		}
	}
	if err := c.gcred.Prepare(fenceShedOf(meta), create); err != nil {
		if create {
			return err
		}
		log.Printf("Warning: start %s: %v", meta.Name, err)
	}
	return nil
}

// prepareGuestGate is a create's install, after the agent's health and
// before delivery (under the shed's lock): its error fails the create.
func (c *Client) prepareGuestGate(ctx context.Context, meta *Metadata) error {
	if config.EffectiveNetworkProfile(meta.NetworkProfile) != config.NetworkProfileGated {
		return nil
	}
	return c.gcred.PrepareGuest(ctx, c.currentOf(meta))
}

// clearGateCredentials removes the shed's gate credentials for `shed
// assign` (plan 045 P13), under its lock and before the new user is saved,
// and gives a running gated shed's helper its state without them; when
// the helper does not take it, the shed is stopped and the error fails the
// assign (fail closed).
func (c *Client) clearGateCredentials(ctx context.Context, meta *Metadata) error {
	if err := c.gcred.ClearOwner(ctx, fenceShedOf(meta)); err != nil {
		return fmt.Errorf("assign %s: %w", meta.Name, err)
	}
	return nil
}
