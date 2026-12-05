package vz

import (
	"fmt"
	"slices"

	"github.com/charliek/shed/internal/backend"
	"github.com/charliek/shed/internal/config"
)

// The VZ backend says which network modes it enforces.
var _ backend.NetworkProfiles = (*VZBackend)(nil)

// SupportsNetworkProfile reports whether a VZ shed may be created with the
// network mode (config.VZNetworkModes): all four on a build with the VZ
// network helper (darwin/arm64, plan 044 V1), open alone elsewhere.
func (b *VZBackend) SupportsNetworkProfile(profile string) bool {
	return slices.Contains(config.VZNetworkModes, profile)
}

// checkStartableNetwork refuses to start a shed whose stored network mode this
// server cannot enforce on VZ. An empty mode is open (sheds made before modes
// were stored). A shed made in another mode (an unknown one, or a restricted
// one on a build without the network helper) must never be started here: it
// would be given vmnet's NAT, with no fence. Both StartVM paths call it
// before vfkit is built (plan 044 A1, A2).
//
// The rollback floor (plan 044 P6): this guard, which follows
// config.VZNetworkModes, ships in the same release as the VZ fence. A
// v0.14.x server has no guard: its start path ignores the stored mode and
// gives vfkit NAT, so rolling back to any v0.14.x starts a restricted VZ
// shed open. Every restricted VZ shed must be deleted before such a
// rollback (the upgrade guide says so); releases from this one on refuse
// the start here instead.
func checkStartableNetwork(name, profile string) error {
	if profile == "" || slices.Contains(config.VZNetworkModes, profile) {
		return nil
	}
	return fmt.Errorf("%w: shed %q has network mode %q, which this server cannot enforce on VZ; start it with the release that made it, or delete it",
		config.ErrNetworkEnforcementUnavailableSentinel, name, profile)
}
