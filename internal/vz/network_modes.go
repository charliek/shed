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
// network mode: open only (config.VZNetworkModes). vmnet's NAT belongs to
// macOS, so nothing on this backend can fence a guest yet.
func (b *VZBackend) SupportsNetworkProfile(profile string) bool {
	return slices.Contains(config.VZNetworkModes, profile)
}

// checkStartableNetwork refuses to start a shed whose stored network mode this
// server cannot enforce on VZ. An empty mode is open (sheds made before modes
// were stored). A shed made in another mode by a newer server must never be
// started here: this server would give it vmnet's NAT, with no fence, as after
// a rollback to an older release.
func checkStartableNetwork(name, profile string) error {
	if profile == "" || slices.Contains(config.VZNetworkModes, profile) {
		return nil
	}
	return fmt.Errorf("%w: shed %q has network mode %q, which this server cannot enforce on VZ; start it with the release that made it, or delete it",
		config.ErrNetworkEnforcementUnavailableSentinel, name, profile)
}
