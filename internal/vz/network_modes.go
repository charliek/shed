package vz

import (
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
