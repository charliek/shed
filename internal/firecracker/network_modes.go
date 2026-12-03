package firecracker

import (
	"slices"

	"github.com/charliek/shed/internal/backend"
	"github.com/charliek/shed/internal/config"
)

// The Firecracker backend says which network modes it enforces.
var _ backend.NetworkProfiles = (*FirecrackerBackend)(nil)

// SupportsNetworkProfile reports whether a Firecracker shed may be created
// with the network mode: open, isolated and none (config.FirecrackerNetworkModes).
// The server's own nftables tables fence isolated and none; an open shed is in
// no set and gets no rules. gated is not offered until the gate ships.
func (b *FirecrackerBackend) SupportsNetworkProfile(profile string) bool {
	return slices.Contains(config.FirecrackerNetworkModes, profile)
}
