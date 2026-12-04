package firecracker

import (
	"slices"

	"github.com/charliek/shed/internal/backend"
	"github.com/charliek/shed/internal/config"
)

// The Firecracker backend says which network modes it enforces.
var _ backend.NetworkProfiles = (*FirecrackerBackend)(nil)

// SupportsNetworkProfile reports whether a Firecracker shed may be created
// with the network mode: all four (config.FirecrackerNetworkModes). The
// server's own nftables tables fence isolated, gated and none (a gated
// shed's TCP and DNS redirected to the gate); an open shed is in no set and
// gets no rules.
func (b *FirecrackerBackend) SupportsNetworkProfile(profile string) bool {
	return slices.Contains(config.FirecrackerNetworkModes, profile)
}
