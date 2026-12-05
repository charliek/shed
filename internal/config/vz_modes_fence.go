//go:build darwin && arm64

package config

// VZFenceInBuild reports whether this build has the VZ network helper
// (`shed-server vz-net`, plan 044 P9): darwin/arm64 builds only. The VZ
// backend's restricted modes, its create and start checks and #521's start
// guard all follow it (S0 A2).
const VZFenceInBuild = true

func vzNetworkModes() []string {
	return []string{NetworkProfileOpen, NetworkProfileIsolated, NetworkProfileGated, NetworkProfileNone}
}
