//go:build !(darwin && arm64)

package config

// VZFenceInBuild reports whether this build has the VZ network helper
// (`shed-server vz-net`, plan 044 P9): only darwin/arm64 builds do. Here
// the VZ backend offers open alone (S0 A2).
const VZFenceInBuild = false

func vzNetworkModes() []string {
	return []string{NetworkProfileOpen}
}
