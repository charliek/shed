package vz

import (
	"errors"
	"testing"

	"github.com/charliek/shed/internal/config"
)

// The guard follows the build's modes (plan 044 A2): the restricted modes
// start only where the VZ network helper is built; an unknown mode never
// starts (A1).
func TestCheckStartableNetwork(t *testing.T) {
	restrictedRefused := !config.VZFenceInBuild
	tests := []struct {
		name    string
		profile string
		wantErr bool
	}{
		{"empty is open", "", false},
		{"open", config.NetworkProfileOpen, false},
		{"isolated", "isolated", restrictedRefused},
		{"gated", "gated", restrictedRefused},
		{"none", "none", restrictedRefused},
		{"unknown", "something-newer", true},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			err := checkStartableNetwork("s1", tt.profile)
			if (err != nil) != tt.wantErr {
				t.Fatalf("checkStartableNetwork(%q) = %v, want error %v", tt.profile, err, tt.wantErr)
			}
			if err != nil && !errors.Is(err, config.ErrNetworkEnforcementUnavailableSentinel) {
				t.Fatalf("error %v does not wrap ErrNetworkEnforcementUnavailableSentinel", err)
			}
		})
	}
}
