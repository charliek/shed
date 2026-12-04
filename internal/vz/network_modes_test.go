package vz

import (
	"errors"
	"testing"

	"github.com/charliek/shed/internal/config"
)

func TestCheckStartableNetwork(t *testing.T) {
	tests := []struct {
		name    string
		profile string
		wantErr bool
	}{
		{"empty is open", "", false},
		{"open", config.NetworkProfileOpen, false},
		{"isolated", "isolated", true},
		{"gated", "gated", true},
		{"none", "none", true},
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
