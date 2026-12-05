//go:build darwin

package vz

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/charliek/shed/internal/config"
)

// TestCreateRefusesNonOpenProfile: VZ's CreateShed refuses a mode the
// build does not enforce with the sentinel the API maps to 422, before it
// touches any state: a name that is no mode always, and the restricted modes
// on a build without the VZ network helper (plan 044 V1; before plan 044
// this refused isolated on every build).
func TestCreateRefusesNonOpenProfile(t *testing.T) {
	for _, tt := range []struct {
		name, mode string
		// helperless: refused only on a build without the helper.
		helperless bool
	}{
		{"unknown mode", "something-newer", false},
		{"isolated without the helper", config.NetworkProfileIsolated, true},
	} {
		t.Run(tt.name, func(t *testing.T) {
			if tt.helperless && config.VZFenceInBuild {
				t.Skip("this build has the VZ network helper")
			}
			c := &Client{}
			_, err := c.CreateShed(context.Background(), config.CreateShedRequest{Name: "iso", Network: tt.mode})
			if !errors.Is(err, config.ErrNetworkProfileUnsupportedSentinel) {
				t.Fatalf("err = %v, want ErrNetworkProfileUnsupportedSentinel", err)
			}
		})
	}
}

// A restricted create whose sockets do not fit macOS's limit is refused
// before any state, naming socket_dir (plan 044 V12); one on a client with
// no helper is 503.
func TestCreateRestrictedChecksBeforeState(t *testing.T) {
	if !config.VZFenceInBuild {
		t.Skip("the restricted modes need the VZ network helper (darwin/arm64)")
	}
	long := "/" + strings.Repeat("s", 90)
	inst := t.TempDir()
	c := &Client{cfg: &config.VZConfig{SocketDir: long, InstanceDir: inst}}
	_, err := c.CreateShed(context.Background(), config.CreateShedRequest{Name: "iso", Network: config.NetworkProfileIsolated})
	if !errors.Is(err, config.ErrInvalidShedRequestSentinel) || !strings.Contains(err.Error(), long) {
		t.Fatalf("long socket_dir: err = %v, want a refusal naming it", err)
	}
	c.cfg.SocketDir = shortSocketDir(t)
	_, err = c.CreateShed(context.Background(), config.CreateShedRequest{Name: "iso", Network: config.NetworkProfileGated})
	if !errors.Is(err, config.ErrNetworkEnforcementUnavailableSentinel) {
		t.Fatalf("no helper: err = %v, want 503", err)
	}
	if entries, _ := os.ReadDir(inst); len(entries) != 0 {
		t.Fatalf("state made: %v", entries)
	}
}

// TestMetadataLegacyNetworkProfileIsOpen: metadata written before network
// profiles existed reports "open".
func TestMetadataLegacyNetworkProfileIsOpen(t *testing.T) {
	dir := t.TempDir()
	if err := os.MkdirAll(filepath.Join(dir, "old"), 0o755); err != nil {
		t.Fatal(err)
	}
	legacy := `{"version": 3, "name": "old", "status": "stopped", "backend": "vz"}`
	if err := os.WriteFile(MetadataPath(dir, "old"), []byte(legacy), 0o600); err != nil {
		t.Fatal(err)
	}
	meta, err := LoadMetadata(dir, "old")
	if err != nil {
		t.Fatal(err)
	}
	if got := metadataToShed(meta, "").NetworkProfile; got != config.NetworkProfileOpen {
		t.Errorf("network_profile = %q, want open", got)
	}
}
