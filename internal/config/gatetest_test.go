//go:build !gatetest

package config

import (
	"strings"
	"testing"

	"github.com/charliek/shed/internal/gate/gatetest"
)

// Plan 045 G16, A8: a build without the gatetest tag (every release) does
// not know network.gate.test: the key is refused as unknown by both
// loaders, and no config carries test settings.
func TestGateTestKeysRefusedWithoutTheTag(t *testing.T) {
	if gatetest.Built() {
		t.Fatal("the gate test seam is built into a build without the gatetest tag")
	}
	body := "network:\n  gate:\n    test:\n      hosts:\n        upstream.example.test: 127.0.0.1\n"
	for _, l := range []struct {
		name string
		load func(string) (*ServerConfig, error)
	}{{"serve", LoadServerConfigFromPath}, {"cli", LoadServerConfigForCLI}} {
		t.Run(l.name, func(t *testing.T) {
			cfg, err := loadBody(t, l.load, body)
			if err == nil {
				t.Fatalf("loaded network.gate.test without the tag: %+v", cfg.GateTest())
			}
			if !strings.Contains(err.Error(), "test") {
				t.Fatalf("error %q does not name the key", err)
			}
		})
	}
	cfg, err := loadBody(t, LoadServerConfigFromPath, "network:\n  gate:\n    audit: true\n")
	if err != nil {
		t.Fatal(err)
	}
	if cfg.GateTest() != nil || cfg.GateTestNoSubstitution() {
		t.Fatal("a config without the block carries test settings")
	}
}

// Plan 045 P-F: network.gate.test.no_substitution is refused, as the whole
// block is, by both loaders of a build without the tag.
func TestGateTestNoSubstitutionRefusedWithoutTheTag(t *testing.T) {
	body := "network:\n  gate:\n    test:\n      no_substitution: true\n"
	for _, l := range []struct {
		name string
		load func(string) (*ServerConfig, error)
	}{{"serve", LoadServerConfigFromPath}, {"cli", LoadServerConfigForCLI}} {
		t.Run(l.name, func(t *testing.T) {
			cfg, err := loadBody(t, l.load, body)
			if err == nil {
				t.Fatalf("loaded network.gate.test.no_substitution without the tag (%v)", cfg.GateTestNoSubstitution())
			}
			if !strings.Contains(err.Error(), "test") {
				t.Fatalf("error %q does not name the key", err)
			}
		})
	}
}
