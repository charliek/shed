//go:build gatetest

package config

import (
	"testing"
)

// In a gatetest build network.gate.test loads, and a bad value is refused.
func TestGateTestKeysLoadWithTheTag(t *testing.T) {
	cfg, err := loadBody(t, LoadServerConfigFromPath, "network:\n  gate:\n    test:\n      hosts:\n        upstream.example.test: 127.0.0.1\n")
	if err != nil {
		t.Fatal(err)
	}
	if s := cfg.GateTest(); s == nil || s.Hosts["upstream.example.test"] != "127.0.0.1" {
		t.Fatalf("settings %+v", s)
	}
	if _, err := loadBody(t, LoadServerConfigFromPath, "network:\n  gate:\n    test:\n      hosts:\n        upstream.example.test: nope\n"); err == nil {
		t.Fatal("accepted a bad address")
	}
	if _, err := loadBody(t, LoadServerConfigFromPath, "network:\n  gate:\n    test:\n      other: 1\n"); err == nil {
		t.Fatal("accepted an unknown key under test")
	}
}
