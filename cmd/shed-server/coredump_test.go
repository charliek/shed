package main

import (
	"errors"
	"testing"
)

// TestServeRefusesCoreDumpsFirst: shed-server holds gated sheds' gate
// credential values in memory (plan 045 G10, P16), so serve refuses core
// dumps before anything else (before the config is even read, so before
// any answer or value can arrive), and a failure stops the start.
func TestServeRefusesCoreDumpsFirst(t *testing.T) {
	errRefuse := errors.New("refuse core dumps: test")
	calls := 0
	prev := refuseCoreDumps
	refuseCoreDumps = func() error { calls++; return errRefuse }
	t.Cleanup(func() { refuseCoreDumps = prev })
	// A config that does not exist: a serve that read it first would fail
	// on that instead.
	prevPath := configPath
	configPath = "/nonexistent/shed-server-config.yaml"
	t.Cleanup(func() { configPath = prevPath })
	err := runServe(serveCmd, nil)
	if calls != 1 {
		t.Fatalf("serve called the core-dump refusal %d times; want once", calls)
	}
	if !errors.Is(err, errRefuse) {
		t.Fatalf("serve returned %v; want the core-dump refusal's error (the start stops)", err)
	}
}
