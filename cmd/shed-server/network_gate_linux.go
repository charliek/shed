//go:build linux

package main

import (
	"fmt"
	"io"

	"github.com/charliek/shed/internal/config"
	"github.com/charliek/shed/internal/firecracker"
	"github.com/charliek/shed/internal/gate/supervisor"
)

// teardownGateHost stops this server's gate and removes its input accept
// (network teardown). A variable so tests replace it.
var teardownGateHost = func(w io.Writer, cfg *config.ServerConfig) error {
	paths := firecracker.GatePathsFor(cfg)
	stopped, err := supervisor.StopServersGate(cfg.Name, paths.Socket, cfg.GateUser(), paths.Record)
	for _, pid := range stopped {
		fmt.Fprintf(w, "Stopped this server's gate (pid %d).\n", pid)
	}
	if err != nil {
		return fmt.Errorf("stop the gate: %w", err)
	}
	bridge := config.DefaultFirecrackerConfig().BridgeName
	if cfg.Firecracker != nil && cfg.Firecracker.BridgeName != "" {
		bridge = cfg.Firecracker.BridgeName
	}
	if err := firecracker.RemoveGateInput(firecracker.ExecCommander, firecracker.GateInputRules(bridge, cfg.GatePorts(), cfg.Name)); err != nil {
		return fmt.Errorf("remove the gate's input accept: %w", err)
	}
	fmt.Fprintf(w, "Removed the gate's input accept on %s (if present).\n", bridge)
	return nil
}
