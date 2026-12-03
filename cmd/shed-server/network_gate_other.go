//go:build !linux

package main

import (
	"io"

	"github.com/charliek/shed/internal/config"
)

// teardownGateHost does nothing off Linux: the gate runs on Firecracker
// hosts only.
var teardownGateHost = func(io.Writer, *config.ServerConfig) error { return nil }
