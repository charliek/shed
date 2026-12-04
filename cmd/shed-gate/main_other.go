//go:build !linux

// Command shed-gate is shed's egress gate. It runs on Linux (Firecracker)
// hosts only.
package main

import (
	"fmt"
	"os"
)

func main() {
	fmt.Fprintln(os.Stderr, "shed-gate: runs on Linux only (the gate serves gated Firecracker sheds)")
	os.Exit(1)
}
