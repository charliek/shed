//go:build gatetest

package main

import (
	"fmt"
	"strings"
	"testing"

	"github.com/charliek/shed/internal/delivery"
)

// Plan 045 P-F: in a gatetest build the switch turns on, with one warning
// line at start-up.
func TestDeliveryTestSwitchWithTheTag(t *testing.T) {
	var lines []string
	if err := applyDeliveryTestSwitch(true, func(f string, a ...any) { lines = append(lines, fmt.Sprintf(f, a...)) }); err != nil {
		t.Fatal(err)
	}
	defer func() { _ = delivery.SetNoSubstitution(false) }()
	if len(lines) != 1 || !strings.HasPrefix(lines[0], "WARNING: network.gate.test.no_substitution") {
		t.Fatalf("lines %q", lines)
	}
}
