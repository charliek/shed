//go:build !gatetest

package main

import (
	"errors"
	"testing"

	"github.com/charliek/shed/internal/delivery"
)

// Plan 045 P-F: a build without the gatetest tag has no switch to turn on
// (its config refuses the key before this is reached).
func TestDeliveryTestSwitchAbsentWithoutTheTag(t *testing.T) {
	if err := applyDeliveryTestSwitch(true, t.Logf); !errors.Is(err, delivery.ErrNoGateTest) {
		t.Fatalf("err = %v, want ErrNoGateTest", err)
	}
}
