//go:build !gatetest

package delivery_test

import (
	"errors"
	"strings"
	"testing"

	"github.com/charliek/shed/internal/delivery"
)

// Plan 045 P-F, A8: a build without the gatetest tag (every release) has no
// no-substitution switch: it says so, refuses to turn it on, and the judge
// substitutes and refuses leftovers whatever was asked.
func TestNoSubstitutionSwitchAbsentWithoutTheTag(t *testing.T) {
	if delivery.GateTestBuilt() {
		t.Fatal("the delivery test switch is built into a build without the gatetest tag")
	}
	if err := delivery.SetNoSubstitution(true); !errors.Is(err, delivery.ErrNoGateTest) {
		t.Fatalf("SetNoSubstitution = %v, want ErrNoGateTest", err)
	}
	const v = "fixture-value-0123456789"
	a, r := delivery.JudgeFor(gateBody(t, []map[string]any{envItem("e", "E", v)}, nil, []map[string]any{gateCred("k", v)}), v3Request(), delivery.JudgeForOptions(nil, true, false))
	if r != nil || strings.Contains(a.Items[0].Value, v) {
		t.Fatalf("the value was not replaced: %v", r)
	}
	if _, r := delivery.JudgeFor(gateBody(t, []map[string]any{envItem("e", "E", strings.ToUpper("x"+hexOf(v)))}, nil, []map[string]any{gateCred("k", v)}), v3Request(), delivery.JudgeForOptions(nil, true, false)); r == nil || r.Rule != delivery.RuleGateValueInItem {
		t.Fatalf("a leftover was not refused: %v", r)
	}
}
