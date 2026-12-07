package delivery

import "errors"

// The no-substitution switch (plan 045 M12): a gatetest build's server
// config key network.gate.test.no_substitution makes Claim.Judge skip the
// substitution and the leftover check, so a gate value reaches the guest
// and the live suite's negative control can find it. Only a binary built
// with the gatetest tag carries it (gatetest_on.go); in every other build,
// every release included, testSeam is nil: GateTestBuilt is false,
// SetNoSubstitution refuses and nothing ever skips the substitution.

// testSeamImpl is the gatetest build's switch.
type testSeamImpl interface {
	set(on bool)
	on() bool
}

// testSeam is nil in every build without the gatetest tag.
var testSeam testSeamImpl

// GateTestBuilt reports whether this binary carries the delivery's test
// switch (built with the gatetest tag, which no release sets).
func GateTestBuilt() bool { return testSeam != nil }

// ErrNoGateTest is SetNoSubstitution in a build without the gatetest tag.
var ErrNoGateTest = errors.New("this build has no delivery test switch (the gatetest tag)")

// SetNoSubstitution turns the no-substitution switch on or off: the server
// reads network.gate.test.no_substitution once at its start. ErrNoGateTest
// in a build without the gatetest tag, which changes nothing.
func SetNoSubstitution(on bool) error {
	if testSeam == nil {
		return ErrNoGateTest
	}
	testSeam.set(on)
	return nil
}

// noSubstitution reports whether the switch is on: never without the tag.
func noSubstitution() bool { return testSeam != nil && testSeam.on() }
