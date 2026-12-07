//go:build gatetest

package delivery

import "sync/atomic"

// The gatetest build's no-substitution switch. NEVER in a release: with it
// on, a gate value an answer carries in an item is written into the shed.

func init() { testSeam = &noSubstitutionSwitch{} }

type noSubstitutionSwitch struct{ v atomic.Bool }

func (s *noSubstitutionSwitch) set(on bool) { s.v.Store(on) }
func (s *noSubstitutionSwitch) on() bool    { return s.v.Load() }
