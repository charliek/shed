//go:build gatetest

package delivery

import "testing"

// Row 4 of the parity table (plan 048, section 3.2.1): with the gatetest
// build's switch on (SetNoSubstitution), the value an answer carries in an
// item stays raw, from either source: the live suite's negative control
// finds it in the guest whoever answered. Run it with
// `go test -tags gatetest ./internal/delivery/ -run Parity`.
func TestJudgeParityNoSubstitution(t *testing.T) {
	if err := SetNoSubstitution(true); err != nil {
		t.Fatal(err)
	}
	defer func() { _ = SetNoSubstitution(false) }()
	for _, src := range paritySources() {
		ps := src()
		t.Run(ps.name, func(t *testing.T) {
			p := Params{Reason: ReasonCreate, Shed: shedFor("box"), Gated: true, Placeholders: map[string]string{"k": NewPlaceholder()}}
			a := accepted(t, ps.ask(t, p, false, parityAnswer(t)))
			if len(a.Items) != 1 || a.Items[0].Value != "x "+parityValue {
				t.Errorf("the item holds %q, want the value raw", a.Items[0].Value)
			}
		})
	}
}
