//go:build linux

package firecracker

import (
	"errors"
	"strings"
	"testing"

	"github.com/charliek/shed/internal/config"
)

// fakeIptables keeps INPUT as a list of rule specifications.
type fakeIptables struct {
	input []string
	calls []string
}

func (f *fakeIptables) run(name string, args ...string) error {
	f.calls = append(f.calls, name+" "+strings.Join(args, " "))
	if name != "iptables" || len(args) < 2 || args[1] != "INPUT" {
		return errors.New("unexpected command")
	}
	op := args[0]
	spec := args[2:]
	if op == "-I" {
		spec = args[3:]
	}
	key := strings.Join(spec, " ")
	idx := -1
	for i, r := range f.input {
		if r == key {
			idx = i
			break
		}
	}
	switch op {
	case "-C":
		if idx < 0 {
			return errors.New("no such rule")
		}
	case "-I":
		f.input = append([]string{key}, f.input...)
	case "-D":
		if idx < 0 {
			return errors.New("no such rule")
		}
		f.input = append(f.input[:idx], f.input[idx+1:]...)
	}
	return nil
}

func TestGateInputRulesAreScoped(t *testing.T) {
	rules := GateInputRules("fc-br0", config.GatePorts{HTTP: 3128, TLS: 3129, TCP: 3130, DNS: 3153}, "alpha")
	if len(rules) != 2 {
		t.Fatalf("rules = %v", rules)
	}
	tcp, udp := strings.Join(rules[0], " "), strings.Join(rules[1], " ")
	for _, want := range []string{"-i fc-br0", "-p tcp", "--dports 3128,3129,3130,3153", "--ctstate DNAT", "--comment shed-gate alpha", "-j ACCEPT"} {
		if !strings.Contains(tcp, want) {
			t.Errorf("tcp rule %q lacks %q", tcp, want)
		}
	}
	for _, want := range []string{"-i fc-br0", "-p udp", "--dport 3153", "--ctstate DNAT", "-j ACCEPT"} {
		if !strings.Contains(udp, want) {
			t.Errorf("udp rule %q lacks %q", udp, want)
		}
	}
}

func TestGateInputIsIdempotentAndRemovable(t *testing.T) {
	f := &fakeIptables{input: []string{"-i lo -j ACCEPT"}}
	rules := GateInputRules("fc-br0", config.GatePorts{HTTP: 1, TLS: 2, TCP: 3, DNS: 4}, "alpha")
	other := GateInputRules("fc-br0", config.GatePorts{HTTP: 5, TLS: 6, TCP: 7, DNS: 8}, "bravo")
	for i := 0; i < 2; i++ {
		if err := EnsureGateInput(f.run, rules); err != nil {
			t.Fatal(err)
		}
	}
	if err := EnsureGateInput(f.run, other); err != nil {
		t.Fatal(err)
	}
	if len(f.input) != 5 {
		t.Fatalf("INPUT = %v", f.input)
	}
	if err := RemoveGateInput(f.run, rules); err != nil {
		t.Fatal(err)
	}
	if err := RemoveGateInput(f.run, rules); err != nil {
		t.Fatalf("a second removal = %v", err)
	}
	// Another server's accepts and the host's own rules stay.
	if len(f.input) != 3 || f.input[2] != "-i lo -j ACCEPT" || !strings.Contains(f.input[0], "bravo") {
		t.Errorf("INPUT = %v", f.input)
	}
}

func TestGateUserIsCreatedAndRootRefused(t *testing.T) {
	var calls []string
	run := func(name string, args ...string) error {
		calls = append(calls, name+" "+strings.Join(args, " "))
		return nil
	}
	created, err := EnsureGateUser(run, "shed-gate-test-nonexistent-user")
	if err != nil || !created || len(calls) != 1 {
		t.Fatalf("created %v, err %v, calls %v", created, err, calls)
	}
	for _, want := range []string{"useradd --system", "--user-group", "--no-create-home", "nologin", "shed-gate-test-nonexistent-user"} {
		if !strings.Contains(calls[0], want) {
			t.Errorf("useradd call %q lacks %q", calls[0], want)
		}
	}
	calls = nil
	if _, err := EnsureGateUser(run, "root"); err == nil || !strings.Contains(err.Error(), "never runs as root") {
		t.Errorf("root = %v", err)
	}
	if len(calls) != 0 {
		t.Errorf("calls for root: %v", calls)
	}
}
