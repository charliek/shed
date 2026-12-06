package control

import (
	"encoding/json"
	"errors"
	"fmt"
	"net/netip"
	"slices"
	"strings"
	"testing"

	"github.com/charliek/shed/internal/config"
	"github.com/charliek/shed/internal/gate"
	"github.com/charliek/shed/internal/gate/policy"
)

func buildCfg() *config.ServerConfig {
	return &config.ServerConfig{Network: &config.NetworkConfig{RuleSets: map[string]config.RuleSetConfig{
		"staging": {Allow: []config.RuleEntryConfig{
			{Host: "db.staging.example.test", Ports: []int{5432}},
			{Host: "*.cdn.example.test"},
		}},
	}}}
}

func gatedShed(name string, rules ...string) *config.Shed {
	return &config.Shed{Name: name, CreatedAt: t0, NetworkProfile: config.NetworkProfileGated, NetworkRules: rules}
}

func TestBuildSetState(t *testing.T) {
	cfg := buildCfg()
	b, err := BuildSetState(cfg, 2, 7, []StateShed{
		{Addr: mustAddr("172.30.0.5"), Shed: gatedShed("alpha", "staging", "gone")},
		{Addr: mustAddr("172.30.0.6"), Shed: gatedShed("bravo", "staging", "gone")},
		{Addr: mustAddr("172.30.0.7"), Shed: &config.Shed{Name: "open", CreatedAt: t0}},
	})
	if err != nil {
		t.Fatal(err)
	}
	if len(b.Params.Sheds) != 2 || b.Params.Generation != 7 {
		t.Fatalf("params %+v", b.Params)
	}
	// What it sends is EncodeSetState's encoding of the same state.
	want, err := EncodeSetState(2, b.Params)
	if err != nil || string(want) != string(b.Message) {
		t.Fatalf("message %s, want %s (%v)", b.Message, want, err)
	}
	a, c := b.Params.Sheds[mustAddr("172.30.0.5")], b.Params.Sheds[mustAddr("172.30.0.6")]
	if a.Identity.Name != "alpha" || !a.Identity.CreatedAt.Equal(t0) {
		t.Errorf("identity %+v", a.Identity)
	}
	if _, err := policy.Parse(a.Policy); err != nil {
		t.Errorf("the gate refuses the policy: %v", err)
	}
	// Sheds with the same names share one encoded policy.
	if &a.Policy[0] != &c.Policy[0] {
		t.Error("two sheds with the same names have two copies of the policy")
	}
	if !slices.Equal(b.Missing[mustAddr("172.30.0.5")], []string{"gone"}) {
		t.Errorf("missing %v", b.Missing)
	}
	if !errors.Is(b.Unresolved[mustAddr("172.30.0.7")], config.ErrNotGated) {
		t.Errorf("unresolved %v", b.Unresolved)
	}
	if _, in := b.Params.Sheds[mustAddr("172.30.0.7")]; in {
		t.Error("an unresolved shed is in the state")
	}

	// No sheds: an explicit clear.
	b, err = BuildSetState(cfg, 3, 8, nil)
	if err != nil || b.Params.Sheds == nil || len(b.Params.Sheds) != 0 {
		t.Fatalf("empty state %+v %v", b, err)
	}
	golden(t, "set_state_empty_request", b.Message)

	if _, err := BuildSetState(cfg, 4, 9, []StateShed{
		{Addr: mustAddr("172.30.0.5"), Shed: gatedShed("alpha", "staging")},
		{Addr: mustAddr("172.30.0.5"), Shed: gatedShed("bravo", "staging")},
	}); err == nil {
		t.Error("two sheds at one address accepted")
	}
}

// Over the limit, assembly stops at the shed that passes it: nothing after
// it is resolved or encoded.
func TestBuildSetStateStopsEarly(t *testing.T) {
	var resolved []string
	bigPolicy := func(name string) policy.Policy {
		p := policy.Policy{Version: 1, Mode: "gated", Sets: []string{name}}
		for i := 0; i < 100; i++ {
			p.Allow = append(p.Allow, policy.Entry{Host: fmt.Sprintf("h%d.%s.example.test", i, name), Ports: []int{8443, 9443}})
		}
		return p
	}
	resolve := func(sh *config.Shed) (policy.Policy, []string, error) {
		resolved = append(resolved, sh.Name)
		return bigPolicy(sh.Name), nil, nil
	}
	var sheds []StateShed
	for i := 0; i < 10; i++ {
		name := fmt.Sprintf("s%d", i)
		sheds = append(sheds, StateShed{Addr: netip.AddrFrom4([4]byte{172, 30, 0, byte(10 + i)}), Shed: gatedShed(name, name)})
	}
	// Room for three sheds as encoded and a fourth as bounded, less a byte:
	// the fourth is the one that passes the limit.
	p0 := bigPolicy("s0")
	one, _ := json.Marshal(p0)
	ident, _ := json.Marshal(gate.ShedIdentity{Name: "s0", CreatedAt: t0})
	perShed := shedOverhead + len("172.30.0.10") + len(ident)
	limit := setStateOverhead + 3*(perShed+len(one)) + perShed + policyBound(&p0) - 1
	_, err := buildSetState(resolve, 1, 1, sheds, limit)
	var tooLarge *StateTooLargeError
	if !errors.As(err, &tooLarge) || !errors.Is(err, ErrTooLarge) {
		t.Fatalf("err %v", err)
	}
	if tooLarge.Assembled != 3 || tooLarge.Sheds != 10 || tooLarge.Limit != limit || tooLarge.Bytes <= limit {
		t.Errorf("%+v", tooLarge)
	}
	if !slices.Equal(resolved, []string{"s0", "s1", "s2", "s3"}) {
		t.Errorf("resolved %v: assembly went past the shed that passed the limit", resolved)
	}

	// With room, the same sheds assemble.
	resolved = nil
	b, err := buildSetState(resolve, 1, 1, sheds, MaxMessageBytes)
	if err != nil || len(b.Params.Sheds) != 10 || len(resolved) != 10 {
		t.Fatalf("%v %d", err, len(resolved))
	}
}

// The bound used before encoding is never below the encoded size.
func TestPolicyBound(t *testing.T) {
	ports := make([]int, 0, 4000)
	for p := 60000; p < 64000; p++ {
		ports = append(ports, p)
	}
	cases := []policy.Policy{
		{Version: 1, Mode: "gated", Allow: []policy.Entry{}},
		{Version: 1, Mode: "gated", Audit: true, Sets: []string{"a", "bb"}, Allow: []policy.Entry{{Host: "*.example.test"}}},
		{Version: 1, Mode: "gated", Sets: []string{"big"}, Allow: []policy.Entry{
			{Host: "a.example.test", Ports: ports}, {Host: "b.example.test", Ports: []int{1, 22, 65535}},
		}},
		// Paths and methods (plan 045 C1b): '&' is the one character JSON
		// escapes in a pattern.
		{Version: 1, Mode: "gated", Allow: []policy.Entry{
			{Host: "a.example.test", Ports: []int{443}, Paths: []string{"/&&&&/*", "/" + strings.Repeat("&", 200), "/x"}, Methods: []string{"GET", "PATCH", "&&&&&&&&"}},
			{Host: "b.example.test", Methods: []string{"POST"}},
			{Host: "c.example.test", Paths: []string{"/"}},
		}},
	}
	for i := range cases {
		data, err := json.Marshal(cases[i])
		if err != nil {
			t.Fatal(err)
		}
		if b := policyBound(&cases[i]); b < len(data) {
			t.Errorf("case %d: bound %d below %d", i, b, len(data))
		}
	}
}
