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
	"github.com/charliek/shed/internal/netrules"
)

// buildSnap is a standalone server's catalog snapshot with one operator
// set.
func buildSnap() *netrules.Snapshot {
	return netrules.Static(&config.ServerConfig{Network: &config.NetworkConfig{RuleSets: map[string]config.RuleSetConfig{
		"staging": {Allow: []config.RuleEntryConfig{
			{Host: "db.staging.example.test", Ports: []int{5432}},
			{Host: "*.cdn.example.test"},
		}},
	}}}).Snapshot()
}

func gatedShed(name string, rules ...string) *config.Shed {
	return &config.Shed{Name: name, CreatedAt: t0, NetworkProfile: config.NetworkProfileGated, NetworkRules: rules}
}

func TestBuildSetState(t *testing.T) {
	snap := buildSnap()
	b, err := BuildSetState(snap, 2, 7, []StateShed{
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
	b, err = BuildSetState(snap, 3, 8, nil)
	if err != nil || b.Params.Sheds == nil || len(b.Params.Sheds) != 0 {
		t.Fatalf("empty state %+v %v", b, err)
	}
	golden(t, "set_state_empty_request", b.Message)

	if _, err := BuildSetState(snap, 4, 9, []StateShed{
		{Addr: mustAddr("172.30.0.5"), Shed: gatedShed("alpha", "staging")},
		{Addr: mustAddr("172.30.0.5"), Shed: gatedShed("bravo", "staging")},
	}); err == nil {
		t.Error("two sheds at one address accepted")
	}
}

// Sheds share a resolution only when they name the same sets from the same
// origins (plan 047 §3.3.7). A shed that recorded github as the operator's
// own set, which the operator has since removed, gets nothing from it,
// whichever shed is resolved first; a shed that took the built-in github
// keeps it.
func TestBuildSetStateKeyHasOrigins(t *testing.T) {
	snap := buildSnap() // the operator has no github set: only the built-in one
	builtIn := gatedShed("built-in", "github")
	recorded := gatedShed("recorded", "github")
	recorded.NetworkRulesServer = []string{"github"}
	if resolutionKey(builtIn, false) == resolutionKey(recorded, false) {
		t.Fatal("one key for a name from two origins")
	}
	addrs := [2]netip.Addr{mustAddr("172.30.0.5"), mustAddr("172.30.0.6")}
	for _, tt := range []struct {
		name  string
		order [2]*config.Shed
	}{
		{"built-in resolved first", [2]*config.Shed{builtIn, recorded}},
		{"recorded resolved first", [2]*config.Shed{recorded, builtIn}},
	} {
		t.Run(tt.name, func(t *testing.T) {
			b, err := BuildSetState(snap, 1, 1, []StateShed{{Addr: addrs[0], Shed: tt.order[0]}, {Addr: addrs[1], Shed: tt.order[1]}})
			if err != nil {
				t.Fatal(err)
			}
			for i, sh := range tt.order {
				pol, err := policy.Parse(b.Params.Sheds[addrs[i]].Policy)
				if err != nil {
					t.Fatalf("%s: %v", sh.Name, err)
				}
				if sh == recorded {
					if len(pol.Allow) != 0 || !slices.Equal(b.Missing[addrs[i]], []string{"github"}) {
						t.Errorf("%s: the removed operator set gave %v (missing %v)", sh.Name, pol.Allow, b.Missing[addrs[i]])
					}
					continue
				}
				if len(pol.Allow) == 0 || len(b.Missing[addrs[i]]) != 0 {
					t.Errorf("%s: the built-in set gave nothing (missing %v)", sh.Name, b.Missing[addrs[i]])
				}
			}
		})
	}
}

// A name stored as the organization's (network_rules_organization) never
// shares a resolution with the same name stored as the operator's or a
// built-in one, nor with a shed that names nothing (plan 047 §3.3.4): with
// no published layer it gives nothing and is missing, whichever shed is
// resolved first; the sheds that stored the operator's staging keep it, and
// the shed with no names misses nothing.
func TestBuildSetStateKeyHasTheOrganization(t *testing.T) {
	snap := buildSnap() // the operator's staging; no published layer
	operator := gatedShed("operator", "staging")
	operator.NetworkRulesServer = []string{"staging"}
	unrecorded := gatedShed("unrecorded", "staging")
	nothing := gatedShed("nothing")
	org := gatedShed("org")
	org.NetworkRulesOrganization = []string{"staging"}
	for _, other := range []*config.Shed{operator, unrecorded, nothing} {
		if resolutionKey(org, false) == resolutionKey(other, false) {
			t.Fatalf("one key for the organization's staging and %s's names", other.Name)
		}
	}
	addrs := [4]netip.Addr{mustAddr("172.30.0.5"), mustAddr("172.30.0.6"), mustAddr("172.30.0.7"), mustAddr("172.30.0.8")}
	for _, tt := range []struct {
		name  string
		order [4]*config.Shed
	}{
		{"organization resolved first", [4]*config.Shed{org, nothing, operator, unrecorded}},
		{"organization resolved last", [4]*config.Shed{nothing, operator, unrecorded, org}},
	} {
		t.Run(tt.name, func(t *testing.T) {
			var sheds []StateShed
			for i, sh := range tt.order {
				sheds = append(sheds, StateShed{Addr: addrs[i], Shed: sh})
			}
			b, err := BuildSetState(snap, 1, 1, sheds)
			if err != nil {
				t.Fatal(err)
			}
			for i, sh := range tt.order {
				pol, err := policy.Parse(b.Params.Sheds[addrs[i]].Policy)
				if err != nil {
					t.Fatalf("%s: %v", sh.Name, err)
				}
				switch sh {
				case org:
					if len(pol.Allow) != 0 || !slices.Equal(b.Missing[addrs[i]], []string{"staging"}) {
						t.Errorf("the organization's name gave %v (missing %v)", pol.Allow, b.Missing[addrs[i]])
					}
				case nothing:
					if len(pol.Allow) != 0 || len(b.Missing[addrs[i]]) != 0 {
						t.Errorf("a shed with no names gave %v (missing %v)", pol.Allow, b.Missing[addrs[i]])
					}
				default:
					if len(pol.Allow) != 2 || len(b.Missing[addrs[i]]) != 0 {
						t.Errorf("%s: the operator's staging gave %v (missing %v)", sh.Name, pol.Allow, b.Missing[addrs[i]])
					}
				}
			}
		})
	}
}

// A stored name is never read as part of another list of names: a
// malformed "github,staging" gives nothing, whichever of it and a shed that
// names github and staging is resolved first, and the other keeps its sets.
func TestBuildSetStateKeyIsWhole(t *testing.T) {
	two := gatedShed("two", "github", "staging")
	one := gatedShed("one", "github,staging")
	addrs := [2]netip.Addr{mustAddr("172.30.0.5"), mustAddr("172.30.0.6")}
	for _, tt := range []struct {
		name  string
		order [2]*config.Shed
	}{
		{"two names resolved first", [2]*config.Shed{two, one}},
		{"malformed name resolved first", [2]*config.Shed{one, two}},
	} {
		t.Run(tt.name, func(t *testing.T) {
			b, err := BuildSetState(buildSnap(), 1, 1, []StateShed{{Addr: addrs[0], Shed: tt.order[0]}, {Addr: addrs[1], Shed: tt.order[1]}})
			if err != nil {
				t.Fatal(err)
			}
			for i, sh := range tt.order {
				pol, err := policy.Parse(b.Params.Sheds[addrs[i]].Policy)
				if err != nil {
					t.Fatalf("%s: %v", sh.Name, err)
				}
				if sh == one {
					if len(pol.Allow) != 0 || !slices.Equal(b.Missing[addrs[i]], []string{"github,staging"}) {
						t.Errorf("a malformed name was given %v (missing %v)", pol.Allow, b.Missing[addrs[i]])
					}
					continue
				}
				if len(pol.Allow) == 0 || len(b.Missing[addrs[i]]) != 0 {
					t.Errorf("%s: its sets gave nothing (missing %v)", sh.Name, b.Missing[addrs[i]])
				}
			}
		})
	}
}

// Over the limit, assembly stops at the shed that passes it: nothing after
// it is resolved or encoded.
func TestBuildSetStateStopsEarly(t *testing.T) {
	var resolved []string
	bigPolicy := func(name string) policy.Policy {
		p := policy.Policy{Version: policy.Version, Mode: "gated", Sets: []string{name}}
		for i := 0; i < 100; i++ {
			p.Allow = append(p.Allow, policy.Entry{Host: fmt.Sprintf("h%d.%s.example.test", i, name), Ports: []int{8443, 9443}, Sets: []int{0}})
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
	_, err := buildSetState(resolve, nil, 1, 1, sheds, limit)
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
	b, err := buildSetState(resolve, nil, 1, 1, sheds, MaxMessageBytes)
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
	var sets []string
	var every []int
	for i := 0; i < policy.MaxSets; i++ {
		sets, every = append(sets, fmt.Sprintf("s%d", i)), append(every, i)
	}
	var shortEntries []policy.Entry
	for i := 0; i < 50; i++ {
		shortEntries = append(shortEntries, policy.Entry{Host: fmt.Sprintf("h%d.t", i), Sets: every})
	}
	cases := []policy.Policy{
		{Version: policy.Version, Mode: "gated", Allow: []policy.Entry{}},
		{Version: policy.Version, Mode: "gated", Audit: true, Sets: []string{"a", "bb"}, Allow: []policy.Entry{{Host: "*.example.test", Sets: []int{0, 1}}}},
		{Version: policy.Version, Mode: "gated", Sets: []string{"big"}, Allow: []policy.Entry{
			{Host: "a.example.test", Ports: ports, Sets: []int{0}}, {Host: "b.example.test", Ports: []int{1, 22, 65535}, Sets: []int{0}},
		}},
		// Paths and methods (plan 045 C1b): '&' is the one character JSON
		// escapes in a pattern.
		{Version: policy.Version, Mode: "gated", Sets: []string{"a"}, Allow: []policy.Entry{
			{Host: "a.example.test", Ports: []int{443}, Paths: []string{"/&&&&/*", "/" + strings.Repeat("&", 200), "/x"}, Methods: []string{"GET", "PATCH", "&&&&&&&&"}, Sets: []int{0}},
			{Host: "b.example.test", Methods: []string{"POST"}, Sets: []int{0}},
			{Host: "c.example.test", Paths: []string{"/"}, Sets: []int{0}},
		}},
		// Every entry in every set (plan 048a F8): the sets member is the
		// largest part of a short entry.
		{Version: policy.Version, Mode: "gated", Sets: sets, Allow: shortEntries},
	}
	for i := range cases {
		t.Run(fmt.Sprintf("case %d", i), func(t *testing.T) {
			if err := cases[i].Validate(); err != nil {
				t.Fatal(err)
			}
			data, err := json.Marshal(cases[i])
			if err != nil {
				t.Fatal(err)
			}
			if b := policyBound(&cases[i]); b < len(data) {
				t.Errorf("bound %d below %d", b, len(data))
			}
		})
	}
}

// Two sheds with the same names share a resolution only when the
// operator's audit is the same for both (plan 047 §3.3.7, P-i): on a server
// that has received published rules, a person's shed has none while a
// local admin's keeps it, whichever is resolved first.
func TestBuildSetStateKeyHasTheAuditBit(t *testing.T) {
	cfg := &config.ServerConfig{
		Network: &config.NetworkConfig{
			Gate: &config.GateConfig{Audit: true},
			RuleSets: map[string]config.RuleSetConfig{
				"staging": {Allow: []config.RuleEntryConfig{{Host: "db.staging.example.test", Ports: []int{5432}}}},
			},
		},
		Auth: &config.AuthConfig{Users: map[string]config.UserConfig{"root": {Admin: true}}, Directory: &config.DirectoryConfig{}},
	}
	snap := netrules.Linked(cfg, netrules.Layer{
		Published: &netrules.Member{Version: 1, Revision: 1, RuleSets: map[string]netrules.RuleSet{}},
		Received:  true, Trusted: true, HasUser: func(string) bool { return true },
	})
	person := gatedShed("person", "staging")
	person.User, person.UserOrigin = "alice", "directory"
	local := gatedShed("local", "staging")
	local.User, local.UserOrigin = "root", "local"
	if resolutionKey(person, true) == resolutionKey(local, false) {
		t.Fatal("one key for the same names with and without the operator's audit")
	}
	addrs := [2]netip.Addr{mustAddr("172.30.0.5"), mustAddr("172.30.0.6")}
	for _, tc := range []struct {
		name  string
		order [2]*config.Shed
	}{
		{"person first", [2]*config.Shed{person, local}},
		{"local first", [2]*config.Shed{local, person}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			b, err := BuildSetState(snap, 1, 1, []StateShed{{Addr: addrs[0], Shed: tc.order[0]}, {Addr: addrs[1], Shed: tc.order[1]}})
			if err != nil {
				t.Fatal(err)
			}
			for i, sh := range tc.order {
				pol, err := policy.Parse(b.Params.Sheds[addrs[i]].Policy)
				if err != nil {
					t.Fatalf("%s: %v", sh.Name, err)
				}
				if want := sh == local; pol.Audit != want {
					t.Errorf("%s: audit %v, want %v", sh.Name, pol.Audit, want)
				}
			}
		})
	}
}
