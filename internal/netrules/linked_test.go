package netrules

import (
	"testing"

	"github.com/charliek/shed/internal/config"
	"github.com/charliek/shed/internal/gate/policy"
)

// TestLinkedSnapshot: a linked snapshot carries the layer's flags and
// generation, and its published member, digest, revision and users only
// while the layer is trusted: a layer not trusted gives no organization
// set, no people and no user.
func TestLinkedSnapshot(t *testing.T) {
	m := &Member{
		Version: 1, Revision: 7, Digest: [32]byte{1},
		RuleSets: map[string]RuleSet{"team": {Allow: []policy.Entry{{Host: "git.example.test"}}}},
		People:   People{Modes: []string{"gated"}, DefaultMode: "gated"},
	}
	has := func(name string) bool { return name == "ada" }
	cfg := &config.ServerConfig{}

	s := Linked(cfg, Layer{Published: m, HasUser: has, Gen: 3, Received: true, Trusted: true, Refused: "rules_refused:entry"})
	if s.Revision != 7 || s.Digest != m.Digest || s.Gen != 3 || !s.Received || s.Marker || !s.Trusted || s.Refused != "rules_refused:entry" {
		t.Fatalf("trusted: %+v", s)
	}
	if _, origin, ok := s.Lookup("team"); !ok || origin != OriginOrganization {
		t.Errorf("trusted: team is %s %v", origin, ok)
	}
	if p := s.People(); p == nil || p.DefaultMode != "gated" {
		t.Errorf("trusted: people %+v", p)
	}
	if !s.HasUser("ada") || s.HasUser("bob") {
		t.Error("trusted: HasUser does not answer from the layer's list")
	}

	s = Linked(cfg, Layer{Published: m, HasUser: has, Gen: 4, Received: true, Marker: true})
	if s.Revision != 0 || s.Digest != ([32]byte{}) || s.Gen != 4 || !s.Received || !s.Marker || s.Trusted {
		t.Fatalf("not trusted: %+v", s)
	}
	if _, _, ok := s.Lookup("team"); ok {
		t.Error("not trusted: the published set is looked up")
	}
	if s.People() != nil || s.HasUser("ada") {
		t.Error("not trusted: people or a user from the layer")
	}
}
