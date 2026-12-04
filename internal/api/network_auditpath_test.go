package api

import (
	"path/filepath"
	"slices"
	"testing"

	"github.com/charliek/shed/internal/config"
)

// perShedAuditBackend keeps each gated shed's lines in a file of its own
// (as a VZ helper does, plan 044 V17): the route must ask for the shed it
// reads.
type perShedAuditBackend struct {
	*gateFakeBackend
	dir   string
	asked []string
}

func (b *perShedAuditBackend) GateAuditPath(sh *config.Shed) string {
	b.mu.Lock()
	defer b.mu.Unlock()
	if sh == nil {
		b.asked = append(b.asked, "")
		return ""
	}
	b.asked = append(b.asked, sh.Name)
	return filepath.Join(b.dir, sh.Name+".jsonl")
}

func TestNetworkLogReadsTheShedsOwnFile(t *testing.T) {
	fake := newGateFakeBackend(t)
	be := &perShedAuditBackend{gateFakeBackend: fake, dir: t.TempDir()}
	s, h := usersTestServer(t, be)
	s.cfg.Network = &config.NetworkConfig{Gate: &config.GateConfig{}}
	created := fake.sheds["box"].CreatedAt
	// The fake's shared file has a line too: it must not be read.
	writeGateLog(t, fake.auditPath, 0, gateLine("box", created, "deny", "not_in_rules", "shared.example.test", 443))
	writeGateLog(t, filepath.Join(be.dir, "box.jsonl"), 0, gateLine("box", created, "deny", "not_in_rules", "own.example.test", 443))

	resp := decodeLog(t, doAs(h, aliceFP, "GET", "/api/sheds/box/network/log", ""))
	if got := hosts(resp.Lines); !slices.Equal(got, []string{"own.example.test"}) {
		t.Fatalf("lines %v, want the shed's own file's", got)
	}
	be.mu.Lock()
	asked := slices.Clone(be.asked)
	be.mu.Unlock()
	if len(asked) == 0 || asked[len(asked)-1] != "box" {
		t.Fatalf("the route asked for %q, want box", asked)
	}
}
