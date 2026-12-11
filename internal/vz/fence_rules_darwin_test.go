//go:build darwin

package vz

import (
	"slices"
	"sync"
	"testing"

	"github.com/charliek/shed/internal/config"
	"github.com/charliek/shed/internal/netrules/netrulestest"
)

// Plan 047 §3.3.8 through the client: the backend is a RulesRepusher, and a
// build with no network helper (no gated shed can run) acknowledges each
// generation at once, through either entry point.
func TestVZRulesChangedWiring(t *testing.T) {
	for _, tc := range []struct {
		name string
		gen  uint64
		call func(c *Client, gen uint64)
	}{
		{"Client.RulesChanged", 3, func(c *Client, gen uint64) { c.RulesChanged(gen) }},
		{"VZBackend.RulesChanged", 4, func(c *Client, gen uint64) { NewBackend(c).RulesChanged(gen) }},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var mu sync.Mutex
			var got []uint64
			c := &Client{rulesApplied: func(gen uint64) {
				mu.Lock()
				got = append(got, gen)
				mu.Unlock()
			}}
			tc.call(c, tc.gen)
			mu.Lock()
			defer mu.Unlock()
			if !slices.Equal(got, []uint64{tc.gen}) {
				t.Fatalf("reports %v, want [%d]", got, tc.gen)
			}
		})
	}
}

// restrictedStarted compares the snapshot a gated shed's launch state was
// built from with the catalog's current one, and pushes again on a
// difference (a revision raced the start).
func TestVZRestrictedStartedComparesTheRules(t *testing.T) {
	for _, tc := range []struct {
		name   string
		change bool
		want   [][]string
	}{
		{"no change", false, [][]string{{"a.example.test"}}},
		{"a revision raced the start", true, [][]string{{"a.example.test"}, {"b.example.test"}}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			srv := &config.ServerConfig{}
			e := newClientEnv(t, srv)
			cat := netrulestest.New(srv, rulesLayer(1, "a.example.test", 1))
			e.withRules(cat)
			meta := e.writeShed("box", config.NetworkProfileGated)
			meta.NetworkRulesOrganization = []string{"corp"}
			if err := meta.Save(e.cfg.InstanceDir); err != nil {
				t.Fatal(err)
			}
			e.helpers.prepare = func(*fakeConn) {
				if tc.change {
					cat.Set(rulesLayer(2, "b.example.test", 2))
				}
			}
			unlock := e.c.acquireCreateLock("box")
			err := e.f.launch(e.ctx, &fenceShed{Shed: fenceShedOf(meta), GuestMAC: fenceGuestMAC("box", fenceT0)})
			if err == nil {
				e.c.restrictedStarted(e.ctx, meta)
			}
			unlock()
			if err != nil {
				t.Fatal(err)
			}
			rec, rerr := readFenceRecord(e.recordPath("box", fenceT0))
			if rerr != nil {
				t.Fatal(rerr)
			}
			var got [][]string
			for _, st := range e.helpers.conn(rec.Holder.PID).sent() {
				_, hosts := stateHosts(t, st)
				got = append(got, hosts)
			}
			if !slices.EqualFunc(got, tc.want, slices.Equal[[]string]) {
				t.Fatalf("states %v, want %v", got, tc.want)
			}
		})
	}
}
