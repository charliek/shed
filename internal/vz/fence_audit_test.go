package vz

import (
	"testing"

	"github.com/charliek/shed/internal/config"
	"github.com/charliek/shed/internal/delivery"
	"github.com/charliek/shed/internal/netrules"
	"github.com/charliek/shed/internal/netrules/netrulestest"
)

// The helper's audit switch is the resolved policy's (plan 047 §3.3.7,
// ruling A6): with the operator's audit on, a person's gated shed on a
// server that has received published rules has none, while a local
// admin's keeps it, and so does a person's on a server that has received
// nothing.
func TestFenceAuditFromThePolicy(t *testing.T) {
	srv := &config.ServerConfig{
		Network: &config.NetworkConfig{Gate: &config.GateConfig{Audit: true}},
		Auth:    &config.AuthConfig{Users: map[string]config.UserConfig{"root": {Admin: true}}, Directory: &config.DirectoryConfig{}},
	}
	e := newFenceEnv(t, srv)
	person := &config.Shed{Name: "p", CreatedAt: fenceT0, User: "alice", UserOrigin: delivery.OriginDirectory, NetworkProfile: config.NetworkProfileGated}
	local := &config.Shed{Name: "l", CreatedAt: fenceT0, User: "root", UserOrigin: delivery.OriginLocal, NetworkProfile: config.NetworkProfileGated}
	for _, tt := range []struct {
		name  string
		layer netrules.Layer
		sh    *config.Shed
		audit bool
	}{
		{"a person's, received", netrulestest.Known(netrules.People{}), person, false},
		{"a person's, received, not trusted", netrulestest.Untrusted(), person, false},
		{"a local admin's, received", netrulestest.Known(netrules.People{}), local, true},
		{"a person's, nothing received", netrulestest.NothingReceived(), person, true},
	} {
		t.Run(tt.name, func(t *testing.T) {
			e.f.cfg.Rules = netrulestest.New(srv, tt.layer)
			st, why := e.f.buildState(tt.sh, 1, nil)
			if why != "" {
				t.Fatal(why)
			}
			if st.Audit != tt.audit {
				t.Errorf("audit %v, want %v", st.Audit, tt.audit)
			}
		})
	}
}
