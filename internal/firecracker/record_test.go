//go:build linux

package firecracker

import (
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/charliek/shed/internal/backend"
	"github.com/charliek/shed/internal/config"
	"github.com/charliek/shed/internal/delivery"
	"github.com/charliek/shed/internal/gate/policy"
	"github.com/charliek/shed/internal/netpolicy"
	"github.com/charliek/shed/internal/netrules"
)

// recordTestConfig is a server whose operator has a staging set (and
// github stays built in).
func recordTestConfig() *config.ServerConfig {
	return &config.ServerConfig{Network: &config.NetworkConfig{RuleSets: map[string]config.RuleSetConfig{
		"staging": {Allow: []config.RuleEntryConfig{{Host: "api.staging.example.test"}}},
	}}}
}

// A record written before plan 047 (v0.15: no network_rules_organization)
// reads exactly as it did: the same names from the same origins, its user's
// origin on the record, no organization names, and the same policy. Saved
// again, it gains no new member.
func TestOldRecordReadsUnchanged(t *testing.T) {
	for _, tt := range []struct {
		name          string
		legacy        string
		rules, server []string
		origin        string
		host          string // a host the policy allows
	}{
		{"a person's, operator and built-in names",
			`{"version": 3, "name": "old", "status": "stopped", "backend": "firecracker", "user": "alice",
			"network_profile": "gated", "network_rules": ["github", "staging"], "network_rules_server": ["staging"],
			"user_origin": "directory"}`,
			[]string{"github", "staging"}, []string{"staging"}, delivery.OriginDirectory, "api.staging.example.test"},
		{"a local admin's, a built-in name",
			`{"version": 3, "name": "old", "status": "stopped", "backend": "firecracker",
			"network_profile": "gated", "network_rules": ["github"], "user_origin": "local"}`,
			[]string{"github"}, nil, delivery.OriginLocal, "github.com"},
	} {
		t.Run(tt.name, func(t *testing.T) {
			dir := t.TempDir()
			if err := os.MkdirAll(filepath.Join(dir, "old"), 0o755); err != nil {
				t.Fatal(err)
			}
			if err := os.WriteFile(MetadataPath(dir, "old"), []byte(tt.legacy), 0o600); err != nil {
				t.Fatal(err)
			}
			meta, err := LoadMetadata(dir, "old")
			if err != nil {
				t.Fatalf("LoadMetadata: %v", err)
			}
			sh := metadataToShed(meta)
			if !slices.Equal(sh.NetworkRules, tt.rules) || !slices.Equal(sh.NetworkRulesServer, tt.server) ||
				sh.NetworkRulesOrganization != nil || sh.UserOrigin != tt.origin {
				t.Errorf("record: rules %v server %v organization %v origin %q", sh.NetworkRules, sh.NetworkRulesServer, sh.NetworkRulesOrganization, sh.UserOrigin)
			}
			pol, missing, err := netrules.Static(recordTestConfig()).Snapshot().ResolveShed(sh)
			if err != nil || len(missing) != 0 || !slices.Equal(pol.Sets, tt.rules) ||
				!slices.ContainsFunc(pol.Allow, func(e policy.Entry) bool { return e.Host == tt.host }) {
				t.Errorf("policy %+v missing %v (%v)", pol, missing, err)
			}
			// The API record: no organization names, and the origin is not on it.
			raw, _ := json.Marshal(sh)
			if strings.Contains(string(raw), "network_rules_organization") || strings.Contains(string(raw), "origin") {
				t.Errorf("API record %s", raw)
			}
			if err := meta.Save(dir); err != nil {
				t.Fatal(err)
			}
			if onDisk, _ := os.ReadFile(MetadataPath(dir, "old")); strings.Contains(string(onDisk), "network_rules_organization") || meta.Version != 3 {
				t.Errorf("saved again (version %d): %s", meta.Version, onDisk)
			}
		})
	}
}

// A gated create stores the organization's names apart from the operator's
// and built-in ones, each sorted and once; the operator's names are computed
// from network_rules alone; a shed in another mode stores none. The record
// carries them, and its user's origin.
func TestCreateStoresOrganizationNames(t *testing.T) {
	for _, tt := range []struct {
		name                string
		profile             netpolicy.Profile
		rules, server, orgs []string
	}{
		{"gated", "gated", []string{"github", "staging"}, []string{"staging"}, []string{"alpha", "org"}},
		{"open", "open", nil, nil, nil},
	} {
		t.Run(tt.name, func(t *testing.T) {
			c, cfg := newP9TeardownClient(t)
			c.serverCfg = &config.ServerConfig{}
			c.rules = netrules.Static(recordTestConfig())
			req := config.CreateShedRequest{Name: "box", User: "alice",
				NetworkRules: []string{"staging", "github"}, NetworkRulesOrganization: []string{"org", "alpha", "org"}}
			cr := &fcCreator{c: c}
			h, err := cr.BuildAndPersistMetadata(context.Background(), req,
				&fcPreFlight{cpus: 2, memoryMB: 512}, fcUpper{path: filepath.Join(t.TempDir(), "upper.ext4")},
				fcNet{cid: 101, ipAddress: "172.30.0.3", tapDevice: "fc-tap-1", profile: tt.profile}, backend.NewCleanup())
			if err != nil {
				t.Fatalf("BuildAndPersistMetadata: %v", err)
			}
			onDisk, err := LoadMetadata(cfg.InstanceDir, "box")
			if err != nil {
				t.Fatal(err)
			}
			if !slices.Equal(onDisk.NetworkRules, tt.rules) || !slices.Equal(onDisk.NetworkRulesServer, tt.server) ||
				!slices.Equal(onDisk.NetworkRulesOrganization, tt.orgs) || onDisk.Version != 3 {
				t.Errorf("stored rules %v server %v organization %v version %d; want %v, %v, %v, 3",
					onDisk.NetworkRules, onDisk.NetworkRulesServer, onDisk.NetworkRulesOrganization, onDisk.Version, tt.rules, tt.server, tt.orgs)
			}
			sh := cr.ToShedResult(h)
			if !slices.Equal(sh.NetworkRulesOrganization, tt.orgs) || sh.UserOrigin != delivery.OriginLocal {
				t.Errorf("record organization %v origin %q", sh.NetworkRulesOrganization, sh.UserOrigin)
			}
			raw, _ := json.Marshal(sh)
			if got := strings.Contains(string(raw), `"network_rules_organization":["alpha","org"]`); got != (tt.orgs != nil) || strings.Contains(string(raw), "origin") {
				t.Errorf("API record %s", raw)
			}
		})
	}
}

// v015Metadata is a copy of the Firecracker Metadata type as v0.15.0 had
// it (internal/firecracker/metadata.go at the tag): what an older server
// decodes a record with, ignoring members it does not know.
type v015Metadata struct {
	Version            int                    `json:"version"`
	Name               string                 `json:"name"`
	ID                 string                 `json:"id,omitempty"`
	Status             string                 `json:"status"`
	CreatedAt          time.Time              `json:"created_at"`
	Backend            string                 `json:"backend"`
	CID                uint32                 `json:"cid"`
	PID                int                    `json:"pid,omitempty"`
	IPAddress          string                 `json:"ip_address"`
	TAPDevice          string                 `json:"tap_device"`
	CPUs               int                    `json:"cpus"`
	MemoryMB           int                    `json:"memory_mb"`
	RootfsPath         string                 `json:"rootfs_path"`
	UpperPath          string                 `json:"upper_path,omitempty"`
	UpperSizeBytes     int64                  `json:"upper_size_bytes,omitempty"`
	Repo               string                 `json:"repo,omitempty"`
	ProjectMounts      []config.MountConfig   `json:"project_mounts,omitempty"`
	LandingDir         string                 `json:"landing_dir,omitempty"`
	Image              string                 `json:"image,omitempty"`
	LowerDigest        string                 `json:"lower_digest,omitempty"`
	LowerImageTag      string                 `json:"lower_image_tag,omitempty"`
	FromSnapshot       string                 `json:"from_snapshot,omitempty"`
	Owner              string                 `json:"owner,omitempty"`
	User               string                 `json:"user,omitempty"`
	MountSelection     *config.MountSelection `json:"mount_selection,omitempty"`
	NetworkProfile     string                 `json:"network_profile,omitempty"`
	NetworkRules       []string               `json:"network_rules,omitempty"`
	NetworkRulesServer []string               `json:"network_rules_server,omitempty"`
	Delivery           *delivery.Record       `json:"delivery,omitempty"`
	ResetGen           uint64                 `json:"reset_gen,omitempty"`
	UserOrigin         string                 `json:"user_origin,omitempty"`
}

// A record of plan 047 read by v0.15.0 (ruling A9, P-f): the older server
// sees the operator's and built-in names exactly, and not the
// organization's, so it resolves fewer names, never another origin's set:
// the organization's staging does not become the operator's staging.
func TestRecordReadByV015ShowsFewerNames(t *testing.T) {
	for _, tt := range []struct {
		name                string
		rules, server, orgs []string
	}{
		{"a built-in name and organization names", []string{"github"}, nil, []string{"org", "staging"}},
		{"an operator name and an organization name", []string{"staging"}, []string{"staging"}, []string{"org"}},
		{"organization names only", nil, nil, []string{"github", "staging"}},
	} {
		t.Run(tt.name, func(t *testing.T) {
			dir := t.TempDir()
			meta := &Metadata{Name: "p", Status: config.StatusStopped, Backend: config.BackendFirecracker, User: "alice",
				NetworkProfile: config.NetworkProfileGated, NetworkRules: tt.rules, NetworkRulesServer: tt.server,
				NetworkRulesOrganization: tt.orgs, UserOrigin: delivery.OriginDirectory}
			if err := meta.Save(dir); err != nil {
				t.Fatal(err)
			}
			raw, err := os.ReadFile(MetadataPath(dir, "p"))
			if err != nil {
				t.Fatal(err)
			}
			var old v015Metadata
			if err := json.Unmarshal(raw, &old); err != nil {
				t.Fatalf("v0.15 decode: %v", err)
			}
			if old.Version != 3 || !slices.Equal(old.NetworkRules, tt.rules) || !slices.Equal(old.NetworkRulesServer, tt.server) || old.UserOrigin != delivery.OriginDirectory {
				t.Fatalf("v0.15 reads version %d rules %v server %v origin %q", old.Version, old.NetworkRules, old.NetworkRulesServer, old.UserOrigin)
			}
			all := append(slices.Clone(meta.NetworkRules), meta.NetworkRulesOrganization...)
			if len(old.NetworkRules) >= len(all) {
				t.Errorf("v0.15 sees %v of %v", old.NetworkRules, all)
			}
			// v0.15 resolved each stored name with network_rules_server
			// through the config (config.ShedRuleSet): each gives the set of
			// the origin it was stored with, and no organization name is
			// among them, so the operator's set of the same name is not given.
			cfg := recordTestConfig()
			for _, n := range old.NetworkRules {
				set, ok := cfg.ShedRuleSet(n, old.NetworkRulesServer)
				if !ok || set.BuiltIn == slices.Contains(tt.server, n) {
					t.Errorf("v0.15 resolves %q to %+v (%v), want the set of the origin it named", n, set, ok)
				}
			}
			for _, n := range tt.orgs {
				if slices.Contains(old.NetworkRules, n) {
					t.Errorf("v0.15 sees an organization name as its own: %v", old.NetworkRules)
				}
			}
		})
	}
}

// A stored organization name gives nothing through the client's catalog
// when no published set of the name is in force, even though the operator
// has a set of that name and github is built in (R7: never another
// origin's set).
func TestRemovedOrganizationSetGivesNothing(t *testing.T) {
	for _, tt := range []struct {
		name    string
		catalog *config.ServerConfig
		orgs    []string
	}{
		{"the operator has a set of the name, one is built in", recordTestConfig(), []string{"github", "staging"}},
		{"no operator sets", &config.ServerConfig{}, []string{"github", "staging"}},
		{"a malformed name", recordTestConfig(), []string{"github,staging"}},
	} {
		t.Run(tt.name, func(t *testing.T) {
			c, _ := newP9TeardownClient(t)
			c.rules = netrules.Static(tt.catalog)
			sh := metadataToShed(&Metadata{Name: "p", NetworkProfile: config.NetworkProfileGated, NetworkRulesOrganization: tt.orgs})
			pol, missing, err := c.rules.Snapshot().ResolveShed(sh)
			if err != nil {
				t.Fatal(err)
			}
			if !slices.Equal(missing, tt.orgs) || len(pol.Sets) != 0 || len(pol.Allow) != 0 {
				t.Errorf("sets %v allow %+v missing %v", pol.Sets, pol.Allow, missing)
			}
		})
	}
}
