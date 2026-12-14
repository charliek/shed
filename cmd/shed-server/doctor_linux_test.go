//go:build linux

package main

import (
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"syscall"
	"testing"

	"github.com/charliek/shed/internal/config"
	"github.com/charliek/shed/internal/firecracker"
	"github.com/charliek/shed/internal/netpolicy"
	"gopkg.in/yaml.v3"
)

func TestDoctorOpenat2(t *testing.T) {
	// Both answers are stubbed, so the test does not depend on the kernel it
	// runs on.
	prev := openat2Check
	t.Cleanup(func() { openat2Check = prev })

	openat2Check = func() error { return nil }
	d := &doctor{}
	d.checkOpenat2()
	if len(d.results) != 1 || d.results[0].name != "openat2" || d.results[0].status != "PASS" {
		t.Fatalf("with openat2: %+v, want one openat2 PASS", d.results)
	}

	openat2Check = func() error { return syscall.ENOSYS }
	d = &doctor{}
	d.checkOpenat2()
	if len(d.results) != 1 || d.results[0].status != "FAIL" ||
		!strings.Contains(d.results[0].detail, "host directories and server mounts cannot be served") {
		t.Fatalf("without openat2: %+v, want a FAIL saying nothing is served", d.results)
	}
}

func TestDoctorServerMounts(t *testing.T) {
	base, err := filepath.EvalSymlinks(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	real := filepath.Join(base, "real")
	if err := os.MkdirAll(filepath.Join(real, "data"), 0o755); err != nil {
		t.Fatal(err)
	}
	via := filepath.Join(base, "via")
	if err := os.Symlink(real, via); err != nil {
		t.Fatal(err)
	}

	d := &doctor{cfg: &config.ServerConfig{Mounts: map[string]config.MountConfig{
		"a": {Source: filepath.Join(real, "data")},
		"b": {Source: real},
	}}}
	d.checkServerMounts()
	if len(d.results) != 1 || d.results[0].status != "PASS" {
		t.Fatalf("real paths: %+v, want one PASS", d.results)
	}

	d = &doctor{cfg: &config.ServerConfig{Mounts: map[string]config.MountConfig{
		"a":   {Source: filepath.Join(real, "data")},
		"bad": {Source: filepath.Join(via, "data")},
	}}}
	d.checkServerMounts()
	if len(d.results) != 1 {
		t.Fatalf("results %+v, want one line for the symlinked mount", d.results)
	}
	r := d.results[0]
	if r.name != "mount bad" || r.status != "FAIL" || !strings.Contains(r.detail, via+" is a symbolic link") ||
		!strings.Contains(r.detail, "this mount is not served") {
		t.Errorf("line %+v, want a FAIL naming %s", r, via)
	}

	// A dangling symbolic link: FAIL naming the link itself, never what it
	// points at; a missing mount: PASS (skipped when a shed starts, as
	// always); a path that cannot be checked (a file in the middle): WARN.
	dangling := filepath.Join(base, "dangling")
	if err := os.Symlink(filepath.Join(base, "nowhere-target"), dangling); err != nil {
		t.Fatal(err)
	}
	file := filepath.Join(base, "afile")
	if err := os.WriteFile(file, []byte("x"), 0o644); err != nil {
		t.Fatal(err)
	}
	d = &doctor{cfg: &config.ServerConfig{Mounts: map[string]config.MountConfig{
		"dangling":  {Source: dangling},
		"missing":   {Source: filepath.Join(base, "missing")},
		"underfile": {Source: filepath.Join(file, "sub")},
	}}}
	d.checkServerMounts()
	if len(d.results) != 2 {
		t.Fatalf("results %+v, want a FAIL and a WARN", d.results)
	}
	if r := d.results[0]; r.name != "mount dangling" || r.status != "FAIL" ||
		r.detail != "host directory "+dangling+": "+dangling+" is a symbolic link; shed serves a host directory only through a path with no symbolic links. Use the real path (write it as the mount's source in server.yaml); this mount is not served" {
		t.Errorf("dangling: %+v", r)
	} else if strings.Contains(r.detail, "nowhere-target") {
		t.Errorf("dangling: the line resolved the link: %s", r.detail)
	}
	if r := d.results[1]; r.name != "mount underfile" || r.status != "WARN" ||
		!strings.Contains(r.detail, "its path could not be checked") || !strings.Contains(r.detail, "not a directory") {
		t.Errorf("underfile: %+v, want a WARN saying it could not be checked", r)
	}
	d = &doctor{cfg: &config.ServerConfig{Mounts: map[string]config.MountConfig{
		"missing": {Source: filepath.Join(base, "missing")},
	}}}
	d.checkServerMounts()
	if len(d.results) != 1 || d.results[0].status != "PASS" {
		t.Errorf("a missing mount: %+v, want one PASS", d.results)
	}

	// No mounts configured: no line.
	d = &doctor{cfg: &config.ServerConfig{}}
	d.checkServerMounts()
	if len(d.results) != 0 {
		t.Errorf("no mounts: %+v, want no line", d.results)
	}
}

// Through the real config loader (as doctor loads it): a server mount whose
// source is a dangling symbolic link loads, keeps its path as written, and is
// reported as a FAIL naming the link, never what it points at. (A link to a
// regular file is refused by the loader itself, which stats the source.)
func TestDoctorServerMountsThroughTheConfigLoader(t *testing.T) {
	base, err := filepath.EvalSymlinks(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	dangling := filepath.Join(base, "dangling")
	if err := os.Symlink(filepath.Join(base, "nowhere-target"), dangling); err != nil {
		t.Fatal(err)
	}
	// YAML-encoded, so a temporary directory's path is written as itself
	// whatever characters it holds.
	doc, err := yaml.Marshal(map[string]any{"mounts": map[string]any{
		"dangling": map[string]string{"source": dangling, "target": "/home/shed/.dangling"},
	}})
	if err != nil {
		t.Fatal(err)
	}
	writeServeConfig(t, string(doc))
	cfg, err := loadConfig()
	if err != nil {
		t.Fatalf("loadConfig: %v", err)
	}
	d := &doctor{cfg: cfg}
	d.checkServerMounts()
	if len(d.results) != 1 || d.results[0].status != "FAIL" || d.results[0].name != "mount dangling" ||
		!strings.Contains(d.results[0].detail, dangling+" is a symbolic link") || strings.Contains(d.results[0].detail, "nowhere-target") {
		t.Errorf("results %+v, want one FAIL naming %s", d.results, dangling)
	}
}

// The open-shed binding line: a FAIL without nft (host directories are
// refused to open sheds), with a kernel that cannot stop link-local
// learning, while the bridge learns from link-local frames, when the table
// is absent with open sheds running, and when the live tables lack what the
// binding needs (the probe's Problem); a WARN when the table cannot be
// listed, is absent with no shed running, the sheds cannot be listed or
// the bridge is unset; a PASS only for complete tables, naming the open
// sheds bound and the running ones checked; nothing for a server with no
// Firecracker backend.
func TestDoctorOpenBinding(t *testing.T) {
	prev, prevLearn, prevRunning := bindingProbe, bridgeLearning, runningOpenSheds
	t.Cleanup(func() { bindingProbe, bridgeLearning, runningOpenSheds = prev, prevLearn, prevRunning })
	fc := &config.ServerConfig{Name: "srv-a", Firecracker: &config.FirecrackerConfig{BridgeName: "shed-br0", BridgeCIDR: "172.30.0.1/24", TAPPrefix: "shed-tap", InstanceDir: "/srv/fc/instances"}}
	off := func(string) (bool, error) { return false, nil }
	one := []netpolicy.Shed{{Name: "o", TAP: "shed-tap-0", MAC: "02:fc:00:00:00:02", IP: "172.30.0.2"}}
	for _, tc := range []struct {
		name    string
		probe   netpolicy.BindingProbe
		learn   func(string) (bool, error)
		running []netpolicy.Shed
		listErr error
		status  string
		want    string
	}{
		{"no nft", netpolicy.BindingProbe{}, off, nil, nil, "FAIL", "nft is not installed: open sheds' addresses cannot be bound to their TAPs on the bridge, so host directories (--local-dir, --add-dir) and server mounts are refused to open sheds"},
		{"not root", netpolicy.BindingProbe{NFT: true, Err: errors.New("Operation not permitted")}, off, nil, nil, "WARN", "the tables shed_srv_a could not be listed (Operation not permitted); run doctor as root"},
		{"not applied, no shed running", netpolicy.BindingProbe{NFT: true}, off, nil, nil, "WARN", "table bridge shed_srv_a is not applied"},
		{"not applied, an open shed running", netpolicy.BindingProbe{NFT: true}, off, one, nil, "FAIL", "1 open shed(s) are recorded as running: their addresses are not bound"},
		{"applied", netpolicy.BindingProbe{NFT: true, Present: true, OpenTAPs: []string{"shed-tap-0", "shed-tap-3"}}, off, one, nil, "PASS", "tables shed_srv_a bind 2 open shed(s) (1 running, each checked); bridge shed-br0 drops VLAN-tagged frames and learns no MAC from link-local frames"},
		{"applied with no open shed", netpolicy.BindingProbe{NFT: true, Present: true}, off, nil, nil, "PASS", "bind 0 open shed(s) (0 running"},
		{"applied but lacking the binding", netpolicy.BindingProbe{NFT: true, Present: true, Problem: "chain from_open is missing or empty"}, off, one, nil, "FAIL", "do not bind open sheds' addresses as this server renders them: chain from_open is missing or empty"},
		{"sheds cannot be listed", netpolicy.BindingProbe{NFT: true, Present: true}, off, nil, errors.New("permission denied"), "WARN", "the running open sheds could not all be listed (permission denied)"},
		// A record that cannot be read may be a running open shed's: the
		// ones read are checked, and the line is not a PASS.
		{"a record cannot be read", netpolicy.BindingProbe{NFT: true, Present: true, OpenTAPs: []string{"shed-tap-0"}}, off, one, errors.New("1 shed record(s) could not be read (x)"), "WARN", "not every one's binding is checked"},
		{"bridge learns from link-local frames while running", netpolicy.BindingProbe{NFT: true, Present: true}, func(string) (bool, error) { return true, nil }, nil, nil, "FAIL", "bridge shed-br0 learns MAC addresses from link-local frames (no_linklocal_learn 0) while the server runs"},
		{"bridge learns, server not running", netpolicy.BindingProbe{NFT: true}, func(string) (bool, error) { return true, nil }, nil, nil, "WARN", "is not applied"},
		{"kernel without the option", netpolicy.BindingProbe{NFT: true, Present: true}, func(string) (bool, error) {
			return false, fmt.Errorf("bridge shed-br0: %w", firecracker.ErrNoLinkLocalLearnUnsupported)
		}, nil, nil, "FAIL", "refused to open sheds"},
		// The sentinel, not the words: the same words without it are not
		// the unsupported kernel (control).
		{"words without the sentinel", netpolicy.BindingProbe{NFT: true, Present: true}, func(string) (bool, error) {
			return false, errors.New("bridge shed-br0 has no no_linklocal_learn option (Linux 5.0 or newer is needed)")
		}, nil, nil, "WARN", "Linux 5.0"},
		{"no bridge", netpolicy.BindingProbe{NFT: true, Present: true}, func(string) (bool, error) { return false, errors.New("bridge shed-br0 does not exist") }, nil, nil, "WARN", "does not exist"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var asked string
			var expected []netpolicy.Shed
			bindingProbe = func(_ context.Context, cfg netpolicy.Config, open []netpolicy.Shed) netpolicy.BindingProbe {
				// The configuration the server renders with: its name,
				// bridge and gateway.
				if cfg.Bridge != "shed-br0" || cfg.Gateway != "172.30.0.1" {
					t.Errorf("probed with %+v", cfg)
				}
				asked, expected = cfg.ServerName, open
				return tc.probe
			}
			runningOpenSheds = func(dir string) ([]netpolicy.Shed, error) {
				if dir != "/srv/fc/instances" {
					t.Errorf("listed sheds in %q", dir)
				}
				return tc.running, tc.listErr
			}
			bridgeLearning = tc.learn
			d := &doctor{cfg: fc}
			d.checkOpenBinding(context.Background())
			if len(d.results) != 1 || d.results[0].name != "open-shed address binding" || d.results[0].status != tc.status || !strings.Contains(d.results[0].detail, tc.want) {
				t.Fatalf("results = %+v, want one %s containing %q", d.results, tc.status, tc.want)
			}
			if asked != "srv-a" || len(expected) != len(tc.running) {
				t.Errorf("probed server %q expecting %v, want srv-a expecting %v", asked, expected, tc.running)
			}
		})
		// CodeRabbit (PR 544): with a record unread, every outcome says
		// not every running open shed was checked; a FAIL or a WARN stays
		// one, and a PASS becomes the WARN that says so. The control is
		// the case above, which names no unread record.
		t.Run(tc.name+", a record unread", func(t *testing.T) {
			bindingProbe = func(context.Context, netpolicy.Config, []netpolicy.Shed) netpolicy.BindingProbe { return tc.probe }
			runningOpenSheds = func(string) ([]netpolicy.Shed, error) {
				return tc.running, errors.New("1 shed record(s) could not be read (x)")
			}
			bridgeLearning = tc.learn
			d := &doctor{cfg: fc}
			d.checkOpenBinding(context.Background())
			want := map[string]string{"PASS": "WARN"}[tc.status]
			if want == "" {
				want = tc.status
			}
			if len(d.results) != 1 || d.results[0].status != want || !strings.Contains(d.results[0].detail, "could not all be listed (1 shed record(s) could not be read (x)), so not every one's binding is checked") {
				t.Errorf("results = %+v, want one %s naming the unread record", d.results, want)
			}
		})
	}
	t.Run("no bridge configured", func(t *testing.T) {
		bindingProbe = func(context.Context, netpolicy.Config, []netpolicy.Shed) netpolicy.BindingProbe {
			t.Fatal("probed with no bridge configured")
			return netpolicy.BindingProbe{}
		}
		d := &doctor{cfg: &config.ServerConfig{Name: "x", Firecracker: &config.FirecrackerConfig{}}}
		d.checkOpenBinding(context.Background())
		if len(d.results) != 1 || d.results[0].status != "WARN" || !strings.Contains(d.results[0].detail, "bridge_name unset") {
			t.Errorf("results = %+v, want one WARN", d.results)
		}
	})
	t.Run("bridge CIDR unusable", func(t *testing.T) {
		bindingProbe = func(context.Context, netpolicy.Config, []netpolicy.Shed) netpolicy.BindingProbe {
			t.Fatal("probed with no configuration to render")
			return netpolicy.BindingProbe{}
		}
		d := &doctor{cfg: &config.ServerConfig{Name: "x", Firecracker: &config.FirecrackerConfig{BridgeName: "shed-br0", BridgeCIDR: "nonsense"}}}
		d.checkOpenBinding(context.Background())
		if len(d.results) != 1 || d.results[0].status != "WARN" || !strings.Contains(d.results[0].detail, "cannot be rendered") {
			t.Errorf("results = %+v, want one WARN", d.results)
		}
	})
	t.Run("no firecracker backend", func(t *testing.T) {
		bindingProbe = func(context.Context, netpolicy.Config, []netpolicy.Shed) netpolicy.BindingProbe {
			t.Fatal("probed a server with no Firecracker backend")
			return netpolicy.BindingProbe{}
		}
		d := &doctor{cfg: &config.ServerConfig{Name: "x"}}
		d.checkOpenBinding(context.Background())
		if len(d.results) != 0 {
			t.Errorf("results = %+v, want none", d.results)
		}
	})
}
