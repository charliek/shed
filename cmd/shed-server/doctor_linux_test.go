//go:build linux

package main

import (
	"os"
	"path/filepath"
	"strings"
	"syscall"
	"testing"

	"github.com/charliek/shed/internal/config"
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
