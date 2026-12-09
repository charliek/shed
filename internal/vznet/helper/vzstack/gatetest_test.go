//go:build !gatetest

package vzstack

import (
	"strings"
	"testing"

	"github.com/charliek/shed/internal/gate/gatetest"
)

// Plan 045 G16, A8: the gate's test seam (extra upstream roots, fixed host
// addresses) is only in a binary built with the gatetest tag; this one (and
// every release) has none, says so in its build, and takes no settings.
func TestNoGateTestInThisBuild(t *testing.T) {
	if gatetest.Built() {
		t.Fatal("the gate test seam is built into a build without the gatetest tag")
	}
	if strings.Contains(Build(), "gatetest") {
		t.Fatalf("build %q", Build())
	}
	if _, ok := gatetest.Host("upstream.example.test"); ok {
		t.Fatal("a fixed host address without the tag")
	}
	if gatetest.Roots() != nil {
		t.Fatal("extra roots without the tag")
	}
	s := &gatetest.Settings{Hosts: map[string]string{"upstream.example.test": "127.0.0.1"}}
	if err := gatetest.Check(s); err == nil {
		t.Fatal("settings accepted without the tag")
	}
	if env, err := gatetest.Env(s); err != nil || len(env) != 0 {
		t.Fatalf("an environment for the gate without the tag: %v %v", env, err)
	}
	t.Setenv(gatetest.EnvVar, `{"hosts":{"upstream.example.test":"127.0.0.1"}}`)
	if err := gatetest.LoadEnv(); err != nil {
		t.Fatal(err)
	}
	if _, ok := gatetest.Host("upstream.example.test"); ok {
		t.Fatal("the environment's settings were loaded without the tag")
	}
	// Plan 045 C5: no mapped port, no fake upstream.
	if gatetest.Port("upstream.example.test") != 0 {
		t.Fatal("a mapped port without the tag")
	}
	if ups := gatetest.Upstreams(&gatetest.Settings{Hosts: map[string]string{"upstream.example.test": "192.0.2.10:47443"}}); ups != nil {
		t.Fatalf("fake upstreams without the tag: %v", ups)
	}
}
