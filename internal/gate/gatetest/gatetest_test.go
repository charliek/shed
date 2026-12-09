//go:build !gatetest

package gatetest

import "testing"

// Plan 045 G16, A8: a build without the gatetest tag (every release) has no
// test seam: nothing resolves, no root is trusted, nothing is handed on.
func TestNoGateTestInThisBuild(t *testing.T) {
	if Built() {
		t.Fatal("the gate test seam is built into a build without the gatetest tag")
	}
	if _, ok := Host("upstream.example.test"); ok {
		t.Fatal("Host resolves without the tag")
	}
	if len(Roots()) != 0 {
		t.Fatal("Roots without the tag")
	}
	t.Setenv(EnvVar, `{"hosts":{"upstream.example.test":"127.0.0.1"}}`)
	if err := LoadEnv(); err != nil {
		t.Fatal(err)
	}
	if _, ok := Host("upstream.example.test"); ok {
		t.Fatal("LoadEnv read the settings without the tag")
	}
	if env, err := Env(&Settings{Hosts: map[string]string{"a.example.test": "127.0.0.1"}}); err != nil || len(env) != 0 {
		t.Fatalf("Env without the tag: %v %v", env, err)
	}
	if Check(&Settings{}) == nil {
		t.Fatal("Check accepts settings without the tag")
	}
	// Plan 045 C5: no mapped port and no fake upstream for the fence.
	if p := Port("upstream.example.test"); p != 0 {
		t.Fatalf("Port without the tag: %d", p)
	}
	if ups := Upstreams(&Settings{Hosts: map[string]string{"a.example.test": "192.0.2.10:47443"}}); ups != nil {
		t.Fatalf("Upstreams without the tag: %v", ups)
	}
}
