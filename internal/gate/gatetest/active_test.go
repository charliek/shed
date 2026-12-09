//go:build gatetest

package gatetest

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"math/big"
	"testing"
	"time"
)

func testRootPEM(t *testing.T) string {
	t.Helper()
	k, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	tmpl := &x509.Certificate{SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "test root"},
		NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour), IsCA: true, BasicConstraintsValid: true}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &k.PublicKey, k)
	if err != nil {
		t.Fatal(err)
	}
	return string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}))
}

func TestSeamRoundTrip(t *testing.T) {
	if !Built() {
		t.Fatal("not built")
	}
	s := &Settings{Roots: testRootPEM(t), Hosts: map[string]string{"Upstream.Example.Test": "127.0.0.1"}}
	env, err := Env(s)
	if err != nil || len(env) != 1 {
		t.Fatalf("Env: %v %v", env, err)
	}
	t.Setenv(EnvVar, env[0][len(EnvVar)+1:])
	if err := LoadEnv(); err != nil {
		t.Fatal(err)
	}
	if a, ok := Host("upstream.example.test"); !ok || a.String() != "127.0.0.1" {
		t.Fatalf("Host: %v %v", a, ok)
	}
	if _, ok := Host("other.example.test"); ok {
		t.Fatal("another name resolves")
	}
	if len(Roots()) != 1 {
		t.Fatalf("roots %d", len(Roots()))
	}
	for _, bad := range []*Settings{
		{Roots: "not pem"},
		{Hosts: map[string]string{"a.example.test": "::1"}},
		{Hosts: map[string]string{"a b": "127.0.0.1"}},
	} {
		if Check(bad) == nil {
			t.Fatalf("accepted %+v", bad)
		}
	}
}

// Two spellings of one host name with different addresses are refused;
// with the same address they are one host.
func TestHostSpellingsMustAgree(t *testing.T) {
	bad := &Settings{Hosts: map[string]string{"upstream.example.test": "127.0.0.1", "Upstream.Example.Test.": "127.0.0.2"}}
	if err := Check(bad); err == nil {
		t.Fatal("two addresses for one host accepted")
	}
	ok := &Settings{Hosts: map[string]string{"upstream.example.test": "127.0.0.1", "UPSTREAM.example.test": "127.0.0.1"}}
	if err := Check(ok); err != nil {
		t.Fatal(err)
	}
}

// Plan 045 C5: a host may be mapped to an address and a port; the gate
// then dials that port, and the address and port is a fake upstream the
// Firecracker fence lets the gate reach.
func TestHostWithAPort(t *testing.T) {
	s := &Settings{Hosts: map[string]string{
		"github.example.test":     "192.0.2.10:47443",
		"api.github.example.test": "192.0.2.10:47443",
		"model.example.test":      "192.0.2.11:8443",
		"plain.example.test":      "192.0.2.12",
	}}
	if err := Check(s); err != nil {
		t.Fatal(err)
	}
	env, err := Env(s)
	if err != nil {
		t.Fatal(err)
	}
	t.Setenv(EnvVar, env[0][len(EnvVar)+1:])
	if err := LoadEnv(); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		t.Setenv(EnvVar, `{}`)
		_ = LoadEnv()
	})
	for name, want := range map[string]struct {
		addr string
		port uint16
	}{
		"github.example.test": {"192.0.2.10", 47443},
		"MODEL.example.test.": {"192.0.2.11", 8443},
		"plain.example.test":  {"192.0.2.12", 0},
	} {
		a, ok := Host(name)
		if !ok || a.String() != want.addr {
			t.Fatalf("Host(%s) = %v %v, want %s", name, a, ok, want.addr)
		}
		if p := Port(name); p != want.port {
			t.Fatalf("Port(%s) = %d, want %d", name, p, want.port)
		}
	}
	if p := Port("other.example.test"); p != 0 {
		t.Fatalf("Port of a name not mapped: %d", p)
	}
	ups := Upstreams(s)
	if len(ups) != 2 || ups[0].String() != "192.0.2.10:47443" || ups[1].String() != "192.0.2.11:8443" {
		t.Fatalf("Upstreams = %v, want each address and port once, in order, and none for an address alone", ups)
	}
	if Upstreams(nil) != nil {
		t.Fatal("Upstreams(nil)")
	}
	for _, bad := range []string{"192.0.2.10:0", "192.0.2.10:65536", "192.0.2.10:", "[::1]:443", "::1", "host:443", "192.0.2.10:443:1"} {
		if err := Check(&Settings{Hosts: map[string]string{"a.example.test": bad}}); err == nil {
			t.Fatalf("accepted %q", bad)
		}
		if ups := Upstreams(&Settings{Hosts: map[string]string{"a.example.test": bad}}); ups != nil {
			t.Fatalf("Upstreams of refused settings %q: %v", bad, ups)
		}
	}
	// Two spellings of one name must agree on the port too.
	two := &Settings{Hosts: map[string]string{"a.example.test": "192.0.2.10:443", "A.example.test": "192.0.2.10:8443"}}
	if err := Check(two); err == nil {
		t.Fatal("two ports for one host accepted")
	}
}
