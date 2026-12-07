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
