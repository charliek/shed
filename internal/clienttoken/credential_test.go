package clienttoken

import (
	"crypto/tls"
	"crypto/x509"
	"errors"
	"strconv"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

// certFor returns a distinguishable stand-in certificate. The Source never
// inspects a certificate's contents — it hands the pointer to the TLS stack —
// so a marker in Certificate[0] is enough to prove WHICH one is current.
// certFor is a stand-in certificate named by marker. Its leaf is valid for a
// year (stillValid reads the leaf), so it is presented while held; a test of
// expiry builds a real leaf (leafCert).
func certFor(marker string) *tls.Certificate {
	return &tls.Certificate{Certificate: [][]byte{[]byte(marker)},
		Leaf: &x509.Certificate{NotAfter: time.Now().Add(365 * 24 * time.Hour)}}
}

func certMarker(c *tls.Certificate) string {
	if c == nil || len(c.Certificate) == 0 {
		return ""
	}
	return string(c.Certificate[0])
}

// TestCredentialAccessorsAreModeGated: a credential exposes its certificate
// only under the mtls mode; a certificate recorded under no mode is never
// offered to a listener.
func TestCredentialAccessorsAreModeGated(t *testing.T) {
	cert := certFor("c1")
	tests := []struct {
		name     string
		cred     Credential
		wantCert string
	}{
		{"mtls credential exposes its certificate", MTLSCredential(cert, time.Now()), "c1"},
		{"zero credential (open server) exposes nothing", Credential{}, ""},
		{"a certificate recorded under no mode is not exposed", Credential{Cert: cert}, ""},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if got := certMarker(tt.cred.ClientCertificate()); got != tt.wantCert {
				t.Errorf("ClientCertificate = %q, want %q", got, tt.wantCert)
			}
		})
	}
}

// TestSourceMTLSStateRotation: an mtls Source re-mints, and ClientCertificate
// reflects the new certificate immediately afterwards.
func TestSourceMTLSStateRotation(t *testing.T) {
	var mints int32
	s := New(MTLSCredential(certFor("old"), time.Now().Add(time.Hour)),
		func() (Credential, error) {
			atomic.AddInt32(&mints, 1)
			return MTLSCredential(certFor("new"), time.Now().Add(24*time.Hour)), nil
		})

	if got := certMarker(s.ClientCertificate()); got != "old" {
		t.Fatalf("initial certificate = %q, want old", got)
	}

	s.EnsureFresh() // within the 2h window ⇒ proactive re-mint
	if got := atomic.LoadInt32(&mints); got != 1 {
		t.Fatalf("mints = %d, want 1", got)
	}
	if got := certMarker(s.ClientCertificate()); got != "new" {
		t.Errorf("certificate after rotation = %q, want new", got)
	}
	if s.Mode() != ModeMTLS {
		t.Errorf("mode = %q, want %q", s.Mode(), ModeMTLS)
	}
}

// TestMTLSRefreshConcurrentCoalesces is the singleflight guarantee in mtls
// state. It matters: every mint is an SSH exchange
// that generates a keypair and signs a CSR, and N port-tunnels rejecting at
// once must not become N enrollments (each of which would supersede the last,
// leaving most of them wasted).
func TestMTLSRefreshConcurrentCoalesces(t *testing.T) {
	var mints int32
	release := make(chan struct{})
	s := New(MTLSCredential(certFor("old"), time.Now().Add(time.Hour)),
		func() (Credential, error) {
			n := atomic.AddInt32(&mints, 1)
			<-release // hold the mint open so concurrent callers pile onto singleflight
			return MTLSCredential(certFor("new"+strconv.Itoa(int(n))), time.Now().Add(24*time.Hour)), nil
		})
	gen0 := gen(s)

	const n = 16
	var wg sync.WaitGroup
	got := make([]string, n)
	for i := 0; i < n; i++ {
		wg.Add(1)
		go func(i int) {
			defer wg.Done()
			cred, err := s.Refresh(gen0)
			if err != nil {
				t.Errorf("goroutine %d: %v", i, err)
				return
			}
			got[i] = certMarker(cred.ClientCertificate())
		}(i)
	}
	time.Sleep(20 * time.Millisecond)
	close(release)
	wg.Wait()

	if m := atomic.LoadInt32(&mints); m != 1 {
		t.Errorf("mints = %d across %d concurrent auth failures, want 1 (coalesced)", m, n)
	}
	for i, marker := range got {
		if marker != "new1" {
			t.Errorf("goroutine %d got certificate %q, want new1", i, marker)
		}
	}
}

// TestGenerationSurvivesEnrolment: the generation counter is what makes the
// stale-caller check work across the first enrolment, from holding nothing to
// holding a certificate (there is nothing to compare before it).
func TestGenerationSurvivesEnrolment(t *testing.T) {
	var mints int32
	s := New(Credential{Mode: ModeMTLS}, func() (Credential, error) {
		atomic.AddInt32(&mints, 1)
		return MTLSCredential(certFor("issued"), time.Now().Add(24*time.Hour)), nil
	})
	gen0 := gen(s)

	if _, err := s.Refresh(gen0); err != nil {
		t.Fatal(err)
	}
	// A second request that also failed at generation 0 (it was in flight during
	// the enrolment) must observe the new credential, not mint a second one.
	cred, err := s.Refresh(gen0)
	if err != nil {
		t.Fatal(err)
	}
	if certMarker(cred.ClientCertificate()) != "issued" {
		t.Errorf("stale-generation caller got %v, want the issued certificate", cred)
	}
	if m := atomic.LoadInt32(&mints); m != 1 {
		t.Errorf("mints = %d, want 1 (the stale caller must not re-mint)", m)
	}
}

// TestClientCertificateIsSafeUnderConcurrentRotation exercises the exact access
// pattern tls.Config.GetClientCertificate creates: many goroutines reading the
// current certificate while a rotation replaces it. Assertion is -race plus
// "never observes a torn/absent credential".
func TestClientCertificateIsSafeUnderConcurrentRotation(t *testing.T) {
	s := New(MTLSCredential(certFor("gen0"), time.Now().Add(time.Hour)),
		func() (Credential, error) {
			return MTLSCredential(certFor("gen1"), time.Now().Add(24*time.Hour)), nil
		})

	var wg sync.WaitGroup
	for i := 0; i < 24; i++ {
		wg.Add(1)
		go func(i int) {
			defer wg.Done()
			if i%4 == 0 {
				s.EnsureFresh()
				return
			}
			if got := certMarker(s.ClientCertificate()); got != "gen0" && got != "gen1" {
				t.Errorf("observed unexpected certificate %q mid-rotation", got)
			}
		}(i)
	}
	wg.Wait()
}

// TestRefreshErrorLeavesMTLSCredentialIntact: a failed enrollment must not
// disarm the client. The existing certificate may still have life left, and
// dropping it would turn a transient SSH failure into a hard outage.
func TestRefreshErrorLeavesMTLSCredentialIntact(t *testing.T) {
	boom := errors.New("ssh unreachable")
	s := New(MTLSCredential(certFor("current"), time.Now().Add(time.Hour)),
		func() (Credential, error) { return Credential{}, boom })

	if _, err := s.Refresh(gen(s)); !errors.Is(err, boom) {
		t.Errorf("Refresh err = %v, want the mint error", err)
	}
	if got := certMarker(s.ClientCertificate()); got != "current" {
		t.Errorf("certificate = %q after a failed mint, want current (unchanged)", got)
	}
	// EnsureFresh swallows the error entirely — it is best-effort by contract.
	s.EnsureFresh()
	if got := certMarker(s.ClientCertificate()); got != "current" {
		t.Errorf("certificate = %q after a failed EnsureFresh, want current", got)
	}
}
