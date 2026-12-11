package clienttoken

import (
	"crypto/tls"
	"errors"
	"sync/atomic"
	"testing"
	"time"
)

// TestReady is the dispatch gate of plan 047 U1: a Source that must present a
// client certificate never lets a request go out without one, and fails with
// the mint's error instead; a certificate still valid is kept when only its
// renewal fails; an open entry's Source lets the request go out with nothing.
func TestReady(t *testing.T) {
	now := time.Now()
	_, valid := leafCert(t, now.Add(time.Hour))      // inside the refresh window: a refresh is attempted
	_, expired := leafCert(t, now.Add(-time.Minute)) // its leaf is past NotAfter
	mintErr := errors.New("ssh exited 255")
	refusal := &testRefusal{msg: "entry refused"}

	tests := []struct {
		name    string
		source  func() *Source
		wantErr error  // nil: Ready succeeds
		want    string // the certificate presented ("" for none)
		mints   int32
	}{
		{
			name:   "an open entry presents nothing and mints nothing",
			source: func() *Source { return None() },
		},
		{
			name:    "a refused source returns its refusal",
			source:  func() *Source { return Refused(refusal) },
			wantErr: refusal,
		},
		{
			name: "a held certificate far from expiry is presented, with no mint",
			source: func() *Source {
				return New(named("held", now.Add(24*time.Hour)), func() (Credential, error) { return Credential{}, mintErr })
			},
			want: "held",
		},
		{
			name: "nothing held: the mint runs first and its certificate is presented",
			source: func() *Source {
				return New(Credential{Mode: ModeMTLS}, func() (Credential, error) { return named("minted", now.Add(24*time.Hour)), nil })
			},
			want:  "minted",
			mints: 1,
		},
		{
			name: "nothing held and the mint fails: its error, and nothing is sent",
			source: func() *Source {
				return New(Credential{Mode: ModeMTLS}, func() (Credential, error) { return Credential{}, mintErr })
			},
			wantErr: mintErr,
			mints:   1,
		},
		{
			name: "a valid certificate is kept when its renewal fails",
			source: func() *Source {
				return New(MTLSCredential(valid, now.Add(time.Hour)), func() (Credential, error) { return Credential{}, mintErr })
			},
			want:  "held-leaf",
			mints: 1,
		},
		{
			name: "an expired certificate is not presented when its renewal fails",
			source: func() *Source {
				return New(MTLSCredential(expired, now.Add(-time.Minute)), func() (Credential, error) { return Credential{}, mintErr })
			},
			wantErr: mintErr,
			mints:   1,
		},
		{
			name: "a certificate that cannot mint and holds nothing: ErrNoCertificate",
			source: func() *Source {
				return New(Credential{Mode: ModeMTLS}, nil)
			},
			wantErr: ErrNoCertificate,
		},
		{
			name: "a mint refused: the refusal, and nothing is sent",
			source: func() *Source {
				return New(Credential{Mode: ModeMTLS}, func() (Credential, error) { return Credential{}, refusal })
			},
			wantErr: refusal,
			mints:   1,
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			s := tt.source()
			var mints atomic.Int32
			if s.refresh != nil {
				inner := s.refresh
				s.refresh = func() (Credential, error) { mints.Add(1); return inner() }
			}
			cred, _, err := s.Ready()
			if !errors.Is(err, tt.wantErr) {
				t.Fatalf("Ready error = %v, want %v", err, tt.wantErr)
			}
			if got := mints.Load(); got != tt.mints {
				t.Errorf("mints = %d, want %d", got, tt.mints)
			}
			got := certMarker(cred.ClientCertificate())
			if cred.ClientCertificate() == valid {
				got = "held-leaf"
			}
			if got != tt.want {
				t.Errorf("Ready presented %q, want %q", got, tt.want)
			}
			if err != nil && cred.Usable() {
				t.Error("Ready returned a credential beside its error")
			}
		})
	}
}

// TestReadyAfterARejection: a certificate the server rejected (Reject) is not
// presented again when its replacement cannot be minted; the mint's error is
// returned and nothing is sent.
func TestReadyAfterARejection(t *testing.T) {
	_, valid := leafCert(t, time.Now().Add(24*time.Hour))
	mintErr := errors.New("ssh exited 255")
	s := New(MTLSCredential(valid, time.Now().Add(24*time.Hour)), func() (Credential, error) { return Credential{}, mintErr })
	if _, _, err := s.Ready(); err != nil {
		t.Fatalf("Ready before the rejection: %v", err)
	}
	if _, err := s.Reject(gen(s)); !errors.Is(err, mintErr) {
		t.Fatalf("Reject = %v, want the mint error", err)
	}
	if cred, _, err := s.Ready(); !errors.Is(err, mintErr) || cred.Usable() {
		t.Errorf("Ready after a rejection = %+v, %v; want the mint error and nothing", cred, err)
	}
}

// TestReadyCoolsDownAFailedRenewal: a certificate in its renewal window whose
// renewal fails is presented, and no other renewal runs for RenewalCooldown
// (each would run the SSH bootstrap before the request). After the cooldown,
// one more runs. A Source holding nothing usable mints on every call, and a
// certificate the server rejected is never cooled down past.
func TestReadyCoolsDownAFailedRenewal(t *testing.T) {
	now := time.Now()
	clock := now
	defer SetClockForTest(func() time.Time { return clock })()
	_, valid := leafCert(t, now.Add(time.Hour)) // inside the refresh window
	mintErr := errors.New("ssh: connect to host: operation timed out")

	t.Run("a valid certificate: one renewal per cooldown", func(t *testing.T) {
		clock = now
		var mints atomic.Int32
		s := New(MTLSCredential(valid, now.Add(time.Hour)), func() (Credential, error) {
			mints.Add(1)
			return Credential{}, mintErr
		})
		for i := 0; i < 5; i++ {
			cred, _, err := s.Ready()
			if err != nil || cred.ClientCertificate() != valid {
				t.Fatalf("Ready #%d = %v, %v; want the held certificate", i+1, cred.ClientCertificate(), err)
			}
		}
		if got := mints.Load(); got != 1 {
			t.Fatalf("mints over five requests = %d, want 1", got)
		}
		if err := s.EnsureFreshErr(); !errors.Is(err, mintErr) {
			t.Errorf("EnsureFreshErr during the cooldown = %v, want the renewal's error", err)
		}
		clock = now.Add(RenewalCooldown + time.Second)
		if _, _, err := s.Ready(); err != nil {
			t.Fatalf("Ready after the cooldown: %v", err)
		}
		if got := mints.Load(); got != 2 {
			t.Errorf("mints after the cooldown = %d, want 2", got)
		}
	})

	t.Run("nothing held: every request mints", func(t *testing.T) {
		clock = now
		var mints atomic.Int32
		s := New(Credential{Mode: ModeMTLS}, func() (Credential, error) {
			mints.Add(1)
			return Credential{}, mintErr
		})
		for i := 0; i < 3; i++ {
			if _, _, err := s.Ready(); !errors.Is(err, mintErr) {
				t.Fatalf("Ready #%d = %v, want the mint error", i+1, err)
			}
		}
		if got := mints.Load(); got != 3 {
			t.Errorf("mints = %d, want 3", got)
		}
	})

	t.Run("a rejected certificate is not cooled down past", func(t *testing.T) {
		clock = now
		var mints atomic.Int32
		s := New(MTLSCredential(valid, now.Add(time.Hour)), func() (Credential, error) {
			mints.Add(1)
			return Credential{}, mintErr
		})
		if _, _, err := s.Ready(); err != nil {
			t.Fatalf("Ready: %v", err)
		}
		_, held := s.Current()
		if _, err := s.Reject(held); !errors.Is(err, mintErr) {
			t.Fatalf("Reject = %v, want the mint error", err)
		}
		before := mints.Load()
		if cred, _, err := s.Ready(); !errors.Is(err, mintErr) || cred.Usable() {
			t.Fatalf("Ready after a rejection = %+v, %v; want the mint error and nothing", cred, err)
		}
		if got := mints.Load(); got != before+1 {
			t.Errorf("mints after the rejection = %d, want %d (a fresh attempt)", got, before+1)
		}
	})
}

// TestReadyNeverPresentsAnExpiredLeaf: the leaf's own NotAfter decides whether
// a held certificate is presented, never the cached expiry (sol 1). A Source
// that cannot mint (inventory's) refuses an expired leaf, whatever expiry the
// entry recorded; one that can mint renews it before anything is sent; a mint
// that returns an expired certificate is refused too. Negative control: a
// valid leaf under the same cached expiries is presented.
func TestReadyNeverPresentsAnExpiredLeaf(t *testing.T) {
	now := time.Now()
	_, expired := leafCert(t, now.Add(-time.Minute))
	_, valid := leafCert(t, now.Add(24*time.Hour))
	far := now.Add(24 * time.Hour)

	for _, cached := range []struct {
		name string
		at   time.Time
	}{{"a cached expiry that is zero", time.Time{}}, {"a cached expiry that lies", far}} {
		t.Run(cached.name+": no refresher", func(t *testing.T) {
			s := New(MTLSCredential(expired, cached.at), nil)
			if cred, _, err := s.Ready(); !errors.Is(err, ErrCertificateExpired) || cred.Usable() {
				t.Errorf("Ready = %+v, %v; want ErrCertificateExpired and nothing", cred, err)
			}
		})
		t.Run(cached.name+": no refresher, a valid leaf (control)", func(t *testing.T) {
			s := New(MTLSCredential(valid, cached.at), nil)
			if cred, _, err := s.Ready(); err != nil || cred.ClientCertificate() != valid {
				t.Errorf("Ready = %+v, %v; want the valid certificate", cred, err)
			}
		})
		t.Run(cached.name+": a refresher renews first", func(t *testing.T) {
			var mints atomic.Int32
			s := New(MTLSCredential(expired, cached.at), func() (Credential, error) {
				mints.Add(1)
				return MTLSCredential(valid, far), nil
			})
			if cred, _, err := s.Ready(); err != nil || cred.ClientCertificate() != valid {
				t.Errorf("Ready = %+v, %v; want the renewed certificate", cred, err)
			}
			if got := mints.Load(); got != 1 {
				t.Errorf("mints = %d, want 1", got)
			}
		})
		t.Run(cached.name+": a refresher whose renewal fails", func(t *testing.T) {
			mintErr := errors.New("ssh exited 255")
			s := New(MTLSCredential(expired, cached.at), func() (Credential, error) { return Credential{}, mintErr })
			if cred, _, err := s.Ready(); !errors.Is(err, mintErr) || cred.Usable() {
				t.Errorf("Ready = %+v, %v; want the mint error and nothing", cred, err)
			}
		})
	}

	t.Run("a mint that returns an expired certificate", func(t *testing.T) {
		s := New(Credential{Mode: ModeMTLS}, func() (Credential, error) { return MTLSCredential(expired, far), nil })
		if cred, _, err := s.Ready(); !errors.Is(err, ErrCertificateExpired) || cred.Usable() {
			t.Errorf("Ready = %+v, %v; want ErrCertificateExpired and nothing", cred, err)
		}
	})
}

// TestCooldownIsCheckedInsideTheSharedMint: a proactive caller that passed
// EnsureFreshErr's cooldown check before another caller's renewal failed does
// not renew again once it enters the shared mint (sol 4). The interleaving is
// forced: B stops after its cooldown check, A runs a failed renewal (which
// records the cooldown), then B goes on. Negative control: with the clock
// past the cooldown when B goes on, B renews.
func TestCooldownIsCheckedInsideTheSharedMint(t *testing.T) {
	for _, tc := range []struct {
		name      string
		pastAfter bool // the clock moves past the cooldown before B goes on
		wantMints int32
	}{
		{"within the cooldown: one renewal", false, 1},
		{"after the cooldown (control): B renews", true, 2},
	} {
		t.Run(tc.name, func(t *testing.T) {
			now := time.Now()
			var clock atomic.Int64
			clock.Store(now.UnixNano())
			defer SetClockForTest(func() time.Time { return time.Unix(0, clock.Load()) })()
			_, valid := leafCert(t, now.Add(time.Hour)) // inside the refresh window
			mintErr := errors.New("ssh: connect to host: operation timed out")
			var mints atomic.Int32
			s := New(MTLSCredential(valid, now.Add(time.Hour)), func() (Credential, error) {
				mints.Add(1)
				return Credential{}, mintErr
			})

			bWaiting, release := make(chan struct{}), make(chan struct{})
			var calls atomic.Int32
			orig := beforeSharedMint
			t.Cleanup(func() { beforeSharedMint = orig })
			beforeSharedMint = func() {
				if calls.Add(1) == 1 { // B: past its cooldown check, not yet in the mint
					close(bWaiting)
					<-release
				}
			}
			bDone := make(chan error, 1)
			go func() { bDone <- s.EnsureFreshErr() }()
			<-bWaiting
			if err := s.EnsureFreshErr(); !errors.Is(err, mintErr) { // A
				t.Fatalf("A's EnsureFreshErr = %v, want the renewal's error", err)
			}
			if tc.pastAfter {
				clock.Store(now.Add(RenewalCooldown + time.Second).UnixNano())
			}
			close(release)
			if err := <-bDone; !errors.Is(err, mintErr) {
				t.Errorf("B's EnsureFreshErr = %v, want the renewal's error", err)
			}
			if got := mints.Load(); got != tc.wantMints {
				t.Errorf("mints = %d, want %d", got, tc.wantMints)
			}
		})
	}
}

// TestReadyNeverReturnsACertificateRejectedAfterItsCheck: a rejection recorded
// between Ready's freshness check and its snapshot is not ignored (sol r2
// finding 3). The interleaving is forced: right after the check passes for
// generation G, another caller's Reject(G) runs and its renewal fails. Ready
// does not return G's certificate: it checks again, which renews under the
// rejection's rules, and returns that renewal's error, or its certificate
// when it succeeds. Negative control: with no rejection in the window, the
// held certificate is returned with no renewal.
func TestReadyNeverReturnsACertificateRejectedAfterItsCheck(t *testing.T) {
	now := time.Now()
	_, valid := leafCert(t, now.Add(24*time.Hour)) // far from expiry: the check passes with no mint
	_, renewed := leafCert(t, now.Add(48*time.Hour))
	mintErr := errors.New("ssh exited 255: operation timed out")

	for _, tc := range []struct {
		name      string
		reject    bool
		mints     []error // each renewal's outcome in turn; nil returns the renewed certificate
		wantErr   error
		wantCert  *tls.Certificate
		wantMints int32
	}{
		{"rejected in the window, the renewal fails", true, []error{mintErr, mintErr}, mintErr, nil, 2},
		{"rejected in the window, the renewal succeeds", true, []error{mintErr, nil}, nil, renewed, 2},
		{"no rejection (control)", false, nil, nil, valid, 0},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var mints atomic.Int32
			s := New(MTLSCredential(valid, now.Add(24*time.Hour)), func() (Credential, error) {
				n := int(mints.Add(1))
				if n > len(tc.mints) || tc.mints[n-1] != nil {
					return Credential{}, mintErr
				}
				return MTLSCredential(renewed, now.Add(48*time.Hour)), nil
			})
			_, g := s.Current()

			var fired atomic.Bool
			orig := afterEnsureFresh
			t.Cleanup(func() { afterEnsureFresh = orig })
			afterEnsureFresh = func() {
				if tc.reject && fired.CompareAndSwap(false, true) {
					if _, err := s.Reject(g); !errors.Is(err, mintErr) {
						t.Errorf("the racing Reject = %v, want its renewal's error", err)
					}
				}
			}

			cred, _, err := s.Ready()
			if tc.wantErr != nil {
				if !errors.Is(err, tc.wantErr) || cred.Usable() {
					t.Errorf("Ready = %v, %v; want %v and nothing", cred.ClientCertificate(), err, tc.wantErr)
				}
			} else if err != nil || cred.ClientCertificate() != tc.wantCert {
				t.Errorf("Ready = %v, %v; want the certificate %v", cred.ClientCertificate(), err, tc.wantCert)
			}
			if got := mints.Load(); got != tc.wantMints {
				t.Errorf("mints = %d, want %d", got, tc.wantMints)
			}
		})
	}

	// A Source that cannot renew keeps no rejected certificate to present.
	t.Run("a rejected certificate a Source cannot renew", func(t *testing.T) {
		s := New(MTLSCredential(valid, now.Add(24*time.Hour)), nil)
		_, g := s.Current()
		if _, err := s.Reject(g); !errors.Is(err, ErrStatic) {
			t.Fatalf("Reject = %v, want ErrStatic", err)
		}
		if cred, _, err := s.Ready(); !errors.Is(err, ErrCertificateRejected) || cred.Usable() {
			t.Errorf("Ready = %v, %v; want ErrCertificateRejected and nothing", cred.ClientCertificate(), err)
		}
	})
}
