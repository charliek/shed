package clienttoken

import (
	"errors"
	"strconv"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

func TestNeedsRefresh(t *testing.T) {
	now := time.Unix(1_700_000_000, 0)
	tests := []struct {
		name      string
		expiresAt time.Time
		want      bool
	}{
		{"zero expiry (open server) never refreshes", time.Time{}, false},
		{"far-future expiry does not refresh", now.Add(24 * time.Hour), false},
		{"within the refresh window refreshes", now.Add(time.Hour), true},
		{"exactly at the window edge refreshes", now.Add(RefreshWindow), true},
		{"expired refreshes", now.Add(-time.Minute), true},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if got := needsRefresh(tt.expiresAt, now); got != tt.want {
				t.Errorf("needsRefresh = %v, want %v", got, tt.want)
			}
		})
	}
}

// countingRefresh returns a refresh callback that mints certificates marked
// "tokN" and counts invocations.
func countingRefresh(count *int32, ttl time.Duration) func() (Credential, error) {
	return func() (Credential, error) {
		n := atomic.AddInt32(count, 1)
		return named("tok"+strconv.Itoa(int(n)), time.Now().Add(ttl)), nil
	}
}

// named is a certificate credential whose marker (certMarker) identifies it,
// the way a test tells one generation's credential from another's.
func named(marker string, expiresAt time.Time) Credential {
	return MTLSCredential(certFor(marker), expiresAt)
}

// held is the marker of the certificate s holds now ("" for none).
func held(s *Source) string {
	return certMarker(s.ClientCertificate())
}

// gen returns the source's current generation, for the prevGen argument.
func gen(s *Source) uint64 {
	_, g := s.Current()
	return g
}

// TestNoneSourceNeverMints: an open entry's Source holds nothing, presents
// nothing, never mints, and lets a request go out with nothing (Ready).
func TestNoneSourceNeverMints(t *testing.T) {
	s := None()
	if s.Refreshable() {
		t.Error("an open source must not be refreshable")
	}
	if !s.IsOpen() {
		t.Error("None is not open")
	}
	s.EnsureFresh() // no-op
	if cred, _ := s.Current(); cred.Usable() || s.ClientCertificate() != nil {
		t.Errorf("an open source holds a credential: %+v", cred)
	}
	cred, err := s.Refresh(gen(s))
	if !errors.Is(err, ErrStatic) {
		t.Errorf("Refresh on open: err = %v, want ErrStatic", err)
	}
	if cred.Usable() {
		t.Errorf("Refresh on open returned a credential: %+v", cred)
	}
	ready, _, err := s.Ready()
	if err != nil || ready.Usable() {
		t.Errorf("Ready on open = %+v, %v; want nothing and no error", ready, err)
	}
}

func TestEnsureFreshWithinWindowMintsOnce(t *testing.T) {
	var count int32
	// Expiry inside the window ⇒ EnsureFresh should mint.
	s := New(named("old", time.Now().Add(time.Hour)), countingRefresh(&count, 24*time.Hour))
	s.EnsureFresh()
	if got := atomic.LoadInt32(&count); got != 1 {
		t.Fatalf("mint count = %d, want 1", got)
	}
	if held(s) != "tok1" {
		t.Errorf("certificate = %q, want tok1", held(s))
	}
	// Now far from expiry ⇒ a second EnsureFresh must NOT mint again.
	s.EnsureFresh()
	if got := atomic.LoadInt32(&count); got != 1 {
		t.Errorf("mint count = %d after fresh EnsureFresh, want 1 (no re-mint)", got)
	}
}

func TestEnsureFreshFarFromExpiryDoesNotMint(t *testing.T) {
	var count int32
	s := New(named("old", time.Now().Add(24*time.Hour)), countingRefresh(&count, 24*time.Hour))
	s.EnsureFresh()
	if got := atomic.LoadInt32(&count); got != 0 {
		t.Errorf("mint count = %d, want 0 (far from expiry)", got)
	}
	if held(s) != "old" {
		t.Errorf("certificate = %q, want old (unchanged)", held(s))
	}
}

func TestEnsureFreshZeroExpiryDoesNotMint(t *testing.T) {
	var count int32
	// Refreshable but zero expiry: proactive refresh must not fire.
	s := New(named("old", time.Time{}), countingRefresh(&count, 24*time.Hour))
	s.EnsureFresh()
	if got := atomic.LoadInt32(&count); got != 0 {
		t.Errorf("mint count = %d, want 0 (zero expiry)", got)
	}
}

// TestCredentialUsable pins the predicate EnsureFresh uses to decide "we hold
// nothing — mint before the first request". It is deliberately about the
// PAYLOAD, not the mode: a recorded mode with its material missing is exactly
// as unpresentable as no credential at all.
func TestCredentialUsable(t *testing.T) {
	tests := []struct {
		name string
		cred Credential
		want bool
	}{
		{"a certificate is usable", MTLSCredential(certFor("c1"), time.Now()), true},
		{"the zero credential holds nothing", Credential{}, false},
		{"mtls with no certificate holds nothing", Credential{Mode: ModeMTLS}, false},
		{"a certificate recorded under no mode is not presentable", Credential{Cert: certFor("c1")}, false},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if got := tt.cred.Usable(); got != tt.want {
				t.Errorf("Usable = %v, want %v", got, tt.want)
			}
		})
	}
}

// TestEnsureFreshWithNoCredentialMints is the state-machine gap that made a
// credential-less config entry fail forever: a Source that CAN mint but holds
// nothing has no expiry to be near, so an expiry-only proactive check never
// fires — and, holding nothing, it also has no credential for a server to
// reject, so the reactive path has nothing to trigger on either. It must mint
// up front.
func TestEnsureFreshWithNoCredentialMints(t *testing.T) {
	tests := []struct {
		name    string
		initial Credential
	}{
		{"no credential at all (entry stripped by an older client)", Credential{}},
		{"mtls mode with no certificate (credential files gone)", Credential{Mode: ModeMTLS}},
		{"mtls mode with no certificate and a far-future expiry", Credential{Mode: ModeMTLS, ExpiresAt: time.Now().Add(24 * time.Hour)}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			var count int32
			s := New(tt.initial, countingRefresh(&count, 24*time.Hour))
			s.EnsureFresh()
			if got := atomic.LoadInt32(&count); got != 1 {
				t.Fatalf("mint count = %d, want 1 (the source held nothing to present)", got)
			}
			if held(s) != "tok1" {
				t.Errorf("certificate = %q, want tok1", held(s))
			}
			// And exactly once: the minted credential is usable and far from
			// expiry, so a second call must be a no-op rather than an SSH
			// round-trip per client construction.
			s.EnsureFresh()
			if got := atomic.LoadInt32(&count); got != 1 {
				t.Errorf("mint count = %d after a successful mint, want 1", got)
			}
		})
	}
}

// TestEnsureFreshWithNoCredentialStaysStatic: an open entry holds nothing
// either, and must NOT pay a mint for it. The gate is the refresh callback (an
// open Source has none), not the credential.
func TestEnsureFreshWithNoCredentialStaysStatic(t *testing.T) {
	s := None()
	if s.Refreshable() {
		t.Fatal("an open source must not be refreshable")
	}
	s.EnsureFresh() // must not panic, must not mint
	if cred, _ := s.Current(); cred.Usable() {
		t.Errorf("an open-server source acquired a credential: %+v", cred)
	}
}

func TestRefreshMintsAndUpdatesExpiry(t *testing.T) {
	var count int32
	exp := time.Now().Add(24 * time.Hour)
	s := New(named("old", time.Now().Add(time.Hour)), func() (Credential, error) {
		atomic.AddInt32(&count, 1)
		return named("new", exp), nil
	})
	cred, err := s.Refresh(gen(s))
	if err != nil {
		t.Fatalf("Refresh: %v", err)
	}
	if certMarker(cred.Cert) != "new" || held(s) != "new" {
		t.Errorf("certificate = %q / %q, want new", certMarker(cred.Cert), held(s))
	}
	if !s.ExpiresAt().Equal(exp) {
		t.Errorf("expiry = %v, want %v (updated on refresh)", s.ExpiresAt(), exp)
	}
	if got := atomic.LoadInt32(&count); got != 1 {
		t.Errorf("mint count = %d, want 1", got)
	}
}

func TestRefreshGenerationAware(t *testing.T) {
	var count int32
	s := New(named("old", time.Now().Add(time.Hour)), countingRefresh(&count, 24*time.Hour))
	gen0 := gen(s)
	// First auth failure at generation 0 ⇒ mints (the certificate becomes tok1).
	if _, err := s.Refresh(gen0); err != nil {
		t.Fatal(err)
	}
	// A second, stale auth failure that still names generation 0 must NOT
	// re-mint; it should observe the already-advanced credential.
	cred, err := s.Refresh(gen0)
	if err != nil {
		t.Fatal(err)
	}
	if certMarker(cred.Cert) != "tok1" {
		t.Errorf("stale Refresh returned %q, want the current tok1", certMarker(cred.Cert))
	}
	if got := atomic.LoadInt32(&count); got != 1 {
		t.Errorf("mint count = %d, want 1 (generation-aware, no double mint)", got)
	}
}

func TestRefreshError(t *testing.T) {
	sentinel := errors.New("mint boom")
	s := New(named("old", time.Now().Add(time.Hour)), func() (Credential, error) {
		return Credential{}, sentinel
	})
	if _, err := s.Refresh(gen(s)); !errors.Is(err, sentinel) {
		t.Errorf("Refresh err = %v, want the mint error", err)
	}
	if held(s) != "old" {
		t.Errorf("certificate = %q, want old (unchanged after a failed mint)", held(s))
	}
}

// TestRejectFailedMintDisqualifiesTheCredential pins the reactive-rejection
// contract (whole-branch review blocker 4): after the server refuses a
// credential and the replacement mint FAILS, EnsureFreshErr must stop
// vouching for the rejected-but-locally-unexpired credential — it re-attempts
// the mint and surfaces the mint error, instead of letting a retry silently
// re-send what the server just refused.
func TestRejectFailedMintDisqualifiesTheCredential(t *testing.T) {
	sentinel := errors.New("ssh mint down")
	var mints int32
	s := New(named("rejected", time.Now().Add(24*time.Hour)), func() (Credential, error) {
		atomic.AddInt32(&mints, 1)
		return Credential{}, sentinel
	})

	// Sanity: far-from-expiry credential passes EnsureFreshErr before the
	// rejection — the disqualification below is Reject's doing, not expiry's.
	if err := s.EnsureFreshErr(); err != nil {
		t.Fatalf("EnsureFreshErr before rejection: %v", err)
	}

	if _, err := s.Reject(gen(s)); !errors.Is(err, sentinel) {
		t.Fatalf("Reject err = %v, want the mint error", err)
	}
	// The credential itself survives — presenting something the server might
	// still accept beats presenting nothing.
	if held(s) != "rejected" {
		t.Errorf("certificate = %q, want the surviving rejected credential", held(s))
	}
	// But EnsureFreshErr no longer vouches for it: it re-attempts the mint
	// and surfaces the error.
	if err := s.EnsureFreshErr(); !errors.Is(err, sentinel) {
		t.Errorf("EnsureFreshErr after rejection = %v, want the mint error surfaced", err)
	}
	if got := atomic.LoadInt32(&mints); got != 2 {
		t.Errorf("mint attempts = %d, want 2 (Reject + the re-attempt)", got)
	}
}

// TestRejectRecoversOnNextSuccessfulMint: the rejection mark clears when a
// mint succeeds, restoring the EnsureFreshErr fast path.
func TestRejectRecoversOnNextSuccessfulMint(t *testing.T) {
	var mints int32
	fail := int32(1)
	s := New(named("rejected", time.Now().Add(24*time.Hour)), func() (Credential, error) {
		atomic.AddInt32(&mints, 1)
		if atomic.LoadInt32(&fail) == 1 {
			return Credential{}, errors.New("ssh mint down")
		}
		return named("fresh", time.Now().Add(24*time.Hour)), nil
	})

	if _, err := s.Reject(gen(s)); err == nil {
		t.Fatal("Reject should fail while the minter is down")
	}
	atomic.StoreInt32(&fail, 0) // SSH is back
	if err := s.EnsureFreshErr(); err != nil {
		t.Fatalf("EnsureFreshErr with the minter back: %v", err)
	}
	if held(s) != "fresh" {
		t.Errorf("certificate = %q, want fresh", held(s))
	}
	// The mark is cleared: no further mint on the next check.
	before := atomic.LoadInt32(&mints)
	if err := s.EnsureFreshErr(); err != nil {
		t.Fatalf("EnsureFreshErr after recovery: %v", err)
	}
	if got := atomic.LoadInt32(&mints); got != before {
		t.Errorf("mint attempts advanced %d→%d after recovery, want no further mints", before, got)
	}
}

// TestRefreshFailureDoesNotDisqualify: a PROACTIVE refresh failing says
// nothing about the credential it would have replaced — the server may still
// accept it happily, so EnsureFreshErr keeps its fast path.
func TestRefreshFailureDoesNotDisqualify(t *testing.T) {
	calls := int32(0)
	s := New(named("current", time.Now().Add(24*time.Hour)), func() (Credential, error) {
		atomic.AddInt32(&calls, 1)
		return Credential{}, errors.New("transient")
	})
	if _, err := s.Refresh(gen(s)); err == nil {
		t.Fatal("Refresh should surface the mint error")
	}
	if err := s.EnsureFreshErr(); err != nil {
		t.Errorf("EnsureFreshErr after a failed PROACTIVE refresh = %v, want nil (credential not rejected)", err)
	}
	if got := atomic.LoadInt32(&calls); got != 1 {
		t.Errorf("mint attempts = %d, want 1 (no forced re-mint)", got)
	}
}

// TestRejectStaleGenerationDoesNotDisqualify: a caller whose rejection lost
// the race against a concurrent successful re-mint must not poison the NEW
// credential's standing.
func TestRejectStaleGenerationDoesNotDisqualify(t *testing.T) {
	s := New(named("old", time.Now().Add(time.Hour)), func() (Credential, error) {
		return named("new", time.Now().Add(24*time.Hour)), nil
	})
	gen0 := gen(s)
	if _, err := s.Refresh(gen0); err != nil { // concurrent re-mint already advanced
		t.Fatal(err)
	}
	// The stale rejection names gen0; the current credential is gen1.
	if _, err := s.Reject(gen0); err != nil {
		t.Fatalf("stale Reject should observe the advanced credential, got %v", err)
	}
	if err := s.EnsureFreshErr(); err != nil {
		t.Errorf("EnsureFreshErr = %v, want nil (new credential not marked rejected)", err)
	}
}

// TestRejectLosingTheMintRaceDoesNotPoisonTheFreshCredential exercises the
// gen-guard in Reject's marking branch. The production interleaving it stands
// in for is two SEQUENTIAL singleflight batches: caller A's Reject(gen0) mint
// fails and its batch completes; caller B's Refresh(gen0) then starts a NEW
// batch that mints successfully (gen→1) — all before A, which is off the
// lock between its batch returning and its marking, acquires mu. The
// white-box mutation inside the failing callback (which runs without mu
// held) reproduces that timing deterministically. The FRESH credential must
// not inherit A's stale rejection. Without the locked `gen == prevGen` guard
// this test fails: EnsureFreshErr would re-mint and surface an error against
// a perfectly good credential.
func TestRejectLosingTheMintRaceDoesNotPoisonTheFreshCredential(t *testing.T) {
	var s *Source
	var mints int32
	s = New(named("rejected", time.Now().Add(time.Hour)), func() (Credential, error) {
		atomic.AddInt32(&mints, 1)
		// A concurrent mint lands while this one is failing.
		s.mu.Lock()
		s.cred = named("fresh", time.Now().Add(24*time.Hour))
		s.gen++
		s.credRejected = false
		s.mu.Unlock()
		return Credential{}, errors.New("this mint failed")
	})

	if _, err := s.Reject(gen(s)); err == nil {
		t.Fatal("Reject should surface its own mint failure")
	}
	if held(s) != "fresh" {
		t.Fatalf("certificate = %q, want the concurrently-minted fresh one", held(s))
	}
	if err := s.EnsureFreshErr(); err != nil {
		t.Errorf("EnsureFreshErr = %v, want nil (the fresh credential must not carry the stale rejection)", err)
	}
	if got := atomic.LoadInt32(&mints); got != 1 {
		t.Errorf("mint attempts = %d, want 1 (no forced re-mint of the fresh credential)", got)
	}
}

// TestRefreshConcurrentCoalesces fires many goroutines that all 401 with the same
// prev certificate; singleflight + the generation check must yield exactly one mint.
// Run with -race for the concurrency guarantee.
func TestRefreshConcurrentCoalesces(t *testing.T) {
	var count int32
	release := make(chan struct{})
	s := New(named("old", time.Now().Add(time.Hour)), func() (Credential, error) {
		atomic.AddInt32(&count, 1)
		<-release // hold the mint open so concurrent callers pile onto singleflight
		return named("new", time.Now().Add(24*time.Hour)), nil
	})
	gen0 := gen(s)

	const n = 16
	var wg sync.WaitGroup
	toks := make([]string, n)
	for i := 0; i < n; i++ {
		wg.Add(1)
		go func(i int) {
			defer wg.Done()
			cred, err := s.Refresh(gen0)
			if err != nil {
				t.Errorf("goroutine %d: %v", i, err)
				return
			}
			toks[i] = certMarker(cred.Cert)
		}(i)
	}
	// Let the goroutines enter Refresh, then release the single in-flight mint.
	time.Sleep(20 * time.Millisecond)
	close(release)
	wg.Wait()

	if got := atomic.LoadInt32(&count); got != 1 {
		t.Errorf("mint count = %d, want 1 (coalesced)", got)
	}
	for i, tok := range toks {
		if tok != "new" {
			t.Errorf("goroutine %d got %q, want new", i, tok)
		}
	}
}

// TestRefreshDifferentGenerationsDoNotCoalesce proves a stale-generation caller
// cannot starve a current-generation mint. While a current-gen mint (prev==cur)
// is in flight, a stale caller (prev != cur) must return the current certificate
// immediately without blocking on — or coalescing with — that mint. (This fails
// against a constant singleflight key, which would coalesce the two.)
func TestRefreshDifferentGenerationsDoNotCoalesce(t *testing.T) {
	var count int32
	var once sync.Once
	mintStarted := make(chan struct{})
	release := make(chan struct{})
	s := New(named("cur", time.Now().Add(time.Hour)), func() (Credential, error) {
		atomic.AddInt32(&count, 1)
		once.Do(func() { close(mintStarted) })
		<-release
		return named("minted", time.Now().Add(24*time.Hour)), nil
	})
	gen0 := gen(s)

	curDone := make(chan string, 1)
	go func() { c, _ := s.Refresh(gen0); curDone <- certMarker(c.Cert) }() // current gen → mints (blocks)
	<-mintStarted                                                          // mint is in flight

	staleDone := make(chan string, 1)
	// A DIFFERENT (already-superseded) generation must not coalesce onto it.
	go func() { c, _ := s.Refresh(gen0 + 99); staleDone <- certMarker(c.Cert) }()
	select {
	case tok := <-staleDone:
		if tok != "cur" {
			t.Errorf("stale caller got %q, want cur (no mint, no coalesce)", tok)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("stale caller blocked on the in-flight current-gen mint — generations coalesced")
	}

	close(release)
	if tok := <-curDone; tok != "minted" {
		t.Errorf("current caller got %q, want minted", tok)
	}
	if got := atomic.LoadInt32(&count); got != 1 {
		t.Errorf("mint count = %d, want 1", got)
	}
}

// TestEnsureFreshAndRefreshRace exercises proactive + reactive paths together
// under -race with no assertion beyond "no data race / no panic".
func TestEnsureFreshAndRefreshRace(t *testing.T) {
	var count int32
	s := New(named("old", time.Now().Add(time.Hour)), countingRefresh(&count, time.Hour))
	var wg sync.WaitGroup
	for i := 0; i < 24; i++ {
		wg.Add(1)
		go func(i int) {
			defer wg.Done()
			if i%2 == 0 {
				s.EnsureFresh()
			} else {
				_, _ = s.Refresh(gen(s))
			}
			_ = held(s)
			_ = s.ExpiresAt()
		}(i)
	}
	wg.Wait()
}
