// Package clienttoken holds the credential a shed client presents to a
// shed-server and transparently re-mints it. It is shared by every in-tree
// client that talks to a server: the CLI API client and the tunnel Connect
// client.
//
// A stored entry has exactly two usable modes (config.ServerEntry.Mode), and a
// Source serves each:
//
//	mtls — a client certificate, enrolled over SSH and re-minted near expiry
//	       (New); a request is never dispatched without one (Ready).
//	open — nothing at all, never minted (None).
//
// An entry with any other mode is refused before a Source is built for it
// (Refused).
//
// Refresh is proactive (before expiry) and reactive (on an auth-shaped
// failure), generation-aware, and coalesced so concurrent callers mint at most
// once. The actual SSH mint + optional persist lives in the caller, keeping
// this package a near-leaf (crypto/tls for the certificate type, and nothing
// else from the tree).
package clienttoken

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"strconv"
	"sync"
	"time"

	"golang.org/x/sync/singleflight"
)

// ModeMTLS is the mode of a client-certificate credential. It mirrors the
// server's config.AuthModeMTLS / sdk.AuthModeMTLS literal, the one shape a
// bootstrap returns.
const ModeMTLS = "mtls"

// RefreshWindow is how long before expiry a credential is proactively re-minted
// by EnsureFresh, so a request never races the expiry. It is a fixed threshold,
// not derived from the TTL: a cert_ttl at or below it makes EnsureFresh
// re-mint eagerly (up to once per call) — still correct, and reactive Refresh
// covers expiry regardless — but the default cert_ttl (24h) sits far above it,
// so in normal operation a credential is re-minted at most once, within its
// final 2h. The same window governs client certificates, whose TTL is the same
// auth.cert_ttl knob.
const RefreshWindow = 2 * time.Hour

// RenewalCooldown is how long a Source waits, after a proactive renewal that
// failed, before it runs another, while the certificate it holds is still
// valid and not rejected. Without it every request in the renewal window
// would run the SSH bootstrap first (each up to its own timeout) while that
// keeps failing. A Source holding nothing usable always mints.
const RenewalCooldown = time.Minute

// ErrStatic is returned by Refresh when the Source has no refresh callback (an
// open entry, or a certificate checked once and never re-minted). Callers use
// it — or, preferably, a prior Refreshable() check — to know an auth failure
// must not be retried.
var ErrStatic = errors.New("clienttoken: source has no refresh callback")

// ErrNoCertificate is Ready's error for a Source that must present a client
// certificate and holds none, when no mint ran that could say why (a Source
// with no refresh callback).
var ErrNoCertificate = errors.New("no client certificate to present; no request was sent")

// ErrCertificateExpired is Ready's error when the certificate held is past its
// leaf's own NotAfter and nothing replaced it (a Source that cannot mint, or a
// mint that returned no error and nothing valid): an expired certificate is
// never presented, and no request was sent.
var ErrCertificateExpired = errors.New("the client certificate held has expired; no request was sent")

// ErrCertificateRejected is Ready's error when the certificate held was
// rejected by the server and nothing replaced it, and no renewal could say
// why (a Source that cannot mint): a rejected certificate is not presented
// again, and no request was sent.
var ErrCertificateRejected = errors.New("the client certificate held was rejected by the server; no request was sent")

// Refusal is implemented by an error that ends a Source for good: the entry the
// Source was built from must not be used at all (its stored certificate is for
// another user, or the server issued a certificate for a user the entry is not
// held to). This package cannot import the type that carries the details, so it
// recognizes it by this method alone.
//
// A Source that meets one never mints again in this process. It stops
// presenting anything — every later request fails with the same refusal,
// before any connection is made — unless the refusal came from a proactive
// refresh while the credential it holds is still valid for the entry's user
// (see EnsureFreshErr), in which case it presents that credential until it is
// no longer valid, and then ends.
type Refusal interface {
	error
	// EntryRefusal marks the error; it does nothing.
	EntryRefusal()
}

// IsRefusal reports whether err is, or wraps, a Refusal.
func IsRefusal(err error) bool {
	var r Refusal
	return errors.As(err, &r)
}

// timeNow is the clock the refusal decisions read (whether a held credential is
// still valid). A var so a test can move it past a certificate's NotAfter.
var timeNow = time.Now

// SetClockForTest replaces the clock the refusal decisions read (whether a
// kept certificate is still valid) and returns the function that puts the real
// one back. It is a test seam for packages that drive a Source through a
// client (cmd/shed); nothing outside a test calls it.
func SetClockForTest(now func() time.Time) (restore func()) {
	orig := timeNow
	timeNow = now
	return func() { timeNow = orig }
}

// SetBeforeSharedMintForTest sets the hook that runs as a caller is about to
// start or join the shared mint (a renewal, including one another caller is
// already running), and returns the function that puts the previous one back.
// It is a test seam for packages that drive a Source through a client (a test
// that must know a request is waiting on a running renewal); nothing outside a
// test calls it.
func SetBeforeSharedMintForTest(fn func()) (restore func()) {
	orig := beforeSharedMint
	beforeSharedMint = fn
	return func() { beforeSharedMint = orig }
}

// afterEnsureFresh, when set, runs in Ready between its freshness check and
// its snapshot of the held credential: the window in which another caller's
// rejection can land. Test-only; nil in production.
var afterEnsureFresh func()

// beforeSharedMint, when set, runs in refreshGen after its generation check
// and before it enters the shared mint: the window in which another caller's
// failed renewal can record a cooldown. Test-only; nil in production.
var beforeSharedMint func()

// afterSharedMint, when set, runs in refreshGen right after the shared mint
// returns to a caller and before that caller does anything else: the window in
// which a refusal must already be recorded. Test-only; nil in production.
var afterSharedMint func()

// heldInvalidation is implemented by a Refusal that also withdraws the
// credential the Source already holds, not only the replacement it was
// minting: the entry's recorded user changed under the caller (another
// process re-enrolled it for another user), or the entry's files and its
// recorded user may now disagree. Such a refusal ends the Source at once,
// however valid the held credential still is.
type heldInvalidation interface {
	InvalidatesHeld() bool
}

// invalidatesHeld reports whether err is, or wraps, a Refusal that withdraws
// the held credential too (heldInvalidation).
func invalidatesHeld(err error) bool {
	var h heldInvalidation
	return errors.As(err, &h) && h.InvalidatesHeld()
}

// stillValid reports whether cred may still be presented at now, judged from
// the certificate itself: the NotAfter of the leaf actually held (never the
// cached ExpiresAt, which is a scheduling hint recorded beside it and can be
// stale or wrong). No certificate, or one whose leaf cannot be read, is not
// valid.
func stillValid(cred Credential, now time.Time) bool {
	c := cred.ClientCertificate()
	if c == nil {
		return false
	}
	leaf := c.Leaf
	if leaf == nil {
		if len(c.Certificate) == 0 {
			return false
		}
		parsed, err := x509.ParseCertificate(c.Certificate[0])
		if err != nil {
			return false
		}
		leaf = parsed
	}
	return now.Before(leaf.NotAfter)
}

// Credential is one minted authentication credential: a client certificate,
// plus when it expires.
//
// The zero value is "no credential" (an open entry): Mode is empty, and
// ClientCertificate returns nil.
type Credential struct {
	// Mode is ModeMTLS, or "" for no credential at all.
	Mode string
	// Cert is the client certificate, already assembled for the TLS stack
	// (leaf + private key). Meaningful only when Mode is ModeMTLS. Treated as
	// immutable once stored: it is handed to concurrent handshakes by pointer.
	Cert *tls.Certificate
	// ExpiresAt is when the credential stops being accepted. Zero means "never
	// proactively re-mint".
	ExpiresAt time.Time
}

// MTLSCredential builds a client-certificate credential.
func MTLSCredential(cert *tls.Certificate, expiresAt time.Time) Credential {
	return Credential{Mode: ModeMTLS, Cert: cert, ExpiresAt: expiresAt}
}

// ClientCertificate returns the certificate to present at a TLS handshake, or
// nil when this credential is not a certificate.
func (c Credential) ClientCertificate() *tls.Certificate {
	if c.Mode != ModeMTLS {
		return nil
	}
	return c.Cert
}

// Usable reports whether this credential has a certificate to present.
//
// The zero Credential is NOT usable, and neither is an mtls credential with no
// certificate (the shape a stored entry degrades to when its certificate files
// are gone). A Source that must present a certificate never dispatches a
// request without one (Ready).
//
// It is what EnsureFresh keys the "mint before the first request" decision on,
// because expiry alone cannot express it: a credential we never had has no
// expiry to be near.
func (c Credential) Usable() bool {
	return c.ClientCertificate() != nil
}

// Source is a concurrency-safe holder for the current Credential, with an
// optional refresh callback. The zero value is not usable; construct with New,
// None or Refused.
type Source struct {
	mu   sync.Mutex
	cred Credential
	// open says this is an open entry's Source (None): it holds and presents
	// nothing, never mints, and Ready lets a request go out with nothing.
	// Every other Source must present a client certificate.
	open bool
	// gen counts credential generations: a certificate has no natural string
	// form to compare, so a monotonic counter is the identity a caller hands
	// back to Refresh.
	gen uint64
	// refresh mints a new credential. nil ⇒ static: the credential never
	// changes. It is invoked without the mutex held, at most once per coalesced
	// batch (see Refresh).
	refresh func() (Credential, error)
	sf      singleflight.Group
	// credRejected records that the server REFUSED the credential of the
	// current generation (Reject). It is set before the replacement mint
	// runs, so no request takes the refused credential while the mint is in
	// flight. While set, EnsureFreshErr stops treating the credential as
	// fresh (a caller joins the running mint, or starts one) and Ready never
	// returns it. Cleared only when a mint advances the generation: a failed
	// mint leaves it set. Only meaningful for the generation it was set
	// against — both writes hold mu and check gen.
	credRejected bool
	// refused, when set, is the terminal state: the entry must not be used.
	// It is set at construction (Refused) or by a mint whose error is a
	// Refusal, and never cleared. While set the Source presents nothing and
	// never calls refresh. Guarded by mu.
	refused error
	// kept, when set, is a REFUSED REPLACEMENT: a proactive refresh was
	// refused (the server issued a certificate for another user) while the
	// credential held was still valid for the entry's user, so that
	// credential stays in use. It is never minted past: no later call runs
	// refresh again (each would ssh and be refused the same way). Once the
	// held credential is no longer valid, or the server rejects it (a
	// reactive Refresh), kept becomes the terminal refusal. Guarded by mu;
	// set only inside the shared mint (refreshGen), never cleared.
	kept error
	// cooldownUntil and cooldownErr record a failed PROACTIVE renewal of
	// generation cooldownGen while the held credential was still valid and
	// not rejected: until cooldownUntil, EnsureFreshErr returns cooldownErr
	// without minting again, as long as the generation is unchanged and the
	// held credential is still valid and not rejected (RenewalCooldown).
	// Guarded by mu; set only inside the shared mint (refreshGen).
	cooldownUntil time.Time
	cooldownGen   uint64
	cooldownErr   error
}

// New returns a Source that must present a client certificate, seeded with
// initial and re-minted by refresh. A nil refresh yields a Source that never
// mints: it presents initial's certificate, or no request is sent (Ready).
func New(initial Credential, refresh func() (Credential, error)) *Source {
	return &Source{cred: initial, refresh: refresh}
}

// None returns an open entry's Source: it holds nothing, presents nothing,
// never mints, and never runs ssh.
func None() *Source {
	return &Source{open: true}
}

// Refused returns a Source in the terminal state: it holds no credential, has
// no refresh, never runs ssh, and Err returns err. Every caller checks Err
// before it connects, so a request built on it fails before any dial.
func Refused(err error) *Source {
	return &Source{refused: err}
}

// Err returns the refusal that ended this Source, or nil while it is usable.
//
// It is the check every request path makes before it sends or dials (the CLI's
// sendWithReauth, Ping and Status, its transport gate, the Connect client's
// every attempt, the handshake's CertificateFor), so it is also where a KEPT
// credential's expiry is noticed: each call reads the held leaf's validity,
// and once it is no longer valid the remembered refusal ends the Source. An
// expired kept certificate is therefore never sent or dialled with, whichever
// path comes next, not only after another EnsureFreshErr.
func (s *Source) Err() error {
	now := timeNow()
	s.mu.Lock()
	defer s.mu.Unlock()
	s.expireKeptLocked(now)
	return s.refused
}

// expireKeptLocked ends the Source with its kept refusal once the credential it
// kept is no longer valid at now (s.mu held).
func (s *Source) expireKeptLocked(now time.Time) {
	if s.refused == nil && s.kept != nil && !stillValid(s.cred, now) {
		s.refused = s.kept
	}
}

// refuse records err as the terminal state, unless one is already recorded.
func (s *Source) refuse(err error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.refused == nil {
		s.refused = err
	}
}

// Current returns the live credential and the generation it belongs to. The
// generation is what a caller hands back to Refresh after an auth failure, so a
// request that lost a race against a concurrent re-mint does not trigger a
// second one.
func (s *Source) Current() (Credential, uint64) {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.cred, s.gen
}

// ClientCertificate returns the current client certificate (nil when there is
// none). It is the function installed as tls.Config.GetClientCertificate's
// backing source, so it is called on every handshake from arbitrary goroutines.
func (s *Source) ClientCertificate() *tls.Certificate {
	cred, _ := s.Current()
	return cred.ClientCertificate()
}

// pinnedKey is the context key under which one request carries the exact
// Credential it captured. Unexported and of a private type, so nothing outside
// this package can set or collide with it.
type pinnedKey struct{}

// WithPinned returns a context that pins cred as THE credential for the request
// it is attached to.
//
// It exists because a request's certificate is fetched by the TLS stack during
// the handshake, at a DIFFERENT moment from the one at which the caller
// recorded its generation. A concurrent re-mint landing between the two means
// the generation a caller recorded is not the generation it sent, and the
// reactive retry then re-sends the credential the server just rejected
// (Refresh sees the recorded generation as stale and skips the mint).
//
// Pinning closes that window: the caller captures (credential, generation)
// once, atomically, and the handshake reads back the SAME captured value. The
// generation recorded is provably the generation transmitted.
//
// For an http.Transport dial the TLS handshake runs under the context of the
// request that triggered it, which is what makes the certificate half reachable
// — see Source.CertificateFor.
func WithPinned(ctx context.Context, cred Credential) context.Context {
	if ctx == nil {
		ctx = context.Background()
	}
	return context.WithValue(ctx, pinnedKey{}, cred)
}

// PinnedCredential returns the credential WithPinned attached to ctx, and
// whether there was one. A context with no pin (a background handshake, a
// pooled connection re-handshaking outside any request) reports false, and
// callers fall back to the Source's current credential.
func PinnedCredential(ctx context.Context) (Credential, bool) {
	if ctx == nil {
		return Credential{}, false
	}
	cred, ok := ctx.Value(pinnedKey{}).(Credential)
	return cred, ok
}

// CertificateFor is the per-handshake client-certificate source installed on a
// pinned TLS config (servertls.ClientCertSource). It prefers the credential
// pinned on the handshake's context — so a request presents the very
// certificate whose generation it recorded — and falls back to the Source's
// current credential when the handshake carries no pin.
//
// The fallback is not a corner case to be tolerated but the behavior that keeps
// a connection pool correct: a connection dialed for one request is reused by
// others, and a handshake that happens outside any pinned request must still
// present something usable.
func (s *Source) CertificateFor(ctx context.Context) *tls.Certificate {
	if s.Err() != nil {
		// A refused Source presents nothing, even for a request that pinned a
		// credential before the refusal landed. (Every caller checks Err before
		// it dials; this is the backstop.)
		return nil
	}
	if cred, ok := PinnedCredential(ctx); ok {
		return cred.ClientCertificate()
	}
	return s.ClientCertificate()
}

// Mode returns the current credential's mode (ModeMTLS, or "").
func (s *Source) Mode() string {
	cred, _ := s.Current()
	return cred.Mode
}

// ExpiresAt returns the current credential's expiry (zero for a static one).
// Used to seed a sibling Source from a freshly-refreshed one.
func (s *Source) ExpiresAt() time.Time {
	cred, _ := s.Current()
	return cred.ExpiresAt
}

// Refreshable reports whether this Source can re-mint. Callers gate their
// reactive retry on it, so a Source that cannot mint is never retried.
func (s *Source) Refreshable() bool {
	return s.refresh != nil
}

// needsRefresh reports whether a credential with the given expiry should be
// proactively re-minted: expiry is set (non-zero) and now is within
// RefreshWindow of it (or past it). A zero expiry never refreshes.
func needsRefresh(expiresAt, now time.Time) bool {
	if expiresAt.IsZero() {
		return false
	}
	return !now.Before(expiresAt.Add(-RefreshWindow))
}

// EnsureFresh proactively mints before the next request, in the two situations
// where letting the request go out as-is is known to fail:
//
//   - the current credential is within RefreshWindow of its expiry (or past it),
//     so the request would race expiry;
//   - the Source holds NOTHING usable at all (Credential.Usable is false) while
//     being able to mint. That is not a hypothetical: it is the state a stored
//     config entry degrades to when an older client rewrote it and dropped the
//     credential fields it did not understand, or when the credential files it
//     points at are gone. Expiry cannot express that case — a credential that was
//     never held has no expiry to be near — so it is checked separately, and
//     checking it here is what makes the recovery PROACTIVE rather than dependent
//     on a rejection that some request paths (streaming, long-timeout) have no
//     retry to act on.
//
// It is best-effort: a mint error leaves the existing credential in place (the
// reactive Refresh path surfaces errors to a real request). No-op for a Source
// with no refresh: an open entry holds nothing and has nothing to mint.
func (s *Source) EnsureFresh() { _ = s.EnsureFreshErr() }

// EnsureFreshErr is EnsureFresh with the mint error returned instead of
// dropped.
//
// The CLI genuinely does not want the error: it mints ahead of a command that
// will surface any real problem itself, and a warning there would be noise. A
// long-lived process does want it — a broker's bus client asks its credential
// source for something to present and has to be able to say WHY there is
// nothing, rather than silently sending an unauthenticated request and
// reporting the resulting 401 as the problem.
//
// nil means "there is a usable, non-expiring-soon credential now" — either
// because there already was one, or because this call minted it.
//
// A mint that fails with a Refusal ends the Source (Err) unless the credential
// it holds is still valid for the entry's user (stillValid: the leaf's own
// NotAfter, not the cached ExpiresAt) and the refusal does not withdraw it
// (heldInvalidation). A kept credential stays in use and the refusal is
// remembered: later calls return it WITHOUT minting again, until the held
// credential is no longer valid, when the Source ends.
//
// The proactive decision is scheduled on the cached ExpiresAt, as before. A
// ZERO cached expiry therefore never refreshes proactively (needsRefresh), so a
// refusal can only come from the reactive path, which always ends the Source.
func (s *Source) EnsureFreshErr() error {
	now := timeNow()
	s.mu.Lock()
	s.expireKeptLocked(now)
	cred, gen, rejected, refused, kept := s.cred, s.gen, s.credRejected, s.refused, s.kept
	s.mu.Unlock()
	if refused != nil {
		return refused
	}
	if kept != nil {
		return kept // the held credential is still valid; never mint past a refused refresh
	}
	if s.refresh == nil {
		return nil
	}
	// A rejected credential is disqualified from the fast path even when its
	// local expiry looks fine: the server refused it (Reject; its replacement
	// mint is running or failed), so vouching for it here would hand the
	// caller the very credential the server just turned away — and swallow
	// the reason why. The caller joins the running mint, or starts one.
	// The fast path needs a certificate whose leaf is valid now: a cached
	// expiry that is zero or wrong never vouches for an expired leaf.
	if stillValid(cred, now) && !needsRefresh(cred.ExpiresAt, now) && !rejected {
		return nil
	}
	if err := s.coolingDown(now); err != nil {
		return err // a renewal failed a moment ago and what is held is still good
	}
	_, err := s.refreshGen(gen, false)
	return err
}

// coolingDown returns the error of the last failed proactive renewal while
// its cooldown runs (RenewalCooldown): the generation it failed to replace is
// still the one held, that credential is still valid at now, and the server
// has not rejected it. Otherwise nil, and a mint may run.
func (s *Source) coolingDown(now time.Time) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.coolingDownLocked(now)
}

// coolingDownLocked is coolingDown with s.mu held.
func (s *Source) coolingDownLocked(now time.Time) error {
	if s.cooldownErr == nil || s.gen != s.cooldownGen || !now.Before(s.cooldownUntil) ||
		s.credRejected || !stillValid(s.cred, now) {
		return nil
	}
	return s.cooldownErr
}

// IsOpen reports whether this is an open entry's Source (None): it presents
// nothing and never mints.
func (s *Source) IsOpen() bool {
	return s.open
}

// Ready is the check every request makes immediately before it is dispatched,
// and it returns the credential that request transmits and the generation it
// belongs to, captured in one atomic read (see WithPinned).
//
// A refused Source returns its refusal. An open entry's Source (None) returns
// the zero credential: the request goes out with nothing. Every other Source
// must present a client certificate (plan 047 U1): Ready first mints when the
// held one is missing or near its expiry (EnsureFreshErr), and then returns
// one only when
//
//   - that mint did not fail, and the certificate held is valid (its leaf's
//     own NotAfter, whatever the cached expiry says) and not rejected (a
//     rejection recorded after the check passed sends Ready through the
//     check once more, which renews it); or
//   - the mint failed, and the certificate still held is valid (its leaf's
//     own NotAfter), not withdrawn by a refusal, and not one the server has
//     rejected (Reject): it is kept, as the failed renewal of a certificate
//     the server still accepts.
//
// Otherwise nothing is sent, and the error is the mint's (or
// ErrCertificateExpired for an expired certificate nothing replaced,
// ErrCertificateRejected for a rejected one, or ErrNoCertificate, when no mint
// ran that could say why).
//
// After a renewal that failed while the held certificate was still good, no
// other renewal runs for RenewalCooldown: requests go out with the held
// certificate meanwhile, instead of each running the SSH bootstrap first.
func (s *Source) Ready() (Credential, uint64, error) {
	if err := s.Err(); err != nil {
		return Credential{}, 0, err
	}
	if s.open {
		return Credential{}, 0, nil
	}
	for attempt := 0; ; attempt++ {
		mintErr := s.EnsureFreshErr()
		if afterEnsureFresh != nil {
			afterEnsureFresh()
		}
		now := timeNow()
		s.mu.Lock()
		s.expireKeptLocked(now)
		cred, gen, rejected, refused := s.cred, s.gen, s.credRejected, s.refused
		s.mu.Unlock()
		switch {
		case refused != nil:
			return Credential{}, 0, refused
		case rejected && mintErr == nil && attempt == 0:
			// Rejected after the freshness check passed (another caller's
			// Reject, whose renewal may still be running): checked again,
			// which joins or runs the renewal under the rejection's rules.
			continue
		case rejected && mintErr == nil:
			return Credential{}, 0, ErrCertificateRejected
		case mintErr == nil && stillValid(cred, now):
			return cred, gen, nil
		case mintErr != nil && !rejected && stillValid(cred, now):
			return cred, gen, nil
		case mintErr != nil:
			return Credential{}, 0, mintErr
		case cred.Usable():
			return Credential{}, 0, ErrCertificateExpired
		}
		return Credential{}, 0, ErrNoCertificate
	}
}

// Refresh re-mints the credential and returns the new one. It is:
//   - generation-aware: if another caller already advanced past prevGen, it
//     returns the current credential without minting again (so a stale auth
//     failure that lost the race doesn't trigger a redundant mint);
//   - coalesced: concurrent Refresh/EnsureFresh calls share a single mint via
//     singleflight.
//
// prevGen is the generation the caller used on the request that failed (or the
// generation it observed before EnsureFresh). Returns ErrStatic when the Source
// cannot mint.
//
// A mint that fails with a Refusal ends the Source: Err returns it from then on
// and every later Refresh returns it without minting. A refused Source returns
// its refusal at once. A reactive Refresh after a refused proactive refresh
// (EnsureFreshErr kept the held credential) does not mint either: the server
// has now rejected what was kept, so the remembered refusal ends the Source.
func (s *Source) Refresh(prevGen uint64) (Credential, error) {
	return s.refreshGen(prevGen, true)
}

// refreshGen is Refresh; reactive says the caller's credential was rejected by
// the server (Refresh, Reject), as opposed to a proactive EnsureFreshErr.
//
// A REFUSAL IS RECORDED INSIDE THE SHARED MINT, before the mint returns to any
// caller, so no later caller can observe the Source unrefused and start a
// second mint: the Source is either ended (refused) or holds a refused
// replacement (kept), and both stop every later mint. The shared mint also
// checks for a recorded refusal before it mints and again before it installs a
// result, so a mint that finishes after the Source ended installs nothing.
func (s *Source) refreshGen(prevGen uint64, reactive bool) (Credential, error) {
	if err := s.Err(); err != nil {
		return Credential{}, err
	}
	if s.refresh == nil {
		cur, _ := s.Current()
		return cur, ErrStatic
	}
	// Fast generation check BEFORE singleflight: a caller whose credential was
	// already superseded just uses the current one, and must not enter the
	// shared mint — otherwise it could win the singleflight with a "no mint
	// needed" answer and hand it to a genuine current-generation caller that
	// coalesced on, starving a real refresh.
	cred, gen := s.Current()
	if gen != prevGen {
		return cred, nil
	}
	// Key the singleflight by the generation being replaced. Same-generation
	// callers coalesce onto one mint; a caller replacing a DIFFERENT generation
	// uses a different key and gets its own mint rather than a stale answer.
	if beforeSharedMint != nil {
		beforeSharedMint()
	}
	v, err, _ := s.sf.Do(strconv.FormatUint(prevGen, 10), func() (interface{}, error) {
		s.mu.Lock()
		if !reactive {
			// A proactive caller may have passed EnsureFreshErr's cooldown
			// check before another caller's failed renewal recorded one: it
			// is checked again here, under the lock, so no second renewal
			// runs inside the cooldown.
			if err := s.coolingDownLocked(timeNow()); err != nil {
				s.mu.Unlock()
				return Credential{}, err
			}
		}
		if s.refused != nil {
			refused := s.refused
			s.mu.Unlock()
			return Credential{}, refused
		}
		if s.gen != prevGen {
			cur := s.cred
			s.mu.Unlock()
			return cur, nil // another batch minted past prevGen between the check above and here
		}
		if s.kept != nil {
			// A refused replacement is already known: never mint past it. A
			// reactive leader, or a held credential no longer valid, ends the
			// Source with it.
			kept := s.kept
			if reactive || !stillValid(s.cred, timeNow()) {
				s.refused = kept
			}
			s.mu.Unlock()
			return Credential{}, kept
		}
		s.mu.Unlock()

		// Mint without the mutex held (a network round-trip); singleflight
		// guarantees only one goroutine runs this at a time for this generation.
		fresh, mintErr := s.refresh()

		s.mu.Lock()
		defer s.mu.Unlock()
		if s.refused != nil {
			return Credential{}, s.refused // ended while this mint ran: install nothing
		}
		if mintErr != nil {
			if IsRefusal(mintErr) {
				s.recordRefusalLocked(mintErr, reactive)
			} else if now := timeNow(); !reactive && !s.credRejected && stillValid(s.cred, now) {
				s.cooldownUntil, s.cooldownGen, s.cooldownErr = now.Add(RenewalCooldown), s.gen, mintErr
			}
			return Credential{}, mintErr
		}
		s.cred = fresh
		s.gen++
		s.credRejected = false // a fresh credential has no rejection history
		return fresh, nil
	})
	if afterSharedMint != nil {
		afterSharedMint()
	}
	if err != nil {
		// A reactive caller that coalesced onto a proactive leader's mint: the
		// leader may have kept the held credential, but the server has rejected
		// it for this caller, so the refusal ends the Source. (No mint can start
		// in between: kept already stops every mint.)
		if reactive && IsRefusal(err) {
			s.refuse(err)
		}
		return Credential{}, err
	}
	return v.(Credential), nil
}

// recordRefusalLocked records a Refusal a mint returned (s.mu held): it ends
// the Source when the caller is reactive (the server rejected what is held),
// when the refusal withdraws the held credential too (heldInvalidation), or
// when the held credential is not still valid (stillValid) or was rejected
// (Reject); otherwise the held credential is kept and the refusal remembered.
func (s *Source) recordRefusalLocked(err error, reactive bool) {
	if reactive || invalidatesHeld(err) || s.credRejected || !stillValid(s.cred, timeNow()) {
		s.refused = err
		return
	}
	s.kept = err
}

// Reject is Refresh for the reactive path: the server REFUSED the credential
// belonging to prevGen (a 401, or a TLS alert naming the certificate). The
// difference is what a FAILED mint leaves behind. Refresh keeps quiet — a
// proactive refresh failing says nothing about the credential it would have
// replaced, which the server may still be accepting happily. Reject marks
// the credential rejected (credRejected) under the lock BEFORE the mint runs,
// when prevGen is still the current generation, so a request that starts
// while the mint is in flight never presents it: its Ready joins the mint and
// returns its outcome (the new credential, or the mint's error with nothing
// sent). A failed mint leaves the mark in place, so every later request
// re-attempts the mint and surfaces its error instead of re-sending what the
// server already refused. Recovery is the next mint that succeeds: it
// advances the generation and clears the mark.
func (s *Source) Reject(prevGen uint64) (Credential, error) {
	s.mu.Lock()
	if s.gen == prevGen {
		s.credRejected = true
	}
	s.mu.Unlock()
	return s.Refresh(prevGen)
}
