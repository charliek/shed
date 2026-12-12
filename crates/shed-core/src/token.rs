//! Control-token FSM, with the mobile client's FSM extensions ported from
//! `shed-mobile/lib/control/control_token_provider.dart` (itself a faithful
//! port of the orchestrator's controlToken.ts).
//!
//! Caches a shed-server CONTROL credential (a client certificate), refreshing it
//! near expiry or on demand (`invalidate*`, called on a 401). The mint primitive is a
//! foreign `TokenMinter` (the SSH bootstrap; a mock in tests) — this crate owns
//! only the cache/refresh/single-flight logic, so it stays pure.
//!
//! FSM extensions (all builder-opted, defaults preserve the pre-existing
//! desktop behavior — plan 001 §3.4):
//!   * a tunable refresh window ([`ControlTokenProvider::with_refresh_window`])
//!   * deterministic per-name refresh jitter ([`name_jitter`],
//!     [`ControlTokenProvider::with_name_jitter`])
//!   * a mint-failure cooldown ([`ControlTokenProvider::with_mint_cooldown`])
//!   * an injectable clock ([`ControlTokenProvider::with_now`])
//!
//! Two unconditional semantics ported as strict improvements (§3.4):
//!   * keep-valid-on-proactive-failure — a failed refresh mint inside the
//!     refresh window returns the still-valid cached certificate instead of
//!     erroring (`control_token_provider.dart:82-92`)
//!
//! Fail-closed contract (mirrors the SDK/CLI): a mint failure with nothing usable
//! held yields an error and the client then sends NOTHING (plan 047 U1: an mtls
//! entry never sends a request without a certificate).
//!
//! # A certificate provider (plan 001 D5, plan 047 phase 4)
//!
//! The FSM holds one credential shape: a client certificate (`auth.mode: mtls`) bound
//! to a key this provider generated. Token mode is gone from the clients: a bundle in
//! any other mode is refused as a version mismatch ([`bundle_mode_refusal`]), and an
//! `auth.mode: open` server gets no provider at all (the client presents nothing and
//! never mints).
//!
//! Every successful mint emits [`CredentialAdopted`], delivered off the provider —
//! enqueued under its lock, run on its own dispatcher thread — so a foreign handler
//! can neither block a mint nor re-enter the provider unsafely.
//!
//! The transport above is never rebuilt for a credential change: the client
//! certificate is presented by the [`crate::tls::ClientCertResolver`] this provider
//! owns and writes on every mint. A rotation is a write into that shared state; the
//! `reqwest::Client` is untouched.

use std::sync::{Arc, LazyLock};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use regex::Regex;
use rustls::sign::CertifiedKey;
use serde_json::Value;
use tokio::sync::Mutex;

use crate::certuser::{cert_not_after_pem, cert_user_pem, is_user_name, CertUser};
use crate::csr::ClientKeyPair;
use crate::http::ShedError;
use crate::tls::{certified_key_from_pem, ClientCertResolver};
use shed_lane::text::dart_trim;

/// Size caps on the credential exchange, in both directions — the SINGLE
/// source of truth for every Rust consumer.
///
/// A control credential is a small, bounded thing — a leaf certificate, a hex
/// serial — so a field arriving orders of magnitude larger is a bug or an attempt
/// to make this process carry something it should not. Refusing costs one re-mint;
/// accepting costs whatever the oversized value was for.
///
/// These live in `shed-core` (rather than in one of the layers above it)
/// because every credential mapper the clients ship must enforce the SAME
/// numbers: `shed-source`'s `credential_from_parts` reads these constants — a cap
/// that differed by crate would be a cross-client divergence.
pub mod limits {
    pub const MAX_CLIENT_CERT_BYTES: usize = 64 * 1024;
    pub const MAX_CERT_SERIAL_BYTES: usize = 128;
    pub const MAX_ERROR_BYTES: usize = 4 * 1024;
    /// A P-256 PKCS#10 CSR is ~600 bytes base64; 16 KiB leaves room for larger
    /// key types without leaving room for a payload.
    pub const MAX_CSR_BYTES: usize = 16 * 1024;
}

/// The one `auth_mode` a bootstrap bundle may carry for this client (Go
/// `sdk.AuthModeMTLS`).
pub const BUNDLE_AUTH_MODE_MTLS: &str = "mtls";

/// The refusal of a bootstrap bundle whose `auth_mode` is not `mtls` (plan 047 §2): a
/// server that answered with a bearer token (absent, `token`, `secure`), with nothing
/// this client can present (`open`), or with a mode it does not know. `auth_mode` is
/// the bundle's value as it came; absent or empty is shown as `(no auth_mode)`, any
/// other value quoted and escaped (it is the server's text).
pub fn bundle_mode_refusal(auth_mode: Option<&str>) -> String {
    bundle_refusal(auth_mode, false)
}

/// The refusal of an `mtls` bundle that also carries a bearer token or a token id (Go
/// `BundleModeError` with `CarriesToken`).
pub fn bundle_token_refusal() -> String {
    bundle_refusal(Some(BUNDLE_AUTH_MODE_MTLS), true)
}

fn bundle_refusal(auth_mode: Option<&str>, carries_token: bool) -> String {
    let mut shown = match auth_mode.filter(|m| !m.is_empty()) {
        None => "no auth_mode".to_string(),
        Some(m) => format!("auth_mode {m:?}"),
    };
    if carries_token {
        shown.push_str(" with a bearer token");
    }
    format!(
        "the server answered the bootstrap with a credential this client does not use \
         ({shown}): the server and client versions do not match; this client enrols client \
         certificates only (auth.mode: mtls, shed-server 0.10.0 or later)"
    )
}

/// A client certificate issued for the CSR the provider submitted. The matching
/// private key never appears here — it stays with the provider that generated it
/// and is never handed to a minter (plan 001 D6).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct MintedCertificate {
    /// PEM leaf, exactly as the bundle's `client_cert` delivered it.
    pub cert_pem: String,
    /// Lower-case hex serial. Opaque to the client — logs and rotation proofs.
    pub serial: String,
    /// Unix seconds. `None` only for a minter that reports no expiry; the SSH
    /// bundle parse always yields `Some` (see [`parse_credential_bundle`]).
    pub expires_at_unix: Option<u64>,
}

/// What the provider hands a minter for one mint attempt: the base64 CSR of the
/// keypair the provider just generated. Every mint carries one.
#[derive(Clone, Debug)]
pub struct CredentialRequest {
    csr_base64: String,
}

impl CredentialRequest {
    /// The `csr=<base64 std DER>` argument value for the `_bootstrap` request line.
    pub fn csr_base64(&self) -> &str {
        &self.csr_base64
    }

    /// Build a request carrying `csr_base64`.
    ///
    /// Production never calls this — the provider constructs the request from the
    /// keypair it just generated, which is what keeps the private half here. It
    /// exists for the foreign minters' own tests (the desktop's mint adapter, the
    /// mobile bridge): asserting "the CSR I was handed is the one I relayed" is the
    /// property that proves a bridge generated no second keypair, and it should not
    /// require standing up a whole provider to state. The CSR is public material,
    /// so a constructor for it widens nothing.
    pub fn with_csr(csr_base64: impl Into<String>) -> Self {
        Self {
            csr_base64: csr_base64.into(),
        }
    }
}

/// The mint primitive: request a client certificate for `server`, for the CSR in
/// `req`. Implemented by the SSH-bootstrap adapter, the mobile bridge, or a test
/// mock. A failure (Err) is fail-closed — the provider surfaces it and the caller
/// sends nothing.
#[async_trait::async_trait]
pub trait TokenMinter: Send + Sync {
    async fn mint_credential(
        &self,
        server: &str,
        req: &CredentialRequest,
    ) -> Result<MintedCertificate, ShedError>;
}

/// What the provider adopted, emitted after EVERY successful mint — plan 002 §7
/// P1's `credential_adopted`.
///
/// It carries nothing that could authenticate: no certificate, no serial, and above
/// all no private key. The key never leaves the provider (plan 001 D6 / 002 §7 P3),
/// and a certificate without it is useless, so shipping either across a foreign
/// boundary would buy a consumer nothing while widening the surface an audit has to
/// reason about.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CredentialAdopted {
    /// The server name this provider was constructed for.
    pub server: String,
    /// Unix seconds; `None` for a credential the minter reported no expiry for.
    pub expires_at_unix: Option<u64>,
}

/// Notified about the provider's credential adoptions — plan 002 §7 P1.
///
/// # Delivery contract (read before implementing)
///
/// The callback runs on the provider's own dispatcher THREAD, in emission order,
/// with NO provider lock held and nothing of the provider's on the stack:
///   * a handler may block for as long as it likes — it delays only later events,
///     never a mint (the mint path enqueues and returns);
///   * a handler may call back into the provider it was registered on without
///     deadlocking (it is not re-entrancy — the mint that produced the event has
///     already released the lock and returned to its caller);
///   * the callback is consequently ASYNCHRONOUS with respect to the
///     `credential()` call that produced it: a test (or a UI) that must see an
///     event waits for it rather than reading immediately after the mint returns.
pub trait CredentialObserver: Send + Sync {
    /// A mint succeeded and the provider adopted `event`'s credential. Fires on
    /// EVERY successful mint, a plain rotation included.
    fn on_credential_adopted(&self, event: &CredentialAdopted) {
        let _ = event;
    }
}

/// The non-blocking delivery seam (plan 002 §7 P1): the provider ENQUEUES under
/// its state lock, a dedicated thread DELIVERS with no lock held.
///
/// # Why a thread and not a task
///
/// [`CredentialObserver`]'s callback is synchronous and foreign — a Dart
/// `StreamSink`, a UI store's mutex. Any of them may block. Delivering them from a
/// `tokio::spawn`ed task would put that block on a runtime worker, and on a
/// current-thread runtime (which is what a test, and any embedder that builds one,
/// gets) it would stall the entire executor — including the mint path this design
/// exists to protect. A thread is the only delivery vehicle whose worst case is
/// "this observer falls behind".
///
/// The thread is started only when an observer is registered ([`with_observer`]),
/// so a provider without one pays nothing, and it exits when the provider is
/// dropped (the channel closes and the `for` loop ends — after the callback
/// currently in flight returns). That last clause is the observer CONTRACT: a
/// handler may block briefly, but it must return. A handler that never returns
/// pins this thread, the observer, and any queued emissions for the life of the
/// process — the design trades that bounded, foreign-bug-only leak for the
/// guarantee that no handler can ever stall the mint path or the async runtime. If
/// the thread cannot be spawned at all — a process out of thread handles — the
/// provider keeps working and simply emits no events, which is the same
/// degradation a consumer already tolerates when it misses one.
///
/// [`with_observer`]: ControlTokenProvider::with_observer
struct CredentialEvents {
    tx: std::sync::mpsc::Sender<CredentialAdopted>,
}

impl CredentialEvents {
    fn start(observer: Arc<dyn CredentialObserver>) -> Option<Self> {
        let (tx, rx) = std::sync::mpsc::channel::<CredentialAdopted>();
        std::thread::Builder::new()
            // Linux caps thread names at 15 bytes; keep it inside that so the name
            // survives into `ps`/Instruments where it is actually useful.
            .name("shed-credevent".into())
            .spawn(move || {
                for event in rx {
                    observer.on_credential_adopted(&event);
                }
            })
            .ok()
            .map(|_detached| Self { tx })
    }

    /// Enqueue one notification. Never blocks and never fails loudly: a receiver
    /// that has gone away (only possible if the dispatcher thread panicked inside
    /// a foreign handler) must not turn into a mint failure.
    fn emit(&self, event: CredentialAdopted) {
        let _ = self.tx.send(event);
    }
}

/// The credential a request should present — the public snapshot of the
/// provider's state: a client certificate. Deliberately carries NO private key:
/// the key lives only inside the provider and inside the rustls resolver it feeds.
/// The certificate PEM is public material and the serial is the rotation-visible
/// identity, so a derived `Debug` leaks nothing.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Credential {
    /// PEM leaf; empty when nothing is held.
    pub cert_pem: String,
    /// Issued certificate serial — the rotation-visible identity.
    pub cert_serial: String,
    /// Unix seconds; `None` means "never proactively re-mint".
    pub expires_at_unix: Option<u64>,
}

impl Credential {
    /// Does this credential have anything to present?
    ///
    /// The default (nothing held) is NOT usable. This is what the provider keys its
    /// "mint before the first request" decision on, because expiry cannot express
    /// it: a credential you never had has no expiry to be near (Go parity —
    /// `clienttoken.Credential.Usable`).
    pub fn usable(&self) -> bool {
        !self.cert_pem.is_empty()
    }

    /// The identity the retry-skip in `http::Client` compares: the certificate
    /// serial. Two credentials with the same serial are the same credential, so a
    /// re-mint that returns the same one would be refused identically and is not
    /// retried.
    pub(crate) fn identity(&self) -> &str {
        &self.cert_serial
    }
}

/// The default 2h refresh window mirrors the SDK/CLI: refresh this long before
/// expiry so routine requests rarely race a 401. (Mobile passes its own 2h5m
/// via [`ControlTokenProvider::with_refresh_window`] — per-client parity, not
/// forced convergence.)
const REFRESH_WINDOW: Duration = Duration::from_secs(2 * 60 * 60);

/// The PERSISTED mint-failure message, served on later cooldown-blocked
/// calls. Deliberately FIXED/redacted: a [`TokenMinter`] error's Display text
/// can embed transport detail or even token material, which must never be
/// stored and replayed to later callers. The immediate caller of the failing
/// mint still receives the minter's real error (matching the pre-existing
/// propagation and Dart's rethrow, `control_token_provider.dart:149`).
const MINT_FAILED_REDACTED: &str = "control certificate mint failed";

/// The wait after a held-user refusal ([`held_user_refusal`]) before this provider asks
/// for another certificate (plan 037 A23): the first refusal waits this long, each
/// refusal after it twice as long as the one before, up to [`REFUSAL_BACKOFF_CEILING`];
/// an adopted credential resets it. Without it every request re-enrolled, and the
/// server issued a certificate for the other user each time, to be thrown away.
///
/// One definition serves both of the app's credential paths: this provider, and the
/// source's credential source (`CredentialSource` in `crates/shed-source/src/minter.rs`,
/// plan 037 A25), which reads these two constants and [`next_refusal_backoff`] from
/// here.
///
/// The wait is measured on the monotonic clock ([`ControlTokenProvider`]'s `now_mono`),
/// to the full resolution of [`Instant`]: a wall clock read in whole seconds would let a
/// refusal at 1000.999 s allow the next enrolment at 1001.000 s, and a wall clock set
/// back would stretch the wait by as much.
pub const REFUSAL_BACKOFF_FLOOR: Duration = Duration::from_secs(1);
/// The longest wait between two enrolments while a held-user refusal lasts, so a server
/// that issues the held user's certificate again is used within this long, unless the
/// provider is configured with a longer mint cooldown
/// ([`ControlTokenProvider::with_mint_cooldown`]), which a refusal then waits instead.
/// The desktop app configures none.
pub const REFUSAL_BACKOFF_CEILING: Duration = Duration::from_secs(30);

/// The longest wait a refusal's deadline is computed for: a configured mint cooldown
/// beyond this is held to it, so the deadline on the monotonic clock cannot overflow.
const REFUSAL_WAIT_LIMIT: Duration = Duration::from_secs(365 * 24 * 60 * 60);

/// The wait after a held-user refusal, given the wait after the one before it (`None`
/// when the last mint was not refused): [`REFUSAL_BACKOFF_FLOOR`], then twice the one
/// before, up to [`REFUSAL_BACKOFF_CEILING`].
///
/// Total for any input, so a caller outside this crate cannot misuse it: `prev` is held
/// to the ceiling before it is doubled (and the doubling saturates), so even
/// `Duration::MAX` gives the ceiling and never panics; the answer is never below the
/// floor, so `Some(Duration::ZERO)` gives the floor, never a zero wait.
pub fn next_refusal_backoff(prev: Option<Duration>) -> Duration {
    match prev {
        None => REFUSAL_BACKOFF_FLOOR,
        Some(prev) => prev
            .min(REFUSAL_BACKOFF_CEILING)
            .saturating_mul(2)
            .clamp(REFUSAL_BACKOFF_FLOOR, REFUSAL_BACKOFF_CEILING),
    }
}

/// The held-user rule for a certificate a server just issued (plan 037 §3.2.2): `Some`
/// with the refusal message when it must not be used, `None` when it may be adopted.
///
/// * A certificate that names no user ([`CertUser::Unbound`]) is refused: only a
///   shed-server older than 0.10.0 issues one.
/// * A certificate for a named user other than `held` is refused. With no held user, any
///   named user is accepted (the caller then holds it).
/// * A certificate for the implicit user (a server with no user list) is accepted and
///   neither sets nor clears the held user (A-R4).
///
/// The message is built here from `server` (the config entry's name, escaped for display
/// by [`display_server_name`] and quoted for the shell advice by [`shell_server_name`], or,
/// where no pasted word is safe, named only in the words of the advice: config text is
/// never interpolated raw), `held` (quoted only when it is a valid user
/// name) and the issued name, which [`crate::certuser`] has already checked against the
/// user-name rule, so it can carry nothing a minter said. Shared by this provider and the
/// broker's credential source, so the desktop shows one text for either refusal.
pub fn held_user_refusal(server: &str, held: Option<&str>, issued: &CertUser) -> Option<String> {
    let shown = display_server_name(server);
    match issued {
        CertUser::Unbound => Some(format!(
            "server {shown}: the server issued a certificate that names no user \
             (a shed-server older than 0.10.0); it was not used. Upgrade the server, \
             then restart the app."
        )),
        CertUser::Named(name) => match held {
            Some(held) if held != name => {
                let held = if is_user_name(held) {
                    format!("held to \"{held}\"")
                } else {
                    "held to a user in config.yaml that is not a valid user name".to_string()
                };
                let fix = match shell_server_name(server) {
                    // `/path/to/key` is the Go CLI's placeholder too
                    // (`internal/config/entrycert.go`, `identityFilePlaceholder`): pasted
                    // as it stands it holds no shell metacharacter.
                    Some(word) => format!(
                        "Fix it with the shed CLI (shed server update {word} --identity-file \
                         /path/to/key, or --refetch --allow-user-change), then restart the app."
                    ),
                    // No command line a person could paste: the same advice in words.
                    None => format!(
                        "Fix it with the shed CLI: run shed server update for the entry \
                         {shown} with --identity-file and the path of the key it should \
                         offer, or with --refetch and --allow-user-change, then restart the \
                         app."
                    ),
                };
                Some(format!(
                    "server {shown}: the server issued a certificate for user \"{name}\", \
                     but this entry is {held}; it was not used. {fix}"
                ))
            }
            _ => None,
        },
        CertUser::Implicit => None,
    }
}

/// A config entry's name as a message shows it: in double quotes, with every `"`, `\` and
/// control or other non-printing character escaped (Rust's debug form), so a hand-edited
/// name can neither break the quoting nor start a new log line. A plain name reads as
/// itself: `"shed"`.
pub fn display_server_name(server: &str) -> String {
    format!("{server:?}")
}

/// Every character [`shell_server_name`] writes bare, besides ASCII letters and digits.
/// The Go CLI's `config.ShellWord` uses the same set.
const SHELL_WORD_BARE: &str = "._-/:@+=";

/// A config entry's name as one word of the `shed server update` command a message
/// suggests. The rule is the Go CLI's (`config.ShellWord`); both are held to the
/// hand-written table `crates/fixtures/shellword/cases.json`:
///
/// * The name is pasteable only if it is not empty, does not start with `-` (it would be
///   read as an option), and every character is printable ASCII (`' '` to `'~'`).
///   Anything else (a control character such as a line break or ESC, any non-ASCII
///   character) is `None`: it cannot be given safely as one pasted word, so the message
///   gives its advice in words, with no command line.
/// * It is written bare when every character is an ASCII letter or digit or one of
///   [`SHELL_WORD_BARE`], otherwise in single quotes for a POSIX shell (a `'` written as
///   `'\''`).
///
/// The name is never interpolated raw.
pub fn shell_server_name(server: &str) -> Option<String> {
    if server.is_empty()
        || server.starts_with('-')
        || !server.chars().all(|c| (' '..='~').contains(&c))
    {
        return None;
    }
    if server
        .chars()
        .all(|c| c.is_ascii_alphanumeric() || SHELL_WORD_BARE.contains(c))
    {
        return Some(server.to_string());
    }
    Some(format!("'{}'", server.replace('\'', r"'\''")))
}

/// What a failed mint or adoption leaves as the provider's last error.
///
/// Two shapes only, so a refusal's text can be kept without ever keeping a minter's:
/// [`Self::Refused`] is built by [`held_user_refusal`] from names already checked, and
/// everything else — a minter failure, a key that does not match, a certificate that
/// cannot be read — is the fixed [`MINT_FAILED_REDACTED`] marker.
#[derive(Clone)]
enum LastError {
    Redacted,
    Refused(String),
}

/// Why [`ControlTokenProvider::adopt`] did not adopt a minted credential. Internal: the
/// caller of the provider sees a [`ShedError`] either way (a refusal as
/// [`ShedError::Config`], A-R5); the split exists so only a refusal's own text is kept.
enum AdoptFailure {
    /// The certificate is for the wrong user, or names none ([`held_user_refusal`]).
    Refused(String),
    /// Any other failure (the key does not match, the certificate cannot be read):
    /// its text is returned to the immediate caller and never kept.
    Other(ShedError),
}

/// A failed [`ControlTokenProvider::credential_checked`]: the caller's error, and
/// whether it is the held-user refusal ([`held_user_refusal`]), freshly made or kept
/// while the provider backs off. Only the client in this crate reads the flag: a request
/// that a held-user refusal leaves with nothing to present is not sent at all
/// (`http::Client::send_authed`), since no server could authenticate it.
pub(crate) struct CredentialFailure {
    pub(crate) error: ShedError,
    pub(crate) held_user_refused: bool,
}

impl CredentialFailure {
    fn other(error: ShedError) -> Self {
        Self {
            error,
            held_user_refused: false,
        }
    }
}

/// A minted credential that passed every check, ready to be stored.
struct Adopted {
    cred: Credential,
    keypair: Arc<ClientKeyPair>,
    certified: Arc<CertifiedKey>,
    /// The leaf's own NotAfter (unix seconds).
    leaf_not_after: u64,
    /// The user the certificate names.
    user: CertUser,
}

/// Deterministic per-name jitter in `[0, max_ms)` — stable across restarts, no
/// RNG. Ported exactly from mobile's `nameJitter`
/// (`control_token_provider.dart:175-181`), which mirrors controlToken.ts (a
/// 32-bit signed hash like JS `|0`): iterate the name's UTF-16 CODE UNITS
/// (Dart `codeUnitAt` parity — a non-BMP char such as an emoji contributes its
/// surrogate PAIR, two units), fold `h = h*31 + cu` wrapped to 32-bit signed
/// at every step, then take `unsigned_abs()` (`i32::MIN`-safe where Dart's
/// 64-bit `abs()` is trivially safe and a Rust `abs()` would overflow) modulo
/// `max(max_ms, 1)`. `max_ms == 0` therefore always yields 0 (jitter off).
pub fn name_jitter(name: &str, max_ms: u64) -> u64 {
    let mut h: i32 = 0;
    for cu in name.encode_utf16() {
        // Dart computes `h * 31 + cu` in 64-bit then `.toSigned(32)`; a
        // stepwise 32-bit wrapping mul+add is identical (truncation mod 2^32
        // distributes over * and +).
        h = h.wrapping_mul(31).wrapping_add(i32::from(cu));
    }
    u64::from(h.unsigned_abs()) % max_ms.max(1)
}

// ---------------------------------------------------------------------------
// SSH bootstrap-bundle parsing (plan 001 §3.5) — fail-closed ports of mobile's
// `token_bundle.dart` (itself a port of the orchestrator's controlToken.ts),
// certificate-only since plan 047 phase 4.
//
// Sibling, NOT a duplicate: `shed-source/src/bootstrap.rs:decode_bundle` also
// decodes a `_bootstrap` bundle, but with Go-parity semantics — expiry is
// OPTIONAL there (absent/zero → non-expiring `None`). These parsers are the
// MOBILE-parity view: expiry is REQUIRED and a bundle without one is rejected.
// The two must not be merged (§3.5); shed-core also must never depend on
// shed-source (the dependency direction is source → core).
// ---------------------------------------------------------------------------

/// Fail-closed rejection of an SSH `_bootstrap` bundle. Mirrors the mobile error
/// codes (`app_error.dart`): `SHED_AUTH_EXPIRED`, `SHED_TLS_PIN_MISMATCH`,
/// `SHED_TLS_PIN_MISSING`, plus the version-mismatch refusal of a bundle that is not
/// a certificate.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum TokenBundleError {
    /// Bad JSON, non-`control` scope, no usable certificate, or a missing /
    /// unparseable / pre-epoch `expires_at` (mobile `SHED_AUTH_EXPIRED`).
    #[error("control bundle rejected: expired or malformed (SHED_AUTH_EXPIRED)")]
    AuthExpired,
    /// The bundle's TLS fingerprint differs from the already-configured pin —
    /// a trust-model change we refuse to make silently
    /// (mobile `SHED_TLS_PIN_MISMATCH`).
    #[error(
        "control bundle TLS fingerprint does not match the configured pin (SHED_TLS_PIN_MISMATCH)"
    )]
    PinMismatch,
    /// The bundle omits a well-formed TLS fingerprint where one is REQUIRED
    /// (the add-server flow, [`parse_control_bundle`]; mobile
    /// `SHED_TLS_PIN_MISSING`).
    #[error("control bundle omits a valid tls_cert_fingerprint (SHED_TLS_PIN_MISSING)")]
    PinMissing,
    /// The bundle's `auth_mode` is not `mtls` ([`bundle_mode_refusal`]'s text), or an
    /// `mtls` bundle carries a bearer token ([`bundle_token_refusal`]'s): the server and
    /// client versions do not match.
    #[error("{0}")]
    VersionMismatch(String),
}

/// A bundle's top level, read as Go reads it before anything else ([`crate::bundle::read`]):
/// a field named twice is malformed, like any other bundle that is not one object.
fn bundle_object(stdout: &str) -> Result<crate::bundle::Fields, TokenBundleError> {
    crate::bundle::read(stdout.as_bytes()).map_err(|r| match r {
        crate::bundle::Refusal::Mode(text) => TokenBundleError::VersionMismatch(text),
        _ => TokenBundleError::AuthExpired,
    })
}

/// The full `_bootstrap control` bundle (certificate + TLS pin + https port), used by
/// the add-server flow, which bootstraps the TLS pin from this SSH-delivered
/// value (the SSH channel is host-key-pinned). The fingerprint and a positive
/// `https_port` are REQUIRED. Port of `token_bundle.dart:66-78`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ControlBundle {
    /// PEM client certificate.
    pub client_cert: String,
    /// Issued certificate serial, lower-case hex.
    pub cert_serial: String,
    pub expires_at_unix: u64,
    /// Canonical `sha256:<lowercase hex>` leaf-cert pin (`fingerprint.dart:5-8`).
    pub tls_cert_fingerprint: String,
    pub https_port: u16,
}

/// Canonical TLS pin form: `sha256:` + lowercase hex of SHA-256(DER leaf) —
/// mobile's `kTlsFingerprintRe` (`fingerprint.dart:8`). The SSH host-key pin
/// uses a different format (`SHA256:<base64>`); never cross-compare the two.
static RE_TLS_FINGERPRINT: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"^sha256:[0-9a-f]{64}$").unwrap());

/// Parse the full `_bootstrap control` bundle for the add-server flow. Rule-
/// for-rule port of `token_bundle.dart:80-118` (`parseControlBundle`), for the one
/// shape this client uses:
///   * one JSON object, no field named twice in any case → else
///     [`TokenBundleError::AuthExpired`]
///   * `auth_mode` other than `mtls`, or a `token` or `token_id` beside it →
///     [`TokenBundleError::VersionMismatch`], before anything else is read
///   * `scope == "control"` → [`TokenBundleError::AuthExpired`]
///   * a `client_cert` that is not a PEM certificate, or a missing / unparseable
///     `expires_at` → [`TokenBundleError::AuthExpired`]
///   * `tls_cert_fingerprint` REQUIRED: not a string, or malformed after
///     trim+lowercase → [`TokenBundleError::PinMissing`]; well-formed but
///     different from a `Some` `expected_pin` →
///     [`TokenBundleError::PinMismatch`]
///   * `https_port` REQUIRED: not an integer or outside `1..=65535` →
///     [`TokenBundleError::AuthExpired`]
///
/// A PRE-EPOCH expiry maps to [`TokenBundleError::AuthExpired`] (mobile keeps a
/// signed `DateTime`; this keeps `u64` unix seconds — a credential that expired
/// before 1970 is nonsensical, and no live mint emits one).
pub fn parse_control_bundle(
    stdout: &str,
    expected_pin: Option<&str>,
) -> Result<ControlBundle, TokenBundleError> {
    let obj = &bundle_object(stdout)?;

    if obj.get("scope").and_then(Value::as_str) != Some("control") {
        return Err(TokenBundleError::AuthExpired);
    }

    let (client_cert, cert_serial) = certificate_fields(obj)?;

    let fp = dart_trim(
        obj.get("tls_cert_fingerprint")
            .and_then(Value::as_str)
            .ok_or(TokenBundleError::PinMissing)?,
    )
    .to_lowercase();
    if !RE_TLS_FINGERPRINT.is_match(&fp) {
        return Err(TokenBundleError::PinMissing);
    }
    if let Some(pin) = expected_pin {
        if fp != pin {
            return Err(TokenBundleError::PinMismatch);
        }
    }

    // Dart `portRaw is! int` (`token_bundle.dart:101-104`): a JSON float is
    // rejected — `Value::as_i64` is `None` for non-integer numbers.
    let port = obj
        .get("https_port")
        .and_then(Value::as_i64)
        .ok_or(TokenBundleError::AuthExpired)?;
    let https_port = u16::try_from(port).map_err(|_| TokenBundleError::AuthExpired)?;
    if https_port == 0 {
        return Err(TokenBundleError::AuthExpired);
    }

    let expires_at_unix = require_expiry_unix(obj)?;

    Ok(ControlBundle {
        client_cert,
        cert_serial,
        expires_at_unix,
        tls_cert_fingerprint: fp,
        https_port,
    })
}

/// The credential half of a bundle: `(client_cert, cert_serial)`.
///
/// The mode and any token were judged first ([`bundle_object`]). The `client_cert` must
/// look like a PEM certificate — a bundle claiming mtls with no usable certificate is
/// rejected rather than adopted as an empty credential that would fail every later
/// handshake with no explanation.
fn certificate_fields(obj: &crate::bundle::Fields) -> Result<(String, String), TokenBundleError> {
    let cert = obj
        .get("client_cert")
        .and_then(Value::as_str)
        .ok_or(TokenBundleError::AuthExpired)?;
    if crate::csr::pem_decode(crate::csr::PEM_LABEL_CERTIFICATE, cert).is_err() {
        return Err(TokenBundleError::AuthExpired);
    }
    let serial = obj
        .get("cert_serial")
        .and_then(Value::as_str)
        .map(dart_trim)
        .unwrap_or_default()
        .to_string();
    Ok((cert.to_string(), serial))
}

/// Decode one `_bootstrap` bundle into the certificate the provider should adopt.
///
/// The MINT-path parse, sibling to [`parse_control_bundle`]'s add-server parse:
/// the TLS pin and `https_port` are already known here (the transport exists), so
/// only the credential and its expiry are required. `expected_pin`, when given,
/// is still enforced against a PRESENT fingerprint — a mid-life re-pin is a
/// trust-model change this client refuses to make silently — while an absent one
/// is tolerated (the bundle arrived over a host-key-pinned SSH channel).
///
/// This is the decoder a foreign minter (the mobile mint sink) runs over the raw
/// bundle line to produce a [`MintedCertificate`].
pub fn parse_credential_bundle(
    stdout: &str,
    expected_pin: Option<&str>,
) -> Result<MintedCertificate, TokenBundleError> {
    let obj = &bundle_object(stdout)?;

    if obj.get("scope").and_then(Value::as_str) != Some("control") {
        return Err(TokenBundleError::AuthExpired);
    }
    if let Some(pin) = expected_pin {
        if let Some(minted_fp) = obj.get("tls_cert_fingerprint").and_then(Value::as_str) {
            let minted = dart_trim(minted_fp).to_lowercase();
            if !RE_TLS_FINGERPRINT.is_match(&minted) || minted != pin {
                return Err(TokenBundleError::PinMismatch);
            }
        }
    }

    let (client_cert, cert_serial) = certificate_fields(obj)?;
    let expires_at_unix = require_expiry_unix(obj)?;

    Ok(MintedCertificate {
        cert_pem: client_cert,
        serial: cert_serial,
        expires_at_unix: Some(expires_at_unix),
    })
}

/// The shared REQUIRED-expiry tail of both bundle parses
/// (`token_bundle.dart:54-57,107-110`): `expires_at` must be a string that
/// parses as RFC3339; anything else — including a pre-epoch value — is
/// [`TokenBundleError::AuthExpired`].
fn require_expiry_unix(obj: &crate::bundle::Fields) -> Result<u64, TokenBundleError> {
    let raw = obj
        .get("expires_at")
        .and_then(Value::as_str)
        .ok_or(TokenBundleError::AuthExpired)?;
    let secs = parse_rfc3339_to_unix(raw).map_err(|()| TokenBundleError::AuthExpired)?;
    u64::try_from(secs).map_err(|_| TokenBundleError::AuthExpired)
}

/// Parse a strict UTC RFC3339 timestamp
/// (`YYYY-MM-DDTHH:MM:SS[.frac](Z|±HH:MM)`) to unix seconds, sub-second
/// digits validated then truncated.
///
/// Std-only (shed-core carries no time dependency): the same Howard Hinnant
/// days-from-civil mechanism as `shed-source/src/time.rs:
/// parse_rfc3339_to_unix` — PORTED, not imported (the dependency direction is
/// source → core), and with one semantic difference: the source collapses the
/// Go zero time `0001-01-01T00:00:00Z` to `None` (Go `IsZero()` parity),
/// while this parser has no such case — it returns the plain instant
/// (-62135596800), matching Dart's `DateTime.tryParse`, which parses the Go
/// zero time successfully (`token_bundle.dart:56`). The bundle parses above
/// then reject any pre-epoch value at the u64 conversion.
///
/// Calendar validation is STRICTER than both siblings — deliberate for a
/// fail-closed auth parser (a live mint never emits an impossible date):
/// impossible dates (`2023-02-29`, day 32, month 13) are REJECTED rather
/// than silently normalized through the civil-date math (the broker parser)
/// or by `DateTime.tryParse` (Dart). The one permissive carve-out is
/// `second == 60`, kept because real RFC3339 timestamps carry leap seconds.
pub(crate) fn parse_rfc3339_to_unix(s: &str) -> Result<i64, ()> {
    let (date, time_and_zone) = s.split_once('T').ok_or(())?;
    let (y, mo, d) = {
        let mut it = date.split('-');
        let y: i64 = parse_fixed(it.next().ok_or(())?, 4)?;
        let mo: u32 = parse_fixed(it.next().ok_or(())?, 2)?;
        let d: u32 = parse_fixed(it.next().ok_or(())?, 2)?;
        if it.next().is_some() {
            return Err(());
        }
        (y, mo, d)
    };
    // Split the zone suffix off the time, then split off fractional seconds.
    let (time_part, offset_secs) = split_zone(time_and_zone)?;
    let (hms, frac) = match time_part.split_once('.') {
        Some((h, f)) => (h, Some(f)),
        None => (time_part, None),
    };
    if let Some(f) = frac {
        // Sub-second digits are validated then dropped (truncation).
        if f.is_empty() || !f.bytes().all(|b| b.is_ascii_digit()) {
            return Err(());
        }
    }
    let (h, mi, se) = {
        let mut it = hms.split(':');
        let h: u32 = parse_fixed(it.next().ok_or(())?, 2)?;
        let mi: u32 = parse_fixed(it.next().ok_or(())?, 2)?;
        let se: u32 = parse_fixed(it.next().ok_or(())?, 2)?;
        if it.next().is_some() {
            return Err(());
        }
        (h, mi, se)
    };
    // Strict calendar validation (see the doc comment): real month/day only.
    // se == 60 admits a leap second (RFC3339 allows it).
    if !(1..=12).contains(&mo) || d < 1 || d > days_in_month(y, mo) || h > 23 || mi > 59 || se > 60
    {
        return Err(());
    }
    let days = days_from_civil(y, mo, d);
    Ok(days * 86_400 + i64::from(h) * 3_600 + i64::from(mi) * 60 + i64::from(se) - offset_secs)
}

/// Days in `month` of Gregorian `year` (proleptic leap rules:
/// `y%4==0 && (y%100!=0 || y%400==0)`). Callers guarantee `1 <= month <= 12`.
fn days_in_month(year: i64, month: u32) -> u32 {
    match month {
        1 | 3 | 5 | 7 | 8 | 10 | 12 => 31,
        4 | 6 | 9 | 11 => 30,
        _ => {
            if year % 4 == 0 && (year % 100 != 0 || year % 400 == 0) {
                29
            } else {
                28
            }
        }
    }
}

/// Days from the civil date to the unix epoch (Howard Hinnant's
/// `days_from_civil`; the same math as `shed-source/src/time.rs`).
fn days_from_civil(y: i64, m: u32, d: u32) -> i64 {
    let y = if m <= 2 { y - 1 } else { y };
    let era = if y >= 0 { y } else { y - 399 } / 400;
    let yoe = y - era * 400; // [0, 399]
    let mp = i64::from(if m > 2 { m - 3 } else { m + 9 }); // [0, 11]
    let doy = (153 * mp + 2) / 5 + i64::from(d) - 1; // [0, 365]
    let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy; // [0, 146096]
    era * 146_097 + doe - 719_468
}

/// Split an RFC3339 zone suffix (`Z` or `±HH:MM`) off the end, returning the
/// remaining time text and the offset in seconds to SUBTRACT to reach UTC.
fn split_zone(time_and_zone: &str) -> Result<(&str, i64), ()> {
    if let Some(rest) = time_and_zone.strip_suffix('Z') {
        return Ok((rest, 0));
    }
    // The last '+' or '-' after index 0 starts the offset.
    let bytes = time_and_zone.as_bytes();
    let mut idx = None;
    for (i, &b) in bytes.iter().enumerate() {
        if (b == b'+' || b == b'-') && i > 0 {
            idx = Some(i);
        }
    }
    let i = idx.ok_or(())?;
    let (time_part, off) = time_and_zone.split_at(i);
    // `+05:00` is 5h AHEAD of UTC → subtract 5h to reach UTC; `-05:00` adds.
    let sign = if off.as_bytes()[0] == b'+' { 1 } else { -1 };
    let off = &off[1..];
    let (oh, om) = off.split_once(':').ok_or(())?;
    let oh = i64::from(parse_fixed::<u32>(oh, 2)?);
    let om = i64::from(parse_fixed::<u32>(om, 2)?);
    if oh > 23 || om > 59 {
        return Err(());
    }
    Ok((time_part, sign * (oh * 3_600 + om * 60)))
}

/// Parse an exactly-`width`-digit unsigned field (RFC3339 fields are
/// fixed-width).
fn parse_fixed<T: std::str::FromStr>(s: &str, width: usize) -> Result<T, ()> {
    if s.len() != width || !s.bytes().all(|b| b.is_ascii_digit()) {
        return Err(());
    }
    s.parse().map_err(|_| ())
}

/// The provider's mutable state, all behind one lock so the mint stays
/// single-flight (mirrors the Dart fields, `control_token_provider.dart:48-54`;
/// the Dart `_inflight` future dance is subsumed by holding the lock across
/// the mint).
#[derive(Default)]
struct State {
    /// The certificate currently held, plus the private key that belongs to it.
    /// The key is NEVER part of [`Credential`] (the public snapshot), so it cannot
    /// leak through a clone, a log line, or the FFI surface.
    cached: Option<Credential>,
    keypair: Option<Arc<ClientKeyPair>>,
    /// The rustls identity of the cached certificate and its leaf's own NotAfter
    /// (plan 047 U1): what a request presents, and when it stops being presentable,
    /// whatever the bundle said. Set and cleared with [`Self::cached`].
    key: Option<HeldKey>,
    /// A refusal was observed for the cached certificate (`invalidate`) — the next
    /// `credential()` must mint and may never return the rejected one
    /// (`control_token_provider.dart:72-79`).
    must_mint: bool,
    /// Unix second before which no mint attempt is made (set by a mint
    /// failure; `control_token_provider.dart:52,147`).
    cooldown_until: u64,
    /// Presence of a recorded mint failure (`_lastError`,
    /// `control_token_provider.dart:53,148`), surfaced when a later call must
    /// error without attempting a mint (cooldown). The fixed
    /// [`MINT_FAILED_REDACTED`] text, never the minter's Display output — see
    /// that const's doc — or a held-user refusal's own message ([`LastError`]).
    last_error: Option<LastError>,
    /// The named user this provider's certificates must be issued to (plan 037
    /// §3.2.2): the config entry's `user` ([`ControlTokenProvider::with_held_user`]),
    /// else the first named certificate adopted, in memory. Changes only from `None`
    /// to a name, in the same critical section that adopts that certificate.
    held_user: Option<String>,
    /// The wait set after the last held-user refusal, while refusals follow one another
    /// ([`next_refusal_backoff`]); `None` once a credential is adopted. Only an adoption
    /// resets it: another kind of failure in between leaves it as it is.
    refusal_backoff: Option<Duration>,
    /// The monotonic instant before which no mint is attempted after a held-user
    /// refusal: the refusal's own wait, or the configured mint cooldown when that is
    /// longer, counted from the end of the refused mint. `None` once a credential is
    /// adopted. Kept apart from the wall-clock [`Self::cooldown_until`], which every
    /// other failure still uses as before.
    refusal_until: Option<Instant>,
}

impl State {
    /// The cached certificate was rejected (a 401, or a TLS alert naming it): drop
    /// it — key and all — and force the next `credential()` to mint, never returning
    /// the rejected value (`control_token_provider.dart:72-79`).
    fn reject_cached(&mut self) {
        self.cached = None;
        self.keypair = None;
        self.key = None;
        self.must_mint = true;
    }

    /// The cached credential with its key, when both are held.
    fn held(&self) -> Option<Held> {
        match (&self.cached, &self.key) {
            (Some(cred), Some(key)) if cred.usable() => Some(Held {
                cred: cred.clone(),
                certified: key.certified.clone(),
                leaf_not_after: key.leaf_not_after,
            }),
            _ => None,
        }
    }
}

/// The rustls identity of the held certificate and its leaf's NotAfter.
#[derive(Clone)]
struct HeldKey {
    certified: Arc<CertifiedKey>,
    leaf_not_after: u64,
}

/// A credential to present, with the identity a transport presents it as (plan 047
/// U1): `http::Client` keys its connection pools by `certified` and checks
/// [`Held::expired`] before every send.
#[derive(Clone, Debug)]
pub(crate) struct Held {
    pub(crate) cred: Credential,
    pub(crate) certified: Arc<CertifiedKey>,
    /// The leaf's own NotAfter (unix seconds), read at adoption.
    leaf_not_after: u64,
}

impl Held {
    /// When this credential stops being presentable: the bundle's expiry or the leaf's
    /// own NotAfter, whichever is first.
    fn expiry(&self) -> u64 {
        effective_expiry(&self.cred, self.leaf_not_after)
    }

    /// Past [`Self::expiry`] at `now`.
    pub(crate) fn expired(&self, now: u64) -> bool {
        now >= self.expiry()
    }
}

/// The bundle's expiry or the leaf's NotAfter, whichever is first.
fn effective_expiry(cred: &Credential, leaf_not_after: u64) -> u64 {
    cred.expires_at_unix
        .map_or(leaf_not_after, |exp| exp.min(leaf_not_after))
}

/// Caches a control certificate, refreshing when missing or within the refresh
/// window of expiry. Concurrent `credential()` callers serialize on the mint
/// (single-flight: a late caller re-checks the cache under the lock and returns the
/// fresh certificate rather than minting again).
///
/// Transport-identity binding is deliberately NOT ported from the Dart
/// provider (plan 001 §3.4): a shed-core `Client` + provider pair is immutable
/// per transport identity — the app layer constructs a NEW `Client` when the
/// host/port/pin changes, which deletes the identity-race class instead of
/// managing it. Recorded as a Phase B invariant.
///
/// Cancellation caveat (accepted limitation — C6 adversarial review #3, plan
/// §9): because the lock is held ACROSS the mint, cancelling a `credential()`
/// future from outside can drop the very future that holds the lock mid-mint.
/// The lock frees on drop, but a remote mint side effect (an SSH mint) may still
/// complete out-of-band, so the caller's immediate retry can start a SECOND
/// concurrent mint. A rare double-mint costs one extra round trip plus one
/// abandoned short-lived certificate — never a lockout (cooldown state mutates
/// only when a mint COMPLETES as a failure) and never a wrong cached credential
/// (the cancelled mint's result is dropped, not cached). The upgrade, if it ever
/// matters, is provider-owned in-flight mint state joined by waiters off the lock
/// — shed-source's watch-based single-flight (`shed-source/src/minter.rs`, module
/// docs) is the in-repo pattern.
pub struct ControlTokenProvider {
    server: String,
    minter: Arc<dyn TokenMinter>,
    /// The clock, unix SECONDS (an `Arc<dyn Fn>` so tests can drive advancing
    /// time — a bare `fn` pointer can't capture per-test mutable state).
    now_unix: Arc<dyn Fn() -> u64 + Send + Sync>,
    /// The monotonic clock the held-user refusal's wait is measured on
    /// ([`State::refusal_until`]): [`Instant::now`], replaced only by tests.
    now_mono: Arc<dyn Fn() -> Instant + Send + Sync>,
    refresh_window: Duration,
    /// Deterministic per-name refresh jitter, derived ONCE from the server
    /// name by [`Self::with_name_jitter`]. Subtracted from the refresh
    /// threshold, so refresh happens EARLIER — a fleet of providers with the
    /// same expiry de-synchronizes instead of thundering the minter together.
    jitter: Duration,
    /// Cooldown started by a mint failure; while it runs, `credential()` makes no
    /// mint attempt (returns the cached still-valid certificate, or the last error).
    mint_cooldown: Duration,
    /// The certificate this provider holds now, mirrored from the state under its
    /// lock: written on every adoption, emptied on a rejection. Read without the state
    /// lock ([`Self::still_holds`]), so a request never waits on a mint to learn whether
    /// its certificate is still the one held.
    cert_resolver: Arc<ClientCertResolver>,
    /// The observer delivery seam ([`CredentialEvents`]) — `None` until an
    /// observer is registered, so an unobserved provider allocates no channel and
    /// starts no thread.
    events: Option<CredentialEvents>,
    state: Mutex<State>,
}

impl ControlTokenProvider {
    pub fn new(server: String, minter: Arc<dyn TokenMinter>) -> Self {
        Self {
            server,
            minter,
            now_unix: Arc::new(default_now_unix),
            now_mono: Arc::new(Instant::now),
            refresh_window: REFRESH_WINDOW,
            jitter: Duration::ZERO,
            mint_cooldown: Duration::ZERO,
            cert_resolver: Arc::new(ClientCertResolver::new()),
            events: None,
            state: Mutex::new(State::default()),
        }
    }

    /// The cell holding this provider's current certificate (`None` when nothing is
    /// held). [`crate::http::Client`] does not present through it: each of its
    /// transports presents one fixed certificate
    /// ([`crate::tls::presenting_client_builder`]).
    pub fn cert_resolver(&self) -> Arc<ClientCertResolver> {
        self.cert_resolver.clone()
    }

    /// Observe this provider's adoptions — `credential_adopted` on every successful
    /// mint (plan 002 §7 P1).
    ///
    /// Starts the dispatcher thread that owns `observer` and delivers to it; see
    /// [`CredentialObserver`]'s delivery contract for what a handler may and may
    /// not assume. Calling this twice replaces the observer — the previous
    /// dispatcher's channel drops and its thread ends.
    pub fn with_observer(mut self, observer: Arc<dyn CredentialObserver>) -> Self {
        self.events = CredentialEvents::start(observer);
        self
    }

    /// Replace the clock (unix seconds). Public, not `#[cfg(test)]`: the seam
    /// must be reachable from shed-app tests and the Phase B bridge (the same
    /// public-builder convention as `SseParser::with_max_event_bytes`).
    pub fn with_now(mut self, now: impl Fn() -> u64 + Send + Sync + 'static) -> Self {
        self.now_unix = Arc::new(now);
        self
    }

    /// Replace the monotonic clock the held-user refusal's wait is measured on (tests
    /// only: production always uses [`Instant::now`]).
    #[cfg(test)]
    pub(crate) fn with_mono_now(
        mut self,
        now: impl Fn() -> Instant + Send + Sync + 'static,
    ) -> Self {
        self.now_mono = Arc::new(now);
        self
    }

    /// Refresh this long before expiry (default [`REFRESH_WINDOW`], 2h —
    /// unchanged desktop behavior; mobile passes 2h5m).
    pub fn with_refresh_window(mut self, window: Duration) -> Self {
        self.refresh_window = window;
        self
    }

    /// Enable deterministic refresh jitter in `[0, max)`: the value is derived
    /// ONCE from the server name via [`name_jitter`] (Dart parity —
    /// `control_token_provider.dart:39`, `nameJitter(name, jitterMs)`) and
    /// SUBTRACTED from the refresh threshold, so this provider refreshes up to
    /// `max` earlier than an un-jittered one. Default off (zero jitter).
    ///
    /// [`name_jitter`] works in the Dart algorithm's millisecond domain for
    /// cross-language stability; the provider's clock is unix seconds, so the
    /// derived jitter truncates to whole seconds here (sub-second precision is
    /// noise against mobile's 5-minute max).
    pub fn with_name_jitter(mut self, max: Duration) -> Self {
        self.jitter = Duration::from_millis(name_jitter(&self.server, max.as_millis() as u64));
        self
    }

    /// After a mint failure, make no further mint attempt until `cooldown` has
    /// elapsed — a polling caller can't storm a host with doomed mints
    /// (`control_token_provider.dart:107-123`). During the cooldown `credential()`
    /// returns the cached still-valid certificate if one exists, else the recorded
    /// last error. Default `0` = off (every call may attempt a mint), except after a
    /// held-user refusal, which always waits its own backoff ([`next_refusal_backoff`]),
    /// or this cooldown when it is longer.
    pub fn with_mint_cooldown(mut self, cooldown: Duration) -> Self {
        self.mint_cooldown = cooldown;
        self
    }

    /// Hold this provider to a named user (the config entry's `user`, written by the
    /// shed CLI). A certificate issued for any other named user, or one that names no
    /// user, is refused at adoption: nothing is cached or presented, the credential
    /// already held stays, and the refusal is the error (and the kept last error). A
    /// certificate for the implicit user is still adopted and changes nothing. After a
    /// refusal no certificate is asked for until its backoff has passed (1 s, doubling
    /// to 30 s, or the configured mint cooldown when that is longer; reset by an
    /// adoption); every call in between gets the same refusal.
    ///
    /// The held user is given once, here, when the app builds its clients at start
    /// (plan 037 §3.2.2): this provider never rereads `config.yaml`, and a change to it
    /// does not reset the wait; an adopted credential or an app restart does. After the
    /// entry is fixed, restart the app; without a restart the next attempt comes within
    /// the wait.
    ///
    /// `None` (or an empty name) holds no user: the first named certificate adopted
    /// sets it, in memory, for the life of this provider. Config wins: a held user given
    /// here is never replaced by a certificate.
    pub fn with_held_user(mut self, user: Option<String>) -> Self {
        self.state.get_mut().held_user = user.filter(|u| !u.is_empty());
        self
    }

    /// The current certificate, minting/refreshing when it is missing, unusable, or
    /// near expiry. FSM ported from Dart's `get()` (`control_token_provider.dart:57-97`),
    /// minus the identity-binding and legacy-host branches (see the type-level docs):
    ///   * after an `invalidate` the mint is FORCED — on failure this errors, never
    ///     returning the rejected certificate (`:72-79`)
    ///   * a still-valid cached certificate inside the refresh window mints
    ///     proactively but KEEPS the cached one when that mint fails (`:81-92`)
    ///   * missing/expired → mint; a failure here is fail-closed (the caller then
    ///     sends nothing) (`:94-96`)
    ///
    /// The "unusable" trigger is not a corner case (Go parity, `4553cc8`): a
    /// provider that holds NOTHING must mint before the first request, not fail
    /// it. Expiry cannot express that state — a credential you never had has no
    /// expiry to be near — so [`Credential::usable`] is checked separately.
    pub async fn credential(&self) -> Result<Credential, ShedError> {
        self.credential_checked()
            .await
            .map(|held| held.cred)
            .map_err(|f| f.error)
    }

    /// [`Self::credential`], with whether a failure is the held-user refusal
    /// ([`CredentialFailure`]).
    pub(crate) async fn credential_checked(&self) -> Result<Held, CredentialFailure> {
        // Hold the lock across the mint so concurrent callers serialize: the
        // first mints, the rest re-check here and return its result.
        let mut st = self.state.lock().await;
        let now = (self.now_unix)();

        // Reactive: a prior rejection means the current credential is refused —
        // mint, and do not fall back to it.
        if st.must_mint {
            return match self.mint_locked(&mut st, now).await {
                Ok(minted) => {
                    st.must_mint = false;
                    Ok(minted)
                }
                Err(e) => Err(e),
            };
        }

        if let Some(current) = st.held() {
            if !current.expired(now) {
                if self.needs_refresh(&current, now) {
                    match self.mint_locked(&mut st, now).await {
                        Ok(minted) => return Ok(minted),
                        Err(e) => {
                            // Keep-valid-on-proactive-failure (strict
                            // improvement #1, `control_token_provider.dart:82-92`):
                            // the refresh mint failed — normally fall through and
                            // return the cached certificate rather than erroring.
                            // BUT `now` was read before awaiting the minter: a slow
                            // mint can finish AFTER the cached one expired, and
                            // returning it then would hand back a dead credential.
                            // Re-read the clock and only keep it if it is STILL
                            // valid against the fresh now; otherwise fail closed
                            // with the real mint error.
                            let fresh_now = (self.now_unix)();
                            if current.expired(fresh_now) {
                                return Err(e);
                            }
                            // A refused replacement keeps the held credential
                            // only after checking it (`keep_only_held_locked`);
                            // when that check dropped it, it is not served.
                            if st.cached.is_none() {
                                return Err(e);
                            }
                        }
                    }
                }
                return Ok(current);
            }
        }

        self.mint_locked(&mut st, now).await
    }

    /// The credential still HELD right now, without minting anything — the
    /// "surviving credential" a caller presents when [`Self::credential`] failed
    /// (Go parity: `clienttoken.Source.Current`, which `cmd/shed`'s client reads
    /// after a failed mint, `66abaa9`).
    ///
    /// A failed mint says nothing about what is already held: `mint_locked`
    /// deliberately leaves the cache alone, so a client whose refresh just failed can
    /// still present what it has — the server may well accept it, and presenting
    /// something beats presenting nothing. `None` means there is genuinely nothing to
    /// send, which is what makes the mint error the request's error: the request is
    /// then not sent at all (`http::Client::credential`).
    ///
    /// Two properties are deliberate:
    ///
    ///   * it never mints and never blocks on one — it takes the same state lock,
    ///     so a call racing an in-flight mint waits for that mint and then sees
    ///     its result, which is the answer the caller wants anyway;
    ///   * a REJECTED credential does not survive here: `reject_cached` drops it
    ///     (Dart parity — "never return the rejected token", pinned by
    ///     `must_mint_failure_errs_even_with_an_unexpired_cached_certificate`). So
    ///     "surviving" means held-and-not-refused: the stale/expired cache a failed
    ///     refresh left behind, or a credential a concurrent caller minted in the
    ///     meantime.
    pub async fn surviving_credential(&self) -> Option<Credential> {
        self.survivor().await.map(|held| held.cred)
    }

    /// [`Self::surviving_credential`] with its key: what a request whose own
    /// resolution failed may still present.
    ///
    /// A certificate past its expiry (the bundle's or its leaf's own NotAfter, on this
    /// provider's clock) is never a survivor, whatever the failure was (plan 047 U1): no
    /// server would accept it, so there is no survivor and the request is not sent at
    /// all. A still-valid certificate is a survivor as before.
    pub(crate) async fn survivor(&self) -> Option<Held> {
        let st = self.state.lock().await;
        let now = (self.now_unix)();
        st.held().filter(|held| !held.expired(now))
    }

    /// Whether `held` is past its expiry on this provider's clock (plan 047 U1: checked
    /// before every send).
    pub(crate) fn expired_now(&self, held: &Held) -> bool {
        held.expired((self.now_unix)())
    }

    /// Whether `held` is still the certificate this provider holds: not rejected and not
    /// replaced since it was resolved. Read from the resolver, which mirrors the held
    /// key under the state lock, so it never waits on a mint.
    pub(crate) fn still_holds(&self, held: &Held) -> bool {
        self.cert_resolver
            .current()
            .is_some_and(|current| Arc::ptr_eq(&current, &held.certified))
    }

    /// Reject `held` if it is still the certificate held (a request that presented it
    /// was refused); a certificate already replaced is left alone, so a refusal of an
    /// older certificate never discards a newer one (Go's `Reject(sentGen)`).
    pub(crate) async fn reject_held(&self, held: &Held) {
        let mut st = self.state.lock().await;
        if st
            .key
            .as_ref()
            .is_some_and(|key| Arc::ptr_eq(&key.certified, &held.certified))
        {
            self.reject_locked(&mut st);
        }
    }

    /// Drop the cached certificate so the next `credential()` force-mints: a request
    /// that presented it was refused.
    ///
    /// Unconditional: whatever is held now is dropped. [`crate::http::Client`] knows
    /// which certificate a refused request presented (each of its transports presents
    /// one) and uses [`Self::reject_held`], which leaves a newer certificate alone.
    ///
    /// The cost of an unattributed call is bounded and small: at worst one extra mint,
    /// because the mint is single-flighted under this same lock.
    pub async fn invalidate(&self) {
        let mut st = self.state.lock().await;
        self.reject_locked(&mut st);
    }

    /// Reject the cached credential and withdraw it from the transport, both
    /// under the caller's ALREADY-HELD state lock.
    ///
    /// The ordering is the point. These are two writes to two different cells,
    /// and the state lock is what serializes every other mutation of the pair
    /// (`mint_locked` installs a credential and its certificate under it). An
    /// invalidation that dropped the lock first leaves a window in which a
    /// concurrent mint can acquire the lock, install credential N+1, and publish
    /// its certificate, only for the older invalidation to then clear the
    /// resolver: the provider believes it holds N+1 while the transport presents
    /// nothing. Taking `&mut State` rather than `&self` is deliberate — the caller
    /// cannot invoke this without the guard in hand.
    fn reject_locked(&self, st: &mut State) {
        st.reject_cached();
        self.cert_resolver.set(None);
    }

    /// One mint attempt under the held state lock (the single-flight point),
    /// with the failure cooldown — Dart's `_mint` + `_doMint`
    /// (`control_token_provider.dart:107-151`): inside the cooldown no attempt
    /// is made (the recorded redacted error is returned, state untouched); a
    /// success replaces the cache and clears the last error; a failure starts
    /// the cooldown, records the fixed [`MINT_FAILED_REDACTED`] marker (never
    /// the minter's Display text — it can embed secrets), returns the REAL
    /// error to this immediate caller, and leaves the cache alone (an
    /// expired-but-cached certificate stays for a later retry; a still-valid one
    /// backs keep-valid).
    ///
    /// The mint and the adoption are two steps with two failure kinds (plan 037
    /// §3.2.2): a MINTER failure always records the fixed marker, whatever its
    /// text; an adoption that REFUSES a certificate for the wrong user records
    /// that refusal's own message (built from checked names only, never minter
    /// text) and returns it as [`ShedError::Config`]; any other adoption failure
    /// records the fixed marker. Every outcome is recorded under the state lock
    /// held across the mint, so no other caller can start a mint before it.
    ///
    /// A held-user refusal also starts the refusal backoff ([`next_refusal_backoff`]):
    /// until it has passed no mint is attempted (so the server issues no more
    /// certificates for the other user), and every call gets the same refusal, flagged
    /// as one ([`CredentialFailure`]). Its wait is the backoff or the configured mint
    /// cooldown, whichever is longer, measured on the monotonic clock
    /// ([`State::refusal_until`]), never on the wall clock the other failures use.
    async fn mint_locked(&self, st: &mut State, now: u64) -> Result<Held, CredentialFailure> {
        if let Some(until) = st.refusal_until {
            if (self.now_mono)() < until {
                return Err(CredentialFailure {
                    error: last_error(st),
                    held_user_refused: matches!(st.last_error, Some(LastError::Refused(_))),
                });
            }
        }
        if now < st.cooldown_until {
            return Err(CredentialFailure {
                error: last_error(st),
                held_user_refused: matches!(st.last_error, Some(LastError::Refused(_))),
            });
        }
        // A fresh keypair per mint keeps key lifetime == certificate lifetime
        // (plan 001 D5).
        let keypair = Arc::new(ClientKeyPair::generate().map_err(CredentialFailure::other)?);
        let req = CredentialRequest {
            csr_base64: keypair.csr_base64(),
        };
        let minted = match self.minter.mint_credential(&self.server, &req).await {
            Ok(minted) => minted,
            Err(e) => {
                return Err(CredentialFailure::other(self.record_failure(
                    st,
                    LastError::Redacted,
                    e,
                )))
            }
        };
        match self.adopt(minted, &keypair, st.held_user.as_deref(), now) {
            Ok(adopted) => {
                // The first named certificate sets the held user, in the same
                // critical section that caches it: no later read can see the
                // certificate without the binding. An implicit one changes nothing.
                if let (None, CertUser::Named(name)) = (&st.held_user, &adopted.user) {
                    st.held_user = Some(name.clone());
                }
                let cred = adopted.cred;
                st.cached = Some(cred.clone());
                st.keypair = Some(adopted.keypair);
                st.key = Some(HeldKey {
                    certified: adopted.certified.clone(),
                    leaf_not_after: adopted.leaf_not_after,
                });
                st.last_error = None;
                st.refusal_backoff = None;
                st.refusal_until = None;
                // Mirror the held key BEFORE returning ([`Self::still_holds`]).
                self.cert_resolver.set(Some(adopted.certified.clone()));
                self.emit_adopted(&cred);
                Ok(Held {
                    cred,
                    certified: adopted.certified,
                    leaf_not_after: adopted.leaf_not_after,
                })
            }
            Err(AdoptFailure::Refused(msg)) => {
                // The held credential stays (it is presented while still valid),
                // but only after a positive check that it is for the user held.
                self.keep_only_held_locked(st);
                let wait = next_refusal_backoff(st.refusal_backoff);
                st.refusal_backoff = Some(wait);
                // The whole wait, the configured cooldown included, on the monotonic
                // clock read after the mint (it took time): the wall-clock cooldown is
                // cleared, so neither a sub-second refusal time nor a wall clock moved
                // either way can shorten or stretch it.
                // A configured cooldown too long for the clock to hold is held to a
                // year, not allowed to overflow the deadline.
                let now = (self.now_mono)();
                let whole = wait.max(self.mint_cooldown).min(REFUSAL_WAIT_LIMIT);
                st.refusal_until = Some(
                    now.checked_add(whole)
                        .or_else(|| now.checked_add(wait))
                        .unwrap_or(now),
                );
                st.cooldown_until = 0;
                st.last_error = Some(LastError::Refused(msg.clone()));
                Err(CredentialFailure {
                    error: ShedError::Config(msg),
                    held_user_refused: true,
                })
            }
            Err(AdoptFailure::Other(e)) => Err(CredentialFailure::other(self.record_failure(
                st,
                LastError::Redacted,
                e,
            ))),
        }
    }

    /// Record a failed mint or adoption under the held state lock: start the
    /// cooldown and keep `kept` as the last error. Returns `e` for the immediate
    /// caller. (A held-user refusal records its own wait instead.)
    fn record_failure(&self, st: &mut State, kept: LastError, e: ShedError) -> ShedError {
        // Fresh clock read for the cooldown start (Dart `_doMint`
        // re-reads `_now()`, `:147` — the mint itself took time).
        st.cooldown_until = (self.now_unix)() + self.mint_cooldown.as_secs();
        st.last_error = Some(kept);
        e
    }

    /// After a refused replacement, keep the cached certificate only when it is
    /// positively for the held user or the implicit user; anything else (a
    /// certificate whose user cannot be read, or names another user or none) is
    /// dropped and withdrawn from the transport. Every certificate this provider
    /// adopted already passed the same rule, so this drops nothing in practice: it
    /// is the check that keeping the held credential rests on, made where it is
    /// kept rather than assumed.
    fn keep_only_held_locked(&self, st: &mut State) {
        let Some(cached) = &st.cached else { return };
        let keep = match cert_user_pem(&cached.cert_pem) {
            Ok(CertUser::Implicit) => true,
            Ok(CertUser::Named(name)) => st.held_user.as_deref() == Some(name.as_str()),
            Ok(CertUser::Unbound) | Err(_) => false,
        };
        if !keep {
            self.reject_locked(st);
        }
    }

    /// Queue the `credential_adopted` notification for a credential just adopted.
    ///
    /// Called from [`Self::mint_locked`], i.e. with the state lock HELD — but only
    /// the ENQUEUE happens here (a channel send, O(1), no foreign code). Every
    /// handler runs on the dispatcher thread with no lock held, which is what makes
    /// a blocking or re-entrant observer harmless (plan 002 §7 P1).
    ///
    /// Emitting under the lock rather than after it is deliberate: the lock is what
    /// serializes adoptions, so enqueueing inside it is what guarantees the queue's
    /// order IS the adoption order. Post-lock emission would let two mints reorder.
    fn emit_adopted(&self, cred: &Credential) {
        let Some(events) = &self.events else {
            return;
        };
        events.emit(CredentialAdopted {
            server: self.server.clone(),
            expires_at_unix: cred.expires_at_unix,
        });
    }

    /// Validate a freshly minted certificate and turn it into the triple the state
    /// machine stores: the public snapshot, the private key it belongs to, and the
    /// rustls identity to present.
    ///
    /// Fail-closed on every shape that cannot authenticate:
    ///   * a certificate that does not match the key we generated for the CSR
    ///     (caught by [`certified_key_from_pem`], which verifies the pairing);
    ///   * a certificate whose user cannot be read ([`cert_user_pem`] errs);
    ///   * a certificate the held-user rule refuses ([`held_user_refusal`]: one that
    ///     names no user, or a named user other than `held`) — the one
    ///     [`AdoptFailure::Refused`] case;
    ///   * a leaf whose NotAfter cannot be read, or has passed at `now` (plan 047 U1:
    ///     the leaf's own validity, which a bundle's `expires_at` cannot extend).
    fn adopt(
        &self,
        c: MintedCertificate,
        keypair: &Arc<ClientKeyPair>,
        held: Option<&str>,
        now: u64,
    ) -> Result<Adopted, AdoptFailure> {
        // The user first: a refusal names the users, and must not depend on
        // whether the key happened to match.
        let user = cert_user_pem(&c.cert_pem).map_err(|e| {
            AdoptFailure::Other(ShedError::Transport(format!(
                "minted client certificate unusable: {e}"
            )))
        })?;
        if let Some(msg) = held_user_refusal(&self.server, held, &user) {
            return Err(AdoptFailure::Refused(msg));
        }
        let certified =
            certified_key_from_pem(&c.cert_pem, keypair.key_pkcs8_der()).map_err(|e| {
                AdoptFailure::Other(ShedError::Transport(format!(
                    "minted client certificate unusable: {e}"
                )))
            })?;
        let leaf_not_after = cert_not_after_pem(&c.cert_pem)
            .and_then(|t| u64::try_from(t).ok())
            .ok_or_else(|| {
                AdoptFailure::Other(ShedError::Transport(
                    "minted client certificate unusable: its validity cannot be read".into(),
                ))
            })?;
        if now >= leaf_not_after {
            return Err(AdoptFailure::Other(ShedError::Transport(
                "minted client certificate unusable: it has already expired".into(),
            )));
        }
        Ok(Adopted {
            leaf_not_after,
            cred: Credential {
                cert_pem: c.cert_pem,
                cert_serial: c.serial,
                expires_at_unix: c.expires_at_unix,
            },
            keypair: keypair.clone(),
            certified: Arc::new(certified),
            user,
        })
    }

    /// Within the refresh window of expiry: `now >= exp - window - jitter`
    /// (`control_token_provider.dart:162-166`; the jitter subtraction makes
    /// refresh earlier). No expiry → never (only `invalidate` refreshes).
    /// `saturating_sub` matches Dart's signed math: a threshold below zero
    /// means "always refresh".
    ///
    /// The schedule follows the bundle's expiry, as Go's does; whether the certificate
    /// may still be presented follows the leaf too ([`Held::expired`]), so a leaf that
    /// ends before its bundle says is renewed when it expires rather than presented.
    fn needs_refresh(&self, t: &Held, now: u64) -> bool {
        match t.cred.expires_at_unix {
            None => false,
            Some(exp) => {
                now >= exp.saturating_sub(self.refresh_window.as_secs() + self.jitter.as_secs())
            }
        }
    }
}

/// The error for a `credential()` call blocked from minting (cooldown): the
/// recorded redacted marker, a recorded held-user refusal (as
/// [`ShedError::Config`], the shape its first caller got), or a generic
/// fail-closed message (Dart's `_lastError ?? AppError.authExpired()`,
/// `control_token_provider.dart:78,96` — except the persisted text is never the
/// original minter error).
fn last_error(st: &State) -> ShedError {
    match &st.last_error {
        Some(LastError::Refused(msg)) => ShedError::Config(msg.clone()),
        Some(LastError::Redacted) => ShedError::Transport(MINT_FAILED_REDACTED.into()),
        None => ShedError::Transport(
            "no valid client certificate is held and none can be minted now".into(),
        ),
    }
}

fn default_now_unix() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

/// A test clock for a [`ControlTokenProvider`]: a wall clock in milliseconds, read by
/// the provider in whole unix seconds ([`ControlTokenProvider::with_now`]), and a
/// monotonic clock in milliseconds ([`ControlTokenProvider::with_mono_now`]).
/// [`Self::advance`] moves both, as time passing does; [`Self::set_wall_back`] and
/// [`Self::set_wall_forward`] move only the wall clock, as a person or NTP setting it does.
#[cfg(test)]
#[derive(Clone)]
pub(crate) struct TestClock {
    wall_ms: Arc<std::sync::atomic::AtomicU64>,
    mono_ms: Arc<std::sync::atomic::AtomicU64>,
    base: Instant,
}

#[cfg(test)]
impl TestClock {
    /// A clock whose wall time starts at `wall_ms` milliseconds after the epoch.
    pub(crate) fn at_wall_ms(wall_ms: u64) -> Self {
        Self {
            wall_ms: Arc::new(std::sync::atomic::AtomicU64::new(wall_ms)),
            mono_ms: Arc::new(std::sync::atomic::AtomicU64::new(0)),
            base: Instant::now(),
        }
    }

    pub(crate) fn new() -> Self {
        Self::at_wall_ms(1_000_000_000)
    }

    /// `p` reading both of this clock's halves.
    pub(crate) fn on(&self, p: ControlTokenProvider) -> ControlTokenProvider {
        use std::sync::atomic::Ordering;
        let wall = self.wall_ms.clone();
        let mono = self.mono_ms.clone();
        let base = self.base;
        p.with_now(move || wall.load(Ordering::SeqCst) / 1000)
            .with_mono_now(move || base + Duration::from_millis(mono.load(Ordering::SeqCst)))
    }

    /// Time passes: both clocks move by `by`.
    pub(crate) fn advance(&self, by: Duration) {
        use std::sync::atomic::Ordering;
        let ms = by.as_millis() as u64;
        self.wall_ms.fetch_add(ms, Ordering::SeqCst);
        self.mono_ms.fetch_add(ms, Ordering::SeqCst);
    }

    /// The wall clock is set back by `by`; no time passes.
    pub(crate) fn set_wall_back(&self, by: Duration) {
        use std::sync::atomic::Ordering;
        self.wall_ms
            .fetch_sub(by.as_millis() as u64, Ordering::SeqCst);
    }

    /// The wall clock is set forward by `by`; no time passes.
    pub(crate) fn set_wall_forward(&self, by: Duration) {
        use std::sync::atomic::Ordering;
        self.wall_ms
            .fetch_add(by.as_millis() as u64, Ordering::SeqCst);
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::testtls::{valid_window, TestCa};
    use std::sync::atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering};

    // Port coverage of mobile's `control_token_provider_test.dart:28-252`
    // (plan 001 §7 AC#4), on certificates since plan 047 (the token cases became
    // certificate cases; a credential's identity is its serial, `1`, `2`, ...). NOT
    // ported (§3.4 decision, see the type docs): the two identity-binding cases — a
    // shed-core Client+provider pair is immutable per transport identity. Gone with
    // token mode: the config seed (`with_seed`) — a provider's first credential is
    // always minted, so the seed cases mint it first ([`prime`]) — and the stale-401
    // guard (a certificate cannot be attributed to a request, so invalidation is
    // unconditional).

    /// A minter that counts calls and signs the provider's CSR with serial `<n>` (or
    /// fails — the switch is runtime-flippable, the Dart tests' `shouldFail`
    /// captures; a FAILED attempt is counted in `n` too). Each successful mint takes
    /// the next expiry from `expiries` (the last repeats), so a test can mint a
    /// "seed" with one expiry and its replacements with another; a delay lets one
    /// force single-flight.
    struct MockMinter {
        ca: TestCa,
        calls: AtomicUsize,
        fail: AtomicBool,
        expiries: std::sync::Mutex<Vec<Option<u64>>>,
        delay_ms: u64,
    }

    impl MockMinter {
        fn new(fail: bool, expires_at_unix: Option<u64>, delay_ms: u64) -> Arc<Self> {
            Self::scripted(fail, vec![expires_at_unix], delay_ms)
        }
        fn scripted(fail: bool, expiries: Vec<Option<u64>>, delay_ms: u64) -> Arc<Self> {
            Arc::new(Self {
                ca: TestCa::new("shed-ca"),
                calls: AtomicUsize::new(0),
                fail: AtomicBool::new(fail),
                expiries: std::sync::Mutex::new(expiries),
                delay_ms,
            })
        }
        fn ok() -> Arc<Self> {
            Self::new(false, None, 0)
        }
        fn failing() -> Arc<Self> {
            Self::new(true, None, 0)
        }
        /// The Dart FSM tests' minter shape: a first credential (the "seed")
        /// expiring at `seed_exp`, then far-future replacements.
        fn seeded(seed_exp: u64) -> Arc<Self> {
            Self::scripted(false, vec![Some(seed_exp), Some(FAR_FUTURE)], 0)
        }
        fn set_fail(&self, v: bool) {
            self.fail.store(v, Ordering::SeqCst);
        }
        fn count(&self) -> usize {
            self.calls.load(Ordering::SeqCst)
        }
    }

    #[async_trait::async_trait]
    impl TokenMinter for MockMinter {
        async fn mint_credential(
            &self,
            _server: &str,
            req: &CredentialRequest,
        ) -> Result<MintedCertificate, ShedError> {
            use base64::Engine as _;
            let n = self.calls.fetch_add(1, Ordering::SeqCst) + 1;
            if self.delay_ms > 0 {
                tokio::time::sleep(Duration::from_millis(self.delay_ms)).await;
            }
            if self.fail.load(Ordering::SeqCst) {
                return Err(ShedError::Transport("mint failed".into()));
            }
            let expires_at_unix = {
                let mut script = self.expiries.lock().unwrap();
                if script.len() > 1 {
                    script.remove(0)
                } else {
                    script[0]
                }
            };
            let der = base64::engine::general_purpose::STANDARD
                .decode(req.csr_base64())
                .unwrap();
            let (cert_pem, serial) =
                self.ca
                    .sign_csr(&der, "SHA256:abc", "control", n as u64, valid_window());
            Ok(MintedCertificate {
                cert_pem,
                serial,
                expires_at_unix,
            })
        }
    }

    /// Dart's `farFuture` (99999999 ms there; unix seconds here — only "far
    /// beyond every test clock" matters).
    const FAR_FUTURE: u64 = 99_999_999;

    /// The serial of the credential `p` resolves now.
    async fn serial(p: &ControlTokenProvider) -> Result<String, ShedError> {
        p.credential().await.map(|c| c.cert_serial)
    }

    /// Mint `p`'s first credential (serial `1`) with the minter succeeding, then put
    /// the minter's failure switch back: the seed of the Dart cases.
    async fn prime(p: &ControlTokenProvider, minter: &MockMinter, fail_after: bool) {
        minter.set_fail(false);
        assert_eq!(serial(p).await.unwrap(), "1");
        minter.set_fail(fail_after);
    }

    #[tokio::test]
    async fn caches_a_no_expiry_certificate() {
        let minter = MockMinter::ok();
        let p = ControlTokenProvider::new("mini2".into(), minter.clone());
        assert_eq!(serial(&p).await.unwrap(), "1");
        assert_eq!(serial(&p).await.unwrap(), "1"); // cached, no re-mint
        assert_eq!(minter.count(), 1);
    }

    #[tokio::test]
    async fn invalidate_forces_remint() {
        let minter = MockMinter::ok();
        let p = ControlTokenProvider::new("mini2".into(), minter.clone());
        assert_eq!(serial(&p).await.unwrap(), "1");
        p.invalidate().await;
        assert_eq!(serial(&p).await.unwrap(), "2");
        assert_eq!(minter.count(), 2);
    }

    #[tokio::test]
    async fn refreshes_within_expiry_window() {
        // Expiry = now → expired → re-mint each call.
        let now = default_now_unix();
        let minter = MockMinter::new(false, Some(now), 0);
        let p = ControlTokenProvider::new("mini2".into(), minter.clone());
        assert_eq!(serial(&p).await.unwrap(), "1");
        assert_eq!(serial(&p).await.unwrap(), "2");
        assert_eq!(minter.count(), 2);
    }

    #[tokio::test]
    async fn does_not_refresh_far_from_expiry() {
        let far = default_now_unix() + 10 * 60 * 60; // 10h out, beyond the 2h window
        let minter = MockMinter::new(false, Some(far), 0);
        let p = ControlTokenProvider::new("mini2".into(), minter.clone());
        assert_eq!(serial(&p).await.unwrap(), "1");
        assert_eq!(serial(&p).await.unwrap(), "1"); // still fresh
        assert_eq!(minter.count(), 1);
    }

    #[tokio::test]
    async fn mint_failure_is_fail_closed() {
        let minter = MockMinter::failing();
        let p = ControlTokenProvider::new("mini2".into(), minter);
        assert!(p.credential().await.is_err()); // caller then sends nothing
        assert_eq!(p.surviving_credential().await, None);
    }

    #[tokio::test]
    async fn an_unreadable_minted_certificate_is_fail_closed() {
        struct EmptyMinter;
        #[async_trait::async_trait]
        impl TokenMinter for EmptyMinter {
            async fn mint_credential(
                &self,
                _server: &str,
                _req: &CredentialRequest,
            ) -> Result<MintedCertificate, ShedError> {
                Ok(MintedCertificate {
                    cert_pem: String::new(),
                    serial: "1".into(),
                    expires_at_unix: None,
                })
            }
        }
        let p = ControlTokenProvider::new("mini2".into(), Arc::new(EmptyMinter));
        assert!(p.credential().await.is_err()); // mint failure, not cached
        assert_eq!(p.surviving_credential().await, None);
    }

    // Also the port of Dart's `collapses concurrent mints into one
    // (single-flight)` (`control_token_provider_test.dart:114-134`): every caller
    // must mint, and the held lock collapses them to one.
    #[tokio::test]
    async fn concurrent_callers_mint_once() {
        // Single-flight: a slow mint + concurrent callers → exactly one mint.
        let minter = MockMinter::new(false, None, 40);
        let p = Arc::new(ControlTokenProvider::new("mini2".into(), minter.clone()));
        let (a, b, c) = tokio::join!(serial(&p), serial(&p), serial(&p));
        assert_eq!(a.unwrap(), "1");
        assert_eq!(b.unwrap(), "1");
        assert_eq!(c.unwrap(), "1");
        assert_eq!(minter.count(), 1);
    }

    // ---- mobile FSM ports (control_token_provider_test.dart:28-252) ----

    // Dart `uses the config seed without minting when it is fresh` (:47-62): a
    // fresh held credential is used without minting.
    #[tokio::test]
    async fn uses_a_fresh_credential_without_minting() {
        let minter = MockMinter::seeded(FAR_FUTURE);
        let p = ControlTokenProvider::new("mini3".into(), minter.clone())
            .with_now(|| 0)
            .with_refresh_window(Duration::from_secs(1000));
        prime(&p, &minter, false).await;
        assert_eq!(serial(&p).await.unwrap(), "1");
        assert_eq!(minter.count(), 1);
    }

    // Dart `proactively mints when within the refresh window` (:64-79).
    #[tokio::test]
    async fn proactively_mints_within_the_refresh_window() {
        let minter = MockMinter::seeded(10_000);
        let p = ControlTokenProvider::new("mini3".into(), minter.clone())
            .with_now(|| 9000)
            .with_refresh_window(Duration::from_secs(5000));
        prime(&p, &minter, false).await;
        // 9000 >= 10000 - 5000 → inside the window (not yet expired) → mint.
        assert_eq!(serial(&p).await.unwrap(), "2");
        assert_eq!(minter.count(), 2);
    }

    // Dart `keeps a still-valid token when a proactive mint fails` (:81-91) —
    // strict improvement #1 over the pre-C6 Rust FSM, which errored here.
    #[tokio::test]
    async fn keeps_a_still_valid_certificate_when_a_proactive_mint_fails() {
        let minter = MockMinter::seeded(10_000);
        let p = ControlTokenProvider::new("mini3".into(), minter.clone())
            .with_now(|| 9000)
            .with_refresh_window(Duration::from_secs(5000));
        prime(&p, &minter, true).await;
        assert_eq!(serial(&p).await.unwrap(), "1"); // kept, not an error
        assert_eq!(minter.count(), 2); // the refresh mint WAS attempted
    }

    // Finding 4 (fail-closed correctness): `now` is captured BEFORE awaiting the
    // minter, so a SLOW proactive mint can finish after the cached certificate has
    // expired. Keep-valid must re-check the clock and NOT serve a now-expired
    // one. A minter that advances the shared clock while it runs models the
    // slow mint; the two sub-cases are (a) clock crosses expiry → Err, and (b)
    // clock stays before expiry → the still-valid cached certificate.
    #[tokio::test]
    async fn proactive_mint_failure_fails_closed_when_the_clock_crossed_expiry() {
        // Mints the seed (expiry 1000) on its first call; every later call fails
        // and, mid-mint, advances the shared clock to a target (simulating
        // wall-clock elapsing during a slow doomed mint).
        struct SlowFailMinter {
            seed: Arc<MockMinter>,
            clock: Arc<AtomicU64>,
            advance_to: u64,
        }
        #[async_trait::async_trait]
        impl TokenMinter for SlowFailMinter {
            async fn mint_credential(
                &self,
                server: &str,
                req: &CredentialRequest,
            ) -> Result<MintedCertificate, ShedError> {
                if self.seed.count() == 0 {
                    return self.seed.mint_credential(server, req).await;
                }
                self.clock.store(self.advance_to, Ordering::SeqCst);
                Err(ShedError::Transport("mint failed".into()))
            }
        }
        let provider = |clock: &Arc<AtomicU64>, advance_to: u64| {
            ControlTokenProvider::new(
                "box.example.test".into(),
                Arc::new(SlowFailMinter {
                    seed: MockMinter::seeded(1000),
                    clock: clock.clone(),
                    advance_to,
                }),
            )
            .with_now({
                let clock = clock.clone();
                move || clock.load(Ordering::SeqCst)
            })
            .with_refresh_window(Duration::from_secs(5000)) // 900 >= 1000-5000 → in window
        };

        // (a) clock advances 900 -> 1500, past the 1000 expiry → fail closed.
        let clock = Arc::new(AtomicU64::new(900));
        let p = provider(&clock, 1500);
        assert_eq!(serial(&p).await.unwrap(), "1"); // the seed
                                                    // In the refresh window, mint attempted, fails, and by the time it
                                                    // returns the clock reads 1500 >= 1000 → the cached one is now expired.
        assert!(
            p.credential().await.is_err(),
            "must not return the now-expired cached certificate"
        );
        assert_eq!(clock.load(Ordering::SeqCst), 1500);

        // (b) clock stays at 900 (mint fails without wall-clock crossing expiry)
        // → the still-valid cached certificate is kept.
        let clock = Arc::new(AtomicU64::new(900));
        let p = provider(&clock, 900);
        assert_eq!(serial(&p).await.unwrap(), "1");
        assert_eq!(serial(&p).await.unwrap(), "1"); // still valid → kept
    }

    // Dart `mints when the seed is expired, throwing if that mint fails`
    // (:93-112). Cooldown 0 (the default) so the immediate retry may mint.
    #[tokio::test]
    async fn expired_credential_mints_and_errs_when_that_mint_fails() {
        let minter = MockMinter::seeded(1000);
        let p =
            ControlTokenProvider::new("box.example.test".into(), minter.clone()).with_now(|| 5000);
        prime(&p, &minter, true).await; // the seed is already expired at 5000
        assert!(p.credential().await.is_err());
        minter.set_fail(false);
        assert_eq!(serial(&p).await.unwrap(), "3"); // attempt 2 failed
        assert_eq!(minter.count(), 3);
    }

    // Dart `forces a fresh mint on invalidate (401), never the rejected token`
    // (:136-155).
    #[tokio::test]
    async fn invalidate_forces_a_fresh_mint_never_the_rejected_certificate() {
        let minter = MockMinter::seeded(FAR_FUTURE);
        let p = ControlTokenProvider::new("mini3".into(), minter.clone())
            .with_now(|| 0)
            .with_refresh_window(Duration::from_secs(1));
        prime(&p, &minter, false).await;
        p.invalidate().await;
        assert_eq!(serial(&p).await.unwrap(), "2");
        assert_eq!(minter.count(), 2);
    }

    // The must-mint failure half of Dart's `get()` reactive branch (:72-79):
    // after an invalidate, a failed mint is an ERROR — the still-valid (but
    // rejected) certificate is never handed back.
    #[tokio::test]
    async fn must_mint_failure_errs_even_with_an_unexpired_cached_certificate() {
        let minter = MockMinter::seeded(FAR_FUTURE);
        let p = ControlTokenProvider::new("mini3".into(), minter.clone())
            .with_now(|| 0)
            .with_refresh_window(Duration::from_secs(1));
        prime(&p, &minter, true).await;
        assert_eq!(serial(&p).await.unwrap(), "1"); // far from expiry: no mint
        assert_eq!(minter.count(), 1);
        p.invalidate().await;
        assert!(p.credential().await.is_err()); // forced mint failed → Err, not "1"
        assert_eq!(minter.count(), 2);
        assert_eq!(p.surviving_credential().await, None);
    }

    // Dart `does not re-mint within the cooldown after a failed mint`
    // (:157-179). Dart drives ms; the Rust clock is unix seconds — same
    // numbers, seconds domain.
    #[tokio::test]
    async fn does_not_remint_within_the_cooldown_after_a_failed_mint() {
        let now = Arc::new(AtomicU64::new(5000));
        let minter = MockMinter::new(true, Some(FAR_FUTURE), 0);
        let p = ControlTokenProvider::new("mini3".into(), minter.clone())
            .with_now({
                let now = now.clone();
                move || now.load(Ordering::SeqCst)
            })
            .with_mint_cooldown(Duration::from_secs(1000));
        assert!(p.credential().await.is_err()); // fails; cooldown until 6000
        assert_eq!(minter.count(), 1);
        now.store(5500, Ordering::SeqCst); // within cooldown → NO mint attempt
        assert!(p.credential().await.is_err());
        assert_eq!(minter.count(), 1);
        now.store(6000, Ordering::SeqCst); // cooldown elapsed → mints again
        assert!(p.credential().await.is_err());
        assert_eq!(minter.count(), 2);
    }

    // The cooldown's still-valid half (plan §3.4): during a cooldown a cached
    // still-valid certificate is returned WITHOUT a mint attempt.
    #[tokio::test]
    async fn cooldown_returns_the_cached_still_valid_certificate_without_minting() {
        let now = Arc::new(AtomicU64::new(9000));
        let minter = MockMinter::seeded(10_000);
        let p = ControlTokenProvider::new("mini3".into(), minter.clone())
            .with_now({
                let now = now.clone();
                move || now.load(Ordering::SeqCst)
            })
            .with_refresh_window(Duration::from_secs(5000))
            .with_mint_cooldown(Duration::from_secs(1000));
        prime(&p, &minter, true).await;
        // In the refresh window: the mint fails (keep-valid) + starts cooldown.
        assert_eq!(serial(&p).await.unwrap(), "1");
        assert_eq!(minter.count(), 2);
        now.store(9100, Ordering::SeqCst); // still in window, cooldown active
        assert_eq!(serial(&p).await.unwrap(), "1");
        assert_eq!(minter.count(), 2); // no second attempt
    }

    // C6 adversarial review #2b: the PERSISTED last_error (served on later
    // cooldown-blocked calls) is the fixed redacted marker — a minter error
    // embedding secret material must never be stored and replayed. The
    // immediate caller of the failing mint still receives the real error
    // (pre-C6 propagation parity; Dart rethrows too, :149).
    #[tokio::test]
    async fn cooldown_blocked_error_is_redacted_never_the_minter_text() {
        struct SecretErrMinter;
        #[async_trait::async_trait]
        impl TokenMinter for SecretErrMinter {
            async fn mint_credential(
                &self,
                _server: &str,
                _req: &CredentialRequest,
            ) -> Result<MintedCertificate, ShedError> {
                Err(ShedError::Transport(
                    "mint blew up: SECRET-KEY-MATERIAL".into(),
                ))
            }
        }
        let now = Arc::new(AtomicU64::new(5000));
        let p = ControlTokenProvider::new("mini3".into(), Arc::new(SecretErrMinter))
            .with_now({
                let now = now.clone();
                move || now.load(Ordering::SeqCst)
            })
            .with_mint_cooldown(Duration::from_secs(1000));
        let immediate = p.credential().await.unwrap_err().to_string();
        // The immediate failure surfaces the minter's real error.
        assert!(
            immediate.contains("SECRET-KEY-MATERIAL"),
            "got: {immediate}"
        );
        // A later cooldown-blocked call serves only the redacted marker.
        now.store(5500, Ordering::SeqCst);
        let blocked = p.credential().await.unwrap_err().to_string();
        assert!(
            !blocked.contains("SECRET"),
            "persisted error leaked: {blocked}"
        );
        assert!(
            blocked.contains("control certificate mint failed"),
            "got: {blocked}"
        );
    }

    // Jitter is SUBTRACTED from the refresh threshold — refresh happens
    // EARLIER. name_jitter("my-server", 300000 ms) = 145668 ms → 145 s in the
    // provider's seconds-domain comparison. exp = 100000, window = 1000 s:
    // threshold without jitter = 99000, with = 98855. At now = 98900 only the
    // jittered provider refreshes.
    #[tokio::test]
    async fn name_jitter_is_subtracted_so_refresh_happens_earlier() {
        let jittered_minter = MockMinter::seeded(100_000);
        let jittered = ControlTokenProvider::new("my-server".into(), jittered_minter.clone())
            .with_now(|| 98_900)
            .with_refresh_window(Duration::from_secs(1000))
            .with_name_jitter(Duration::from_secs(300));
        prime(&jittered, &jittered_minter, false).await;
        assert_eq!(serial(&jittered).await.unwrap(), "2");
        assert_eq!(jittered_minter.count(), 2);

        let plain_minter = MockMinter::seeded(100_000);
        let plain = ControlTokenProvider::new("my-server".into(), plain_minter.clone())
            .with_now(|| 98_900)
            .with_refresh_window(Duration::from_secs(1000));
        prime(&plain, &plain_minter, false).await;
        assert_eq!(serial(&plain).await.unwrap(), "1");
        assert_eq!(plain_minter.count(), 1);
    }

    // Cross-language vectors for [`name_jitter`] (plan §3.4/AC#5): expected
    // values derived by running the Dart algorithm
    // (`control_token_provider.dart:175-181`) by hand — per UTF-16 code unit,
    // h = (h*31 + cu).toSigned(32), then h.abs() % max(maxMs, 1).
    #[test]
    fn name_jitter_matches_the_dart_algorithm() {
        // "my-server" (ASCII), code units m=109 y=121 -=45 s=115 e=101 r=114
        // v=118 e=101 r=114:
        //   109 → 3500 → 108545 → 3365010 → 104315411
        //   → 104315411*31+114 = 3233777855   → wraps to -1061189441
        //   → -1061189441*31+118              → wraps to  1462865815
        //   →  1462865815*31+101              → wraps to -1895799890
        //   → -1895799890*31+114              → wraps to  1359745668
        // abs(1359745668) % 300000 = 145668; % 1000 = 668.
        assert_eq!(name_jitter("my-server", 300_000), 145_668);
        assert_eq!(name_jitter("my-server", 1_000), 668);

        // "grüß-server" (non-ASCII, still BMP — ONE code unit each: ü=252
        // ß=223), units g=103 r=114 ü=252 ß=223 -=45 s=115 e=101 r=114 v=118
        // e=101 r=114:
        //   103 → 3307 → 102769 → 3186062 → 98767967
        //   → 98767967*31+115 = 3061807092    → wraps to -1233160204
        //   → -1233160204*31+101              → wraps to   426739441
        //   →   426739441*31+114              → wraps to   344020897
        //   →   344020897*31+118              → wraps to  2074713333
        //   →  2074713333*31+101              → wraps to  -108396016
        //   →  -108396016*31+114              → wraps to   934690914
        // abs(934690914) % 300000 = 190914; % 1000 = 914.
        assert_eq!(name_jitter("grüß-server", 300_000), 190_914);
        assert_eq!(name_jitter("grüß-server", 1_000), 914);

        // "shed-🚀" (emoji = a SURROGATE PAIR, TWO code units — Dart
        // `codeUnitAt` sees the UTF-16 halves of U+1F680: high 0xD83D=55357,
        // low 0xDE80=56960), units s=115 h=104 e=101 d=100 -=45 55357 56960:
        //   115 → 3669 → 113840 → 3529140 → 109403385
        //   → 109403385*31+55357 = 3391560292 → wraps to  -903407004
        //   → -903407004*31+56960             → wraps to  2059210908
        // abs(2059210908) % 300000 = 10908; % 1000 = 908.
        assert_eq!(name_jitter("shed-🚀", 300_000), 10_908);
        assert_eq!(name_jitter("shed-🚀", 1_000), 908);

        // A name whose FINAL hash is negative, exercising unsigned_abs:
        // "my-server-dev" folds to h = -267572916;
        // abs(-267572916) % 300000 = 272916.
        assert_eq!(name_jitter("my-server-dev", 300_000), 272_916);

        // Dart `maxMs < 1 ? 1 : maxMs`: max 0 → % 1 → always 0 (jitter off).
        assert_eq!(name_jitter("my-server", 0), 0);
        assert_eq!(name_jitter("", 300_000), 0); // h stays 0
    }
}

#[cfg(test)]
mod bundle_tests {
    use super::*;
    use serde_json::json;

    // Port of mobile's `token_bundle_test.dart:29-152` (plan 001 §7 AC#5), on
    // certificate bundles since plan 047 (the token-bundle parser is gone; its
    // cases became [`parse_credential_bundle`]'s), plus the mode table (U4), the
    // RFC3339 parser's own unit tests and the documented pre-epoch u64 divergence.

    /// A PEM block the parsers accept as a certificate (they read its framing and
    /// base64; the provider checks the certificate itself at adoption).
    const CERT: &str = "-----BEGIN CERTIFICATE-----\nAAAA\n-----END CERTIFICATE-----\n";

    /// A mint-path bundle (`auth_mode: mtls`) with the given scope, optional
    /// fingerprint and optional expiry.
    fn bundle(scope: &str, fp: Option<&str>, expires_at: Option<&str>) -> String {
        let mut m = serde_json::Map::new();
        m.insert("auth_mode".into(), json!("mtls"));
        m.insert("scope".into(), json!(scope));
        m.insert("client_cert".into(), json!(CERT));
        m.insert("cert_serial".into(), json!("abc1"));
        if let Some(fp) = fp {
            m.insert("tls_cert_fingerprint".into(), json!(fp));
        }
        if let Some(e) = expires_at {
            m.insert("expires_at".into(), json!(e));
        }
        Value::Object(m).to_string()
    }

    fn default_bundle() -> String {
        bundle("control", None, Some("2026-06-27T19:09:50.730171-05:00"))
    }

    /// Dart's `cbundle()` helper (`token_bundle_test.dart:98-111`): like its
    /// `includeFp: true` default, the fingerprint is always present — `None`
    /// means the default `sha256:aaa…` pin, not omission (the omission case
    /// builds its map by hand).
    fn cbundle(fp: Option<&str>, port: Value, exp: &str) -> String {
        let mut m = serde_json::Map::new();
        m.insert("auth_mode".into(), json!("mtls"));
        m.insert("scope".into(), json!("control"));
        m.insert("client_cert".into(), json!(CERT));
        m.insert("cert_serial".into(), json!("abc1"));
        m.insert(
            "tls_cert_fingerprint".into(),
            json!(fp.map_or_else(|| pin('a'), str::to_string)),
        );
        m.insert("https_port".into(), port);
        m.insert("expires_at".into(), json!(exp));
        Value::Object(m).to_string()
    }

    /// `src`'s JSON object with `edit` applied, re-serialized.
    fn with(src: &str, edit: impl FnOnce(&mut serde_json::Map<String, Value>)) -> String {
        let mut v: Value = serde_json::from_str(src).unwrap();
        edit(v.as_object_mut().unwrap());
        v.to_string()
    }

    fn pin(c: char) -> String {
        format!("sha256:{}", c.to_string().repeat(64))
    }

    // ---- the mode table (plan 047 §2, U4), in both parsers ----

    /// Absent, `token`, `secure`, `open`, an unknown value and a different case are
    /// all the version-mismatch refusal, with the bundle's value shown as it came.
    #[test]
    fn a_bundle_in_any_mode_but_mtls_is_a_version_mismatch() {
        let refusal = |shown: &str| {
            TokenBundleError::VersionMismatch(format!(
                "the server answered the bootstrap with a credential this client does not \
                 use {shown}: the server and client versions do not match; this client \
                 enrols client certificates only (auth.mode: mtls, shed-server 0.10.0 or \
                 later)"
            ))
        };
        let cases: [(Option<Value>, &str); 8] = [
            (None, "(no auth_mode)"),
            (Some(json!("")), "(no auth_mode)"),
            (Some(Value::Null), "(no auth_mode)"),
            (Some(json!("token")), "(auth_mode \"token\")"),
            (Some(json!("secure")), "(auth_mode \"secure\")"),
            (Some(json!("open")), "(auth_mode \"open\")"),
            (Some(json!("quantum")), "(auth_mode \"quantum\")"),
            (Some(json!("MTLS")), "(auth_mode \"MTLS\")"),
        ];
        for (mode, shown) in cases {
            let set = |m: &mut serde_json::Map<String, Value>| match &mode {
                None => {
                    m.remove("auth_mode");
                }
                Some(v) => {
                    m.insert("auth_mode".into(), v.clone());
                }
            };
            let mint = with(&default_bundle(), set);
            assert_eq!(
                parse_credential_bundle(&mint, None),
                Err(refusal(shown)),
                "mint path, mode {mode:?}"
            );
            let add = with(&cbundle(None, json!(8443), "2026-06-27T19:09:50Z"), set);
            assert_eq!(
                parse_control_bundle(&add, None),
                Err(refusal(shown)),
                "add path, mode {mode:?}"
            );
        }
        // The message itself, for an absent mode.
        assert_eq!(
            bundle_mode_refusal(None),
            "the server answered the bootstrap with a credential this client does not use \
             (no auth_mode): the server and client versions do not match; this client enrols \
             client certificates only (auth.mode: mtls, shed-server 0.10.0 or later)"
        );
    }

    /// Review neon PR3 2: both parsers read a bundle as Go's `decodeBundle` does. A token
    /// named in another case is a token; a field named twice, in any case, is malformed;
    /// the mode decides before the scope and the pin; a mode that is not a string is shown
    /// as its JSON text.
    #[test]
    fn a_bundle_is_read_as_go_reads_it() {
        let base = cbundle(None, json!(8443), "2026-06-27T19:09:50Z");
        let tail = &base[1..];
        let no_mode = with(&base, |m| {
            m.remove("auth_mode");
        });
        let mode_is = |raw: &str| format!("{{\"auth_mode\":{raw},{}", &no_mode[1..]);
        let token = TokenBundleError::VersionMismatch(bundle_token_refusal());
        let mode = |m: &str| TokenBundleError::VersionMismatch(bundle_mode_refusal(Some(m)));
        let cases = [
            (
                format!("{{\"Token\":\"shed_control_abc\",{tail}"),
                token.clone(),
            ),
            (format!("{{\"TOKEN_ID\":\"tid\",{tail}"), token),
            (
                format!("{{\"auth_mode\":\"token\",{tail}"),
                TokenBundleError::AuthExpired,
            ),
            (
                format!("{{\"Auth_Mode\":\"mtls\",{tail}"),
                TokenBundleError::AuthExpired,
            ),
            (
                with(&base, |m| {
                    m.insert("auth_mode".into(), json!("token"));
                    m.insert("scope".into(), json!("credentials"));
                }),
                mode("token"),
            ),
            (mode_is("5"), mode("5")),
            (mode_is("[1, 2]"), mode("[1, 2]")),
            (
                mode_is("[1111111111,2222222222,3333333333,4]"),
                mode("[1111111111,2222222222,333333333..."),
            ),
        ];
        let other_pin = pin('b');
        for (src, want) in cases {
            assert_eq!(
                parse_credential_bundle(&src, Some(&other_pin)),
                Err(want.clone()),
                "mint path, {src}"
            );
            assert_eq!(
                parse_control_bundle(&src, Some(&other_pin)),
                Err(want),
                "add path, {src}"
            );
        }
        // A field in another case is that field.
        let upper = format!(
            "{{\"SCOPE\":\"control\",{}",
            &with(&base, |m| {
                m.remove("scope");
            })[1..]
        );
        assert!(parse_control_bundle(&upper, None).is_ok());
    }

    /// A token bundle as a pre-0.10 server sends it (a token, no `auth_mode`) is the
    /// version mismatch, not a credential.
    #[test]
    fn a_token_bundle_is_a_version_mismatch() {
        let src = json!({
            "scope": "control",
            "token": "shed_control_abc",
            "token_id": "tid",
            "expires_at": "2026-06-27T19:09:50Z",
        })
        .to_string();
        assert_eq!(
            parse_credential_bundle(&src, None),
            Err(TokenBundleError::VersionMismatch(bundle_mode_refusal(None)))
        );
    }

    /// U4: a bundle claiming mtls that ALSO carries a bearer token (`token` or
    /// `token_id`) is refused in both parsers, never half-read, with Go's text. Empty or
    /// null token fields are no token; a blank one is a token, as in Go.
    #[test]
    fn a_mixed_mtls_bundle_carrying_a_token_is_refused() {
        let refused = TokenBundleError::VersionMismatch(bundle_token_refusal());
        for (key, value) in [
            ("token", json!("shed_control_abc")),
            ("token_id", json!("tid")),
            ("token", json!(5)),
            ("token", json!("  ")),
        ] {
            let mint = with(&default_bundle(), |m| {
                m.insert(key.into(), value.clone());
            });
            assert_eq!(
                parse_credential_bundle(&mint, None),
                Err(refused.clone()),
                "mint path, {key}={value}"
            );
            let add = with(&cbundle(None, json!(8443), "2026-06-27T19:09:50Z"), |m| {
                m.insert(key.into(), value.clone());
            });
            assert_eq!(
                parse_control_bundle(&add, None),
                Err(refused.clone()),
                "add path, {key}={value}"
            );
        }
        assert_eq!(
            bundle_token_refusal(),
            "the server answered the bootstrap with a credential this client does not use \
             (auth_mode \"mtls\" with a bearer token): the server and client versions do not \
             match; this client enrols client certificates only (auth.mode: mtls, shed-server \
             0.10.0 or later)"
        );
        for value in [json!(""), Value::Null] {
            let mint = with(&default_bundle(), |m| {
                m.insert("token".into(), value.clone());
                m.insert("token_id".into(), value.clone());
            });
            assert!(
                parse_credential_bundle(&mint, None).is_ok(),
                "blank token {value}"
            );
        }
    }

    /// An mtls bundle with no usable certificate is rejected, never adopted as an
    /// empty credential.
    #[test]
    fn an_mtls_bundle_without_a_certificate_is_rejected() {
        for cert in [
            None,
            Some(json!("")),
            Some(json!("not a pem")),
            Some(json!(7)),
        ] {
            let src = with(&default_bundle(), |m| match &cert {
                None => {
                    m.remove("client_cert");
                }
                Some(v) => {
                    m.insert("client_cert".into(), v.clone());
                }
            });
            assert_eq!(
                parse_credential_bundle(&src, None),
                Err(TokenBundleError::AuthExpired),
                "client_cert {cert:?}"
            );
        }
    }

    // ---- the mint-path parse (`token_bundle_test.dart:30-95`, on certificates) ----

    // Dart `accepts a valid control bundle` (:31-35).
    #[test]
    fn credential_accepts_a_valid_control_bundle() {
        let c = parse_credential_bundle(&default_bundle(), None).unwrap();
        assert_eq!(c.cert_pem, CERT);
        assert_eq!(c.serial, "abc1");
        assert!(c.expires_at_unix.is_some());
    }

    // Dart `accepts a matching minted fingerprint` (:37-41).
    #[test]
    fn credential_accepts_a_matching_minted_fingerprint() {
        let p = pin('a');
        let src = bundle(
            "control",
            Some(&p),
            Some("2026-06-27T19:09:50.730171-05:00"),
        );
        assert_eq!(
            parse_credential_bundle(&src, Some(&p)).unwrap().serial,
            "abc1"
        );
    }

    // Dart `rejects a non-control scope` (:43-50).
    #[test]
    fn credential_rejects_a_non_control_scope() {
        let src = bundle("session", None, Some("2026-06-27T19:09:50.730171-05:00"));
        assert_eq!(
            parse_credential_bundle(&src, None),
            Err(TokenBundleError::AuthExpired)
        );
    }

    // Dart `rejects a minted fingerprint that differs from the pin (no silent
    // re-pin)` (:52-69).
    #[test]
    fn credential_rejects_a_differing_minted_fingerprint() {
        let src = bundle(
            "control",
            Some(&pin('b')),
            Some("2026-06-27T19:09:50.730171-05:00"),
        );
        assert_eq!(
            parse_credential_bundle(&src, Some(&pin('a'))),
            Err(TokenBundleError::PinMismatch)
        );
    }

    // Dart `rejects unparseable JSON` (:71-76).
    #[test]
    fn credential_rejects_unparseable_json() {
        assert_eq!(
            parse_credential_bundle("not json", None),
            Err(TokenBundleError::AuthExpired)
        );
        // A parseable non-object is equally rejected (`raw is! Map`, :36).
        assert_eq!(
            parse_credential_bundle("\"a string\"", None),
            Err(TokenBundleError::AuthExpired)
        );
    }

    // A BOM-only token beside a certificate is a token in both parsers, as in Go
    // (`rawSet`: only `null` and `""` are no token; review neon PR3 2).
    #[test]
    fn bom_only_token_is_a_token_in_both_parsers() {
        let refused = TokenBundleError::VersionMismatch(bundle_token_refusal());
        let mint = with(&default_bundle(), |m| {
            m.insert("token".into(), json!("\u{FEFF}"));
        });
        assert_eq!(parse_credential_bundle(&mint, None), Err(refused.clone()));
        let add = with(&cbundle(None, json!(8443), "2026-06-27T19:09:50Z"), |m| {
            m.insert("token".into(), json!("\u{FEFF}"));
        });
        assert_eq!(parse_control_bundle(&add, None), Err(refused));
    }

    // The BOM half of the fingerprint normalization: a BOM-wrapped but
    // otherwise valid fingerprint matches after [`dart_trim`] in both parsers.
    #[test]
    fn bom_wrapped_fingerprint_matches_after_dart_trim() {
        let wrapped = format!("\u{FEFF}{}\u{FEFF}", pin('a'));
        let t = bundle("control", Some(&wrapped), Some("2026-06-27T19:09:50Z"));
        assert!(parse_credential_bundle(&t, Some(&pin('a'))).is_ok());

        let c = cbundle(Some(&wrapped), json!(8443), "2026-06-27T19:09:50Z");
        let b = parse_control_bundle(&c, Some(&pin('a'))).unwrap();
        assert_eq!(b.tls_cert_fingerprint, pin('a'));
    }

    // Strict calendar validation surfaces as AuthExpired at the bundle level:
    // an impossible expiry date is a failed parse, never a usable credential.
    #[test]
    fn impossible_expiry_date_is_auth_expired() {
        let t = bundle("control", None, Some("2023-02-29T00:00:00Z"));
        assert_eq!(
            parse_credential_bundle(&t, None),
            Err(TokenBundleError::AuthExpired)
        );
        let c = cbundle(None, json!(8443), "2023-02-29T00:00:00Z");
        assert_eq!(
            parse_control_bundle(&c, None),
            Err(TokenBundleError::AuthExpired)
        );
    }

    // Dart `rejects a missing or unparseable expiry (never non-expiring)`
    // (:85-94).
    #[test]
    fn credential_rejects_a_missing_or_unparseable_expiry() {
        let missing = bundle("control", None, None);
        assert_eq!(
            parse_credential_bundle(&missing, None),
            Err(TokenBundleError::AuthExpired)
        );
        let junk = bundle("control", None, Some("soon"));
        assert_eq!(
            parse_credential_bundle(&junk, None),
            Err(TokenBundleError::AuthExpired)
        );
    }

    // Load-bearing tolerance (`token_bundle.dart:25-28,45-52`, not a Dart test
    // case): a configured pin with an ABSENT bundle fingerprint is accepted —
    // the bundle arrived over a host-key-pinned SSH channel.
    #[test]
    fn credential_tolerates_an_absent_fingerprint_when_a_pin_is_configured() {
        assert!(parse_credential_bundle(&default_bundle(), Some(&pin('a'))).is_ok());
    }

    // The regex half of the pin gate (`token_bundle.dart:49`): a present but
    // MALFORMED fingerprint under a configured pin is PinMismatch.
    #[test]
    fn credential_rejects_a_malformed_fingerprint_when_a_pin_is_configured() {
        let src = bundle(
            "control",
            Some("sha256:nothex"),
            Some("2026-06-27T19:09:50Z"),
        );
        assert_eq!(
            parse_credential_bundle(&src, Some(&pin('a'))),
            Err(TokenBundleError::PinMismatch)
        );
    }

    // Exact expiry pin: a trimmed serial + a known epoch instant.
    #[test]
    fn credential_yields_exact_unix_expiry() {
        let src = with(
            &bundle("control", None, Some("2001-09-09T01:46:40Z")),
            |m| {
                m.insert("cert_serial".into(), json!("  abc1  "));
            },
        );
        let c = parse_credential_bundle(&src, None).unwrap();
        assert_eq!(c.serial, "abc1"); // trimmed
        assert_eq!(c.expires_at_unix, Some(1_000_000_000));
    }

    // ---- parseControlBundle ports (`token_bundle_test.dart:97-152`) ----

    // Dart `accepts a valid bundle` (:113-118).
    #[test]
    fn control_accepts_a_valid_bundle() {
        let b = parse_control_bundle(&cbundle(None, json!(8443), "2026-06-27T19:09:50Z"), None)
            .unwrap();
        assert_eq!(b.https_port, 8443);
        assert_eq!(b.tls_cert_fingerprint, pin('a'));
        assert_eq!(b.client_cert, CERT);
        assert_eq!(b.cert_serial, "abc1");
    }

    // Dart `requires the TLS fingerprint` (:120-127). `cbundle(None, ...)`
    // defaults the fingerprint like Dart's `includeFp: true`; remove it here.
    #[test]
    fn control_requires_the_tls_fingerprint() {
        let src = with(&cbundle(None, json!(8443), "2026-06-27T19:09:50Z"), |m| {
            m.remove("tls_cert_fingerprint");
        });
        assert_eq!(
            parse_control_bundle(&src, None),
            Err(TokenBundleError::PinMissing)
        );
    }

    // A malformed fingerprint is PinMissing in the control variant
    // (`token_bundle.dart:98`), unlike the mint path's PinMismatch.
    #[test]
    fn control_rejects_a_malformed_fingerprint_as_pin_missing() {
        let src = cbundle(Some("sha256:nothex"), json!(8443), "2026-06-27T19:09:50Z");
        assert_eq!(
            parse_control_bundle(&src, None),
            Err(TokenBundleError::PinMissing)
        );
    }

    // Dart `rejects an out-of-range https_port` (:129-138).
    #[test]
    fn control_rejects_an_out_of_range_https_port() {
        for port in [json!(70_000), json!(0)] {
            let src = cbundle(None, port, "2026-06-27T19:09:50Z");
            assert_eq!(
                parse_control_bundle(&src, None),
                Err(TokenBundleError::AuthExpired)
            );
        }
        // Dart `portRaw is! int`: a JSON float / string port is equally out.
        for port in [json!(8443.5), json!("8443")] {
            let src = cbundle(None, port, "2026-06-27T19:09:50Z");
            assert_eq!(
                parse_control_bundle(&src, None),
                Err(TokenBundleError::AuthExpired)
            );
        }
    }

    // Dart `enforces an expected pin` (:140-151).
    #[test]
    fn control_enforces_an_expected_pin() {
        let src = cbundle(None, json!(8443), "2026-06-27T19:09:50Z");
        assert_eq!(
            parse_control_bundle(&src, Some(&pin('b'))),
            Err(TokenBundleError::PinMismatch)
        );
    }

    // Fingerprint normalization (`token_bundle.dart:97,113-115`): uppercase
    // hex is lowercased before the match, and the RESULT carries the
    // normalized form.
    #[test]
    fn control_normalizes_the_fingerprint_to_lowercase() {
        let upper = format!("sha256:{}", "A".repeat(64));
        let src = cbundle(Some(&upper), json!(8443), "2026-06-27T19:09:50Z");
        let b = parse_control_bundle(&src, Some(&pin('a'))).unwrap();
        assert_eq!(b.tls_cert_fingerprint, pin('a'));
    }

    // ---- the documented pre-epoch u64 divergence (plan 001 §3.5) ----

    // Dart's `DateTime.tryParse` parses a pre-epoch expiry (incl. the Go zero
    // time) into a negative instant; the parsed expiry is u64, so both parses map
    // it to AuthExpired — a credential that expired before 1970 is already
    // expired.
    #[test]
    fn pre_epoch_expiry_is_auth_expired() {
        for exp in ["0001-01-01T00:00:00Z", "1969-12-31T23:59:59Z"] {
            let t = bundle("control", None, Some(exp));
            assert_eq!(
                parse_credential_bundle(&t, None),
                Err(TokenBundleError::AuthExpired),
                "mint bundle, expiry {exp}"
            );
            let c = cbundle(None, json!(8443), exp);
            assert_eq!(
                parse_control_bundle(&c, None),
                Err(TokenBundleError::AuthExpired),
                "control bundle, expiry {exp}"
            );
        }
        // The epoch itself is representable and accepted.
        let ok = bundle("control", None, Some("1970-01-01T00:00:00Z"));
        assert_eq!(
            parse_credential_bundle(&ok, None).unwrap().expires_at_unix,
            Some(0)
        );
    }

    // ---- the std-only RFC3339 parser ----

    #[test]
    fn rfc3339_known_epochs() {
        assert_eq!(parse_rfc3339_to_unix("1970-01-01T00:00:00Z"), Ok(0));
        // The Unix "billennium": 2001-09-09 01:46:40 UTC.
        assert_eq!(
            parse_rfc3339_to_unix("2001-09-09T01:46:40Z"),
            Ok(1_000_000_000)
        );
        assert_eq!(
            parse_rfc3339_to_unix("2023-11-14T22:13:20Z"),
            Ok(1_700_000_000)
        );
    }

    #[test]
    fn rfc3339_leap_year() {
        // 2024-02-29 exists (leap year) and lands on the known instant.
        assert_eq!(
            parse_rfc3339_to_unix("2024-02-29T00:00:00Z"),
            Ok(1_709_164_800)
        );
        // 2000 is a leap year (divisible by 400); 1900 and 2023 are not —
        // strict calendar validation rejects their Feb 29 (fail-closed;
        // stricter than Dart's normalizing `DateTime.tryParse`).
        assert!(parse_rfc3339_to_unix("2000-02-29T00:00:00Z").is_ok());
        assert_eq!(parse_rfc3339_to_unix("1900-02-29T00:00:00Z"), Err(()));
        assert_eq!(parse_rfc3339_to_unix("2023-02-29T00:00:00Z"), Err(()));
        // 30-day months cap at 30.
        assert_eq!(parse_rfc3339_to_unix("2023-04-31T00:00:00Z"), Err(()));
        assert!(parse_rfc3339_to_unix("2023-04-30T00:00:00Z").is_ok());
    }

    #[test]
    fn rfc3339_timezone_offsets() {
        // +05:00 is 5h ahead of UTC → same instant as midnight UTC.
        assert_eq!(
            parse_rfc3339_to_unix("2030-01-01T05:00:00+05:00"),
            Ok(1_893_456_000)
        );
        // -05:00 is behind → 5h AFTER the epoch.
        assert_eq!(
            parse_rfc3339_to_unix("1970-01-01T00:00:00-05:00"),
            Ok(18_000)
        );
    }

    #[test]
    fn rfc3339_fractional_seconds_truncate() {
        assert_eq!(
            parse_rfc3339_to_unix("2030-01-01T00:00:00.500Z"),
            Ok(1_893_456_000)
        );
        // The mobile fixture shape: fraction + offset together.
        assert_eq!(
            parse_rfc3339_to_unix("2026-06-27T19:09:50.730171-05:00"),
            Ok(1_782_605_390)
        );
    }

    #[test]
    fn rfc3339_go_zero_time_parses_pre_epoch() {
        // No zero-time→None collapse here (unlike the broker's parser): the
        // Go zero value parses to its plain pre-epoch instant, Dart
        // `DateTime.tryParse` parity.
        assert_eq!(
            parse_rfc3339_to_unix("0001-01-01T00:00:00Z"),
            Ok(-62_135_596_800)
        );
    }

    #[test]
    fn rfc3339_rejects_malformed_input() {
        for s in [
            "",
            "soon",
            "garbage",
            "2030-01-01",                // date only, no 'T'
            "2030-01-01T00:00:00",       // missing zone
            "2030-13-01T00:00:00Z",      // bad month
            "2023-13-01T00:00:00Z",      // bad month
            "2030-00-01T00:00:00Z",      // month 0
            "2030-01-32T00:00:00Z",      // day 32
            "2023-01-32T00:00:00Z",      // day 32
            "2023-02-29T00:00:00Z",      // impossible date (non-leap Feb 29)
            "2030-01-00T00:00:00Z",      // day 0
            "2030-01-01T24:00:00Z",      // hour 24
            "2030-01-01T25:00:00Z",      // hour 25
            "2030-01-01T00:60:00Z",      // minute 60
            "2030-01-01T00:61:00Z",      // minute 61
            "2030-01-01T00:00:61Z",      // second 61 (60 = leap second is OK)
            "2030-01-01T00:00:00.Z",     // empty fraction
            "2030-01-01T00:00:00.5xZ",   // non-digit fraction
            "2030-1-01T00:00:00Z",       // non-fixed-width month
            "30-01-01T00:00:00Z",        // non-fixed-width year
            "2030-01-01T00:00:00+5:00",  // non-fixed-width offset hour
            "2030-01-01T00:00:00+25:00", // offset hour out of range
        ] {
            assert_eq!(parse_rfc3339_to_unix(s), Err(()), "should reject {s:?}");
        }
        // The leap second itself is admitted (broker-parser parity).
        assert!(parse_rfc3339_to_unix("2030-01-01T00:00:60Z").is_ok());
    }
}

/// The credential-provider half of plan 001 D5 at the FSM level: bundle decoding,
/// the CSR every mint carries, and the state transitions a transport never sees.
/// The end-to-end proof (real handshakes, rotation on one `reqwest::Client`) lives
/// in `http::mtls_tests`.
#[cfg(test)]
mod credential_tests {
    use super::*;
    use crate::testtls::{valid_window, TestCa};
    use serde_json::json;
    use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};

    fn cert_bundle(cert_pem: &str, serial: &str) -> String {
        json!({
            "auth_mode": "mtls",
            "https_port": 8443,
            "tls_cert_fingerprint": format!("sha256:{}", "a".repeat(64)),
            "client_cert": cert_pem,
            "scope": "control",
            "cert_serial": serial,
            "expires_at": "2036-01-01T00:00:00Z",
        })
        .to_string()
    }

    /// 2100-01-01. Unlike the FSM tests above (which drive an injected clock),
    /// these run on the real clock, so the expiry has to be genuinely far away or
    /// every call would re-mint.
    const FAR_FUTURE: u64 = 4_102_444_800;

    #[test]
    fn mtls_bundles_decode_to_a_certificate_and_reject_unusable_ones() {
        let ca = TestCa::new("shed-ca");
        let issued = ca.client_cert("SHA256:abc", "control", valid_window());
        let raw = cert_bundle(&issued.cert_pem, "01ff");

        let b = parse_control_bundle(&raw, None).unwrap();
        assert_eq!(b.cert_serial, "01ff");
        assert_eq!(b.client_cert, issued.cert_pem);
        assert_eq!(b.https_port, 8443);

        let c = parse_credential_bundle(&raw, None).unwrap();
        assert_eq!(c.serial, "01ff");
        assert_eq!(c.cert_pem, issued.cert_pem);
        assert_eq!(c.expires_at_unix, Some(2_082_758_400));

        // Fail-closed: mtls with no / unusable certificate is rejected, never
        // adopted as an empty credential that fails every later handshake.
        for bad in [
            "",
            "not a pem",
            "-----BEGIN CERTIFICATE-----\n!!\n-----END CERTIFICATE-----",
        ] {
            assert_eq!(
                parse_control_bundle(&cert_bundle(bad, "01"), None),
                Err(TokenBundleError::AuthExpired),
                "cert {bad:?}"
            );
            assert_eq!(
                parse_credential_bundle(&cert_bundle(bad, "01"), None),
                Err(TokenBundleError::AuthExpired),
                "cert {bad:?}"
            );
        }
        // The pin is still enforced on the mint path when one is configured.
        assert_eq!(
            parse_credential_bundle(&raw, Some(&format!("sha256:{}", "b".repeat(64)))),
            Err(TokenBundleError::PinMismatch)
        );
    }

    // ---- Credential semantics ----

    #[test]
    fn usable_gates_on_the_certificate_and_identity_is_the_serial() {
        assert!(!Credential::default().usable());
        let cert = Credential {
            cert_pem: "PEM".into(),
            cert_serial: "ab".into(),
            ..Default::default()
        };
        assert!(cert.usable());
        assert_eq!(cert.identity(), "ab");
        // A serial with nothing to present is NOT usable — the shape a stripped
        // entry degrades to.
        assert!(!Credential {
            cert_serial: "ab".into(),
            ..Default::default()
        }
        .usable());
    }

    /// A minter whose next answer is scripted, recording the CSRs it received.
    struct ScriptMinter {
        answers: std::sync::Mutex<Vec<Result<MintedCertificate, String>>>,
        csrs: std::sync::Mutex<Vec<String>>,
    }

    impl ScriptMinter {
        fn new(answers: Vec<Result<MintedCertificate, String>>) -> Arc<Self> {
            Arc::new(Self {
                answers: std::sync::Mutex::new(answers),
                csrs: std::sync::Mutex::new(Vec::new()),
            })
        }
    }

    #[async_trait::async_trait]
    impl TokenMinter for ScriptMinter {
        async fn mint_credential(
            &self,
            _server: &str,
            req: &CredentialRequest,
        ) -> Result<MintedCertificate, ShedError> {
            self.csrs.lock().unwrap().push(req.csr_base64().to_string());
            let mut answers = self.answers.lock().unwrap();
            if answers.is_empty() {
                return Err(ShedError::Transport("script exhausted".into()));
            }
            answers.remove(0).map_err(ShedError::Transport)
        }
    }

    #[tokio::test]
    async fn every_mint_receives_a_fresh_csr_and_a_foreign_key_is_refused() {
        let ca = TestCa::new("shed-ca");
        let issued = ca.client_cert("SHA256:abc", "control", valid_window());
        // The certificate is issued for an UNRELATED key, so adoption must fail.
        let foreign = MintedCertificate {
            cert_pem: issued.cert_pem,
            serial: "01".into(),
            expires_at_unix: Some(FAR_FUTURE),
        };
        let minter = ScriptMinter::new(vec![Ok(foreign.clone()), Ok(foreign)]);
        let p = ControlTokenProvider::new("s".into(), minter.clone());
        for _ in 0..2 {
            let err = p.credential().await.unwrap_err();
            assert!(
                err.to_string().contains("unusable"),
                "a certificate for a key we do not hold must be refused: {err}"
            );
        }
        let csrs = minter.csrs.lock().unwrap().clone();
        assert_eq!(csrs.len(), 2);
        assert!(!csrs[0].is_empty(), "every mint is handed a CSR");
        assert_ne!(csrs[0], csrs[1], "a fresh keypair per mint");
        assert!(p.cert_resolver().current().is_none());
    }

    #[tokio::test]
    async fn an_unusable_cached_credential_is_re_minted_rather_than_served() {
        // The stripped-entry shape at the FSM level: a cached credential with
        // nothing to present must mint, not be handed out.
        let p = ControlTokenProvider::new("s".into(), SignMinter::new());
        {
            let mut st = p.state.lock().await;
            st.cached = Some(Credential {
                cert_serial: "01".into(),
                expires_at_unix: Some(FAR_FUTURE),
                ..Default::default()
            });
        }
        let cred = p.credential().await.unwrap();
        assert!(cred.usable());
        assert_ne!(cred.cert_serial, "01");
    }

    /// Put the provider into the steady state without a live minter: a cached
    /// certificate plus the matching identity installed on the resolver, exactly as
    /// a successful mint leaves things.
    async fn mtls_state(p: &ControlTokenProvider, serial: &str) {
        let ca = TestCa::new("shed-ca");
        let kp = crate::csr::ClientKeyPair::generate().unwrap();
        let (pem, _) = ca.sign_csr(kp.csr_der(), "SHA256:abc", "control", 1, valid_window());
        let certified = Arc::new(certified_key_from_pem(&pem, kp.key_pkcs8_der()).unwrap());
        let mut st = p.state.lock().await;
        st.cached = Some(Credential {
            cert_pem: pem,
            cert_serial: serial.into(),
            expires_at_unix: Some(FAR_FUTURE),
        });
        p.cert_resolver.set(Some(certified));
    }

    #[tokio::test]
    async fn a_rejection_invalidates_whatever_is_current() {
        // The capture/transmit race, at the provider level: reqwest reads the
        // resolver LIVE during the handshake, so the request can transmit
        // credential N+1 while the caller recorded N — and a pooled connection
        // presents whatever was current when it was dialed, which may be neither.
        // A certificate rejection therefore cannot be attributed, and `invalidate`
        // drops whatever is current.
        let p = ControlTokenProvider::new("s".into(), ScriptMinter::new(Vec::new()));
        mtls_state(&p, "current-serial").await;

        p.invalidate().await;

        let st = p.state.lock().await;
        assert!(
            st.cached.is_none(),
            "the current credential must be dropped"
        );
        assert!(st.must_mint, "the next resolution must mint");
        assert!(
            p.cert_resolver.current().is_none(),
            "and the transport must stop presenting it"
        );
    }

    // The lock-ORDERING property of the resolver withdrawal (it happens UNDER the
    // state lock, not after releasing it).
    //
    // Made observable rather than raced: `block_writes` stalls the resolver write,
    // and the test then asks whether the provider's state is still locked. Ordered
    // correctly, an invalidation in flight blocks every other state mutation, so
    // no mint can start — which is precisely what stops a concurrent mint from
    // installing certificate N+1 into a resolver an older invalidation is about to
    // clear (leaving the provider handing out a credential the transport no longer
    // presents). With the write moved back outside the lock, the mint below runs
    // to completion instead of timing out.
    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    #[allow(clippy::await_holding_lock)] // the point of the test is to hold it
    async fn resolver_withdrawal_is_ordered_under_the_state_lock() {
        let minter = ScriptMinter::new(Vec::new());
        let p = Arc::new(ControlTokenProvider::new("s".into(), minter.clone()));
        mtls_state(&p, "serial-1").await;

        // Stall the resolver write.
        let guard = p.cert_resolver.block_writes();
        let invalidator = {
            let p = p.clone();
            tokio::spawn(async move { p.invalidate().await })
        };
        // Let it take the state lock and reach the (now blocked) withdrawal.
        tokio::time::sleep(Duration::from_millis(50)).await;

        // Taking the state lock is the FIRST thing a concurrent mint does before
        // it installs certificate N+1 and publishes it to the resolver. If it can
        // be taken while a withdrawal is in flight, that interleaving is live.
        let locked = tokio::time::timeout(Duration::from_millis(250), p.state.lock()).await;
        assert!(
            locked.is_err(),
            "the state lock was released before the resolver was withdrawn — \
             a concurrent mint could install a certificate this invalidation then clears"
        );
        assert!(
            minter.csrs.lock().unwrap().is_empty(),
            "no mint may even be attempted"
        );

        drop(guard);
        invalidator.await.unwrap();
        let st = p.state.lock().await;
        assert!(st.cached.is_none());
        assert!(p.cert_resolver.current().is_none());
    }

    // ---- credential_adopted (plan 002 §7 P1) ----

    /// Poll `done` for up to ~2s, then return regardless — every assertion about
    /// a delivered event goes through this, because delivery is asynchronous BY
    /// CONTRACT (the dispatcher thread). Returning on timeout rather than
    /// panicking leaves the caller's own `assert_eq!` to report what was missing.
    async fn wait_until(mut done: impl FnMut() -> bool) {
        for _ in 0..400 {
            if done() {
                return;
            }
            tokio::time::sleep(Duration::from_millis(5)).await;
        }
    }

    /// Records every delivered notification, in order.
    #[derive(Default)]
    struct EventLog {
        adopted: std::sync::Mutex<Vec<CredentialAdopted>>,
    }

    impl EventLog {
        async fn wait_adopted(&self, n: usize) -> Vec<CredentialAdopted> {
            wait_until(|| self.adopted.lock().unwrap().len() >= n).await;
            let got = self.adopted.lock().unwrap().clone();
            assert_eq!(got.len(), n, "expected {n} adoption events, got {got:?}");
            got
        }
    }

    impl CredentialObserver for EventLog {
        fn on_credential_adopted(&self, event: &CredentialAdopted) {
            self.adopted.lock().unwrap().push(event.clone());
        }
    }

    /// Signs the PROVIDER's own CSR so the adoption actually succeeds; the n-th
    /// mint's expiry is `FAR_FUTURE + n`, so events can be told apart.
    struct SignMinter {
        ca: TestCa,
        n: AtomicUsize,
    }

    impl SignMinter {
        fn new() -> Arc<Self> {
            Arc::new(Self {
                ca: TestCa::new("shed-ca"),
                n: AtomicUsize::new(0),
            })
        }
    }

    #[async_trait::async_trait]
    impl TokenMinter for SignMinter {
        async fn mint_credential(
            &self,
            _server: &str,
            req: &CredentialRequest,
        ) -> Result<MintedCertificate, ShedError> {
            use base64::Engine as _;
            let n = self.n.fetch_add(1, Ordering::SeqCst) + 1;
            let der = base64::engine::general_purpose::STANDARD
                .decode(req.csr_base64())
                .unwrap();
            // A distinctive serial so a leak assertion on it cannot pass by
            // coincidence against a short number that occurs in a timestamp.
            let (pem, serial) = self.ca.sign_csr(
                &der,
                "SHA256:abc",
                "control",
                0x00c0_ffee_0000 + n as u64,
                valid_window(),
            );
            Ok(MintedCertificate {
                cert_pem: pem,
                serial,
                expires_at_unix: Some(FAR_FUTURE + n as u64),
            })
        }
    }

    // Every successful mint emits an adoption — including the ROTATIONS that
    // change nothing but the credential's value. That is what makes the event
    // usable as a persistence primitive (a consumer that only heard about some
    // changes would never learn a new expiry).
    #[tokio::test]
    async fn credential_adopted_fires_on_every_successful_mint() {
        let log = Arc::new(EventLog::default());
        let p = ControlTokenProvider::new("mini2".into(), SignMinter::new())
            .with_observer(log.clone() as Arc<dyn CredentialObserver>);

        for _ in 0..3 {
            p.credential().await.unwrap();
            p.invalidate().await; // force the next resolution to mint again
        }

        let adopted = log.wait_adopted(3).await;
        for (i, ev) in adopted.iter().enumerate() {
            assert_eq!(ev.server, "mini2");
            assert_eq!(ev.expires_at_unix, Some(FAR_FUTURE + i as u64 + 1));
        }
    }

    // The payload split (plan 002 §7 P1 / §7 P3): an adoption carries no credential
    // material at all — nothing that could be presented to a server.
    #[tokio::test]
    async fn an_adoption_event_carries_no_credential_material() {
        let log = Arc::new(EventLog::default());
        let p = ControlTokenProvider::new("mini2".into(), SignMinter::new())
            .with_observer(log.clone() as Arc<dyn CredentialObserver>);

        let cred = p.credential().await.unwrap();
        assert!(
            !cred.cert_pem.is_empty(),
            "the PROVIDER holds the certificate"
        );

        let ev = log.wait_adopted(1).await.remove(0);
        assert_eq!(ev.server, "mini2");
        assert_eq!(ev.expires_at_unix, Some(FAR_FUTURE + 1));
        // The whole rendered event: no certificate, no key, no serial — the
        // structural audit plan 002 §7 P3 asks for, run against the REAL event.
        let rendered = format!("{ev:?}");
        for forbidden in [
            "BEGIN CERTIFICATE",
            "PRIVATE KEY",
            &cred.cert_pem[..40],
            &cred.cert_serial,
        ] {
            assert!(
                !rendered.contains(forbidden),
                "adoption event leaked {forbidden:?}: {rendered}"
            );
        }
    }

    // A foreign handler that blocks — a closure taking a UI lock, a Dart sink
    // whose isolate is busy — must not slow the mint path down, let alone
    // stall it. It cannot, because the mint only ENQUEUES: everything foreign runs
    // on the dispatcher thread.
    //
    // Note the runtime: this is the DEFAULT current-thread test runtime, which is
    // exactly the configuration a `tokio::spawn`ed dispatcher would fail — a
    // handler blocking a worker there would stall the executor the mint below runs
    // on. Passing here is the evidence for the thread-not-task decision.
    #[tokio::test]
    async fn a_blocking_observer_neither_delays_nor_stalls_the_mint_path() {
        struct BlockingObserver {
            entered: AtomicUsize,
            release: std::sync::Mutex<std::sync::mpsc::Receiver<()>>,
            delivered: std::sync::Mutex<Vec<Option<u64>>>,
        }
        impl CredentialObserver for BlockingObserver {
            fn on_credential_adopted(&self, event: &CredentialAdopted) {
                if self.entered.fetch_add(1, Ordering::SeqCst) == 0 {
                    // Park inside the handler until the test lets go.
                    let _ = self.release.lock().unwrap().recv();
                }
                self.delivered.lock().unwrap().push(event.expires_at_unix);
            }
        }

        let (release_tx, release_rx) = std::sync::mpsc::channel::<()>();
        let obs = Arc::new(BlockingObserver {
            entered: AtomicUsize::new(0),
            release: std::sync::Mutex::new(release_rx),
            delivered: std::sync::Mutex::new(Vec::new()),
        });
        let p = ControlTokenProvider::new("mini2".into(), SignMinter::new())
            .with_observer(obs.clone() as Arc<dyn CredentialObserver>);

        // Three mints while the first handler is wedged. Each is bounded: a mint
        // path that waited on the observer would blow the timeout.
        for i in 0..3 {
            tokio::time::timeout(Duration::from_secs(2), async {
                p.credential().await.unwrap();
                p.invalidate().await;
            })
            .await
            .unwrap_or_else(|_| panic!("mint {i} waited on the blocked observer"));
        }
        // The handler really is still parked (so the mints above genuinely ran
        // past it, rather than the events happening to be delivered quickly).
        tokio::time::sleep(Duration::from_millis(50)).await;
        assert_eq!(obs.entered.load(Ordering::SeqCst), 1);
        assert!(obs.delivered.lock().unwrap().is_empty());

        // Released, the queued events drain in order — nothing was dropped.
        release_tx.send(()).unwrap();
        wait_until(|| obs.delivered.lock().unwrap().len() >= 3).await;
        assert_eq!(
            *obs.delivered.lock().unwrap(),
            vec![
                Some(FAR_FUTURE + 1),
                Some(FAR_FUTURE + 2),
                Some(FAR_FUTURE + 3)
            ]
        );
    }

    // The post-lock proof: a handler may call straight back INTO the provider that
    // notified it. Under the previous under-the-lock delivery this deadlocks (the
    // provider's `Mutex` is not reentrant); it succeeds now because the mint that
    // produced the event released the lock — and returned to its caller — before
    // anything foreign ran.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn an_observer_may_call_back_into_the_provider_that_notified_it() {
        struct ReenteringObserver {
            provider: std::sync::OnceLock<std::sync::Weak<ControlTokenProvider>>,
            handle: tokio::runtime::Handle,
            once: AtomicBool,
            reentered: std::sync::Mutex<Vec<String>>,
        }
        impl CredentialObserver for ReenteringObserver {
            fn on_credential_adopted(&self, _event: &CredentialAdopted) {
                if self.once.swap(true, Ordering::SeqCst) {
                    return; // one re-entry is the proof; more would just recurse
                }
                let p = self
                    .provider
                    .get()
                    .expect("provider wired before the first mint")
                    .upgrade()
                    .expect("provider alive");
                // A bounded re-entrant call: on the broken (under-lock) design this
                // reports the deadlock instead of hanging the suite forever.
                let got = self.handle.block_on(async {
                    tokio::time::timeout(Duration::from_secs(5), p.credential()).await
                });
                self.reentered.lock().unwrap().push(match got {
                    Ok(Ok(c)) => c.cert_serial,
                    Ok(Err(e)) => format!("mint error: {e}"),
                    Err(_) => "DEADLOCK".into(),
                });
            }
        }

        let obs = Arc::new(ReenteringObserver {
            provider: std::sync::OnceLock::new(),
            handle: tokio::runtime::Handle::current(),
            once: AtomicBool::new(false),
            reentered: std::sync::Mutex::new(Vec::new()),
        });
        let p = Arc::new(
            ControlTokenProvider::new("mini2".into(), SignMinter::new())
                .with_observer(obs.clone() as Arc<dyn CredentialObserver>),
        );
        obs.provider.set(Arc::downgrade(&p)).ok().unwrap();

        let first = p.credential().await.unwrap().cert_serial;
        wait_until(|| !obs.reentered.lock().unwrap().is_empty()).await;
        assert_eq!(
            *obs.reentered.lock().unwrap(),
            vec![first],
            "the re-entrant credential() must return the cached credential, not deadlock"
        );
    }
}

/// The held user (plan 037 §3.2.2): which certificates the provider adopts, what a
/// refusal leaves behind, and that the kept last error is never a minter's text.
#[cfg(test)]
mod held_user_tests {
    use super::*;
    use crate::testtls::{valid_window, TestCa, TestUser};
    use std::sync::atomic::{AtomicUsize, Ordering};

    const FAR_FUTURE: u64 = 4_102_444_800;

    /// One scripted answer of [`UserMinter`].
    enum Answer {
        /// Sign the provider's own CSR, naming this user.
        Sign(TestUser),
        /// A certificate naming this user, for a key the provider does not hold.
        ForeignKey(TestUser),
        /// Fail the mint with this error.
        Fail(ShedError),
    }

    /// Answers each mint from a script (the last answer repeats), signing the
    /// provider's CSR so an accepted certificate really adopts.
    struct UserMinter {
        ca: TestCa,
        script: std::sync::Mutex<Vec<Answer>>,
        calls: AtomicUsize,
    }

    impl UserMinter {
        fn new(script: Vec<Answer>) -> Arc<Self> {
            Arc::new(Self {
                ca: TestCa::new("shed-ca"),
                script: std::sync::Mutex::new(script),
                calls: AtomicUsize::new(0),
            })
        }
        fn calls(&self) -> usize {
            self.calls.load(Ordering::SeqCst)
        }
    }

    #[async_trait::async_trait]
    impl TokenMinter for UserMinter {
        async fn mint_credential(
            &self,
            _server: &str,
            req: &CredentialRequest,
        ) -> Result<MintedCertificate, ShedError> {
            use base64::Engine as _;
            let n = self.calls.fetch_add(1, Ordering::SeqCst) + 1;
            let answer = {
                let mut script = self.script.lock().unwrap();
                if script.len() > 1 {
                    script.remove(0)
                } else {
                    match &script[0] {
                        Answer::Sign(u) => Answer::Sign(u.clone()),
                        Answer::ForeignKey(u) => Answer::ForeignKey(u.clone()),
                        Answer::Fail(ShedError::Config(m)) => {
                            Answer::Fail(ShedError::Config(m.clone()))
                        }
                        Answer::Fail(e) => Answer::Fail(ShedError::Transport(e.to_string())),
                    }
                }
            };
            let cert_pem = match answer {
                Answer::Fail(e) => return Err(e),
                Answer::Sign(user) => {
                    let der = base64::engine::general_purpose::STANDARD
                        .decode(req.csr_base64())
                        .unwrap();
                    self.ca
                        .sign_csr_for(
                            &der,
                            "SHA256:abc",
                            "control",
                            n as u64,
                            valid_window(),
                            &user,
                        )
                        .0
                }
                Answer::ForeignKey(user) => {
                    self.ca
                        .client_cert_for("SHA256:abc", "control", valid_window(), &user)
                        .cert_pem
                }
            };
            Ok(MintedCertificate {
                cert_pem,
                serial: format!("{n:x}"),
                expires_at_unix: Some(FAR_FUTURE),
            })
        }
    }

    fn sign(user: &str) -> Answer {
        Answer::Sign(TestUser::named(user))
    }

    /// A provider whose every `credential()` call re-mints proactively (the window
    /// covers any expiry) and keeps what it holds when that mint fails — the shape
    /// that shows what a refused REPLACEMENT leaves behind.
    fn refreshing(minter: Arc<UserMinter>, held: Option<&str>) -> ControlTokenProvider {
        ControlTokenProvider::new("shed".into(), minter)
            .with_held_user(held.map(str::to_string))
            .with_refresh_window(Duration::from_secs(FAR_FUTURE * 2))
    }

    async fn held(p: &ControlTokenProvider) -> Option<String> {
        p.state.lock().await.held_user.clone()
    }

    async fn kept(p: &ControlTokenProvider) -> Option<String> {
        match &p.state.lock().await.last_error {
            None => None,
            Some(LastError::Redacted) => Some(MINT_FAILED_REDACTED.to_string()),
            Some(LastError::Refused(m)) => Some(format!("refused: {m}")),
        }
    }

    const MISMATCH: &str = "server \"shed\": the server issued a certificate for user \"admin\", \
        but this entry is held to \"pat\"; it was not used. Fix it with the shed CLI (shed \
        server update shed --identity-file /path/to/key, or --refetch --allow-user-change), \
        then restart the app.";
    const NO_USER: &str = "server \"shed\": the server issued a certificate that names no user \
        (a shed-server older than 0.10.0); it was not used. Upgrade the server, then restart \
        the app.";

    /// The pasteable-word rule against the one hand-written table the Go CLI's
    /// `config.ShellWord` is held to as well (`TestShellWordSharedTable`), so the two
    /// cannot drift: the same names are bare, quoted or refused.
    #[test]
    fn shell_server_name_shared_table() {
        let path = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("../fixtures/shellword/cases.json");
        let text = std::fs::read_to_string(&path).expect("read the shared table");
        let table: serde_json::Value = serde_json::from_str(&text).expect("decode the table");
        let cases = table["cases"].as_array().expect("cases");
        assert!(
            cases.len() >= 40,
            "the shared table holds only {} cases",
            cases.len()
        );
        for case in cases {
            let name = case["name"].as_str().expect("name");
            let word = case.get("word").expect("word");
            let want = if word.is_null() {
                None
            } else {
                Some(word.as_str().expect("word is a string or null"))
            };
            assert_eq!(shell_server_name(name).as_deref(), want, "{name:?}");
        }
    }

    /// The hostile-name test set: `(name, display form, shell word)`, the word `None`
    /// where no pasted word is safe.
    const HOSTILE_NAMES: &[(&str, &str, Option<&str>)] = &[
        ("shed", "\"shed\"", Some("shed")),
        (
            "build-1.example_x",
            "\"build-1.example_x\"",
            Some("build-1.example_x"),
        ),
        ("a\"b", r#""a\"b""#, Some(r#"'a"b'"#)),
        (
            "demo;rm -rf ~",
            "\"demo;rm -rf ~\"",
            Some("'demo;rm -rf ~'"),
        ),
        ("demo$(id)", "\"demo$(id)\"", Some("'demo$(id)'")),
        ("it's", "\"it's\"", Some(r"'it'\''s'")),
        ("a<b>c|d&e", "\"a<b>c|d&e\"", Some("'a<b>c|d&e'")),
        ("`id`;x", "\"`id`;x\"", Some("'`id`;x'")),
        ("it's;$x", "\"it's;$x\"", Some(r"'it'\''s;$x'")),
        ("a,b) ; id", "\"a,b) ; id\"", Some("'a,b) ; id'")),
        ("a\nINFO forged", r#""a\nINFO forged""#, None),
        ("a\u{2028}b", r#""a\u{2028}b""#, None),
        ("-x", "\"-x\"", None),
        ("-x;rm $(id) <y>", "\"-x;rm $(id) <y>\"", None),
        ("", "\"\"", None),
    ];

    /// The shell metacharacters no suggested command may hold outside single quotes.
    const SHELL_META: &[char] = &['<', '>', '|', '&', ';', '$', '`', '\n'];

    /// The unquoted characters of the command a refusal suggests, read the way a POSIX
    /// shell reads the pasted text: from `(shed server update ` to the first unquoted `,`
    /// that ends it, with `'…'` quoted and `\x` escaped. The text is read exactly as the
    /// message gives it, placeholder included: a person may paste it before replacing
    /// anything, so the placeholder too must hold no shell metacharacter. `None` when the
    /// message suggests no command line.
    fn unquoted_command_chars(msg: &str) -> Option<String> {
        let start = msg.find("(shed server update ")? + 1;
        let (mut out, mut quoted, mut chars) = (String::new(), false, msg[start..].chars());
        while let Some(c) = chars.next() {
            match (quoted, c) {
                (true, '\'') => quoted = false,
                (true, _) => {}
                (false, '\'') => quoted = true,
                (false, '\\') => {
                    chars.next();
                }
                (false, ',') => return Some(out),
                (false, c) => out.push(c),
            }
        }
        panic!("the suggested command does not end: {msg:?}")
    }

    /// The entry's name comes from config.yaml, which a person can edit: the refusal
    /// shows it escaped inside its quotes, and gives it to the suggested command as one
    /// shell word, or, where no pasted word is safe, gives the advice in words with no
    /// command line — never raw. No suggested command holds an unquoted shell
    /// metacharacter or a line break.
    #[test]
    fn a_hostile_server_name_is_escaped_in_the_refusal() {
        let admin = CertUser::Named("admin".into());
        for &(server, shown, word) in HOSTILE_NAMES {
            assert_eq!(display_server_name(server), shown, "{server:?}");
            assert_eq!(shell_server_name(server).as_deref(), word, "{server:?}");
            let msg = held_user_refusal(server, Some("pat"), &admin).unwrap();
            assert!(msg.starts_with(&format!("server {shown}: ")), "{msg}");
            match word {
                Some(word) => assert!(
                    msg.contains(&format!(
                        "(shed server update {word} --identity-file /path/to/key,"
                    )),
                    "{msg}"
                ),
                None => {
                    assert!(
                        msg.ends_with(&format!(
                            "Fix it with the shed CLI: run shed server update for the entry \
                             {shown} with --identity-file and the path of the key it should \
                             offer, or with --refetch and --allow-user-change, then restart \
                             the app."
                        )),
                        "{msg}"
                    );
                    assert!(
                        !msg.contains("/path/to/key") && !msg.contains("<name>"),
                        "{msg}"
                    );
                }
            }
            let unbound = held_user_refusal(server, None, &CertUser::Unbound).unwrap();
            assert!(
                unbound.starts_with(&format!("server {shown}: ")),
                "{unbound}"
            );
            for m in [&msg, &unbound] {
                assert!(!m.contains('\n') && !m.contains('\u{2028}'), "{m:?}");
                if let Some(unquoted) = unquoted_command_chars(m) {
                    assert!(
                        !unquoted.contains(SHELL_META),
                        "{server:?}: unquoted shell metacharacter in the command of {m:?}"
                    );
                }
            }
            assert_eq!(
                unquoted_command_chars(&msg).is_some(),
                word.is_some(),
                "{server:?}: a command line exactly when the name can be pasted: {msg:?}"
            );
        }
    }

    /// A `user` in config.yaml that is not a plain string reads as
    /// [`crate::config::USER_NOT_A_STRING`]: held to it, every named certificate is
    /// refused (never read as "no user", which would take the first named user).
    #[tokio::test]
    async fn a_user_that_is_not_a_string_refuses_every_named_certificate() {
        let marker = crate::config::USER_NOT_A_STRING;
        let msg = held_user_refusal("shed", Some(marker), &CertUser::Named("pat".into())).unwrap();
        assert!(
            msg.contains("held to a user in config.yaml that is not a valid user name"),
            "{msg}"
        );
        let minter = UserMinter::new(vec![sign("pat")]);
        let p = refreshing(minter.clone(), Some(marker));
        let err = p.credential().await.unwrap_err().to_string();
        assert!(err.contains("not a valid user name"), "{err}");
        assert!(p.cert_resolver().current().is_none(), "nothing armed");
        assert_eq!(held(&p).await.as_deref(), Some(marker));
    }

    #[tokio::test]
    async fn a_certificate_for_another_user_is_refused_and_what_is_held_is_unchanged() {
        let minter = UserMinter::new(vec![sign("pat"), sign("admin")]);
        let p = refreshing(minter.clone(), Some("pat"));

        let first = p.credential().await.unwrap();
        assert_eq!(first.cert_serial, "1");
        let armed = p
            .cert_resolver()
            .current()
            .expect("pat's certificate armed");

        // The replacement names admin: refused. The still-valid held credential is
        // what this call returns (keep-valid), and nothing about it changed.
        let second = p.credential().await.unwrap();
        assert_eq!(minter.calls(), 2, "the replacement was minted");
        assert_eq!(second.cert_serial, "1", "the held credential is served");
        assert_eq!(second.cert_pem, first.cert_pem);
        let now = p.cert_resolver().current().expect("still armed");
        assert!(Arc::ptr_eq(&armed, &now), "the resolver was not touched");
        assert_eq!(
            p.state.lock().await.cached.as_ref().unwrap().cert_pem,
            first.cert_pem
        );
        assert_eq!(held(&p).await.as_deref(), Some("pat"));
        assert_eq!(kept(&p).await, Some(format!("refused: {MISMATCH}")));
    }

    #[tokio::test]
    async fn a_refusal_with_nothing_held_is_the_callers_config_error() {
        let minter = UserMinter::new(vec![sign("admin")]);
        let p = ControlTokenProvider::new("shed".into(), minter).with_held_user(Some("pat".into()));
        let err = p.credential().await.unwrap_err();
        let ShedError::Config(msg) = &err else {
            panic!("a refusal is ShedError::Config (A-R5), got {err:?}");
        };
        assert_eq!(msg, MISMATCH);
        assert!(p.cert_resolver().current().is_none(), "nothing presented");
        assert!(p.state.lock().await.cached.is_none(), "nothing cached");
        assert!(p.surviving_credential().await.is_none());
    }

    #[tokio::test]
    async fn the_same_user_is_adopted() {
        let minter = UserMinter::new(vec![sign("pat"), sign("pat")]);
        let p = refreshing(minter.clone(), Some("pat"));
        assert_eq!(p.credential().await.unwrap().cert_serial, "1");
        assert_eq!(p.credential().await.unwrap().cert_serial, "2", "rotated");
        assert_eq!(kept(&p).await, None);
    }

    #[tokio::test]
    async fn an_implicit_certificate_is_adopted_and_sets_no_held_user() {
        let minter = UserMinter::new(vec![
            Answer::Sign(TestUser::Implicit),
            sign("admin"),
            Answer::Sign(TestUser::Implicit),
            sign("pat"),
        ]);
        let p = refreshing(minter.clone(), None);

        assert_eq!(p.credential().await.unwrap().cert_serial, "1");
        assert!(p.cert_resolver().current().is_some(), "implicit adopted");
        assert_eq!(held(&p).await, None, "implicit sets no held user");

        // So the next named certificate is the first named one: adopted, and held.
        assert_eq!(p.credential().await.unwrap().cert_serial, "2");
        assert_eq!(held(&p).await.as_deref(), Some("admin"));

        // Implicit again: adopted, and it does not clear the held user...
        assert_eq!(p.credential().await.unwrap().cert_serial, "3");
        assert_eq!(held(&p).await.as_deref(), Some("admin"));

        // ...which still refuses another named user.
        assert_eq!(
            p.credential().await.unwrap().cert_serial,
            "3",
            "pat refused"
        );
        assert_eq!(held(&p).await.as_deref(), Some("admin"));
        assert!(kept(&p).await.unwrap().contains("for user \"pat\""));
    }

    #[tokio::test]
    async fn the_first_named_certificate_is_held_in_memory() {
        let minter = UserMinter::new(vec![sign("pat"), sign("admin")]);
        let p = refreshing(minter, None);
        p.credential().await.unwrap();
        assert_eq!(held(&p).await.as_deref(), Some("pat"));
        assert_eq!(
            p.credential().await.unwrap().cert_serial,
            "1",
            "admin refused"
        );
        assert_eq!(kept(&p).await, Some(format!("refused: {MISMATCH}")));
    }

    #[tokio::test]
    async fn the_held_user_from_config_wins_over_what_is_minted() {
        // Config says pat; the first certificate the server issues is admin's.
        // Nothing binds to admin: it is refused, and pat's is then adopted (once the
        // refusal's backoff has passed).
        let minter = UserMinter::new(vec![sign("admin"), sign("pat")]);
        let clock = TestClock::new();
        let p =
            clock
                .on(ControlTokenProvider::new("shed".into(), minter)
                    .with_held_user(Some("pat".into())));
        assert!(p.credential().await.is_err());
        assert_eq!(held(&p).await.as_deref(), Some("pat"));
        clock.advance(REFUSAL_BACKOFF_FLOOR);
        assert_eq!(p.credential().await.unwrap().cert_serial, "2");
        assert_eq!(held(&p).await.as_deref(), Some("pat"));
    }

    /// The refusal's wait is measured to the millisecond on the monotonic clock: a
    /// refusal at wall time 1000.999 s waits a whole second, not until the wall clock
    /// reads 1001 (one millisecond later).
    #[tokio::test]
    async fn a_refusal_just_before_a_second_boundary_waits_the_whole_first_wait() {
        let minter = UserMinter::new(vec![sign("admin")]);
        let clock = TestClock::at_wall_ms(1_000_999);
        let p = clock.on(ControlTokenProvider::new("shed".into(), minter.clone())
            .with_held_user(Some("pat".into())));
        assert!(p.credential().await.is_err());
        assert_eq!(minter.calls(), 1);
        clock.advance(Duration::from_millis(999));
        for _ in 0..3 {
            let f = p.credential_checked().await.unwrap_err();
            assert!(f.held_user_refused);
        }
        assert_eq!(minter.calls(), 1, "no enrolment 999 ms after the refusal");
        clock.advance(Duration::from_millis(1));
        assert!(p.credential().await.is_err());
        assert_eq!(
            minter.calls(),
            2,
            "one enrolment once the second has passed"
        );
    }

    /// The wall clock set back or forward during a wait changes nothing: the next
    /// enrolment comes when the wait has passed, and not before.
    #[tokio::test]
    async fn a_wall_clock_moved_during_a_wait_changes_nothing() {
        let minter = UserMinter::new(vec![sign("admin")]);
        let clock = TestClock::new();
        let p = clock.on(ControlTokenProvider::new("shed".into(), minter.clone())
            .with_held_user(Some("pat".into())));
        let hour = Duration::from_secs(3600);

        // First wait, 1 s: the wall clock is set back an hour.
        assert!(p.credential().await.is_err());
        clock.set_wall_back(hour);
        clock.advance(Duration::from_millis(999));
        assert!(p.credential().await.is_err());
        assert_eq!(minter.calls(), 1);
        clock.advance(Duration::from_millis(1));
        assert!(p.credential().await.is_err());
        assert_eq!(minter.calls(), 2, "set back an hour: still one second");

        // Second wait, 2 s: the wall clock is set forward an hour.
        clock.set_wall_forward(hour);
        assert!(p.credential().await.is_err());
        clock.advance(Duration::from_millis(1999));
        assert!(p.credential().await.is_err());
        assert_eq!(minter.calls(), 2, "set forward an hour: no early enrolment");
        clock.advance(Duration::from_millis(1));
        assert!(p.credential().await.is_err());
        assert_eq!(minter.calls(), 3, "and the wait still ends on time");
    }

    /// A provider configured with a mint cooldown longer than the refusal's wait never
    /// enrols more often than that cooldown, whatever the backoff says.
    #[tokio::test]
    async fn a_longer_configured_cooldown_bounds_the_refusal_wait() {
        let minter = UserMinter::new(vec![sign("admin")]);
        let clock = TestClock::new();
        let p = clock.on(ControlTokenProvider::new("shed".into(), minter.clone())
            .with_held_user(Some("pat".into()))
            .with_mint_cooldown(Duration::from_secs(600)));
        assert!(p.credential().await.is_err());
        clock.advance(Duration::from_secs(599));
        assert!(p.credential().await.is_err());
        assert_eq!(minter.calls(), 1, "no enrolment inside the 600 s cooldown");
        clock.advance(Duration::from_secs(1));
        assert!(p.credential().await.is_err());
        assert_eq!(minter.calls(), 2);
    }

    /// A configured cooldown too long for the monotonic clock to hold does not panic:
    /// the refusal is returned, and the wait holds (at its limit of a year).
    #[tokio::test]
    async fn a_cooldown_too_long_for_the_clock_does_not_overflow() {
        let minter = UserMinter::new(vec![sign("admin")]);
        let clock = TestClock::new();
        let p = clock.on(ControlTokenProvider::new("shed".into(), minter.clone())
            .with_held_user(Some("pat".into()))
            .with_mint_cooldown(Duration::from_secs(1_u64 << 63)));
        assert!(matches!(p.credential().await, Err(ShedError::Config(m)) if m == MISMATCH));
        clock.advance(Duration::from_secs(364 * 24 * 60 * 60));
        assert!(p.credential().await.is_err());
        assert_eq!(minter.calls(), 1, "no enrolment inside the wait");
        clock.advance(Duration::from_secs(24 * 60 * 60));
        assert!(p.credential().await.is_err());
        assert_eq!(minter.calls(), 2, "the wait ends at its limit");
    }

    /// While the server keeps issuing another user's certificate, the provider asks for
    /// one at most once per backoff: N calls in a row inside the first wait cause one
    /// enrolment, and each gets the same refusal; the next enrolment happens only once
    /// the clock passes the wait, which doubles per refusal (1, 2, 4, 8, 16 s) up to 30 s.
    #[tokio::test]
    async fn a_refusal_backs_off_before_the_next_enrolment() {
        const N: usize = 12;
        let minter = UserMinter::new(vec![sign("admin")]);
        let clock = TestClock::new();
        let p = clock.on(ControlTokenProvider::new("shed".into(), minter.clone())
            .with_held_user(Some("pat".into())));
        let refused = |r: Result<Credential, ShedError>| match r {
            Err(ShedError::Config(m)) => assert_eq!(m, MISMATCH),
            other => panic!("want the refusal, got {other:?}"),
        };
        for _ in 0..N {
            refused(p.credential().await);
        }
        assert_eq!(minter.calls(), 1, "one enrolment inside the first wait");
        for (i, wait) in [1u64, 2, 4, 8, 16, 30, 30].into_iter().enumerate() {
            // One second short of the wait: still the refusal, no enrolment.
            clock.advance(Duration::from_secs(wait - 1));
            for _ in 0..3 {
                refused(p.credential().await);
            }
            assert_eq!(minter.calls(), i + 1, "inside wait {wait}s");
            // The wait has passed: the next call enrols once more (and is refused).
            clock.advance(Duration::from_secs(1));
            refused(p.credential().await);
            assert_eq!(minter.calls(), i + 2, "after wait {wait}s");
        }
        assert!(p.cert_resolver().current().is_none(), "nothing armed");
    }

    /// An adopted certificate resets the backoff: the next refusal waits the first wait
    /// again, not the doubled one.
    #[tokio::test]
    async fn an_adoption_resets_the_refusal_backoff() {
        let minter = UserMinter::new(vec![
            sign("admin"),
            sign("admin"),
            sign("pat"),
            sign("admin"),
        ]);
        let clock = TestClock::new();
        let p = clock.on(ControlTokenProvider::new("shed".into(), minter.clone())
            .with_held_user(Some("pat".into())));
        assert!(p.credential().await.is_err()); // admin: wait 1 s
        clock.advance(Duration::from_secs(1));
        assert!(p.credential().await.is_err()); // admin: wait 2 s
        clock.advance(Duration::from_secs(2));
        assert_eq!(p.credential().await.unwrap().cert_serial, "3"); // pat: adopted
        p.invalidate().await;
        assert!(p.credential().await.is_err()); // admin: wait 1 s again, not 4 s
        assert_eq!(minter.calls(), 4);
        clock.advance(Duration::from_secs(1));
        assert!(p.credential().await.is_err());
        assert_eq!(
            minter.calls(),
            5,
            "the wait after an adoption is the first one"
        );
        assert_eq!(kept(&p).await, Some(format!("refused: {MISMATCH}")));
    }

    /// Recovery needs no step: once the server issues the held user's certificate
    /// again, the first call after the wait adopts it, and the provider is held as
    /// before.
    #[tokio::test]
    async fn recovery_after_a_refusal_is_automatic() {
        let minter = UserMinter::new(vec![sign("admin"), sign("admin"), sign("pat")]);
        let clock = TestClock::new();
        let p = clock.on(ControlTokenProvider::new("shed".into(), minter.clone())
            .with_held_user(Some("pat".into())));
        assert!(p.credential().await.is_err());
        clock.advance(REFUSAL_BACKOFF_FLOOR);
        assert!(p.credential().await.is_err());
        clock.advance(REFUSAL_BACKOFF_CEILING);
        assert_eq!(p.credential().await.unwrap().cert_serial, "3");
        assert!(p.cert_resolver().current().is_some());
        assert_eq!(kept(&p).await, None);
    }

    /// Only a held-user refusal backs off: a minter that fails outright is retried as
    /// before (no cooldown is configured here, so every call mints).
    #[tokio::test]
    async fn another_mint_failure_does_not_back_off() {
        let minter = UserMinter::new(vec![Answer::Fail(ShedError::Transport(
            "ssh: connection refused".into(),
        ))]);
        let clock = TestClock::new();
        let p = clock.on(ControlTokenProvider::new("shed".into(), minter.clone())
            .with_held_user(Some("pat".into())));
        for _ in 0..5 {
            let f = p.credential_checked().await.unwrap_err();
            assert!(!f.held_user_refused);
        }
        assert_eq!(minter.calls(), 5);
    }

    /// The flag the client reads: set on the refusal and on every call the backoff
    /// answers, never on another failure.
    #[tokio::test]
    async fn the_refusal_is_flagged_while_it_backs_off() {
        let minter = UserMinter::new(vec![sign("admin")]);
        let p = ControlTokenProvider::new("shed".into(), minter).with_held_user(Some("pat".into()));
        for _ in 0..3 {
            let f = p.credential_checked().await.unwrap_err();
            assert!(f.held_user_refused);
            assert!(matches!(&f.error, ShedError::Config(m) if m == MISMATCH));
        }
        let p = ControlTokenProvider::new(
            "shed".into(),
            UserMinter::new(vec![Answer::Sign(TestUser::Unreadable)]),
        );
        assert!(!p.credential_checked().await.unwrap_err().held_user_refused);
    }

    #[tokio::test]
    async fn a_certificate_that_names_no_user_is_refused() {
        for held_user in [None, Some("pat")] {
            let minter = UserMinter::new(vec![Answer::Sign(TestUser::Unbound)]);
            let p = ControlTokenProvider::new("shed".into(), minter)
                .with_held_user(held_user.map(str::to_string));
            let err = p.credential().await.unwrap_err();
            assert!(
                matches!(&err, ShedError::Config(m) if m == NO_USER),
                "held {held_user:?}: {err:?}"
            );
            assert!(p.cert_resolver().current().is_none());
            assert_eq!(kept(&p).await, Some(format!("refused: {NO_USER}")));
            assert_eq!(held(&p).await.as_deref(), held_user);
        }
    }

    #[tokio::test]
    async fn an_unreadable_certificate_is_refused_with_the_fixed_marker() {
        let minter = UserMinter::new(vec![sign("pat"), Answer::Sign(TestUser::Unreadable)]);
        let p = refreshing(minter.clone(), None);
        let first = p.credential().await.unwrap();
        let armed = p.cert_resolver().current().unwrap();

        // Kept as a still-valid credential across the refused refresh.
        assert_eq!(p.credential().await.unwrap().cert_pem, first.cert_pem);
        assert!(Arc::ptr_eq(&armed, &p.cert_resolver().current().unwrap()));
        assert_eq!(kept(&p).await.as_deref(), Some(MINT_FAILED_REDACTED));

        // And with nothing held, the caller's error says why.
        let p = ControlTokenProvider::new(
            "shed".into(),
            UserMinter::new(vec![Answer::Sign(TestUser::Unreadable)]),
        );
        let err = p.credential().await.unwrap_err().to_string();
        assert!(err.contains("cannot be read for its user"), "{err}");
        assert!(p.cert_resolver().current().is_none());
    }

    #[tokio::test]
    async fn the_kept_refusal_is_returned_during_the_cooldown() {
        let minter = UserMinter::new(vec![sign("admin")]);
        let p = ControlTokenProvider::new("shed".into(), minter.clone())
            .with_held_user(Some("pat".into()))
            .with_mint_cooldown(Duration::from_secs(600));
        let first = p.credential().await.unwrap_err();
        let second = p.credential().await.unwrap_err();
        assert_eq!(minter.calls(), 1, "no mint inside the cooldown");
        assert!(matches!(&first, ShedError::Config(m) if m == MISMATCH));
        assert!(
            matches!(&second, ShedError::Config(m) if m == MISMATCH),
            "the kept last error is the refusal: {second:?}"
        );
    }

    /// A refusal is recorded under the lock that is held across the mint, so a
    /// concurrent caller waiting on it sees the refusal and starts no mint of its own.
    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn concurrent_callers_see_the_refusal_without_minting_again() {
        let minter = UserMinter::new(vec![sign("admin")]);
        let p = Arc::new(
            ControlTokenProvider::new("shed".into(), minter.clone())
                .with_held_user(Some("pat".into()))
                .with_mint_cooldown(Duration::from_secs(600)),
        );
        let mut handles = Vec::new();
        for _ in 0..8 {
            let p = p.clone();
            handles.push(tokio::spawn(async move { p.credential().await }));
        }
        for h in handles {
            let err = h.await.unwrap().unwrap_err();
            assert!(
                matches!(&err, ShedError::Config(m) if m == MISMATCH),
                "{err:?}"
            );
        }
        assert_eq!(minter.calls(), 1);
        assert!(p.cert_resolver().current().is_none());
    }

    #[tokio::test]
    async fn a_minters_config_error_is_never_kept() {
        let minter = UserMinter::new(vec![Answer::Fail(ShedError::Config(
            "secret from the minter".into(),
        ))]);
        let p = ControlTokenProvider::new("shed".into(), minter.clone())
            .with_held_user(Some("pat".into()))
            .with_mint_cooldown(Duration::from_secs(600));
        let first = p.credential().await.unwrap_err();
        // The immediate caller gets the minter's own error, as before...
        assert!(first.to_string().contains("secret"), "{first}");
        // ...but what is kept and served afterwards is the fixed marker.
        assert_eq!(kept(&p).await.as_deref(), Some(MINT_FAILED_REDACTED));
        let later = p.credential().await.unwrap_err().to_string();
        assert!(!later.contains("secret"), "{later}");
        assert!(later.contains(MINT_FAILED_REDACTED), "{later}");
        assert_eq!(minter.calls(), 1);
    }

    #[tokio::test]
    async fn a_key_mismatch_keeps_the_fixed_marker() {
        // Names the held user, so only the pairing check can fail it.
        let minter = UserMinter::new(vec![Answer::ForeignKey(TestUser::named("pat"))]);
        let p = ControlTokenProvider::new("shed".into(), minter)
            .with_held_user(Some("pat".into()))
            .with_mint_cooldown(Duration::from_secs(600));
        let first = p.credential().await.unwrap_err().to_string();
        assert!(first.contains("unusable"), "{first}");
        assert_eq!(kept(&p).await.as_deref(), Some(MINT_FAILED_REDACTED));
        let later = p.credential().await.unwrap_err().to_string();
        assert!(later.contains(MINT_FAILED_REDACTED), "{later}");
        assert!(!later.contains("unusable"), "{later}");
    }

    /// Keeping the held credential after a refusal rests on a positive check that it
    /// is for the held user: a cached certificate for anyone else is dropped then.
    #[tokio::test]
    async fn a_refusal_keeps_the_cached_certificate_only_when_it_is_the_held_users() {
        let minter = UserMinter::new(vec![sign("admin")]);
        let p = refreshing(minter, Some("pat"));
        // A cached certificate for admin, as no adoption here would leave it.
        let ca = TestCa::new("shed-ca");
        let kp = ClientKeyPair::generate().unwrap();
        let (pem, _) = ca.sign_csr_for(
            kp.csr_der(),
            "SHA256:abc",
            "control",
            7,
            valid_window(),
            &TestUser::named("admin"),
        );
        let certified = Arc::new(certified_key_from_pem(&pem, kp.key_pkcs8_der()).unwrap());
        {
            let mut st = p.state.lock().await;
            st.cached = Some(Credential {
                cert_pem: pem,
                cert_serial: "7".into(),
                expires_at_unix: Some(FAR_FUTURE),
            });
            p.cert_resolver.set(Some(certified));
        }
        let err = p.credential().await.unwrap_err();
        assert!(
            matches!(&err, ShedError::Config(m) if m == MISMATCH),
            "{err:?}"
        );
        assert!(
            p.state.lock().await.cached.is_none(),
            "admin's certificate dropped"
        );
        assert!(p.cert_resolver().current().is_none(), "and withdrawn");
    }

    #[test]
    fn the_rule_and_its_messages() {
        let named = |n: &str| CertUser::Named(n.into());
        assert_eq!(held_user_refusal("shed", None, &named("pat")), None);
        assert_eq!(held_user_refusal("shed", Some("pat"), &named("pat")), None);
        assert_eq!(
            held_user_refusal("shed", Some("pat"), &CertUser::Implicit),
            None
        );
        assert_eq!(held_user_refusal("shed", None, &CertUser::Implicit), None);
        assert_eq!(
            held_user_refusal("shed", Some("pat"), &named("admin")).as_deref(),
            Some(MISMATCH)
        );
        assert_eq!(
            held_user_refusal("shed", None, &CertUser::Unbound).as_deref(),
            Some(NO_USER)
        );
        // A config value that is no user name is never quoted, and matches nothing.
        let odd = held_user_refusal("shed", Some("Pat\"; rm"), &named("pat")).unwrap();
        assert!(!odd.contains("rm"), "{odd}");
        assert!(odd.contains("not a valid user name"), "{odd}");
    }

    /// The refusal backoff is total (plan 037 A25): the schedule from the floor to the
    /// ceiling, and any input, however large or small, gives a wait between the two
    /// without panicking.
    #[test]
    fn the_refusal_backoff_is_total() {
        let secs = Duration::from_secs;
        let mut prev = None;
        let mut seen = Vec::new();
        for _ in 0..8 {
            let wait = next_refusal_backoff(prev);
            seen.push(wait.as_secs());
            prev = Some(wait);
        }
        assert_eq!(seen, [1, 2, 4, 8, 16, 30, 30, 30]);
        assert_eq!(
            next_refusal_backoff(Some(Duration::MAX)),
            REFUSAL_BACKOFF_CEILING
        );
        assert_eq!(
            next_refusal_backoff(Some(Duration::ZERO)),
            REFUSAL_BACKOFF_FLOOR
        );
        assert_eq!(
            next_refusal_backoff(Some(Duration::from_nanos(1))),
            REFUSAL_BACKOFF_FLOOR
        );
        assert_eq!(next_refusal_backoff(Some(secs(20))), secs(30));
        assert_eq!(next_refusal_backoff(Some(secs(3600))), secs(30));
    }
}
