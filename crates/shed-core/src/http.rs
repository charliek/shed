//! HTTP read client for one shed-server.
//!
//! reqwest + rustls; the base URL is injected (the app substitutes the hermetic
//! mock in test mode — the core is env-agnostic). Decoding is the defensive
//! `models` layer.
//!
//! The client contract: an 8s GET timeout, an explicit
//! User-Agent, no redirect followed (a 3xx is the answer), leaf-cert pinning (fail-closed on
//! a non-https URL), a credential with an auth-failure → invalidate + retry-once
//! (provider-backed only; the retry is skipped when the re-mint returns the same
//! rejected credential — plan 001 §3.4), and a typed `ShedError`. Lifecycle +
//! SSE create land in M4.
//!
//! Every request shape — JSON, lifecycle, and the SSE create stream — goes
//! through one re-auth path, [`Client::send_authed`]: classify the outcome
//! ([`crate::authfail`]: an HTTP 401 or a peer TLS alert naming a certificate
//! problem), invalidate the credential, re-mint once, retry once. There is no
//! second policy for streams.
//!
//! Two kinds of client (plan 047): one for an `auth.mode: mtls` entry, backed by a
//! [`ControlTokenProvider`] — it needs a pinned https URL and sends nothing without a
//! certificate (U1) — and one for an `auth.mode: open` entry, with no provider, which
//! presents nothing and never mints. A provider-backed client keeps a connection pool
//! per certificate, shared by its clones, and writes a request only on a connection
//! where the server asked for and received that certificate.

use std::sync::Arc;
use std::time::Duration;

use futures_util::StreamExt;
use rustls::sign::CertifiedKey;
use thiserror::Error;

use crate::models::{
    CloudUsage, CreateShedRequest, ImageList, Overview, ServerInfo, SessionsResponse, Shed,
    ShedImage, ShedList, SourceDocument, SourceUnbound, SystemDiskUsage,
};
use crate::sse::SseParser;
use crate::token::{ControlTokenProvider, CredentialFailure, TokenMinter};

/// Every failure the shed-server client surfaces.
#[derive(Debug, Error)]
pub enum ShedError {
    #[error("shed-server returned HTTP {0}")]
    BadStatus(u16),
    #[error("transport error: {0}")]
    Transport(String),
    #[error("decode error: {0}")]
    Decode(String),
    #[error("create failed: {0}")]
    Create(String),
    #[error("{0}")]
    Config(String),
}

/// Why a credential-source call (`GET /api/sources`, `POST /api/sources/use`,
/// `POST /api/sources/unbind`) did not answer with its document (plan 035 §3.4). Its own type, not new [`ShedError`]
/// variants, so no existing match over `ShedError` (here, in the desktop, in
/// shed-mobile) has to learn a case it never sees.
#[derive(Debug, Error)]
pub enum SourceError {
    /// The server predates credential sources: the route answered a plain 404 with no
    /// API error body. Such a server has nothing to show and nothing to move.
    #[error("this server does not support credential sources")]
    Unsupported,
    /// The server refused with its API error body. `code` and `message` are the
    /// server's, already cleaned for display ([`crate::models::display_source_text`]).
    #[error("{message} ({code}, HTTP {status})")]
    Api {
        status: u16,
        code: String,
        message: String,
    },
    /// `503 SOURCE_BUSY`: the read waited behind a move or a save of the user's records
    /// and gave up rather than answer a view that mixes the two. Transient, never "no
    /// source": [`Client::source_status`] has already retried it
    /// ([`SOURCE_BUSY_ATTEMPTS`]), so whoever shows it keeps what it last knew and reads
    /// again later. `retry_after` is the server's `Retry-After`, capped
    /// ([`SOURCE_BUSY_DELAY_CAP`]).
    #[error("{message} ({SOURCE_BUSY}, retrying)")]
    Busy {
        retry_after: Option<Duration>,
        message: String,
    },
    /// Anything else: the transport, an auth failure, a status with no API error body,
    /// a 2xx body that is not a document.
    #[error(transparent)]
    Shed(#[from] ShedError),
}

/// The API error code for a machine the server has never seen for this user: its broker
/// has not tried to subscribe to that server yet.
pub const SOURCE_MACHINE_NOT_FOUND: &str = "SOURCE_MACHINE_NOT_FOUND";

/// The API error code a compare-and-clear unbind ([`Client::source_unbind_if`]) is
/// refused with (`409`) when the user's source is another machine: nothing changed.
pub const SOURCE_MOVED: &str = "SOURCE_MOVED";

/// The API error code of a read that waited too long behind a move or a save (503, with
/// `Retry-After`): transient, see [`SourceError::Busy`].
pub const SOURCE_BUSY: &str = "SOURCE_BUSY";

/// The most of an error body a source call reads: the server's are a few hundred bytes.
/// Enforced while reading; the rest is left unread.
const SOURCE_ERROR_BODY_MAX: usize = 4096;
/// The most of a source document a source call reads. A real one is a few hundred bytes
/// per machine; anything past this is refused while reading, never buffered whole.
pub const SOURCE_DOCUMENT_MAX: usize = 256 * 1024;
/// The most of a server's error message a source call keeps.
const SOURCE_MESSAGE_MAX_BYTES: usize = 300;
/// The most of a decode failure's text a source call keeps: serde quotes the offending
/// input, which can be as long as the document.
const SOURCE_DECODE_ERROR_MAX_BYTES: usize = 200;
/// How many times [`Client::source_status`] asks while the server answers
/// [`SOURCE_BUSY`] (the first ask included).
pub const SOURCE_BUSY_ATTEMPTS: usize = 3;
/// The longest a busy read waits before asking again, whatever `Retry-After` says.
pub const SOURCE_BUSY_DELAY_CAP: Duration = Duration::from_secs(2);
/// The wait before asking again when a busy answer carries no usable `Retry-After`.
const SOURCE_BUSY_DELAY_DEFAULT: Duration = Duration::from_secs(1);

/// A `Retry-After` in whole seconds (the only form the server sends), capped at
/// [`SOURCE_BUSY_DELAY_CAP`]; anything else (an HTTP date, garbage) is `None`.
fn source_retry_after(value: Option<&reqwest::header::HeaderValue>) -> Option<Duration> {
    let secs: u64 = value?.to_str().ok()?.trim().parse().ok()?;
    Some(Duration::from_secs(secs).min(SOURCE_BUSY_DELAY_CAP))
}

/// How long to wait before asking again after a busy answer.
fn source_busy_delay(retry_after: Option<Duration>) -> Duration {
    retry_after
        .unwrap_or(SOURCE_BUSY_DELAY_DEFAULT)
        .min(SOURCE_BUSY_DELAY_CAP)
}

/// Read a non-2xx answer to a source call: the server's API error when the body is one
/// (`{"error":{"code":"…","message":"…"}}` with a non-empty code), else `None`.
fn source_api_error(body: &[u8]) -> Option<(String, String)> {
    let v: serde_json::Value = serde_json::from_slice(body).ok()?;
    let err = v.get("error")?.as_object()?;
    let code = err.get("code")?.as_str()?;
    let code = crate::models::display_source_text(code, crate::models::SOURCE_TEXT_MAX_BYTES);
    if code.is_empty() {
        return None;
    }
    let message = err
        .get("message")
        .and_then(serde_json::Value::as_str)
        .map(|m| crate::models::display_source_text(m, SOURCE_MESSAGE_MAX_BYTES))
        .unwrap_or_default();
    Some((code, message))
}

/// Classify an answer to a source call (see [`Client::source_status`]).
fn source_answer<T: serde::de::DeserializeOwned>(answer: SourceAnswer) -> Result<T, SourceError> {
    let SourceAnswer {
        status,
        retry_after,
        body,
        ..
    } = answer;
    if (200..300).contains(&status) {
        // Bounded: serde's message quotes the input it choked on, and a 200 whose body
        // is one huge string would otherwise carry all of it to the UI.
        return serde_json::from_slice(&body).map_err(|e| {
            SourceError::Shed(ShedError::Decode(crate::models::display_source_text(
                &e.to_string(),
                SOURCE_DECODE_ERROR_MAX_BYTES,
            )))
        });
    }
    match source_api_error(&body) {
        Some((code, message)) if status == 503 && code == SOURCE_BUSY => Err(SourceError::Busy {
            retry_after,
            message,
        }),
        Some((code, message)) => Err(SourceError::Api {
            status,
            code,
            message,
        }),
        None if status == 404 => Err(SourceError::Unsupported),
        None => Err(SourceError::Shed(ShedError::BadStatus(status))),
    }
}

/// One answer to a source call, read within its bounds ([`Client::request_with_status`]).
struct SourceAnswer {
    status: u16,
    /// `Retry-After`, whole seconds, capped ([`source_retry_after`]).
    retry_after: Option<Duration>,
    body: Vec<u8>,
    /// Why a non-2xx body is not whole (it broke off mid-read), else `None`. Only
    /// [`Client::request_answer`] hands such an answer out.
    broken: Option<ShedError>,
}

impl SourceAnswer {
    /// The answer, or the transport failure its body broke off with.
    fn whole(self) -> Result<SourceAnswer, ShedError> {
        match self.broken {
            Some(e) => Err(e),
            None => Ok(self),
        }
    }
}

const GET_TIMEOUT: Duration = Duration::from_secs(8);
const WRITE_TIMEOUT: Duration = Duration::from_secs(15);
/// Max gap between SSE bytes during a create before we give up (a hung stream);
/// generous so a healthy provision with periodic progress never trips it.
const CREATE_IDLE_TIMEOUT: Duration = Duration::from_secs(120);
pub const USER_AGENT: &str = concat!("shed-desktop-core/", env!("CARGO_PKG_VERSION"));

/// Sink for create progress. shed-core streams the SSE and drives these; the
/// `create` store implements it to update the status its callers poll.
pub trait CreateSink: Send + Sync {
    fn on_progress(&self, message: String);
    fn on_complete(&self, shed: Shed);
    fn on_error(&self, message: String);
}

/// One completed send, plus the transport it went out on.
///
/// Holding the transport is load-bearing for the STREAMING callers: a
/// `reqwest::Response`'s body is fed by a connection its client owns, so a stream
/// must outlive the `Arc` that dialed it — including across a pool purge
/// ([`Transports::purge`]) that drops the shared one mid-stream.
struct Sent {
    resp: reqwest::Response,
    transport: Arc<reqwest::Client>,
}

/// What a credential resolution produced: what to present, and — when a mint
/// failed but something usable was still held — why it is only a survivor.
///
/// A provider-backed client never gets here with nothing to present: a failed mint
/// with nothing held is the request's error, before any dial (plan 047 U1;
/// [`Client::credential`]). A provider-less (open) client presents nothing.
#[derive(Default)]
struct Resolution {
    /// The certificate to present, with the identity a transport presents it as:
    /// freshly minted, cached, or the SURVIVOR of a failed mint. `None` only for a
    /// provider-less (open) client.
    cred: Option<crate::token::Held>,
    /// The mint failure behind a merely surviving credential.
    mint_error: Option<ShedError>,
}

impl Resolution {
    /// A resolution with nothing to explain: this credential is what to present.
    fn presenting(cred: crate::token::Held) -> Self {
        Self {
            cred: Some(cred),
            mint_error: None,
        }
    }
}

/// The error a REFUSED request reports when a mint failure is what left it
/// unable to authenticate.
///
/// The mint error leads (it is the actionable half — "the broker
/// cannot mint a certificate", "the SSH bootstrap is unreachable"), with the refusal
/// itself as context so the reader can still see WHAT the server said: an HTTP
/// status, or the flattened TLS alert of a handshake-level refusal. Leading
/// with the mint message is load-bearing, not cosmetic: banners truncate from
/// the END, and refusal-first ordering was exactly how the actionable clause
/// got cut off (shed#300). The mint error's variant is preserved so a consumer
/// mapping [`ShedError`] onto its own error surface (the Tauri app, the mobile
/// client) keeps the same category.
fn refused_because(outcome: &Result<reqwest::Response, ShedError>, mint: ShedError) -> ShedError {
    let refusal = match outcome {
        Ok(resp) => format!("HTTP {}", resp.status().as_u16()),
        Err(e) => e.to_string(),
    };
    let describe = |m: String| format!("{m} (request refused: {refusal})");
    match mint {
        ShedError::Config(m) => ShedError::Config(describe(m)),
        ShedError::Transport(m) => ShedError::Transport(describe(m)),
        other => ShedError::Transport(describe(other.to_string())),
    }
}

/// Report a refusal the retry machinery decided not to act on: the mint error
/// that explains it when there is one ([`refused_because`]), the refusal itself
/// otherwise.
fn refuse(
    outcome: Result<reqwest::Response, ShedError>,
    mint_error: Option<ShedError>,
    sent: impl FnOnce(reqwest::Response) -> Sent,
) -> Result<Sent, ShedError> {
    match mint_error {
        Some(e) => Err(refused_because(&outcome, e)),
        None => outcome.map(sent),
    }
}

/// A failed [`Client::send_authed`], and whether a request may have reached the
/// server. A failure decided before anything was dialed (no certificate held, one past
/// its expiry, a mint that failed) is `sent: false`: a caller that must know whether
/// its request may have acted ([`Client::extend_with`]) never reads it as unknown.
#[derive(Debug)]
struct SendFailure {
    error: ShedError,
    sent: bool,
}

impl std::fmt::Display for SendFailure {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        self.error.fmt(f)
    }
}

impl SendFailure {
    fn unsent(error: ShedError) -> Self {
        Self { error, sent: false }
    }

    fn sent(error: ShedError) -> Self {
        Self { error, sent: true }
    }
}

impl From<SendFailure> for ShedError {
    fn from(f: SendFailure) -> Self {
        f.error
    }
}

/// The connection pools of one server, shared by every clone of its [`Client`]
/// (plan 047 U1, Go's `servertls.PinnedMTLSTransport`).
///
/// A provider-backed client keeps one `reqwest::Client` per certificate, each built
/// to present exactly that certificate ([`crate::tls::presenting_client_builder`]),
/// so a request rides only connections its own certificate authenticated: a rotation
/// starts a new pool, and a refused certificate's pool is dropped
/// ([`Self::purge`]) and never built again. At most [`MAX_CERT_POOLS`] are kept, the
/// least recently used dropped first. An open client has one transport that presents
/// nothing.
struct Transports {
    pin: Option<String>,
    /// The transport of a client without a provider; `None` for a provider-backed one.
    open: Option<Arc<reqwest::Client>>,
    pools: std::sync::Mutex<Pools>,
}

#[derive(Default)]
struct Pools {
    /// Per certificate, most recently used last.
    by_cert: Vec<(Arc<CertifiedKey>, Arc<reqwest::Client>)>,
    /// The SHA-256 of each refused leaf's DER, with the leaf's NotAfter: never pooled
    /// again, however the same certificate comes back, until that NotAfter passes (one
    /// with none readable is kept). No count is kept to: an unexpired refusal is never
    /// forgotten.
    refused: Vec<([u8; 32], Option<i64>)>,
}

/// How many per-certificate pools a client keeps: the current certificate's and the
/// one before it, whose in-flight requests may still be finishing (Go's
/// `maxCertPools`).
const MAX_CERT_POOLS: usize = 2;

/// The SHA-256 of a certificate's leaf DER: what a refusal is remembered by.
fn leaf_digest(certified: &CertifiedKey) -> [u8; 32] {
    use sha2::Digest;
    let leaf = certified.cert.first().map_or(&[][..], |c| c.as_ref());
    sha2::Sha256::digest(leaf).into()
}

impl Transports {
    /// The pool presenting `certified`, built on first use; `None` for a certificate
    /// the server refused ([`Self::purge`]), checked under the same lock, so a request
    /// that resolved it before the refusal never builds its pool again.
    fn for_cert(
        &self,
        certified: &Arc<CertifiedKey>,
    ) -> Result<Option<Arc<reqwest::Client>>, ShedError> {
        let mut guard = self.pools.lock().unwrap_or_else(|e| e.into_inner());
        let Pools {
            by_cert: pools,
            refused,
        } = &mut *guard;
        let digest = leaf_digest(certified);
        if refused.iter().any(|(d, _)| *d == digest) {
            return Ok(None);
        }
        if let Some(i) = pools.iter().position(|(k, _)| Arc::ptr_eq(k, certified)) {
            let entry = pools.remove(i);
            let transport = entry.1.clone();
            pools.push(entry);
            return Ok(Some(transport));
        }
        let pin = self.pin.as_deref().ok_or_else(|| {
            ShedError::Config("no pinned https URL; nothing is sent without one".into())
        })?;
        let transport = Arc::new(
            crate::tls::presenting_client_builder(pin, certified.clone())?
                .user_agent(USER_AGENT)
                .redirect(reqwest::redirect::Policy::none())
                .build()
                .map_err(|e| ShedError::Transport(crate::authfail::flatten(&e)))?,
        );
        pools.push((certified.clone(), transport.clone()));
        while pools.len() > MAX_CERT_POOLS {
            pools.remove(0);
        }
        Ok(Some(transport))
    }

    /// Drop the pool of a certificate the server refused, and never build it again
    /// while it is unexpired: its idle connections all carry that identity. A request
    /// still holding the transport finishes on it. Refusals whose leaf has expired are
    /// let go here; no other is.
    fn purge(&self, certified: &Arc<CertifiedKey>) {
        let mut guard = self.pools.lock().unwrap_or_else(|e| e.into_inner());
        guard.by_cert.retain(|(k, _)| !Arc::ptr_eq(k, certified));
        let now = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map_or(0, |d| d.as_secs() as i64);
        guard.refused.retain(|(_, t)| !t.is_some_and(|t| t <= now));
        let digest = leaf_digest(certified);
        if !guard.refused.iter().any(|(d, _)| *d == digest) {
            let not_after = certified
                .cert
                .first()
                .and_then(|c| crate::certuser::cert_not_after(c));
            guard.refused.push((digest, not_after));
        }
    }

    #[cfg(test)]
    fn pooled(&self) -> Vec<Arc<CertifiedKey>> {
        self.pools
            .lock()
            .unwrap()
            .by_cert
            .iter()
            .map(|(k, _)| k.clone())
            .collect()
    }
}

/// One attempt: build the request against `http`, send. The credential, when there
/// is one, is the client certificate the transport presents at the handshake. The
/// response is returned WHATEVER its status — classification is the caller's (a 401
/// has to be told apart from a 404, and only the caller knows which statuses are
/// success for its route).
async fn send_once(
    http: &reqwest::Client,
    build: &impl Fn(&reqwest::Client) -> reqwest::RequestBuilder,
) -> Result<reqwest::Response, ShedError> {
    build(http)
        .send()
        .await
        .map_err(|e| ShedError::Transport(crate::authfail::flatten(&e)))
}

/// Whether `outcome` is an authentication refusal ([`crate::authfail::is_auth_failure`]).
fn auth_refused(outcome: &Result<reqwest::Response, ShedError>) -> bool {
    match outcome {
        Ok(resp) => crate::authfail::is_auth_failure(Some(resp.status().as_u16()), None),
        Err(e) => crate::authfail::is_auth_failure(None, Some(e)),
    }
}

/// A read client for one shed-server host. `Clone` is cheap (the transport and
/// the credential provider are Arc-backed) so a create task can own its own handle
/// sharing the same certificate cache.
pub struct Client {
    base_url: String,
    server_name: String,
    /// The certificate provider of an `auth.mode: mtls` client; `None` for an open
    /// one (it presents nothing).
    token_provider: Option<Arc<ControlTokenProvider>>,
    /// The connection pools, shared by every clone ([`Transports`]).
    transports: Arc<Transports>,
    /// Set only by [`Client::refused`]: why this client sends nothing. Every
    /// request fails with it before a URL is built.
    refusal: Option<String>,
}

impl Clone for Client {
    /// Clones share the certificate provider and the connection pools: a pool one
    /// clone drops (a refused certificate's) is gone for every clone.
    fn clone(&self) -> Self {
        Self {
            base_url: self.base_url.clone(),
            server_name: self.server_name.clone(),
            token_provider: self.token_provider.clone(),
            transports: self.transports.clone(),
            refusal: self.refusal.clone(),
        }
    }
}

impl Client {
    /// The server's base URL this client sends to (as it was given).
    pub fn base_url(&self) -> &str {
        &self.base_url
    }

    /// `base_url` is injected by the app. `pin` (`sha256:<hex>`) enables leaf
    /// pinning; a pin on a non-https URL is refused (fail-closed). `minter`, when
    /// present, backs the certificate provider of an `auth.mode: mtls` client, which
    /// needs the pin ([`Self::with_provider`]); without one the client presents
    /// nothing (`auth.mode: open`).
    pub fn new(
        base_url: String,
        server_name: String,
        pin: Option<String>,
        minter: Option<Arc<dyn TokenMinter>>,
    ) -> Result<Self, ShedError> {
        let token_provider =
            minter.map(|m| Arc::new(ControlTokenProvider::new(server_name.clone(), m)));
        Self::build(base_url, server_name, pin, token_provider)
    }

    /// Like [`Self::new`] but with a caller-tuned [`ControlTokenProvider`]
    /// (plan 001 §3.4 Client plumbing): the app builds a provider with its
    /// jitter/cooldown/window knobs and hands it over; `new` keeps constructing the
    /// default-knobbed provider from a bare minter.
    ///
    /// A provider-backed client needs a pinned https URL: the certificate is
    /// presented only through the pinned transport, so without a pin a request would
    /// go out with nothing (plan 047 U1). Refused at construction.
    ///
    /// A `Client`+provider pair is immutable per transport identity — the
    /// Dart provider's identity binding is deliberately NOT ported (§3.4):
    /// the app layer constructs a NEW `Client` (and provider) when the
    /// host/port/pin changes, deleting the identity-race class instead of
    /// managing it (a Phase B invariant).
    pub fn with_provider(
        base_url: String,
        server_name: String,
        pin: Option<String>,
        provider: Arc<ControlTokenProvider>,
    ) -> Result<Self, ShedError> {
        Self::build(base_url, server_name, pin, Some(provider))
    }

    /// A client for a configured server it must never contact: every request
    /// fails with `ShedError::Config(refusal)` before a URL is built, so
    /// nothing is sent anywhere. For an entry the config reader did not read
    /// (plan 037 A8: it has no host it could trust), so the entry is still
    /// listed, and says why it cannot be used, rather than silently dropped.
    pub fn refused(server_name: String, refusal: String) -> Result<Self, ShedError> {
        let mut client = Self::build(String::new(), server_name, None, None)?;
        client.refusal = Some(refusal);
        Ok(client)
    }

    /// Shared tail of the constructors: pin validation (fail-closed on a
    /// non-https URL; a provider needs a pin) + the reqwest client build.
    fn build(
        base_url: String,
        server_name: String,
        pin: Option<String>,
        token_provider: Option<Arc<ControlTokenProvider>>,
    ) -> Result<Self, ShedError> {
        let pin = pin.filter(|p| !p.is_empty());
        if pin.is_some() && !base_url.to_lowercase().starts_with("https://") {
            return Err(ShedError::Config(format!(
                "TLS pin configured for a non-https URL {base_url}; refusing to send unpinned plaintext"
            )));
        }
        if token_provider.is_some() && pin.is_none() {
            return Err(ShedError::Config(format!(
                "server {}: an auth.mode: mtls entry needs a pinned https URL \
                 (tls_cert_fingerprint); nothing is sent without one",
                crate::token::display_server_name(&server_name)
            )));
        }
        // A provider-backed client builds a transport per certificate, on demand
        // ([`Transports::for_cert`]); an open one has one that presents nothing.
        let open = match token_provider {
            Some(_) => None,
            None => Some(Arc::new(build_http_client(pin.as_deref(), Arc::default())?)),
        };
        Ok(Self {
            base_url,
            server_name,
            token_provider,
            transports: Arc::new(Transports {
                pin,
                open,
                pools: std::sync::Mutex::new(Pools::default()),
            }),
            refusal: None,
        })
    }

    /// The certificates whose pools this client (and every clone) keeps, least
    /// recently used first. Only for tests asserting the pool contract.
    #[cfg(test)]
    pub(crate) fn pooled(&self) -> Vec<Arc<CertifiedKey>> {
        self.transports.pooled()
    }

    /// The provider's current certificate, resolving (minting) it if needed.
    ///
    /// The certificate leaves through the resolver rather than through this return
    /// value: what is returned is what the request will present, kept for the
    /// re-auth path's identity comparison. A provider-less (open) client resolves
    /// nothing and presents nothing.
    ///
    /// # A failed mint with nothing held is the request's error
    ///
    /// Three outcomes:
    ///
    ///   * a certificate to present, freshly minted or cached;
    ///   * the mint FAILED but the provider still holds something usable
    ///     ([`crate::token::ControlTokenProvider::surviving_credential`]) —
    ///     present the survivor and let the request proceed (Go parity,
    ///     `66abaa9`: "presenting something the server might still accept beats
    ///     presenting nothing"). The error rides along so a refusal can name it.
    ///     A certificate past its expiry (the bundle's or its leaf's own NotAfter) is
    ///     never a survivor, whatever the failure ([`crate::token::ControlTokenProvider::survivor`],
    ///     plan 047 U1);
    ///   * the mint failed and NOTHING usable is held — the request is not sent at
    ///     all, and the mint's error is the caller's error (plan 047 U1: an mtls
    ///     entry never sends a request without a certificate).
    ///
    /// # Accepted: a survivor the server still accepts hides its mint error
    ///
    /// While the server keeps accepting the surviving credential the mint error
    /// stays invisible, and each request pays one failed mint attempt (bounded:
    /// one per request, cooled down by the provider). That is the same trade the
    /// Go side accepts, and it is not degraded service — the requests work. The
    /// moment the server refuses the survivor the error surfaces automatically
    /// through the refusal path below.
    ///
    /// The failure says whether it is the held-user refusal, which the re-auth path
    /// reports alone ([`Self::send_authed`]).
    async fn credential(&self) -> Result<Resolution, CredentialFailure> {
        let Some(p) = &self.token_provider else {
            return Ok(Resolution::default());
        };
        match p.credential_checked().await {
            Ok(cred) => Ok(Resolution::presenting(cred)),
            Err(failure) => match p.survivor().await {
                Some(surviving) => Ok(Resolution {
                    cred: Some(surviving),
                    mint_error: Some(failure.error),
                }),
                None => Err(failure),
            },
        }
    }

    /// [`Self::credential`] BOUNDED by `bound`, mirroring the connect-phase guard
    /// [`Self::create_stream`] already applies: a foreign [`crate::TokenMinter`]
    /// impl can hang indefinitely (the provider holds its mutex across a mint), so an
    /// unbounded credential resolution in a JSON/lifecycle request or a create
    /// would wedge the whole call. On timeout surface a Transport error rather
    /// than block forever. Used by [`Self::request`] for both the initial and the
    /// retry resolution.
    ///
    /// A mint failure with a survivor is carried inside the [`Resolution`]; one with
    /// nothing held is the error (see [`Self::credential`]).
    async fn bounded_credential(&self, bound: Duration) -> Result<Resolution, CredentialFailure> {
        // The message names the stage that stalled: this timeout fires when the
        // MINTER (the credential broker on desktop; the SSH bootstrap elsewhere) sat on
        // the resolution past the request bound, and "credential resolution" alone
        // read as a generic transport stall (shed#297) — pointing the operator at
        // the network instead of the broker.
        tokio::time::timeout(bound, self.credential())
            .await
            .map_err(|_| CredentialFailure {
                error: ShedError::Transport(
                    "credential resolution timed out; the credential minter \
                     (the credential broker on desktop) did not answer in time"
                        .into(),
                ),
                held_user_refused: false,
            })?
    }

    /// Reactive invalidation of the certificate a refused request presented, BOUNDED
    /// by `bound`: invalidating only contends on the provider mutex, but that
    /// mutex is held across a mint by design, so a concurrent wedged mint could
    /// otherwise pin the await forever. `false` means the bound elapsed and the
    /// caller must not retry (it surfaces the original failure; the cache keeps
    /// the stale credential one extra cycle and the next failure retries the
    /// invalidate). No-op `true` for provider-less clients.
    ///
    /// `presented` is the certificate the refused request presented: each transport
    /// presents exactly one ([`Transports`]), so the refusal is attributed, and a
    /// certificate the provider has already replaced is left alone
    /// ([`crate::token::ControlTokenProvider::reject_held`]). `None` invalidates
    /// whatever is held.
    async fn invalidate_current(
        &self,
        bound: Duration,
        presented: Option<&crate::token::Held>,
    ) -> bool {
        let Some(p) = &self.token_provider else {
            return true;
        };
        match presented {
            Some(held) => tokio::time::timeout(bound, p.reject_held(held))
                .await
                .is_ok(),
            None => tokio::time::timeout(bound, p.invalidate()).await.is_ok(),
        }
    }

    /// Build a request URL from literal path `segments` and `query` pairs.
    /// Each segment is appended via the url crate's `path_segments_mut`, which
    /// percent-encodes it as exactly ONE path segment (a `/` inside a value
    /// becomes `%2F`, never a new segment), and bare `""`/`.`/`..` segments
    /// are rejected outright (a `..` that survived to the wire would be
    /// dot-normalized by the server's router into a DIFFERENT route — e.g. a
    /// session-delete crossing into a shed-delete). Identifiers here are
    /// server-vended (validated shed/session names, hub-generated slugs), but
    /// the client enforces one-segment encoding anyway — defense in depth,
    /// matching mobile's Dart client, which component-encodes every segment.
    fn build_url(
        &self,
        segments: &[&str],
        query: &[(&str, String)],
    ) -> Result<reqwest::Url, ShedError> {
        // Every request builds its URL here first: a refused client stops here.
        if let Some(refusal) = &self.refusal {
            return Err(ShedError::Config(refusal.clone()));
        }
        let mut url = reqwest::Url::parse(&self.base_url)
            .map_err(|e| ShedError::Config(format!("invalid base URL {}: {e}", self.base_url)))?;
        {
            let mut parts = url.path_segments_mut().map_err(|_| {
                ShedError::Config(format!("base URL {} cannot carry a path", self.base_url))
            })?;
            parts.pop_if_empty(); // tolerate a trailing slash on base_url
            for seg in segments {
                if seg.is_empty() || *seg == "." || *seg == ".." {
                    return Err(ShedError::Config(format!(
                        "invalid URL path segment {seg:?}"
                    )));
                }
                parts.push(seg);
            }
        }
        for (k, v) in query {
            url.query_pairs_mut().append_pair(k, v);
        }
        Ok(url)
    }

    /// Send once, and on a provider-backed AUTH-SHAPED failure re-mint the
    /// certificate and retry once, on the new certificate's own pool (at-most-once,
    /// mirrors the SDK/CLI's `sendWithReauth`).
    ///
    /// This is the ONE re-auth path in this client. The unary JSON/lifecycle
    /// requests ([`Self::request`]) and the SSE create stream
    /// ([`Self::create_stream`]) route through it, so a rejected certificate
    /// recovers identically whether it was refused with a 401 or with a TLS
    /// alert, and whether the response was going to be a JSON body or an event
    /// stream.
    ///
    /// "Auth-shaped" is [`crate::authfail::is_auth_failure`]: an HTTP 401, or a
    /// peer TLS alert naming a certificate problem. Both shapes are handled the
    /// same way.
    ///
    /// # What a provider-backed request presents (plan 047 U1)
    ///
    /// `resolved` is what this attempt goes out with: the certificate and the mint
    /// error that explains a merely surviving one. Each certificate has a transport of
    /// its own that presents exactly it ([`Transports`]), and a connection of it
    /// carries HTTP only after the server asked for and received that certificate
    /// ([`crate::tls::presenting_client_builder`]). Before every send:
    ///
    ///   * a certificate the provider no longer holds (rejected, or replaced since it
    ///     was resolved) is resolved again; nothing held is the error, nothing sent;
    ///   * a certificate past its expiry, the bundle's or its leaf's own NotAfter, is
    ///     not sent ([`Self::certificate_expired`]).
    ///
    /// # The refusal
    ///
    /// On an auth-shaped refusal the refused certificate's pool is dropped (its idle
    /// connections all carry that identity) and the certificate is rejected, then a
    /// replacement is resolved and the request sent once more on its pool. The retry
    /// is SKIPPED — surfacing the refusal — when:
    ///   * the invalidate timed out (a wedged mint holds the provider mutex;
    ///     the follow-up resolution would block on the same mutex);
    ///   * the re-resolution failed — a provider-backed request never retries
    ///     without a certificate: the re-mint failed, and its error is reported;
    ///   * the re-resolved certificate has the same identity (serial) as the
    ///     rejected one — a guaranteed second rejection. The successful
    ///     same-credential re-mint also re-CACHED the rejected value, so it is
    ///     invalidated again before returning — the must-mint flag stays armed and
    ///     no later call serves it;
    ///   * the replacement may not be sent (expired).
    ///
    /// A retry that is refused too is not retried again: its certificate's pool is
    /// dropped and the certificate rejected, so no later request presents it, and the
    /// refusal is the answer.
    ///
    /// In every skip the reported error is the mint failure when there is one — the
    /// freshest one, i.e. the re-mint's over the one carried in — and the plain refusal
    /// otherwise. "The broker cannot mint a replacement" is the actionable half of "the
    /// server refused what we had", and Go says the same: `cmd/shed`'s
    /// `reauthenticated` returns a failed re-mint rather than the 401 that triggered it.
    ///
    /// Ahead of all that, the ambiguous "connection was not ready" shape
    /// ([`crate::authfail::is_connection_lost_message`]) gets ONE plain re-send:
    /// the request was never dispatched, so re-sending is safe for any method, and
    /// a fresh connection turns the ambiguity into either success or a
    /// classifiable alert. It deliberately does NOT re-mint — that shape is also
    /// what a server restart produces, and a needless mint can cost a real SSH
    /// round-trip (and, on desktop, a Touch ID prompt).
    ///
    /// `build` is invoked per attempt against the transport the attempt uses. The
    /// failure says whether a request may have reached the server ([`SendFailure`]).
    async fn send_authed(
        &self,
        bound: Duration,
        resolved: Resolution,
        build: impl Fn(&reqwest::Client) -> reqwest::RequestBuilder,
    ) -> Result<Sent, SendFailure> {
        let Some(p) = &self.token_provider else {
            let transport = self.transports.open.clone().ok_or_else(|| {
                SendFailure::unsent(ShedError::Config("no transport for this server".into()))
            })?;
            let mut outcome = send_once(&transport, &build).await;
            if matches!(&outcome, Err(ShedError::Transport(msg)) if crate::authfail::is_connection_lost_message(msg))
            {
                outcome = send_once(&transport, &build).await;
            }
            return outcome
                .map(|resp| Sent { resp, transport })
                .map_err(SendFailure::sent);
        };
        // A certificate rejected or replaced since it was resolved is resolved again,
        // and once more when another request had it refused before its pool was taken.
        let mut resolved = resolved;
        let mut again = true;
        let (used, mint_error, mut transport) = loop {
            if !resolved
                .cred
                .as_ref()
                .is_some_and(|held| p.still_holds(held))
            {
                resolved = self
                    .bounded_credential(bound)
                    .await
                    .map_err(|f| SendFailure::unsent(f.error))?;
            }
            let Resolution { cred, mint_error } = resolved;
            let used = cred.ok_or_else(|| SendFailure::unsent(self.no_certificate_held()))?;
            match self.presenting(p, &used) {
                Ok(transport) => break (used, mint_error, transport),
                Err(_) if again && !p.still_holds(&used) => {
                    again = false;
                    resolved = Resolution::default();
                }
                Err(f) => return Err(f),
            }
        };
        let mut outcome = send_once(&transport, &build).await;
        if matches!(&outcome, Err(ShedError::Transport(msg)) if crate::authfail::is_connection_lost_message(msg))
        {
            // That send never reached the wire; the re-send passes the same check, and
            // the response it gets is held with the client that served it.
            transport = self.presenting(p, &used)?;
            outcome = send_once(&transport, &build).await;
        }

        let sent = |resp| Sent {
            resp,
            transport: transport.clone(),
        };
        if !auth_refused(&outcome) {
            return outcome.map(sent).map_err(SendFailure::sent);
        }
        // The refused identity was connection-bound: drop its pool, whether or not a
        // replacement can be minted.
        self.transports.purge(&used.certified);
        if !self.invalidate_current(bound, Some(&used)).await {
            // Wedged provider — no retry.
            return refuse(outcome, mint_error, sent).map_err(SendFailure::sent);
        }
        let (fresh, remint_error) = match self.bounded_credential(bound).await {
            Ok(Resolution {
                cred: Some(fresh),
                mint_error,
            }) => (fresh, mint_error),
            // Never retry without a certificate; the freshest explanation wins.
            Ok(Resolution { cred: None, .. }) => {
                return refuse(outcome, mint_error, sent).map_err(SendFailure::sent)
            }
            // A held-user refusal with nothing left to present is the refusal
            // alone, not the refused request's error after it (plan 037 A23).
            Err(f) if f.held_user_refused => return Err(SendFailure::sent(f.error)),
            Err(f) => return refuse(outcome, Some(f.error), sent).map_err(SendFailure::sent),
        };
        if used.cred.identity() == fresh.cred.identity() {
            // Re-arm the must-mint flag the same-credential re-mint just cleared,
            // so the rejected credential is never served again. (A survivor can
            // land here too — same identity, and the mint that would have
            // replaced it failed — which is why the re-mint error is reported.)
            self.transports.purge(&fresh.certified);
            let _ = self.invalidate_current(bound, Some(&fresh)).await;
            return refuse(outcome, remint_error, sent).map_err(SendFailure::sent);
        }
        let retry_transport = match self.presenting(p, &fresh) {
            Ok(t) => t,
            Err(f) => {
                return refuse(outcome, Some(remint_error.unwrap_or(f.error)), sent)
                    .map_err(SendFailure::sent)
            }
        };
        // Drop the refused response BEFORE retrying, so a 401 whose body is still
        // unread cannot hold its connection open behind the retry.
        drop(outcome);
        let retried = send_once(&retry_transport, &build).await;
        if auth_refused(&retried) {
            // Refused again: no third attempt, and neither the pool nor the provider
            // keeps the retry's certificate.
            self.transports.purge(&fresh.certified);
            let _ = self.invalidate_current(bound, Some(&fresh)).await;
        }
        retried
            .map(|resp| Sent {
                resp,
                transport: retry_transport,
            })
            .map_err(SendFailure::sent)
    }

    /// The transport that presents `held`, after the pre-send check: a certificate
    /// past its expiry is not sent (plan 047 U1), and neither is one the provider no
    /// longer holds or the server refused.
    fn presenting(
        &self,
        p: &ControlTokenProvider,
        held: &crate::token::Held,
    ) -> Result<Arc<reqwest::Client>, SendFailure> {
        if p.expired_now(held) {
            return Err(SendFailure::unsent(self.certificate_expired()));
        }
        let pooled = match p.still_holds(held) {
            true => self.transports.for_cert(&held.certified),
            false => Ok(None),
        };
        match pooled {
            Ok(Some(transport)) => Ok(transport),
            Ok(None) => Err(SendFailure::unsent(self.certificate_refused())),
            Err(e) => Err(SendFailure::unsent(e)),
        }
    }

    /// The error of a request whose certificate the server refused, or the provider
    /// no longer holds: refused before anything was dialed.
    fn certificate_refused(&self) -> ShedError {
        ShedError::Config(format!(
            "server {}: the client certificate was refused or replaced, so the request was \
             not sent",
            crate::token::display_server_name(&self.server_name)
        ))
    }

    /// The error of a provider-backed request with no certificate to present: a
    /// refusal made before anything was dialed.
    fn no_certificate_held(&self) -> ShedError {
        ShedError::Config(format!(
            "server {}: no client certificate is held, so the request was not sent",
            crate::token::display_server_name(&self.server_name)
        ))
    }

    /// The error of a request whose certificate has expired (by the bundle or by its
    /// leaf's own NotAfter): a refusal made before anything was dialed.
    fn certificate_expired(&self) -> ShedError {
        ShedError::Config(format!(
            "server {}: the client certificate held has expired, so the request was not sent",
            crate::token::display_server_name(&self.server_name)
        ))
    }

    /// [`Self::send_authed`] with the credential resolved here, bounded by the
    /// same `bound` (a foreign [`crate::TokenMinter`] impl can hang, and the
    /// provider holds its mutex across a mint).
    ///
    /// A mint failure with nothing held aborts the call here, before any dial (plan
    /// 047 U1); one with a survivor rides along in the [`Resolution`] and becomes
    /// the error only if the server refuses the attempt ([`Self::send_authed`]).
    /// Every path reaches the wire through this function (unary JSON/lifecycle via
    /// [`Self::request`], and the SSE create stream, [`Self::create_stream`]), so
    /// both get that behavior identically.
    async fn send_resolved(
        &self,
        bound: Duration,
        build: impl Fn(&reqwest::Client) -> reqwest::RequestBuilder,
    ) -> Result<Sent, ShedError> {
        let resolved = self.bounded_credential(bound).await.map_err(|f| f.error)?;
        Ok(self.send_authed(bound, resolved, build).await?)
    }

    /// A JSON/lifecycle request: [`Self::send_resolved`] plus the status check and
    /// body read. `body`, when present, is a JSON request body (re-sent on the
    /// retry). Static/no-credential clients don't retry.
    async fn request(
        &self,
        method: reqwest::Method,
        url: &reqwest::Url,
        timeout: Duration,
        body: Option<&serde_json::Value>,
    ) -> Result<Vec<u8>, ShedError> {
        // The whole call — credential resolution included — is bounded by this
        // request's own `timeout` (GET 8s / WRITE 15s).
        let sent = self
            .send_resolved(timeout, |http| {
                let mut req = http.request(method.clone(), url.clone()).timeout(timeout);
                if let Some(b) = body {
                    req = req.json(b);
                }
                req
            })
            .await?;
        let status = sent.resp.status().as_u16();
        if !(200..300).contains(&status) {
            return Err(ShedError::BadStatus(status));
        }
        Ok(sent
            .resp
            .bytes()
            .await
            .map_err(|e| ShedError::Transport(crate::authfail::flatten(&e)))?
            .to_vec())
    }

    /// [`Self::request`] for a route whose ERROR bodies carry meaning: the status, its
    /// `Retry-After` and the body whatever the status. Both bodies are bounded WHILE
    /// READING: a non-2xx body is read to at most `max_error_body` bytes (the rest is
    /// left unread), and a 2xx body past `max_body` is refused (a decode error) as soon
    /// as it is known to be, from its `Content-Length` or from the bytes read so far.
    /// The same re-auth path and the same bound. A body that breaks off (the connection
    /// closed or timed out mid-body) is a transport failure, whatever the status: a
    /// caller never reads a cut-off error body as an answer.
    async fn request_with_status(
        &self,
        method: reqwest::Method,
        url: &reqwest::Url,
        timeout: Duration,
        body: Option<&serde_json::Value>,
        max_body: usize,
        max_error_body: usize,
    ) -> Result<SourceAnswer, ShedError> {
        self.request_answer(method, url, timeout, body, max_body, max_error_body)
            .await?
            .whole()
    }

    /// [`Self::request_with_status`] keeping a non-2xx answer whose body broke off: its
    /// status was received, so a caller that judges by status alone (an extend: a 4xx
    /// is final) can, with [`SourceAnswer::broken`] saying the body is not whole. A 2xx
    /// whose body breaks off is a transport failure here too.
    async fn request_answer(
        &self,
        method: reqwest::Method,
        url: &reqwest::Url,
        timeout: Duration,
        body: Option<&serde_json::Value>,
        max_body: usize,
        max_error_body: usize,
    ) -> Result<SourceAnswer, ShedError> {
        let resolved = self
            .bounded_credential(timeout)
            .await
            .map_err(|f| f.error)?;
        Ok(self
            .request_answer_resolved(
                resolved,
                method,
                url,
                timeout,
                body,
                (max_body, max_error_body),
            )
            .await?)
    }

    /// [`Self::request_answer`] with the credential already resolved: a caller that
    /// must tell a failure before anything was sent (the mint) from one on the wire
    /// resolves first ([`Self::extend_with`]); the failure says whether a request may
    /// have reached the server ([`SendFailure`]). `limits` is the 2xx body cap, then the
    /// error body cap.
    async fn request_answer_resolved(
        &self,
        resolved: Resolution,
        method: reqwest::Method,
        url: &reqwest::Url,
        timeout: Duration,
        body: Option<&serde_json::Value>,
        (max_body, max_error_body): (usize, usize),
    ) -> Result<SourceAnswer, SendFailure> {
        let sent = self
            .send_authed(timeout, resolved, |http| {
                let mut req = http.request(method.clone(), url.clone()).timeout(timeout);
                if let Some(b) = body {
                    req = req.json(b);
                }
                req
            })
            .await?;
        let mut resp = sent.resp;
        let status = resp.status().as_u16();
        let retry_after = source_retry_after(resp.headers().get(reqwest::header::RETRY_AFTER));
        let flatten = |e: reqwest::Error| ShedError::Transport(crate::authfail::flatten(&e));
        let success = (200..300).contains(&status);
        let cap = if success { max_body } else { max_error_body };
        let too_large = || ShedError::Decode(format!("the answer is larger than {max_body} bytes"));
        if success && resp.content_length().is_some_and(|n| n > cap as u64) {
            return Err(SendFailure::sent(too_large()));
        }
        let mut out = Vec::new();
        let mut broken = None;
        loop {
            let chunk = match resp.chunk().await {
                Ok(Some(chunk)) => chunk,
                Ok(None) => break,
                // A non-2xx whose body breaks off: its status is known, its body is not
                // whole. Kept, marked; `whole` makes it the transport failure it was.
                Err(e) if !success => {
                    broken = Some(flatten(e));
                    break;
                }
                Err(e) => return Err(SendFailure::sent(flatten(e))),
            };
            let room = cap - out.len();
            if chunk.len() > room {
                if success {
                    return Err(SendFailure::sent(too_large()));
                }
                out.extend_from_slice(&chunk[..room]);
                break;
            }
            out.extend_from_slice(&chunk);
        }
        Ok(SourceAnswer {
            status,
            retry_after,
            body: out,
            broken,
        })
    }

    /// GET the segment-built URL ([`Self::build_url`]) and decode JSON.
    async fn get_json<T: serde::de::DeserializeOwned>(
        &self,
        segments: &[&str],
        query: &[(&str, String)],
    ) -> Result<T, ShedError> {
        let url = self.build_url(segments, query)?;
        let bytes = self
            .request(reqwest::Method::GET, &url, GET_TIMEOUT, None)
            .await?;
        serde_json::from_slice(&bytes).map_err(|e| ShedError::Decode(e.to_string()))
    }

    /// A lifecycle mutation (POST/DELETE, no request body; any response body
    /// ignored — success is any 2xx). 15s timeout.
    async fn lifecycle(&self, method: reqwest::Method, segments: &[&str]) -> Result<(), ShedError> {
        let url = self.build_url(segments, &[])?;
        self.request(method, &url, WRITE_TIMEOUT, None)
            .await
            .map(|_| ())
    }

    /// `GET /api/info`.
    pub async fn info(&self) -> Result<ServerInfo, ShedError> {
        self.get_json(&["api", "info"], &[]).await
    }

    /// `GET /api/sheds` -> sheds stamped with this host's config name (the server
    /// omits `host`; the client stamps it).
    pub async fn list_sheds(&self) -> Result<Vec<Shed>, ShedError> {
        Ok(self
            .list_sheds_with_delivery()
            .await?
            .into_iter()
            .map(|(s, _)| s)
            .collect())
    }

    /// [`list_sheds`](Self::list_sheds), each shed beside its `delivery` record (plan
    /// 039 §3.6) as the server sent it: an object, else `None` (a server older than
    /// delivery sends none). Undecoded: the record is read by the clients, and an
    /// admin looking at another user's shed is sent its `state` alone.
    pub async fn list_sheds_with_delivery(
        &self,
    ) -> Result<Vec<(Shed, Option<serde_json::Value>)>, ShedError> {
        let raw: serde_json::Value = self.get_json(&["api", "sheds"], &[]).await?;
        let records: Vec<Option<serde_json::Value>> = raw
            .get("sheds")
            .and_then(serde_json::Value::as_array)
            .map(|rows| {
                rows.iter()
                    .map(|r| r.get("delivery").filter(|d| d.is_object()).cloned())
                    .collect()
            })
            .unwrap_or_default();
        let list: ShedList =
            serde_json::from_value(raw).map_err(|e| ShedError::Decode(e.to_string()))?;
        Ok(list
            .sheds
            .into_iter()
            .zip(records.into_iter().chain(std::iter::repeat(None)))
            .map(|(mut s, d)| {
                s.host = self.server_name.clone();
                (s, d)
            })
            .collect())
    }

    /// `GET /api/system/df`.
    pub async fn system_df(&self) -> Result<SystemDiskUsage, ShedError> {
        self.get_json(&["api", "system", "df"], &[]).await
    }

    /// `GET /api/images`.
    pub async fn list_images(&self) -> Result<Vec<ShedImage>, ShedError> {
        let list: ImageList = self.get_json(&["api", "images"], &[]).await?;
        Ok(list.images)
    }

    /// `GET /api/sources` — which machine answers credential requests for the caller's
    /// user on this server, and every machine the server has seen for that user (plan
    /// 035 §3.4). Sent with this client's ordinary control-scope credential.
    ///
    /// A server older than the route answers a plain 404 (no API error body):
    /// [`SourceError::Unsupported`]. A 404 that carries an API error is the server's
    /// refusal ([`SourceError::Api`]), never "unsupported".
    ///
    /// `503 SOURCE_BUSY` (the read waited behind a move or a save) is transient: it is
    /// asked again, after the server's `Retry-After` (whole seconds, capped at
    /// [`SOURCE_BUSY_DELAY_CAP`]), up to [`SOURCE_BUSY_ATTEMPTS`] asks in all, and only
    /// then answered as [`SourceError::Busy`]. A 503 with any other code is not retried.
    pub async fn source_status(&self) -> Result<SourceDocument, SourceError> {
        let url = self.build_url(&["api", "sources"], &[])?;
        let mut attempt = 1;
        loop {
            let answer = self
                .request_with_status(
                    reqwest::Method::GET,
                    &url,
                    GET_TIMEOUT,
                    None,
                    SOURCE_DOCUMENT_MAX,
                    SOURCE_ERROR_BODY_MAX,
                )
                .await?;
            match source_answer(answer) {
                Err(SourceError::Busy { retry_after, .. }) if attempt < SOURCE_BUSY_ATTEMPTS => {
                    attempt += 1;
                    tokio::time::sleep(source_busy_delay(retry_after)).await;
                }
                other => return other,
            }
        }
    }

    /// `POST /api/sources/use` with `{"machine_id": …}` — make that machine the one that
    /// answers for the caller's user on this server; answers the document after the
    /// move. `machine_id` must be a machine id (32 lowercase hex); anything else is
    /// refused here, before any request. The server answers 404
    /// [`SOURCE_MACHINE_NOT_FOUND`] for a machine whose broker has never tried to
    /// subscribe to it, 400 for a malformed id, 403 for a caller that may not move the
    /// source, and 500 when it could not confirm the move.
    pub async fn source_use(&self, machine_id: &str) -> Result<SourceDocument, SourceError> {
        if !crate::models::valid_machine_id(machine_id) {
            return Err(SourceError::Shed(ShedError::Config(format!(
                "not a machine id (want 32 lowercase hex characters): {:?}",
                crate::models::display_source_text(
                    machine_id,
                    crate::models::SOURCE_TEXT_MAX_BYTES
                )
            ))));
        }
        let url = self.build_url(&["api", "sources", "use"], &[])?;
        let body = serde_json::json!({ "machine_id": machine_id });
        let answer = self
            .request_with_status(
                reqwest::Method::POST,
                &url,
                WRITE_TIMEOUT,
                Some(&body),
                SOURCE_DOCUMENT_MAX,
                SOURCE_ERROR_BODY_MAX,
            )
            .await?;
        source_answer(answer)
    }

    /// `POST /api/sources/unbind` with `{}` — clear the caller's credential source on
    /// this server. The server forgets the binding and the machines it remembered for the
    /// user and closes the user's streams; the first of the user's machines to connect
    /// next becomes the source (so a running app's machine is bound again on its next
    /// retry). Nothing to clear is a success with `unbound: false`. A server older than
    /// the route answers a plain 404: [`SourceError::Unsupported`].
    pub async fn source_unbind(&self) -> Result<SourceUnbound, SourceError> {
        self.unbind_with(serde_json::json!({})).await
    }

    /// `POST /api/sources/unbind` with `{"machine_id": …}` — a compare-and-clear: the
    /// server clears the caller's source only while it still names `machine_id`, and
    /// answers `409` [`SOURCE_MOVED`] (changing nothing) when another machine is the
    /// source; with no source bound it is a success with `unbound: false`, as for
    /// [`Client::source_unbind`]. `machine_id` must be a machine id (32 lowercase hex),
    /// refused here before any request otherwise. A server older than the field refuses
    /// it with `400 INVALID_REQUEST` before changing anything; one older than the route
    /// answers a plain 404: [`SourceError::Unsupported`].
    pub async fn source_unbind_if(&self, machine_id: &str) -> Result<SourceUnbound, SourceError> {
        if !crate::models::valid_machine_id(machine_id) {
            return Err(SourceError::Shed(ShedError::Config(format!(
                "not a machine id (want 32 lowercase hex characters): {:?}",
                crate::models::display_source_text(
                    machine_id,
                    crate::models::SOURCE_TEXT_MAX_BYTES
                )
            ))));
        }
        self.unbind_with(serde_json::json!({ "machine_id": machine_id }))
            .await
    }

    async fn unbind_with(&self, body: serde_json::Value) -> Result<SourceUnbound, SourceError> {
        let url = self.build_url(&["api", "sources", "unbind"], &[])?;
        let answer = self
            .request_with_status(
                reqwest::Method::POST,
                &url,
                WRITE_TIMEOUT,
                Some(&body),
                SOURCE_DOCUMENT_MAX,
                SOURCE_ERROR_BODY_MAX,
            )
            .await?;
        source_answer(answer)
    }

    // Path-building note: every method below hands `shed`/`session`/`slug`
    // values to `build_url`, which percent-encodes each as exactly ONE path
    // segment and rejects ""/"."/"..". The values are server-vended
    // identifiers (validated shed/session names, hub-generated slugs), but
    // the client enforces one-segment encoding anyway — defense in depth
    // against a traversal like `delete_session(shed, "../../victim")`
    // rewriting the route (mobile's Dart client component-encodes too).

    /// `GET /api/overview` — the single-call host snapshot (server identity +
    /// features, disk usage, every shed with its rc-enriched sessions and
    /// capabilities; Go `internal/api/overview.go:38-63`). The decode is the
    /// tolerant, never-failing [`Overview`] adapter.
    ///
    /// On an old server (pre-`overview`) the unrouted path falls through to
    /// chi's default NotFound handler — a `text/plain` "404 page not found"
    /// body that the server's ContentTypeJSON middleware has already labeled
    /// `application/json`. That surfaces here as `BadStatus(404)`, never a
    /// `Decode` error: the non-2xx check short-circuits before any body parse.
    /// Don't feature-probe with this 404 — the reliable capability signal is
    /// `ServerInfo::features` from the unauthenticated `/api/info` bootstrap
    /// call ([`crate::models::FEATURE_OVERVIEW`]).
    pub async fn overview(&self) -> Result<Overview, ShedError> {
        self.get_json(&["api", "overview"], &[]).await
    }

    /// `GET /api/sheds/{shed}/sessions` — the shed's tmux sessions, rc-enriched
    /// by default (Go `internal/api/handlers.go:592-610`; wire shapes
    /// `internal/config/types.go:182-215, 287-291`). `warnings` carries
    /// enrichment degradations (the rc rows then lack their `rc` block).
    /// Errors are status-only per `mapSessionError`
    /// (`handlers.go:765-786`): 404 unknown shed, 409 shed stopped, 503 tmux
    /// unavailable.
    pub async fn list_sessions(&self, shed: &str) -> Result<SessionsResponse, ShedError> {
        self.get_json(&["api", "sheds", shed, "sessions"], &[])
            .await
    }

    /// `DELETE /api/sheds/{shed}/sessions/{session}` — kill one tmux session
    /// (Go `internal/api/handlers.go:614-632`). The server replies 204; any
    /// 2xx is success (consistent with the other lifecycle mutations). Errors
    /// are status-only per `mapSessionError` (`handlers.go:765-786`): 400
    /// invalid session name, 404 unknown session/shed, 409 shed stopped, 503
    /// tmux unavailable.
    pub async fn delete_session(&self, shed: &str, session: &str) -> Result<(), ShedError> {
        self.lifecycle(
            reqwest::Method::DELETE,
            &["api", "sheds", shed, "sessions", session],
        )
        .await
    }

    /// `POST /api/sheds/{name}/start`.
    pub async fn start(&self, name: &str) -> Result<(), ShedError> {
        self.lifecycle(reqwest::Method::POST, &["api", "sheds", name, "start"])
            .await
    }

    /// `POST /api/sheds/{name}/stop`.
    pub async fn stop(&self, name: &str) -> Result<(), ShedError> {
        self.lifecycle(reqwest::Method::POST, &["api", "sheds", name, "stop"])
            .await
    }

    /// `POST /api/sheds/{name}/reset`.
    pub async fn reset(&self, name: &str) -> Result<(), ShedError> {
        self.lifecycle(reqwest::Method::POST, &["api", "sheds", name, "reset"])
            .await
    }

    /// `DELETE /api/sheds/{name}`.
    pub async fn delete(&self, name: &str) -> Result<(), ShedError> {
        self.lifecycle(reqwest::Method::DELETE, &["api", "sheds", name])
            .await
    }

    /// `POST /api/sheds` with `Accept: text/event-stream`: streams progress then
    /// a final shed, delivered via `sink`. A transport/parse/error-event failure,
    /// or a stream that ends without a `complete`, is delivered as
    /// `sink.on_error`. The connect phase goes through the one re-auth path
    /// ([`Self::send_authed`]); nothing is sent without a certificate on an mtls
    /// client.
    pub async fn create_shed(&self, req: &CreateShedRequest, sink: &dyn CreateSink) {
        if let Err(e) = self.create_stream(req, sink).await {
            sink.on_error(e.to_string());
        }
    }

    async fn create_stream(
        &self,
        req: &CreateShedRequest,
        sink: &dyn CreateSink,
    ) -> Result<(), ShedError> {
        let url = self.build_url(&["api", "sheds"], &[])?;
        // Bound the WHOLE connect phase — credential resolution (a foreign
        // TokenMinter can hang), the request send, and the one re-auth attempt —
        // under CREATE_IDLE_TIMEOUT, so no pre-stream await sits outside the
        // bound.
        let connect = self.send_resolved(CREATE_IDLE_TIMEOUT, |http| {
            http.post(url.clone())
                .header(reqwest::header::ACCEPT, "text/event-stream")
                .json(req)
        });
        let sent = match tokio::time::timeout(CREATE_IDLE_TIMEOUT, connect).await {
            Err(_) => {
                return Err(ShedError::Create("create stream idle timeout".into()));
            }
            Ok(r) => r?,
        };
        let status = sent.resp.status().as_u16();
        if !(200..300).contains(&status) {
            return Err(ShedError::BadStatus(status));
        }
        // Keep the retry's throwaway transport alive for the life of the stream
        // (see [`Sent`]); `bytes_stream` consumes the response.
        let _transport = sent.transport;
        let mut stream = sent.resp.bytes_stream();
        let mut parser = SseParser::new();
        let mut saw_complete = false;
        loop {
            match tokio::time::timeout(CREATE_IDLE_TIMEOUT, stream.next()).await {
                Err(_) => return Err(ShedError::Create("create stream idle timeout".into())),
                Ok(None) => break,
                Ok(Some(chunk)) => {
                    let chunk =
                        chunk.map_err(|e| ShedError::Transport(crate::authfail::flatten(&e)))?;
                    for ev in parser.feed(&chunk) {
                        if let Some(data) =
                            self.handle_create_event(&ev, sink, &mut saw_complete)?
                        {
                            return Err(self.refused_create(&data).await);
                        }
                    }
                }
            }
        }
        for ev in parser.finish() {
            if let Some(data) = self.handle_create_event(&ev, sink, &mut saw_complete)? {
                return Err(self.refused_create(&data).await);
            }
        }
        if !saw_complete {
            return Err(ShedError::Create(
                "stream ended before a complete event".into(),
            ));
        }
        Ok(())
    }

    /// One create stream event; an `error` event's data comes back (`Some`) for
    /// [`Self::refused_create`] to word.
    fn handle_create_event(
        &self,
        ev: &crate::sse::SseEvent,
        sink: &dyn CreateSink,
        saw_complete: &mut bool,
    ) -> Result<Option<String>, ShedError> {
        match ev.event.as_str() {
            "progress" => {
                if let Some(msg) = decode_progress(&ev.data) {
                    sink.on_progress(msg);
                }
            }
            "complete" => {
                let mut shed: Shed =
                    serde_json::from_str(&ev.data).map_err(|e| ShedError::Decode(e.to_string()))?;
                shed.host = self.server_name.clone(); // stamp host (SSE-complete path)
                *saw_complete = true;
                sink.on_complete(shed);
            }
            "error" => return Ok(Some(ev.data.clone())),
            _ => {}
        }
        Ok(None)
    }

    /// A create stream's `error` event as the create's error ([`decode_error`]).
    /// Whether it is a cloud create is asked of the server only when the event does
    /// not say (an account-service code says): `/api/info`'s `backend` is `remote`.
    /// A server that cannot say (no answer, or no `backend` in it) gets a fixed line that names no backend
    /// ([`crate::models::unknown_refusal_words`]), so neither a cloud create's server
    /// text nor a false "cloud" is ever shown.
    async fn refused_create(&self, data: &str) -> ShedError {
        let parts = api_error_parts(data.as_bytes());
        let said = crate::models::refusal_words(&parts.code, &parts.reason).is_some()
            || parts.code.starts_with(crate::models::COMPUTE_CODE_PREFIX);
        if said {
            return ShedError::Create(decode_error(data, true));
        }
        // A server that answers with no `backend` cannot say either.
        match self.info().await.ok().and_then(|i| i.backend) {
            Some(b) => ShedError::Create(decode_error(data, b == BACKEND_REMOTE)),
            None => ShedError::Create(crate::models::unknown_refusal_words(&parts.code)),
        }
    }
}

/// A refusal from one of the delivery-era routes (plan 039: the shed document, the
/// provision route, the activity feed) and the cloud routes (plan 041: extend, usage):
/// the status when there was one, the API error's `code`, its `message` and its
/// `reason` (a compute refusal's, such as `person` for `COMPUTE_POLICY_REFUSED`; ""
/// for none), cleaned for display. Its own type, so no existing match over
/// [`ShedError`] learns a case.
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize)]
pub struct ApiFailure {
    pub status: Option<u16>,
    pub code: String,
    pub message: String,
    pub reason: String,
}

impl ApiFailure {
    /// A failure with no answer from the server (a transport, decode or config
    /// error): no code, no reason, the error's text.
    pub fn from_shed(e: &ShedError) -> Self {
        let status = match *e {
            ShedError::BadStatus(s) => Some(s),
            _ => None,
        };
        ApiFailure::local(status, e.to_string())
    }

    /// A failure this client decided (no API error body): no code, no reason.
    fn local(status: Option<u16>, message: impl Into<String>) -> Self {
        ApiFailure {
            status,
            code: String::new(),
            message: message.into(),
            reason: String::new(),
        }
    }

    /// A non-2xx answer: its API error body's code, message and reason when it has
    /// one.
    fn from_body(status: u16, body: &[u8]) -> Self {
        let parts = api_error_parts(body);
        ApiFailure {
            status: Some(status),
            message: if parts.message.is_empty() {
                format!("shed-server returned HTTP {status}")
            } else {
                parts.message
            },
            code: parts.code,
            reason: parts.reason,
        }
    }
}

/// An API error body's parts, each cleaned for display and empty when absent.
struct ApiErrorParts {
    code: String,
    message: String,
    reason: String,
}

/// Read an API error body: the server's `{"error":{"code","message","reason"}}`, or a
/// bare `{"code","message","reason"}`.
fn api_error_parts(body: &[u8]) -> ApiErrorParts {
    let v: serde_json::Value = serde_json::from_slice(body).unwrap_or_default();
    let detail = v.get("error").filter(|e| e.is_object()).unwrap_or(&v);
    let text = |k: &str, max: usize| {
        detail
            .get(k)
            .and_then(serde_json::Value::as_str)
            .map(|s| crate::models::display_source_text(s, max))
            .unwrap_or_default()
    };
    ApiErrorParts {
        code: text("code", 64),
        message: text("message", 1024),
        reason: text("reason", 64),
    }
}

/// One progress line of a provision (`shed provision`'s stream).
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize)]
pub struct ProvisionProgress {
    pub message: String,
    /// A step that failed and was recorded owed (a failed delivery is one).
    pub warning: bool,
}

/// What a provision did: its progress, then the shed document it ended with, or why it
/// failed.
#[derive(Debug, Clone, PartialEq)]
pub struct ProvisionOutcome {
    pub progress: Vec<ProvisionProgress>,
    pub result: Result<serde_json::Value, ApiFailure>,
}

/// The most a shed document or an activity page may be.
const MAX_DOCUMENT_BYTES: usize = 8 << 20;
/// The most of an error body read.
const MAX_ERROR_BODY_BYTES: usize = 16 << 10;
/// The most progress lines a provision keeps.
const MAX_PROVISION_PROGRESS: usize = 512;
/// An extend's answer ([`Client::extend_with_request_id`]), and whether its outcome
/// is unknown (`unresolved`): every send ended with no answer or a 5xx, or a send
/// after such a one was refused without the request id being judged (a 401, any
/// refusal before the server looked it up), or a 2xx came back whose shed could not be
/// read (the lease moved; the answer is lost). A readable 2xx, the account service's refusal
/// ([`EXTEND_JUDGEMENTS`]), a first send's 4xx and an error before anything was
/// sent are definite.
#[derive(Debug, Clone, PartialEq)]
pub struct ExtendOutcome {
    pub result: Result<Shed, ApiFailure>,
    pub unresolved: bool,
}

/// A fresh extend `request_id` (a UUID).
pub fn new_request_id() -> String {
    uuid::Uuid::new_v4().to_string()
}

/// How many times [`Client::extend`] sends one extend at most (the CLI's number).
pub const EXTEND_ATTEMPTS: usize = 3;
/// The pause before [`Client::extend`] sends its extend again.
const EXTEND_RETRY_PAUSE: Duration = Duration::from_secs(2);

/// The most bytes [`Client::info_bounded`] reads of `/api/info`.
const MAX_INFO_BYTES: usize = 256 << 10;

impl Client {
    /// GET a JSON document, bounded, with its refusal's API error.
    async fn get_document<T: serde::de::DeserializeOwned>(
        &self,
        segments: &[&str],
        query: &[(&str, String)],
    ) -> Result<T, ApiFailure> {
        self.get_document_capped(segments, query, MAX_DOCUMENT_BYTES)
            .await
    }

    /// [`Self::get_document`] with its own bound on the answer's size.
    async fn get_document_capped<T: serde::de::DeserializeOwned>(
        &self,
        segments: &[&str],
        query: &[(&str, String)],
        max_body: usize,
    ) -> Result<T, ApiFailure> {
        let url = self
            .build_url(segments, query)
            .map_err(|e| ApiFailure::from_shed(&e))?;
        let answer = self
            .request_with_status(
                reqwest::Method::GET,
                &url,
                GET_TIMEOUT,
                None,
                max_body,
                MAX_ERROR_BODY_BYTES,
            )
            .await
            .map_err(|e| ApiFailure::from_shed(&e))?;
        if !(200..300).contains(&answer.status) {
            return Err(ApiFailure::from_body(answer.status, &answer.body));
        }
        serde_json::from_slice(&answer.body)
            .map_err(|e| ApiFailure::local(Some(answer.status), format!("decode error: {e}")))
    }

    /// `GET /api/info`, read through the bounded reader (at most 256 KiB; a larger
    /// answer is refused while reading) with its refusal's API error: feature discovery
    /// for a read that a person opened (plan 043 B6's Network section).
    pub async fn info_bounded(&self) -> Result<ServerInfo, ApiFailure> {
        self.get_document_capped(&["api", "info"], &[], MAX_INFO_BYTES)
            .await
    }

    /// `GET /api/sheds/{name}`: the shed document as the server wrote it (its delivery
    /// record included, plan 039 §3.6), undecoded.
    pub async fn shed_document(&self, name: &str) -> Result<serde_json::Value, ApiFailure> {
        self.get_document(&["api", "sheds", name], &[]).await
    }

    /// `GET /api/activity?since=&shed=&limit=` (plan 039 §3.6): one page of the server's
    /// activity feed, newest first, `{events, next}`, undecoded.
    pub async fn activity(
        &self,
        since: Option<&str>,
        shed: Option<&str>,
        limit: Option<u32>,
    ) -> Result<serde_json::Value, ApiFailure> {
        let mut query = Vec::new();
        if let Some(s) = since.filter(|s| !s.is_empty()) {
            query.push(("since", s.to_string()));
        }
        if let Some(s) = shed.filter(|s| !s.is_empty()) {
            query.push(("shed", s.to_string()));
        }
        if let Some(l) = limit {
            query.push(("limit", l.to_string()));
        }
        self.get_document(&["api", "activity"], &query).await
    }

    /// `POST /api/sheds/{name}/provision` with `Accept: text/event-stream` (plan 039,
    /// `shed provision`): its progress, then the shed document it ended with or the
    /// error it ended on. A refusal before the stream (the shed is not running, not the
    /// caller's, a provision already in flight) is the result's error, with its status.
    /// One request, never retried after it is sent: the server runs the steps whatever
    /// the client does.
    pub async fn provision_shed(&self, name: &str) -> ProvisionOutcome {
        let mut progress = Vec::new();
        let result = self.provision_stream(name, &mut progress).await;
        ProvisionOutcome { progress, result }
    }

    /// `POST /api/sheds/{name}/extend` (plan 041): move a cloud shed's lease `hours`
    /// later (1 to 720) and return the shed as the server answered it, host stamped.
    ///
    /// Each call makes one fresh `request_id` (a UUID) and sends it again, the same,
    /// when no answer came (a transport failure) or the server could not decide (a
    /// 5xx): up to [`EXTEND_ATTEMPTS`] sends, two seconds apart. The server and the
    /// account service answer a repeat with the first answer, so the lease moves once.
    /// A refusal (4xx: `EXTEND_NOT_ALLOWED`, `LEASE_AT_CAP`, `LEASE_ENDED`,
    /// `PERSON_INACTIVE`, `COMPUTE_DELETING`, …) is final, with its code and reason.
    pub async fn extend(&self, name: &str, hours: u32) -> Result<Shed, ApiFailure> {
        self.extend_with_request_id(name, hours, &new_request_id())
            .await
            .result
    }

    /// As [`Self::extend`], under the caller's `request_id` (a UUID,
    /// [`new_request_id`]), and saying whether its outcome is still unknown: every send
    /// failed with no answer or a 5xx, so the lease may or may not have moved. A
    /// caller that keeps the id and sends the same extend again under it (the same
    /// `hours`) gets the first answer, never a second move; a new id is a new extend.
    pub async fn extend_with_request_id(
        &self,
        name: &str,
        hours: u32,
        request_id: &str,
    ) -> ExtendOutcome {
        self.extend_with(name, hours, request_id, EXTEND_RETRY_PAUSE)
            .await
    }

    async fn extend_with(
        &self,
        name: &str,
        hours: u32,
        request_id: &str,
        pause: Duration,
    ) -> ExtendOutcome {
        let url = match self.build_url(&["api", "sheds", name, "extend"], &[]) {
            Ok(url) => url,
            // Nothing was sent: a definite outcome.
            Err(e) => {
                return ExtendOutcome {
                    result: Err(ApiFailure::from_shed(&e)),
                    unresolved: false,
                }
            }
        };
        let body = serde_json::json!({ "hours": hours, "request_id": request_id });
        let mut attempt = 1;
        // Whether an earlier send's outcome was unknown: that send may have moved
        // the lease, and only an answer that judged this request id says whether.
        let mut earlier_unknown = false;
        loop {
            // The credential first: a mint that fails with nothing held sends nothing
            // (plan 047 U1), so this attempt cannot have moved the lease. It is
            // unresolved only when an earlier send's outcome was unknown.
            let resolved = match self.bounded_credential(WRITE_TIMEOUT).await {
                Ok(r) => r,
                Err(f) => {
                    return ExtendOutcome {
                        result: Err(ApiFailure::from_shed(&f.error)),
                        unresolved: earlier_unknown,
                    }
                }
            };
            // By status first: a 4xx is final even when its body broke off (its code
            // is then unknown), a 5xx is sent again whatever its body.
            // `unread`: the server answered 2xx (the lease moved) but its shed could not
            // be read (too large, or not a shed): not sent again, and not definite.
            let (result, again, unread) = match self
                .request_answer_resolved(
                    resolved,
                    reqwest::Method::POST,
                    &url,
                    WRITE_TIMEOUT,
                    Some(&body),
                    (MAX_DOCUMENT_BYTES, MAX_ERROR_BODY_BYTES),
                )
                .await
            {
                // A failure decided before anything was dialed (no certificate, an
                // expired one, a mint that failed) did not move the lease: not sent
                // again, and not unknown.
                Err(f) => (
                    Err(ApiFailure::from_shed(&f.error)),
                    f.sent && matches!(f.error, ShedError::Transport(_)),
                    // `request_answer` decodes nothing: its only `Decode` is a 2xx
                    // answer past the size limit.
                    matches!(f.error, ShedError::Decode(_)),
                ),
                Ok(a) if (200..300).contains(&a.status) => {
                    let result = self.answered_shed(a.status, &a.body);
                    let unread = result.is_err();
                    (result, false, unread)
                }
                Ok(a) => (
                    Err(ApiFailure::from_body(a.status, &a.body)),
                    a.status >= 500,
                    false,
                ),
            };
            if !again || attempt >= EXTEND_ATTEMPTS {
                // `again` on the last send: it, and every one before it, ended with
                // no answer or a 5xx, so whether the lease moved is not known. After
                // such a send, an answer that did not judge this request (a 401, any
                // refusal made before the server looked the id up) says nothing about
                // it either: still unknown. A first send's refusal is final.
                let unresolved = again || unread || (earlier_unknown && !judged(&result));
                return ExtendOutcome { result, unresolved };
            }
            earlier_unknown = true;
            attempt += 1;
            tokio::time::sleep(pause).await;
        }
    }

    /// A shed document the server answered, decoded and stamped with this host.
    fn answered_shed(&self, status: u16, body: &[u8]) -> Result<Shed, ApiFailure> {
        let mut shed: Shed = serde_json::from_slice(body)
            .map_err(|e| ApiFailure::local(Some(status), format!("decode error: {e}")))?;
        shed.host = self.server_name.clone();
        Ok(shed)
    }

    /// `GET /api/cloud/usage` (plan 041): the caller's cloud machines against the
    /// account service's limit (`person`, `None` for a caller who is not a person of
    /// the service) and the organization's. A server without compute answers `501`.
    pub async fn cloud_usage(&self) -> Result<CloudUsage, ApiFailure> {
        self.get_document(&["api", "cloud", "usage"], &[]).await
    }

    /// `GET /api/sheds/{name}/network` (plan 043 §3.6): one shed's network status, its
    /// mode, rule sets, missing sets, audit and gate state. With `created_at` (the shed
    /// row's own) a shed created again under the name is `404 SHED_NOT_FOUND`, as a shed
    /// that is gone. Only a server with the `network_rules` feature has the route.
    pub async fn shed_network(
        &self,
        name: &str,
        created_at: Option<&str>,
    ) -> Result<crate::network::ShedNetwork, ApiFailure> {
        let mut query = Vec::new();
        if let Some(c) = created_at.filter(|c| !c.is_empty()) {
            query.push(("created_at", c.to_string()));
        }
        self.get_document(&["api", "sheds", name, "network"], &query)
            .await
    }

    /// `GET /api/sheds/{name}/network/log?verdict=&limit=&created_at=` (plan 043 §3.6):
    /// the newest of the gate's decisions for the incarnation `created_at` names (R17),
    /// newest first, at most `limit`, only those whose verdict is in `verdicts` (a comma
    /// list; empty: every verdict). Never follows. A reused name is `404
    /// SHED_NOT_FOUND`; too many reads at once `429 NETWORK_LOG_BUSY`.
    pub async fn shed_network_log(
        &self,
        name: &str,
        created_at: Option<&str>,
        verdicts: &[&str],
        limit: Option<u32>,
    ) -> Result<crate::network::NetworkLog, ApiFailure> {
        let mut query = Vec::new();
        if !verdicts.is_empty() {
            query.push(("verdict", verdicts.join(",")));
        }
        if let Some(l) = limit {
            query.push(("limit", l.to_string()));
        }
        if let Some(c) = created_at.filter(|c| !c.is_empty()) {
            query.push(("created_at", c.to_string()));
        }
        self.get_document(&["api", "sheds", name, "network", "log"], &query)
            .await
    }

    async fn provision_stream(
        &self,
        name: &str,
        progress: &mut Vec<ProvisionProgress>,
    ) -> Result<serde_json::Value, ApiFailure> {
        let url = self
            .build_url(&["api", "sheds", name, "provision"], &[])
            .map_err(|e| ApiFailure::from_shed(&e))?;
        let connect = self.send_resolved(CREATE_IDLE_TIMEOUT, |http| {
            http.post(url.clone())
                .header(reqwest::header::ACCEPT, "text/event-stream")
        });
        let sent = match tokio::time::timeout(CREATE_IDLE_TIMEOUT, connect).await {
            Err(_) => {
                return Err(ApiFailure::from_shed(&ShedError::Transport(
                    "provision stream idle timeout".into(),
                )))
            }
            Ok(r) => r.map_err(|e| ApiFailure::from_shed(&e))?,
        };
        let status = sent.resp.status().as_u16();
        let _transport = sent.transport;
        let mut resp = sent.resp;
        if !(200..300).contains(&status) {
            let mut body = Vec::new();
            while let Ok(Some(chunk)) = resp.chunk().await {
                let room = MAX_ERROR_BODY_BYTES - body.len();
                body.extend_from_slice(&chunk[..chunk.len().min(room)]);
                if body.len() >= MAX_ERROR_BODY_BYTES {
                    break;
                }
            }
            return Err(ApiFailure::from_body(status, &body));
        }
        let mut stream = resp.bytes_stream();
        let mut parser = SseParser::new();
        let mut done: Option<Result<serde_json::Value, ApiFailure>> = None;
        let handle =
            |ev: crate::sse::SseEvent,
             progress: &mut Vec<ProvisionProgress>,
             done: &mut Option<Result<serde_json::Value, ApiFailure>>| {
                match ev.event.as_str() {
                    "progress" => {
                        #[derive(serde::Deserialize)]
                        struct P {
                            message: Option<String>,
                            warning: Option<bool>,
                        }
                        if let Ok(p) = serde_json::from_str::<P>(&ev.data) {
                            if let Some(m) = p.message.filter(|m| !m.is_empty()) {
                                if progress.len() < MAX_PROVISION_PROGRESS {
                                    progress.push(ProvisionProgress {
                                        message: m,
                                        warning: p.warning.unwrap_or(false),
                                    });
                                }
                            }
                        }
                    }
                    "complete" => {
                        *done = Some(serde_json::from_str(&ev.data).map_err(|e| {
                            ApiFailure::local(Some(status), format!("decode error: {e}"))
                        }));
                    }
                    "error" => {
                        let parts = api_error_parts(ev.data.as_bytes());
                        *done = Some(Err(ApiFailure {
                            status: None,
                            code: parts.code,
                            message: if parts.message.is_empty() {
                                "provision failed".into()
                            } else {
                                parts.message
                            },
                            reason: parts.reason,
                        }));
                    }
                    _ => {}
                }
            };
        loop {
            match tokio::time::timeout(CREATE_IDLE_TIMEOUT, stream.next()).await {
                Err(_) => {
                    return Err(ApiFailure::from_shed(&ShedError::Transport(
                        "provision stream idle timeout".into(),
                    )))
                }
                Ok(None) => break,
                Ok(Some(chunk)) => {
                    let chunk = chunk.map_err(|e| {
                        ApiFailure::from_shed(&ShedError::Transport(crate::authfail::flatten(&e)))
                    })?;
                    for ev in parser.feed(&chunk) {
                        handle(ev, progress, &mut done);
                    }
                }
            }
        }
        for ev in parser.finish() {
            handle(ev, progress, &mut done);
        }
        done.unwrap_or_else(|| {
            Err(ApiFailure::local(
                Some(status),
                "the provision stream ended before a complete event",
            ))
        })
    }
}

fn build_http_client(
    pin: Option<&str>,
    resolver: Arc<crate::tls::ClientCertResolver>,
) -> Result<reqwest::Client, ShedError> {
    let mut builder = reqwest::Client::builder()
        .user_agent(USER_AGENT)
        // No request to a server's API follows a redirect (plan 037 A25, as the CLI's
        // `servertls.RefuseRedirects`): a 3xx is the answer, surfaced as the status it is.
        // Following one would hand the request, and with a pin the client certificate,
        // to whichever host the server named.
        .redirect(reqwest::redirect::Policy::none());
    if let Some(pin) = pin {
        builder = builder.use_preconfigured_tls(crate::tls::pinned_client_config_with_client_auth(
            pin, resolver,
        )?);
    }
    builder
        .build()
        .map_err(|e| ShedError::Transport(crate::authfail::flatten(&e)))
}

/// A progress event's `{"message": ...}`, or the raw data as a fallback.
fn decode_progress(data: &str) -> Option<String> {
    #[derive(serde::Deserialize)]
    struct Progress {
        message: Option<String>,
    }
    if let Ok(p) = serde_json::from_str::<Progress>(data) {
        if let Some(m) = p.message {
            return Some(m);
        }
    }
    if data.is_empty() {
        None
    } else {
        Some(data.to_string())
    }
}

/// The `backend` a remote server's `/api/info` names (cloud sheds, plan 041).
const BACKEND_REMOTE: &str = "remote";

/// The extend refusals that are the account service's judgement of the request id
/// (it answers a repeated id with its first answer): with a 2xx, the only answers
/// that settle an extend an earlier send of which may have moved the lease.
/// shed-server's own refusals made before it looks the id up (a 401, `FORBIDDEN`,
/// `SHED_NOT_FOUND`, `INVALID_REQUEST`, …) and any unknown code do not.
const EXTEND_JUDGEMENTS: &[&str] = &[
    "EXTEND_NOT_ALLOWED",
    "LEASE_AT_CAP",
    "LEASE_ENDED",
    "PERSON_INACTIVE",
    "COMPUTE_DELETING",
];

/// Whether an extend's answer judged its request id ([`EXTEND_JUDGEMENTS`]).
fn judged(result: &Result<Shed, ApiFailure>) -> bool {
    match result {
        Ok(_) => true,
        Err(e) => EXTEND_JUDGEMENTS.contains(&e.code.as_str()),
    }
}

/// A create stream's `error` event as one line. A code and reason with fixed words
/// ([`crate::models::refusal_words`], the words an extend's refusal shows) show them,
/// never the server's message. On a `cloud` create (or with an account-service code,
/// `COMPUTE_…`) any other code shows a fixed line naming it
/// ([`crate::models::unknown_cloud_refusal_words`]): a cloud create never shows the
/// server's text. Anything else is the server's API error
/// (`{"error":{"code","message","reason"}}`, or a bare `{"code","message","reason"}`)
/// as its `message`, else its `code`, else the raw data, with a `reason` the message
/// does not already name in parentheses added as ` (reason: <reason>)`.
fn decode_error(data: &str, cloud: bool) -> String {
    let parts = api_error_parts(data.as_bytes());
    if let Some(words) = crate::models::refusal_words(&parts.code, &parts.reason) {
        return words.to_string();
    }
    if cloud || parts.code.starts_with(crate::models::COMPUTE_CODE_PREFIX) {
        return crate::models::unknown_cloud_refusal_words(&parts.code);
    }
    let mut text = if !parts.message.is_empty() {
        parts.message
    } else if !parts.code.is_empty() {
        parts.code
    } else {
        return data.to_string();
    };
    if !parts.reason.is_empty() && !text.contains(&format!("({})", parts.reason)) {
        text.push_str(&format!(" (reason: {})", parts.reason));
    }
    text
}

#[cfg(test)]
mod tests {
    use super::*;
    use httpmock::prelude::*;
    use std::sync::atomic::Ordering;

    fn client(server: &MockServer) -> Client {
        Client::new(server.base_url(), "mini2".to_string(), None, None).unwrap()
    }

    // ---- credential sources (plan 035 §3.4) ----

    const THIS_ID: &str = "0123456789abcdef0123456789abcdef";
    const OTHER_ID: &str = "fedcba9876543210fedcba9876543210";

    fn source_doc(source: &str) -> String {
        format!(
            r#"{{"user":"ada","binding":{{"delivery":[{{"kind":"machine","id":"{source}"}}],
                 "signing":[{{"kind":"machine","id":"{source}"}}],
                 "bound_at":"2026-11-16T10:00:00Z","bound_by":"ada","generation":2}},
                 "machines":[{{"id":"{source}","name":"desk","key_fingerprint":"SHA256:x",
                 "first_seen":"2026-11-16T09:00:00Z","connected":true,"namespaces":["ssh-agent"]}}]}}"#
        )
    }

    #[tokio::test]
    async fn source_status_decodes_the_document() {
        let server = MockServer::start_async().await;
        server
            .mock_async(|w, t| {
                w.method(GET).path("/api/sources");
                t.status(200).body(source_doc(OTHER_ID));
            })
            .await;
        let doc = client(&server).source_status().await.unwrap();
        assert_eq!(doc.source_machine_id(), Some(OTHER_ID));
        assert_eq!(doc.machine(OTHER_ID).unwrap().name, "desk");
    }

    /// An older server: chi's plain-text 404 for an unrouted path (labelled JSON by the
    /// server's middleware) — or any 404 whose body is not an API error — is
    /// "unsupported", never an error row.
    #[tokio::test]
    async fn source_status_plain_404_is_unsupported() {
        for body in ["404 page not found\n", r#"{"error":"not found"}"#, ""] {
            let server = MockServer::start_async().await;
            server
                .mock_async(|w, t| {
                    w.method(GET).path("/api/sources");
                    t.status(404)
                        .header("content-type", "application/json")
                        .body(body);
                })
                .await;
            let e = client(&server).source_status().await.unwrap_err();
            assert!(matches!(e, SourceError::Unsupported), "{body:?}: {e:?}");
        }
    }

    /// A refusal carries the server's code and message, cleaned; a 404 WITH an API
    /// error is that refusal, not "unsupported"; a status with no API body stays a
    /// plain status.
    #[tokio::test]
    async fn source_status_refusals_keep_the_servers_code_and_message() {
        let server = MockServer::start_async().await;
        server
            .mock_async(|w, t| {
                w.method(GET).path("/api/sources");
                t.status(403).body(
                    "{\"error\":{\"code\":\"FORBIDDEN\",\"message\":\"a script key\\u0007 may not\\u202e\"}}",
                );
            })
            .await;
        match client(&server).source_status().await.unwrap_err() {
            SourceError::Api {
                status,
                code,
                message,
            } => {
                assert_eq!(status, 403);
                assert_eq!(code, "FORBIDDEN");
                assert_eq!(message, "a script key may not");
            }
            e => panic!("want Api, got {e:?}"),
        }
        let server = MockServer::start_async().await;
        server
            .mock_async(|w, t| {
                w.method(GET).path("/api/sources");
                t.status(500).body("boom");
            })
            .await;
        let e = client(&server).source_status().await.unwrap_err();
        assert!(
            matches!(e, SourceError::Shed(ShedError::BadStatus(500))),
            "{e:?}"
        );
    }

    #[tokio::test]
    async fn source_use_sends_the_machine_id_and_decodes_the_move() {
        let server = MockServer::start_async().await;
        let moved = server
            .mock_async(|w, t| {
                w.method(POST)
                    .path("/api/sources/use")
                    .json_body(serde_json::json!({ "machine_id": THIS_ID }));
                t.status(200).body(source_doc(THIS_ID));
            })
            .await;
        let doc = client(&server).source_use(THIS_ID).await.unwrap();
        moved.assert_async().await;
        assert_eq!(doc.source_machine_id(), Some(THIS_ID));
    }

    #[tokio::test]
    async fn source_use_machine_not_found_is_the_servers_refusal() {
        let server = MockServer::start_async().await;
        server
            .mock_async(|w, t| {
                w.method(POST).path("/api/sources/use");
                t.status(404).body(
                    r#"{"error":{"code":"SOURCE_MACHINE_NOT_FOUND","message":"no such machine for this user"}}"#,
                );
            })
            .await;
        match client(&server).source_use(THIS_ID).await.unwrap_err() {
            SourceError::Api { status, code, .. } => {
                assert_eq!(status, 404);
                assert_eq!(code, SOURCE_MACHINE_NOT_FOUND);
            }
            e => panic!("want Api, got {e:?}"),
        }
    }

    #[tokio::test]
    async fn source_unbind_sends_an_empty_object_and_decodes_the_answer() {
        let server = MockServer::start_async().await;
        let cleared = server
            .mock_async(|w, t| {
                w.method(POST)
                    .path("/api/sources/unbind")
                    .json_body(serde_json::json!({}));
                t.status(200).body(format!(
                    r#"{{"user":"ada","unbound":true,"previous":{{"id":"{THIS_ID}","name":"desk"}},"forgotten_machines":2}}"#
                ));
            })
            .await;
        let got = client(&server).source_unbind().await.unwrap();
        cleared.assert_async().await;
        assert!(got.unbound);
        assert_eq!(got.previous.as_ref().map(|m| m.id.as_str()), Some(THIS_ID));
        assert_eq!(got.forgotten_machines, 2);
    }

    #[tokio::test]
    async fn source_unbind_with_nothing_to_clear_and_on_an_older_server() {
        let server = MockServer::start_async().await;
        let none = server
            .mock_async(|w, t| {
                w.method(POST).path("/api/sources/unbind");
                t.status(200).body(
                    r#"{"user":"ada","unbound":false,"previous":null,"forgotten_machines":0}"#,
                );
            })
            .await;
        let got = client(&server).source_unbind().await.unwrap();
        assert!(!got.unbound);
        assert!(got.previous.is_none());
        none.delete_async().await;
        server
            .mock_async(|w, t| {
                w.method(POST).path("/api/sources/unbind");
                t.status(404).body("404 page not found");
            })
            .await;
        assert!(matches!(
            client(&server).source_unbind().await.unwrap_err(),
            SourceError::Unsupported
        ));
    }

    #[tokio::test]
    async fn source_unbind_if_sends_the_machine_id_and_maps_source_moved() {
        let server = MockServer::start_async().await;
        let cleared = server
            .mock_async(|w, t| {
                w.method(POST)
                    .path("/api/sources/unbind")
                    .json_body(serde_json::json!({ "machine_id": THIS_ID }));
                t.status(200).body(format!(
                    r#"{{"user":"ada","unbound":true,"previous":{{"id":"{THIS_ID}","name":"desk"}},"forgotten_machines":1}}"#
                ));
            })
            .await;
        let got = client(&server).source_unbind_if(THIS_ID).await.unwrap();
        cleared.assert_async().await;
        assert!(got.unbound);
        cleared.delete_async().await;
        let moved = server
            .mock_async(|w, t| {
                w.method(POST).path("/api/sources/unbind");
                t.status(409).body(
                    r#"{"error":{"code":"SOURCE_MOVED","message":"the credential source is another machine"}}"#,
                );
            })
            .await;
        match client(&server).source_unbind_if(THIS_ID).await.unwrap_err() {
            SourceError::Api { status, code, .. } => {
                assert_eq!(status, 409);
                assert_eq!(code, SOURCE_MOVED);
            }
            e => panic!("want Api, got {e:?}"),
        }
        // A malformed id is refused before any request.
        assert!(matches!(
            client(&server)
                .source_unbind_if("not-an-id")
                .await
                .unwrap_err(),
            SourceError::Shed(ShedError::Config(_))
        ));
        moved.assert_calls_async(1).await;
    }

    /// A malformed id is refused before anything is sent.
    #[tokio::test]
    async fn source_use_refuses_a_malformed_id_without_a_request() {
        let server = MockServer::start_async().await;
        let any = server
            .mock_async(|w, t| {
                w.path_includes("/api/");
                t.status(200);
            })
            .await;
        for bad in ["", "XYZ", &THIS_ID.to_uppercase(), &format!("{THIS_ID}0")] {
            let e = client(&server).source_use(bad).await.unwrap_err();
            assert!(
                matches!(e, SourceError::Shed(ShedError::Config(_))),
                "{bad:?}: {e:?}"
            );
        }
        any.assert_calls_async(0).await;
    }

    /// A scripted HTTP/1.1 server on a raw socket, for the answers httpmock cannot give
    /// (a body that never ends, a sequence of different answers to one route). Each
    /// accepted connection reads one request head and is answered by the next script
    /// entry: `Some(bytes)` written whole then closed, `None` a 200 whose chunked body
    /// streams until the client goes away. Returns the base URL and the request count.
    async fn scripted_server(
        script: Vec<Option<Vec<u8>>>,
    ) -> (String, Arc<std::sync::atomic::AtomicUsize>) {
        use tokio::io::AsyncWriteExt;
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let base = format!("http://{}", listener.local_addr().unwrap());
        let count = Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let seen = count.clone();
        tokio::spawn(async move {
            let mut script = script.into_iter();
            while let Ok((mut sock, _)) = listener.accept().await {
                seen.fetch_add(1, Ordering::SeqCst);
                read_head(&mut sock).await;
                match script.next() {
                    Some(Some(answer)) => {
                        let _ = sock.write_all(&answer).await;
                        let _ = sock.shutdown().await;
                    }
                    Some(None) => {
                        let _ = sock
                            .write_all(
                                b"HTTP/1.1 200 OK\r\ncontent-type: application/json\r\n\
                                  transfer-encoding: chunked\r\nconnection: close\r\n\r\n",
                            )
                            .await;
                        let chunk = format!("4000\r\n{}\r\n", " ".repeat(0x4000));
                        while sock.write_all(chunk.as_bytes()).await.is_ok() {}
                    }
                    None => return,
                }
            }
        });
        (base, count)
    }

    /// Read a request's head, byte by byte, up to its blank line (or the socket's end).
    async fn read_head(sock: &mut tokio::net::TcpStream) -> Vec<u8> {
        use tokio::io::AsyncReadExt;
        let mut head = Vec::new();
        let mut byte = [0u8; 1];
        while !head.ends_with(b"\r\n\r\n") {
            if sock.read(&mut byte).await.unwrap_or(0) == 0 {
                break;
            }
            head.push(byte[0]);
        }
        head
    }

    fn answer(status: &str, headers: &str, body: &str) -> Option<Vec<u8>> {
        Some(
            format!(
                "HTTP/1.1 {status}\r\ncontent-type: application/json\r\n{headers}\
                 content-length: {}\r\nconnection: close\r\n\r\n{body}",
                body.len()
            )
            .into_bytes(),
        )
    }

    fn client_at(base: String) -> Client {
        Client::new(base, "mini2".to_string(), None, None).unwrap()
    }

    const BUSY_BODY: &str = r#"{"error":{"code":"SOURCE_BUSY","message":"being saved"}}"#;

    /// A source refusal whose body breaks off is a transport failure, as it always was:
    /// never `Unsupported` (a cut-off 404 is not a plain 404 from an older server) and
    /// never a refusal read from half a body.
    #[tokio::test]
    async fn a_cut_off_source_refusal_is_a_transport_failure() {
        for status in ["404 Not Found", "409 Conflict", "503 Service Unavailable"] {
            let cut = format!(
                "HTTP/1.1 {status}\r\ncontent-type: application/json\r\n\
                 content-length: 1000\r\nconnection: close\r\n\r\n{{\"error\":{{\"code\""
            );
            let (base, _) = scripted_server(vec![Some(cut.into_bytes())]).await;
            match client_at(base).source_status().await.unwrap_err() {
                SourceError::Shed(ShedError::Transport(_)) => {}
                e => panic!("{status}: want a transport failure, got {e:?}"),
            }
        }
    }

    /// A 200 that never ends is refused once it passes the cap, while reading — not
    /// buffered whole, and not left to the request timeout.
    #[tokio::test]
    async fn source_status_refuses_an_endless_document_while_reading() {
        let (base, _) = scripted_server(vec![None]).await;
        let e = tokio::time::timeout(Duration::from_secs(5), client_at(base).source_status())
            .await
            .expect("the read must stop at the cap, not run to the request timeout")
            .unwrap_err();
        match e {
            SourceError::Shed(ShedError::Decode(m)) => {
                assert!(m.contains("larger than"), "{m}")
            }
            e => panic!("want a too-large decode error, got {e:?}"),
        }
    }

    /// A 200 whose Content-Length is past the cap is refused before its body is read.
    #[tokio::test]
    async fn source_status_refuses_a_document_past_the_cap() {
        let server = MockServer::start_async().await;
        let big = format!(r#"{{"user":"{}"}}"#, "x".repeat(SOURCE_DOCUMENT_MAX));
        server
            .mock_async(|w, t| {
                w.method(GET).path("/api/sources");
                t.status(200).body(big);
            })
            .await;
        match client(&server).source_status().await.unwrap_err() {
            SourceError::Shed(ShedError::Decode(m)) => assert!(m.contains("larger than"), "{m}"),
            e => panic!("want a too-large decode error, got {e:?}"),
        }
    }

    /// A 200 that is one huge JSON string fails to decode, and the failure's text —
    /// which serde makes by quoting the input — stays short.
    #[tokio::test]
    async fn a_decode_failure_quotes_a_bounded_amount() {
        let server = MockServer::start_async().await;
        let huge = format!("\"{}\"", "y".repeat(100_000));
        server
            .mock_async(|w, t| {
                w.method(GET).path("/api/sources");
                t.status(200).body(huge);
            })
            .await;
        let e = client(&server).source_status().await.unwrap_err();
        let text = e.to_string();
        assert!(
            matches!(e, SourceError::Shed(ShedError::Decode(_))),
            "{e:?}"
        );
        assert!(text.len() < 300, "{} bytes: {text:.120}", text.len());
    }

    /// An error body that never ends is read to its cap and no further.
    #[tokio::test]
    async fn an_endless_error_body_is_read_to_its_cap() {
        let mut head = b"HTTP/1.1 500 Internal Server Error\r\ntransfer-encoding: chunked\r\n\
                         connection: close\r\n\r\n"
            .to_vec();
        // One chunk far past the cap, then a well-formed end: the client keeps none
        // of it past the cap and still answers the plain status.
        let chunk = "z".repeat(64 * 1024);
        head.extend_from_slice(format!("{:x}\r\n{chunk}\r\n0\r\n\r\n", chunk.len()).as_bytes());
        let (base, _) = scripted_server(vec![Some(head)]).await;
        let e = tokio::time::timeout(Duration::from_secs(5), client_at(base).source_status())
            .await
            .unwrap()
            .unwrap_err();
        assert!(
            matches!(e, SourceError::Shed(ShedError::BadStatus(500))),
            "{e:?}"
        );
    }

    /// `503 SOURCE_BUSY` is asked again after its Retry-After, and a later answer wins.
    #[tokio::test]
    async fn a_busy_read_is_retried_and_recovers() {
        let (base, count) = scripted_server(vec![
            answer("503 Service Unavailable", "retry-after: 0\r\n", BUSY_BODY),
            answer("200 OK", "", &source_doc(OTHER_ID)),
        ])
        .await;
        let doc = client_at(base).source_status().await.unwrap();
        assert_eq!(doc.source_machine_id(), Some(OTHER_ID));
        assert_eq!(count.load(Ordering::SeqCst), 2);
    }

    /// Still busy after every ask: [`SourceError::Busy`], after exactly
    /// [`SOURCE_BUSY_ATTEMPTS`] asks — never "no source", never an endless loop.
    #[tokio::test]
    async fn a_read_still_busy_is_reported_busy_after_bounded_asks() {
        let busy = answer("503 Service Unavailable", "retry-after: 0\r\n", BUSY_BODY);
        let (base, count) = scripted_server(vec![busy; SOURCE_BUSY_ATTEMPTS + 2]).await;
        match client_at(base).source_status().await.unwrap_err() {
            SourceError::Busy {
                retry_after,
                message,
            } => {
                assert_eq!(retry_after, Some(Duration::ZERO));
                assert_eq!(message, "being saved");
            }
            e => panic!("want Busy, got {e:?}"),
        }
        assert_eq!(count.load(Ordering::SeqCst), SOURCE_BUSY_ATTEMPTS);
    }

    /// The wait honours Retry-After's whole seconds.
    #[tokio::test]
    async fn a_busy_read_waits_its_retry_after() {
        let (base, _) = scripted_server(vec![
            answer("503 Service Unavailable", "retry-after: 1\r\n", BUSY_BODY),
            answer("200 OK", "", &source_doc(OTHER_ID)),
        ])
        .await;
        let started = std::time::Instant::now();
        client_at(base).source_status().await.unwrap();
        assert!(
            started.elapsed() >= Duration::from_millis(950),
            "{:?}",
            started.elapsed()
        );
    }

    /// A 503 with another code is today's ordinary refusal: asked once, not busy.
    #[tokio::test]
    async fn a_503_without_source_busy_is_not_retried() {
        let (base, count) = scripted_server(vec![
            answer(
                "503 Service Unavailable",
                "retry-after: 0\r\n",
                r#"{"error":{"code":"PLUGINS_DISABLED","message":"no bus"}}"#,
            ),
            answer("200 OK", "", &source_doc(OTHER_ID)),
        ])
        .await;
        match client_at(base).source_status().await.unwrap_err() {
            SourceError::Api { status, code, .. } => {
                assert_eq!((status, code.as_str()), (503, "PLUGINS_DISABLED"));
            }
            e => panic!("want Api, got {e:?}"),
        }
        assert_eq!(count.load(Ordering::SeqCst), 1);
    }

    /// Retry-After is whole seconds, capped; anything else is not a delay.
    #[test]
    fn retry_after_is_whole_seconds_and_capped() {
        use reqwest::header::HeaderValue;
        let ra = |v: &str| source_retry_after(Some(&HeaderValue::from_str(v).unwrap()));
        assert_eq!(ra("1"), Some(Duration::from_secs(1)));
        assert_eq!(ra(" 0 "), Some(Duration::ZERO));
        assert_eq!(ra("3600"), Some(SOURCE_BUSY_DELAY_CAP));
        assert_eq!(ra("Wed, 21 Oct 2015 07:28:00 GMT"), None);
        assert_eq!(ra("-1"), None);
        assert_eq!(source_retry_after(None), None);
        assert_eq!(source_busy_delay(None), SOURCE_BUSY_DELAY_DEFAULT);
        assert_eq!(
            source_busy_delay(Some(Duration::from_secs(60))),
            SOURCE_BUSY_DELAY_CAP
        );
    }

    #[tokio::test]
    async fn info_decodes() {
        let server = MockServer::start_async().await;
        server
            .mock_async(|w, t| {
                w.method(GET).path("/api/info");
                t.status(200)
                    .body(include_str!("../../fixtures/server_info.json"));
            })
            .await;
        let info = client(&server).info().await.unwrap();
        assert_eq!(info.name, "mini2");
        assert_eq!(info.backend.as_deref(), Some("firecracker"));
    }

    #[tokio::test]
    async fn list_sheds_stamps_host() {
        let server = MockServer::start_async().await;
        let body = format!(
            r#"{{"sheds":[{}]}}"#,
            include_str!("../../fixtures/shed_real.json")
        );
        server
            .mock_async(|w, t| {
                w.method(GET).path("/api/sheds");
                t.status(200).body(body);
            })
            .await;
        let sheds = client(&server).list_sheds().await.unwrap();
        assert_eq!(sheds.len(), 1);
        assert_eq!(sheds[0].name, "hello-world");
        assert_eq!(sheds[0].host, "mini2"); // stamped by the client
    }

    #[tokio::test]
    async fn list_sheds_carry_each_delivery_record() {
        let server = MockServer::start_async().await;
        server
            .mock_async(|w, t| {
                w.method(GET).path("/api/sheds");
                t.status(200).body(
                    r#"{"sheds":[
                        {"name":"a","status":"running","delivery":{"state":"partial","owed":["install"]}},
                        {"name":"b","status":"stopped"},
                        {"name":"c","status":"running","delivery":"delivered"},
                        {"name":"d","status":"running","delivery":{"state":"delivered"}}]}"#,
                );
            })
            .await;
        let got = client(&server).list_sheds_with_delivery().await.unwrap();
        let names: Vec<_> = got.iter().map(|(s, _)| s.name.as_str()).collect();
        assert_eq!(names, ["a", "b", "c", "d"]);
        assert!(got.iter().all(|(s, _)| s.host == "mini2"));
        assert_eq!(got[0].1.as_ref().unwrap()["owed"][0], "install");
        assert_eq!(got[1].1, None, "an older server sends no record");
        assert_eq!(got[2].1, None, "a record that is not an object is none");
        assert_eq!(got[3].1.as_ref().unwrap()["state"], "delivered");
    }

    #[tokio::test]
    async fn list_sheds_null_is_empty() {
        let server = MockServer::start_async().await;
        server
            .mock_async(|w, t| {
                w.method(GET).path("/api/sheds");
                t.status(200).body(r#"{"sheds":null}"#);
            })
            .await;
        assert!(client(&server).list_sheds().await.unwrap().is_empty());
    }

    #[tokio::test]
    async fn system_df_decodes() {
        let server = MockServer::start_async().await;
        server
            .mock_async(|w, t| {
                w.method(GET).path("/api/system/df");
                t.status(200)
                    .body(include_str!("../../fixtures/system_df.json"));
            })
            .await;
        let df = client(&server).system_df().await.unwrap();
        assert_eq!(df.images.len(), 1);
        assert_eq!(df.totals.all.logical_bytes, 1073743872);
    }

    #[tokio::test]
    async fn images_decode() {
        let server = MockServer::start_async().await;
        server
            .mock_async(|w, t| {
                w.method(GET).path("/api/images");
                t.status(200).body(format!(
                    r#"{{"images":[{}]}}"#,
                    include_str!("../../fixtures/image_enriched.json")
                ));
            })
            .await;
        let imgs = client(&server).list_images().await.unwrap();
        assert_eq!(imgs.len(), 1);
        assert_eq!(imgs[0].alias.as_deref(), Some("base"));
    }

    #[tokio::test]
    async fn bad_status_maps() {
        let server = MockServer::start_async().await;
        server
            .mock_async(|w, t| {
                w.method(GET).path("/api/info");
                t.status(404);
            })
            .await;
        let err = client(&server).info().await.unwrap_err();
        assert!(matches!(err, ShedError::BadStatus(404)));
    }

    #[tokio::test]
    async fn malformed_maps_to_decode() {
        let server = MockServer::start_async().await;
        server
            .mock_async(|w, t| {
                w.method(GET).path("/api/info");
                t.status(200).body("not json");
            })
            .await;
        let err = client(&server).info().await.unwrap_err();
        assert!(matches!(err, ShedError::Decode(_)));
    }

    #[tokio::test]
    async fn lifecycle_start_posts() {
        let server = MockServer::start_async().await;
        let m = server
            .mock_async(|w, t| {
                w.method(POST).path("/api/sheds/hello/start");
                t.status(200);
            })
            .await;
        client(&server).start("hello").await.unwrap();
        m.assert_async().await;
    }

    #[tokio::test]
    async fn lifecycle_delete_ok_and_stop_bad_status() {
        let server = MockServer::start_async().await;
        server
            .mock_async(|w, t| {
                w.method(DELETE).path("/api/sheds/gone");
                t.status(200);
            })
            .await;
        client(&server).delete("gone").await.unwrap();
        server
            .mock_async(|w, t| {
                w.method(POST).path("/api/sheds/x/stop");
                t.status(500);
            })
            .await;
        assert!(matches!(
            client(&server).stop("x").await,
            Err(ShedError::BadStatus(500))
        ));
    }

    /// A minter that fails every mint.
    struct FailMinter;
    #[async_trait::async_trait]
    impl TokenMinter for FailMinter {
        async fn mint_credential(
            &self,
            _server: &str,
            _req: &crate::token::CredentialRequest,
        ) -> Result<crate::token::MintedCertificate, ShedError> {
            Err(ShedError::Transport("mint down".into()))
        }
    }

    /// A pin the TLS layer accepts, for a client that is never dialled.
    fn unused_pin() -> Option<String> {
        Some(format!("sha256:{}", "a".repeat(64)))
    }

    /// An `auth.mode: open` client (no provider) resolves nothing and presents
    /// nothing, and its requests go out.
    #[tokio::test]
    async fn an_open_client_presents_nothing_and_never_mints() {
        let server = MockServer::start_async().await;
        server
            .mock_async(|w, t| {
                w.method(GET).path("/api/info");
                t.status(200)
                    .body(include_str!("../../fixtures/server_info.json"));
            })
            .await;
        let c = client(&server);
        let Ok(resolved) = c.credential().await else {
            panic!("an open client resolves")
        };
        assert!(resolved.cred.is_none());
        assert_eq!(c.info().await.unwrap().name, "mini2");
    }

    /// Plan 047 U1: a provider-backed (mtls) client needs a pinned https URL —
    /// without a pin the certificate could never be presented, so construction is
    /// refused rather than a request sent with nothing.
    #[test]
    fn a_provider_backed_client_needs_a_pin() {
        for url in ["http://x", "https://x"] {
            let err = Client::new(url.into(), "s".into(), None, Some(Arc::new(FailMinter)))
                .err()
                .expect("refused");
            let ShedError::Config(m) = err else {
                panic!("a config error")
            };
            assert!(m.contains("needs a pinned https URL"), "{m}");
            let provider = Arc::new(ControlTokenProvider::new("s".into(), Arc::new(FailMinter)));
            assert!(matches!(
                Client::with_provider(url.into(), "s".into(), None, provider),
                Err(ShedError::Config(_))
            ));
        }
        // With a pin on https it builds.
        assert!(Client::new(
            "https://x".into(),
            "s".into(),
            unused_pin(),
            Some(Arc::new(FailMinter))
        )
        .is_ok());
    }

    /// Plan 047 U1: a failed mint with nothing held is the request's error, before
    /// any dial — no request goes out without a certificate. (The live-wire half,
    /// with the accept count of a real TLS listener, is
    /// `mtls_tests::a_failed_first_mint_sends_nothing`.)
    #[tokio::test]
    async fn a_failed_mint_with_nothing_held_is_the_error() {
        let c = Client::new(
            "https://127.0.0.1:1".into(),
            "s".into(),
            unused_pin(),
            Some(Arc::new(FailMinter)),
        )
        .unwrap();
        let err = c.credential().await.err().expect("no resolution").error;
        assert!(err.to_string().contains("mint down"), "{err}");
        let err = c.info().await.unwrap_err();
        assert!(err.to_string().contains("mint down"), "{err}");
    }

    #[tokio::test]
    async fn invalidate_current_is_bounded_when_the_provider_mutex_is_wedged() {
        // C6 adversarial review #5b: the invalidate contends on the provider
        // mutex, which is held ACROSS a mint by design — a wedged concurrent
        // mint must not pin the auth-failure path forever. Wedge the mutex with
        // a never-resolving mint, then assert invalidate_current returns false
        // within its bound instead of hanging.
        struct WedgeMinter {
            entered: std::sync::atomic::AtomicBool,
        }
        #[async_trait::async_trait]
        impl TokenMinter for WedgeMinter {
            async fn mint_credential(
                &self,
                _server: &str,
                _req: &crate::token::CredentialRequest,
            ) -> Result<crate::token::MintedCertificate, ShedError> {
                self.entered.store(true, Ordering::SeqCst);
                std::future::pending().await
            }
        }
        let minter = Arc::new(WedgeMinter {
            entered: std::sync::atomic::AtomicBool::new(false),
        });
        let provider = Arc::new(ControlTokenProvider::new("mini2".into(), minter.clone()));
        let c = Client::with_provider(
            "https://127.0.0.1:9".into(),
            "mini2".into(),
            unused_pin(),
            provider.clone(),
        )
        .unwrap();
        // Wedge: this task acquires the provider lock and pends inside the
        // mint forever (dropped with the test runtime).
        let wedger = provider.clone();
        tokio::spawn(async move {
            let _ = wedger.credential().await;
        });
        // Real-time poll (repo test convention) until the mint holds the lock.
        let deadline = std::time::Instant::now() + Duration::from_secs(5);
        while !minter.entered.load(Ordering::SeqCst) {
            assert!(std::time::Instant::now() < deadline, "wedge never started");
            tokio::time::sleep(Duration::from_millis(5)).await;
        }
        let invalidated = tokio::time::timeout(
            Duration::from_secs(5),
            c.invalidate_current(Duration::from_millis(100), None),
        )
        .await
        .expect("invalidate_current must return within its bound, not hang");
        assert!(
            !invalidated,
            "a wedged provider must report a timed-out invalidate"
        );
    }

    #[test]
    fn with_provider_pin_on_non_https_is_config_error() {
        let provider = Arc::new(ControlTokenProvider::new("s".into(), Arc::new(FailMinter)));
        let result = Client::with_provider(
            "http://x".into(),
            "s".into(),
            Some("sha256:aa".into()),
            provider,
        );
        assert!(matches!(result, Err(ShedError::Config(_))));
    }

    // ---- plan 006 D5/D6 — mint-error plumbing ----

    #[test]
    fn refused_because_leads_with_the_mint_error() {
        // Banners truncate from the END; refusal-first ordering was exactly how
        // the actionable clause got cut off (shed#300).
        let outcome: Result<reqwest::Response, ShedError> = Err(ShedError::Transport(
            "received fatal alert: CertificateRequired".into(),
        ));
        let e = refused_because(
            &outcome,
            ShedError::Config("the broker cannot mint a certificate".into()),
        );
        let ShedError::Config(m) = e else {
            panic!("variant must be preserved");
        };
        assert!(m.starts_with("the broker cannot mint a certificate"), "{m}");
        assert!(
            m.contains("(request refused: transport error: received fatal alert"),
            "{m}"
        );
    }

    #[test]
    fn pin_on_non_https_is_config_error() {
        let result = Client::new(
            "http://x".into(),
            "s".into(),
            Some("sha256:aa".into()),
            None,
        );
        assert!(matches!(result, Err(ShedError::Config(_))));
    }

    #[tokio::test]
    async fn redirect_to_non_https_is_not_followed() {
        // No redirect is followed, a plaintext downgrade least of all: the
        // client stops, surfacing the 3xx rather than dialing the target.
        // Exercised on Linux since the GTK e2e's plain-HTTP mock never trips
        // the pin/redirect paths. (An https target: `mtls_tests::
        // a_redirect_is_the_answer_and_is_never_followed`.)
        let server = MockServer::start_async().await;
        server
            .mock_async(|w, t| {
                w.method(GET).path("/api/info");
                t.status(302)
                    .header("location", "http://example.invalid/api/info");
            })
            .await;
        // BadStatus(302), not a transport error from dialing example.invalid.
        match client(&server).info().await {
            Err(ShedError::BadStatus(302)) => {}
            other => panic!("expected the redirect to be stopped (BadStatus 302), got {other:?}"),
        }
    }

    #[derive(Default, Clone)]
    struct RecordState {
        messages: Vec<String>,
        shed: Option<Shed>,
        error: Option<String>,
    }
    #[derive(Default)]
    struct RecordingSink {
        state: std::sync::Mutex<RecordState>,
    }
    impl RecordingSink {
        fn snapshot(&self) -> RecordState {
            self.state.lock().unwrap().clone()
        }
    }
    impl CreateSink for RecordingSink {
        fn on_progress(&self, message: String) {
            self.state.lock().unwrap().messages.push(message);
        }
        fn on_complete(&self, shed: Shed) {
            self.state.lock().unwrap().shed = Some(shed);
        }
        fn on_error(&self, message: String) {
            self.state.lock().unwrap().error = Some(message);
        }
    }

    #[tokio::test]
    async fn create_streams_progress_then_complete() {
        let server = MockServer::start_async().await;
        let sse = "event: progress\ndata: {\"message\":\"building\"}\n\n\
                   event: complete\ndata: {\"name\":\"folio\",\"status\":\"running\"}\n\n";
        server
            .mock_async(|w, t| {
                w.method(POST).path("/api/sheds");
                t.status(200)
                    .header("content-type", "text/event-stream")
                    .body(sse);
            })
            .await;
        let sink = Arc::new(RecordingSink::default());
        let req = CreateShedRequest {
            name: "folio".into(),
            repo: Some("charliek/folio".into()),
            ..Default::default()
        };
        client(&server).create_shed(&req, sink.as_ref()).await;
        let s = sink.snapshot();
        assert_eq!(s.messages, vec!["building"]);
        let shed = s.shed.expect("a complete shed");
        assert_eq!(shed.name, "folio");
        assert_eq!(shed.host, "mini2"); // stamped on the SSE-complete path
        assert!(s.error.is_none());
    }

    // ---- the delivery-era routes (plan 039) ----

    #[tokio::test]
    async fn provision_streams_progress_and_ends_with_the_document() {
        let server = MockServer::start_async().await;
        let sse = "event: progress\ndata: {\"phase\":\"stage1\",\"message\":\"delivering\"}\n\n\
                   event: progress\ndata: {\"message\":\"no source connected\",\"warning\":true}\n\n\
                   event: complete\ndata: {\"name\":\"folio\",\"delivery\":{\"state\":\"delivered\"}}\n\n";
        server
            .mock_async(|w, t| {
                w.method(POST)
                    .path("/api/sheds/folio/provision")
                    .header("accept", "text/event-stream");
                t.status(200)
                    .header("content-type", "text/event-stream")
                    .body(sse);
            })
            .await;
        let out = client(&server).provision_shed("folio").await;
        assert_eq!(
            out.progress,
            vec![
                ProvisionProgress {
                    message: "delivering".into(),
                    warning: false
                },
                ProvisionProgress {
                    message: "no source connected".into(),
                    warning: true
                },
            ]
        );
        assert_eq!(out.result.unwrap()["delivery"]["state"], "delivered");
    }

    #[tokio::test]
    async fn provision_refusals_and_error_events_carry_the_api_error() {
        let server = MockServer::start_async().await;
        server
            .mock_async(|w, t| {
                w.method(POST).path("/api/sheds/busy/provision");
                t.status(409).body(
                    r#"{"error":{"code":"PROVISION_IN_PROGRESS","message":"a provision is running"}}"#,
                );
            })
            .await;
        server
            .mock_async(|w, t| {
                w.method(POST).path("/api/sheds/bad/provision");
                t.status(200)
                    .header("content-type", "text/event-stream")
                    .body("event: error\ndata: {\"error\":{\"code\":\"BACKEND_ERROR\",\"message\":\"clone failed\"}}\n\n");
            })
            .await;
        let c = client(&server);
        let e = c.provision_shed("busy").await.result.unwrap_err();
        assert_eq!(
            (e.status, e.code.as_str(), e.message.as_str()),
            (Some(409), "PROVISION_IN_PROGRESS", "a provision is running")
        );
        let e = c.provision_shed("bad").await.result.unwrap_err();
        assert_eq!(
            (e.code.as_str(), e.message.as_str()),
            ("BACKEND_ERROR", "clone failed")
        );
    }

    #[tokio::test]
    async fn the_shed_document_and_an_activity_page_are_read_whole() {
        let server = MockServer::start_async().await;
        server
            .mock_async(|w, t| {
                w.method(GET).path("/api/sheds/folio");
                t.status(200)
                    .body(r#"{"name":"folio","delivery":{"state":"none"}}"#);
            })
            .await;
        server
            .mock_async(|w, t| {
                w.method(GET)
                    .path("/api/activity")
                    .query_param("since", "c1")
                    .query_param("limit", "5");
                t.status(200).body(r#"{"events":[],"next":""}"#);
            })
            .await;
        server
            .mock_async(|w, t| {
                w.method(GET).path("/api/sheds/gone");
                t.status(404)
                    .body(r#"{"error":{"code":"SHED_NOT_FOUND","message":"no such shed"}}"#);
            })
            .await;
        let c = client(&server);
        assert_eq!(
            c.shed_document("folio").await.unwrap()["delivery"]["state"],
            "none"
        );
        assert_eq!(
            c.activity(Some("c1"), None, Some(5)).await.unwrap()["next"],
            ""
        );
        let e = c.shed_document("gone").await.unwrap_err();
        assert_eq!((e.status, e.code.as_str()), (Some(404), "SHED_NOT_FOUND"));
    }

    // ---- the network routes (plan 043 B6) ----

    #[tokio::test]
    async fn feature_discovery_reads_info_bounded() {
        let server = MockServer::start_async().await;
        server
            .mock_async(|w, t| {
                w.method(GET).path("/api/info");
                t.status(200).body(format!(
                    r#"{{"name":"big","version":"0.13.0","features":["network_rules"],"pad":"{}"}}"#,
                    "x".repeat(MAX_INFO_BYTES)
                ));
            })
            .await;
        let e = client(&server).info_bounded().await.unwrap_err();
        assert!(e.message.contains("larger than"), "{}", e.message);
        let small = MockServer::start_async().await;
        small
            .mock_async(|w, t| {
                w.method(GET).path("/api/info");
                t.status(200)
                    .body(r#"{"name":"s","version":"0.13.0","features":["network_rules"]}"#);
            })
            .await;
        let info = client(&small).info_bounded().await.unwrap();
        assert_eq!(info.features, ["network_rules"]);
    }

    #[tokio::test]
    async fn a_sheds_network_status_is_read_for_its_incarnation() {
        let server = MockServer::start_async().await;
        server
            .mock_async(|w, t| {
                w.method(GET)
                    .path("/api/sheds/box/network")
                    .query_param("created_at", "2026-11-14T09:00:00Z");
                t.status(200)
                    .body(include_str!("../../fixtures/network/shed-gated.json"));
            })
            .await;
        server
            .mock_async(|w, t| {
                w.method(GET)
                    .path("/api/sheds/box/network")
                    .query_param("created_at", "2026-11-14T08:00:00Z");
                t.status(404).body(include_str!(
                    "../../fixtures/network/log-other-incarnation.json"
                ));
            })
            .await;
        let c = client(&server);
        let s = c
            .shed_network("box", Some("2026-11-14T09:00:00Z"))
            .await
            .unwrap();
        assert_eq!(s.mode, crate::network::MODE_GATED);
        assert_eq!(s.rule_sets.len(), 2);
        let e = c
            .shed_network("box", Some("2026-11-14T08:00:00Z"))
            .await
            .unwrap_err();
        assert_eq!((e.status, e.code.as_str()), (Some(404), "SHED_NOT_FOUND"));
    }

    #[tokio::test]
    async fn the_network_log_asks_for_refusals_of_one_incarnation() {
        let server = MockServer::start_async().await;
        let read = server
            .mock_async(|w, t| {
                w.method(GET)
                    .path("/api/sheds/box/network/log")
                    .query_param("verdict", "deny,would_deny")
                    .query_param("limit", "50")
                    .query_param("created_at", "2026-11-14T09:00:00Z");
                t.status(200)
                    .body(include_str!("../../fixtures/network/log-refusals.json"));
            })
            .await;
        server
            .mock_async(|w, t| {
                w.method(GET)
                    .path("/api/sheds/box/network/log")
                    .query_param("created_at", "2026-11-14T08:00:00Z");
                t.status(404).body(include_str!(
                    "../../fixtures/network/log-other-incarnation.json"
                ));
            })
            .await;
        server
            .mock_async(|w, t| {
                w.method(GET).path("/api/sheds/busy/network/log");
                t.status(429).header("Retry-After", "1").body(
                    r#"{"error":{"code":"NETWORK_LOG_BUSY","message":"too many reads of network logs at once; try again shortly"}}"#,
                );
            })
            .await;
        let c = client(&server);
        let l = c
            .shed_network_log(
                "box",
                Some("2026-11-14T09:00:00Z"),
                &["deny", "would_deny"],
                Some(50),
            )
            .await
            .unwrap();
        read.assert_async().await;
        assert_eq!(l.lines.len(), 8);
        let e = c
            .shed_network_log("box", Some("2026-11-14T08:00:00Z"), &["deny"], Some(50))
            .await
            .unwrap_err();
        assert_eq!((e.status, e.code.as_str()), (Some(404), "SHED_NOT_FOUND"));
        let e = c
            .shed_network_log("busy", None, &["deny"], Some(50))
            .await
            .unwrap_err();
        assert_eq!(
            (e.status, e.code.as_str()),
            (Some(429), crate::network::NETWORK_LOG_BUSY)
        );
    }

    #[tokio::test]
    async fn create_error_event_reports_error() {
        let server = MockServer::start_async().await;
        // A local server (not remote): its message is shown.
        server
            .mock_async(|w, t| {
                w.method(GET).path("/api/info");
                t.status(200)
                    .body(r#"{"name":"m","version":"1","backend":"vz"}"#);
            })
            .await;
        server
            .mock_async(|w, t| {
                w.method(POST).path("/api/sheds");
                t.status(200)
                    .body("event: error\ndata: {\"message\":\"disk full\"}\n\n");
            })
            .await;
        let sink = Arc::new(RecordingSink::default());
        let req = CreateShedRequest {
            name: "x".into(),
            ..Default::default()
        };
        client(&server).create_shed(&req, sink.as_ref()).await;
        assert_eq!(
            sink.snapshot().error.as_deref(),
            Some("create failed: disk full")
        );
    }

    #[tokio::test]
    async fn create_end_without_complete_reports_error() {
        let server = MockServer::start_async().await;
        server
            .mock_async(|w, t| {
                w.method(POST).path("/api/sheds");
                t.status(200)
                    .body("event: progress\ndata: {\"message\":\"x\"}\n\n");
            })
            .await;
        let sink = Arc::new(RecordingSink::default());
        let req = CreateShedRequest {
            name: "x".into(),
            ..Default::default()
        };
        client(&server).create_shed(&req, sink.as_ref()).await;
        assert_eq!(
            sink.snapshot().error.as_deref(),
            Some("create failed: stream ended before a complete event")
        );
    }

    // ---- overview (fetchOverview cases ported from mobile's
    // overview_test.dart:119-134) ----

    #[tokio::test]
    async fn overview_decodes_golden_200() {
        let server = MockServer::start_async().await;
        server
            .mock_async(|w, t| {
                w.method(GET).path("/api/overview");
                t.status(200)
                    .header("content-type", "application/json")
                    .body(include_str!("../../fixtures/overview.json"));
            })
            .await;
        let o = client(&server).overview().await.unwrap();
        assert_eq!(o.sheds.len(), 2);
        assert_eq!(o.server.version, "0.8.0");
    }

    #[tokio::test]
    async fn overview_404_old_server_is_bad_status_never_decode() {
        // AC#9: an old server has no /api/overview route — chi's default
        // NotFound handler writes a text/plain "404 page not found" body, but
        // the server's ContentTypeJSON middleware has ALREADY stamped
        // Content-Type: application/json on the response. The client must
        // surface BadStatus(404) (the provider maps it to "unsupported"), and
        // must never try to decode the mislabeled non-JSON body.
        let server = MockServer::start_async().await;
        server
            .mock_async(|w, t| {
                w.method(GET).path("/api/overview");
                t.status(404)
                    .header("content-type", "application/json")
                    .body("404 page not found");
            })
            .await;
        let err = client(&server).overview().await.unwrap_err();
        assert!(matches!(err, ShedError::BadStatus(404)), "got {err:?}");
    }

    // ---- sessions read-plane ----

    #[tokio::test]
    async fn list_sessions_decodes_rc_enriched_and_plain_rows() {
        let server = MockServer::start_async().await;
        server
            .mock_async(|w, t| {
                w.method(GET).path("/api/sheds/proj/sessions");
                t.status(200).body(
                    r#"{"sessions":[
                        {"name":"default","shed_name":"proj",
                         "created_at":"2026-06-19T18:52:00Z","attached":true},
                        {"name":"rc-abc234","shed_name":"proj",
                         "created_at":"2026-06-19T18:53:00Z","attached":false,
                         "rc":{"kind":"claude-rc","state":"ready","managed":true,
                               "activity":"working",
                               "last_message":"Running the test suite now."}}
                    ],"warnings":null}"#,
                );
            })
            .await;
        let r = client(&server).list_sessions("proj").await.unwrap();
        assert_eq!(r.sessions.len(), 2);
        assert!(r.warnings.is_empty()); // null → []
        assert!(r.sessions[0].rc.is_none()); // plain tmux row
        let rc = r.sessions[1].rc.as_ref().unwrap();
        assert_eq!(rc.kind.as_deref(), Some("claude-rc"));
        assert!(rc.managed);
        assert_eq!(rc.activity.as_deref(), Some("working"));
    }

    #[tokio::test]
    async fn list_sessions_warnings_present_and_error_map() {
        let server = MockServer::start_async().await;
        server
            .mock_async(|w, t| {
                w.method(GET).path("/api/sheds/degraded/sessions");
                t.status(200).body(
                    r#"{"sessions":[{"name":"rc-x","shed_name":"degraded",
                                     "created_at":"2026-01-01T00:00:00Z","attached":false}],
                        "warnings":["degraded: rc enrichment degraded"]}"#,
                );
            })
            .await;
        let r = client(&server).list_sessions("degraded").await.unwrap();
        assert_eq!(r.warnings, ["degraded: rc enrichment degraded"]);
        assert!(r.sessions[0].rc.is_none()); // enrichment degraded → no rc block
                                             // Unknown shed → status-only 404 (mapSessionError).
        server
            .mock_async(|w, t| {
                w.method(GET).path("/api/sheds/missing/sessions");
                t.status(404);
            })
            .await;
        assert!(matches!(
            client(&server).list_sessions("missing").await,
            Err(ShedError::BadStatus(404))
        ));
    }

    #[tokio::test]
    async fn delete_session_204_ok_and_404_maps() {
        let server = MockServer::start_async().await;
        let m = server
            .mock_async(|w, t| {
                w.method(DELETE).path("/api/sheds/proj/sessions/rc-abc234");
                t.status(204); // the server's success shape (handlers.go:631)
            })
            .await;
        client(&server)
            .delete_session("proj", "rc-abc234")
            .await
            .unwrap();
        m.assert_async().await;
        server
            .mock_async(|w, t| {
                w.method(DELETE).path("/api/sheds/proj/sessions/nope");
                t.status(404);
            })
            .await;
        assert!(matches!(
            client(&server).delete_session("proj", "nope").await,
            Err(ShedError::BadStatus(404))
        ));
    }

    // ---- URL path-segment safety (build_url defense in depth) ----

    #[tokio::test]
    async fn delete_session_traversal_is_encoded_as_one_segment() {
        // A malicious/corrupt session name must never rewrite the route: with
        // naive string interpolation, `../../victim` would dot-normalize into
        // DELETE /api/sheds/victim — a session-delete crossing into a
        // shed-delete. build_url percent-encodes the value as ONE segment.
        let server = MockServer::start_async().await;
        let victim = server
            .mock_async(|w, t| {
                w.method(DELETE).path("/api/sheds/victim");
                t.status(200);
            })
            .await;
        let encoded = server
            .mock_async(|w, t| {
                w.method(DELETE)
                    .path("/api/sheds/proj/sessions/..%2F..%2Fvictim");
                t.status(204);
            })
            .await;
        client(&server)
            .delete_session("proj", "../../victim")
            .await
            .unwrap();
        encoded.assert_async().await; // the encoded single segment was sent
        assert_eq!(victim.calls_async().await, 0, "traversal must not escape");
    }

    #[tokio::test]
    async fn bare_dot_and_empty_segments_are_rejected_client_side() {
        // ""/"."/".." can't be neutralized by encoding alone (a raw ".." that
        // reached the wire would be dot-normalized by the server's router into
        // a different route) — build_url refuses them outright.
        let c = Client::new("http://x".into(), "s".into(), None, None).unwrap();
        assert!(matches!(c.delete("..").await, Err(ShedError::Config(_))));
        assert!(matches!(
            c.delete_session("proj", ".").await,
            Err(ShedError::Config(_))
        ));
        assert!(matches!(
            c.list_sessions("").await,
            Err(ShedError::Config(_))
        ));
    }

    #[tokio::test]
    async fn request_credential_resolution_is_bounded_against_a_hung_mint() {
        // The credential resolution in request() is bounded by the request's own
        // timeout: a foreign TokenMinter that never resolves must surface as an
        // error within the bound, not hang every JSON/lifecycle call.
        struct NeverMinter;
        #[async_trait::async_trait]
        impl TokenMinter for NeverMinter {
            async fn mint_credential(
                &self,
                _server: &str,
                _req: &crate::token::CredentialRequest,
            ) -> Result<crate::token::MintedCertificate, ShedError> {
                std::future::pending().await
            }
        }
        let c = Client::new(
            "https://127.0.0.1:9".into(),
            "s".into(),
            unused_pin(),
            Some(Arc::new(NeverMinter)),
        )
        .unwrap();
        let url = c.build_url(&["api", "info"], &[]).unwrap();
        // Outer guard: if the fix regressed, request() would hang and this
        // 2s timeout would fire with the expect message instead of deadlocking.
        let err = tokio::time::timeout(
            Duration::from_secs(2),
            c.request(reqwest::Method::GET, &url, Duration::from_millis(100), None),
        )
        .await
        .expect("request must return within the bound, not hang")
        .unwrap_err();
        match err {
            // "credential" since the resolution generalized past bearer tokens
            // (plan 001 D5); the bound and the behavior are unchanged.
            ShedError::Transport(msg) => assert!(msg.contains("credential"), "got: {msg}"),
            other => panic!("expected Transport credential timeout, got {other:?}"),
        }
    }

    // ---- cloud sheds (plan 041): the create error's reason, extend, usage ----

    /// The recorded create stream's `error` event (`crates/fixtures/cloud/`, written by
    /// shed-server's own handlers) carries the server's API error envelope.
    const CREATE_REFUSED_SSE: &str = include_str!("../../fixtures/cloud/create-refused.sse");

    /// The account service's refusals show fixed words, the words an extend's refusal
    /// shows, never the server's message; anything else keeps the server's API error.
    #[test]
    fn decode_error_gives_a_compute_refusal_its_fixed_words() {
        let data = CREATE_REFUSED_SSE
            .lines()
            .find_map(|l| l.strip_prefix("data: "))
            .unwrap();
        // The recorded refusal: COMPUTE_POLICY_REFUSED (person).
        assert_eq!(
            decode_error(data, false),
            crate::models::refusal_words("COMPUTE_POLICY_REFUSED", "person").unwrap()
        );
        assert!(!decode_error(data, false).contains("compute policy refused"));
        // By reason, and by code alone when the reason has no words of its own.
        assert_eq!(
            decode_error(r#"{"error":{"code":"COMPUTE_LIMIT_REACHED","message":"SERVER TEXT","reason":"organization"}}"#, false),
            "the organization holds as many cloud machines as the account service allows; try again once one is deleted"
        );
        assert_eq!(
            decode_error(
                r#"{"error":{"code":"COMPUTE_POLICY_REFUSED","message":"SERVER TEXT","reason":"other"}}"#,
                false
            ),
            "the account service's policy refused this"
        );
        assert_eq!(
            decode_error(r#"{"error":{"code":"COMPUTE_DENIED"}}"#, false),
            "the account service does not let this server make cloud machines"
        );
        // An account-service code with no words here: a fixed line naming it.
        assert_eq!(
            decode_error(
                r#"{"error":{"code":"COMPUTE_NEW_THING","message":"SERVER TEXT"}}"#,
                false
            ),
            "the cloud create was refused (COMPUTE_NEW_THING)"
        );
        // shed-server's own errors keep their message; a reason it does not name is
        // added.
        assert_eq!(
            decode_error(
                r#"{"error":{"code":"SERVER_LIMIT_REACHED","message":"no room","reason":"sheds"}}"#,
                false
            ),
            "no room (reason: sheds)"
        );
        assert_eq!(
            decode_error(
                r#"{"error":{"code":"x","message":"refused (y)","reason":"y"}}"#,
                false
            ),
            "refused (y)"
        );
        // The bare shape is still read; with no message the code stands in.
        assert_eq!(
            decode_error(
                r#"{"code":"create_failed","message":"could not create x"}"#,
                false
            ),
            "could not create x"
        );
        assert_eq!(
            decode_error(r#"{"error":{"code":"SHED_EXISTS"}}"#, false),
            "SHED_EXISTS"
        );
        // The cloud's own refusals have fixed words too.
        assert_eq!(
            decode_error(
                r#"{"error":{"code":"ZONE_CAPACITY_UNAVAILABLE","message":"SERVER TEXT"}}"#,
                true
            ),
            "the cloud has no room for this machine now; try again later"
        );
        assert_eq!(
            decode_error(
                r#"{"error":{"code":"CLOUD_QUOTA_EXCEEDED","message":"SERVER TEXT"}}"#,
                false
            ),
            "the cloud's quota does not allow another machine now; try again later"
        );
        // A cloud create never shows the server's text: any other code is a fixed
        // line naming it, and no code at all a fixed line.
        for (data, want) in [
            (
                r#"{"error":{"code":"SERVER_LIMIT_REACHED","message":"SERVER TEXT"}}"#,
                "the cloud create was refused (SERVER_LIMIT_REACHED)",
            ),
            (
                r#"{"code":"create_failed","message":"SERVER TEXT"}"#,
                "the cloud create was refused (create_failed)",
            ),
            ("SERVER TEXT", "the cloud create was refused"),
        ] {
            assert_eq!(decode_error(data, true), want);
        }
        // Anything else is the raw data.
        assert_eq!(decode_error("boom", false), "boom");
        assert_eq!(decode_error(r#"{"other":1}"#, false), r#"{"other":1}"#);
    }

    #[tokio::test]
    async fn a_refused_create_reaches_the_sink_with_its_reason() {
        let server = MockServer::start_async().await;
        server
            .mock_async(|w, t| {
                w.method(POST).path("/api/sheds");
                t.status(200)
                    .header("content-type", "text/event-stream")
                    .body(CREATE_REFUSED_SSE);
            })
            .await;
        let sink = Arc::new(RecordingSink::default());
        let req = CreateShedRequest {
            name: "refused".into(),
            ..Default::default()
        };
        client(&server).create_shed(&req, sink.as_ref()).await;
        let error = sink.snapshot().error.expect("an error");
        let words = crate::models::refusal_words("COMPUTE_POLICY_REFUSED", "person").unwrap();
        assert_eq!(error, format!("create failed: {words}"));
        assert!(
            !error.contains("compute policy refused"),
            "the server's text: {error}"
        );
    }

    /// A refused create's server text: shown by a server that is not remote, never by
    /// a remote one (its `/api/info` `backend`) or one whose info cannot be read or
    /// names no backend, which gets a line that calls it no cloud refusal either.
    #[tokio::test]
    async fn a_cloud_create_never_shows_the_server_text() {
        for (info, want) in [
            (
                Some(r#"{"name":"m","version":"1","backend":"vz"}"#),
                "create failed: no room on this host",
            ),
            (
                Some(r#"{"name":"m","version":"1","backend":"remote"}"#),
                "create failed: the cloud create was refused (SERVER_LIMIT_REACHED)",
            ),
            // The backend cannot be told: a fixed line that names none.
            (
                None,
                "create failed: the create was refused (SERVER_LIMIT_REACHED)",
            ),
            (
                Some(r#"{"name":"m","version":"1"}"#),
                "create failed: the create was refused (SERVER_LIMIT_REACHED)",
            ),
            (
                Some(r#"{"name":"m","version":"1","backend":null}"#),
                "create failed: the create was refused (SERVER_LIMIT_REACHED)",
            ),
        ] {
            let server = MockServer::start_async().await;
            server
                .mock_async(|w, t| {
                    w.method(POST).path("/api/sheds");
                    t.status(200)
                        .header("content-type", "text/event-stream")
                        .body("event: error\ndata: {\"error\":{\"code\":\"SERVER_LIMIT_REACHED\",\"message\":\"no room on this host\"}}\n\n");
                })
                .await;
            let info_mock = server
                .mock_async(|w, t| {
                    w.method(GET).path("/api/info");
                    match info {
                        Some(body) => t.status(200).body(body),
                        None => t.status(503),
                    };
                })
                .await;
            let sink = Arc::new(RecordingSink::default());
            let req = CreateShedRequest {
                name: "x".into(),
                ..Default::default()
            };
            client(&server).create_shed(&req, sink.as_ref()).await;
            assert_eq!(sink.snapshot().error.as_deref(), Some(want), "{info:?}");
            assert_eq!(info_mock.calls_async().await, 1);
        }
        // A refusal with fixed words does not ask.
        let server = MockServer::start_async().await;
        server
            .mock_async(|w, t| {
                w.method(POST).path("/api/sheds");
                t.status(200)
                    .header("content-type", "text/event-stream")
                    .body(CREATE_REFUSED_SSE);
            })
            .await;
        let info_mock = server
            .mock_async(|w, t| {
                w.method(GET).path("/api/info");
                t.status(200).body(r#"{"name":"m","version":"1"}"#);
            })
            .await;
        let sink = Arc::new(RecordingSink::default());
        client(&server)
            .create_shed(&CreateShedRequest::default(), sink.as_ref())
            .await;
        assert!(sink.snapshot().error.is_some());
        assert_eq!(info_mock.calls_async().await, 0);
    }

    /// A scripted server that records each request's body: each entry answers one
    /// connection with its bytes, or (`None`) drops it unanswered (a lost reply).
    async fn recording_server(
        script: Vec<Option<Vec<u8>>>,
    ) -> (String, Arc<std::sync::Mutex<Vec<String>>>) {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let base = format!("http://{}", listener.local_addr().unwrap());
        let bodies = Arc::new(std::sync::Mutex::new(Vec::new()));
        let seen = bodies.clone();
        tokio::spawn(async move {
            for answer in script {
                let Ok((mut sock, _)) = listener.accept().await else {
                    return;
                };
                let head = read_head(&mut sock).await;
                let head = String::from_utf8_lossy(&head).to_lowercase();
                let len: usize = head
                    .lines()
                    .find_map(|l| l.strip_prefix("content-length:"))
                    .and_then(|v| v.trim().parse().ok())
                    .unwrap_or(0);
                let mut body = vec![0u8; len];
                let _ = sock.read_exact(&mut body).await;
                seen.lock()
                    .unwrap()
                    .push(String::from_utf8_lossy(&body).into_owned());
                if let Some(answer) = answer {
                    let _ = sock.write_all(&answer).await;
                    let _ = sock.shutdown().await;
                }
            }
        });
        (base, bodies)
    }

    const EXTEND_ANSWER: &str = include_str!("../../fixtures/cloud/extend.json");
    const EXTEND_AT_CAP: &str = include_str!("../../fixtures/cloud/extend-at-cap.json");

    fn extend_body(raw: &str) -> (u64, String) {
        let v: serde_json::Value = serde_json::from_str(raw).unwrap();
        (
            v["hours"].as_u64().unwrap(),
            v["request_id"].as_str().unwrap().to_string(),
        )
    }

    #[tokio::test]
    async fn extend_returns_the_shed_the_server_answered() {
        let (base, bodies) =
            recording_server(vec![answer("200 OK", "", EXTEND_ANSWER.trim_end())]).await;
        let shed = client_at(base).extend("widgets", 6).await.unwrap();
        assert_eq!(shed.name, "widgets");
        assert_eq!(shed.host, "mini2", "stamped with this host");
        let lease = shed
            .cloud
            .and_then(|c| c.lease)
            .expect("the answer's lease");
        assert!(lease.extendable);
        let bodies = bodies.lock().unwrap();
        assert_eq!(bodies.len(), 1);
        let (hours, rid) = extend_body(&bodies[0]);
        assert_eq!(hours, 6);
        assert!(uuid::Uuid::parse_str(&rid).is_ok(), "{rid}");
    }

    /// A lost reply and a 5xx are sent again with the same request id; each call has
    /// its own.
    #[tokio::test]
    async fn extend_sends_a_lost_or_undecided_reply_again_with_its_id() {
        let unavailable = answer(
            "503 Service Unavailable",
            "",
            r#"{"error":{"code":"COMPUTE_UNAVAILABLE","message":"down"}}"#,
        );
        let (base, bodies) = recording_server(vec![
            None,
            unavailable,
            answer("200 OK", "", EXTEND_ANSWER.trim_end()),
            answer("200 OK", "", EXTEND_ANSWER.trim_end()),
        ])
        .await;
        let c = client_at(base);
        let rid = uuid::Uuid::new_v4().to_string();
        let shed = c
            .extend_with("widgets", 6, &rid, Duration::ZERO)
            .await
            .result
            .unwrap();
        assert_eq!(shed.name, "widgets");
        c.extend("widgets", 6).await.unwrap();
        let bodies = bodies.lock().unwrap();
        assert_eq!(bodies.len(), 4);
        let ids: Vec<String> = bodies.iter().map(|b| extend_body(b).1).collect();
        assert_eq!(ids[..3], [rid.clone(), rid.clone(), rid.clone()]);
        assert_ne!(ids[3], rid, "a new call has a new id");
    }

    /// At most [`EXTEND_ATTEMPTS`] sends: the last answer is the error.
    #[tokio::test]
    async fn extend_gives_up_after_its_attempts() {
        let (base, bodies) = recording_server(vec![None; EXTEND_ATTEMPTS + 2]).await;
        let e = client_at(base)
            .extend_with(
                "widgets",
                6,
                "6f9619ff-8b86-4d01-b42d-00cf4fc964ff",
                Duration::ZERO,
            )
            .await
            .result
            .unwrap_err();
        assert_eq!(e.status, None);
        assert_eq!(bodies.lock().unwrap().len(), EXTEND_ATTEMPTS);
    }

    /// Whether an extend's outcome is unknown: only when every send ended with no
    /// answer or a 5xx. An answer (2xx or 4xx) settles it, even after lost ones.
    #[tokio::test]
    async fn an_extend_is_unresolved_only_when_no_send_was_answered() {
        let unavailable = || {
            answer(
                "503 Service Unavailable",
                "",
                r#"{"error":{"code":"COMPUTE_UNAVAILABLE","message":"down"}}"#,
            )
        };
        let rid = "6f9619ff-8b86-4d01-b42d-00cf4fc964ff";
        for (script, unresolved, ok) in [
            (vec![None; EXTEND_ATTEMPTS], true, false),
            (vec![None, unavailable(), unavailable()], true, false),
            (
                vec![None, None, answer("200 OK", "", EXTEND_ANSWER.trim_end())],
                false,
                true,
            ),
            (
                vec![None, answer("409 Conflict", "", EXTEND_AT_CAP.trim_end())],
                false,
                false,
            ),
            // A 2xx whose shed cannot be read: applied, its answer lost; not resent.
            (vec![answer("200 OK", "", "{\"name\":")], true, false),
            (
                vec![answer("200 OK", "", &"x".repeat(MAX_DOCUMENT_BYTES + 1))],
                true,
                false,
            ),
        ] {
            let (base, _) = recording_server(script).await;
            let out = client_at(base)
                .extend_with("widgets", 6, rid, Duration::ZERO)
                .await;
            assert_eq!(
                (out.unresolved, out.result.is_ok()),
                (unresolved, ok),
                "{out:?}"
            );
        }
        // A public entry point that takes the caller's id sends that id.
        let (base, bodies) =
            recording_server(vec![answer("200 OK", "", EXTEND_ANSWER.trim_end())]).await;
        let out = client_at(base)
            .extend_with_request_id("widgets", 6, rid)
            .await;
        assert!(out.result.is_ok() && !out.unresolved);
        assert_eq!(extend_body(&bodies.lock().unwrap()[0]).1, rid);
        assert!(uuid::Uuid::parse_str(&new_request_id()).is_ok());
    }

    /// After a send whose outcome was unknown, a refusal that did not judge the request
    /// id (a 401, shed-server's own refusals before it looks the id up, an unknown
    /// code) keeps the outcome unknown: the earlier send may have moved the lease. The
    /// same refusal of a first send is final, as is the service's own judgement.
    #[tokio::test]
    async fn a_refusal_after_an_unknown_send_keeps_it_unknown_unless_it_judged_it() {
        let refusal = |status: &str, code: &str| {
            answer(
                status,
                "",
                &format!(r#"{{"error":{{"code":"{code}","message":"no"}}}}"#),
            )
        };
        let rid = "6f9619ff-8b86-4d01-b42d-00cf4fc964ff";
        for (status, code) in [
            ("401 Unauthorized", "UNAUTHORIZED"),
            ("403 Forbidden", "FORBIDDEN"),
            ("404 Not Found", "SHED_NOT_FOUND"),
            ("400 Bad Request", "INVALID_REQUEST"),
            ("409 Conflict", "SOMETHING_NEW"),
        ] {
            let (base, bodies) = recording_server(vec![None, refusal(status, code)]).await;
            let out = client_at(base)
                .extend_with("widgets", 6, rid, Duration::ZERO)
                .await;
            assert!(out.unresolved, "{code} after a lost reply: {out:?}");
            assert_eq!(out.result.unwrap_err().code, code);
            assert_eq!(bodies.lock().unwrap().len(), 2, "not sent again");
            // The same refusal of a first send is final.
            let (base, _) = recording_server(vec![refusal(status, code)]).await;
            let out = client_at(base)
                .extend_with("widgets", 6, rid, Duration::ZERO)
                .await;
            assert!(!out.unresolved, "{code} first: {out:?}");
        }
        // The service's judgement of the id settles it, after a 5xx too.
        for code in EXTEND_JUDGEMENTS {
            let unavailable = answer(
                "503 Service Unavailable",
                "",
                r#"{"error":{"code":"COMPUTE_UNAVAILABLE","message":"down"}}"#,
            );
            let (base, _) =
                recording_server(vec![unavailable, refusal("409 Conflict", code)]).await;
            let out = client_at(base)
                .extend_with("widgets", 6, rid, Duration::ZERO)
                .await;
            assert!(!out.unresolved, "{code}: {out:?}");
        }
    }

    /// A refusal is final, with its status, code, message and reason.
    #[tokio::test]
    async fn an_extend_refusal_is_final_with_its_code_and_reason() {
        let (base, bodies) = recording_server(vec![
            answer("409 Conflict", "", EXTEND_AT_CAP.trim_end()),
            answer(
                "403 Forbidden",
                "",
                r#"{"error":{"code":"PERSON_INACTIVE","message":"gone","reason":"person"}}"#,
            ),
            answer("200 OK", "", EXTEND_ANSWER.trim_end()),
        ])
        .await;
        let c = client_at(base);
        let e = c
            .extend_with(
                "widgets",
                720,
                "6f9619ff-8b86-4d01-b42d-00cf4fc964ff",
                Duration::ZERO,
            )
            .await
            .result
            .unwrap_err();
        assert_eq!(e.status, Some(409));
        assert_eq!(e.code, "LEASE_AT_CAP");
        assert!(e.message.starts_with("lease at cap"), "{}", e.message);
        assert_eq!(e.reason, "");
        let e = c
            .extend_with(
                "widgets",
                6,
                "6f9619ff-8b86-4d01-b42d-00cf4fc964ff",
                Duration::ZERO,
            )
            .await
            .result
            .unwrap_err();
        assert_eq!(
            (e.status, e.code.as_str(), e.reason.as_str()),
            (Some(403), "PERSON_INACTIVE", "person")
        );
        assert_eq!(bodies.lock().unwrap().len(), 2, "no refusal was sent again");
    }

    /// A refusal whose body breaks off is still final: its status was received, so it
    /// is classified by status (code unknown) and never sent again. A 2xx whose body
    /// breaks off is not known to have landed, and is sent again with its id.
    #[tokio::test]
    async fn a_refusal_whose_body_breaks_off_is_still_final() {
        let cut = |status: &str| {
            Some(
                format!(
                    "HTTP/1.1 {status}\r\ncontent-type: application/json\r\n\
                     content-length: 1000\r\nconnection: close\r\n\r\n{{\"error\":{{\"code\""
                )
                .into_bytes(),
            )
        };
        let (base, bodies) = recording_server(vec![cut("409 Conflict"), cut("409 Conflict")]).await;
        let e = client_at(base)
            .extend_with(
                "widgets",
                6,
                "6f9619ff-8b86-4d01-b42d-00cf4fc964ff",
                Duration::ZERO,
            )
            .await
            .result
            .unwrap_err();
        assert_eq!(e.status, Some(409), "{e:?}");
        assert_eq!(bodies.lock().unwrap().len(), 1, "a 4xx is never sent again");

        let (base, bodies) = recording_server(vec![
            cut("200 OK"),
            answer("200 OK", "", EXTEND_ANSWER.trim_end()),
        ])
        .await;
        let shed = client_at(base)
            .extend_with(
                "widgets",
                6,
                "6f9619ff-8b86-4d01-b42d-00cf4fc964ff",
                Duration::ZERO,
            )
            .await
            .result
            .unwrap();
        assert_eq!(shed.name, "widgets");
        let bodies = bodies.lock().unwrap();
        assert_eq!(bodies.len(), 2);
        assert_eq!(extend_body(&bodies[0]).1, extend_body(&bodies[1]).1);
    }

    #[tokio::test]
    async fn cloud_usage_decodes_the_recorded_answers() {
        for (raw, person) in [
            (include_str!("../../fixtures/cloud/usage-org.json"), false),
            (include_str!("../../fixtures/cloud/usage-person.json"), true),
        ] {
            let server = MockServer::start_async().await;
            server
                .mock_async(|w, t| {
                    w.method(GET).path("/api/cloud/usage");
                    t.status(200).body(raw);
                })
                .await;
            let u = client(&server).cloud_usage().await.unwrap();
            assert_eq!(u.person.is_some(), person, "{raw}");
            assert!(
                u.org.max > 0 && u.org.machines == u.org.running + u.org.stopped,
                "{u:?}"
            );
        }
        let server = MockServer::start_async().await;
        server
            .mock_async(|w, t| {
                w.method(GET).path("/api/cloud/usage");
                t.status(501).body(
                    r#"{"error":{"code":"FEATURE_UNSUPPORTED","message":"cloud usage is not supported"}}"#,
                );
            })
            .await;
        let e = client(&server).cloud_usage().await.unwrap_err();
        assert_eq!(
            (e.status, e.code.as_str()),
            (Some(501), "FEATURE_UNSUPPORTED")
        );
        // An answer with an invalid scope is a failed read, never counts.
        let server = MockServer::start_async().await;
        server
            .mock_async(|w, t| {
                w.method(GET).path("/api/cloud/usage");
                t.status(200).body(r#"{"person":"me","org":null}"#);
            })
            .await;
        let e = client(&server).cloud_usage().await.unwrap_err();
        assert_eq!((e.status, e.code.as_str()), (Some(200), ""));
    }
}

/// The mtls transport end to end, against real in-process TLS listeners rather than a
/// mock: a client that enrolls, rotates and recovers from a refused identity, with a
/// connection pool per certificate (plan 047 U1).
#[cfg(test)]
mod mtls_tests {
    use super::*;
    use crate::testtls::*;
    use crate::token::{ControlTokenProvider, CredentialRequest, MintedCertificate, TokenMinter};
    use base64::engine::general_purpose::STANDARD as BASE64;
    use base64::Engine as _;
    use std::sync::atomic::{AtomicUsize, Ordering};
    use std::sync::Mutex;

    /// What the mock server hands back on the next mint.
    #[derive(Clone)]
    enum Issue {
        Certificate,
        /// A certificate signed by the right CA but already EXPIRED: refused at
        /// adoption, before anything is sent (plan 047 U1).
        ExpiredCertificate,
        /// A valid certificate signed by ANOTHER CA — one the server refuses inside
        /// the handshake (an `UnknownCA` alert).
        OtherCa,
        /// A certificate whose serial is always the same — a re-mint that returns
        /// the rejected credential's identity again.
        SameSerial,
    }

    /// A minter that behaves like the real `_bootstrap` exchange: it receives the
    /// CSR, signs it with the server's CA, serializes the SAME JSON bundle shape the
    /// Go server emits, and decodes it back through
    /// [`crate::token::parse_credential_bundle`] — so these tests exercise the wire
    /// decoder, not a hand-built credential.
    struct CaMinter {
        ca: Arc<TestCa>,
        issue: Mutex<Issue>,
        calls: AtomicUsize,
        csrs: Mutex<Vec<String>>,
        delay_ms: u64,
        /// Issue a certificate for an UNRELATED key, modelling a server (or a
        /// man in the middle) returning a certificate this process cannot use.
        foreign_key: bool,
    }

    impl CaMinter {
        fn new(ca: Arc<TestCa>) -> Arc<Self> {
            Arc::new(Self {
                ca,
                issue: Mutex::new(Issue::Certificate),
                calls: AtomicUsize::new(0),
                csrs: Mutex::new(Vec::new()),
                delay_ms: 0,
                foreign_key: false,
            })
        }
        fn slow(ca: Arc<TestCa>) -> Arc<Self> {
            Arc::new(Self {
                delay_ms: 40,
                ..Self::bare(ca)
            })
        }
        fn foreign(ca: Arc<TestCa>) -> Arc<Self> {
            Arc::new(Self {
                foreign_key: true,
                ..Self::bare(ca)
            })
        }
        fn bare(ca: Arc<TestCa>) -> Self {
            Self {
                ca,
                issue: Mutex::new(Issue::Certificate),
                calls: AtomicUsize::new(0),
                csrs: Mutex::new(Vec::new()),
                delay_ms: 0,
                foreign_key: false,
            }
        }
        fn set_issue(&self, issue: Issue) {
            *self.issue.lock().unwrap() = issue;
        }
        fn calls(&self) -> usize {
            self.calls.load(Ordering::SeqCst)
        }
        fn csrs(&self) -> Vec<String> {
            self.csrs.lock().unwrap().clone()
        }
    }

    #[async_trait::async_trait]
    impl TokenMinter for CaMinter {
        async fn mint_credential(
            &self,
            _server: &str,
            req: &CredentialRequest,
        ) -> Result<MintedCertificate, ShedError> {
            let n = self.calls.fetch_add(1, Ordering::SeqCst) + 1;
            self.csrs.lock().unwrap().push(req.csr_base64().to_string());
            if self.delay_ms > 0 {
                tokio::time::sleep(Duration::from_millis(self.delay_ms)).await;
            }
            let issue = self.issue.lock().unwrap().clone();
            let expired = matches!(issue, Issue::ExpiredCertificate);
            let serial_n = if matches!(issue, Issue::SameSerial) {
                7
            } else {
                n as u64
            };
            let bundle = {
                {
                    let der = BASE64.decode(req.csr_base64().as_bytes()).unwrap();
                    let (pem, serial) = if self.foreign_key {
                        let other = self.ca.client_cert(
                            &format!("SHA256:client-{n}"),
                            "control",
                            valid_window(),
                        );
                        (other.cert_pem, "beef".to_string())
                    } else if matches!(issue, Issue::OtherCa) {
                        TestCa::new("other-ca").sign_csr(
                            &der,
                            &format!("SHA256:client-{n}"),
                            "control",
                            serial_n,
                            valid_window(),
                        )
                    } else {
                        let window = if expired {
                            expired_window()
                        } else {
                            valid_window()
                        };
                        self.ca.sign_csr(
                            &der,
                            &format!("SHA256:client-{n}"),
                            "control",
                            serial_n,
                            window,
                        )
                    };
                    serde_json::json!({
                        "auth_mode": "mtls",
                        "https_port": 8443,
                        "tls_cert_fingerprint": "sha256:aa",
                        "client_cert": pem,
                        "scope": "control",
                        "cert_serial": serial,
                        "expires_at": "2036-01-01T00:00:00Z",
                    })
                }
            };
            crate::token::parse_credential_bundle(&bundle.to_string(), None)
                .map_err(|e| ShedError::Transport(e.to_string()))
        }
    }

    /// A [`CaMinter`] that can be switched to FAIL — the "the broker can no
    /// longer mint" state (SSH is down) reached AFTER a
    /// certificate has already been enrolled and armed.
    struct FailAfterEnroll {
        inner: Arc<CaMinter>,
        fail: std::sync::atomic::AtomicBool,
        failed: AtomicUsize,
    }
    const MTLS_MINT_DOWN: &str = "the SSH bootstrap is unreachable";
    impl FailAfterEnroll {
        fn new(inner: Arc<CaMinter>) -> Arc<Self> {
            Arc::new(Self {
                inner,
                fail: std::sync::atomic::AtomicBool::new(false),
                failed: AtomicUsize::new(0),
            })
        }
        fn set_fail(&self) {
            self.fail.store(true, Ordering::SeqCst);
        }
        fn failed_calls(&self) -> usize {
            self.failed.load(Ordering::SeqCst)
        }
    }
    #[async_trait::async_trait]
    impl TokenMinter for FailAfterEnroll {
        async fn mint_credential(
            &self,
            server: &str,
            req: &CredentialRequest,
        ) -> Result<MintedCertificate, ShedError> {
            if self.fail.load(Ordering::SeqCst) {
                self.failed.fetch_add(1, Ordering::SeqCst);
                return Err(ShedError::Transport(MTLS_MINT_DOWN.into()));
            }
            self.inner.mint_credential(server, req).await
        }
    }

    fn certified(issued: &IssuedCert) -> Arc<CertifiedKey> {
        Arc::new(
            crate::tls::certified_key_from_pem(&issued.cert_pem, &issued.key_pkcs8_der).unwrap(),
        )
    }

    /// Review neon PR3 8: an auth alert sent before the client certificate was presented
    /// (here, straight after the ClientHello) refuses nothing: no pool is purged, the
    /// provider keeps its certificate and nothing is minted again.
    #[tokio::test(flavor = "multi_thread")]
    async fn an_alert_before_the_certificate_was_presented_refuses_nothing() {
        let (addr, task) = spawn_alert_server(49).await;
        let minter = CaMinter::new(Arc::new(TestCa::new("shed-ca")));
        let provider = Arc::new(ControlTokenProvider::new("s".into(), minter.clone()));
        let c = Client::with_provider(
            format!("https://localhost:{}", addr.port()),
            "s".into(),
            Some(format!("sha256:{}", "0".repeat(64))),
            provider.clone(),
        )
        .unwrap();
        let err = get(&c).await.unwrap_err();
        task.abort();
        assert!(err.to_string().contains("AccessDenied"), "{err}");
        assert!(
            err.to_string().contains(crate::authfail::UNPRESENTED),
            "{err}"
        );
        assert_eq!(minter.calls(), 1, "nothing minted again");
        let held = provider.cert_resolver().current().expect("still held");
        assert!(
            c.transports.for_cert(&held).unwrap().is_some(),
            "not refused"
        );
    }

    /// Review sol PR3 2b: rustls hands the certificate over at the CertificateRequest,
    /// before it verifies the server. A certificate alert from a peer that reached the
    /// CertificateRequest but never proved the pin refuses nothing.
    #[tokio::test(flavor = "multi_thread")]
    async fn an_alert_after_the_certificate_request_before_the_pin_refuses_nothing() {
        let ca = TestCa::new("shed-ca");
        let (addr, task) = spawn_cert_request_alert_server(ca.server_cert().der, 49).await;
        let minter = CaMinter::new(Arc::new(TestCa::new("shed-ca")));
        let provider = Arc::new(ControlTokenProvider::new("s".into(), minter.clone()));
        let c = Client::with_provider(
            format!("https://localhost:{}", addr.port()),
            "s".into(),
            Some(format!("sha256:{}", "0".repeat(64))),
            provider.clone(),
        )
        .unwrap();
        let err = get(&c).await.unwrap_err();
        task.abort();
        assert!(err.to_string().contains("AccessDenied"), "{err}");
        assert_eq!(minter.calls(), 1, "nothing minted again");
        let held = provider.cert_resolver().current().expect("still held");
        assert!(
            c.transports.for_cert(&held).unwrap().is_some(),
            "not refused"
        );
    }

    /// Review sol PR3 2b, the other side: TLS 1.2 refuses a certificate during the
    /// connect, after the pin was verified and the certificate sent. That alert is the
    /// pinned server's refusal, and reads as one.
    #[tokio::test(flavor = "multi_thread")]
    async fn a_refusal_after_the_pin_and_the_certificate_is_a_refusal() {
        let ca = TestCa::new("shed-ca");
        let srv = spawn_mtls_server(&ca, TlsVersion::V12, false).await;
        let foreign = TestCa::new("other-ca");
        let refused = certified(&foreign.client_cert("SHA256:foreign", "control", valid_window()));
        let http = crate::tls::presenting_client_builder(&srv.pin, refused)
            .unwrap()
            .build()
            .unwrap();
        let err = http
            .get(format!("{}/api/info", srv.base_url()))
            .send()
            .await
            .unwrap_err();
        let shown = crate::authfail::flatten(&err);
        assert!(shown.contains("UnknownCA"), "{shown}");
        assert!(crate::authfail::is_auth_shaped_message(&shown), "{shown}");
    }

    /// Review sol PR3 2a: a leaf whose NotAfter falls within the handshake's bound is
    /// not presented: rustls would send it only after the server's Finished.
    #[tokio::test(flavor = "multi_thread")]
    async fn a_leaf_expiring_within_the_handshake_bound_is_not_presented() {
        let ca = TestCa::new("shed-ca");
        let srv = spawn_server(
            &ca,
            ServerOpts {
                allow_unauthenticated: true,
                ..ServerOpts::default()
            },
        )
        .await;
        let now = std::time::SystemTime::now();
        let window = (
            now - Duration::from_secs(3600),
            now + Duration::from_secs(5),
        );
        let soon = certified(&ca.client_cert("SHA256:client-1", "control", window));
        let http = crate::tls::presenting_client_builder(&srv.pin, soon)
            .unwrap()
            .build()
            .unwrap();
        let err = http
            .get(format!("{}/api/info", srv.base_url()))
            .send()
            .await
            .unwrap_err();
        let shown = crate::authfail::flatten(&err);
        assert!(shown.contains("so none was presented"), "{shown}");
        assert_eq!(srv.request_count(), 0, "nothing was sent");
    }

    /// Review neon PR3 4a: a leaf past its NotAfter is not presented, whenever the
    /// handshake happens: the connection is closed with nothing sent (Go's
    /// `GetClientCertificate`). The server here would take a connection with no
    /// certificate, so only the client's refusal ends it.
    #[tokio::test(flavor = "multi_thread")]
    async fn a_leaf_past_its_not_after_is_not_presented_at_the_handshake() {
        let ca = TestCa::new("shed-ca");
        let srv = spawn_server(
            &ca,
            ServerOpts {
                allow_unauthenticated: true,
                ..ServerOpts::default()
            },
        )
        .await;
        let expired = certified(&ca.client_cert("SHA256:client-1", "control", expired_window()));
        let http = crate::tls::presenting_client_builder(&srv.pin, expired)
            .unwrap()
            .build()
            .unwrap();
        let err = http
            .get(format!("{}/api/info", srv.base_url()))
            .send()
            .await
            .unwrap_err();
        let shown = crate::authfail::flatten(&err);
        assert!(shown.contains("so none was presented"), "{shown}");
        assert_eq!(srv.request_count(), 0, "nothing was sent");
    }

    /// Review neon PR3 4b: the connect and the TLS handshake are bounded at
    /// [`crate::tls::CONNECT_TIMEOUT`], with no request timeout set: a server that takes
    /// the TCP connection and stalls the handshake is given up on then.
    #[tokio::test(flavor = "multi_thread")]
    async fn a_stalled_handshake_is_given_up_at_the_connect_timeout() {
        let ca = TestCa::new("shed-ca");
        let srv = spawn_server(
            &ca,
            ServerOpts {
                handshake_delay: Duration::from_secs(60),
                ..ServerOpts::default()
            },
        )
        .await;
        let held = certified(&ca.client_cert("SHA256:client-1", "control", valid_window()));
        let http = crate::tls::presenting_client_builder(&srv.pin, held)
            .unwrap()
            .build()
            .unwrap();
        let started = std::time::Instant::now();
        let sent = tokio::time::timeout(
            Duration::from_secs(30),
            http.get(format!("{}/api/info", srv.base_url())).send(),
        )
        .await
        .expect("the handshake is bounded");
        let took = started.elapsed();
        assert!(sent.unwrap_err().is_timeout());
        assert!(took >= crate::tls::CONNECT_TIMEOUT, "{took:?}");
        assert!(
            took < crate::tls::CONNECT_TIMEOUT + Duration::from_secs(5),
            "{took:?}"
        );
        assert_eq!(srv.accept_count(), 1);
    }

    /// Review neon PR3 4c: a refusal is remembered by the leaf's SHA-256, so the same
    /// certificate built again is still refused, until the leaf's NotAfter.
    #[tokio::test(flavor = "multi_thread")]
    async fn a_refused_certificate_is_known_by_its_leaf_not_its_pointer() {
        let ca = TestCa::new("shed-ca");
        let srv = spawn_mtls_server(&ca, TlsVersion::Any, false).await;
        let minter = CaMinter::new(Arc::new(TestCa::new("shed-ca")));
        let c = client_for(
            &srv,
            Arc::new(ControlTokenProvider::new("s".into(), minter)),
        );
        let issued = ca.client_cert("SHA256:client-1", "control", valid_window());
        let (refused, again) = (certified(&issued), certified(&issued));
        c.transports.purge(&refused);
        assert!(
            c.transports.for_cert(&again).unwrap().is_none(),
            "the same leaf, another key object"
        );
        // Review sol PR3 3: however many others are refused after it, an unexpired
        // refusal is kept; an expired one is let go at the next refusal.
        let gone = certified(&ca.client_cert("SHA256:gone", "control", expired_window()));
        c.transports.purge(&gone);
        for i in 0..100 {
            let other = ca.client_cert(&format!("SHA256:other-{i}"), "control", valid_window());
            c.transports.purge(&certified(&other));
        }
        assert!(
            c.transports.for_cert(&again).unwrap().is_none(),
            "still refused while unexpired"
        );
        assert!(
            c.transports.for_cert(&gone).unwrap().is_some(),
            "an expired refusal is let go"
        );
    }

    /// No request follows a redirect (plan 037 A25, as the CLI's `RefuseRedirects`): a
    /// pinned server's 302, even to an https URL, is the answer, surfaced as the status
    /// it is, and the listener it points at sees no connection at all.
    #[tokio::test(flavor = "multi_thread")]
    async fn a_redirect_is_the_answer_and_is_never_followed() {
        let ca = TestCa::new("shed-ca");
        let elsewhere = spawn_server(
            &ca,
            ServerOpts {
                allow_unauthenticated: true,
                ..ServerOpts::default()
            },
        )
        .await;
        let srv = spawn_server(
            &ca,
            ServerOpts {
                allow_unauthenticated: true,
                redirect_to: Some(format!("{}/api/info", elsewhere.base_url())),
                ..ServerOpts::default()
            },
        )
        .await;
        let c = Client::new(srv.base_url(), "s".into(), Some(srv.pin.clone()), None).unwrap();
        match c.info().await {
            Err(ShedError::BadStatus(302)) => {}
            other => panic!("want the 302 as the answer, got {other:?}"),
        }
        assert_eq!(
            srv.accept_count(),
            1,
            "the request reached the pinned server"
        );
        assert_eq!(
            elsewhere.accept_count(),
            0,
            "the listener the redirect named saw no connection"
        );
    }

    /// The real clock, in unix seconds: the test certificates' validity is real time.
    fn default_unix_now() -> u64 {
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_secs()
    }

    fn client_for(srv: &TlsServer, provider: Arc<ControlTokenProvider>) -> Client {
        Client::with_provider(
            srv.base_url(),
            "mtls-test".into(),
            Some(srv.pin.clone()),
            provider,
        )
        .unwrap()
    }

    async fn get(c: &Client) -> Result<Vec<u8>, ShedError> {
        let url = c.build_url(&["api", "info"], &[]).unwrap();
        c.request(reqwest::Method::GET, &url, GET_TIMEOUT, None)
            .await
    }

    /// [`get`] for tests that assert on the EXACT rejection error. Production
    /// re-sends the ambiguous "connection was not ready" shape once
    /// (`authfail.rs`, finding 6) and hands a second occurrence back to the
    /// caller; under parallel test load that can happen twice in a row, which
    /// would report a false regression in the alert being pinned.
    async fn get_stable(c: &Client) -> Result<Vec<u8>, ShedError> {
        let mut outcome = get(c).await;
        for _ in 0..3 {
            match &outcome {
                Err(ShedError::Transport(m)) if crate::authfail::is_connection_lost_message(m) => {
                    outcome = get(c).await;
                }
                _ => break,
            }
        }
        outcome
    }

    // (a) The whole enrollment path against a REAL RequireAndVerifyClientCert
    // listener: keypair + CSR generated here, certificate signed by the server's
    // CA, presented at the handshake, request authorized.
    #[tokio::test(flavor = "multi_thread")]
    async fn client_authenticates_with_an_enrolled_certificate() {
        let ca = Arc::new(TestCa::new("shed-ca"));
        let srv = spawn_mtls_server(&ca, TlsVersion::Any, false).await;
        let minter = CaMinter::new(ca.clone());
        let provider = Arc::new(ControlTokenProvider::new("s".into(), minter.clone()));
        let c = client_for(&srv, provider.clone());

        let body = get(&c).await.unwrap();
        assert_eq!(body, b"{\"ok\":true}");
        // The server saw OUR certificate — issued for the CSR this process sent.
        assert_eq!(srv.client_cns(), vec!["SHA256:client-1".to_string()]);
        // The CSR really was carried out (and is a decodable P-256 CSR).
        let csrs = minter.csrs();
        assert_eq!(csrs.len(), 1);
        assert_eq!(BASE64.decode(csrs[0].as_bytes()).unwrap()[0], 0x30);
        // The provider holds the adopted certificate and presents it.
        let cred = provider.credential().await.unwrap();
        assert!(cred.usable());
        assert!(provider.cert_resolver().current().is_some());
    }

    // (b) ROTATION on a KEEP-ALIVE server (plan 047 U1, review sol 3 / neon 2): after
    // serial A → serial B, no request rides a connection A authenticated, though the
    // server keeps A's connection open, and every clone of the client uses B's pool.
    //
    // The server authorizes only B once the rotation lands: a request that rode A's
    // pooled connection would be refused with a 401 and cost a re-mint.
    #[tokio::test(flavor = "multi_thread")]
    async fn rotation_uses_the_new_certificates_pool_on_every_clone() {
        let ca = Arc::new(TestCa::new("shed-ca"));
        let srv = spawn_flip_server(
            &ca,
            ServerAuthMode::MtlsAllow(vec!["SHA256:client-1".into()]),
            false, // keep-alive: A's connection stays open and pooled
        )
        .await;
        let minter = CaMinter::new(ca.clone());
        let provider = Arc::new(ControlTokenProvider::new("s".into(), minter.clone()));
        let c = client_for(&srv, provider.clone());
        let clone = c.clone();

        get(&c).await.unwrap();
        let cert_a = provider.cert_resolver().current().unwrap();

        // Rotate. This is also the test that caught TLS 1.3 session RESUMPTION
        // silently re-presenting the OLD identity (see the resumption note in
        // `tls::presenting_client_builder`): without that, the server sees
        // `client-1` twice.
        provider.invalidate().await;
        srv.set_mode(ServerAuthMode::MtlsAllow(vec!["SHA256:client-2".into()]));
        get(&c).await.unwrap();
        let cert_b = provider.cert_resolver().current().unwrap();
        assert!(!Arc::ptr_eq(&cert_a, &cert_b), "a NEW certified key");
        assert_eq!(minter.calls(), 2, "one rotation, and no 401 re-mint");
        assert_eq!(minter.csrs().len(), 2, "each renewal generates a fresh CSR");
        assert_ne!(minter.csrs()[0], minter.csrs()[1], "fresh keypair per mint");

        // A clone made BEFORE the rotation rides B's pool too: no new dial, no 401.
        get(&clone).await.unwrap();
        get(&c.clone()).await.unwrap();
        assert_eq!(minter.calls(), 2, "no clone rode A's connection");
        assert_eq!(
            srv.client_cns(),
            vec!["SHA256:client-1".to_string(), "SHA256:client-2".to_string()],
            "one handshake per certificate, shared by every clone"
        );
        assert!(
            c.pooled().last().is_some_and(|k| Arc::ptr_eq(k, &cert_b)),
            "B's pool is the most recent"
        );
    }

    // (c) Plan 047 U1: an mtls client never sends a request without a
    // certificate. A first mint that fails leaves nothing held, so the request is
    // the mint's error and the listener sees no connection at all — for a JSON
    // request and for the create stream alike.
    #[tokio::test(flavor = "multi_thread")]
    async fn a_failed_first_mint_sends_nothing() {
        let ca = Arc::new(TestCa::new("shed-ca"));
        let srv = spawn_mtls_server(&ca, TlsVersion::Any, false).await;
        let minter = FailAfterEnroll::new(CaMinter::new(ca.clone()));
        minter.set_fail();
        let provider = Arc::new(ControlTokenProvider::new("s".into(), minter.clone()));
        let c = client_for(&srv, provider);

        let err = get(&c).await.unwrap_err();
        assert!(err.to_string().contains(MTLS_MINT_DOWN), "{err}");

        let sink = Arc::new(CreateLog::default());
        let req = CreateShedRequest {
            name: "x".into(),
            ..Default::default()
        };
        c.create_shed(&req, sink.as_ref()).await;
        let error = sink.error.lock().unwrap().clone();
        assert!(
            error.as_deref().is_some_and(|e| e.contains(MTLS_MINT_DOWN)),
            "{error:?}"
        );

        assert_eq!(srv.accept_count(), 0, "nothing was dialled");
        assert_eq!(minter.failed_calls(), 2, "one mint attempt per request");
    }

    // (c2) The retry is skipped when the re-mint returns the rejected
    // certificate's identity (its serial) again — a guaranteed second rejection —
    // and the must-mint flag is re-armed, so the rejected credential is never
    // served afterwards.
    #[tokio::test(flavor = "multi_thread")]
    async fn a_re_mint_with_the_same_serial_is_not_retried() {
        let ca = Arc::new(TestCa::new("shed-ca"));
        let srv = spawn_flip_server(&ca, ServerAuthMode::MtlsAllow(Vec::new()), true).await;
        let minter = CaMinter::new(ca.clone());
        minter.set_issue(Issue::SameSerial);
        let provider = Arc::new(ControlTokenProvider::new("s".into(), minter.clone()));
        let c = client_for(&srv, provider.clone());

        let err = get(&c).await.unwrap_err();
        assert!(
            matches!(err, ShedError::BadStatus(401)),
            "the refusal, not a retry: {err:?}"
        );
        assert_eq!(minter.calls(), 2, "the first mint and the one re-mint");
        assert_eq!(
            srv.accept_count(),
            1,
            "the re-minted serial was not sent again"
        );
        assert!(
            provider.surviving_credential().await.is_none(),
            "the same-serial re-mint is invalidated again, never served"
        );
    }

    // Plan 047 U1, the dispatch check (review O2): a certificate withdrawn between the
    // resolution and the send (a concurrent refusal's invalidation) is resolved once
    // more; with nothing to present after that, nothing is dialled.
    #[tokio::test(flavor = "multi_thread")]
    async fn a_certificate_withdrawn_before_dispatch_is_resolved_again_or_nothing_is_sent() {
        let ca = Arc::new(TestCa::new("shed-ca"));
        let srv = spawn_mtls_server(&ca, TlsVersion::Any, true).await;
        let minter = FailAfterEnroll::new(CaMinter::new(ca.clone()));
        let provider = Arc::new(ControlTokenProvider::new("s".into(), minter.clone()));
        let c = client_for(&srv, provider.clone());
        let url = c.build_url(&["api", "info"], &[]).unwrap();

        // A re-mint that works: the request goes out, with the fresh certificate.
        let Ok(resolved) = c.credential().await else {
            panic!("the first mint resolves");
        };
        provider.invalidate().await;
        assert!(provider.cert_resolver().current().is_none());
        let sent = c
            .send_authed(GET_TIMEOUT, resolved, |h| h.get(url.clone()))
            .await
            .unwrap();
        assert_eq!(sent.resp.status().as_u16(), 200);
        drop(sent);
        assert_eq!(srv.accept_count(), 1);
        assert_eq!(srv.client_cns(), vec!["SHA256:client-2".to_string()]);

        // One that fails: the request is the error, and nothing is dialled.
        let Ok(resolved) = c.credential().await else {
            panic!("the held certificate resolves");
        };
        minter.set_fail();
        provider.invalidate().await;
        let err = c
            .send_authed(GET_TIMEOUT, resolved, |h| h.get(url.clone()))
            .await
            .err()
            .expect("not sent");
        assert!(err.to_string().contains(MTLS_MINT_DOWN), "{err}");
        assert!(!err.sent, "refused before anything was dialled");
        assert_eq!(srv.accept_count(), 1, "nothing more was dialled");
    }

    // Review CR6: an extend whose mint fails with nothing held sent nothing, so its
    // outcome is definite (never `unresolved`), after one mint attempt.
    #[tokio::test(flavor = "multi_thread")]
    async fn an_extend_whose_mint_fails_sent_nothing_and_is_not_unresolved() {
        let ca = Arc::new(TestCa::new("shed-ca"));
        let srv = spawn_mtls_server(&ca, TlsVersion::Any, false).await;
        let minter = FailAfterEnroll::new(CaMinter::new(ca.clone()));
        minter.set_fail();
        let provider = Arc::new(ControlTokenProvider::new("s".into(), minter.clone()));
        let c = client_for(&srv, provider);

        let out = c.extend_with("box", 2, "req-1", Duration::ZERO).await;
        let Err(failure) = &out.result else {
            panic!("the mint failed: {:?}", out.result);
        };
        assert!(
            format!("{failure:?}").contains(MTLS_MINT_DOWN),
            "{failure:?}"
        );
        assert!(!out.unresolved, "nothing was sent, so nothing is unknown");
        assert_eq!(minter.failed_calls(), 1, "not tried again");
        assert_eq!(srv.accept_count(), 0, "nothing was dialled");
    }

    // Review neon 6: a refusal made inside the send path before anything was dialled
    // (here, a certificate that expired after the extend resolved it) is not a send
    // whose outcome is unknown: not sent again, and not unresolved.
    #[tokio::test(flavor = "multi_thread")]
    async fn an_extend_refused_before_the_send_is_not_unresolved() {
        let ca = Arc::new(TestCa::new("shed-ca"));
        let srv = spawn_mtls_server(&ca, TlsVersion::Any, false).await;
        let minter = CaMinter::new(ca.clone());
        let start = default_unix_now();
        // The extend's resolution reads the clock once; every later read is past the
        // leaf's NotAfter, so the send path's check refuses it.
        let reads = Arc::new(AtomicUsize::new(0));
        let counted = reads.clone();
        let provider = Arc::new(
            ControlTokenProvider::new("s".into(), minter.clone()).with_now(move || {
                match counted.fetch_add(1, Ordering::SeqCst) {
                    0 => start,
                    _ => start + 2 * 3600,
                }
            }),
        );
        let c = client_for(&srv, provider);

        let out = c.extend_with("box", 2, "req-1", Duration::ZERO).await;
        let Err(failure) = &out.result else {
            panic!("refused before the send: {:?}", out.result);
        };
        assert!(
            format!("{failure:?}").contains("has expired"),
            "{failure:?}"
        );
        assert!(!out.unresolved, "nothing was sent, so nothing is unknown");
        assert_eq!(minter.calls(), 1, "not tried again");
        assert_eq!(srv.accept_count(), 0, "nothing was dialled");
    }

    // (b2) The POOLED path, which is the one that actually bites: a keep-alive
    // server that revokes an identity mid-connection. The 401 arrives on a
    // connection whose handshake already happened, so re-minting alone does not
    // help — the retry has to leave that connection behind.
    //
    // What keeps this test honest is the IDENTITY SEQUENCE the server saw, and in
    // particular that the refused identity handshook exactly ONCE: one dial means
    // the rejected request really was served from the pool (had the pool already
    // dropped the connection, the refused certificate would have been presented on
    // a second, fresh dial and the pooled path would never have been exercised),
    // and it also means the retry did not re-present it.
    //
    // It deliberately does NOT assert a total dial count. The test server counts a
    // handshake — and records the CN — the moment `accept` returns, BEFORE it has
    // read a request, so the tally is a count of DIALS, not of authorized
    // requests. hyper's pool may establish a connection that the request it was
    // dialed for does not end up using (its checkout/connect race is resolved by
    // whichever finishes first, and the loser's connection can still complete its
    // handshake), which is platform- and timing-dependent: an exact-length
    // assertion passes on macOS and fails on Linux with a benign extra
    // `client-2` dial. A request-less extra dial costs a handshake and nothing
    // else — `minter.calls()` below pins the expensive part (a mint is an SSH
    // round trip and, on desktop, a Touch ID prompt) at exactly one.
    #[tokio::test(flavor = "multi_thread")]
    async fn a_revoked_identity_recovers_on_a_pooled_keepalive_connection() {
        let ca = Arc::new(TestCa::new("shed-ca"));
        let srv = spawn_flip_server(
            &ca,
            ServerAuthMode::MtlsAllow(vec!["SHA256:client-1".into()]),
            false, // keep-alive: the server never hands us a free reconnect
        )
        .await;
        let minter = CaMinter::new(ca.clone());
        let provider = Arc::new(ControlTokenProvider::new("s".into(), minter.clone()));
        let c = client_for(&srv, provider.clone());

        get(&c).await.unwrap();
        assert_eq!(srv.handshake_count(), 1);
        let cert_a = provider.cert_resolver().current().unwrap();

        // The SSH key leaves the allowlist: the certificate this connection
        // presented is refused from now on, and only the NEXT one is accepted.
        srv.set_mode(ServerAuthMode::MtlsAllow(vec!["SHA256:client-2".into()]));

        get(&c)
            .await
            .expect("the retry must recover on a fresh connection");

        assert_eq!(minter.calls(), 2, "exactly one re-mint");

        let cns = srv.client_cns();
        assert!(
            cns.len() >= 2,
            "the retry must have been a NEW handshake, not a re-send on the \
             pooled connection: {cns:?}"
        );
        assert_eq!(
            cns.first().map(String::as_str),
            Some("SHA256:client-1"),
            "the refused identity is the first thing the server saw: {cns:?}"
        );
        assert_eq!(
            cns.iter().filter(|cn| *cn == "SHA256:client-1").count(),
            1,
            "the refused identity handshook exactly ONCE — the 401 arrived on the \
             POOLED connection (not on a fresh dial), and the retry never \
             re-presented it: {cns:?}"
        );
        assert!(
            cns[1..].iter().all(|cn| cn == "SHA256:client-2"),
            "every handshake after the re-mint carries the NEW identity: {cns:?}"
        );
        assert!(
            !c.pooled().iter().any(|k| Arc::ptr_eq(k, &cert_a)),
            "the pool that held the refused connection must be gone, not reused"
        );

        // And the recovery is DURABLE — the property a throwaway retry client
        // would not have given: the next request rides the new pool with no
        // rejection, no mint and no extra dial. (Before the pool purge, the
        // refused connection stayed checked in and poisoned every later request,
        // costing a mint each time.) Stated as the identity invariant rather than
        // as a dial count, for the reason in the doc comment: a throwaway-retry
        // implementation fails BOTH of these — the later request rides the
        // poisoned connection, so the server sees `client-1` a second time and
        // the client pays another mint.
        get(&c).await.unwrap();
        assert_eq!(minter.calls(), 2, "no further mint");
        let cns = srv.client_cns();
        assert_eq!(
            cns.iter().filter(|cn| *cn == "SHA256:client-1").count(),
            1,
            "the refused identity is never presented again: {cns:?}"
        );
        assert!(
            cns[1..].iter().all(|cn| cn == "SHA256:client-2"),
            "later requests ride the recycled pool as the NEW identity: {cns:?}"
        );
    }

    // (d) Single-flight: concurrent resolutions of a missing credential mint once.
    #[tokio::test(flavor = "multi_thread")]
    async fn concurrent_enrollments_mint_exactly_once() {
        let ca = Arc::new(TestCa::new("shed-ca"));
        let srv = spawn_mtls_server(&ca, TlsVersion::Any, false).await;
        let minter = CaMinter::slow(ca.clone());
        let provider = Arc::new(ControlTokenProvider::new("s".into(), minter.clone()));
        let c = client_for(&srv, provider.clone());

        let (a, b, d) = tokio::join!(get(&c), get(&c), get(&c));
        a.unwrap();
        b.unwrap();
        d.unwrap();
        assert_eq!(minter.calls(), 1, "concurrent enrollments must coalesce");
        assert_eq!(minter.csrs().len(), 1, "only one keypair is generated");
    }

    // (f) "No usable credential ⇒ enroll" (Go `4553cc8` parity): a provider that
    // holds NOTHING mints BEFORE the first request — the request must not be sent
    // unauthenticated and rejected first.
    #[tokio::test(flavor = "multi_thread")]
    async fn a_provider_holding_nothing_enrolls_before_the_first_request() {
        let ca = Arc::new(TestCa::new("shed-ca"));
        let srv = spawn_mtls_server(&ca, TlsVersion::Any, false).await;
        let minter = CaMinter::new(ca.clone());
        let provider = Arc::new(ControlTokenProvider::new("s".into(), minter.clone()));
        assert!(provider.cert_resolver().current().is_none());

        let c = client_for(&srv, provider.clone());
        get(&c).await.unwrap();

        assert_eq!(minter.calls(), 1);
        assert_eq!(
            srv.handshake_count(),
            1,
            "exactly one handshake: no rejected unauthenticated attempt first"
        );
    }

    // ---- The create SSE stream takes the SAME re-auth path (FIX 2) ----
    //
    // `create_stream` used to bypass the classifier entirely: it flattened a TLS
    // error and returned, and its 401 handling invalidated a BEARER token —
    // which is `None` in mtls state. A revoked or expired certificate therefore
    // left the stream permanently failing, with the provider still holding the
    // refused credential. The test below drives the stream through one rejection
    // and asserts it recovers EXACTLY once.

    #[derive(Default)]
    struct CreateLog {
        progress: Mutex<Vec<String>>,
        shed: Mutex<Option<String>>,
        error: Mutex<Option<String>>,
    }
    impl CreateSink for CreateLog {
        fn on_progress(&self, message: String) {
            self.progress.lock().unwrap().push(message);
        }
        fn on_complete(&self, shed: crate::models::Shed) {
            *self.shed.lock().unwrap() = Some(shed.name);
        }
        fn on_error(&self, message: String) {
            *self.error.lock().unwrap() = Some(message);
        }
    }

    /// A listener that refuses the FIRST certificate at the TLS layer: the mint
    /// hands out a certificate another CA signed, so the rejection arrives as an
    /// `UnknownCA` alert with no HTTP response at all — the shape the
    /// streams used to flatten and give up on.
    async fn tls_alert_setup() -> (TlsServer, Arc<CaMinter>, Arc<ControlTokenProvider>) {
        let ca = Arc::new(TestCa::new("shed-ca"));
        let srv = spawn_mtls_server(&ca, TlsVersion::Any, false).await;
        let minter = CaMinter::new(ca.clone());
        minter.set_issue(Issue::OtherCa);
        let provider = Arc::new(ControlTokenProvider::new("s".into(), minter.clone()));
        // Enroll NOW, while the mint is the other CA's, so the credential the
        // stream goes out with is already the doomed one. From here the minter
        // issues valid certificates, so the re-mint can recover.
        provider.credential().await.unwrap();
        minter.set_issue(Issue::Certificate);
        (srv, minter, provider)
    }

    /// Extra whole-fixture attempts these two cells take on the ambiguous
    /// "connection was not ready" shape (`authfail.rs`, finding 6).
    ///
    /// Both assert that a TLS-alert rejection is recovered with EXACTLY one
    /// re-mint, and both drive a real TLS 1.3 handshake to get there. When the
    /// post-handshake alert races hyper's dispatch, the transport error carries
    /// no alert at all, so `is_auth_failure` correctly declines to re-mint —
    /// production is right to hand that back rather than spend a mint (on
    /// desktop a needless mint can raise a Touch ID prompt), and `send_authed`
    /// already re-sends once before giving up. A second occurrence in a row
    /// then fails the cell without anything being wrong with it.
    ///
    /// The whole fixture is rebuilt per attempt, not just the request, because
    /// the minter's call count is what these cells assert on: retrying the call
    /// alone would accumulate mints across attempts and break the assertion the
    /// retry exists to protect.
    ///
    /// Sized like the other ambiguous-shape ladders in this workspace: a bound
    /// on a pathological environment, not a latency budget. Measured on this
    /// branch and on `main` at roughly one run in twenty, so twenty attempts
    /// puts an exhausted ladder far below anything that would be noticed.
    const TLS_ALERT_ATTEMPTS: usize = 20;

    #[tokio::test(flavor = "multi_thread")]
    async fn create_recovers_from_a_tls_alert_rejection_exactly_once() {
        for attempt in 0..=TLS_ALERT_ATTEMPTS {
            let (srv, minter, provider) = tls_alert_setup().await;
            let c = client_for(&srv, provider.clone());
            let sink = CreateLog::default();
            let req = crate::models::CreateShedRequest {
                name: "folio".into(),
                ..Default::default()
            };
            c.create_shed(&req, &sink).await;
            // `create_shed` reports through the sink rather than returning, so
            // the ambiguous shape shows up as the error string it logged.
            let logged = sink.error.lock().unwrap().clone();
            if attempt < TLS_ALERT_ATTEMPTS
                && logged
                    .as_deref()
                    .is_some_and(crate::authfail::is_connection_lost_message)
            {
                continue;
            }
            assert_eq!(logged, None, "create must recover");
            assert_eq!(sink.shed.lock().unwrap().as_deref(), Some("folio"));
            assert_eq!(*sink.progress.lock().unwrap(), vec!["building".to_string()]);
            assert_eq!(minter.calls(), 2, "exactly one re-mint");
            return;
        }
        unreachable!("the loop returns or exhausts into the assertions");
    }

    /// A keep-alive listener that authorizes only the LATEST identity, so the
    /// first stream connect is refused with an HTTP 401 on a pooled connection.
    async fn revoked_setup() -> (TlsServer, Arc<CaMinter>, Arc<ControlTokenProvider>, Client) {
        let ca = Arc::new(TestCa::new("shed-ca"));
        let srv = spawn_flip_server(
            &ca,
            ServerAuthMode::MtlsAllow(vec!["SHA256:client-1".into()]),
            false,
        )
        .await;
        let minter = CaMinter::new(ca.clone());
        let provider = Arc::new(ControlTokenProvider::new("s".into(), minter.clone()));
        let c = client_for(&srv, provider.clone());
        // One ordinary request to enroll as client-1 AND pool the connection.
        get(&c).await.unwrap();
        srv.set_mode(ServerAuthMode::MtlsAllow(vec!["SHA256:client-2".into()]));
        (srv, minter, provider, c)
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn create_recovers_from_a_401_rejection_exactly_once() {
        let (_srv, minter, _provider, c) = revoked_setup().await;
        let sink = CreateLog::default();
        let req = crate::models::CreateShedRequest {
            name: "folio".into(),
            ..Default::default()
        };
        c.create_shed(&req, &sink).await;
        assert_eq!(*sink.error.lock().unwrap(), None, "create must recover");
        assert_eq!(sink.shed.lock().unwrap().as_deref(), Some("folio"));
        assert_eq!(minter.calls(), 2, "exactly one re-mint");
    }

    // ---- A stale capture ----
    //
    // A request resolves credential N, and a concurrent mint moves the provider to
    // N+1 before it is sent. Each certificate has a transport of its own, so the
    // capture would present N exactly; it is resolved again before the send instead
    // (N is no longer held), and the refusal of N+1 it then gets is acted on.
    #[tokio::test(flavor = "multi_thread")]
    async fn a_stale_capture_still_invalidates_and_recovers() {
        let ca = Arc::new(TestCa::new("shed-ca"));
        let srv = spawn_flip_server(
            &ca,
            ServerAuthMode::MtlsAllow(vec!["SHA256:client-3".into()]),
            false,
        )
        .await;
        let minter = CaMinter::new(ca.clone());
        let provider = Arc::new(ControlTokenProvider::new("s".into(), minter.clone()));
        let c = client_for(&srv, provider.clone());

        // Credential N (client-1) is captured...
        let Ok(captured) = provider.credential_checked().await else {
            panic!("the first mint resolves");
        };
        assert_eq!(captured.cred.cert_serial, "1");
        // ...and a concurrent mint moves the provider to N+1 (client-2) before this
        // request is dialed.
        provider.invalidate().await;
        let current = provider.credential().await.unwrap();
        assert_eq!(current.cert_serial, "2");

        // The server accepts neither: only client-3, the NEXT mint, is authorized.
        let url = c.build_url(&["api", "info"], &[]).unwrap();
        let sent = c
            .send_authed(GET_TIMEOUT, Resolution::presenting(captured), |http| {
                http.get(url.clone()).timeout(GET_TIMEOUT)
            })
            .await
            .unwrap();

        assert_eq!(
            sent.resp.status().as_u16(),
            200,
            "the rejection of the credential actually transmitted must be acted on"
        );
        assert_eq!(minter.calls(), 3, "one re-mint on top of the two above");
        assert_eq!(
            provider.credential().await.unwrap().cert_serial,
            "3",
            "the refused credential must not still be cached"
        );
    }

    // ---- A renewal that fails (plan 047 U1, review sol 2 / neon 1) ----
    //
    // A certificate still valid is kept and presented when its proactive renewal
    // fails (Go's "presenting something the server might still accept beats presenting
    // nothing", `66abaa9`). One past its expiry is not presented, whatever the failure
    // was: the request is the mint's error and nothing is dialled. The expiry that
    // counts is the leaf's own NotAfter: the bundle here says 2036, the leaf an hour
    // from now.
    #[tokio::test(flavor = "multi_thread")]
    async fn a_valid_certificate_survives_a_failed_renewal_and_an_expired_one_is_not_sent() {
        let ca = Arc::new(TestCa::new("shed-ca"));
        let srv = spawn_mtls_server(&ca, TlsVersion::Any, false).await;
        let minter = FailAfterEnroll::new(CaMinter::new(ca.clone()));
        let start = default_unix_now();
        let clock = Arc::new(std::sync::atomic::AtomicU64::new(start));
        let ticking = clock.clone();
        let provider = Arc::new(
            ControlTokenProvider::new("s".into(), minter.clone())
                .with_now(move || ticking.load(Ordering::SeqCst))
                // Every request is inside the renewal window of the 2036 bundle.
                .with_refresh_window(Duration::from_secs(20 * 365 * 86_400)),
        );
        let c = client_for(&srv, provider.clone());
        get(&c).await.unwrap(); // enrolled as client-1
        minter.set_fail();

        // Still valid: the renewal fails, the certificate is presented.
        get(&c)
            .await
            .expect("a still-valid certificate is kept when its renewal fails");
        assert_eq!(minter.failed_calls(), 1, "the renewal was attempted, once");
        assert_eq!(srv.client_cns(), vec!["SHA256:client-1".to_string()]);
        let accepted = srv.accept_count();

        // Past the leaf's NotAfter (an hour from `start`), the bundle's 2036 aside:
        // the mint fails and there is no survivor, so nothing is dialled.
        clock.store(start + 2 * 3600, Ordering::SeqCst);
        let err = get(&c).await.unwrap_err();
        assert!(err.to_string().contains(MTLS_MINT_DOWN), "{err}");
        assert_eq!(srv.accept_count(), accepted, "nothing was dialled");
        assert!(
            c.credential().await.is_err(),
            "an expired certificate is no survivor"
        );
        assert!(provider.surviving_credential().await.is_none());
    }

    // Plan 047 U1, before every send: a certificate that expires between its resolution
    // and the send is not sent, and the failure says nothing was sent.
    #[tokio::test(flavor = "multi_thread")]
    async fn a_certificate_that_expires_before_the_send_is_not_sent() {
        let ca = Arc::new(TestCa::new("shed-ca"));
        let srv = spawn_mtls_server(&ca, TlsVersion::Any, false).await;
        let minter = CaMinter::new(ca.clone());
        let start = default_unix_now();
        let clock = Arc::new(std::sync::atomic::AtomicU64::new(start));
        let ticking = clock.clone();
        let provider = Arc::new(
            ControlTokenProvider::new("s".into(), minter.clone())
                .with_now(move || ticking.load(Ordering::SeqCst)),
        );
        let c = client_for(&srv, provider.clone());
        let url = c.build_url(&["api", "info"], &[]).unwrap();
        let Ok(resolved) = c.credential().await else {
            panic!("the first mint resolves");
        };
        clock.store(start + 2 * 3600, Ordering::SeqCst);
        let err = c
            .send_authed(GET_TIMEOUT, resolved, |h| h.get(url.clone()))
            .await
            .err()
            .expect("not sent");
        assert!(!err.sent, "refused before anything was dialled");
        assert!(err.to_string().contains("has expired"), "{err}");
        assert_eq!(srv.accept_count(), 0, "nothing was dialled");
    }

    // Plan 047 U1, at adoption: a leaf already past its NotAfter is refused, whatever
    // the bundle's `expires_at` says, and nothing is sent.
    #[tokio::test(flavor = "multi_thread")]
    async fn an_expired_leaf_is_refused_at_adoption() {
        let ca = Arc::new(TestCa::new("shed-ca"));
        let srv = spawn_mtls_server(&ca, TlsVersion::Any, false).await;
        let minter = CaMinter::new(ca.clone());
        minter.set_issue(Issue::ExpiredCertificate);
        let provider = Arc::new(ControlTokenProvider::new("s".into(), minter.clone()));
        let c = client_for(&srv, provider.clone());

        let err = get(&c).await.unwrap_err();
        assert!(err.to_string().contains("already expired"), "{err}");
        assert!(provider.cert_resolver().current().is_none(), "nothing held");
        assert_eq!(srv.accept_count(), 0, "nothing was dialled");
    }

    // Plan 047 U1, review sol 4 / neon 4: a retry the server refuses too is not retried
    // again, and neither the provider nor the pool keeps its certificate.
    #[tokio::test(flavor = "multi_thread")]
    async fn a_refused_retry_is_dropped_from_the_provider_and_the_pool() {
        let ca = Arc::new(TestCa::new("shed-ca"));
        let srv = spawn_flip_server(&ca, ServerAuthMode::MtlsAllow(Vec::new()), false).await;
        let minter = CaMinter::new(ca.clone());
        let provider = Arc::new(ControlTokenProvider::new("s".into(), minter.clone()));
        let c = client_for(&srv, provider.clone());

        let err = get(&c).await.unwrap_err();
        assert!(matches!(err, ShedError::BadStatus(401)), "{err:?}");
        assert_eq!(
            minter.calls(),
            2,
            "the first mint and one re-mint, no third"
        );
        assert!(
            provider.cert_resolver().current().is_none(),
            "the refused retry's certificate is not held"
        );
        assert!(provider.surviving_credential().await.is_none());
        assert!(c.pooled().is_empty(), "no pool keeps a refused certificate");

        // The next request mints again rather than presenting the refused one.
        let _ = get(&c).await;
        assert_eq!(minter.calls(), 4);
    }

    // Review neon r2 3: two callers share a client. B resolved C1 and passed the held
    // check when A sent with C1, was refused and moved to C2. B's pool for C1 is never
    // built again; B is answered with C2 instead.
    #[tokio::test(flavor = "multi_thread")]
    async fn a_refused_certificates_pool_is_never_rebuilt() {
        let ca = Arc::new(TestCa::new("shed-ca"));
        let srv = spawn_flip_server(
            &ca,
            ServerAuthMode::MtlsAllow(vec!["SHA256:client-2".into()]),
            false,
        )
        .await;
        let minter = CaMinter::new(ca.clone());
        let provider = Arc::new(ControlTokenProvider::new("s".into(), minter.clone()));
        let a = client_for(&srv, provider.clone());
        let b = a.clone();
        let Ok(c1) = provider.credential_checked().await else {
            panic!("the first mint resolves");
        };

        get(&a).await.unwrap();
        assert_eq!(minter.calls(), 2, "A was refused C1 and moved to C2");
        let refused = |c: &Client| c.pooled().iter().any(|k| Arc::ptr_eq(k, &c1.certified));
        assert!(!refused(&b));

        // B, past its held check with C1: nothing builds C1's pool again.
        let err = b.presenting(&provider, &c1).unwrap_err();
        assert!(!err.sent);
        assert!(b.transports.for_cert(&c1.certified).unwrap().is_none());
        assert!(!refused(&b), "C1's pool is not rebuilt");

        // B's send from its C1 resolution goes out with C2.
        let url = b.build_url(&["api", "info"], &[]).unwrap();
        let sent = b
            .send_authed(GET_TIMEOUT, Resolution::presenting(c1.clone()), |http| {
                http.get(url.clone()).timeout(GET_TIMEOUT)
            })
            .await
            .unwrap();
        assert_eq!(sent.resp.status().as_u16(), 200);
        assert_eq!(minter.calls(), 2);
        assert!(!refused(&b));
    }

    // Plan 047 U1, review sol 1 / neon 3: a connection carries HTTP only after the
    // pinned server asked for the client certificate and got it. A pinned server that
    // does no client authentication receives no request at all.
    #[tokio::test(flavor = "multi_thread")]
    async fn a_pinned_server_that_does_not_ask_for_the_certificate_receives_nothing() {
        let ca = Arc::new(TestCa::new("shed-ca"));
        let srv = spawn_server(
            &ca,
            ServerOpts {
                no_client_auth: true,
                ..ServerOpts::default()
            },
        )
        .await;
        let minter = CaMinter::new(ca.clone());
        let provider = Arc::new(ControlTokenProvider::new("s".into(), minter.clone()));
        let c = client_for(&srv, provider.clone());

        let err = get(&c).await.unwrap_err();
        assert!(
            err.to_string()
                .contains("did not ask for this client's certificate"),
            "{err}"
        );
        assert!(srv.accept_count() >= 1, "the server was reached");
        assert_eq!(srv.request_count(), 0, "no request was written");
        assert_eq!(minter.calls(), 1, "not a refusal: nothing to re-mint");
    }

    // The pool purge is driven by the INVALIDATION, not by a successful re-mint.
    //
    // A refused certificate leaves every idle pooled connection carrying it (they
    // were all dialed under that identity). Recycling only after a successful
    // re-mint meant a failed one left those connections checked in, ready to
    // re-present the refused certificate on the next request — and the server's
    // `Connection: close` closes only the connection the 401 came back on.
    #[tokio::test(flavor = "multi_thread")]
    async fn a_refused_identity_purges_the_pool_even_when_the_re_mint_fails() {
        let ca = Arc::new(TestCa::new("shed-ca"));
        let srv = spawn_flip_server(
            &ca,
            ServerAuthMode::MtlsAllow(vec!["SHA256:client-1".into()]),
            false, // keep-alive: the refused connection stays pooled
        )
        .await;
        let minter = FailAfterEnroll::new(CaMinter::new(ca.clone()));
        let provider = Arc::new(ControlTokenProvider::new("s".into(), minter.clone()));
        let c = client_for(&srv, provider.clone());

        get(&c).await.unwrap(); // enrolled as client-1, connection pooled
        assert_eq!(c.pooled().len(), 1);

        // The identity is revoked AND the broker can no longer mint.
        srv.set_mode(ServerAuthMode::MtlsAllow(vec!["SHA256:client-2".into()]));
        minter.set_fail();

        let err = get_stable(&c).await.unwrap_err();
        let msg = err.to_string();
        assert!(
            msg.contains(MTLS_MINT_DOWN),
            "the failed re-mint is what the caller hears about: {err:?}"
        );
        assert!(
            c.pooled().is_empty(),
            "the pool holding the refused identity must be gone, re-mint or not"
        );
        assert!(
            provider.cert_resolver().current().is_none(),
            "the refused certificate is withdrawn"
        );
    }

    // Fail-closed: a certificate that does not match the key we generated is
    // never adopted, never presented, and surfaces as an error.
    #[tokio::test(flavor = "multi_thread")]
    async fn a_certificate_for_a_foreign_key_is_refused() {
        let ca = Arc::new(TestCa::new("shed-ca"));
        let srv = spawn_mtls_server(&ca, TlsVersion::Any, false).await;
        let minter = CaMinter::foreign(ca.clone());
        let provider = Arc::new(ControlTokenProvider::new("s".into(), minter.clone()));
        let c = client_for(&srv, provider.clone());

        let err = get_stable(&c).await.unwrap_err();
        // Nothing usable was ever adopted, so nothing is sent (plan 047 U1): the
        // error the caller sees is WHY there is nothing to present, and the listener
        // sees no connection at all.
        assert!(provider.cert_resolver().current().is_none());
        let msg = err.to_string();
        assert!(
            msg.contains("minted client certificate unusable"),
            "the adoption failure must lead: {err:?}"
        );
        assert_eq!(srv.accept_count(), 0, "nothing was dialled");
        assert!(provider.credential().await.is_err());
    }

    // ---- plan 037 A23: a held-user refusal sends nothing, and backs off ----

    /// Signs the provider's CSR for whichever user it is set to, with the same
    /// `SHA256:client-<n>` names as [`CaMinter`].
    struct UserCaMinter {
        ca: Arc<TestCa>,
        user: Mutex<TestUser>,
        calls: AtomicUsize,
    }

    impl UserCaMinter {
        fn new(ca: Arc<TestCa>, user: &str) -> Arc<Self> {
            Arc::new(Self {
                ca,
                user: Mutex::new(TestUser::named(user)),
                calls: AtomicUsize::new(0),
            })
        }
        fn set_user(&self, user: &str) {
            *self.user.lock().unwrap() = TestUser::named(user);
        }
        fn calls(&self) -> usize {
            self.calls.load(Ordering::SeqCst)
        }
    }

    #[async_trait::async_trait]
    impl TokenMinter for UserCaMinter {
        async fn mint_credential(
            &self,
            _server: &str,
            req: &CredentialRequest,
        ) -> Result<MintedCertificate, ShedError> {
            let n = self.calls.fetch_add(1, Ordering::SeqCst) + 1;
            let der = BASE64.decode(req.csr_base64().as_bytes()).unwrap();
            let user = self.user.lock().unwrap().clone();
            let (pem, serial) = self.ca.sign_csr_for(
                &der,
                &format!("SHA256:client-{n}"),
                "control",
                n as u64,
                // The leaf ends when the bundle says (the tests' clocks run there).
                (
                    std::time::SystemTime::now() - Duration::from_secs(3600),
                    std::time::UNIX_EPOCH + Duration::from_secs(4_102_444_800),
                ),
                &user,
            );
            Ok(MintedCertificate {
                cert_pem: pem,
                serial,
                expires_at_unix: Some(4_102_444_800),
            })
        }
    }

    /// The refusal the provider builds for server "s", held to pat, issued admin.
    fn admin_refusal() -> String {
        crate::token::held_user_refusal(
            "s",
            Some("pat"),
            &crate::certuser::CertUser::Named("admin".into()),
        )
        .unwrap()
    }

    fn assert_the_refusal_alone(r: Result<Vec<u8>, ShedError>) {
        match r {
            Err(ShedError::Config(m)) => assert_eq!(m, admin_refusal(), "the refusal alone"),
            other => panic!("want the held-user refusal, got {other:?}"),
        }
    }

    /// A refused mint makes no connection at all: every request in a row gets the
    /// refusal alone (no transport error after it), the server's listener accepts
    /// nothing, and the server is asked for one certificate inside the first wait.
    /// Once the server issues the held user's certificate again, the first request
    /// after the wait is sent with it and works.
    #[tokio::test(flavor = "multi_thread")]
    async fn a_held_user_refusal_sends_nothing_and_backs_off() {
        let ca = Arc::new(TestCa::new("shed-ca"));
        let srv = spawn_mtls_server(&ca, TlsVersion::Any, false).await;
        let minter = UserCaMinter::new(ca.clone(), "admin");
        let clock = crate::token::TestClock::new();
        let provider = Arc::new(
            clock.on(ControlTokenProvider::new("s".into(), minter.clone())
                .with_held_user(Some("pat".into()))),
        );
        let c = client_for(&srv, provider.clone());

        for _ in 0..6 {
            assert_the_refusal_alone(get(&c).await);
        }
        assert_eq!(minter.calls(), 1, "one enrolment inside the first wait");
        assert_eq!(srv.accept_count(), 0, "no connection was made");

        // The server issues pat's certificate again: recovered after the wait.
        minter.set_user("pat");
        clock.advance(std::time::Duration::from_secs(1));
        assert_eq!(get(&c).await.unwrap(), b"{\"ok\":true}");
        assert_eq!(minter.calls(), 2);
        assert_eq!(srv.client_cns(), vec!["SHA256:client-2".to_string()]);
    }

    /// The live-run shape: pat's certificate is refused by the server, and the re-mint
    /// is refused by the held-user rule. The caller gets the refusal alone, and later
    /// requests make no connection while the backoff lasts.
    #[tokio::test(flavor = "multi_thread")]
    async fn a_refused_re_mint_is_the_refusal_alone_and_later_requests_send_nothing() {
        let ca = Arc::new(TestCa::new("shed-ca"));
        let srv = spawn_flip_server(
            &ca,
            ServerAuthMode::MtlsAllow(vec!["SHA256:client-1".into()]),
            false,
        )
        .await;
        let minter = UserCaMinter::new(ca.clone(), "pat");
        let clock = crate::token::TestClock::new();
        let provider = Arc::new(
            clock.on(ControlTokenProvider::new("s".into(), minter.clone())
                .with_held_user(Some("pat".into()))),
        );
        let c = client_for(&srv, provider.clone());
        get(&c).await.unwrap(); // pat's client-1, pooled

        // pat leaves the server's list; the server would now issue admin's.
        srv.set_mode(ServerAuthMode::MtlsAllow(Vec::new()));
        minter.set_user("admin");
        assert_the_refusal_alone(get_stable(&c).await);
        assert_eq!(minter.calls(), 2);
        let accepted = srv.accept_count();
        for _ in 0..5 {
            assert_the_refusal_alone(get(&c).await);
        }
        assert_eq!(minter.calls(), 2, "no enrolment inside the wait");
        assert_eq!(srv.accept_count(), accepted, "and no connection");
    }

    /// An expired held certificate is no survivor of a held-user refusal (plan 037 A25):
    /// pat's certificate is held, the server issues admin's, and inside the refusal's
    /// wait pat's certificate is still sent one second before its expiry, and past its
    /// expiry nothing is sent at all: the error is the refusal alone.
    #[tokio::test(flavor = "multi_thread")]
    async fn an_expired_held_certificate_is_not_presented_after_a_held_user_refusal() {
        // UserCaMinter's certificates expire at this unix second.
        const EXPIRY: u64 = 4_102_444_800;
        let ca = Arc::new(TestCa::new("shed-ca"));
        // close_after_each: every request handshakes, so what it presents is seen.
        let srv = spawn_mtls_server(&ca, TlsVersion::Any, true).await;
        let minter = UserCaMinter::new(ca.clone(), "pat");
        const START: u64 = EXPIRY - 10 * 24 * 3600;
        let clock = crate::token::TestClock::at_wall_ms(START * 1000);
        let provider = Arc::new(
            clock.on(ControlTokenProvider::new("s".into(), minter.clone())
                .with_held_user(Some("pat".into()))),
        );
        let c = client_for(&srv, provider.clone());
        get(&c).await.unwrap(); // pat's client-1
        assert_eq!(srv.client_cns(), vec!["SHA256:client-1".to_string()]);

        // The server now issues admin's. One second before pat's certificate expires
        // (inside its refresh window, so the request asks for a new one): refused, and
        // the request is still sent with pat's certificate.
        minter.set_user("admin");
        clock.set_wall_forward(std::time::Duration::from_secs(EXPIRY - 1 - START));
        assert_eq!(get(&c).await.unwrap(), b"{\"ok\":true}");
        assert_eq!(minter.calls(), 2, "refused once: the wait starts");
        assert_eq!(
            srv.client_cns(),
            vec!["SHA256:client-1".to_string(), "SHA256:client-1".to_string()],
            "sent with pat's certificate"
        );

        // Past its expiry, inside the same wait: nothing is sent.
        clock.set_wall_forward(std::time::Duration::from_secs(2));
        let accepted = srv.accept_count();
        for _ in 0..3 {
            assert_the_refusal_alone(get(&c).await);
        }
        assert_eq!(minter.calls(), 2, "no enrolment inside the wait");
        assert_eq!(srv.accept_count(), accepted, "no connection was made");
    }
}
