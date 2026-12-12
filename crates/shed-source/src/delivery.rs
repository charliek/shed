//! The delivery stream client (plan 039 §3.1 and §3.7, commit 2): one machine source's
//! side of the provision contract's transport (`tests/provision-contract/v2/CONTRACT.md`,
//! section 3) against one shed-server.
//!
//! * `GET /api/delivery/requests` with the machine headers and the credential the
//!   [`StreamCredentials`] provide (the credentials-scope client certificate on an `mtls`
//!   server; nothing on an open one), held open; its `X-Shed-Delivery-Stream` id is kept
//!   for the stream's life.
//! * Each `request` event is read with `shed_provision`'s framing
//!   ([`shed_provision::stream::EventReader`], [`shed_provision::stream::read_event`]) and
//!   handed to the caller's [`Answerer`]; its answer is posted to
//!   `POST /api/delivery/requests/{id}` naming that stream.
//! * **A request dies with its stream.** An answer that is not on its way when the stream
//!   ends is dropped, never posted on a later stream; the server failed that request when
//!   the stream ended, and it is not replayed. An answer past its request's deadline is
//!   dropped too.
//! * When a stream ends (or is refused) a new one is opened after a wait, the reconnect
//!   rules of the broker's bus written out afresh ([`next_backoff`]): 1 s, doubled after
//!   each stream that failed or held under 60 s, at most 30 s, back to 1 s after one that
//!   held 60 s, and never less than a `429`'s `Retry-After`. A stream's response headers
//!   are waited for 30 s; a stream that then hears nothing (not even the 15-second
//!   keepalive) for 45 seconds is taken as dead.
//! * **One certificate per stream.** The stream and every answer it carries present the
//!   certificate the stream was opened with: each stream has a transport of its own whose
//!   identity is fixed when it opens. A `401` (on the stream or on an answer) marks the
//!   credential refused and ends the stream. When the credential needs renewing
//!   ([`StreamCredentials::needs_refresh`], checked on a timer) one renewal runs beside
//!   the stream, which ends only once another certificate is armed or its own is no
//!   longer held; a renewal that fails leaves it open.
//!   Either way its pending requests die with it, as the contract says, and the next
//!   stream opens with the new certificate. An answer is never re-sent on another
//!   identity.
//! * **Plain HTTP only on loopback.** A server in open mode listens on loopback only, so
//!   an `http://` server must be a loopback address (`127.0.0.0/8`, `::1`, or `localhost`
//!   resolving only to loopback); anything else must be `https://` with a pinned
//!   certificate fingerprint. Every mode, test mode included.
//!
//! * **The account service is a settled state** (plan 040 §3.9, plan 042 §3.7). On a
//!   directory server the account service, not a machine, answers for a directory user
//!   until they bind a machine, and the stream route refuses `409 SOURCE_IS_SERVICE`.
//!   That is no failure to retry: the client stops reconnecting
//!   ([`StreamState::Service`]) and asks again only when its [`SourceCheck`] (the shell's
//!   `GET /api/sources`, which needs the control scope this client does not hold) says
//!   the service no longer answers ([`ServiceCheck::NotService`]: the stream opens
//!   again), or that the server allows a machine and does not know this one
//!   ([`ServiceCheck::Present`]: ONE stream attempt, which the server remembers and
//!   refuses, then settled again). It checks every [`SERVICE_RECHECK`] while the last
//!   check said explicitly that no machine may answer there (`machine_source: refused`)
//!   (and always with no check, when the stream itself is tried again), every
//!   [`MACHINE_RECHECK`] otherwise (machines allowed, or a document that does not say,
//!   from a server older than plan 042, and before any check has said), and whenever the
//!   server list changes. A presentation that fails
//!   before the server admits it goes back to the checks (after any `Retry-After`), not
//!   to the backoff. A wake ([`DeliveryClient::with_wake`], after this machine was made
//!   the source) opens a settled stream or cuts a backoff short at once (but never
//!   before a `429`'s `Retry-After`: it is kept until then), and leaves a stream the
//!   server admitted alone.
//!
//! [`StreamStatus`] is what a shell shows: a state, a last error CLASS (never a server's
//! message or a value), and counters. An answer's refusal is reported by the contract's
//! closed lists of codes and rule names only ([`known_code`], [`known_rule`]): anything
//! else a server sends there is `unknown`.

use std::future::Future;
use std::pin::Pin;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use futures_util::StreamExt as _;
use rustls::sign::CertifiedKey;
use serde::Serialize;
use shed_core::tls::ClientCertResolver;
use shed_provision::stream::{read_event, EventReader, StreamItem};
use shed_provision::{Answer, Request};
use tokio::sync::watch;
use tokio::task::JoinSet;
use tokio::time::Instant;

use crate::machine::{self, MachineIdentity};
use crate::target::ServerTarget;

/// The stream route.
pub const STREAM_PATH: &str = "/api/delivery/requests";
/// The answer route's prefix; the request id follows.
pub const ANSWER_PATH_PREFIX: &str = "/api/delivery/requests/";
/// The stream's id, on the stream's `200` and on every answer.
pub const HEADER_STREAM: &str = "X-Shed-Delivery-Stream";
/// This machine's id (32 lowercase hex digits).
pub const HEADER_MACHINE_ID: &str = "X-Shed-Machine-Id";
/// This machine's display name, percent-encoded UTF-8.
pub const HEADER_MACHINE_NAME: &str = "X-Shed-Machine-Name";
/// The versions this machine speaks, sent on the stream's `GET` only.
pub const HEADER_VERSIONS: &str = shed_provision::limits::HEADER_VERSIONS;
/// The version the server gave the stream, on its `200` (exactly `3` on a v3 stream).
pub const HEADER_VERSION: &str = shed_provision::limits::HEADER_VERSION;
/// The provider name of the client's own problems.
pub const CLIENT_PROVIDER: &str = "delivery";

/// The reconnect floor.
pub const MIN_BACKOFF: Duration = Duration::from_secs(1);
/// The reconnect ceiling.
pub const MAX_BACKOFF: Duration = Duration::from_secs(30);
/// A stream held this long resets the wait to the floor.
pub const HELD_RESET: Duration = Duration::from_secs(60);
/// The longest `Retry-After` honoured: a larger one is waited out as this.
pub const MAX_RETRY_AFTER: Duration = Duration::from_secs(600);
/// A stream that hears nothing for this long is dead (three missed keepalives).
pub const STREAM_SILENCE: Duration = Duration::from_secs(45);
/// How long a stream's response headers are waited for.
pub const HEADER_TIMEOUT: Duration = Duration::from_secs(30);
/// How often an open stream asks whether its credential needs renewing.
pub const REFRESH_CHECK: Duration = Duration::from_secs(30);
/// One answer POST's bound, from send to the response's end.
pub const ANSWER_TIMEOUT: Duration = Duration::from_secs(30);
/// How often a server whose stream was refused `SOURCE_IS_SERVICE` is checked again
/// where the server says no machine may answer (`machine_source: refused`).
pub const SERVICE_RECHECK: Duration = Duration::from_secs(300);
/// How often it is checked otherwise: while the server allows a machine to answer for
/// the user (plan 042 §3.7), so a bind made elsewhere (the CLI, an admin) connects the
/// stream, and a server that forgot this machine is presented to, within this; and
/// while its document does not say (a server older than plan 042), so one upgraded
/// under a running app is noticed within this too.
pub const MACHINE_RECHECK: Duration = Duration::from_secs(30);
/// How much of a refusal's body is read.
const MAX_ERROR_BODY: usize = 4 << 10;

/// What a re-check of a server settled on the account service found.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ServiceCheck {
    /// The account service still answers for the user there, and the server does not say
    /// whether a machine may (no `machine_source`: a server older than plan 042, or a
    /// refusal with no document): stay settled, checking every
    /// [`Timing::machine_recheck`], so an upgrade that allows a machine is noticed soon.
    /// Nothing here offers to take over from the service.
    Service,
    /// The account service still answers, and the server says no machine may
    /// (`machine_source: refused`, the remote backend): stay settled, checking every
    /// [`Timing::service_recheck`].
    Refused,
    /// The account service still answers, a machine of the user's may be bound there
    /// instead, and the server knows this one: stay settled, checking every
    /// [`Timing::machine_recheck`].
    Allowed,
    /// As [`Self::Allowed`], but the server does not know this machine (it was upgraded
    /// under a running app, or evicted it): make ONE stream attempt, which the server
    /// remembers and refuses, then settle again.
    Present,
    /// It no longer does (a machine answers, or nobody yet): open the stream again.
    NotService,
    /// It no longer does because a machine of the user's is bound over it, where machines
    /// are allowed (a person's document with a `fallback`): open the stream again, and
    /// keep the shorter clock for when the service answers again.
    MachineBound,
    /// The check could not tell (the server could not be reached or read): stay
    /// settled and ask at the next re-check.
    Unknown,
}

impl ServiceCheck {
    /// What the document this answer was read from said of machines on the server:
    /// allowed (`Allowed`, `Present`, `MachineBound`), refused (`Refused`), or nothing
    /// (`Service` and `NotService`: no `machine_source`, a server older than the route;
    /// and `Unknown`, nothing read). Every answer but `Unknown` sets the re-check's clock
    /// to this ([`Self::read_something`]).
    pub fn machines_allowed(self) -> Option<bool> {
        match self {
            ServiceCheck::Allowed | ServiceCheck::Present | ServiceCheck::MachineBound => {
                Some(true)
            }
            ServiceCheck::Refused => Some(false),
            ServiceCheck::Service | ServiceCheck::NotService | ServiceCheck::Unknown => None,
        }
    }

    /// Whether the check read an answer from the server (anything but `Unknown`, which
    /// leaves the clock as the last answer set it).
    pub fn read_something(self) -> bool {
        self != ServiceCheck::Unknown
    }
}

/// A [`SourceCheck`]'s answer.
pub type CheckFuture = Pin<Box<dyn Future<Output = ServiceCheck> + Send>>;

/// Asks whether the account service still answers for this user on the server the
/// stream reads from (its current target: name and endpoint), through the shell's
/// `GET /api/sources` on a control-scope client for that same endpoint.
pub type SourceCheck = Arc<dyn Fn(&ServerTarget) -> CheckFuture + Send + Sync>;

/// The wait before the next stream: the floor after a stream that held
/// [`HELD_RESET`] (or before any), else double the last wait, at most [`MAX_BACKOFF`];
/// never less than `retry_after`. The contract's schedule, as the reference source has it.
pub fn next_backoff(
    timing: &Timing,
    last: Option<Duration>,
    held: Duration,
    retry_after: Option<Duration>,
) -> Duration {
    let wait = match last {
        Some(last) if held < timing.held_reset => (last * 2).min(timing.max_backoff),
        _ => timing.min_backoff,
    };
    wait.max(retry_after.unwrap_or_default())
}

/// The client's clocks: [`Timing::default`] is the contract's; tests shorten them.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Timing {
    pub min_backoff: Duration,
    pub max_backoff: Duration,
    pub held_reset: Duration,
    pub silence: Duration,
    pub answer_timeout: Duration,
    pub header_timeout: Duration,
    pub refresh_check: Duration,
    /// How often a server settled on the account service is checked again where the
    /// server says no machine may answer.
    pub service_recheck: Duration,
    /// How often it is checked otherwise (machines may answer there, the server does not
    /// say, or no check has said yet); never longer than `service_recheck`.
    pub machine_recheck: Duration,
}

impl Default for Timing {
    fn default() -> Self {
        Timing {
            min_backoff: MIN_BACKOFF,
            max_backoff: MAX_BACKOFF,
            held_reset: HELD_RESET,
            silence: STREAM_SILENCE,
            answer_timeout: ANSWER_TIMEOUT,
            header_timeout: HEADER_TIMEOUT,
            refresh_check: REFRESH_CHECK,
            service_recheck: SERVICE_RECHECK,
            machine_recheck: MACHINE_RECHECK,
        }
    }
}

impl Timing {
    /// The wait before the next re-check of a settled stream: `machine_recheck` (at most
    /// `service_recheck`) while machines may answer there or the last answer did not say
    /// (`allowed` `None`), `service_recheck` once a check said explicitly they may not. A
    /// client with no check waits `service_recheck` (its `settle`).
    pub fn recheck(&self, allowed: Option<bool>) -> Duration {
        match allowed {
            Some(false) => self.service_recheck,
            _ => self.machine_recheck.min(self.service_recheck),
        }
    }
}

/// Answers the requests a stream carries. Called once per request, on a task of its
/// own; `None` leaves the request unanswered (it ends at its deadline).
#[async_trait::async_trait]
pub trait Answerer: Send + Sync + 'static {
    /// The answer to `request` from the server named `server`.
    async fn answer(&self, server: &str, request: Request) -> Option<Answer>;

    /// What became of an answer this answerer gave: posted (and how the server took
    /// it), or dropped. Default: nothing.
    fn outcome(&self, server: &str, request_id: &str, outcome: &AnswerOutcome) {
        let _ = (server, request_id, outcome);
    }
}

/// What became of one answer.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(tag = "outcome", rename_all = "snake_case")]
pub enum AnswerOutcome {
    /// `204`.
    Accepted,
    /// `409 already_answered`: an earlier post of this answer was taken.
    AlreadyAnswered,
    /// Another refusal: its status, its `error.code`, and an `answer_refused`'s rule.
    Refused {
        status: u16,
        code: String,
        #[serde(skip_serializing_if = "Option::is_none")]
        rule: Option<String>,
    },
    /// The post failed before a response.
    Failed { class: ErrorClass },
    /// Not posted: the stream it came on had ended.
    DroppedStreamEnded,
    /// Not posted: its deadline had passed.
    DroppedDeadline,
}

/// The credential a server's stream and answers authenticate with.
#[async_trait::async_trait]
pub trait StreamCredentials: Send + Sync {
    /// Make the credential ready for a new stream, minting when it must (plan 047 U6:
    /// a readiness call; the credential is the certificate it leaves armed).
    async fn ready(&self) -> Result<(), String>;
    /// The client certificate [`Self::ready`] left armed, presented by the stream about
    /// to open and every answer on it; `None` presents none.
    fn certificate(&self) -> Option<Arc<CertifiedKey>>;
    /// The server refused the credential (a `401`): the next [`Self::ready`] mints.
    fn refused(&self);
    /// Whether the credential is due for renewal (its refresh window, or a refusal): an
    /// open stream runs one renewal beside it, and ends only once another certificate
    /// is armed ([`Self::certificate`] changed) or its own is no longer held. Default:
    /// never.
    fn needs_refresh(&self) -> bool {
        false
    }
    /// Whether a stream may open only with a certificate (an `mtls` server, plan 047
    /// U1): such a credential is used only at a pinned https URL, and a stream that
    /// finds none held after [`Self::ready`] ends before its connection is built.
    /// Default: no (nothing is presented, by design).
    fn requires_certificate(&self) -> bool {
        false
    }
}

/// No credential: an open server (plain HTTP on loopback) asks for none.
pub struct NoCredentials;

#[async_trait::async_trait]
impl StreamCredentials for NoCredentials {
    async fn ready(&self) -> Result<(), String> {
        Ok(())
    }
    fn certificate(&self) -> Option<Arc<CertifiedKey>> {
        None
    }
    fn refused(&self) {}
}

/// Where a server's stream stands.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Default)]
#[serde(rename_all = "snake_case")]
pub enum StreamState {
    /// No stream yet.
    #[default]
    Connecting,
    /// A stream is open.
    Connected,
    /// Another machine is this user's bound source on the server (`SOURCE_NOT_BOUND`).
    NotBound,
    /// The server says this machine holds a stream already (`SOURCE_DUPLICATE_STREAM`).
    Duplicate,
    /// The account service answers for this user on the server (`SOURCE_IS_SERVICE`):
    /// no stream is held, and none is tried until a re-check finds otherwise.
    Service,
    /// The last attempt failed for another reason ([`StreamStatus::last_error`]).
    Offline,
    /// Stopped (shutdown, or the server left the config).
    Stopped,
}

/// Why the last stream ended or was refused: a class, never the server's words.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum ErrorClass {
    /// The connection failed or broke.
    Transport,
    /// The stream heard nothing for the silence bound.
    Silent,
    /// The server ended the stream.
    Closed,
    /// `401`: the credential was refused (the next attempt mints).
    Unauthorized,
    /// No credential could be made ready (a mint failed).
    Credentials,
    /// `403 SOURCE_NOT_BOUND`.
    NotBound,
    /// `409 SOURCE_DUPLICATE_STREAM`.
    Duplicate,
    /// `409 SOURCE_IS_SERVICE`: the account service answers for this user there.
    SourceIsService,
    /// `429 SOURCE_RATE_LIMITED`.
    RateLimited,
    /// `403 SOURCE_MACHINE_ID_REQUIRED`.
    MachineIdRequired,
    /// Another `403` (a service client, a script key).
    Forbidden,
    /// `404`: the server has no delivery routes (older than delivery).
    Unsupported,
    /// `503`: delivery is not running on the server.
    Unavailable,
    /// Any other status.
    BadStatus,
    /// The stream broke the contract's framing or named no valid stream id.
    Protocol,
    /// This client could not be built for the server (its URL or pin): plain HTTP to a
    /// host that is not loopback, `https` with no pin, or no URL at all.
    Config,
    /// The stream was ended to renew its credential (not a failure).
    Rotated,
}

/// The contract's error codes, and the API's own codes the two delivery routes answer.
/// Anything else a server sends is reported as `unknown`.
pub const KNOWN_CODES: &[&str] = &[
    "unknown_request",
    "already_answered",
    "deadline_passed",
    "not_stream_owner",
    "answer_refused",
    "UNAUTHORIZED",
    "FORBIDDEN",
    "SOURCE_MACHINE_ID_REQUIRED",
    "SOURCE_RATE_LIMITED",
    "SOURCE_NOT_BOUND",
    "SOURCE_DUPLICATE_STREAM",
    "SOURCE_IS_SERVICE",
    "DELIVERY_DISABLED",
    "INTERNAL_ERROR",
    "INVALID_REQUEST",
    "REQUEST_TOO_LARGE",
];

/// What every server-supplied code or rule outside the closed lists is reported as.
pub const UNKNOWN: &str = "unknown";

/// `code` if it is one of [`KNOWN_CODES`], else [`UNKNOWN`] (empty stays empty).
pub fn known_code(code: &str) -> String {
    if code.is_empty() {
        String::new()
    } else if KNOWN_CODES.contains(&code) {
        code.to_string()
    } else {
        UNKNOWN.to_string()
    }
}

/// `rule` if it is one of the contract's answer rule names, else [`UNKNOWN`].
pub fn known_rule(rule: &str) -> String {
    match shed_provision::Rule::from_name(rule) {
        Some(r) if shed_provision::ANSWER_RULES.contains(&r) => r.as_str().to_string(),
        _ => UNKNOWN.to_string(),
    }
}

impl ErrorClass {
    fn state(self) -> StreamState {
        match self {
            ErrorClass::NotBound => StreamState::NotBound,
            ErrorClass::Duplicate => StreamState::Duplicate,
            ErrorClass::SourceIsService => StreamState::Service,
            ErrorClass::Rotated => StreamState::Connecting,
            _ => StreamState::Offline,
        }
    }
}

/// A server's stream, for a shell: no value, no server message.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Default)]
pub struct StreamStatus {
    pub state: StreamState,
    /// When `state` last changed (RFC 3339, UTC).
    pub since: String,
    /// Why the last stream ended or was refused.
    pub last_error: Option<ErrorClass>,
    /// Streams opened.
    pub streams: u64,
    /// Requests read.
    pub requests: u64,
    /// `request` events that did not parse (not answered).
    pub unreadable: u64,
    /// Answers the server took (`204`, or `409 already_answered`).
    pub answered: u64,
    /// Answers the server refused, or whose post failed.
    pub refused: u64,
    /// Answers not posted: their stream ended, or their deadline passed.
    pub dropped: u64,
    /// Re-checks made while settled on the account service.
    pub service_checks: u64,
    /// The delivery version the last stream the server admitted was given (`3` when its
    /// `200` said exactly `X-Shed-Delivery-Version: 3`, else `2`); `0` before one.
    /// Informational: every answer is in its own request's version.
    pub version: u32,
    /// The last wake asked for ([`crate::tasks::SourceTasks::restart`]); not shown.
    #[serde(skip)]
    pub wake_asked: u64,
    /// The wake the attempt under way (or the last one) answers; not shown.
    #[serde(skip)]
    pub wake_attempt: u64,
    /// The last wake answered: an attempt made for it has resolved (refused, failed or
    /// admitted), or a stream the server admitted held it. Not shown.
    #[serde(skip)]
    pub wake_done: u64,
}

/// A status shared between a stream's task and its readers.
pub type SharedStatus = Arc<Mutex<StreamStatus>>;

/// A fresh status, in `Connecting`.
pub fn new_status() -> SharedStatus {
    Arc::new(Mutex::new(StreamStatus {
        since: crate::time::now_rfc3339(),
        ..StreamStatus::default()
    }))
}

fn set_state(status: &SharedStatus, state: StreamState, error: Option<ErrorClass>) {
    let mut s = status.lock().unwrap_or_else(|e| e.into_inner());
    if s.state != state {
        s.state = state;
        s.since = crate::time::now_rfc3339();
    }
    if error.is_some() || state == StreamState::Connected {
        s.last_error = error;
    }
}

fn bump(status: &SharedStatus, f: impl FnOnce(&mut StreamStatus)) {
    f(&mut status.lock().unwrap_or_else(|e| e.into_inner()));
}

/// How this machine's name travels in [`HEADER_MACHINE_NAME`]: UTF-8, every byte that
/// is not an RFC 3986 unreserved character as `%XX` (the bus's encoding).
pub fn percent_encode_name(name: &str) -> String {
    let mut out = String::with_capacity(name.len());
    for b in name.bytes() {
        if b.is_ascii_alphanumeric() || matches!(b, b'-' | b'.' | b'_' | b'~') {
            out.push(b as char);
        } else {
            out.push_str(&format!("%{b:02X}"));
        }
    }
    out
}

/// Resolves, with its value, when `wake` holds a change not yet seen (marking it seen);
/// never without one.
async fn woken(wake: &mut Option<watch::Receiver<u64>>) -> u64 {
    if let Some(w) = wake.as_mut() {
        if w.changed().await.is_ok() {
            return *w.borrow_and_update();
        }
    }
    std::future::pending::<u64>().await
}

/// Waits until `until` (a `429`'s `Retry-After` deadline) for a wake that came before
/// it: the wake is kept and answered once the deadline passes. At once with no deadline
/// or one already past; false at shutdown.
async fn hold_until(until: Option<Instant>, shutdown: &watch::Receiver<bool>) -> bool {
    let Some(d) = until.filter(|d| Instant::now() < *d) else {
        return true;
    };
    let mut sd = shutdown.clone();
    tokio::select! {
        _ = sd.wait_for(|v| *v) => false,
        _ = tokio::time::sleep_until(d) => true,
    }
}

/// What a settled stream's wait listens to besides the shutdown.
struct Waits<'a> {
    recheck: &'a mut Option<watch::Receiver<u64>>,
    wake: &'a mut Option<watch::Receiver<u64>>,
    /// No automatic check before this long from now (a refused presentation's
    /// `Retry-After`), whatever else wakes the wait; a wake is kept until then.
    floor: Option<Duration>,
}

/// How a settled stream's wait ended.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Settled {
    /// The account service no longer answers: open the stream again.
    Open,
    /// The server should meet this machine: one attempt, then settled again.
    Present,
    /// A wake (its value): open the stream at once, for that wake.
    Woken(u64),
    /// Shutdown.
    Shutdown,
}

/// How one stream ended.
#[derive(Debug)]
struct StreamEnd {
    /// `None`: shutdown.
    class: Option<ErrorClass>,
    /// The server admitted the stream (a `200` with a stream id) before it ended.
    admitted: bool,
    held: Duration,
    retry_after: Option<Duration>,
    /// Ended because another certificate was adopted ([`ErrorClass::Rotated`] with a new
    /// one armed): the reconnect starts from the floor. A stream whose certificate was
    /// withdrawn with none adopted backs off as any failure does.
    renewed: bool,
}

impl StreamEnd {
    fn shutdown() -> Self {
        StreamEnd {
            class: None,
            admitted: false,
            held: Duration::ZERO,
            retry_after: None,
            renewed: false,
        }
    }
    fn refused(class: ErrorClass) -> Self {
        StreamEnd {
            class: Some(class),
            admitted: false,
            held: Duration::ZERO,
            retry_after: None,
            renewed: false,
        }
    }
}

/// Whether two readings of the armed certificate are the same one (both none, or the
/// same key).
fn same_certificate(a: &Option<Arc<CertifiedKey>>, b: &Option<Arc<CertifiedKey>>) -> bool {
    match (a, b) {
        (None, None) => true,
        (Some(a), Some(b)) => Arc::ptr_eq(a, b),
        _ => false,
    }
}

/// Looks a host name up: the addresses it resolves to on `port`.
pub type HostLookup<'a> = &'a dyn Fn(&str, u16) -> std::io::Result<Vec<std::net::SocketAddr>>;

/// The system's lookup.
fn system_lookup(host: &str, port: u16) -> std::io::Result<Vec<std::net::SocketAddr>> {
    use std::net::ToSocketAddrs as _;
    Ok((host, port).to_socket_addrs()?.collect())
}

/// The loopback addresses `url`'s host is, when it is loopback: an IP literal in
/// `127.0.0.0/8` or `::1` as it is, or `localhost` when every address `lookup` gives it
/// is loopback (those addresses, which the transport then connects to, never looking
/// the name up again). `None` for anything else.
pub fn loopback_addrs(
    url: &reqwest::Url,
    lookup: HostLookup<'_>,
) -> Option<Vec<std::net::SocketAddr>> {
    let host = url.host_str()?;
    let port = url.port_or_known_default().unwrap_or(80);
    let bare = host.trim_start_matches('[').trim_end_matches(']');
    if let Ok(ip) = bare.parse::<std::net::IpAddr>() {
        return ip
            .is_loopback()
            .then(|| vec![std::net::SocketAddr::new(ip, port)]);
    }
    if !host.eq_ignore_ascii_case("localhost") {
        return None;
    }
    let addrs = lookup(host, port).ok()?;
    (!addrs.is_empty() && addrs.iter().all(|a| a.ip().is_loopback())).then_some(addrs)
}

/// Whether `url`'s host is loopback ([`loopback_addrs`] with the system's lookup).
pub fn loopback_host(url: &reqwest::Url) -> bool {
    loopback_addrs(url, &system_lookup).is_some()
}

/// How a server is reached.
#[derive(Debug, Clone)]
enum Endpoint {
    /// `https`, with the server's pinned fingerprint.
    Tls { pin: String },
    /// Plain `http` on loopback: no proxy ever, and a host name connects only to the
    /// loopback addresses it was validated with.
    Loopback {
        host: String,
        addrs: Vec<std::net::SocketAddr>,
    },
}

/// The transport a stream (and its answers) uses, presenting exactly `cert` on `https`
/// (the stream's certificate, fixed for its life). With a certificate, a connection
/// carries HTTP only after the pinned server asked for and received it (plan 047 U1,
/// [`shed_core::tls::presenting_client_builder`]): the stream's GET and every answer's
/// POST alike.
fn transport(
    endpoint: &Endpoint,
    cert: Option<Arc<CertifiedKey>>,
) -> Result<reqwest::Client, String> {
    let builder = match (endpoint, cert) {
        (Endpoint::Tls { pin }, Some(cert)) => {
            shed_core::tls::presenting_client_builder(pin, cert).map_err(|e| e.to_string())?
        }
        (Endpoint::Tls { pin }, None) => {
            let cfg = shed_core::tls::pinned_client_config_with_client_auth(
                pin,
                Arc::new(ClientCertResolver::new()),
            )
            .map_err(|e| e.to_string())?;
            reqwest::Client::builder().use_preconfigured_tls(cfg)
        }
        (Endpoint::Loopback { host, addrs }, _) => {
            // Plaintext never goes through a proxy (one from the environment would see
            // the credentials), and a name is never looked up again.
            let builder = reqwest::Client::builder().no_proxy();
            if host.parse::<std::net::IpAddr>().is_err() && !host.starts_with('[') {
                builder.resolve_to_addrs(host, addrs)
            } else {
                builder
            }
        }
    };
    builder
        .redirect(reqwest::redirect::Policy::none())
        .connect_timeout(Duration::from_secs(10))
        .build()
        .map_err(|e| e.to_string())
}

/// One open stream: its id, the version the server gave it, its transport (and so its
/// certificate), and the signal an answer raises to end it (a `401`).
#[derive(Clone)]
struct OpenStream {
    id: String,
    version: u32,
    http: reqwest::Client,
    end: Arc<watch::Sender<bool>>,
}

/// The version a stream's `200` gives it (P-B): v3 when it carries exactly one
/// `X-Shed-Delivery-Version` and that is exactly `3`; anything else is v2.
pub fn stream_version(headers: &reqwest::header::HeaderMap) -> u32 {
    let mut all = headers.get_all(HEADER_VERSION).iter();
    match (all.next(), all.next()) {
        (Some(v), None) if v.as_bytes() == b"3" => shed_provision::limits::VERSION_3,
        _ => shed_provision::limits::VERSION,
    }
}

/// Whether an answer to a request of `request_version`, on a stream of `stream_version`
/// (what its `200`'s echo said, [`stream_version`]), may send gate credentials: only when
/// both are version 3 (CONTRACT.md §3a: a source takes a stream as version 3 if and only
/// if its `200` carries the echo; on any other it sends no gate credential's value). The
/// reference source's rule.
pub fn gate_confirmed(request_version: u32, stream_version: u32) -> bool {
    let v3 = shed_provision::limits::VERSION_3;
    request_version >= v3 && stream_version >= v3
}

/// The problem of an answer that held gate credentials on a stream whose echo did not
/// say 3: nothing it held was sent.
pub const UNCONFIRMED_GATE: &str =
    "the stream did not confirm delivery v3, so the answer held values meant for the gate and was not sent";

/// `answer` as it may go for `request` on a stream of `stream_version`: in the request's
/// own version label, whatever the stream negotiated, and with gate credentials only when
/// [`gate_confirmed`]. An answer in another version (a builder's bug: its items may hold
/// values meant for the gate) is replaced by one with no item and a problem, and so is
/// one holding gate credentials on a stream not confirmed as v3, so nothing it holds is
/// sent.
pub fn in_request_version(request: &Request, stream_version: u32, answer: Answer) -> Answer {
    let gate_ok = gate_confirmed(request.version, stream_version);
    if answer.version == request.version
        && answer.id == request.id
        && (gate_ok || answer.gate.is_empty())
    {
        return answer;
    }
    let (code, message) = if answer.version == request.version && answer.id == request.id {
        (shed_provision::ProblemCode::MissingInput, UNCONFIRMED_GATE)
    } else {
        (
            shed_provision::ProblemCode::Unreadable,
            "the answer was not built for this request's version and was not sent",
        )
    };
    Answer::empty(
        request,
        vec![shed_provision::Problem {
            provider: CLIENT_PROVIDER.to_string(),
            code,
            message: message.to_string(),
        }],
    )
}

/// The delivery stream client for one server.
#[derive(Clone)]
pub struct DeliveryClient {
    server: String,
    /// The target the client was built for (what a re-check asks about).
    target: ServerTarget,
    base_url: String,
    endpoint: Endpoint,
    machine: MachineIdentity,
    creds: Arc<dyn StreamCredentials>,
    timing: Timing,
    /// Asks whether the account service still answers, while settled on it.
    check: Option<SourceCheck>,
    /// Bumped when the server list changes: a settled client checks at once.
    recheck: Option<watch::Receiver<u64>>,
    /// Bumped to try a stream at once (after this machine was made the source): a
    /// settled client opens one without checking, one waiting out a backoff stops
    /// waiting, and one holding an admitted stream keeps it.
    wake: Option<watch::Receiver<u64>>,
}

impl DeliveryClient {
    /// A client for `target`, as `machine`, authenticating with `creds`. Refused (an
    /// error) for an identity this build would not send, plain HTTP to a host that is not
    /// loopback, a pin on plain HTTP, or `https` with no pin.
    pub fn new(
        target: &ServerTarget,
        machine: MachineIdentity,
        creds: Arc<dyn StreamCredentials>,
    ) -> Result<Self, String> {
        Self::with_lookup(target, machine, creds, &system_lookup)
    }

    /// [`Self::new`] validating a loopback host name with `lookup` (tests).
    pub fn with_lookup(
        target: &ServerTarget,
        machine: MachineIdentity,
        creds: Arc<dyn StreamCredentials>,
        lookup: HostLookup<'_>,
    ) -> Result<Self, String> {
        if !machine::valid_id(&machine.id) || !machine::valid_name(&machine.name) {
            return Err("this machine's identity is not valid".into());
        }
        let shown = shed_core::token::display_server_name(&target.name);
        let base_url = target.url.trim_end_matches('/').to_string();
        let url =
            reqwest::Url::parse(&base_url).map_err(|_| format!("server {shown}: not a URL"))?;
        let pin = target.tls_fingerprint.as_str();
        let endpoint = match url.scheme() {
            "https" if pin.is_empty() => {
                return Err(format!(
                    "server {shown}: an https server needs a pinned certificate fingerprint"
                ))
            }
            "https" => Endpoint::Tls {
                pin: pin.to_string(),
            },
            "http" if !pin.is_empty() => {
                return Err(format!(
                    "server {shown}: a pin is configured for a non-https URL; refusing to send unpinned plaintext"
                ))
            }
            "http" => match loopback_addrs(&url, lookup) {
                Some(addrs) => Endpoint::Loopback {
                    host: url.host_str().unwrap_or_default().to_string(),
                    addrs,
                },
                None => {
                    return Err(format!(
                        "server {shown}: plain http is used only on loopback (a server in open mode listens nowhere else); use its https URL"
                    ))
                }
            },
            _ => return Err(format!("server {shown}: not an http(s) URL")),
        };
        // A certificate is presented only to a pinned https server (plan 047 U1, as the
        // control path's client): a credential that needs one is refused anywhere else.
        if creds.requires_certificate() && !matches!(endpoint, Endpoint::Tls { .. }) {
            return Err(format!(
                "server {shown}: an auth.mode: mtls entry needs a pinned https URL \
                 (tls_cert_fingerprint); nothing is sent without one"
            ));
        }
        // Built once here so a bad pin is refused now, not at every stream.
        transport(&endpoint, None).map_err(|e| format!("server {shown}: {e}"))?;
        Ok(DeliveryClient {
            server: target.name.clone(),
            target: target.clone(),
            base_url,
            endpoint,
            machine,
            creds,
            timing: Timing::default(),
            check: None,
            recheck: None,
            wake: None,
        })
    }

    /// The same client on other clocks (tests).
    pub fn with_timing(mut self, timing: Timing) -> Self {
        self.timing = timing;
        self
    }

    /// The same client asking `check` while settled on the account service, and
    /// checking at once whenever `recheck` changes (the server list did).
    pub fn with_service_check(
        mut self,
        check: Option<SourceCheck>,
        recheck: Option<watch::Receiver<u64>>,
    ) -> Self {
        self.check = check;
        self.recheck = recheck;
        self
    }

    /// The same client trying a stream at once whenever `wake` changes (a change seen
    /// while a stream is admitted, or before it was, is spent on it).
    pub fn with_wake(mut self, wake: Option<watch::Receiver<u64>>) -> Self {
        self.wake = wake;
        self
    }

    /// Holds a stream, opening a new one each time it ends, until `shutdown` reads
    /// `true`. Each request read is answered by `answerer`; `status` is kept current.
    pub async fn run(
        &self,
        answerer: Arc<dyn Answerer>,
        status: SharedStatus,
        shutdown: watch::Receiver<bool>,
    ) {
        let mut last: Option<Duration> = None;
        let mut recheck = self.recheck.clone();
        let mut wake = self.wake.clone();
        // What the last re-check said of machines on this server (`None`: nothing yet),
        // kept whether that check settled or opened the stream.
        let mut allowed: Option<bool> = None;
        // The attempt about to be made is a one-shot presentation (`Present`).
        let mut presenting = false;
        loop {
            if *shutdown.borrow() {
                break;
            }
            let end = self
                .one_stream(&answerer, &status, shutdown.clone(), &mut wake)
                .await;
            // The attempt a wake asked for has resolved.
            bump(&status, |s| s.wake_done = s.wake_done.max(s.wake_attempt));
            let Some(class) = end.class else { break };
            if class == ErrorClass::Unauthorized {
                self.creds.refused();
            }
            // A presentation that failed before admission (no connection, a 429 while
            // being remembered, …) is not a stream to reconnect: back to the settled
            // checks, after any `Retry-After`. One the server admitted is a stream.
            let failed_presentation = presenting && !end.admitted;
            presenting = false;
            if class == ErrorClass::SourceIsService || failed_presentation {
                // Settled: no backoff, no reconnect, until a re-check finds the account
                // service no longer answers here, or that the server should meet this
                // machine (one attempt, which it remembers and refuses: settled again,
                // and the state stays `Service` through it), or a wake.
                set_state(&status, StreamState::Service, Some(class));
                match self
                    .settle(
                        &status,
                        &shutdown,
                        Waits {
                            recheck: &mut recheck,
                            wake: &mut wake,
                            floor: end.retry_after,
                        },
                        &mut allowed,
                    )
                    .await
                {
                    Settled::Shutdown => break,
                    Settled::Present => presenting = true,
                    Settled::Open => set_state(&status, StreamState::Connecting, None),
                    Settled::Woken(n) => {
                        bump(&status, |s| s.wake_attempt = n);
                        set_state(&status, StreamState::Connecting, None);
                    }
                }
                last = None;
                continue;
            }
            if end.renewed {
                // A renewal is not a failure: reconnect from the floor.
                last = None;
            }
            set_state(&status, class.state(), Some(class));
            let wait = next_backoff(&self.timing, last, end.held, end.retry_after);
            last = Some(wait);
            // A wake skips the backoff, never the server's Retry-After.
            let not_before = end.retry_after.map(|r| Instant::now() + r);
            let mut sd = shutdown.clone();
            let woke = tokio::select! {
                _ = sd.wait_for(|v| *v) => break,
                _ = tokio::time::sleep(wait) => None,
                n = woken(&mut wake) => Some(n),
            };
            if let Some(n) = woke {
                last = None;
                if !hold_until(not_before, &shutdown).await {
                    break;
                }
                bump(&status, |s| s.wake_attempt = n);
            }
        }
        set_state(&status, StreamState::Stopped, None);
    }

    /// Waits while the account service answers here: checks every
    /// [`Timing::recheck`] for what the last check said of machines (`allowed`, kept
    /// current here) and whenever `recheck` changes, and returns [`Settled::Open`] once a
    /// check says it no longer answers (with no check, at the first of those),
    /// [`Settled::Present`] once one says the server allows a machine and does not know
    /// this one, and [`Settled::Shutdown`] at shutdown. A change of `recheck` seen
    /// before settling is not one.
    /// The first wait is at least `waits.floor` (a refused presentation's
    /// `Retry-After`); with no check every wait is [`Timing::service_recheck`]. A wake
    /// (one not yet spent) opens the stream at once, with no check, though not before
    /// `waits.floor`.
    async fn settle(
        &self,
        status: &SharedStatus,
        shutdown: &watch::Receiver<bool>,
        waits: Waits<'_>,
        allowed: &mut Option<bool>,
    ) -> Settled {
        let Waits {
            recheck,
            wake,
            floor,
        } = waits;
        if let Some(r) = recheck.as_mut() {
            r.borrow_and_update();
        }
        let not_before = floor.map(|f| Instant::now() + f);
        loop {
            let mut sd = shutdown.clone();
            let list_changed = async {
                let changed = match recheck.as_mut() {
                    Some(r) => r.changed().await.is_ok(),
                    None => false,
                };
                if !changed {
                    // No list, or its sender is gone: only the timer wakes.
                    std::future::pending::<()>().await;
                }
            };
            let interval = if self.check.is_some() {
                self.timing.recheck(*allowed)
            } else {
                self.timing.service_recheck
            };
            let wake_at = match not_before {
                Some(d) => (Instant::now() + interval).max(d),
                None => Instant::now() + interval,
            };
            let woke = tokio::select! {
                _ = sd.wait_for(|v| *v) => return Settled::Shutdown,
                _ = tokio::time::sleep_until(wake_at) => None,
                _ = list_changed => {
                    if not_before.is_some_and(|d| Instant::now() < d) {
                        // Not before the server's Retry-After, list change or not.
                        continue;
                    }
                    None
                }
                n = woken(wake) => Some(n),
            };
            if let Some(n) = woke {
                return if hold_until(not_before, shutdown).await {
                    Settled::Woken(n)
                } else {
                    Settled::Shutdown
                };
            }
            bump(status, |s| s.service_checks += 1);
            let Some(check) = &self.check else {
                return Settled::Open;
            };
            let found = tokio::select! {
                _ = sd.wait_for(|v| *v) => return Settled::Shutdown,
                f = check(&self.target) => Ok(f),
                n = woken(wake) => Err(n),
            };
            let found = match found {
                Ok(f) => f,
                Err(n) if hold_until(not_before, shutdown).await => return Settled::Woken(n),
                Err(_) => return Settled::Shutdown,
            };
            // Every answer read sets the clock: only an explicit refusal waits the longer
            // one; a document that does not say (an older server) keeps the shorter.
            if found.read_something() {
                *allowed = found.machines_allowed();
            }
            match found {
                ServiceCheck::NotService | ServiceCheck::MachineBound => return Settled::Open,
                ServiceCheck::Present => return Settled::Present,
                ServiceCheck::Allowed
                | ServiceCheck::Service
                | ServiceCheck::Refused
                | ServiceCheck::Unknown => {}
            }
        }
    }

    fn with_machine(&self, req: reqwest::RequestBuilder) -> reqwest::RequestBuilder {
        req.header(HEADER_MACHINE_ID, self.machine.id.as_str())
            .header(HEADER_MACHINE_NAME, percent_encode_name(&self.machine.name))
    }

    /// One stream. While the server holds it admitted, a wake is answered by it (the
    /// stream is what the wake asked for); a wake that comes before admission, or after
    /// the stream ended, is left for the caller's next wait.
    async fn one_stream(
        &self,
        answerer: &Arc<dyn Answerer>,
        status: &SharedStatus,
        shutdown: watch::Receiver<bool>,
        wake: &mut Option<watch::Receiver<u64>>,
    ) -> StreamEnd {
        let mut sd = shutdown.clone();
        tokio::select! {
            _ = sd.wait_for(|v| *v) => return StreamEnd::shutdown(),
            b = self.creds.ready() => if b.is_err() {
                return StreamEnd::refused(ErrorClass::Credentials);
            },
        }
        // The stream's identity, fixed for its life and every answer on it. A credential
        // that needs a certificate and holds none (withdrawn since `ready`) opens no
        // connection: the stream ends as a credential failure (plan 047 U1).
        let cert = self.creds.certificate();
        if cert.is_none() && self.creds.requires_certificate() {
            return StreamEnd::refused(ErrorClass::Credentials);
        }
        let http = match transport(&self.endpoint, cert.clone()) {
            Ok(h) => h,
            Err(_) => return StreamEnd::refused(ErrorClass::Config),
        };
        // The versions this machine speaks go on the stream's GET only (never on an
        // answer): a server that knows none of them gives the stream v2.
        let req = self.with_machine(
            http.get(format!("{}{STREAM_PATH}", self.base_url))
                .header(reqwest::header::ACCEPT, "text/event-stream")
                .header(HEADER_VERSIONS, shed_provision::limits::VERSIONS_OFFERED),
        );
        let resp = tokio::select! {
            _ = sd.wait_for(|v| *v) => return StreamEnd::shutdown(),
            r = tokio::time::timeout(self.timing.header_timeout, req.send()) => match r {
                Err(_) => return StreamEnd::refused(ErrorClass::Silent),
                Ok(Ok(r)) => r,
                Ok(Err(e)) => {
                    let msg = shed_core::authfail::flatten(&e);
                    return StreamEnd::refused(if shed_core::authfail::is_auth_shaped_message(&msg) {
                        ErrorClass::Unauthorized
                    } else {
                        ErrorClass::Transport
                    });
                }
            },
        };
        let code = resp.status().as_u16();
        if code != 200 {
            let retry_after = retry_after(resp.headers().get(reqwest::header::RETRY_AFTER));
            let body = read_bounded(resp, Duration::from_secs(5)).await;
            let class = classify_refusal(code, &body);
            return StreamEnd {
                class: Some(class),
                admitted: false,
                held: Duration::ZERO,
                retry_after: (class == ErrorClass::RateLimited)
                    .then_some(retry_after)
                    .flatten(),
                renewed: false,
            };
        }
        let stream_id = resp
            .headers()
            .get(HEADER_STREAM)
            .and_then(|v| v.to_str().ok())
            .filter(|v| shed_provision::valid_id(v))
            .map(str::to_string);
        let Some(stream_id) = stream_id else {
            return StreamEnd::refused(ErrorClass::Protocol);
        };
        let (end_tx, mut end_rx) = watch::channel(false);
        let open = OpenStream {
            id: stream_id,
            version: stream_version(resp.headers()),
            http,
            end: Arc::new(end_tx),
        };
        set_state(status, StreamState::Connected, None);
        // Admitted: every wake asked for so far is answered by this stream.
        let seen = wake.as_mut().map(|w| *w.borrow_and_update()).unwrap_or(0);
        bump(status, |s| {
            s.streams += 1;
            s.version = open.version;
            s.wake_done = s.wake_done.max(s.wake_attempt).max(seen);
        });
        let opened = Instant::now();

        let (alive_tx, alive_rx) = watch::channel(true);
        let mut answers: JoinSet<()> = JoinSet::new();
        let mut reader = EventReader::new();
        let mut body = resp.bytes_stream();
        let mut refresh = tokio::time::interval_at(
            Instant::now() + self.timing.refresh_check,
            self.timing.refresh_check,
        );
        // One silence deadline for the stream, moved only when body bytes arrive: the
        // refresh timer and finishing answers do not restart it.
        let mut silent_at = Instant::now() + self.timing.silence;
        // A renewal due runs beside the stream, one at a time; the stream ends only once
        // another certificate is armed, or once its own is no longer held (expired or
        // withdrawn). A renewal that fails keeps the stream (review neon r2 1).
        let mut renewal: Option<tokio::task::JoinHandle<()>> = None;
        let mut renewed = false;
        let class = loop {
            tokio::select! {
                _ = sd.wait_for(|v| *v) => break None,
                _ = end_rx.wait_for(|v| *v) => break Some(ErrorClass::Unauthorized),
                _ = refresh.tick() => {
                    let now = self.creds.certificate();
                    if !same_certificate(&now, &cert) {
                        renewed = now.is_some();
                        break Some(ErrorClass::Rotated);
                    }
                    if self.creds.needs_refresh()
                        && renewal.as_ref().is_none_or(|r| r.is_finished())
                    {
                        let creds = self.creds.clone();
                        renewal = Some(tokio::spawn(async move {
                            let _ = creds.ready().await;
                        }));
                    }
                }
                Some(_) = answers.join_next(), if !answers.is_empty() => {}
                n = woken(wake) => bump(status, |s| s.wake_done = s.wake_done.max(n)),
                chunk = tokio::time::timeout_at(silent_at, body.next()) => {
                    let bytes = match chunk {
                        Err(_) => break Some(ErrorClass::Silent),
                        Ok(None) => break Some(ErrorClass::Closed),
                        Ok(Some(Err(_))) => break Some(ErrorClass::Transport),
                        Ok(Some(Ok(b))) => b,
                    };
                    silent_at = Instant::now() + self.timing.silence;
                    let events = match reader.push(&bytes) {
                        Ok(evs) => evs,
                        Err(_) => break Some(ErrorClass::Protocol),
                    };
                    for ev in events {
                        match read_event(&ev) {
                            StreamItem::Request(r) => {
                                bump(status, |s| s.requests += 1);
                                answers.spawn(self.clone().answer_task(
                                    answerer.clone(),
                                    status.clone(),
                                    open.clone(),
                                    *r,
                                    alive_rx.clone(),
                                ));
                            }
                            StreamItem::Unreadable => bump(status, |s| s.unreadable += 1),
                            StreamItem::Ignored => {}
                        }
                    }
                }
            }
        };
        if let Some(r) = renewal {
            r.abort();
        }
        let held = opened.elapsed();
        // The stream is over: answers not yet on their way are dropped; those being
        // posted finish (each is bounded), unless this is a shutdown.
        let _ = alive_tx.send(false);
        drop(body);
        match class {
            None => answers.abort_all(),
            Some(_) => loop {
                tokio::select! {
                    _ = sd.wait_for(|v| *v) => { answers.abort_all(); break; }
                    next = answers.join_next() => if next.is_none() { break },
                }
            },
        }
        StreamEnd {
            class,
            admitted: true,
            held,
            retry_after: None,
            renewed,
        }
    }

    async fn answer_task(
        self,
        answerer: Arc<dyn Answerer>,
        status: SharedStatus,
        open: OpenStream,
        request: Request,
        mut alive: watch::Receiver<bool>,
    ) {
        let id = request.id.clone();
        let deadline = shed_provision::parse_time(&request.deadline);
        // The request's own version is what its answer is labelled (the stream's is only
        // what the server said of it): kept, to hold the answer to it.
        let asked = request.clone();
        // A v3 request on a stream whose echo did not say 3 is built as v2 is, so the
        // builder sends no gate credential and leaves out each item holding one's value
        // with a `missing_input` problem (CONTRACT.md §3a); its answer then takes back
        // the request's label.
        let downgraded = asked.version >= shed_provision::limits::VERSION_3
            && !gate_confirmed(asked.version, open.version);
        let mut request = request;
        if downgraded {
            request.version = shed_provision::limits::VERSION;
        }
        let answer = tokio::select! {
            _ = alive.wait_for(|v| !*v) => None,
            a = answerer.answer(&self.server, request) => Some(a),
        };
        let drop_with = |outcome: AnswerOutcome| {
            bump(&status, |s| s.dropped += 1);
            answerer.outcome(&self.server, &id, &outcome);
        };
        let answer = match answer {
            // The stream ended while the answer was being built.
            None => return drop_with(AnswerOutcome::DroppedStreamEnded),
            // The answerer chose not to answer.
            Some(None) => return,
            Some(Some(mut a)) => {
                if downgraded && a.version == shed_provision::limits::VERSION && a.gate.is_empty() {
                    a.version = asked.version;
                }
                a
            }
        };
        if !*alive.borrow() {
            return drop_with(AnswerOutcome::DroppedStreamEnded);
        }
        if deadline.is_some_and(|d| crate::time::now_unix() >= d) {
            return drop_with(AnswerOutcome::DroppedDeadline);
        }
        let answer = in_request_version(&asked, open.version, answer);
        let outcome = self.post(&open, &id, answer.to_json()).await;
        bump(&status, |s| match outcome {
            AnswerOutcome::Accepted | AnswerOutcome::AlreadyAnswered => s.answered += 1,
            _ => s.refused += 1,
        });
        answerer.outcome(&self.server, &id, &outcome);
    }

    /// Posts one answer on `open`'s transport (its certificate) naming its stream. A
    /// `401` is not retried on another identity: the credential is marked refused and the
    /// stream is ended, so its requests die and the next stream opens renewed.
    async fn post(&self, open: &OpenStream, id: &str, body: Vec<u8>) -> AnswerOutcome {
        let req = self.with_machine(
            open.http
                .post(format!("{}{ANSWER_PATH_PREFIX}{id}", self.base_url))
                .header(reqwest::header::CONTENT_TYPE, "application/json")
                .header(HEADER_STREAM, open.id.as_str())
                .timeout(self.timing.answer_timeout)
                .body(body),
        );
        let unauthorized = || {
            self.creds.refused();
            let _ = open.end.send(true);
            AnswerOutcome::Failed {
                class: ErrorClass::Unauthorized,
            }
        };
        let resp = match req.send().await {
            Ok(r) => r,
            Err(e) => {
                let msg = shed_core::authfail::flatten(&e);
                if shed_core::authfail::is_auth_shaped_message(&msg) {
                    return unauthorized();
                }
                return AnswerOutcome::Failed {
                    class: ErrorClass::Transport,
                };
            }
        };
        let status = resp.status().as_u16();
        match status {
            204 => return AnswerOutcome::Accepted,
            401 => return unauthorized(),
            _ => {}
        }
        let body = read_bounded(resp, self.timing.answer_timeout).await;
        let (code, rule) = error_code(&body);
        if status == 409 && code == "already_answered" {
            return AnswerOutcome::AlreadyAnswered;
        }
        AnswerOutcome::Refused {
            status,
            code: known_code(&code),
            rule: rule.map(|r| known_rule(&r)),
        }
    }
}

/// A refusal's class, by its status and `error.code`.
pub fn classify_refusal(status: u16, body: &[u8]) -> ErrorClass {
    let (code, _) = error_code(body);
    match (status, code.as_str()) {
        (401, _) => ErrorClass::Unauthorized,
        (403, "SOURCE_NOT_BOUND") => ErrorClass::NotBound,
        (403, "SOURCE_MACHINE_ID_REQUIRED") => ErrorClass::MachineIdRequired,
        (403, _) => ErrorClass::Forbidden,
        (409, "SOURCE_DUPLICATE_STREAM") => ErrorClass::Duplicate,
        (409, "SOURCE_IS_SERVICE") => ErrorClass::SourceIsService,
        (429, _) => ErrorClass::RateLimited,
        (404, _) => ErrorClass::Unsupported,
        (503, _) => ErrorClass::Unavailable,
        _ => ErrorClass::BadStatus,
    }
}

/// An error body's `error.code` and, beside it, `rule` (empty and `None` when absent).
fn error_code(body: &[u8]) -> (String, Option<String>) {
    #[derive(serde::Deserialize)]
    struct Detail {
        code: Option<String>,
    }
    #[derive(serde::Deserialize)]
    struct Body {
        error: Option<Detail>,
        rule: Option<String>,
    }
    match serde_json::from_slice::<Body>(body) {
        Ok(b) => (
            b.error.and_then(|e| e.code).unwrap_or_default(),
            b.rule.filter(|r| !r.is_empty()),
        ),
        Err(_) => (String::new(), None),
    }
}

/// A whole-seconds `Retry-After`, capped at [`MAX_RETRY_AFTER`]; anything else is none.
fn retry_after(v: Option<&reqwest::header::HeaderValue>) -> Option<Duration> {
    let secs: u64 = v?.to_str().ok()?.trim().parse().ok()?;
    Some(Duration::from_secs(secs).min(MAX_RETRY_AFTER))
}

/// At most [`MAX_ERROR_BODY`] bytes of a response's body, within `bound`.
async fn read_bounded(mut resp: reqwest::Response, bound: Duration) -> Vec<u8> {
    let mut out = Vec::new();
    let _ = tokio::time::timeout(bound, async {
        while let Ok(Some(chunk)) = resp.chunk().await {
            let room = MAX_ERROR_BODY - out.len();
            out.extend_from_slice(&chunk[..chunk.len().min(room)]);
            if out.len() >= MAX_ERROR_BODY {
                break;
            }
        }
    })
    .await;
    out
}

#[cfg(test)]
pub(crate) mod fake;

#[cfg(test)]
pub(crate) mod tests;
