//! **The roost reach seam** and the observing inventory watcher on top of it
//! (plan 013 S1, re-cut onto roost's push feed by plan 014).
//!
//! `shed-roost` knows how to *talk* to a `roost-session` — one
//! [`Conn`][crate::Conn], typed ops, the compatibility gate, the row
//! model. What it deliberately does not know is how a given client *gets* to
//! one. This module is that half, and it is the exact analogue of
//! [`crate::ssh_endpoint`]: the pure wire lives in [`crate::conn`]/[`crate::model`], and what is left —
//! the part that genuinely differs per client — is one trait.
//!
//! ## The seam is an endpoint, not a port
//!
//! [`crate::ssh_endpoint::MachineForward`] hands back a `u16` and promises it never
//! moves, because a hub answers on a fixed remote port and every client's job is
//! to get a local socket pointed at it. A roost-session is not like that:
//!
//! | client | how it reaches a session |
//! |---|---|
//! | desktop, local | [`LocalSession`] — the session's own Unix socket, if one is there |
//! | desktop, a machine | [`SshBridge`] — roost's own [`SshTunnel`][roost_ipc::ssh::SshTunnel], whose `bridge.sock` lives in a **per-attempt** scratch directory |
//! | shed-mobile | a `dartssh2` bridge on the Dart side; Rust is handed the port ([`LabelledPort`], or the pinned [`FixedPort`]) |
//!
//! The middle row is why [`RoostReach::ensure`] returns a
//! [`RoostEndpoint`] rather than a fixed address. roost names each connect
//! attempt's scratch directory for the attempt (`roost-ssh-<host>-<pid>-<seq>`)
//! precisely so a disconnect racing the reconnect behind it cannot delete the
//! winner's files — which means the bridge socket's *path* legitimately moves
//! across a re-establish. A port-shaped seam would have to fight that; an
//! endpoint-shaped one just asks again.
//!
//! ## `invalidate` is not a probe
//!
//! [`RoostReach::invalidate`] is called after a request fails **on the wire**,
//! and the next [`RoostReach::ensure`] rebuilds rather than trusting a liveness
//! check. That is deliberate: an SSH bridge socket is a local `UnixListener`
//! that goes on accepting connections perfectly happily after the `ssh` master
//! behind it has died — the failure only surfaces when the far side never
//! answers. "Can I connect to it" is therefore not the question worth asking,
//! and a reach that asked it would hand back a socket that accepts and then
//! hangs.
//!
//! "On the wire" is [`is_transport_error`]'s answer, and every one-shot, a
//! [`RoostPeek`] and the [`BootstrapRunner`] ask it: a connection that went
//! quiet, a frame that would not decode or a lost revision invalidates; a
//! refusal the session minted (`not-found` for a closed tab) and the gate's two
//! (`ProtocolMismatch`, `NotASession`) do not (plan 030, #407). They describe
//! the peer, not the pipe — a rebuilt tunnel reaches the same one — and the
//! reach is SHARED: a host's watcher and its lanes ride the one `ssh` master an
//! invalidate tears down. A failed `ensure` always invalidates, and so does the
//! watcher after any cycle it reports as `Down`.
//!
//! ## Why a failure is typed, and why it arrives late (plan 019 §3.6)
//!
//! The same fact that makes `invalidate` a rebuild rather than a probe makes a
//! failure's *reason* hard to come by: the loop only ever sees its end of a
//! local socket going quiet. The `ssh` exec behind that socket is what failed,
//! and its stderr is classified onto the tunnel **after** it dies — after
//! roost's warm-up has already run `true` and succeeded, so `ensure` reported
//! nothing wrong. So there are two paths a reason can take and they are not
//! interchangeable:
//!
//! * [`RoostReach::ensure`] fails, and answers with a typed [`ReachError`];
//! * `ensure` succeeded and a *request* failed, and the classification has to be
//!   fetched from the transport — [`RoostReach::last_error`], overlaid under a
//!   generation watermark so a record that has already been shown is never shown
//!   again as the reason for a later drop.
//!
//! Both end up as [`RoostUpdate::Down`]'s `kind`, which is what lets a client
//! offer an install for a host with no `roost-session` and a start for one with
//! no session running — decisions that were previously only expressible by
//! grepping a sentence. A one-shot reads the same record, under a watermark of
//! its own taken when it dials, and returns its sentence as the error text
//! (plan 030, #351). Every reader asks for the record of the transport it
//! DIALED ([`RoostReach::ensure_with_id`], [`RoostReach::last_error_of`]): the
//! reach is shared, so by the time a call's wire closes another caller may have
//! invalidated the transport and replaced it, and the replacement knows
//! nothing about this call ([`SshBridge`] keeps a replaced tunnel's record for
//! the calls still in flight on it).
//!
//! ## Two ssh stacks per host, for the length of a bootstrap
//!
//! [`SshBridge`] runs exactly one remote command — roost's candidate ladder,
//! ending in `roost-session client-bridge` — and is not parameterizable.
//! Putting a `roost-session` on a host means running roost's *scripts* there, so
//! [`SshExec`] is a second `ssh` stack on a ControlMaster of its own, driving
//! the sans-IO machines in [`crate::bootstrap`] through
//! [`BootstrapRunner`]. Plan 019 §3.6 accepts that and names the unification as
//! future work; what keeps it honest meanwhile is that both stacks are built
//! from one host-key posture ([`pinned_config`]), so the duplication is a second
//! process and never a second opinion about who this host is.
//!
//! [`pinned_config`]: fn@pinned_config

use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::Arc;
use std::time::Duration;

use roost_ipc::client::EventFrame;
use roost_ipc::messages::{Tab, TabDumpResult, TabOpenParams};
use roost_ipc::ssh::{
    classify, ResolvedTransport, SshConfigPaths, SshTarget, SshTunnel, SshTunnelOptions,
};
use tokio::sync::mpsc;

use shed_core::identityfile::IdentityFileError;
use shed_lane::backoff;

use crate::bootstrap::{
    reach_code, wire_agent_hooks, BootstrapFailure, CallError, HooksResult, InstallMachine,
    InstallRequest, Installed, Outcome, Probe, ProbeMachine, SourceHandle, Stage, Stdin, Step,
};
use crate::spawn_gate::{ChildExit, ShuttingDown, SpawnGate, SpawnSection};
use crate::ssh_endpoint::{check_identity, FixedPort, ForwardError, SshEndpoint};
use crate::{local_session_socket, Admit, Conn, Fence, RoostError, RoostInventory};

/// Re-exported so a client that drives roost has one place to import them.
pub use crate::{launch_argv, roost_capabilities, RoostEndpoint};

// ---------------------------------------------------------------------------
// why a reach failed, typed
// ---------------------------------------------------------------------------

/// What a failed reach *means*, reduced to the four answers a client acts on
/// differently (plan 019 §3.6).
///
/// This is deliberately coarser than roost's own
/// [`SshFailure`](roost_ipc::ssh::SshFailure), which has six
/// families. Three of them — a changed host key, an unknown host key, a refused
/// login — are all "shed could not get onto that box", and a client's move is
/// the same for each: show the sentence roost wrote, and offer nothing. The two
/// that ARE different are the two the bootstrap turns on, because they say the
/// box was reached and something about `roost-session` there is missing:
/// [`NotInstalled`](ReachKind::NotInstalled) offers an install and
/// [`NoSession`](ReachKind::NoSession) offers a start.
///
/// `Copy` and field-less: it crosses to Dart as a plain enum (the FRB-mirror
/// rule in `crates/CLAUDE.md`), and the sentence that goes with it travels
/// beside it in [`ReachError::message`] rather than inside it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ReachKind {
    /// Nothing on roost's candidate ladder: exit 127 / `command not found`.
    /// The one kind that means "an install would fix this".
    NotInstalled,
    /// A `roost-session` is there and is not serving — `client-bridge: no
    /// session`. A start would fix this.
    NoSession,
    /// shed never got as far as asking: the handshake failed, the key did not
    /// verify, the login was refused, the budget expired.
    Unreachable,
    /// Something that is not an `ssh` exec's verdict at all — a scratch
    /// directory that could not be made, a local socket that is not there, a
    /// reach that was never mapped. **No
    /// [`SshFailure`](roost_ipc::ssh::SshFailure) maps here**, which is
    /// the property `stderr-classes.json`'s `reach_kinds` section pins.
    Other,
}

impl ReachKind {
    /// A stable kebab name, for an IPC payload and a log line.
    pub fn as_str(&self) -> &'static str {
        match self {
            ReachKind::NotInstalled => "not-installed",
            ReachKind::NoSession => "no-session",
            ReachKind::Unreachable => "unreachable",
            ReachKind::Other => "other",
        }
    }
}

/// Why a reach could not be built or could not be read — the sentence *and* the
/// kind.
///
/// Replaces the bare [`ForwardError`] on [`RoostReach::ensure`]. The string was
/// never the problem: [`SystemSshTunnels::open`] had roost's classified
/// [`SshFailure`](roost_ipc::ssh::SshFailure) in its hand and rendered it to
/// text on the way out, so by the
/// time a client saw "roost-session isn't installed on mini3" the only way back
/// to that fact was to grep the copy. Everything downstream of this type —
/// `Down { kind }`, the probe's `NotInstalled`/`NoSession` split, the desktop's
/// install button — is a branch that used to be a substring search or did not
/// exist.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ReachError {
    /// The user-facing sentence. roost's own copy when roost classified it —
    /// this module does not rewrite a message roost wrote for the same
    /// situation.
    pub message: String,
    pub kind: ReachKind,
    /// The typed cause when no ssh ran because the entry's identity file cannot
    /// be used (plan 037 A8): [`Self::identity_refusal`], and the error's
    /// [`source`](std::error::Error::source). Kept beside `kind` rather than as a
    /// new [`ReachKind`], whose variants a client mirrors exhaustively.
    identity: Option<IdentityFileError>,
}

impl ReachError {
    pub fn new(kind: ReachKind, message: impl Into<String>) -> ReachError {
        ReachError {
            message: message.into(),
            kind,
            identity: None,
        }
    }

    /// The fallback: something failed, and it was not an `ssh` exec's verdict.
    pub fn other(message: impl Into<String>) -> ReachError {
        ReachError::new(ReachKind::Other, message)
    }

    /// No ssh ran: the entry's identity file cannot be used. The message is the
    /// refusal's own (it names the entry, escaped), and the refusal is kept
    /// typed, so a caller can tell it from an unreachable host without reading
    /// the text.
    pub fn identity(refusal: IdentityFileError) -> ReachError {
        ReachError {
            message: refusal.to_string(),
            kind: ReachKind::Other,
            identity: Some(refusal),
        }
    }

    /// The identity-file refusal this error is, if it is one.
    pub fn identity_refusal(&self) -> Option<&IdentityFileError> {
        self.identity.as_ref()
    }

    /// roost's classified family, in shed's vocabulary, with roost's own copy.
    ///
    /// The mapping is pinned two ways round in
    /// `crates/fixtures/roost-vectors/stderr-classes.json`: `classes` says what
    /// [`classify_ssh_failure`](roost_ipc::ssh::classify_ssh_failure) answers
    /// for a given stderr, and `reach_kinds` says what that answer becomes here.
    /// Both are asserted from this crate's own tests, so a roost bump that adds
    /// a seventh family fails to compile here (the match is exhaustive) and a
    /// bump that re-routes an existing one fails the golden.
    pub fn from_ssh_failure(failure: &roost_ipc::ssh::SshFailure, target: &str) -> ReachError {
        use roost_ipc::ssh::SshFailure;
        let kind = match failure {
            SshFailure::NotFound => ReachKind::NotInstalled,
            SshFailure::NoSession => ReachKind::NoSession,
            // The three "could not get on the box" families and roost's
            // fallthrough. A client shows the sentence and offers nothing;
            // splitting them here would be four buttons that all do nothing.
            SshFailure::ChangedHostKey
            | SshFailure::HostKeyUnknown
            | SshFailure::Auth
            | SshFailure::Transport(_) => ReachKind::Unreachable,
        };
        ReachError::new(kind, failure.message(target))
    }
}

impl std::fmt::Display for ReachError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        // The message alone: it is the only half a `to_string()` caller — a
        // `Down` reason, a log line — has ever wanted, and prefixing the kind
        // would put a kebab word in front of every sentence a user reads.
        f.write_str(&self.message)
    }
}

impl std::error::Error for ReachError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        self.identity
            .as_ref()
            .map(|e| e as &(dyn std::error::Error + 'static))
    }
}

/// A [`ForwardError`] is a reach failure with no family — the hub seam's shape,
/// and every local step that never got as far as an `ssh` exec. An
/// identity-file refusal keeps its typed cause.
impl From<ForwardError> for ReachError {
    fn from(error: ForwardError) -> ReachError {
        ReachError {
            identity: error.identity_refusal().cloned(),
            ..ReachError::other(error.0)
        }
    }
}

/// One transport's most recent failure, and **which exec it came from**.
///
/// The generation is the whole point and it is roost's
/// ([`RecordedFailure`](roost_ipc::ssh::RecordedFailure)): a tunnel bumps it
/// once per `ssh` exec, so a reader that remembers the highest one it has
/// already shown can tell "something failed since" from "that is the error I
/// reported last time". Without it, overlaying a tunnel's last error onto a
/// disconnect would re-show a stale classification forever — every subsequent
/// drop on that tunnel would read as the first one's reason, because
/// `last_error` is never cleared for a tunnel's life.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RecordedReach {
    /// roost's watermark: the highest exec generation that has reported a
    /// failure. Not necessarily the exec `error` came from — roost keeps a
    /// classified family over a later fallthrough — which is exactly why the
    /// comparison a reader makes is against this number and not against the
    /// family's own.
    ///
    /// **Invariant, and a reach implementation owes it: this number is
    /// monotonic for the life of the REACH, not merely of one transport.**
    /// roost's counter is per `SshTunnel` and restarts at the bottom in every
    /// new one, while a reader's watermark ([`overlay_reach_reason`]) is per
    /// watcher and outlives any number of them. A reach that passed roost's
    /// number straight through would therefore have its first few records after
    /// every re-establish silently discarded as stale — the drop a client is
    /// being shown right now reported by the transport that is already gone. A
    /// reach whose transport can be replaced (today: [`SshBridge`]) offsets the
    /// number past everything the previous transport could ever have reported.
    pub generation: u64,
    pub error: ReachError,
}

// ---------------------------------------------------------------------------
// the reach seam
// ---------------------------------------------------------------------------

/// Which of a reach's transports served an endpoint
/// ([`RoostReach::ensure_with_id`]), so a failed call reads the record of the
/// transport it used ([`RoostReach::last_error_of`]) and not that of one
/// another caller has put in its place since.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct TransportId(u64);

impl TransportId {
    /// Whatever transport the reach holds when asked: the answer of a reach
    /// that never replaces its transport, and of a call that has no id (its
    /// `ensure` failed).
    pub const HELD: TransportId = TransportId(0);
}

/// What [`RoostReach::ensure_with_id`] hands a call: the endpoint, the
/// transport it belongs to, and the generation that transport had already
/// recorded at that moment — so a record left before the call began is never
/// read as the call's own (review C5, finding 2).
#[derive(Debug, Clone)]
pub struct Ensured {
    pub endpoint: RoostEndpoint,
    pub transport: TransportId,
    /// [`RecordedReach::generation`] of the transport's record when the
    /// endpoint was handed out, or 0 when it had none.
    pub recorded: u64,
}

/// A way to reach one roost-session.
///
/// **Contract:** `ensure` is idempotent and may return a *different* endpoint
/// than last time (see the module doc — an SSH bridge's socket moves across a
/// re-establish); `invalidate` marks whatever is held as not to be trusted, so
/// the next `ensure` rebuilds it from scratch. Neither ever spawns a
/// roost-session: roost's rule is connect-if-present, and a client that started
/// somebody's session behind their back would be inventing state.
#[async_trait::async_trait]
pub trait RoostReach: Send + Sync {
    /// What to call this reach in a failure message. Not the row label — the
    /// watcher stamps rows from its own `label` argument — this one answers
    /// "which reach could not be built".
    fn label(&self) -> &str;

    /// Make the reach usable and say where to dial.
    async fn ensure(&self) -> Result<RoostEndpoint, ReachError>;

    /// Mark the held transport as suspect. Cheap and infallible: the rebuild
    /// happens in the next [`RoostReach::ensure`], where it can fail properly.
    async fn invalidate(&self);

    /// The typed reason the **held transport** last recorded, if it records
    /// any.
    ///
    /// Not the same question as `ensure`'s `Err`, and that is the whole reason
    /// it exists. An [`SshBridge`] whose `ensure` succeeded has a live
    /// `bridge.sock` and a warm mux; what fails afterwards is one *per-connection*
    /// `ssh` exec behind that socket, and the only thing this side sees of it is
    /// its end of a Unix socket going quiet. The classification — `exit 127`,
    /// `client-bridge: no session` — is on the tunnel, recorded after the fact,
    /// and this is how a caller reads it (plan 019 §3.6).
    ///
    /// Defaulted to `None` because most reaches genuinely have nothing to say:
    /// a loopback port somebody else owns, a local socket, a reach that is
    /// unreachable by construction. They report their reason through `ensure`,
    /// where it is not late.
    ///
    /// **An implementation that can replace its transport owes the monotonicity
    /// invariant on [`RecordedReach::generation`]** — a caller's watermark is
    /// per watcher and cannot see a transport being swapped underneath it.
    async fn last_error(&self) -> Option<RecordedReach> {
        None
    }

    /// [`Self::ensure`], which of this reach's transports the endpoint
    /// belongs to (the id [`Self::last_error_of`] reads that transport's
    /// record by), and what that transport had already recorded then.
    ///
    /// The record is read when the endpoint is handed out, never in a second
    /// call after it: by then another caller may hold the reach (an `ensure`
    /// replacing the transport holds [`SshBridge`]'s lock through a teardown
    /// and an open), and a call that already has its endpoint must not wait on
    /// that before it connects.
    ///
    /// Defaulted to [`TransportId::HELD`] and [`Self::last_error`], for a reach
    /// that never replaces its transport: whatever it holds is the one the
    /// endpoint came from.
    async fn ensure_with_id(&self) -> Result<Ensured, ReachError> {
        let endpoint = self.ensure().await?;
        let recorded = self
            .last_error()
            .await
            .map_or(0, |recorded| recorded.generation);
        Ok(Ensured {
            endpoint,
            transport: TransportId::HELD,
            recorded,
        })
    }

    /// [`Self::last_error`], for the transport `id` names rather than the one
    /// held now.
    ///
    /// **The reach is shared**, so between a call's dial and its read of the
    /// record another caller may have invalidated the transport and replaced
    /// it with an `ensure` of its own. The record the call is owed is the one
    /// its own transport left; the replacement has recorded nothing about this
    /// call, and reading it would turn a classified failure (`no-session`) into
    /// the generic text. `None` when the reach no longer knows `id`.
    ///
    /// Defaulted to [`Self::last_error`]: a reach that never replaces its
    /// transport has only the one record.
    async fn last_error_of(&self, id: TransportId) -> Option<RecordedReach> {
        let _ = id;
        self.last_error().await
    }

    /// **Tear the held transport down for good** (plan 026 §3.3): refuse any
    /// new establishment, shut down what is live, and wait for every teardown
    /// this reach owns — the app's orderly exit, after it has joined every
    /// client of this reach.
    ///
    /// Defaulted to a no-op, so every implementor that owns no transport —
    /// and the phone, which compiles against this trait — is unaffected.
    /// [`SshBridge`] overrides it. It must bound itself: the caller puts no
    /// timeout around it, because cancelling a transport's teardown mid-step is
    /// exactly what this exists to avoid.
    async fn shutdown(&self) {}
}

/// This machine's own `roost-session`, if one is running.
///
/// **Never spawns.** A missing socket is an ordinary state — most machines are
/// not running a session most of the time — so it is a plain
/// [`ForwardError`] naming every path that was looked at, not a fault.
pub struct LocalSession {
    label: String,
    socket: PathBuf,
    /// Every candidate the resolver considered, so the failure message names the
    /// place a session would normally be rather than saying "not found".
    tried: Vec<PathBuf>,
}

impl LocalSession {
    /// A session at a known socket path.
    pub fn new(label: impl Into<String>, socket: impl Into<PathBuf>) -> LocalSession {
        let socket = socket.into();
        LocalSession {
            label: label.into(),
            tried: vec![socket.clone()],
            socket,
        }
    }

    /// The local session, resolved through [`crate::paths`] — which
    /// shed owns rather than roost's own resolver, because roost's picks the
    /// `-dev` socket from the *consuming* crate's build profile.
    ///
    /// Labelled `localhost`, the name the clients show this host under.
    pub fn default_local() -> LocalSession {
        let resolved = local_session_socket();
        LocalSession {
            label: "localhost".to_string(),
            socket: resolved.path,
            tried: resolved.tried,
        }
    }

    /// Where this reach dials.
    pub fn socket(&self) -> &Path {
        &self.socket
    }
}

#[async_trait::async_trait]
impl RoostReach for LocalSession {
    fn label(&self) -> &str {
        &self.label
    }

    async fn ensure(&self) -> Result<RoostEndpoint, ReachError> {
        if self.socket.exists() {
            return Ok(RoostEndpoint::Unix(self.socket.clone()));
        }
        // **`NoSession`, not `NotInstalled`.** A missing socket says nothing at
        // all about whether the binary is there — this resolver looks for a
        // *session*, and the machine it looks on is the one shed is running on,
        // where a `roost-session` may well be installed and simply not started.
        // That is the same distinction the SSH ladder draws between exit 127 and
        // `client-bridge: no session`, and a client offering "install roost" on
        // its own laptop because no session happened to be up would be wrong in
        // the ordinary case.
        Err(ReachError::new(
            ReachKind::NoSession,
            format!(
                "no roost-session at {}",
                self.tried
                    .iter()
                    .map(|p| p.display().to_string())
                    .collect::<Vec<_>>()
                    .join(", ")
            ),
        ))
    }

    async fn invalidate(&self) {}
}

/// A loopback port somebody else already pointed at a session, with a name.
///
/// shed-mobile's reach: Dart stands up the `dartssh2` bridge, keeps it working
/// across a network change, and hands Rust the port — so `ensure` has nothing to
/// do and `invalidate` nothing to rebuild. The `label` is the machine's name,
/// which is what makes a failure message read in the vocabulary the user typed.
pub struct LabelledPort {
    label: String,
    port: u16,
}

impl LabelledPort {
    pub fn new(label: impl Into<String>, port: u16) -> LabelledPort {
        LabelledPort {
            label: label.into(),
            port,
        }
    }

    pub fn port(&self) -> u16 {
        self.port
    }
}

#[async_trait::async_trait]
impl RoostReach for LabelledPort {
    fn label(&self) -> &str {
        &self.label
    }

    async fn ensure(&self) -> Result<RoostEndpoint, ReachError> {
        Ok(RoostEndpoint::TcpLoopback(self.port))
    }

    async fn invalidate(&self) {}
}

/// The hub seam's [`FixedPort`] reaches a roost-session too — same port, same
/// "somebody else owns it" contract. It carries no name of its own, so its label
/// is a constant; a client with a machine name to report should use
/// [`LabelledPort`].
#[async_trait::async_trait]
impl RoostReach for FixedPort {
    fn label(&self) -> &str {
        "fixed-port"
    }

    async fn ensure(&self) -> Result<RoostEndpoint, ReachError> {
        Ok(RoostEndpoint::TcpLoopback(self.0))
    }

    async fn invalidate(&self) {}
}

/// A reach that is known not to exist, and says why.
///
/// The honest answer for a machine nothing has been mapped for — the Tauri
/// harness's unmapped-machine case, and any client that wants a row rendered as
/// unreachable-with-a-reason rather than silently missing.
pub struct UnreachableReach {
    label: String,
    error: ReachError,
}

impl UnreachableReach {
    /// A reach with a reason and no family — nothing was mapped, nothing was
    /// tried, so there is nothing to classify.
    pub fn new(label: impl Into<String>, reason: impl Into<String>) -> UnreachableReach {
        UnreachableReach::typed(label, ReachError::other(reason))
    }

    /// A reach that is down for a reason somebody already classified — a probe
    /// that came back `not-installed`, a host the last connect could not
    /// authenticate to. The kind rides through to `Down { kind }` and the
    /// client's button reads off it.
    pub fn typed(label: impl Into<String>, error: ReachError) -> UnreachableReach {
        UnreachableReach {
            label: label.into(),
            error,
        }
    }
}

#[async_trait::async_trait]
impl RoostReach for UnreachableReach {
    fn label(&self) -> &str {
        &self.label
    }

    async fn ensure(&self) -> Result<RoostEndpoint, ReachError> {
        Err(self.error.clone())
    }

    async fn invalidate(&self) {}
}

// ---------------------------------------------------------------------------
// the SSH bridge
// ---------------------------------------------------------------------------

/// A live SSH transport to one machine's roost-session, as this module needs it.
///
/// Two methods, because two are all [`SshBridge`] uses — and behind a trait
/// because the production implementation spawns `ssh` child processes, which a
/// unit test cannot assert against without either a real host or a fake binary.
#[async_trait::async_trait]
pub trait Tunnel: Send + Sync {
    /// The local Unix socket a client dials. Bound only after the tunnel has
    /// been established.
    fn bridge_socket(&self) -> &Path;

    /// The most recent per-connection failure, typed, with the exec generation
    /// roost recorded it at. `None` when this tunnel has had none.
    ///
    /// **This is a LATE record and reading it is the whole point.** A bridge
    /// connection is a `ssh … exec roost-session client-bridge` behind a local
    /// Unix socket; the master is warmed up with a plain `true` before any of
    /// them run, so `open`/`establish` succeed on a host where the ladder later
    /// falls off its end at exit 127. The classification for that exec only
    /// exists after it has died, and it arrives here.
    fn last_error(&self) -> Option<RecordedReach>;

    /// Close the mux and remove the scratch directory. Idempotent.
    async fn shutdown(&self);
}

/// roost's [`SshTunnel`] plus the target its failures are *about*.
///
/// The target is carried because roost's copy is written with the host in it
/// ([`SshFailure::message`](roost_ipc::ssh::SshFailure::message) interpolates
/// it — "run `ssh workbox` once in a terminal") and `SshTunnel` does not expose
/// the target it was opened for. Rendering the sentence without it, or
/// re-deriving it from the scratch path, would both be worse than holding the
/// one `String` the opener already had in its hand.
struct BridgeTunnel {
    inner: SshTunnel,
    target: String,
}

#[async_trait::async_trait]
impl Tunnel for BridgeTunnel {
    fn bridge_socket(&self) -> &Path {
        self.inner.bridge_socket()
    }

    fn last_error(&self) -> Option<RecordedReach> {
        self.inner.last_error().map(|recorded| RecordedReach {
            // roost's watermark, not the family's own generation: see
            // [`RecordedReach::generation`].
            generation: recorded.generation,
            error: ReachError::from_ssh_failure(&recorded.failure, &self.target),
        })
    }

    async fn shutdown(&self) {
        self.inner.shutdown().await;
    }
}

/// How a [`SshBridge`] gets a [`Tunnel`] — the seam a test replaces.
///
/// One method rather than roost's two (`open` then `establish`), because the two
/// are never useful apart here: a tunnel that opened but did not establish has
/// no bound socket and nothing to hand back, and the caller's only sane move is
/// to tear it down. Folding them keeps that teardown in one place.
#[async_trait::async_trait]
pub trait TunnelOpener: Send + Sync {
    async fn open(
        &self,
        host_id: &str,
        target: &SshTarget,
        options: SshTunnelOptions,
    ) -> Result<Box<dyn Tunnel>, ReachError>;

    /// [`Self::open`], with any teardown it has to do on the way out — a
    /// tunnel that opened and then failed to establish — handed to `teardown`
    /// instead of awaited inline (plan 026 §3.3): the caller may be cancelled
    /// mid-open, and a teardown cancelled with it skips roost's own cleanup.
    ///
    /// Defaulted to [`Self::open`], for an opener with no teardown of its own
    /// to hand over (a test's scripted one).
    async fn open_owned(
        &self,
        host_id: &str,
        target: &SshTarget,
        options: SshTunnelOptions,
        _teardown: &TeardownSink,
    ) -> Result<Box<dyn Tunnel>, ReachError> {
        self.open(host_id, target, options).await
    }
}

/// Where a [`SshBridge`]'s tunnel teardowns run: a `JoinSet` the bridge OWNS,
/// not its caller's future (plan 026 §3.3, R3).
///
/// roost's `SshTunnel::shutdown` marks the tunnel closed first, so its `Drop`
/// then skips the cleanup; a shutdown cancelled midway — a watcher aborted
/// while its `ensure` awaited the old tunnel's teardown — would leave the
/// master and the scratch directory behind. Run here, the teardown finishes
/// whatever happens to the caller, and [`RoostReach::shutdown`] joins every one
/// still running.
#[derive(Clone, Default)]
pub struct TeardownSink {
    set: Arc<std::sync::Mutex<tokio::task::JoinSet<()>>>,
}

impl TeardownSink {
    fn set(&self) -> std::sync::MutexGuard<'_, tokio::task::JoinSet<()>> {
        self.set.lock().unwrap_or_else(|e| e.into_inner())
    }

    /// Run `teardown` in a task this sink owns and wait for it. A caller
    /// cancelled while it waits cancels only its wait; the teardown goes on.
    pub async fn run(&self, teardown: futures_util::future::BoxFuture<'static, ()>) {
        let (done, finished) = tokio::sync::oneshot::channel::<()>();
        {
            let mut set = self.set();
            // Finished teardowns are reaped as new ones arrive, so the set holds
            // only what is still running.
            while set.try_join_next().is_some() {}
            set.spawn(async move {
                teardown.await;
                let _ = done.send(());
            });
        }
        let _ = finished.await;
    }

    /// Wait for every teardown still running. Nothing is aborted.
    pub async fn join_all(&self) {
        let mut set = std::mem::take(&mut *self.set());
        while set.join_next().await.is_some() {}
    }

    /// Let every running teardown finish on its own — what a dropped bridge
    /// does, rather than abort one midway (which is a `JoinSet`'s own `Drop`).
    fn detach_all(&self) {
        self.set().detach_all();
    }
}

/// The production opener: roost's own [`SshTunnel`], opened and established.
pub struct SystemSshTunnels;

/// roost's own classification of an open/establish failure, kept.
///
/// [`SshTunnelError`](roost_ipc::ssh::SshTunnelError) splits by who can act on
/// it: an `Ssh` arm carries a [`SshFailure`](roost_ipc::ssh::SshFailure) that
/// was read off the far side's stderr, and a `Local` arm is this side's own
/// (a scratch directory that would not create, a socket that would not bind),
/// which has no family and no remedy on the remote host. That is exactly the
/// [`ReachKind::Other`] boundary, so the two map onto each other without a
/// judgement call.
///
/// This function is the reason `ReachError` exists at all: the string this used
/// to return was `SshTunnelError`'s `Display`, which IS
/// `failure.message(target)` — so the classification was *computed*, rendered,
/// and thrown away, one call before the only code that wanted it.
fn reach_error(target: &str, error: &roost_ipc::ssh::SshTunnelError) -> ReachError {
    match error.failure() {
        Some(failure) => ReachError::from_ssh_failure(failure, target),
        None => ReachError::other(error.to_string()),
    }
}

impl SystemSshTunnels {
    /// Open and establish; a failed establish's teardown goes to `teardown`
    /// when there is one, else it is awaited inline.
    async fn open_with(
        host_id: &str,
        target: &SshTarget,
        options: SshTunnelOptions,
        teardown: Option<&TeardownSink>,
    ) -> Result<Box<dyn Tunnel>, ReachError> {
        let tunnel = SshTunnel::open(host_id, target, options)
            .await
            .map_err(|e| reach_error(&target.raw, &e))?;
        if let Err(e) = tunnel.establish().await {
            // The async teardown, not `Drop`'s blocking one: we are already in a
            // runtime, and roost's `Drop` explicitly exists for the case where
            // nobody could await. An establish that failed still owns a scratch
            // directory and possibly a `ControlPersist` master — and the
            // teardown is the bridge's to own (plan 026 §3.3), so a caller
            // cancelled right here does not cancel it.
            match teardown {
                Some(sink) => {
                    sink.run(Box::pin(async move { tunnel.shutdown().await }))
                        .await
                }
                None => tunnel.shutdown().await,
            }
            return Err(reach_error(&target.raw, &e));
        }
        Ok(Box::new(BridgeTunnel {
            inner: tunnel,
            target: target.raw.clone(),
        }))
    }
}

#[async_trait::async_trait]
impl TunnelOpener for SystemSshTunnels {
    async fn open(
        &self,
        host_id: &str,
        target: &SshTarget,
        options: SshTunnelOptions,
    ) -> Result<Box<dyn Tunnel>, ReachError> {
        Self::open_with(host_id, target, options, None).await
    }

    async fn open_owned(
        &self,
        host_id: &str,
        target: &SshTarget,
        options: SshTunnelOptions,
        teardown: &TeardownSink,
    ) -> Result<Box<dyn Tunnel>, ReachError> {
        Self::open_with(host_id, target, options, Some(teardown)).await
    }
}

/// Everything [`SshBridge`] would otherwise read from the environment.
///
/// A bundle rather than lookups so nothing about a shipped shed is steered by a
/// variable meant for roost's own test lane. In particular this module NEVER
/// calls [`SshTunnelOptions::from_env`]: that reads `ROOST_SSH_BIN` and
/// `ROOST_TEST_MODE`, and the latter sets `jail_fs_root`, which decides which
/// remote binary the exec chain resolves. shed pins it to `false`.
#[derive(Clone)]
pub struct SshBridgeOptions {
    /// The `ssh` binary. `None` → `ssh` on the PATH.
    pub ssh_bin: Option<PathBuf>,
    /// Candidate parents for roost's per-attempt scratch directory, in
    /// preference order. Empty → `$TMPDIR` then `/tmp`, roost's own order.
    pub scratch_parents: Vec<PathBuf>,
    /// The `ssh_config` files roost's generated config includes. `None` →
    /// `$HOME/.ssh/config` + `/etc/ssh/ssh_config`.
    pub config_paths: Option<SshConfigPaths>,
    /// How a tunnel is obtained. The test seam.
    pub opener: Arc<dyn TunnelOpener>,
    /// The app's spawn gate (plan 026 §3.3): a bridge establishes a tunnel,
    /// and an [`SshExec`] spawns, only inside one of its sections. `None` — the
    /// default, and the phone's — spawns freely.
    pub spawn_gate: Option<SpawnGate>,
    /// The app's shared teardown sink (plan 026 §3.3, F4): every bridge's
    /// tunnel teardowns run there, so one still running when its bridge is
    /// dropped — a removed host's — is joined by the app's shutdown rather
    /// than detached. `None`: a sink of the bridge's own.
    pub teardowns: Option<TeardownSink>,
}

impl Default for SshBridgeOptions {
    fn default() -> SshBridgeOptions {
        SshBridgeOptions {
            ssh_bin: None,
            scratch_parents: Vec::new(),
            config_paths: None,
            opener: Arc::new(SystemSshTunnels),
            spawn_gate: None,
            teardowns: None,
        }
    }
}

/// `$TMPDIR` then `/tmp` — roost's own candidate order, spelled here rather than
/// taken from [`SshTunnelOptions::from_env`] so the two variables that steer the
/// exec chain are never read alongside it.
fn default_scratch_parents() -> Vec<PathBuf> {
    let mut parents: Vec<PathBuf> = Vec::new();
    if let Some(tmpdir) = std::env::var_os("TMPDIR").filter(|value| !value.is_empty()) {
        parents.push(PathBuf::from(tmpdir));
    }
    let fallback = PathBuf::from("/tmp");
    if !parents.contains(&fallback) {
        parents.push(fallback);
    }
    parents
}

/// A directory this process owns and removes when the value dies.
///
/// Hand-rolled rather than `tempfile` because it is used by the *library*, and
/// [`SshBridge`] must not add a non-dev dependency to `shed-app` for four lines
/// of `create_dir_all`. Mode 0700: it holds an `ssh_config` naming a
/// `known_hosts` file, which is a host-key pinning decision, and a
/// world-writable one would be worth nothing.
struct ScratchDir(PathBuf);

impl ScratchDir {
    fn new(name: &str) -> std::io::Result<ScratchDir> {
        use std::os::unix::fs::DirBuilderExt as _;

        static NEXT: AtomicU64 = AtomicU64::new(0);
        let path = std::env::temp_dir().join(format!(
            "shed-roost-{name}-{}-{}",
            std::process::id(),
            NEXT.fetch_add(1, Ordering::Relaxed)
        ));
        let _ = std::fs::remove_dir_all(&path);
        std::fs::DirBuilder::new().mode(0o700).create(&path)?;
        Ok(ScratchDir(path))
    }
}

impl Drop for ScratchDir {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

/// One machine's roost-session, over roost's own SSH client-bridge.
///
/// ## Why not `ssh -N -L`
///
/// The reach `sx` and the Tauri app use for a machine's RC hub is a local
/// forward onto a known remote port. That is not available here: a
/// roost-session's socket path is resolved on the *far* side (XDG runtime dir,
/// uid, the `-dev` sibling) and never sent, so there is nothing to name in a
/// `-L`. roost's answer — a local `bridge.sock` whose every accepted connection
/// gets its own `ssh -T <target> "… exec roost-session client-bridge"` over a
/// shared `ControlMaster` — is the transport, and reusing it means the candidate
/// ladder and the failure classification behind it come from the pin.
///
/// ## The re-establish order is load-bearing
///
/// [`RoostReach::ensure`] on an invalidated bridge **shuts the old tunnel down
/// and drops it first**, then opens a fresh one. Not an optimisation: roost's
/// `open` sweeps the host's older scratch directories and refuses to reclaim one
/// whose `bridge.sock` still answers ("another Roost owns this target"). Opening
/// before tearing down would make the bridge refuse to rebuild itself.
pub struct SshBridge {
    label: String,
    /// The machine name, sanitized into the token roost names its scratch
    /// directory with.
    host_id: String,
    target: SshTarget,
    options: SshTunnelOptions,
    opener: Arc<dyn TunnelOpener>,
    /// The held tunnel. A `tokio` mutex, and it is held across the open: two
    /// concurrent `ensure`s must not each spawn a tunnel to the same machine —
    /// the loser's would be a live `ssh` master nothing ever tears down.
    held: tokio::sync::Mutex<Held>,
    /// The offset the held tunnel's generations are reported at, and the
    /// replaced tunnels' records. Shared with the teardown task, which settles
    /// it ([`Numbers::settle`]) whether or not the `ensure` that started it is
    /// still waiting.
    numbers: Arc<std::sync::Mutex<Numbers>>,
    invalidated: AtomicBool,
    /// Where every tunnel teardown runs (plan 026 §3.3) — never the caller's
    /// future, so a cancelled `ensure` never cancels one. The app's shared
    /// sink when it passed one ([`SshBridgeOptions::teardowns`]), else this
    /// bridge's own.
    teardowns: TeardownSink,
    /// Whether [`Self::teardowns`] is this bridge's alone.
    owns_teardowns: bool,
    /// Woken by [`RoostReach::shutdown`]: an establishment in flight gives up.
    stop: tokio::sync::Notify,
    /// The app's spawn gate, when it has one: a tunnel is established only
    /// inside one of its sections, and once it has closed no endpoint is
    /// handed out at all.
    gate: Option<SpawnGate>,
    /// Set by [`RoostReach::shutdown`], read under `held`: a bridge that has
    /// shut down never establishes again.
    closing: AtomicBool,
    /// The entry this bridge reaches, for its identity file (a shed whose
    /// server entry names one, plan 037 A8): checked by every `ensure` before
    /// an endpoint is handed out ([`shed_core::machine::check_identity`]). The
    /// connections a held tunnel makes later are roost's own and are not
    /// checked again.
    entry: SshEndpoint,
    /// Holds the generated per-machine `ssh_config` when the entry pins a
    /// `known_hosts` file or names an identity file. Never read — it is owned
    /// for its `Drop`, which is what removes the directory when the bridge goes.
    _config_dir: Option<ScratchDir>,
    config_path: Option<PathBuf>,
}

/// What a bridge holds between `ensure`s.
#[derive(Default)]
struct Held {
    tunnel: Option<Box<dyn Tunnel>>,
    /// The held tunnel's [`TransportId`]: every tunnel opened gets the next
    /// one, from 1 ([`TransportId::HELD`] is 0).
    id: u64,
    /// Ends when the teardown of the tunnel last replaced has settled
    /// [`Numbers`]. The next `ensure` waits for it before it opens a successor,
    /// also when the `ensure` that started the teardown was cancelled.
    draining: Option<tokio::sync::oneshot::Receiver<()>>,
}

/// The numbering that makes a bridge's generations monotonic across a
/// replacement ([`RecordedReach::generation`]), and the replaced tunnels'
/// records.
///
/// **`base` moves only while no successor is held:** it is lifted when a
/// tunnel is taken out, and again by that tunnel's teardown
/// ([`Numbers::settle`]) before any successor is opened (`ensure` waits for
/// [`Held::draining`]). So a reader holding `held` that finds a tunnel there
/// always pairs its generation with its own base.
#[derive(Default)]
struct Numbers {
    /// Added to every generation the held tunnel reports. Starts at zero, so
    /// the first tunnel's numbers are roost's own.
    base: u64,
    /// The last [`RETIRED_KEPT`] replaced tunnels, oldest first, for a call
    /// still in flight on one of them ([`RoostReach::last_error_of`]).
    retired: std::collections::VecDeque<Retired>,
}

impl Numbers {
    /// A replaced tunnel's teardown is done: keep its final record, and lift
    /// the base past it, so a successor's first record is news to a reader
    /// who was shown it. roost's drain lets the connections still in flight on
    /// the tunnel finish, and each records its verdict before its client sees
    /// the close — so this record may be numbered past the one the tunnel had
    /// when it was taken out.
    fn settle(&mut self, id: u64, base: u64, recorded: Option<RecordedReach>) {
        let last = recorded.as_ref().map_or(0, |recorded| recorded.generation);
        self.base = self.base.max(base.saturating_add(last).saturating_add(1));
        if let Some(retired) = self.retired.iter_mut().find(|retired| retired.id == id) {
            retired.record = RetiredRecord::Settled(recorded);
        }
    }
}

/// How many replaced tunnels' records a bridge keeps. A call in flight
/// across more replacements than this reads nothing for its own tunnel, and
/// reports its failure's own text.
const RETIRED_KEPT: usize = 4;

/// A replaced tunnel, as [`RoostReach::last_error_of`] reads it.
struct Retired {
    id: u64,
    /// The base its generations were reported at while it was held.
    base: u64,
    record: RetiredRecord,
}

enum RetiredRecord {
    /// Its teardown is still running, and the calls it is draining may still
    /// record: read it live.
    Draining(Arc<dyn Tunnel>),
    /// Its teardown is done: its final record.
    Settled(Option<RecordedReach>),
}

impl Retired {
    fn last_error(&self) -> Option<RecordedReach> {
        let recorded = match &self.record {
            RetiredRecord::Draining(tunnel) => tunnel.last_error(),
            RetiredRecord::Settled(recorded) => recorded.clone(),
        }?;
        Some(RecordedReach {
            generation: self.base.saturating_add(recorded.generation),
            error: recorded.error,
        })
    }
}

impl SshBridge {
    /// Build a bridge for one `machines:` entry. Nothing is spawned until
    /// [`RoostReach::ensure`] runs.
    pub fn new(entry: &SshEndpoint, options: SshBridgeOptions) -> Result<SshBridge, ForwardError> {
        let SshBridgeOptions {
            ssh_bin,
            scratch_parents,
            config_paths,
            opener,
            spawn_gate,
            teardowns,
        } = options;
        let target = ssh_target(entry)?;
        let host_id = host_id(&entry.name);

        let base = config_paths.unwrap_or_else(SshConfigPaths::from_env);
        let Pinned {
            dir: config_dir,
            path: config_path,
            paths: tunnel_config_paths,
        } = pinned_config(entry, &host_id, base)?;

        let scratch_parents = if scratch_parents.is_empty() {
            default_scratch_parents()
        } else {
            scratch_parents
        };

        Ok(SshBridge {
            label: entry.name.clone(),
            host_id,
            target,
            options: SshTunnelOptions {
                config_paths: tunnel_config_paths,
                scratch_parents,
                ssh_bin: ssh_bin.unwrap_or_else(|| "ssh".into()),
                // Never from the environment. `ROOST_TEST_MODE` steers which
                // remote binary roost's exec chain resolves; a shed that read it
                // would exec whatever a stray variable pointed at.
                jail_fs_root: false,
            },
            opener,
            held: tokio::sync::Mutex::new(Held::default()),
            numbers: Arc::default(),
            invalidated: AtomicBool::new(false),
            owns_teardowns: teardowns.is_none(),
            teardowns: teardowns.unwrap_or_default(),
            stop: tokio::sync::Notify::new(),
            gate: spawn_gate,
            closing: AtomicBool::new(false),
            entry: entry.clone(),
            _config_dir: config_dir,
            config_path,
        })
    }

    /// What a bridge that is shutting down answers.
    fn shutting_down(&self) -> ReachError {
        ReachError::other(format!("{}: {ShuttingDown}", target_token(&self.label)))
    }

    /// Resolve once the exit has begun for this bridge: its own
    /// [`RoostReach::shutdown`], or the app's spawn gate closing.
    async fn stopped(&self) {
        let own = async {
            loop {
                let notified = self.stop.notified();
                tokio::pin!(notified);
                notified.as_mut().enable();
                if self.closing.load(Ordering::SeqCst) {
                    return;
                }
                notified.await;
            }
        };
        match &self.gate {
            Some(gate) => tokio::select! {
                () = own => {}
                () = gate.closing() => {}
            },
            None => own.await,
        }
    }

    fn numbers(&self) -> std::sync::MutexGuard<'_, Numbers> {
        self.numbers.lock().unwrap_or_else(|e| e.into_inner())
    }

    /// The ssh target string roost was handed — `ssh://[user@]host[:port]`.
    pub fn target(&self) -> &str {
        &self.target.raw
    }

    /// The generated per-machine `ssh_config`, when the entry pinned a
    /// `known_hosts` file. `None` when it did not.
    pub fn ssh_config_path(&self) -> Option<&Path> {
        self.config_path.as_deref()
    }
}

#[async_trait::async_trait]
impl RoostReach for SshBridge {
    fn label(&self) -> &str {
        &self.label
    }

    async fn ensure(&self) -> Result<RoostEndpoint, ReachError> {
        Ok(self.ensure_with_id().await?.endpoint)
    }

    async fn ensure_with_id(&self) -> Result<Ensured, ReachError> {
        let mut held = self.held.lock().await;
        // **No endpoint once the exit has begun** (plan 026 §3.3, R10) — not
        // even a held tunnel's: every connection to its bridge socket is an
        // `ssh` roost spawns in a task of its own, past any gate here.
        if self.closing.load(Ordering::SeqCst)
            || self.gate.as_ref().is_some_and(SpawnGate::is_closed)
        {
            return Err(self.shutting_down());
        }
        // The entry's identity file, checked on every `ensure`, before any
        // endpoint is handed out (plan 037 A8): one that cannot be used is a
        // typed refusal ([`ReachError::identity_refusal`]) that names the entry,
        // and nothing is opened. A connection the held tunnel makes later is
        // roost's own spawn and is not checked again; this is the early, clear
        // error, not a guard on every ssh.
        check_identity(&self.entry).map_err(ReachError::identity)?;
        if !self.invalidated.load(Ordering::SeqCst) {
            if let Some(tunnel) = held.tunnel.as_ref() {
                let recorded = tunnel.last_error().map_or(0, |recorded| {
                    self.numbers().base.saturating_add(recorded.generation)
                });
                return Ok(Ensured {
                    endpoint: RoostEndpoint::Unix(tunnel.bridge_socket().to_path_buf()),
                    transport: TransportId(held.id),
                    recorded,
                });
            }
        }
        // Shut down BEFORE opening — see the type's doc: roost refuses to
        // reclaim a scratch directory whose bridge socket still answers.
        if let Some(tunnel) = held.tunnel.take() {
            // **Where the monotonicity invariant is kept** (see
            // [`RecordedReach::generation`]). roost's generation counter lives
            // on the `SshTunnel`, so the replacement about to be opened starts
            // its numbering at the bottom again while every reader's watermark
            // is per watcher and remembers the number it was last shown. Lift
            // the base past everything this tunnel could ever have reported —
            // its record now, and its final one once its teardown has drained
            // it ([`Numbers::settle`]) — and the successor's first record is
            // strictly greater than the predecessor's last, which is what "a
            // record from a new tunnel is never discarded as stale" means.
            //
            // The `+ 1` makes that true without assuming roost numbers its
            // first exec from one rather than from zero. `saturating_add`
            // rather than `+`: the sum can never wrap back down to a small
            // number the way a restarting counter did, which is the whole
            // failure this exists to remove. At the (unreachable — 2^64 failed
            // execs on one bridge) ceiling it stops advancing instead, and a
            // record that stops being news is the safe end of that trade.
            let tunnel: Arc<dyn Tunnel> = Arc::from(tunnel);
            let id = held.id;
            let base = {
                let mut numbers = self.numbers();
                let base = numbers.base;
                let last = tunnel
                    .last_error()
                    .map_or(0, |recorded| recorded.generation);
                numbers.base = base.saturating_add(last).saturating_add(1);
                // **Its record outlives it**, for the calls still in flight on
                // it ([`RoostReach::last_error_of`]): another caller's
                // invalidate is what got it replaced, and their verdicts are
                // about IT. Read live while its teardown drains those calls.
                numbers.retired.push_back(Retired {
                    id,
                    base,
                    record: RetiredRecord::Draining(Arc::clone(&tunnel)),
                });
                while numbers.retired.len() > RETIRED_KEPT {
                    numbers.retired.pop_front();
                }
                base
            };
            // **The teardown is the bridge's, not this caller's** (plan 026
            // §3.3, R3): it runs in the bridge's own `JoinSet` and this future
            // only waits for it, so a watcher or probe aborted right here
            // cancels its wait and never roost's shutdown midway — nor the
            // settling of the numbering after it, which the task does itself.
            let (settled, draining) = tokio::sync::oneshot::channel::<()>();
            held.draining = Some(draining);
            let numbers = Arc::clone(&self.numbers);
            self.teardowns
                .run(Box::pin(async move {
                    tunnel.shutdown().await;
                    let recorded = tunnel.last_error();
                    numbers
                        .lock()
                        .unwrap_or_else(|e| e.into_inner())
                        .settle(id, base, recorded);
                    drop(tunnel);
                    drop(settled);
                }))
                .await;
        }
        // A replaced tunnel's teardown settles the numbering before any
        // successor is opened — also one whose `ensure` was cancelled while it
        // waited: this one waits for it instead. Cancelled here in turn, the
        // wait is left for the next.
        if let Some(draining) = held.draining.as_mut() {
            let _ = draining.await;
            held.draining = None;
        }
        // Cleared before the open, not after: an `invalidate` that lands while
        // this open is in flight must survive it, or the tunnel it was warning
        // about would be kept.
        self.invalidated.store(false, Ordering::SeqCst);

        // **The spawn section** (plan 026 §3.3): the establishment spawns the
        // master, and it is held in `held` — where [`RoostReach::shutdown`]
        // finds it — before the section ends.
        let _section: Option<SpawnSection> = match &self.gate {
            Some(gate) => Some(gate.enter().map_err(|_| self.shutting_down())?),
            None => None,
        };
        // **An establishment is abandoned, never waited for, once the exit
        // begins** (plan 026 §3.3, F3): roost gives one up to 30 s, and the
        // gate's close or this bridge's own shutdown must not wait that long
        // on `held`. On either signal the open future is DROPPED here. What
        // that costs is roost's own cleanup of a partial tunnel, run inside
        // the drop: the establishing `ssh` is a `kill_on_drop` child, SIGKILLed
        // as its future goes, and `SshTunnel::Drop` asks any master it had
        // already forked to exit (`blocking_exit_master`: bounded by roost's
        // 2 s teardown budget, then a kill and a reap of that SIGKILLed
        // `ssh -O exit`). It blocks the dropping worker only that long. The
        // same path runs when phase 0 aborts a client mid-establishment.
        let opened = tokio::select! {
            biased;
            () = self.stopped() => return Err(self.shutting_down()),
            opened = self.opener.open_owned(
                &self.host_id,
                &self.target,
                self.options.clone(),
                &self.teardowns,
            ) => opened,
        };
        // The message is prefixed, the KIND is not touched: roost classified
        // this and shed's job is to say which reach it was about.
        let tunnel = opened.map_err(|e| {
            ReachError::new(
                e.kind,
                format!("{}: {}", target_token(&self.label), e.message),
            )
        })?;
        let socket = tunnel.bridge_socket().to_path_buf();
        let recorded = tunnel.last_error().map_or(0, |recorded| {
            self.numbers().base.saturating_add(recorded.generation)
        });
        held.tunnel = Some(tunnel);
        held.id += 1;
        Ok(Ensured {
            endpoint: RoostEndpoint::Unix(socket),
            transport: TransportId(held.id),
            recorded,
        })
    }

    async fn invalidate(&self) {
        self.invalidated.store(true, Ordering::SeqCst);
    }

    /// The record of the tunnel `id` names: the held one's
    /// ([`Self::last_error`]), or a replaced one's while the bridge still
    /// keeps it — at the generation it was reported at while held.
    ///
    /// **A replaced tunnel's record is read without `held`**: the `ensure`
    /// that replaced it holds `held` through its teardown and the successor's
    /// open (up to roost's 30 s), and the call asking about the old tunnel
    /// must not wait on either. Its entry is read under `numbers` alone, which
    /// is released before `held` is taken; the order everywhere is `held`,
    /// then `numbers`, and `numbers` is never held while waiting for `held`.
    /// A tunnel retired while this waited for `held` is found by the second
    /// look.
    async fn last_error_of(&self, id: TransportId) -> Option<RecordedReach> {
        if id == TransportId::HELD {
            return self.last_error().await;
        }
        let retired = |numbers: &Numbers| {
            numbers
                .retired
                .iter()
                .find(|retired| retired.id == id.0)
                .map(Retired::last_error)
        };
        if let Some(recorded) = retired(&self.numbers()) {
            return recorded;
        }
        let held = self.held.lock().await;
        // A tunnel taken out by a replacement whose open then failed is no
        // longer held, though nothing has had its id since: it is retired.
        if let Some(tunnel) = held.tunnel.as_ref().filter(|_| id.0 == held.id) {
            let recorded = tunnel.last_error()?;
            return Some(RecordedReach {
                generation: self.numbers().base.saturating_add(recorded.generation),
                error: recorded.error,
            });
        }
        retired(&self.numbers()).flatten()
    }

    /// The held tunnel's own last word, at the bridge's own generation.
    ///
    /// Read under the same mutex `ensure` holds across an open, so a caller can
    /// never see a tunnel that is half-replaced, nor a new tunnel's generation
    /// paired with the offset of the one it replaced. A bridge with nothing
    /// held (never ensured, or torn down) has nothing to report — its reason
    /// came back from `ensure` instead, where it was not late.
    ///
    /// The generation reported is the held tunnel's plus the bridge's base, so
    /// it never restarts across a re-establish ([`RecordedReach::generation`]).
    async fn last_error(&self) -> Option<RecordedReach> {
        let held = self.held.lock().await;
        let recorded = held.tunnel.as_ref()?.last_error()?;
        Some(RecordedReach {
            generation: self.numbers().base.saturating_add(recorded.generation),
            error: recorded.error,
        })
    }

    /// **Shut this bridge down for good** (plan 026 §3.3): refuse every later
    /// establishment, hand the live tunnel's teardown to the bridge's own
    /// `JoinSet`, and join every teardown there. No timeout here and none
    /// around it: roost bounds its own shutdown (a 2 s drain, then a 2 s
    /// `exit_master`), and cancelling it midway is what skips its `Drop`.
    ///
    /// The closing flag is set before `held` is taken, and `ensure` reads it
    /// under `held`, so none starts after; one already in flight selects on
    /// the stop signal sent below and is abandoned (F3) — its partial tunnel's
    /// cleanup is roost's own `Drop`, bounded by a SIGKILLed reap — so `held`
    /// is free within that, not after roost's 30 s establishment budget.
    async fn shutdown(&self) {
        self.closing.store(true, Ordering::SeqCst);
        // An establishment in flight holds `held`: tell it to give up (it
        // selects on this), so the lock below is not a wait on roost's 30 s.
        self.stop.notify_waiters();
        let tunnel = self.held.lock().await.tunnel.take();
        if let Some(tunnel) = tunnel {
            self.teardowns
                .run(Box::pin(async move {
                    tunnel.shutdown().await;
                    drop(tunnel);
                }))
                .await;
        }
        self.teardowns.join_all().await;
    }
}

impl Drop for SshBridge {
    /// A bridge dropped with a teardown still running lets it FINISH: a
    /// `JoinSet`'s own `Drop` would abort it midway, which is the failure the
    /// set exists to prevent. A SHARED sink (the app's, F4) keeps the task, so
    /// the app's shutdown still joins it; a bridge's own sink detaches it.
    fn drop(&mut self) {
        if self.owns_teardowns {
            self.teardowns.detach_all();
        }
    }
}

/// The `[user@]host` half of the target — what an `ssh_config` `Host` pattern
/// has to match, which is the host as written and never the user or the port.
fn target_host(entry: &SshEndpoint) -> String {
    if entry.host.is_empty() {
        entry.name.clone()
    } else {
        entry.host.clone()
    }
}

/// `ssh://[user@]host[:port]` from a `machines:` entry, classified by roost.
///
/// The scheme is always spelled, for two reasons. It is the only form roost's
/// `classify` accepts a port in — a bare `host:port` is explicitly refused — and
/// it keeps the string away from `classify`'s `localhost` sentinel, which
/// resolves the LOCAL session socket through roost's own build-profile-sensitive
/// resolver. A machine named `localhost` is still an ssh target here.
///
/// The user is omitted when the entry names none and the port when it is 22, so
/// a bare `~/.ssh/config` alias reaches `ssh` as itself and is resolved by `ssh`.
///
/// An **IPv6 literal is bracketed** here and nowhere else. `2001:db8::1` with
/// port 2222 written plainly is `ssh://2001:db8::1:2222`, whose authority every
/// parser — roost's own `split_host_port`, and `ssh`'s — reads from the right as
/// host `2001:db8:` port `:1:2222` or worse. The brackets are the URL form's
/// only way to say where the address ends, which is why roost's own refusal
/// message spells `ssh://[::1]:22`. The `Host` line of the generated pin config
/// keeps the address UNBRACKETED ([`target_host`]) because that is the hostname
/// `ssh` extracts and matches patterns against.
fn ssh_target(entry: &SshEndpoint) -> Result<SshTarget, ForwardError> {
    let host = target_host(entry);
    if host.trim().is_empty() {
        return Err(ForwardError::new(format!(
            "{}: has no host to reach",
            target_token(&entry.name)
        )));
    }
    let user = match entry.user.as_deref().filter(|u| !u.is_empty()) {
        Some(user) => format!("{user}@"),
        None => String::new(),
    };
    let port = if entry.ssh_port == 0 || entry.ssh_port == 22 {
        String::new()
    } else {
        format!(":{}", entry.ssh_port)
    };
    let raw = format!("ssh://{user}{}{port}", url_host(&host));
    match classify(&raw) {
        Ok(ResolvedTransport::Ssh(target)) => Ok(target),
        Ok(other) => Err(ForwardError::new(format!(
            "{}: {raw} is not an ssh target ({other:?})",
            target_token(&entry.name)
        ))),
        Err(e) => Err(ForwardError::new(format!(
            "{}: {e}",
            target_token(&entry.name)
        ))),
    }
}

/// The host as the authority of an `ssh://` URL: an IPv6 literal bracketed,
/// anything else untouched.
///
/// The `:` test is the whole rule. A hostname and an `ssh_config` alias cannot
/// contain a colon, an IPv4 address cannot either, and an IPv6 literal always
/// does — so a colon in a host is an address that needs delimiting, and there is
/// no case where bracketing something else would be right. An address the user
/// already bracketed is left as it is rather than double-wrapped.
fn url_host(host: &str) -> String {
    if host.contains(':') && !(host.starts_with('[') && host.ends_with(']')) {
        format!("[{host}]")
    } else {
        host.to_string()
    }
}

/// The machine name as a scratch-directory token.
///
/// roost reads its own directory names back as `<host_id>-<pid>-<seq>`, parsed
/// from the right, so a `-` inside the id is fine — but a `/` would make the
/// leaf a path and an empty id would make the name unparseable. The length cap
/// is the `sun_path` budget: the directory holds a `bridge.sock`, and 103 bytes
/// is the whole of it.
fn host_id(name: &str) -> String {
    let sanitized: String = name
        .chars()
        .take(32)
        .map(|c| {
            if c.is_ascii_alphanumeric() || matches!(c, '.' | '_' | '-') {
                c
            } else {
                '-'
            }
        })
        .collect();
    if sanitized.is_empty() {
        "machine".to_string()
    } else {
        sanitized
    }
}

/// The per-machine `ssh_config` that pins a host key.
///
/// Ordering is the whole content of this function. `ssh` takes the **first**
/// value it obtains for a keyword, and roost's generated wrapper `Include`s this
/// file first — so the pin block goes at the top, where it beats anything the
/// user's own config says about `UserKnownHostsFile` or
/// `StrictHostKeyChecking` for this host, and the user's config is included
/// *after* it, where it still supplies the `HostName`/`Port`/`IdentityFile` an
/// alias needs.
///
/// The `Include` line is kept (rather than dropped as a double-include) because
/// roost includes *this file*, not `~/.ssh/config`: passing this as
/// `config_paths.user` displaces the user's own config, and without the line
/// nothing would resolve their aliases. `~` is expanded here rather than left to
/// `ssh` so the file says exactly which path it means.
///
/// **Both paths are quoted.** `UserKnownHostsFile` takes a *list* of files, so
/// `ssh` splits its argument on whitespace: an unquoted
/// `/Users/me/Library/Application Support/shed/known_hosts` becomes two
/// half-paths, neither of which exists, and the pin silently degrades into
/// trusting nothing — with `StrictHostKeyChecking yes` above it, into refusing
/// every connection. Double quotes are ssh_config's own escape for exactly this.
/// The `ssh_config` composition one reach to `entry` runs under.
///
/// **Shared by [`SshBridge`] and [`SshExec`] on purpose** (plan 019 §3.6: the
/// exec runner's configuration is the bridge's). The two stacks reach the same
/// host for the same user in the same breath — one to read its inventory, one to
/// run roost's install scripts on it — and a host-key pin that applied to only
/// one of them would be a pin with a hole in it that nothing in either file
/// would show.
struct Pinned {
    /// Owned for its `Drop`, which removes the directory the config lives in.
    dir: Option<ScratchDir>,
    path: Option<PathBuf>,
    paths: SshConfigPaths,
}

fn pinned_config(
    entry: &SshEndpoint,
    host_id: &str,
    base: SshConfigPaths,
) -> Result<Pinned, ForwardError> {
    let known_hosts = entry.known_hosts.as_deref().filter(|k| !k.is_empty());
    let identity_file = entry.identity_file.as_deref().filter(|k| !k.is_empty());
    if known_hosts.is_none() && identity_file.is_none() {
        // No pin: the user's own config and strictness apply, exactly as for
        // any other `ssh` to this host.
        return Ok(Pinned {
            dir: None,
            path: None,
            paths: base,
        });
    }
    let dir = ScratchDir::new(host_id).map_err(|e| {
        ForwardError::new(format!(
            "{}: could not create the ssh config directory: {e}",
            target_token(&entry.name)
        ))
    })?;
    let path = dir.0.join("ssh_config");
    let body = pinned_ssh_config(
        &target_host(entry),
        known_hosts,
        identity_file,
        base.user.as_deref(),
    );
    write_private(&path, body.as_bytes()).map_err(|e| {
        ForwardError::new(format!(
            "{}: could not write {}: {e}",
            target_token(&entry.name),
            path.display()
        ))
    })?;
    Ok(Pinned {
        dir: Some(dir),
        path: Some(path.clone()),
        paths: SshConfigPaths {
            user: Some(path),
            system: base.system,
        },
    })
}

/// How a reach names itself in a sentence a user reads — plan 019 §0's target
/// grammar, applied to a [`SshEndpoint`] whose `name` is either a bare
/// `machines:` key or an already-qualified token.
///
/// `machines:` entries are keyed by a bare name (`mini3`), and every message
/// this module writes about one has always said `machine:mini3`. A shed's roost
/// host arrives through the *same* [`SshEndpoint`] shape (see
/// [`shed_reach_entry`]) but its name is already the grammar's own word,
/// `roost:popos/p019-a` — so the prefix must not be applied twice, or a failure
/// would read `machine:roost:popos/p019-a` and belong to neither vocabulary.
///
/// The test is a `:`, because that is the grammar: a qualified token always has
/// one and a `machines:` key never can (a name with a colon in it could not be
/// addressed as `machine:<name>` unambiguously in the first place).
fn target_token(name: &str) -> std::borrow::Cow<'_, str> {
    if name.contains(':') {
        std::borrow::Cow::Borrowed(name)
    } else {
        std::borrow::Cow::Owned(format!("machine:{name}"))
    }
}

/// The pinned stanza: the host-key pin when the entry names a `known_hosts`
/// file, and the entry's own SSH key when it names an identity file (plan 037
/// A8) — the four lines the Go CLI's ssh config writes for one,
/// `IdentityFile "<path>"`, `IdentitiesOnly yes`, `ControlMaster no`,
/// `ControlPath none`, so every ssh read through this file offers that key
/// first and no key that is only in the agent. A transport that keeps a
/// private master (`-S <path> -o ControlMaster=auto` on its command line,
/// which wins over any config file) keeps it. With no identity file the stanza
/// is byte for byte what it was.
fn pinned_ssh_config(
    host: &str,
    known_hosts: Option<&str>,
    identity_file: Option<&str>,
    user_config: Option<&Path>,
) -> String {
    let mut out = format!("Host {host}\n");
    if let Some(known_hosts) = known_hosts {
        out.push_str(&format!(
            "  UserKnownHostsFile \"{}\"\n  StrictHostKeyChecking yes\n",
            expand_tilde(known_hosts).display()
        ));
    }
    if let Some(path) = identity_file {
        out.push_str(&shed_core::identityfile::identity_config_lines(path, "  "));
    }
    // Only an existing file: an `Include` of a path that is not there is at best
    // silently ignored and at worst an error, and neither is worth risking on
    // every connection to a host whose user simply has no `~/.ssh/config`.
    if let Some(user_config) = user_config.filter(|path| path.exists()) {
        out.push_str(&format!("Include \"{}\"\n", user_config.display()));
    }
    out
}

/// `~` / `~/x` against `$HOME`. Anything else is returned as it was.
fn expand_tilde(path: &str) -> PathBuf {
    let Some(rest) = path.strip_prefix('~') else {
        return PathBuf::from(path);
    };
    let Some(home) = std::env::var_os("HOME").filter(|home| !home.is_empty()) else {
        return PathBuf::from(path);
    };
    let rest = rest.strip_prefix('/').unwrap_or(rest);
    if rest.is_empty() {
        PathBuf::from(home)
    } else {
        PathBuf::from(home).join(rest)
    }
}

/// Write a file only this user can read. It names a host-key pin.
fn write_private(path: &Path, contents: &[u8]) -> std::io::Result<()> {
    use std::io::Write as _;
    use std::os::unix::fs::OpenOptionsExt as _;

    let mut file = std::fs::OpenOptions::new()
        .write(true)
        .create(true)
        .truncate(true)
        .mode(0o600)
        .open(path)?;
    file.write_all(contents)
}

/// A shed's roost host, as a [`SshEndpoint`] — which is what makes the
/// existing [`SshBridge`] reach it **unchanged** (plan 019 §3.6).
///
/// A shed already has an ssh identity, and it is not a new one: `<shed>@<server
/// host> -p <server ssh port>` with `~/.shed/known_hosts` pinned is what the
/// terminal opens, what RC's `ssh_argv` builds and what the phone dials. So the
/// whole of "a shed becomes a roost host" is restating that identity in the
/// shape the bridge already takes — no second transport, no second host-key
/// posture, no second place for the port to be wrong.
///
/// Two fields are decided rather than copied:
///
/// * **`name` is the target grammar's own token**, `roost:<server>/<shed>`, not
///   the shed's bare name. It is what every sentence, row origin and
///   capabilities key says (§0), and it is deliberately distinct from the hub's
///   `<server>/<shed>` so the two rows for one shed can sit side by side under
///   the union rule. [`target_token`] leaves it alone precisely because it is
///   already qualified.
/// * **`known_hosts` is always pinned.** shed mints these host keys itself, so
///   unlike a `machines:` entry there is no user `ssh_config` to defer to and no
///   case where deferring would be right.
///
/// And one is carried when the server entry has it: **`identity_file`** (plan 037
/// A8), the SSH key the entry uses, checked here first (the value rule, and the
/// file is a regular file now). One that cannot be used is the `Err`, naming the
/// server entry — no reach entry, so no ssh is spawned for it. Every transport
/// that takes the entry checks the file again each time it builds a command
/// line or opens (ensures) a tunnel or runner
/// ([`crate::ssh_endpoint::check_identity`]), since the key may be removed after
/// the shed was registered; a connection an already-open tunnel makes later is
/// not checked again.
///
/// A server entry in no mode this client uses (plan 047 §2: its `auth_mode` is absent
/// or anything but `mtls` or `open`) is the `Err` too, the entry's refusal: nothing is
/// dialled for it, and the mode is judged before the identity file is looked at, as Go
/// does. Only an entry the reader could not read is refused for that first.
pub fn shed_reach_entry(
    server: &shed_core::config::ShedServerEntry,
    shed: &str,
) -> Result<SshEndpoint, String> {
    let file = || {
        shed_core::identityfile::check_entry_file(&server.name, &server.identity_file)
            .map_err(|e| e.to_string())
    };
    if server.identity_file == shed_core::identityfile::IDENTITY_FILE_ENTRY_UNREADABLE {
        file()?;
    }
    server.auth_mode()?;
    file()?;
    Ok(SshEndpoint {
        name: format!("roost:{}/{}", server.name, shed),
        // The parser defaults `host` to the entry name, but a hand-written
        // config need not have gone through it — and the fallback cannot be
        // `entry.name` the way [`target_host`]'s is, because this entry's name
        // is `roost:<server>/<shed>` and that is not a hostname.
        host: if server.host.is_empty() {
            server.name.clone()
        } else {
            server.host.clone()
        },
        user: Some(shed.to_string()),
        ssh_port: server.ssh_port,
        known_hosts: Some(shed_core::config::known_hosts_path()),
        identity_file: (!server.identity_file.is_empty()).then(|| server.identity_file.clone()),
    })
}

// ---------------------------------------------------------------------------
// the watcher
// ---------------------------------------------------------------------------

/// How many consecutive resyncs are tolerated before the row is called down.
///
/// A resync is cheap and expected — a daemon restart, a stream the server
/// closed because we fell behind, a lost commit — and it costs no `Down`, no
/// backoff and no stale row. What it must not do is spin: a daemon that skips a
/// revision every time, or a bridge that EOFs the stream on every subscribe,
/// would otherwise reconnect as fast as the loop can run, forever. Three in a
/// row without a single applied batch between them is the point at which "we
/// are behind" stops being a better explanation than "this is broken".
///
/// A constant, not an env var: it is a correctness bound, and a knob would make
/// two clients disagree about when a session is down.
pub const MAX_CONSECUTIVE_RESYNCS: u32 = 3;

/// One update from a [`RoostWatcher`].
///
/// Two members, not three: roost's event batches are folded into the inventory
/// behind this same enum ([`crate::fence`] is the fold) rather than
/// published as their own variant, so a consumer renders whole inventories and
/// never reconciles a patch stream. Unchanged across the R1 migration by
/// design — `machines.rs::consume` and shed-mobile's bridge did not move.
#[derive(Debug, Clone, PartialEq)]
pub enum RoostUpdate {
    /// A complete inventory. Emitted once at the head of every cycle (the
    /// `tab.list` the stream is fenced against), and afterwards only when a
    /// folded batch actually **changed a row, or retired a tab** — an empty
    /// commit, a hidden tab's churn, or a project rename that touches no session
    /// emits nothing, though the inventory's `revision` advances all the same and
    /// rides out with the next snapshot that does. A tab the inventory KNEW
    /// about disappearing is published even when it was hidden the whole time,
    /// because a client may be holding an optimistic row for it (the reason is
    /// on `observe_once`, this module's fold loop).
    Snapshot(RoostInventory),
    /// The session is not readable: no socket, the tunnel would not build, the
    /// thing on the other end is not a roost-session, or a request failed.
    ///
    /// **A normal state, not an error.** A machine that is asleep, or simply
    /// runs no roost-session, is expected — the consumer renders the row as
    /// stale-with-a-reason.
    Down {
        reason: String,
        /// What kind of "not readable" this is (plan 019 §3.6). The reason is
        /// for the user; this is for the client, which offers an install for a
        /// [`ReachKind::NotInstalled`] and a start for a
        /// [`ReachKind::NoSession`] and nothing at all for the other two.
        ///
        /// [`ReachKind::Other`] is the honest default and the common one: a
        /// stream that ended, a request that failed, a reach that never had a
        /// family. A classification only appears when the transport actually
        /// recorded one **since the last time this watcher reported** — see
        /// [`RecordedReach`].
        kind: ReachKind,
    },
}

/// A reconnecting **observer** over one roost-session's inventory.
///
/// [`spawn`] starts the loop and hands back the receiver, [`stop`] (and `Drop`)
/// aborts it, and it is not restartable — the shape the retired
/// `MachineHubWatcher` shared with it. The backoff is this crate's private
/// `backoff` module (no longer `pub`: plan 022 (S6, `charliek/shed#328`) took
/// its second consumer, so it is not linkable from public docs) — the shared
/// schedule with its reset-on-worked rule, so every row in one sessions view
/// goes stale at the same rate.
///
/// **Nothing here has a cadence.** Since roost R1 a subscribe is a plain
/// request — since session protocol 5 it takes no token and there is no such thing
/// as a privileged stream to be one of — and every workspace commit arrives as a
/// batch. Latency is the push; the only sleep in this module is the failure
/// backoff.
///
/// [`spawn`]: RoostWatcher::spawn
/// [`stop`]: RoostWatcher::stop
pub struct RoostWatcher {
    label: String,
    task: tokio::task::JoinHandle<()>,
}

/// What a watcher does beyond watching.
///
/// Empty by default, and that is the ordinary case for an embedder that never
/// bootstraps anything: such a watcher reads and nothing else. A client that
/// DOES bootstrap hands every watcher a [`HooksRefresh`] and lets its
/// [`armed`](HooksRefresh::armed) flag answer "may shed wire this host?" — read
/// afresh at the head of every cycle, so the entitlement is a property of the
/// HOST rather than of which watcher happened to be spawned when.
///
/// The rule the flag encodes is unchanged: shed wires hooks into a session it
/// started, and into nothing else. Since session protocol 5 the wire lets any
/// same-UID client wire any session it can reach; this is shed's own answer to
/// *should it*, and it is a local fact about who started what rather than
/// anything the far side enforces.
#[derive(Default)]
pub struct RoostWatcherOptions {
    /// Re-send `session.set_agent_hooks` at the head of every successful cycle
    /// — **for as long as [`HooksRefresh::armed`] is set** (plan 019 §3.4,
    /// entitlement re-shaped in plan 020 §3.3).
    ///
    /// **Why on every connect and not once at install time.** roost's `auto`
    /// mode wires only the agents whose config directory exists *at that
    /// moment*, so an agent the user sets up tomorrow is wired by the next call
    /// and by nothing else. roost's own UI re-sends on every connect for exactly
    /// this reason; the op is idempotent, and a session restart (every `shed
    /// start` is one) is precisely when a re-send is needed.
    pub hooks: Option<HooksRefresh>,
}

impl RoostWatcher {
    /// Spawn the connect-identify-poll-retry loop for `reach` onto `handle`.
    ///
    /// `label` is stamped on every row of every inventory this watcher emits
    /// (`RoostSession::host_label`), which is what a client turns into
    /// `origin: "machine:<label>"`. It is NOT `reach.label()` — a reach's label
    /// answers "which reach failed", and a client may well want to poll one
    /// reach under a name of its own.
    pub fn spawn(
        handle: &tokio::runtime::Handle,
        reach: Arc<dyn RoostReach>,
        label: String,
    ) -> (RoostWatcher, mpsc::UnboundedReceiver<RoostUpdate>) {
        Self::spawn_with(handle, reach, label, RoostWatcherOptions::default())
    }

    /// [`spawn`](Self::spawn) for a host whose agent hooks shed is responsible
    /// for keeping wired — i.e. one shed itself started a session on.
    pub fn spawn_with(
        handle: &tokio::runtime::Handle,
        reach: Arc<dyn RoostReach>,
        label: String,
        options: RoostWatcherOptions,
    ) -> (RoostWatcher, mpsc::UnboundedReceiver<RoostUpdate>) {
        Self::spawn_inner(handle, reach, label, options, BackoffSleeper::default())
    }

    /// [`spawn`](Self::spawn) with the backoff-sleep seam supplied — the real
    /// clock everywhere but this module's own tests.
    fn spawn_inner(
        handle: &tokio::runtime::Handle,
        reach: Arc<dyn RoostReach>,
        label: String,
        options: RoostWatcherOptions,
        sleeper: BackoffSleeper,
    ) -> (RoostWatcher, mpsc::UnboundedReceiver<RoostUpdate>) {
        let (tx, rx) = mpsc::unbounded_channel();
        let task = handle.spawn(run_loop(reach, tx, label.clone(), options, sleeper));
        (RoostWatcher { label, task }, rx)
    }

    /// The label this watcher stamps on its rows.
    pub fn label(&self) -> &str {
        &self.label
    }

    /// Abort the loop. Dropping the in-flight future closes the held
    /// connection; the reach is torn down when the last reference to it goes.
    pub fn stop(&self) {
        self.task.abort();
    }

    /// [`Self::stop`], and wait until the loop has actually ended — its
    /// in-flight future dropped, its connection closed (plan 026 §3.3: the app
    /// joins every roost client before it shuts the tunnels they ride).
    pub async fn stop_and_join(mut self) {
        self.task.abort();
        let _ = (&mut self.task).await;
    }
}

impl Drop for RoostWatcher {
    fn drop(&mut self) {
        self.stop();
    }
}

/// **Where the loop's backoff sleep goes — a `cfg(test)` seam that is an EMPTY
/// struct in a normal build**, its `sleep` a plain `tokio::time::sleep`.
///
/// Lifted verbatim from [`crate::machine`]'s, and for the same reason: the reset
/// rule is only observable as *when* the next attempt happens, and the schedule
/// (500 ms → 30 s) is far too long to assert against a real clock.
#[derive(Default)]
struct BackoffSleeper {
    #[cfg(test)]
    scripted: Option<Arc<tests::ScriptedSleeper>>,
}

impl BackoffSleeper {
    async fn sleep(&self, wait: Duration) {
        #[cfg(test)]
        if let Some(scripted) = &self.scripted {
            return scripted.sleep(wait).await;
        }
        tokio::time::sleep(wait).await;
    }
}

/// Whether a batch reordered something, i.e. whether the snapshot's *order* is
/// now stale even though every row in it is current.
///
/// The two events name the SET that was reordered rather than a member of it
/// (`tabs.reordered` carries the project, `projects.reordered` the sidebar), so
/// neither is foldable into a row without shed keeping an ordering model of its
/// own. See the caller for why re-listing is the answer instead.
fn is_reorder(batch: &roost_ipc::messages::EventBatch) -> bool {
    batch.events.iter().any(|envelope| {
        matches!(
            envelope.event.as_str(),
            roost_ipc::messages::ops::EVENT_TABS_REORDERED
                | roost_ipc::messages::ops::EVENT_PROJECTS_REORDERED
        )
    })
}

/// How a cycle ended, when it did not end in an error.
enum Cycle {
    /// The consumer went away. There is nothing left to do.
    Done,
    /// Start over at once: re-identify, re-subscribe, re-list.
    ///
    /// **Not a failure.** The daemon is alive and we are behind it — a lost
    /// commit, a stream the server closed, a restart. No `Down`, no
    /// `invalidate`, no backoff sleep; only [`MAX_CONSECUTIVE_RESYNCS`] bounds
    /// it.
    Resync,
}

/// A `RoostError` as a reach failure with no family.
///
/// Everything a built connection can report — a socket that went quiet, a frame
/// that would not decode, a session that refused an op — describes the *wire*
/// and never the `ssh` exec behind it. Guessing a family from the wording would
/// be exactly the substring-matching this type exists to remove; the real
/// classification, when there is one, comes off the transport in
/// [`overlay_reach_reason`].
fn reach_other(error: &RoostError) -> ReachError {
    ReachError::other(error.to_string())
}

/// Replace a generic drop reason with the transport's own, when the transport
/// has recorded something **newer than this watcher has already shown**.
///
/// roost's [`overlay_ssh_reason`] in one function, and it is roost's for a
/// reason: the shape of the problem is identical on both sides. The loop only
/// ever sees its end of a local socket going quiet — "the connection closed" —
/// while the `ssh` exec behind that socket is what actually failed, and its
/// stderr was classified onto the tunnel after the fact. Turning the first
/// sentence into the second is the whole of this.
///
/// **The watermark is what keeps it honest.** `last_error` is never cleared for
/// a tunnel's life, so without `seen` the first classified failure would be
/// re-reported as the reason for every drop after it — a `no-session` recorded
/// once would keep a client offering "start a session" long after the session
/// was up and the row went down for some other reason entirely. Comparing
/// against the highest generation already reported makes the overlay say only
/// "something failed **since**".
///
/// **What it relies on in return** is [`RecordedReach::generation`]'s
/// invariant: the number is monotonic for the life of the *reach*. A watermark
/// is per watcher and a transport is not — a bridge re-establishes underneath
/// one — so a reach that let its numbering restart would have this function
/// discard the new transport's first records as ones it had "already shown",
/// which is the same stale-classification bug read backwards.
///
/// **`id` is the transport the failed connection used**
/// ([`RoostReach::ensure_with_id`]; [`TransportId::HELD`] when there is none):
/// the record is that transport's, not whichever one another caller of the
/// shared reach has put in its place since.
///
/// [`overlay_ssh_reason`]: https://github.com/charliek/roost/blob/c1bfe88/crates/roost-iced/src/host_conn.rs
async fn overlay_reach_reason(
    reach: &dyn RoostReach,
    id: TransportId,
    seen: &mut u64,
    fallback: ReachError,
) -> ReachError {
    let Some(recorded) = reach.last_error_of(id).await else {
        return fallback;
    };
    // `<=`, not `<`: a generation that has already been shown is not news,
    // however many times the transport is asked about it.
    if recorded.generation <= *seen {
        return fallback;
    }
    *seen = recorded.generation;
    recorded.error
}

async fn run_loop(
    reach: Arc<dyn RoostReach>,
    tx: mpsc::UnboundedSender<RoostUpdate>,
    label: String,
    options: RoostWatcherOptions,
    sleeper: BackoffSleeper,
) {
    let mut backoff = backoff::INITIAL;
    // Consecutive resyncs with no applied batch between them. See
    // [`MAX_CONSECUTIVE_RESYNCS`].
    let mut resyncs: u32 = 0;
    // The highest transport failure generation this watcher has already
    // reported — [`overlay_reach_reason`]'s watermark — and the transport this
    // cycle's `ensure` handed it. The watermark is per watcher, because "have I
    // shown this yet" is a question about this loop's own output; each cycle
    // also raises it to what its transport had recorded before it dialed,
    // except after a silent resync on that transport, whose record was never
    // read ([`CallMark::redialed`]).
    let mut mark = CallMark::new();
    loop {
        if tx.is_closed() {
            break;
        }
        mark.id = TransportId::HELD;
        // **The reset is keyed on the connection having WORKED, not on how it
        // later ended** — the same rule `machine.rs` documents. Almost every
        // real disconnect is an `Err` (the session restarted, the ssh master
        // died, the phone changed networks), so resetting only on a clean end
        // would ratchet a healthy feed up to the 30 s ceiling and keep it there.
        let mut worked = false;
        // Set by an *applied* batch, which is the only evidence the stream is
        // actually carrying commits. A cycle's own `tab.list` is NOT progress:
        // a daemon that EOFs before every first batch would otherwise reset the
        // bound on every attempt and spin forever.
        let mut applied = false;
        let outcome = observe_once(
            &reach,
            &tx,
            &label,
            options.hooks.as_ref(),
            &mut mark,
            &mut worked,
            &mut applied,
        )
        .await;
        mark.resynced_on = None;
        if worked {
            backoff = backoff::INITIAL;
        }
        if applied {
            resyncs = 0;
        }
        let failure = match outcome {
            Ok(Cycle::Done) => break,
            Ok(Cycle::Resync) => {
                resyncs += 1;
                if resyncs <= MAX_CONSECUTIVE_RESYNCS {
                    tracing::warn!(
                        label = %label,
                        attempt = resyncs,
                        "roost stream resync"
                    );
                    mark.resynced_on = Some(mark.id);
                    continue;
                }
                ReachError::other(format!(
                    "resyncing too often ({resyncs} in a row without a commit)"
                ))
            }
            Err(failure) => failure,
        };
        // **Before `invalidate`, deliberately.** The typed reason lives on the
        // held tunnel, and `invalidate` is the flag that makes the next `ensure`
        // throw that tunnel away — asking afterwards would be a race against the
        // rebuild for the one fact this failure is about.
        let down = overlay_reach_reason(reach.as_ref(), mark.id, &mut mark.seen, failure).await;
        // After ANY error, unconditionally — a bridge socket that accepts while
        // its `ssh` is gone would pass any liveness probe this could run
        // instead.
        reach.invalidate().await;
        if tx
            .send(RoostUpdate::Down {
                reason: down.message,
                kind: down.kind,
            })
            .is_err()
        {
            break;
        }
        // Entering backoff is itself a reset: the next attempt starts a fresh
        // run, and carrying the count across a `Down` would make the second
        // failure after a recovery trip the bound.
        resyncs = 0;
        let (wait, next) = backoff::step(backoff);
        backoff = next;
        // Race the sleep against the consumer going away: a session that stays
        // down delivers nothing, so a send failure alone would never be observed
        // here and an abandoned receiver would leak the task.
        tokio::select! {
            () = sleeper.sleep(wait) => {}
            _ = tx.closed() => break,
        }
    }
}

/// One observe cycle: identify, subscribe, snapshot, then fold the push feed
/// for as long as it lasts.
///
/// **Subscribe before listing, on a second connection.** The ack's `revision`
/// `s` is a fence — the first batch delivered is exactly `s + 1` — so a snapshot
/// taken *after* the ack (at some `r0 >= s`) can never be ahead of the stream:
/// batches `s+1..=r0` are discarded, `r0+1` applies, and a busy daemon produces
/// no spurious gap. List-then-subscribe on one connection would make every
/// commit landing between the two calls a `Gap` and cost a resync for nothing.
/// The price is two connections per (re)sync — over an [`SshBridge`] two remote
/// execs on a shared `ControlMaster` — paid on connect, gap, EOF and stopping,
/// never per event.
///
/// **The gate runs once per cycle**, not per event. `poll_once` re-identified on
/// every poll because a restart need not drop a polled socket; a *held stream*
/// cannot outlive its daemon, so a restart is an EOF and the next cycle
/// re-identifies. The one edge is a restart landing between conn A's identify
/// and conn B's subscribe, and **it is now caught rather than survived**: the
/// two dials name their incarnation, this compares them, and a disagreement
/// ends the cycle as a [`Cycle::Resync`] before the `tab.list` below is ever
/// issued. It used to recover a cycle later by accident — the stream EOFed
/// under a snapshot already published from the dead incarnation — which cost a
/// published inventory nobody could act on.
///
/// `mark` takes the transport the cycle's `ensure` handed it
/// ([`CallMark::redialed`]), whose record [`overlay_reach_reason`] reads for
/// the cycle's failure. `worked` is
/// set once the cycle's first snapshot has gone out; `applied` once
/// a batch has actually been folded in. Returns `Err` only for something the
/// consumer should see as [`RoostUpdate::Down`].
async fn observe_once(
    reach: &Arc<dyn RoostReach>,
    tx: &mpsc::UnboundedSender<RoostUpdate>,
    label: &str,
    hooks: Option<&HooksRefresh>,
    mark: &mut CallMark,
    worked: &mut bool,
    applied: &mut bool,
) -> Result<Cycle, ReachError> {
    // **The one error here that arrives already typed.** Everything after it is
    // a `RoostError` from a connection that was built, which has no ssh family
    // of its own — the transport's own word for those comes from
    // [`overlay_reach_reason`] on the way out.
    let ensured = reach.ensure_with_id().await?;
    mark.redialed(&ensured);
    let endpoint = ensured.endpoint;

    // Conn A — the gate. `NotASession` and `ProtocolMismatch` are `Down` reasons
    // that name themselves, so this is also what keeps a roost UI socket or an
    // un-upgraded daemon from ever being read as machine inventory.
    let mut conn = Conn::endpoint(&endpoint)
        .await
        .map_err(|e| reach_other(&e))?;
    let identify = conn.session_identify().await.map_err(|e| reach_other(&e))?;

    // **The hooks re-send, at the head of a cycle that has proved the session is
    // there and speaks shed's protocol.** It runs on conn A, which the prologue
    // below is about to finish with — and its result is never allowed to end
    // the cycle: a refused hooks call is a missing enrichment, not an
    // unreadable host. It has no data dependency on conn B (below), so the two
    // dial/refresh concurrently rather than paying the hooks round trip before
    // conn B's dial even starts.
    let hooks_fut = async {
        if let Some(hooks) = hooks {
            hooks.refresh(&mut conn).await;
        }
    };

    // Conn B — the event stream. **A subscribe takes nothing and carries no
    // claim**: since session protocol 5 roost has had no stream classification at all,
    // so every subscriber is a peer of every other and one more of them costs
    // whoever is using the session nothing. It is also why `tab.effect` now
    // reaches shed, which the fold below ignores because a watcher views no tab.
    let subscribe_fut = async {
        let subscriber = Conn::endpoint(&endpoint)
            .await
            .map_err(|e| reach_other(&e))?;
        subscriber.subscribe().await.map_err(|e| reach_other(&e))
    };

    let (_, stream_result) = tokio::join!(hooks_fut, subscribe_fut);
    let mut stream = stream_result?;

    // **The two legs have to be the same daemon, and this is the only place
    // that can tell.** A `roost-session` that restarted between the two dials
    // above answers the ack from one incarnation and answered `session.identify`
    // from another, so the snapshot conn A is about to take describes a process
    // that is gone while the stream describes the one that replaced it. roost
    // puts its own id on every ack for exactly this and does **not** check it
    // itself on a fresh subscribe — it only compares when the request names a
    // `session_id`, which is the resume path shed does not take.
    //
    // Before the `tab.list`, deliberately: the failure this prevents is a
    // published inventory built from a dead incarnation's tabs, and a check
    // after the snapshot would prevent nothing. A resync rather than a `Down`
    // because the daemon is alive and we are one dial behind it — the same
    // story as an EOF, bounded by the same [`MAX_CONSECUTIVE_RESYNCS`].
    if stream.session_id() != identify.session_id {
        tracing::warn!(
            label = %label,
            identified = %identify.session_id,
            subscribed = %stream.session_id(),
            "roost restarted between the identify and the subscribe"
        );
        return Ok(Cycle::Resync);
    }

    // Conn A again — the snapshot the stream is fenced against — and then conn A
    // is done: everything after this comes off the push feed.
    let list = conn.tab_list().await.map_err(|e| reach_other(&e))?;
    drop(conn);
    // **The session has answered: everything its transport has recorded by
    // now is older than that answer**, and so the reason for no later
    // failure. Read now, from the transport this cycle dialed, not taken from
    // the dial: a verdict another call recorded while this cycle was
    // identifying and listing is as obsolete as one from before it. It also
    // covers a record [`CallMark::redialed`] kept eligible after a silent
    // resync.
    if let Some(now) = reach.last_error_of(mark.id).await {
        mark.seen = mark.seen.max(now.generation);
    }

    let mut inventory = RoostInventory::from_list(label, &list, &identify);
    // A session socket always carries the revision; the ack's is the honest
    // fallback rather than a panic, and the gate above has already refused the
    // one socket (a UI socket) that omits it.
    let mut fence = Fence::new(list.revision.unwrap_or_else(|| stream.revision()));
    *worked = true;
    if tx.send(RoostUpdate::Snapshot(inventory.clone())).is_err() {
        return Ok(Cycle::Done);
    }

    loop {
        let frame = tokio::select! {
            frame = stream.next() => frame,
            _ = tx.closed() => return Ok(Cycle::Done),
        };
        match frame {
            // **A bare EOF is a resync, never a `Down`.** It is what roost
            // produces when it drops a subscriber that fell behind ("the server
            // closes rather than thins"), and what a daemon restart looks like.
            // The cycle's first snapshot already went out, so there is no
            // never-worked case to fall through to; a dead `ssh` behind it costs
            // exactly one wasted attempt, whose `session_identify` then fails
            // properly.
            Ok(None) => return Ok(Cycle::Resync),
            // **The gap surfaces here, not from the fence.** `EventStream::next`
            // validates the revision sequence against its own ack before it
            // yields, so a skipped commit is this error rather than an
            // `Admit::Gap` below — which stays as a defensive second layer.
            Err(RoostError::RevisionGap { expected, got }) => {
                tracing::warn!(
                    label = %label,
                    expected,
                    got,
                    "roost event stream skipped a revision"
                );
                return Ok(Cycle::Resync);
            }
            Err(e) => return Err(reach_other(&e)),
            Ok(Some(EventFrame::Batch(batch))) => match fence.admit(batch.revision) {
                // Everything at or below the snapshot — the `s+1..=r0` the
                // prologue's ordering deliberately produces.
                Admit::Discard => {}
                Admit::Apply => {
                    *applied = true;
                    let before = inventory.sessions.clone();
                    let known_before = inventory.known_tab_ids();
                    inventory.apply(&batch);
                    // **A row change is news. So is a tab vanishing.** An empty
                    // commit, a hidden tab's churn and a project rename nobody's
                    // row carries all advance the revision inside the inventory
                    // and publish nothing; the next snapshot that does go out
                    // carries the moved number with it.
                    //
                    // The one hidden-half change that IS news is a tab we knew
                    // about ceasing to exist. A client may hold an optimistic
                    // row for a tab it opened itself, before any adapter has
                    // claimed it (`machines.rs::create`); if the launched
                    // process dies before it ever reports, BOTH the `tab.opened`
                    // and the `tab.closed` touch the hidden half only, and
                    // without this the client would never hear that the tab it
                    // is showing a card for is gone. The poller repaired that on
                    // its next list; an event-only watcher has to say it.
                    // Deliberately narrow: a hidden tab appearing, or changing,
                    // still emits nothing.
                    let vanished = known_before.iter().any(|id| !inventory.knows(*id));
                    if (inventory.sessions != before || vanished)
                        && tx.send(RoostUpdate::Snapshot(inventory.clone())).is_err()
                    {
                        return Ok(Cycle::Done);
                    }
                    // **A reorder is a resync, deliberately the cheap way.**
                    // `RoostInventory::apply` folds no ordering — rows are
                    // keyed by tab id and carried in list order, and modelling
                    // roost's two reorder events would mean re-deriving a
                    // sequence shed does not otherwise own. In the poll era a
                    // stale order fixed itself within one 2 s tick; an
                    // event-only watcher would keep it until some unrelated
                    // resync, which is a user dragging a tab and watching
                    // nothing happen. A re-list is exactly what restores the
                    // order, so take one. Reorders are rare and user-driven,
                    // and the batch we just applied has already reset the
                    // resync bound, so this cannot spin.
                    if is_reorder(&batch) {
                        tracing::debug!(
                            label = %label,
                            revision = batch.revision,
                            "roost reordered; re-listing for the new order"
                        );
                        return Ok(Cycle::Resync);
                    }
                }
                Admit::Gap { expected, got } => {
                    tracing::warn!(
                        label = %label,
                        expected,
                        got,
                        "roost batch is past the fence"
                    );
                    return Ok(Cycle::Resync);
                }
            },
            // **The daemon is going away.** A `Down` with a reason, not a
            // resync: there will be nothing to re-list.
            Ok(Some(EventFrame::Stopping(stopping))) => {
                return Err(ReachError::other(format!(
                    "session stopping: {}",
                    stopping.reason
                )));
            }
            // **The daemon is alive; this stream's workspace is not.** The one
            // defined reason is `backend-switch` — a roost UI moving its tabs to
            // another local backend — so the inventory shed is showing is about
            // to be replaced, not lost. Re-list. Reporting Down here would flap
            // a card for a host that answers the very next request, which is why
            // this is the one terminal frame that is NOT an error.
            //
            // A session socket never writes it (it is a UI-socket frame), so
            // this arm is reached in tests and, if roost ever widens it, in
            // production — which is the case it is here for.
            Ok(Some(EventFrame::Ended(ended))) => {
                tracing::info!(
                    label = %label,
                    reason = %ended.reason,
                    "roost ended the event stream; re-listing"
                );
                return Ok(Cycle::Resync);
            }
        }
    }
}

// ---------------------------------------------------------------------------
// one-shots
// ---------------------------------------------------------------------------

/// What a call reads the transport's record against ([`overlay_reach_reason`]):
/// its watermark, and the transport it dialed. The one-shots', the watcher's
/// and [`BootstrapRunner`]'s.
struct CallMark {
    /// The highest generation not news to this call: what the transport it
    /// dialed had ALREADY recorded when `ensure` handed it over
    /// ([`CallMark::dialed`]), or one this call has since been shown.
    ///
    /// Taken after the `ensure` and before the connect, so a record this
    /// call's own `ssh` exec leaves is news and one an earlier failure left —
    /// another call's, the watcher's — is not, whichever transport the reach
    /// held when the call began (review C5, finding 2). Without it, a host
    /// that once had no session would have every later dropped wire blamed on
    /// that, for as long as the tunnel lives ([`overlay_reach_reason`] says why
    /// the record is never cleared). A connect that fails reads no record at
    /// all ([`dial`]).
    seen: u64,
    /// The transport the last dial used ([`RoostReach::ensure_with_id`]),
    /// whose record is the one about this call's failure even after another
    /// caller has replaced it.
    id: TransportId,
    /// The watcher's alone: the transport its last cycle used, when that
    /// cycle ended in a silent [`Cycle::Resync`] ([`CallMark::redialed`]).
    resynced_on: Option<TransportId>,
}

impl CallMark {
    fn new() -> CallMark {
        CallMark {
            seen: 0,
            id: TransportId::HELD,
            resynced_on: None,
        }
    }

    /// Take the transport `ensure` handed this call, and what it had already
    /// recorded then ([`Ensured`]) — before the connect, so nothing of this
    /// call's own can be in it.
    fn dialed(&mut self, ensured: &Ensured) {
        self.id = ensured.transport;
        self.seen = self.seen.max(ensured.recorded);
    }

    /// The watcher's [`Self::dialed`]: `seen` is what this watcher has
    /// reported, so it is kept apart from the dial's watermark after a cycle
    /// that ended in a silent [`Cycle::Resync`] on this same transport
    /// ([`CallMark::resynced_on`], which `run_loop` sets).
    ///
    /// A bare EOF resyncs without reading the record, and the verdict that
    /// ended the stream (`no-session` as the stream's exec died) lands on the
    /// transport before it. Raised past it here, a connect that then fails
    /// would report the generic error for a reason the watcher never showed.
    /// A cycle whose session answers raises `seen` to what the transport has
    /// recorded by then ([`observe_once`]): a record older than an answer is
    /// no later failure's reason.
    fn redialed(&mut self, ensured: &Ensured) {
        if self.resynced_on == Some(ensured.transport) {
            self.id = ensured.transport;
        } else {
            self.dialed(ensured);
        }
    }
}

/// Dial through a reach. A failed `ensure` invalidates it — nothing usable was
/// built — and so does a failed connect, which answers its own error. `mark`
/// takes the transport this dial used ([`CallMark::dialed`]), for the requests
/// made on the connection ([`finish`]).
///
/// **A failed connect reads no record.** It never reached roost (the connect
/// is a local socket's, [`Conn::endpoint`]), so no `ssh` exec of this call's
/// ran, and whatever the transport recorded since `ensure` is another call's
/// verdict: a `no-session` there is not this call's reason.
async fn dial(reach: &dyn RoostReach, mark: &mut CallMark) -> Result<Conn, String> {
    let ensured = match reach.ensure_with_id().await {
        Ok(ensured) => ensured,
        Err(e) => {
            reach.invalidate().await;
            return Err(e.to_string());
        }
    };
    mark.dialed(&ensured);
    match Conn::endpoint(&ensured.endpoint).await {
        Ok(conn) => Ok(conn),
        Err(e) => {
            reach.invalidate().await;
            Err(e.to_string())
        }
    }
}

/// A one-shot request's outcome, as the one-shot reports it.
///
/// **Only a wire failure invalidates the reach** ([`is_transport_error`], plan
/// 030 #407). The reach is SHARED — a host's watcher and its lanes ride the same
/// tunnel — so a refusal the session minted (`not-found` for a tab somebody
/// closed) or the gate's two, which describe the peer and not the pipe, must not
/// cost all of them a re-establish.
///
/// **A wire failure says why when the transport knows** (#351): the text is the
/// recorded classification of the transport this call dialed when it is newer
/// than what that transport had recorded when the call dialed it
/// ([`CallMark`]; [`overlay_reach_reason`], the
/// watcher's rule), else the failure's own. This end of a bridge socket only
/// saw the connection close; the `ssh` exec behind it may have said
/// `client-bridge: no session`. The transport is the one this call DIALED
/// ([`RoostReach::last_error_of`]): the reach is shared, and another caller's
/// invalidate and `ensure` may have replaced it by the time this call's wire
/// closed, so the reach's current transport has recorded nothing about it.
///
/// One limit, no worse than the generic text this replaced: roost keeps a
/// classified family sticky over a later generic `Transport` on the same tunnel
/// while still advancing `generation` (`RecordedFailure`, whose
/// `family_generation` is crate-private), so such a tunnel's old reason can be
/// shown for a newer generic failure — the watcher's overlay reads it the same
/// way.
async fn finish<T>(
    reach: &dyn RoostReach,
    mark: &mut CallMark,
    result: Result<T, RoostError>,
) -> Result<T, String> {
    match result {
        Ok(value) => Ok(value),
        Err(e) if !is_transport_error(&e) => Err(e.to_string()),
        Err(e) => {
            let reason =
                overlay_reach_reason(reach, mark.id, &mut mark.seen, reach_other(&e)).await;
            reach.invalidate().await;
            Err(reason.message)
        }
    }
}

/// Whether a failed request means **the wire** is suspect, rather than the
/// request.
///
/// Every caller that invalidates a reach after a BUILT connection failed asks:
/// the one-shots through [`finish`], [`RoostPeek::dump`] and
/// [`BootstrapRunner`]. The common "no" is a session saying "that tab is gone"
/// over a transport that is working perfectly, and tearing the transport down
/// for that would make every stale tab id cost an `ssh` re-establish — for the
/// host's watcher and lanes too, which share it.
///
/// Matched exhaustively on purpose: a new [`RoostError`] variant should fail to
/// compile here rather than default into either answer.
fn is_transport_error(error: &RoostError) -> bool {
    match error {
        // Nothing is there, the frame did not decode, or the stream lost a
        // revision. All three say the connection cannot be trusted for the next
        // request, whatever the reach thinks it is holding.
        RoostError::Unavailable(_) | RoostError::Wire(_) | RoostError::RevisionGap { .. } => true,
        // A refusal the session MINTED is proof the wire works end to end: it
        // was read, dispatched, and answered. `not-found` on a closed tab is the
        // common one, and it is not a reason to rebuild anything.
        RoostError::Server { .. } => false,
        // The gate's two. They describe the peer, not the pipe — a reconnect
        // reaches the same wrong thing.
        RoostError::ProtocolMismatch { .. } | RoostError::NotASession => false,
    }
}

/// `tab.open` — start an agent in a new tab and get the tab back.
///
/// One connection per call, deliberately: over SSH each is a fresh remote exec,
/// which is the honest cost of a one-shot and is why the *watcher* holds one
/// connection instead.
pub async fn tab_open(reach: &dyn RoostReach, params: TabOpenParams) -> Result<Tab, String> {
    let mut mark = CallMark::new();
    let mut conn = dial(reach, &mut mark).await?;
    finish(reach, &mut mark, conn.tab_open(params).await).await
}

/// `tab.set_title` — give a tab a sticky name.
///
/// A one-shot like [`tab_open`], and its follow-up: a `tab.open` title is a
/// placeholder the foreground process's OSC title overwrites, so a name the user
/// chose goes on afterwards through this (plan 026 §3.5). Its own dial rather
/// than the open's connection, because the open is answered by then and a
/// failed title must not cost the caller the tab it already has.
///
/// Its natural refusal — `not-found` for a tab closed between the open and the
/// rename — is the session answering over a working wire, and [`finish`] keeps
/// the reach for it: the host's watcher and its lanes ride the same tunnel, so
/// tearing it down would cost all of them a re-establish over a rename.
pub async fn tab_set_title(reach: &dyn RoostReach, tab_id: i64, title: &str) -> Result<(), String> {
    let mut mark = CallMark::new();
    let mut conn = dial(reach, &mut mark).await?;
    finish(reach, &mut mark, conn.tab_set_title(tab_id, title).await).await
}

/// Where a client is in ONE roost daemon's history: a revision, and the
/// daemon incarnation it counts in. roost's `revision` is an in-process counter
/// that resets when the daemon restarts (`shed_core::roost::RoostInventory`),
/// so two revisions compare only within one incarnation — `session.identify`'s
/// `session_id` and `started_at`, the pair a watcher's inventory carries too.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TabFence {
    pub revision: u64,
    pub daemon_session_id: String,
    pub started_at: String,
}

impl TabFence {
    /// Whether `inventory` was read from the same daemon incarnation.
    pub fn same_daemon(&self, inventory: &RoostInventory) -> bool {
        self.daemon_session_id == inventory.daemon_session_id
            && self.started_at == inventory.started_at
    }
}

/// A fence on `conn`: `session.identify` (the incarnation) and `tab.list` (a
/// revision) on one connection, so both are the same daemon's. `Err` from a UI
/// socket, which publishes no revision.
async fn read_fence(
    reach: &dyn RoostReach,
    mark: &mut CallMark,
    conn: &mut Conn,
) -> Result<TabFence, String> {
    let identify = finish(reach, mark, conn.session_identify().await).await?;
    let list = finish(reach, mark, conn.tab_list().await).await?;
    let revision = list
        .revision
        .ok_or_else(|| "this roost socket publishes no revision".to_string())?;
    Ok(TabFence {
        revision,
        daemon_session_id: identify.session_id,
        started_at: identify.started_at,
    })
}

/// The first read, or — when it failed — ONE more, and then none: a fence is
/// worth one retry, never a hung open.
pub async fn fence_or_retry<F, Fut>(first: Result<TabFence, String>, retry: F) -> Option<TabFence>
where
    F: FnOnce() -> Fut,
    Fut: std::future::Future<Output = Result<TabFence, String>>,
{
    match first {
        Ok(fence) => Some(fence),
        Err(_) => retry().await.ok(),
    }
}

/// `tab.open`, then a [`TabFence`] read on the SAME connection: the tab, and a
/// revision at or past the commit that opened it, in the incarnation that
/// opened it — the FENCE for a client that keeps its own knowledge of a tab
/// roost reports unowned (an unowned tab is a hidden one, whose churn publishes
/// no snapshot). A watcher snapshot of the same incarnation whose revision is
/// below the fence was taken before the tab existed, and its silence about the
/// tab means nothing; one at or past it — or from another incarnation — that
/// does not list the tab says the tab is gone.
///
/// A failed read after a successful open is retried ONCE on a fresh connection
/// (still a revision at or past the open: the same daemon, later — or another
/// incarnation, which the fence then names). The fence is `None` when both
/// fail, or from a UI socket (no revisions); the tab is opened either way, and
/// is answered.
pub async fn tab_open_fenced(
    reach: &dyn RoostReach,
    params: TabOpenParams,
) -> Result<(Tab, Option<TabFence>), String> {
    let mut mark = CallMark::new();
    let mut conn = dial(reach, &mut mark).await?;
    let tab = finish(reach, &mut mark, conn.tab_open(params).await).await?;
    let first = read_fence(reach, &mut mark, &mut conn).await;
    drop(conn);
    // The retry is the same call, so it reads against the same watermark.
    let mark = &mut mark;
    let fence = fence_or_retry(first, || async move {
        let mut conn = dial(reach, mark).await?;
        read_fence(reach, mark, &mut conn).await
    })
    .await;
    Ok((tab, fence))
}

/// Minimal summary of a newly opened roost tab so downstream crates (such as
/// `shed-desktop-core`) need not import `roost-ipc` directly.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct OpenedTabInfo {
    pub id: i64,
    pub cwd: String,
}

/// Open a roost tab running `argv` in `cwd` (activating it) and read its
/// [`TabFence`] on the same connection — a `roost-ipc`-free wrapper over
/// [`tab_open_fenced`] for `craze.open_terminal`.
pub async fn tab_open_command_fenced(
    reach: &dyn RoostReach,
    argv: Vec<String>,
    cwd: &str,
) -> Result<(OpenedTabInfo, Option<TabFence>), String> {
    let params = TabOpenParams {
        project_id: 0,
        cwd: cwd.to_string(),
        argv,
        cols: 0,
        rows: 0,
        title: String::new(),
        activate: None,
        cwd_from_tab: None,
    };
    let (tab, fence) = tab_open_fenced(reach, params).await?;
    Ok((
        OpenedTabInfo {
            id: tab.id,
            cwd: tab.cwd,
        },
        fence,
    ))
}

/// `tab.close` — end a tab. It leaves `tab.list` entirely.
pub async fn tab_close(reach: &dyn RoostReach, tab_id: i64) -> Result<(), String> {
    let mut mark = CallMark::new();
    let mut conn = dial(reach, &mut mark).await?;
    finish(reach, &mut mark, conn.tab_close(tab_id).await).await
}

/// `tab.dump` — one tab's viewport as text. For a repeated peek use
/// [`RoostPeek`], which holds the connection.
pub async fn tab_dump(reach: &dyn RoostReach, tab_id: i64) -> Result<TabDumpResult, String> {
    let mut mark = CallMark::new();
    let mut conn = dial(reach, &mut mark).await?;
    finish(reach, &mut mark, conn.tab_dump(tab_id).await).await
}

// There is no `tab_write` one-shot here, and it is not because the wire forbids
// one: since session protocol 5 a write takes no token and a per-call dial would
// be accepted. It is because a dial per keystroke is a remote `ssh` exec per
// keystroke over an [`SshBridge`], which is the same reason [`RoostPeek`] holds
// its connection. `shed_core::roost::Conn::tab_write` is the surface for the
// code that will drive a tab (A4/S4), and it keeps the connection it writes on;
// nothing in shed calls it today.

/// A held connection for repeatedly dumping one tab.
///
/// The read-only terminal affordance until roost R3 lands attach. It holds ONE
/// connection for the life of the peek because the alternative — a dial per
/// frame — is a remote `ssh` exec per frame on a machine.
///
/// **Dropping it closes the connection**, which is the whole of closing a peek:
/// `tab.dump` is a stateless read, so there is no server-side state to release
/// and nothing an explicit `close()` could do that the drop does not.
///
/// ## It keeps the reach, not just the connection
///
/// A peek is the one thing in this module that survives across requests, so it
/// is the one thing that has to invalidate the reach itself. Every other caller
/// routes through [`finish`], which invalidates after a wire failure; a peek
/// that held only its `Conn` would leave the reach believing its transport was
/// fine. Over an [`SshBridge`] that is a concrete bug: the `ssh` master dies,
/// `dump` returns [`RoostError::Unavailable`], the caller re-opens the peek,
/// and [`RoostReach::ensure`] hands back the same dead `bridge.sock` — which
/// accepts connections happily and answers nothing — forever.
///
/// It invalidates on a **transport-shaped** error only ([`is_transport_error`]):
/// a `not-found` for a tab somebody closed is the session working, not the wire
/// failing.
pub struct RoostPeek {
    /// Held so a failed [`dump`](Self::dump) can mark the transport suspect —
    /// the whole reason this is an `Arc<dyn RoostReach>` and not a `Conn` alone.
    reach: Arc<dyn RoostReach>,
    conn: Conn,
    tab_id: i64,
}

impl RoostPeek {
    /// Dial and hold. The tab is not validated here — the first
    /// [`dump`](Self::dump) is what says whether it exists.
    ///
    /// **Takes the reach by `Arc`** because the peek outlives the call: it keeps
    /// the reach for as long as it keeps the connection, to invalidate it when a
    /// frame fails on the wire. A caller holding a bare reach wraps it —
    /// `RoostPeek::open(Arc::new(FixedPort(port)), tab_id)`.
    pub async fn open(reach: Arc<dyn RoostReach>, tab_id: i64) -> Result<RoostPeek, String> {
        let mut mark = CallMark::new();
        let conn = dial(reach.as_ref(), &mut mark).await?;
        Ok(RoostPeek {
            reach,
            conn,
            tab_id,
        })
    }

    /// The tab being peeked at.
    pub fn tab_id(&self) -> i64 {
        self.tab_id
    }

    /// One frame.
    ///
    /// Returns the typed [`RoostError`] rather than a string: a peek loop wants
    /// to tell "that tab is gone" (`Server { code: "not-found" }` — stop) from
    /// "the wire died" (`Unavailable` — re-open), and a rendered message makes
    /// that a spelling comparison.
    ///
    /// A wire failure also **invalidates the reach** on the way out, so the
    /// re-open the caller is about to do rebuilds the transport instead of
    /// being handed the dead one back.
    pub async fn dump(&mut self) -> Result<TabDumpResult, RoostError> {
        match self.conn.tab_dump(self.tab_id).await {
            Ok(dump) => Ok(dump),
            Err(e) => {
                if is_transport_error(&e) {
                    self.reach.invalidate().await;
                }
                Err(e)
            }
        }
    }
}

// ---------------------------------------------------------------------------
// the exec runner
// ---------------------------------------------------------------------------

/// `ssh`'s own connect budget, and roost's provider phase budget. The one part
/// of a step this side cannot bound itself, so it is bounded there.
const CONNECT_TIMEOUT_SECS: u32 = 5;

/// How long a `ControlMaster` outlives its last connection. roost's own number
/// ([`mux_connect_argv`](roost_ipc::ssh)) — a bootstrap is a dozen execs over
/// a minute or two, and paying a fresh handshake for each of them turns a
/// 20-second install into a 2-minute one.
const CONTROL_PERSIST: &str = "60s";

/// How much of a failed exec's stderr is kept. Only the LAST bytes are worth
/// keeping: a failing `ssh` puts its banner first and its diagnosis last.
const STDERR_TAIL_CAP: usize = 4 * 1024;

/// How long a master's `-O exit` may take — at shutdown and in `Drop` — before
/// it is killed (plan 026 §3.3). A round trip to a process on this machine.
const MASTER_EXIT_WAIT: Duration = Duration::from_secs(2);

/// How long `-O check` may take to say whether the master still answers.
const MASTER_CHECK_WAIT: Duration = Duration::from_secs(1);

/// How long a wedged master gets between its SIGTERM and its SIGKILL.
const MASTER_KILL_WAIT: Duration = Duration::from_secs(1);

/// How long `ps` may take to show a pid's command line (the pid fallback's
/// check that the pid is still this runner's master). An identity check tries
/// twice, so it costs at most twice this.
const PS_WAIT: Duration = Duration::from_millis(200);

/// How long a killed `-O exit` (or `-O check`) is waited for after its kill.
const CONTROL_REAP_WAIT: Duration = Duration::from_millis(200);

/// **One runner's whole [`SshExec::shutdown`], every path** (R2-1): its
/// `-O exit` (2 s + 0.2 s reap); then the fallback — `-O check` (1 s, retried
/// once), the identity checks (2 × 0.2 s each), the SIGTERM wait (1 s), the
/// SIGKILL's sighting — clamped to this deadline LESS [`MASTER_RETRY_RESERVE`];
/// then, for a master it could not confirm, the retried `-O exit` its `Drop`
/// would have run, in that reserve. The runners' shutdowns run in parallel, so
/// the app's masters phase is this long whatever their number.
pub const MASTER_SHUTDOWN_BOUND: Duration = Duration::from_secs(5);

/// How long an unconfirmed master's retried `-O exit` may take before it is
/// killed (the first one already had [`MASTER_EXIT_WAIT`]).
const MASTER_RETRY_WAIT: Duration = Duration::from_secs(1);

/// What the fallback may never spend (C3 round 4): the retried `-O exit` and
/// its reap, kept back so a fallback that runs to its deadline still leaves
/// the retry its whole budget.
const MASTER_RETRY_RESERVE: Duration = Duration::from_millis(1_200);

/// Runs the bootstrap machines' [`Step::Exec`] steps on a far side, over an
/// `ssh` subprocess on a **private `ControlMaster`** (plan 019 §3.6).
///
/// ## Why this is not the bridge
///
/// [`SshBridge`] is roost's transport, and roost's transport runs exactly one
/// remote command: the candidate-ladder exec chain that ends in `roost-session
/// client-bridge`. That is the whole of its job and it is not parameterized —
/// there is no seam in it through which a `/bin/sh -s` carrying roost's prepare
/// script could be run. So a host shed is bootstrapping has **two ssh stacks**
/// for the duration: the bridge, reading whatever session is there, and this,
/// running the scripts that put one there.
///
/// Plan 019 §3.6 records that as an accepted consequence rather than an
/// oversight, with the unification named as future work. What makes it
/// tolerable rather than merely accepted is that the two share their
/// *configuration* — [`pinned_config`] builds one host-key posture and both
/// stacks run under it — so the duplication is a second process, not a second
/// set of rules about who this host is.
///
/// ## The scratch directory
///
/// Holds the generated `ssh_config` and the control socket, at 0700, and is
/// **removed when this value is dropped** ([`ScratchDir`]), with the master
/// asked to exit first so a `ControlPersist` window cannot outlive the app that
/// opened it. [`SshExec::shutdown`] is the same teardown for a client that can
/// await it (app quit); `Drop` is the one for a client that cannot, which is
/// roost's own arrangement for the same problem.
///
/// The directory name is NOT in roost's `roost-ssh-*` namespace: roost sweeps
/// that namespace on its own schedule, and a live control socket for an install
/// that is mid-stream is exactly the wrong thing to have swept.
pub struct SshExec {
    /// The reach's name in the target grammar — what a failure says.
    label: String,
    /// ssh's destination word: `[user@]host`.
    dest: String,
    port: u16,
    /// Whether the port is forced on the command line. False for 22, so a
    /// `~/.ssh/config` `Port` for that host still wins — `shed_core::machine`'s
    /// rule, and the Go provider's.
    emit_port: bool,
    ssh_bin: PathBuf,
    config_path: PathBuf,
    ctl_path: PathBuf,
    /// Owned for its `Drop`. Holds both paths above.
    dir: ScratchDir,
    /// The host-key pin's own directory, when the entry has one. Never read —
    /// owned because [`generate_ssh_config`](roost_ipc::ssh::generate_ssh_config)
    /// baked its path into the config `-F` points at, so it has to outlive that
    /// config and be removed with it.
    _pin_dir: Option<ScratchDir>,
    /// The app's spawn gate (plan 026 §3.3): every exec — and so the master
    /// it may establish — runs inside one of its sections, and a step's child
    /// is registered with it. `None` by default.
    gate: Option<SpawnGate>,
    /// Per-runner spawn gate closed at the start of [`SshExec::shutdown`]:
    /// once a detached runner begins shutting down, no caller holding a cloned
    /// `Arc<SshExec>` (e.g. a previously admitted bootstrap or Craze dial) can
    /// spawn another `ssh` child or re-open a `ControlMaster` afterward.
    local_gate: SpawnGate,
    /// Serializes concurrent [`SshExec::shutdown`] callers (e.g. background
    /// host-removal cleanup racing orderly app quit) so only one teardown runs
    /// and every caller observes the same confirmation result.
    shutdown_lock: tokio::sync::Mutex<()>,
    /// Set once [`SshExec::shutdown`] has done its bounded work, so `Drop` does
    /// nothing more — whether or not the master was confirmed ended.
    exited: AtomicBool,
    /// Set when the last [`SshExec::shutdown`] pass finished while local spawn
    /// work was still unsettled (so a late child could still open a master
    /// afterward). Orderly quit calls [`SshExec::shutdown_or_retry_unsettled`]
    /// to make one fresh bounded attempt in that case without disturbing
    /// `exited` (so `Drop` never blocks) or C3 round 4 repeat-`shutdown` caching.
    unsettled: AtomicBool,
    /// Whether that shutdown CONFIRMED the master ended — what a repeat call
    /// answers (C3 round 4). Meaningful once `exited` is set.
    confirmed: AtomicBool,
    /// The entry this runner reaches, for its identity file (a shed whose
    /// server entry names one, plan 037 A8): every exec's argv checks it
    /// ([`shed_core::machine::check_identity`]) before the exec is spawned. The
    /// local control commands that only check or close its shared connection
    /// (`-O check`, `-O exit`) are not checked: they authenticate nothing.
    entry: SshEndpoint,
    /// Test seam: the `ps` the pid fallback runs (a slow one, for the
    /// uncertain path). `ps` on the PATH otherwise.
    #[cfg(test)]
    ps_bin: Option<PathBuf>,
}

impl SshExec {
    /// Build a runner for one entry — a `machines:` entry, or a shed's
    /// [`shed_reach_entry`]. Nothing is spawned until [`SshExec::run`].
    ///
    /// `options` is [`SshBridge`]'s, and the parts it uses are the parts that
    /// decide *who this host is*: the `ssh` binary and the `ssh_config` files.
    /// The scratch parents and the tunnel opener are the bridge's alone.
    pub fn new(entry: &SshEndpoint, options: &SshBridgeOptions) -> Result<SshExec, ReachError> {
        let label = target_token(&entry.name).into_owned();
        let fail = |msg: String| ReachError::other(format!("{label}: {msg}"));
        let host = target_host(entry);
        if host.trim().is_empty() {
            return Err(fail("has no host to reach".to_string()));
        }
        // ssh parses options before it reads the destination, so a destination
        // that begins with a dash reaches it as a flag. The bridge is protected
        // from this by roost's `classify`, which refuses the same shape; this
        // path has no URL form to be refused by, so it refuses here.
        if host.starts_with('-') || entry.user.as_deref().is_some_and(|u| u.starts_with('-')) {
            return Err(fail(format!(
                "an ssh destination may not begin with a dash ({host})"
            )));
        }
        let dest = match entry.user.as_deref().filter(|u| !u.is_empty()) {
            Some(user) => format!("{user}@{host}"),
            None => host,
        };

        // A SHORT scratch name. The control socket is an `AF_UNIX` path and
        // `sun_path` is 104 bytes on macOS; the bridge's own directories are
        // parented under `/tmp` for that reason and this one is parented under
        // `std::env::temp_dir()`, which on macOS is a ~50-byte
        // `/var/folders/…/T/`. Eight characters of the host id plus a one-letter
        // socket keeps the whole path comfortably inside the budget on both
        // platforms.
        let id = host_id(&entry.name);
        let short: String = id.chars().take(8).collect();
        let dir = ScratchDir::new(&format!("x{short}"))
            .map_err(|e| fail(format!("could not create a scratch dir: {e}")))?;

        let base = options
            .config_paths
            .clone()
            .unwrap_or_else(SshConfigPaths::from_env);
        let pinned = pinned_config(entry, &id, base)?;
        // roost's own generator, so the include order + `Host *` defaults an
        // exec runs under are the ones a bridge connection runs under.
        let config_path = dir.0.join("ssh_config");
        let body = roost_ipc::ssh::generate_ssh_config(
            pinned.paths.user.as_deref(),
            pinned.paths.system.as_deref(),
        );
        write_private(&config_path, body.as_bytes())
            .map_err(|e| fail(format!("could not write {}: {e}", config_path.display())))?;

        Ok(SshExec {
            label,
            dest,
            port: entry.ssh_port,
            emit_port: entry.ssh_port != 0 && entry.ssh_port != 22,
            ssh_bin: options.ssh_bin.clone().unwrap_or_else(|| "ssh".into()),
            ctl_path: dir.0.join("c"),
            config_path,
            dir,
            _pin_dir: pinned.dir,
            gate: options.spawn_gate.clone(),
            local_gate: SpawnGate::new(),
            shutdown_lock: tokio::sync::Mutex::new(()),
            exited: AtomicBool::new(false),
            unsettled: AtomicBool::new(false),
            confirmed: AtomicBool::new(false),
            entry: entry.clone(),
            #[cfg(test)]
            ps_bin: None,
        })
    }

    /// The reach's name in the target grammar.
    pub fn label(&self) -> &str {
        &self.label
    }

    /// Close this runner's local spawn gate immediately without waiting for
    /// in-flight sections to finish, so no caller holding a cloned
    /// `Arc<SshExec>` can start another SSH child after the host is detached.
    pub fn close_admission(&self) {
        self.local_gate.close_now();
    }

    /// The full argv for one exec, argv[0] excluded (it is [`Self::ssh_bin`]).
    ///
    /// Pure and reachable from a test so the wire shape is asserted directly
    /// rather than inferred from a fake `ssh`'s behaviour: a test that only
    /// checked "the command ran" would pass with the `ControlPath` silently
    /// dropped, and every step would then pay its own handshake with nobody the
    /// wiser.
    ///
    /// `-T` is not decoration. A `Step::Exec`'s stdout is parsed as NUL-delimited
    /// records and its stdin is a script or a binary; a PTY would echo the input
    /// back into the output, translate LF to CRLF, and corrupt both. `-T` on the
    /// command line also beats a `RequestTTY force` in the user's own config,
    /// which `-o RequestTTY=no` alone would not.
    ///
    /// The entry's identity file is checked here, for every exec (plan 037 A8):
    /// one that cannot be used now is the `Err`, so nothing is spawned for it.
    fn argv(&self, command: &str) -> Result<Vec<String>, IdentityFileError> {
        check_identity(&self.entry)?;
        let mut argv = vec![
            "-F".to_string(),
            self.config_path.display().to_string(),
            "-S".to_string(),
            self.ctl_path.display().to_string(),
            "-o".to_string(),
            "ControlMaster=auto".to_string(),
            "-o".to_string(),
            format!("ControlPersist={CONTROL_PERSIST}"),
            "-o".to_string(),
            "BatchMode=yes".to_string(),
            "-o".to_string(),
            format!("ConnectTimeout={CONNECT_TIMEOUT_SECS}"),
            "-T".to_string(),
        ];
        if self.emit_port {
            argv.push("-p".to_string());
            argv.push(self.port.to_string());
        }
        // `--` ends option parsing so a remote command beginning with a dash is
        // data. It does NOT protect the destination — ssh has already parsed
        // options by the time it reads this — which is what the dash check in
        // `new` is for.
        argv.push(self.dest.clone());
        argv.push("--".to_string());
        argv.push(command.to_string());
        Ok(argv)
    }

    /// The ssh binary this runner execs.
    pub fn ssh_bin(&self) -> &Path {
        &self.ssh_bin
    }

    /// Whether this runner was constructed with the same app-wide spawn gate as
    /// `gate`.
    pub fn has_spawn_gate(&self, gate: &SpawnGate) -> bool {
        self.gate.as_ref().is_some_and(|g| g.same_gate(gate))
    }

    /// Whether spawn admission on this runner has closed (detached or shutting down).
    pub fn is_closed(&self) -> bool {
        self.local_gate.is_closed()
    }

    /// Run one [`Step::Exec`] and answer with its [`Outcome`].
    ///
    /// ## `exit: None` is only ever a real timeout here
    ///
    /// The machines treat `exit: None` as a failure, with one exception a
    /// *runner* may apply: a transport that reported a clean EOF for a step
    /// whose stdout was read to the end may report `Some(0)`. That exception is
    /// mobile's, for `dartssh2` channels that close without an `exit-status`
    /// message. **A subprocess always has a status**, so this runner never
    /// applies it: the only `None` it produces is a budget that genuinely
    /// expired, and reporting that as success would turn a half-written install
    /// into a claimed one.
    pub async fn run(
        &self,
        command: &str,
        stdin: Stdin,
        budget: Duration,
        stdout_cap: usize,
        capture_stdout: bool,
    ) -> Outcome {
        match tokio::time::timeout(
            budget,
            self.run_unbounded(command, stdin, stdout_cap, capture_stdout),
        )
        .await
        {
            Ok(outcome) => outcome,
            // The child is killed by `run_unbounded`'s future being dropped —
            // `tokio::process::Child` kills on drop only with `kill_on_drop`,
            // which `spawn_child` sets for exactly this.
            Err(_) => Outcome::Exec {
                exit: None,
                stdout: Vec::new(),
                stderr_tail: format!(
                    "{}: the remote step did not finish within {}s",
                    self.label,
                    budget.as_secs()
                ),
            },
        }
    }

    async fn run_unbounded(
        &self,
        command: &str,
        stdin: Stdin,
        stdout_cap: usize,
        capture_stdout: bool,
    ) -> Outcome {
        use tokio::io::AsyncReadExt as _;
        use tokio::io::AsyncWriteExt as _;

        let (mut child, section, local_section) = match self.spawn_child(command) {
            Ok(spawned) => spawned,
            Err(e) => {
                return Outcome::Exec {
                    exit: None,
                    stdout: Vec::new(),
                    stderr_tail: format!("{}: could not run ssh: {e}", self.label),
                }
            }
        };
        let mut sink = child.stdin.take().expect("the child's stdin is piped");
        let mut out = child.stdout.take().expect("the child's stdout is piped");
        let mut err = child.stderr.take().expect("the child's stderr is piped");
        // **The child belongs to a watcher of its own** (plan 026 §3.3, F8),
        // which reaps it and publishes its exit — so the gate's drain sees this
        // step's exit whoever is awaiting it, and a step whose future is
        // dropped (a timed-out budget, a cancelled bootstrap) is killed by the
        // guard below and STILL reaped and seen, not merely asked to die.
        let watched = RunChild::spawn(child);
        let _kill_if_dropped = KillOnDrop(Arc::clone(&watched));
        // **Registered atomically with the runner's local gate and the app
        // gate, inside their spawn sections**: either a detached-host teardown
        // or an app quit can end this step whoever is awaiting it, and neither
        // gate can miss the child if the other closed mid-spawn.
        let mut gates: Vec<(&SpawnGate, &SpawnSection)> = vec![(&self.local_gate, &local_section)];
        if let (Some(gate), Some(section)) = (&self.gate, section.as_ref()) {
            gates.push((gate, section));
        }
        let handle: Arc<dyn ChildExit> = Arc::clone(&watched) as Arc<RunChild>;
        if SpawnGate::register_exit_many(&gates, handle).await.is_err() {
            return Outcome::Exec {
                exit: None,
                stdout: Vec::new(),
                stderr_tail: format!("{}: {ShuttingDown}", self.label),
            };
        }
        drop(section);
        drop(local_section);

        // **All three bands concurrently.** A stream step feeds tens of
        // megabytes into a pipe whose reader is the far side's `tee`; writing it
        // all before reading a byte of stdout or stderr deadlocks the moment the
        // far side says anything at all, because its 64 KiB pipe buffer fills
        // and it stops draining ours.
        let writer = async move {
            let result = match stdin {
                Stdin::Empty => Ok(()),
                Stdin::Bytes(bytes) => sink.write_all(&bytes).await,
                Stdin::Source(source) => stream_source(&mut sink, &source).await,
            };
            // The close is the EOF the far side is waiting for — `sh -s` reads
            // its program until then, and `tee` its input. Dropping `sink` does
            // it too; shutting down first surfaces a write error that a bare
            // drop would swallow.
            let _ = sink.shutdown().await;
            drop(sink);
            result
        };
        let reader = async {
            let mut buffer = Vec::new();
            if capture_stdout {
                // `take` rather than a read-and-truncate: a far side that
                // decides to `cat` something must not be able to make this side
                // allocate without bound. A step whose answer was cut fails its
                // own parse, which is the correct outcome — roost's parsers
                // refuse output that does not end in its NUL.
                let _ = (&mut out)
                    .take(stdout_cap as u64)
                    .read_to_end(&mut buffer)
                    .await;
            }
            // Drained either way: an unread stdout is a pipe that fills and a
            // far side that blocks forever.
            let mut sink = tokio::io::sink();
            let _ = tokio::io::copy(&mut out, &mut sink).await;
            buffer
        };
        let stderr = rolling_tail(&mut err, STDERR_TAIL_CAP);

        // A drain's kill ends the child (its watcher kills it), and with it the
        // three bands.
        let (written, stdout, stderr) = tokio::join!(writer, reader, stderr);
        let exit = watched.wait().await;

        // Already at most `STDERR_TAIL_CAP` bytes — [`rolling_tail`] applied the
        // bound while reading rather than afterwards. What is left for `tail`
        // here is the lossy decode and the byte-boundary cut.
        let mut stderr_tail = tail(&stderr, STDERR_TAIL_CAP);
        // A broken pipe here is the ordinary way a *failing* remote step ends —
        // the far side exited while this side was still feeding it — so it is
        // never a verdict of its own. It is worth one line of evidence when
        // there is nothing else, and worth nothing when the far side already
        // said why.
        if let Err(e) = written {
            if stderr_tail.trim().is_empty() {
                stderr_tail = format!("{}: sending stdin failed: {e}", self.label);
            }
        }
        Outcome::Exec {
            exit,
            stdout,
            stderr_tail,
        }
    }

    /// Start `command` on the far side as a **long-lived duplex**: the child
    /// with its stdin, stdout and stderr all piped, nothing written and nothing
    /// read — the caller owns the three bands for as long as the connection
    /// lives (plan 025 §3.3.2: the desktop's craze dial, one `craze bridge
    /// --hub` per connection over this host's ssh).
    ///
    /// The same argv as [`SshExec::run`] — the pinned `ssh_config`, the
    /// private `ControlMaster` (so a roster connection, every lane's and the
    /// bootstrap's execs share one handshake), `-T`, `BatchMode`, `LC_ALL=C` —
    /// and the same `kill_on_drop`: a dropped child is a killed one, so a
    /// connection that is let go never leaves its bridge running. Nothing here
    /// bounds the child's life; a duplex lives as long as its caller holds it.
    ///
    /// **Gated** (plan 026 §3.3): once this runner's local gate or the app's
    /// spawn gate has closed it refuses with [`ShuttingDown`] and spawns
    /// nothing. The spawned `Child` is owned by an internal watcher and
    /// registered on BOTH this runner's local gate and the app's spawn gate
    /// BEFORE this method returns [`DuplexChild`], so no caller can ever leak
    /// an untracked SSH child while `shutdown()` inspects the control socket.
    pub async fn spawn_duplex(&self, command: &str) -> std::io::Result<DuplexChild> {
        self.spawn_duplex_with_gate(command, None).await
    }

    /// Like [`Self::spawn_duplex`], additionally admitting and registering the
    /// spawned child atomically on `extra_gate` (when distinct from this
    /// runner's own gates) in the same [`SpawnGate::register_exit_many`] call.
    pub async fn spawn_duplex_with_gate(
        &self,
        command: &str,
        extra_gate: Option<&SpawnGate>,
    ) -> std::io::Result<DuplexChild> {
        let extra = extra_gate.filter(|g| !self.has_spawn_gate(g) && !self.local_gate.same_gate(g));
        let (mut child, section, local_section, extra_section) =
            self.spawn_child_with_gate(command, extra)?;
        let stdin = child
            .stdin
            .take()
            .expect("the duplex child's stdin is piped");
        let stdout = child
            .stdout
            .take()
            .expect("the duplex child's stdout is piped");
        let stderr = child
            .stderr
            .take()
            .expect("the duplex child's stderr is piped");
        let watched = RunChild::spawn(child);
        // Build the drop-kill owner BEFORE registration so cancellation or
        // refusal drops it and kills the child without leaking a reference.
        let exit = DuplexExit(Arc::new(DuplexExitInner(Arc::clone(&watched))));
        let mut gates: Vec<(&SpawnGate, &SpawnSection)> = vec![(&self.local_gate, &local_section)];
        if let (Some(gate), Some(section)) = (&self.gate, section.as_ref()) {
            gates.push((gate, section));
        }
        if let (Some(gate), Some(section)) = (extra, extra_section.as_ref()) {
            gates.push((gate, section));
        }
        let handle: Arc<dyn ChildExit> = watched as Arc<RunChild>;
        if SpawnGate::register_exit_many(&gates, handle).await.is_err() {
            return Err(std::io::Error::other(ShuttingDown.to_string()));
        }
        Ok(DuplexChild {
            stdin,
            stdout,
            stderr,
            exit,
        })
    }

    /// Spawn one exec inside sections of both this runner's local gate and the
    /// app gate (if any), handing both sections back so the caller can register
    /// the child before they end.
    fn spawn_child(
        &self,
        command: &str,
    ) -> std::io::Result<(tokio::process::Child, Option<SpawnSection>, SpawnSection)> {
        let (child, section, local_section, _extra) = self.spawn_child_with_gate(command, None)?;
        Ok((child, section, local_section))
    }

    fn spawn_child_with_gate(
        &self,
        command: &str,
        extra_gate: Option<&SpawnGate>,
    ) -> std::io::Result<(
        tokio::process::Child,
        Option<SpawnSection>,
        SpawnSection,
        Option<SpawnSection>,
    )> {
        // Fast-refuse if any gate has already closed so shutdown always
        // reports `ShuttingDown` rather than a filesystem/identity-key error,
        // then check identity file & build argv BEFORE entering the spawn
        // sections so filesystem I/O cannot hold a section open past a
        // shutdown wait. `enter()` below remains the authoritative admission
        // check.
        if self.local_gate.is_closed()
            || self.gate.as_ref().is_some_and(SpawnGate::is_closed)
            || extra_gate.is_some_and(SpawnGate::is_closed)
        {
            return Err(std::io::Error::other(ShuttingDown.to_string()));
        }
        // An identity file that cannot be used is the refusal itself, carried
        // typed inside the `io::Error` (`shed_core::identityfile::refusal_in`
        // finds it) and shown as its own text, which already names the entry,
        // escaped: no raw label in front of it.
        let argv = self.argv(command).map_err(std::io::Error::other)?;
        let local_section = self
            .local_gate
            .enter()
            .map_err(|e| std::io::Error::other(e.to_string()))?;
        let section = match &self.gate {
            Some(gate) => Some(
                gate.enter()
                    .map_err(|e| std::io::Error::other(e.to_string()))?,
            ),
            None => None,
        };
        let extra_section = match extra_gate {
            Some(gate) => Some(
                gate.enter()
                    .map_err(|e| std::io::Error::other(e.to_string()))?,
            ),
            None => None,
        };
        let child = tokio::process::Command::new(&self.ssh_bin)
            .args(argv)
            // **`LC_ALL=C`.** Failures on this path are classified by English
            // substring (roost's `classify_ssh_failure`), so a non-English
            // locale silently demotes every classified family to the generic
            // one. The Go provider sets the same variable for the same reason.
            .env("LC_ALL", "C")
            .stdin(std::process::Stdio::piped())
            .stdout(std::process::Stdio::piped())
            .stderr(std::process::Stdio::piped())
            // What makes the budget in `run` a kill and not merely a give-up.
            .kill_on_drop(true)
            .spawn()?;
        Ok((child, section, local_section, extra_section))
    }

    /// **End the `ControlMaster`, bounded** (plan 026 §3.3) — the app's
    /// orderly exit. Idempotent; safe to call on a runner that never opened
    /// one. Answers whether the master is known to be ended.
    ///
    /// * `-O exit`, waited for at most [`MASTER_EXIT_WAIT`] and killed past it;
    /// * then `-O check` (bounded to [`MASTER_CHECK_WAIT`]). A check that finds
    ///   no master is the confirmation. A master that still answers — wedged,
    ///   it took no notice — is ended by its pid: read ONLY from the "Master
    ///   running (pid=N)" record, its identity verified exactly (an argv token
    ///   EQUAL to this runner's control path, or ssh's retitled `ssh: <path>
    ///   [mux]` — never a substring), re-verified immediately before the
    ///   SIGTERM and again before the SIGKILL that follows
    ///   [`MASTER_KILL_WAIT`] later;
    /// * a check or a `ps` that could not answer (timed out, could not run) is
    ///   UNCERTAIN: the check gets one retry (`ps` gets its own), and a master
    ///   still unconfirmed then — uncertain, or a pid that is not this
    ///   runner's — gets the bounded `-O exit` its `Drop` would have sent,
    ///   **here**, inside this runner's own task (R2-1): a drop doing it
    ///   instead would be one blocking 2 s wait per runner, serially, as the
    ///   masters phase lets go of them. What is still unconfirmed after that
    ///   is abandoned and said (`tracing`); the answer is `false`.
    ///
    /// The runner is marked exited at the end either way, so its `Drop` does
    /// nothing more. **Every step is clamped to one deadline,
    /// [`MASTER_SHUTDOWN_BOUND`]**, and none needs this future to survive past
    /// it, so it is safe to run beside other masters' shutdowns without an
    /// outer timeout: N of them in parallel take one bound.
    pub async fn shutdown(&self) -> bool {
        self.shutdown_inner(false).await
    }

    /// Like [`Self::shutdown`], but if an earlier teardown pass ended with
    /// local spawn work still unsettled (so a late child could still have
    /// opened a master afterward), performs one fresh bounded attempt instead
    /// of returning the stale `false`. Used by orderly app quit.
    pub async fn shutdown_or_retry_unsettled(&self) -> bool {
        self.shutdown_inner(true).await
    }

    async fn shutdown_inner(&self, retry_if_unsettled: bool) -> bool {
        // Capture the caller's deadline BEFORE awaiting `shutdown_lock` so an
        // orderly-quit retry that waited behind an overlapping unsettled pass
        // stays inside the caller's single `MASTER_SHUTDOWN_BOUND` budget
        // (while a retry after an already-finished pass gets the full 5 s).
        let caller_deadline = tokio::time::Instant::now() + MASTER_SHUTDOWN_BOUND;
        let _guard = self.shutdown_lock.lock().await;
        // A repeat call (including a concurrent caller that just waited on
        // `shutdown_lock`) answers what the first pass CONFIRMED (C3 round 4),
        // unless orderly quit asked to retry an earlier unsettled pass.
        let retrying_unsettled = self.exited.load(Ordering::SeqCst);
        if retrying_unsettled && !(retry_if_unsettled && self.unsettled.load(Ordering::SeqCst)) {
            return self.confirmed.load(Ordering::SeqCst);
        }
        // An overlapping retry shares the caller's `MASTER_SHUTDOWN_BOUND`; a
        // fresh first pass (or a waiter whose predecessor was cancelled before
        // setting `exited`) gets a full `MASTER_SHUTDOWN_BOUND` from now.
        let deadline = if retrying_unsettled {
            caller_deadline
        } else {
            tokio::time::Instant::now() + MASTER_SHUTDOWN_BOUND
        };
        // Close this runner's local spawn gate and drain any in-flight child
        // (both `run` steps and Craze duplex SSH bridges registered on
        // `local_gate`) BEFORE checking/exiting the control master: no caller
        // holding a cloned `Arc<SshExec>` can spawn another `ssh` or open a new
        // master after shutdown starts.
        let local_close_budget = deadline
            .saturating_duration_since(tokio::time::Instant::now())
            .min(Duration::from_millis(250));
        let _ = self.local_gate.close(local_close_budget).await;
        let local_drain_budget = deadline
            .saturating_duration_since(tokio::time::Instant::now())
            .min(Duration::from_millis(250));
        let local_drained = self.local_gate.kill_exits(local_drain_budget).await;
        // Admission is closed before `kill_exits` runs, so if every section
        // closed during the drain (even if `close()` hit its shorter wait) and
        // every registered child exited, local spawn work is settled.
        let local_settled = local_drained.sections_open == 0
            && local_drained.exited == local_drained.killed
            && self.local_gate.registered_exits() == 0;
        // Only a socket that is reliably NOT THERE *after* every local section
        // and child settled means no master was ever opened (C3 round 6).
        if local_settled && self.ctl_lookup() == Some(false) {
            self.unsettled.store(false, Ordering::SeqCst);
            self.confirmed.store(true, Ordering::SeqCst);
            self.exited.store(true, Ordering::SeqCst);
            return true;
        }
        // The fallback's own deadline: the retry's budget is kept back first.
        let fallback = deadline
            .checked_sub(MASTER_RETRY_RESERVE)
            .unwrap_or(deadline);
        if retrying_unsettled
            && fallback.saturating_duration_since(tokio::time::Instant::now()) < MASTER_EXIT_WAIT
        {
            return false;
        }
        let _ = run_bounded(self.control_command(self.exit_argv()), MASTER_EXIT_WAIT).await;
        let mut check = self.check_master(fallback).await;
        if matches!(check, MasterCheck::Uncertain) {
            check = self.check_master(fallback).await;
        }
        let unconfirmed = match check {
            MasterCheck::Gone => None,
            MasterCheck::Running(pid) => match self.identify(pid, fallback).await {
                // The master `-O check` named exited before `ps` looked.
                Identity::Gone => None,
                // Confirmed ONLY if the pid fallback saw the master go: a
                // master that outlived both signals, or whose identity could
                // not be re-verified for the SIGKILL, takes the retry below
                // and is counted unconfirmed (C3 round 3).
                Identity::Ours => match self.end_master(pid, fallback).await {
                    Ended::Gone => None,
                    Ended::StillAlive => Some("the master outlived its SIGTERM and SIGKILL"),
                    Ended::Uncertain => Some(
                        "the master outlived its SIGTERM, and its identity could not be \
                         re-verified for the SIGKILL",
                    ),
                },
                Identity::NotOurs => Some("-O check names a pid that is not this runner's master"),
                Identity::Uncertain => Some("the wedged master's identity could not be verified"),
            },
            MasterCheck::Uncertain => Some("-O check did not answer"),
        };
        if let Some(reason) = unconfirmed {
            // The retry this runner's `Drop` would have made, made here, in
            // the budget the fallback was not allowed to spend.
            let left = deadline
                .saturating_duration_since(tokio::time::Instant::now())
                .saturating_sub(CONTROL_REAP_WAIT);
            let retried = !left.is_zero();
            if retried {
                let _ = run_bounded(
                    self.control_command(self.exit_argv()),
                    left.min(MASTER_RETRY_WAIT),
                )
                .await;
            }
            if retried {
                tracing::warn!(
                    target = %self.label,
                    reason,
                    "ssh master: not confirmed ended after a retried -O exit; abandoned"
                );
            } else {
                tracing::warn!(
                    target = %self.label,
                    reason,
                    "ssh master: not confirmed ended, and no time was left to retry -O exit; \
                     abandoned"
                );
            }
        }
        // Destructor suppression, kept apart from confirmation: every path
        // has had its bounded attempts by now, so `Drop` does nothing more —
        // and the answer, now and on any later call, says whether the master
        // was CONFIRMED ended.
        // Destructor suppression, kept apart from confirmation: every path
        // has had its bounded attempts by now, so `Drop` does nothing more
        // (preserving R2-1's non-blocking drop on orderly quit), and any repeat
        // call answers whether this pass CONFIRMED the master ended (C3 round 4).
        let confirmed = local_settled && unconfirmed.is_none();
        self.unsettled.store(!local_settled, Ordering::SeqCst);
        self.confirmed.store(confirmed, Ordering::SeqCst);
        self.exited.store(true, Ordering::SeqCst);
        confirmed
    }

    /// An `ssh -O <op>` command against this runner's master: no stdin, no
    /// stdout, stderr piped (where `-O check` answers), killed on drop.
    fn control_command(&self, argv: Vec<String>) -> tokio::process::Command {
        let mut cmd = tokio::process::Command::new(&self.ssh_bin);
        cmd.args(argv)
            .env("LC_ALL", "C")
            .stdin(std::process::Stdio::null())
            .stdout(std::process::Stdio::null())
            .stderr(std::process::Stdio::piped())
            .kill_on_drop(true);
        cmd
    }

    /// `-O check`, within [`MASTER_CHECK_WAIT`] (clamped to `deadline`).
    ///
    /// **Only a reliable observation decides** (C3 round 5), the rule
    /// [`Self::identify`] keeps:
    /// * [`MasterCheck::Gone`] — the control socket itself reliably gone
    ///   ([`Self::ctl_lookup`]), or ssh's OWN "no master" answer: exit 255 with
    ///   one of its complete diagnostics for THIS control path
    ///   ([`says_no_master`]; OpenSSH's wording, checked against OpenSSH 9.6);
    /// * `Running(N)` — exit 0 with the "Master running (pid=N)" record;
    /// * `Uncertain` — anything else: a check killed by a signal, another exit
    ///   code or text, a spawn error, a timeout. It goes the unconfirmed way —
    ///   the retry, then the count.
    async fn check_master(&self, deadline: tokio::time::Instant) -> MasterCheck {
        match self.ctl_lookup() {
            Some(false) => return MasterCheck::Gone,
            None => return MasterCheck::Uncertain,
            Some(true) => {}
        }
        let wait =
            MASTER_CHECK_WAIT.min(deadline.saturating_duration_since(tokio::time::Instant::now()));
        if wait.is_zero() {
            return MasterCheck::Uncertain;
        }
        let Ok(child) = self.control_command(self.check_argv()).spawn() else {
            return MasterCheck::Uncertain;
        };
        match tokio::time::timeout(wait, child.wait_with_output()).await {
            Ok(Ok(output)) => {
                let said = String::from_utf8_lossy(&output.stderr);
                match output.status.code() {
                    Some(0) => match master_pid_in(&said) {
                        Some(pid) => MasterCheck::Running(pid),
                        None => MasterCheck::Uncertain,
                    },
                    Some(255) if says_no_master(&said, &self.ctl_path) => MasterCheck::Gone,
                    _ => MasterCheck::Uncertain,
                }
            }
            _ => MasterCheck::Uncertain,
        }
    }

    /// Whether `pid` is this runner's master, by its command line — `ps -o
    /// args= -p N` (POSIX: macOS and Linux alike, no `/proc`), bounded by
    /// [`PS_WAIT`] and tried twice. Clamped to `deadline`.
    ///
    /// **Only a reliable observation decides** (C3 round 4), by `ps`'s exit
    /// status as well as its output:
    /// * exit 0 naming this runner's control path exactly → [`Identity::Ours`];
    /// * exit 0 naming anything else → [`Identity::NotOurs`];
    /// * exit 1 with nothing printed — "no such process", the answer of both
    ///   procps (Linux) and BSD `ps` (macOS) for a pid that is gone, checked
    ///   on both → [`Identity::Gone`];
    /// * anything else — a `ps` killed by a signal, another exit code, a spawn
    ///   error, a timeout — is no answer: tried again, then
    ///   [`Identity::Uncertain`].
    async fn identify(&self, pid: i32, deadline: tokio::time::Instant) -> Identity {
        for _ in 0..2 {
            let wait = PS_WAIT.min(deadline.saturating_duration_since(tokio::time::Instant::now()));
            if wait.is_zero() {
                break;
            }
            let probe = tokio::process::Command::new(self.ps_bin())
                .args(["-ww", "-o", "args=", "-p", &pid.to_string()])
                .stdin(std::process::Stdio::null())
                .stderr(std::process::Stdio::null())
                .kill_on_drop(true)
                .output();
            if let Ok(Ok(out)) = tokio::time::timeout(wait, probe).await {
                let printed = String::from_utf8_lossy(&out.stdout);
                match out.status.code() {
                    Some(0) if names_exactly(&printed, &self.ctl_path) => return Identity::Ours,
                    Some(0) if !printed.trim().is_empty() => return Identity::NotOurs,
                    Some(1) if printed.trim().is_empty() => return Identity::Gone,
                    // A signal, an odd code, or a success that printed nothing.
                    _ => {}
                }
            }
        }
        Identity::Uncertain
    }

    /// Is the control socket there? `symlink_metadata` — it never follows a
    /// symlink — and ONLY `NotFound` is "not there" (`Some(false)`); any other
    /// lookup error (a permission, a loop) is no answer (`None`).
    fn ctl_lookup(&self) -> Option<bool> {
        match std::fs::symlink_metadata(&self.ctl_path) {
            Ok(_) => Some(true),
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => Some(false),
            Err(_) => None,
        }
    }

    fn ps_bin(&self) -> &Path {
        #[cfg(test)]
        if let Some(ps) = &self.ps_bin {
            return ps;
        }
        Path::new("ps")
    }

    /// SIGTERM the verified master, wait at most [`MASTER_KILL_WAIT`] for it to
    /// go, then — its identity verified AGAIN — SIGKILL it. Answers what it
    /// SAW ([`Ended`]): gone, still alive, or — a re-verification that could
    /// not answer, so no SIGKILL was sent — uncertain.
    ///
    /// **The residual window, stated:** between a verification and the signal
    /// after it the pid could, in principle, be reaped and recycled. POSIX has
    /// no portable way to signal "this process" rather than "this number"
    /// (Linux's pidfd is not portable to macOS), so the window is narrowed — a
    /// verification immediately before each signal — not closed. The master is
    /// a daemon reparented to init, which reaps it the moment it exits, so a
    /// recycle inside that gap would need a fresh process to claim the very
    /// same pid in microseconds.
    async fn end_master(&self, pid: i32, deadline: tokio::time::Instant) -> Ended {
        // SAFETY: a plain signal to a pid verified to be this runner's master
        // immediately before this call.
        unsafe {
            libc::kill(pid, libc::SIGTERM);
        }
        // The SIGTERM wait leaves room, inside the runner's deadline, for the
        // identity check before the SIGKILL.
        let term_deadline = (tokio::time::Instant::now() + MASTER_KILL_WAIT)
            .min(deadline.checked_sub(PS_WAIT * 2).unwrap_or(deadline));
        while pid_exists(pid) && tokio::time::Instant::now() < term_deadline {
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
        if !pid_exists(pid) {
            return Ended::Gone;
        }
        match self.identify(pid, deadline).await {
            // Reliably observed: the pid is gone, or now belongs to a different
            // process — either way the master it named has ended.
            Identity::Gone | Identity::NotOurs => Ended::Gone,
            Identity::Uncertain => Ended::Uncertain,
            Identity::Ours => {
                // SAFETY: as above, re-verified a moment ago.
                unsafe {
                    libc::kill(pid, libc::SIGKILL);
                }
                // A SIGKILLed daemon is reaped by init at once; wait a moment,
                // inside the deadline, to SEE it go.
                let seen_by = (tokio::time::Instant::now() + CONTROL_REAP_WAIT).min(deadline);
                while pid_exists(pid) && tokio::time::Instant::now() < seen_by {
                    tokio::time::sleep(Duration::from_millis(10)).await;
                }
                if pid_exists(pid) {
                    Ended::StillAlive
                } else {
                    Ended::Gone
                }
            }
        }
    }

    /// `-O check`: does a master answer on the control socket?
    fn check_argv(&self) -> Vec<String> {
        let mut argv = self.exit_argv();
        if let Some(op) = argv.iter_mut().find(|a| *a == "exit") {
            *op = "check".to_string();
        }
        argv
    }

    /// `-O exit`: ask the running master to close, taking every multiplexed
    /// connection with it. No remote command — this execs nothing on the far
    /// side.
    fn exit_argv(&self) -> Vec<String> {
        vec![
            "-F".to_string(),
            self.config_path.display().to_string(),
            "-S".to_string(),
            self.ctl_path.display().to_string(),
            "-O".to_string(),
            "exit".to_string(),
            "-o".to_string(),
            "BatchMode=yes".to_string(),
            self.dest.clone(),
        ]
    }
}

impl Drop for SshExec {
    fn drop(&mut self) {
        // **Blocking, and on purpose** — the same arrangement roost's own
        // `SshTunnel::Drop` makes, for the same reason: there is no way to await
        // in a `Drop`, and the alternative is a `ControlPersist` master that
        // outlives the process that opened it by a minute, holding a connection
        // to somebody's shed with nothing left to close it. `-O exit` against a
        // live local socket is a round trip to a process on this machine.
        //
        // **And bounded** (plan 026 §3.3): `try_wait` polling for at most
        // [`MASTER_EXIT_WAIT`], then killed — no destructor may block an exit
        // on a master that does not answer. Nothing at all once
        // [`SshExec::shutdown`] has ended the master.
        if !self.exited.load(Ordering::SeqCst) && self.ctl_path.exists() {
            let spawned = std::process::Command::new(&self.ssh_bin)
                .args(self.exit_argv())
                .stdin(std::process::Stdio::null())
                .stdout(std::process::Stdio::null())
                .stderr(std::process::Stdio::null())
                .spawn();
            if let Ok(mut child) = spawned {
                let deadline = std::time::Instant::now() + MASTER_EXIT_WAIT;
                loop {
                    match child.try_wait() {
                        Ok(Some(_)) | Err(_) => break,
                        Ok(None) if std::time::Instant::now() >= deadline => {
                            let _ = child.kill();
                            let _ = child.try_wait();
                            break;
                        }
                        Ok(None) => std::thread::sleep(Duration::from_millis(10)),
                    }
                }
            }
        }
        // `self.dir`'s own `Drop` removes the directory, control socket and all,
        // immediately after this returns.
        let _ = &self.dir;
    }
}

/// A spawned duplex SSH child's stdio pipes and tracked exit handle, returned
/// by [`SshExec::spawn_duplex`] AFTER the child has been registered on this
/// runner's local spawn gate (and on the app's spawn gate when configured).
pub struct DuplexChild {
    pub stdin: tokio::process::ChildStdin,
    pub stdout: tokio::process::ChildStdout,
    pub stderr: tokio::process::ChildStderr,
    pub exit: DuplexExit,
}

impl std::fmt::Debug for DuplexChild {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("DuplexChild")
            .field("pid", &self.exit.pid())
            .finish()
    }
}

/// Handle to a runner-tracked duplex SSH child. Dropping the last clone kills
/// the child (via its internal watcher, which reaps it).
#[derive(Clone)]
pub struct DuplexExit(Arc<DuplexExitInner>);

struct DuplexExitInner(Arc<RunChild>);

impl Drop for DuplexExitInner {
    fn drop(&mut self) {
        self.0.kill();
    }
}

impl DuplexExit {
    /// The child's pid, taken at spawn.
    pub fn pid(&self) -> Option<u32> {
        self.0 .0.pid
    }

    /// Kill the child now.
    pub fn kill(&self) {
        self.0 .0.kill();
    }

    /// Whether the child has been seen to exit.
    pub fn done(&self) -> bool {
        self.0 .0.done()
    }

    /// Subscribe to the child's exit code (`None` until exited, then
    /// `Some(code)` where `code` is `None` for a signal or unknown wait).
    pub fn subscribe(&self) -> tokio::sync::watch::Receiver<Option<Option<i32>>> {
        self.0 .0.code.clone()
    }

    /// Wait at most `within` for the child to exit.
    pub async fn wait_exited(&self, within: Duration) -> bool {
        self.0 .0.exited(within).await
    }

    /// The underlying [`ChildExit`] handle, for registering with an additional
    /// spawn gate if needed.
    pub fn as_child_exit(&self) -> Arc<dyn ChildExit> {
        Arc::clone(&self.0 .0) as Arc<RunChild>
    }
}

/// One [`SshExec::run`] step's child, OWNED until it is reaped (plan 026 §3.3,
/// F8): a task of its own holds the `Child`, waits for it — or kills it, on
/// [`ChildExit::kill`] or once every handle is gone — and publishes the exit.
/// So the gate's drain observes a real exit for every step, including one whose
/// awaiting future was dropped.
struct RunChild {
    /// The child's pid, taken at the spawn — what a log names.
    pid: Option<u32>,
    /// `None` until the watcher is done with the child; then how it ended.
    status: tokio::sync::watch::Receiver<Option<RunExit>>,
    /// Same exit published as `Option<Option<i32>>` for [`DuplexExit::subscribe`].
    code: tokio::sync::watch::Receiver<Option<Option<i32>>>,
    kill: std::sync::Mutex<Option<tokio::sync::oneshot::Sender<()>>>,
}

/// How a step's child ended, as its watcher saw it ([`RunChild`]).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum RunExit {
    /// Reaped: its exit code (`None` for a signal).
    Reaped(Option<i32>),
    /// `wait()` itself failed: no proof of a reap (R2-5). Not an exit — the
    /// drain does not count it as one — and logged with the pid.
    Unknown,
}

impl RunChild {
    fn spawn(mut child: tokio::process::Child) -> Arc<RunChild> {
        let pid = child.id();
        let (status_tx, status) = tokio::sync::watch::channel(None);
        let (code_tx, code) = tokio::sync::watch::channel(None);
        let (kill_tx, kill_rx) = tokio::sync::oneshot::channel::<()>();
        tokio::spawn(async move {
            let done = tokio::select! {
                done = child.wait() => done,
                // A kill sent, or every handle gone: kill, then reap.
                _ = kill_rx => {
                    let _ = child.start_kill();
                    child.wait().await
                }
            };
            let exit = match done {
                Ok(status) => RunExit::Reaped(status.code()),
                Err(error) => {
                    tracing::warn!(
                        pid = ?pid,
                        %error,
                        "ssh step: waiting for the child failed; its exit is unknown"
                    );
                    RunExit::Unknown
                }
            };
            let exit_code = match exit {
                RunExit::Reaped(code) => code,
                RunExit::Unknown => None,
            };
            let _ = code_tx.send(Some(exit_code));
            let _ = status_tx.send(Some(exit));
        });
        Arc::new(RunChild {
            pid,
            status,
            code,
            kill: std::sync::Mutex::new(Some(kill_tx)),
        })
    }

    /// Wait for the watcher; the exit code (`None` for a signal, an unknown
    /// exit, or a watcher that never reported).
    async fn wait(&self) -> Option<i32> {
        let mut status = self.status.clone();
        let published = status.wait_for(Option::is_some).await.map(|exit| *exit);
        match published {
            Ok(Some(RunExit::Reaped(code))) => code,
            _ => None,
        }
    }
}

impl ChildExit for RunChild {
    fn kill(&self) {
        if let Some(kill) = self.kill.lock().unwrap_or_else(|e| e.into_inner()).take() {
            let _ = kill.send(());
        }
    }

    fn exited(&self, within: Duration) -> futures_util::future::BoxFuture<'static, bool> {
        let mut status = self.status.clone();
        Box::pin(async move {
            // Only a REAP the watcher actually published counts: the outer
            // timeout, the inner result, and what was published (an unknown
            // exit is not one, R2-5) are all checked.
            let seen = tokio::time::timeout(within, status.wait_for(Option::is_some)).await;
            matches!(seen, Ok(Ok(ref exit)) if matches!(**exit, Some(RunExit::Reaped(_))))
        })
    }

    /// The watcher is finished — nothing more will be learned — whether it
    /// saw a reap or an unknown exit.
    fn done(&self) -> bool {
        self.status.borrow().is_some()
    }

    fn pid(&self) -> Option<u32> {
        self.pid
    }
}

/// Kills a step's child if the step's future is dropped before the child
/// ended — what `kill_on_drop` did when the future owned the child. The watcher
/// still reaps it and publishes the exit.
struct KillOnDrop(Arc<RunChild>);

impl Drop for KillOnDrop {
    fn drop(&mut self) {
        if !self.0.done() {
            self.0.kill();
        }
    }
}

/// Run `cmd`, waiting at most `budget`; past it, kill it (and wait a moment
/// for the reap). Answers its exit status when it ended by itself.
async fn run_bounded(
    mut cmd: tokio::process::Command,
    budget: Duration,
) -> Option<std::process::ExitStatus> {
    let mut child = cmd.spawn().ok()?;
    match tokio::time::timeout(budget, child.wait()).await {
        Ok(status) => status.ok(),
        Err(_) => {
            let _ = child.start_kill();
            let _ = tokio::time::timeout(CONTROL_REAP_WAIT, child.wait()).await;
            None
        }
    }
}

/// Whether `-O check`'s stderr is ssh's own "there is no master here" — one of
/// its COMPLETE diagnostics, a whole line (trailing whitespace trimmed, so the
/// `\r\n` goes), for THIS control path:
/// * `Control socket connect(<ctl>): No such file or directory`;
/// * `Control socket connect(<ctl>): Connection refused`;
/// * `No ControlPath specified for "-O" command`.
///
/// Nothing looser: another path, a prefix of one of these, any other text is
/// no answer. (OpenSSH prints at most 100 bytes of the path; a longer one never
/// matches, and reads as no answer — the safe side.)
fn says_no_master(stderr: &str, ctl: &Path) -> bool {
    let ctl = ctl.display();
    let absent = format!("Control socket connect({ctl}): No such file or directory");
    let refused = format!("Control socket connect({ctl}): Connection refused");
    stderr.lines().map(str::trim_end).any(|line| {
        line == absent || line == refused || line == r#"No ControlPath specified for "-O" command"#
    })
}

/// What `-O check` said about a master ([`SshExec::shutdown`]).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum MasterCheck {
    /// No master answers on the control socket.
    Gone,
    /// A master answers, with this pid.
    Running(i32),
    /// No answer to go on.
    Uncertain,
}

/// What the pid fallback saw of a verified master ([`SshExec::end_master`]).
enum Ended {
    /// It went (or its pid stopped being this runner's master).
    Gone,
    /// Still there after SIGTERM and the SIGKILL that followed.
    StillAlive,
    /// Still there after SIGTERM, and the identity check before the SIGKILL
    /// could not answer — so no SIGKILL was sent.
    Uncertain,
}

/// Whether a pid is this runner's master ([`SshExec::identify`]).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Identity {
    /// `ps` named this runner's control path exactly.
    Ours,
    /// `ps` named a different command line.
    NotOurs,
    /// `ps` reliably said there is no such process.
    Gone,
    /// No reliable answer.
    Uncertain,
}

/// The pid in ssh's master-status record, `Master running (pid=N)` — that
/// record ONLY: a `pid=` anywhere else in the output (a diagnostic) is not the
/// master's.
fn master_pid_in(text: &str) -> Option<i32> {
    const RECORD: &str = "Master running (pid=";
    text.lines().find_map(|line| {
        let start = line.find(RECORD)? + RECORD.len();
        let rest = &line[start..];
        let end = rest.find(')')?;
        rest[..end].parse().ok().filter(|pid: &i32| *pid > 1)
    })
}

/// Whether a command line (`ps -o args=`) is EXACTLY a master on `ctl`: ssh's
/// retitled master `ssh: <ctl> [mux]`, or an argv token equal to the path
/// (`-S <ctl>`, `-S<ctl>`, `ControlPath=<ctl>`, `-oControlPath=<ctl>`). Never
/// a substring — `<ctl>.log` or `<ctl>-other` is somebody else.
fn names_exactly(args: &str, ctl: &Path) -> bool {
    let ctl = ctl.to_string_lossy();
    let args = args.trim();
    if args == format!("ssh: {ctl} [mux]") {
        return true;
    }
    let forms = [
        ctl.to_string(),
        format!("-S{ctl}"),
        format!("ControlPath={ctl}"),
        format!("-oControlPath={ctl}"),
    ];
    args.split_whitespace()
        .any(|token| forms.iter().any(|form| token == form))
}

/// Does `pid` exist? `kill(pid, 0)` signals nothing.
fn pid_exists(pid: i32) -> bool {
    // SAFETY: signal 0 performs only an existence/permission check.
    unsafe { libc::kill(pid, 0) == 0 }
}

/// Pump a verified descriptor into a child's stdin, a chunk at a time.
///
/// Chunked rather than `read_to_end` + one write because the thing being pumped
/// is a whole `roost-session` binary — tens of megabytes — and the point of
/// [`SourceHandle`] is that nothing has to hold it in memory to send it. The
/// read is blocking (it is a `std::fs::File`) but each chunk is small and the
/// write between them yields, which is what keeps the other two bands moving.
async fn stream_source(
    sink: &mut tokio::process::ChildStdin,
    source: &SourceHandle,
) -> std::io::Result<()> {
    use tokio::io::AsyncWriteExt as _;

    const CHUNK: usize = 64 * 1024;
    loop {
        let chunk = source.read_chunk(CHUNK)?;
        if chunk.is_empty() {
            return Ok(());
        }
        sink.write_all(&chunk).await?;
    }
}

/// Drain a reader to EOF **while holding at most its last `cap` bytes**.
///
/// The same defect the C5 review found on the sibling rung's local `identify`,
/// on the other band: `read_to_end` into a `Vec` that is trimmed afterwards
/// caps nothing at all. A remote step that streams to stderr — a `tee` shouting
/// about a full disk once per block, a chatty `sh -x`, a far side that simply
/// will not stop — grows that allocation at pipe throughput for the whole step
/// budget, and the 4 KiB in [`STDERR_TAIL_CAP`] describes only what survived
/// the trim.
///
/// **The bound is applied here, per chunk, and the fix is NOT `take(cap)`**,
/// which is what the identify path could use. Two reasons it cannot be:
///
/// * the wanted bytes are the LAST ones ([`tail`] explains why), so a reader
///   cut off at the front keeps the far side's banner and loses the diagnosis;
/// * closing this pipe early is a very different act from closing a candidate
///   binary's stdout. It would hand the running `ssh` an `EPIPE`/`SIGPIPE` on
///   its own diagnostics mid-install, which is neither something to do to a
///   step that is mid-commit nor something whose exit status would still mean
///   what this runner reads it as.
///
/// So everything is read and only `cap` bytes are ever kept: the high-water
/// mark is `cap + CHUNK`, whatever the far side sends.
async fn rolling_tail<R>(reader: &mut R, cap: usize) -> Vec<u8>
where
    R: tokio::io::AsyncRead + Unpin,
{
    use tokio::io::AsyncReadExt as _;

    const CHUNK: usize = 8 * 1024;

    let mut held: Vec<u8> = Vec::new();
    let mut chunk = vec![0u8; CHUNK];
    // A read error ends the loop rather than reporting: the step's own exit
    // status is what says whether it worked, and the bytes already held are
    // still the best evidence there is.
    while let Ok(read) = reader.read(&mut chunk).await {
        if read == 0 {
            break;
        }
        held.extend_from_slice(&chunk[..read]);
        if held.len() > cap {
            held.drain(..held.len() - cap);
        }
    }
    held
}

/// The last `cap` bytes of `text`, as a lossy `String`.
///
/// The **last**, because that is where a diagnosis is: an `ssh` that fails
/// prints the far side's login banner first and its own error last, and a cap
/// applied to the front would keep the banner and lose the sentence. Cut on a
/// byte boundary and decoded lossily, so a multi-byte character split by the cut
/// costs one replacement character rather than the whole tail.
fn tail(bytes: &[u8], cap: usize) -> String {
    let start = bytes.len().saturating_sub(cap);
    String::from_utf8_lossy(&bytes[start..]).into_owned()
}

// ---------------------------------------------------------------------------
// keeping a host's agent hooks wired
// ---------------------------------------------------------------------------

/// The watcher's standing instruction to keep one host's agent hooks wired,
/// for as long as its owner says shed may.
///
/// Cloneable and cheap: two strings — the target's grammar token and shed's own
/// client label — and one shared flag.
///
/// **There is nothing to remember between calls**, which is the whole of plan
/// 020 §3.3. At session protocol 4 this carried a bearer token and a table of
/// entitlements around it, because the op was gated on one; roost deleted that
/// gate at 5 and shed deleted the table with it rather than inventing a
/// replacement. What is left is a request shed sends on every successful cycle —
/// always the same one, `{agents: ROOST_WIRED_AGENTS, client}` — against a host
/// shed started the session on. A call that did not land is re-sent by the next
/// cycle, so a failure needs no recovery state either.
///
/// At generation 6 that request is a **raise**, so a re-send also re-widens: a
/// host-side narrowing made between two cycles is put back by the next one.
/// There is no narrowing direction on the wire to send instead.
///
/// **The one thing that IS consulted is [`armed`](Self::armed), and it is read
/// at send time.** Deciding at spawn time instead made arming a property of
/// which watcher won a race to be installed, and forced a live watcher to be
/// torn down and replaced whenever the answer changed — a replacement whose
/// predecessor's queued `Down` could land after the replacement's snapshot and
/// strand a live host on screen as unreachable. A flag read one cycle later
/// needs none of that.
#[derive(Clone)]
pub struct HooksRefresh {
    /// The target grammar token — what the copy and the log line say.
    pub target: String,
    /// `shed-desktop` / `shed-mobile`. roost files it as the `by` of the state
    /// entry, so a user can ask the host which of their clients wired these
    /// hooks last, in `~/.config/roost/agent-hooks.json` on that host.
    pub client_label: String,
    /// **May shed wire this host's hooks right now?** Shared with whoever
    /// decides — one flag per host, however many watchers it outlives.
    ///
    /// Flipped true when the owner bootstraps the host and false when it forgets
    /// it; every watcher for that host reads the same flag, so neither answer
    /// depends on a watcher being spawned, replaced, or dropped at the right
    /// moment.
    pub armed: Arc<AtomicBool>,
}

impl HooksRefresh {
    /// Re-send `session.set_agent_hooks` on the cycle's own connection, if shed
    /// is entitled to this host at this moment.
    ///
    /// [`armed`](Self::armed) is the entire gate: no token, no table, no lease,
    /// and nothing to consult beyond one atomic load. Past it the call is
    /// unconditional and no outcome turns it off — a refusal is logged and the
    /// next cycle sends the identical request again, because the op is
    /// declarative and the only thing a failure proves is that it did not
    /// arrive.
    async fn refresh(&self, conn: &mut Conn) {
        if !self.armed.load(Ordering::Acquire) {
            return;
        }
        let result = wire_agent_hooks(conn, &self.client_label).await;
        if let Some(error) = &result.error {
            tracing::warn!(target = %self.target, error = %error, "roost hooks refresh failed");
        }
    }
}

// ---------------------------------------------------------------------------
// driving the bootstrap machines
// ---------------------------------------------------------------------------

/// Everything a machine's steps need doing to them: the far side and the
/// session.
///
/// One struct rather than four arguments repeated twice, and borrowed rather
/// than owned so a caller can drive a probe and then an install against the same
/// `ssh` master without rebuilding it — which is the whole point of the master.
pub struct BootstrapRunner<'a> {
    /// Runs `Step::Exec`.
    pub exec: &'a SshExec,
    /// Runs `Step::Call` and `Step::Hooks` — the client's own roost connection,
    /// which for a desktop is the bridge and for a phone is a loopback port.
    pub reach: &'a dyn RoostReach,
    /// The target grammar token, for the copy every failure carries.
    pub target: &'a str,
    /// roost's `BootstrapOptions::jail_fs_root`. **`false` in production**; the
    /// only thing that sets it is a hermetic lane, where it prefixes the
    /// candidate ladder's absolute rungs with `${ROOST_BOOTSTRAP_FS_ROOT}` so a
    /// test about a cold host cannot find the developer's own
    /// `/usr/bin/roost-session` — which on a Linux box with roost installed is
    /// exactly what it would otherwise find.
    ///
    /// Carried here rather than read from the environment, for the reason
    /// [`SshBridgeOptions`] gives about `ROOST_TEST_MODE`: a variable meant for
    /// roost's own test lane must never steer which binary a shipped shed execs.
    pub jail_fs_root: bool,
}

/// How many steps a machine is allowed before the runner calls it a loop.
///
/// The same bound the sans-IO machines' own test rig uses, and for the same
/// reason: an install is about twenty steps, a probe about five, and anything
/// past this is a machine cycling rather than a slow host. Without it a runner
/// bug would spin a remote `ssh` exec as fast as the loop can run.
const MAX_STEPS: usize = 64;

impl BootstrapRunner<'_> {
    /// One read-only look at the host: what it is, what `roost-session` binaries
    /// are on it, and whether one is serving (plan 019 §3.4).
    ///
    /// **Writes nothing**, which is what makes it safe to run before the consent
    /// card — and what lets the card carry the [`Probe::fingerprint`] the
    /// install re-checks.
    pub async fn probe(&self) -> Result<Probe, BootstrapFailure> {
        let mut machine = ProbeMachine::new(self.target, self.jail_fs_root);
        let mut step = machine.begin();
        for _ in 0..MAX_STEPS {
            match step {
                Step::Done(result) => return result,
                other => step = machine.feed(self.perform(other).await?),
            }
        }
        Err(BootstrapFailure::new(
            Stage::Probe,
            format!("{}: the probe did not finish", self.target),
        ))
    }

    /// Install (or update, or merely start) a `roost-session`, and wire the
    /// host's agent hooks if shed started it.
    ///
    /// `request.fingerprint` is the consented probe's; the machine re-probes
    /// first and refuses if the host moved. `source` is `Some` exactly when the
    /// consented plan needs bytes.
    pub async fn install(
        &self,
        request: InstallRequest,
        source: Option<SourceHandle>,
    ) -> Result<Installed, BootstrapFailure> {
        let mut machine = InstallMachine::new(request, source);
        let mut step = machine.begin();
        for _ in 0..MAX_STEPS {
            match step {
                Step::Done(result) => return result,
                other => step = machine.feed(self.perform(other).await?),
            }
        }
        // `Stage::Probe` because a machine that never terminated has no stage
        // of its own to report, and an install *begins* at its re-probe. The
        // message is what names the guard; the stage is the honest floor.
        Err(BootstrapFailure::new(
            Stage::Probe,
            format!("{}: the install did not finish", self.target),
        ))
    }

    /// Do one step. The `Err` is reserved for a step the runner itself cannot
    /// perform — a `Done` is handled by the caller and never reaches here.
    async fn perform(&self, step: Step<impl Sized>) -> Result<Outcome, BootstrapFailure> {
        match step {
            Step::Exec {
                command,
                stdin,
                budget,
                stdout_cap,
                capture_stdout,
            } => Ok(self
                .exec
                .run(&command, stdin, budget, stdout_cap, capture_stdout)
                .await),
            Step::Call { op, params } => Ok(Outcome::Call(self.call(&op, params).await)),
            Step::Hooks { client_label } => Ok(Outcome::Hooks(self.hooks(&client_label).await)),
            // Unreachable: both drivers above match `Done` before calling this.
            Step::Done(_) => Err(BootstrapFailure::new(
                Stage::Probe,
                format!("{}: the machine finished twice", self.target),
            )),
        }
    }

    /// One wire call over the client's own roost connection — **raw and
    /// ungated**, because the machine owns the protocol gate: a protocol-2
    /// session has to arrive as an answer so pin P6's "report it, never restart
    /// it" row can be produced at all.
    ///
    /// ## Where the probe's three-way answer actually comes from
    ///
    /// `session.identify` failing is not one state but three, and telling them
    /// apart is what the whole plan matrix turns on: a session answered, a
    /// `roost-session` is installed and not running, or there is none. The wire
    /// cannot say which — a dial to a bridge socket whose `ssh` exec died at 127
    /// looks exactly like one whose exec died saying `no session`. The
    /// classification is on the transport, and this is where it is read: the
    /// reach's [`last_error`](RoostReach::last_error) under its own generation
    /// watermark, mapped onto the [`reach_code`] spellings the machine
    /// understands.
    ///
    /// A runner that cannot classify sends something else, and the machine
    /// reports the probe as failed rather than guessing — which is why the
    /// fallthrough here is `transport` and not a cheerful `not-installed`.
    async fn call(
        &self,
        op: &str,
        params: serde_json::Value,
    ) -> Result<serde_json::Value, CallError> {
        // A fresh watermark per call, deliberately. A probe is a handful of
        // steps against a transport this runner may not even own; carrying a
        // watermark across them would mean a second `session.identify` in one
        // probe could not read the record its own exec had just left. It
        // starts at what the transport this call dials had already recorded
        // ([`CallMark::dialed`]): a record from before this call is another
        // call's verdict, never this one's — and that transport is the one
        // whose record is about this call even once another caller has
        // replaced it ([`finish`] says why).
        let mut mark = CallMark::new();
        let endpoint = match self.reach.ensure_with_id().await {
            Ok(ensured) => {
                mark.dialed(&ensured);
                ensured.endpoint
            }
            Err(error) => {
                self.reach.invalidate().await;
                return Err(call_error(error));
            }
        };
        let mut conn = match Conn::endpoint(&endpoint).await {
            Ok(conn) => conn,
            Err(e) => {
                // **A dial failure is a wire failure, so the wire is rebuilt.**
                // This branch used to return without invalidating, which the
                // watermark then turned into a wrong answer rather than a
                // missing one: `call` resets `seen` per call (see above), so the
                // NEXT call over the same un-rebuilt tunnel re-read the record
                // this one had already reported and presented it as a fresh
                // reason for a different failure. The rule below — a wire that
                // failed is rebuilt, a session that refused is not — always
                // covered this case; only the code did not.
                //
                // **And it reads no record** ([`dial`] says why): the connect
                // never reached roost, so nothing recorded since `ensure` is
                // this call's, and a `no-session` another call left there
                // would offer a start for a probe that could not ask. Its
                // answer is its own: `transport`.
                self.reach.invalidate().await;
                return Err(call_error(reach_other(&e)));
            }
        };
        match conn.call_raw(op, params).await {
            Ok(value) => Ok(value),
            Err(RoostError::Server { code, message }) => Err(CallError::new(code, message)),
            Err(other) => {
                let transport = is_transport_error(&other);
                let error = self.classified(&mut mark, reach_other(&other)).await;
                if transport {
                    // The same rule the one-shots follow: a wire that failed is
                    // rebuilt, a session that refused is not.
                    self.reach.invalidate().await;
                }
                Err(error)
            }
        }
    }

    /// The transport's own classification for a failed call, if it recorded one
    /// this call has not already used.
    async fn classified(&self, mark: &mut CallMark, fallback: ReachError) -> CallError {
        call_error(overlay_reach_reason(self.reach, mark.id, &mut mark.seen, fallback).await)
    }

    /// The hooks call, over the same connection kind the other steps use — the
    /// **first** send for a session shed has just started, and the same request
    /// the watcher then re-sends on every cycle ([`HooksRefresh`]).
    ///
    /// A connection of its own rather than one held across the install: the
    /// steps before this one started a daemon, so the endpoint this dials is one
    /// that did not exist when the machine began.
    async fn hooks(&self, client_label: &str) -> HooksResult {
        let endpoint = match self.reach.ensure().await {
            Ok(endpoint) => endpoint,
            Err(error) => {
                self.reach.invalidate().await;
                return hooks_error(client_label, error.message);
            }
        };
        let mut conn = match Conn::endpoint(&endpoint).await {
            Ok(conn) => conn,
            Err(e) => {
                // Same rule as `call`: the endpoint we were handed did not
                // accept a connection, so the tunnel behind it is rebuilt
                // rather than handed to the next caller.
                self.reach.invalidate().await;
                return hooks_error(client_label, e.to_string());
            }
        };
        wire_agent_hooks(&mut conn, client_label).await
    }
}

/// A reach failure as the machine's `Step::Call` refusal.
///
/// The two kinds the plan matrix turns on get roost's own kebab codes; the rest
/// get `transport`, which the machine reads as "the probe could not be
/// completed" rather than as a state of the far side.
fn call_error(error: ReachError) -> CallError {
    let code = match error.kind {
        ReachKind::NotInstalled => reach_code::NOT_INSTALLED,
        ReachKind::NoSession => reach_code::NO_SESSION,
        ReachKind::Unreachable | ReachKind::Other => "transport",
    };
    CallError::new(code, error.message)
}

/// A [`HooksResult`] reporting a failure before the hooks dialogue itself ran
/// (the reach couldn't be ensured, or the connection couldn't be dialed) —
/// `client_label` is preserved and every other field stays at its default.
fn hooks_error(client_label: &str, message: impl Into<String>) -> HooksResult {
    HooksResult {
        client_label: client_label.to_string(),
        error: Some(message.into()),
        ..HooksResult::default()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    use std::sync::atomic::AtomicUsize;

    use crate::bootstrap::ROOST_WIRED_AGENTS;
    use crate::testing::{ownership, FakeRoost};
    use shed_lane::rc::RcActivity;

    // ---- doubles ----

    /// **A fence read is retried once, and only once** (C10 confirmation): the
    /// first read's answer when it has one; after a failure, the retry's —
    /// and none after a second failure (the tab stays opened, unfenced).
    #[tokio::test]
    async fn a_fence_read_is_retried_once() {
        let fence = |revision| TabFence {
            revision,
            daemon_session_id: "d".into(),
            started_at: "t".into(),
        };
        let retried = AtomicUsize::new(0);
        let retry = |answer: Result<TabFence, String>| {
            let retried = &retried;
            move || async move {
                retried.fetch_add(1, Ordering::SeqCst);
                answer
            }
        };
        assert_eq!(
            fence_or_retry(Ok(fence(7)), retry(Ok(fence(9)))).await,
            Some(fence(7))
        );
        assert_eq!(retried.load(Ordering::SeqCst), 0, "no retry after a read");
        assert_eq!(
            fence_or_retry(Err("list failed".into()), retry(Ok(fence(9)))).await,
            Some(fence(9)),
            "a failed read is retried"
        );
        assert_eq!(
            fence_or_retry(Err("list failed".into()), retry(Err("again".into()))).await,
            None
        );
        assert_eq!(retried.load(Ordering::SeqCst), 2, "once per failed read");
    }

    /// `tab_open_fenced` reads the fence of the daemon it opened on — its
    /// incarnation, and a revision at or past the open.
    #[tokio::test]
    async fn a_fenced_open_names_its_daemon_and_a_revision_past_the_open() {
        let fake = FakeRoost::start().await;
        let reach = LocalSession::new("localhost", fake.socket_path());
        let before = fake.revision();
        let (tab, fence) = tab_open_fenced(
            &reach,
            TabOpenParams {
                project_id: 0,
                cwd: "/w".into(),
                argv: vec!["sh".into()],
                cols: 0,
                rows: 0,
                title: String::new(),
                activate: None,
                cwd_from_tab: None,
            },
        )
        .await
        .expect("opened");
        let fence = fence.expect("a session socket publishes a revision");
        assert!(fence.revision > before, "{} > {before}", fence.revision);
        assert_eq!(fence.daemon_session_id, fake.session_id());
        assert!(fake.tab_ids().contains(&tab.id));
    }

    /// The backoff-sleep seam's test half: record the wait the loop is ABOUT to
    /// take and return immediately rather than spend it. After `park_after`
    /// waits it pends forever, parking the loop at a known point instead of
    /// letting it spin while the test finishes its assertions.
    pub(super) struct ScriptedSleeper {
        waits: mpsc::UnboundedSender<Duration>,
        taken: AtomicUsize,
        park_after: usize,
    }

    impl ScriptedSleeper {
        fn new(park_after: usize) -> (Arc<ScriptedSleeper>, mpsc::UnboundedReceiver<Duration>) {
            let (waits, rx) = mpsc::unbounded_channel();
            (
                Arc::new(ScriptedSleeper {
                    waits,
                    taken: AtomicUsize::new(0),
                    park_after,
                }),
                rx,
            )
        }

        pub(super) async fn sleep(&self, wait: Duration) {
            let _ = self.waits.send(wait);
            if self.taken.fetch_add(1, Ordering::SeqCst) + 1 >= self.park_after {
                std::future::pending::<()>().await;
            }
        }
    }

    /// A reach that refuses its first `failures_left` `ensure`s and then hands
    /// over a working endpoint — "the machine is asleep, then wakes up". The
    /// refusals cost no I/O, so a whole failing ladder runs in the test's own
    /// time.
    struct FlakyReach {
        endpoint: RoostEndpoint,
        failures_left: AtomicUsize,
        /// Every `ensure`, refused or not — i.e. how many connection attempts
        /// the loop has made. What "the loop is still running" is read off.
        ensures: AtomicUsize,
        invalidations: AtomicUsize,
    }

    impl FlakyReach {
        fn new(endpoint: RoostEndpoint, failures: usize) -> Arc<FlakyReach> {
            Arc::new(FlakyReach {
                endpoint,
                failures_left: AtomicUsize::new(failures),
                ensures: AtomicUsize::new(0),
                invalidations: AtomicUsize::new(0),
            })
        }
    }

    #[async_trait::async_trait]
    impl RoostReach for FlakyReach {
        fn label(&self) -> &str {
            "flaky"
        }

        async fn ensure(&self) -> Result<RoostEndpoint, ReachError> {
            self.ensures.fetch_add(1, Ordering::SeqCst);
            if self.failures_left.load(Ordering::SeqCst) > 0 {
                self.failures_left.fetch_sub(1, Ordering::SeqCst);
                return Err(ReachError::other("the machine is asleep"));
            }
            Ok(self.endpoint.clone())
        }

        async fn invalidate(&self) {
            self.invalidations.fetch_add(1, Ordering::SeqCst);
        }
    }

    // ---- helpers ----

    /// A watcher on a fake. No cadence to shorten — an observer's latency is the
    /// push, and the only sleep left is the failure backoff.
    fn watch(reach: Arc<dyn RoostReach>) -> (RoostWatcher, mpsc::UnboundedReceiver<RoostUpdate>) {
        RoostWatcher::spawn_inner(
            &tokio::runtime::Handle::current(),
            reach,
            "roost-host".to_string(),
            RoostWatcherOptions::default(),
            BackoffSleeper::default(),
        )
    }

    /// Assert nothing arrives for a beat. Paired with a control that then makes
    /// something arrive — an "it stayed silent" assertion on its own passes just
    /// as well against a watcher that died.
    async fn stays_silent(rx: &mut mpsc::UnboundedReceiver<RoostUpdate>) {
        tokio::time::sleep(Duration::from_millis(50)).await;
        if let Ok(update) = rx.try_recv() {
            panic!("expected silence, got {update:?}");
        }
    }

    async fn next_update(rx: &mut mpsc::UnboundedReceiver<RoostUpdate>) -> RoostUpdate {
        tokio::time::timeout(Duration::from_secs(5), rx.recv())
            .await
            .expect("an update should arrive")
            .expect("the channel stays open")
    }

    async fn next_snapshot(rx: &mut mpsc::UnboundedReceiver<RoostUpdate>) -> RoostInventory {
        match next_update(rx).await {
            RoostUpdate::Snapshot(inventory) => inventory,
            other => panic!("expected a snapshot, got {other:?}"),
        }
    }

    /// The next snapshot, past however many `Down`s a failing ladder emitted
    /// first. Only for a test whose subject is the ladder itself — everywhere
    /// else an unexpected `Down` is the bug and [`next_snapshot`] should say so.
    async fn snapshot_past_downs(rx: &mut mpsc::UnboundedReceiver<RoostUpdate>) -> RoostInventory {
        loop {
            if let RoostUpdate::Snapshot(inventory) = next_update(rx).await {
                return inventory;
            }
        }
    }

    async fn next_down(rx: &mut mpsc::UnboundedReceiver<RoostUpdate>) -> String {
        match next_update(rx).await {
            RoostUpdate::Down { reason, .. } => reason,
            other => panic!("expected Down, got {other:?}"),
        }
    }

    /// The next snapshot whose rows are in `order`.
    ///
    /// A reorder commits one batch and the resync it triggers re-lists, so the
    /// cycle's own head snapshot is the one that carries the new order — but the
    /// batch's snapshot (rows unchanged, order not modelled) may legitimately go
    /// out first. Skipping to the one under test removes that race without
    /// weakening anything: under the bug this exists for the new order never
    /// arrives and [`next_update`]'s timeout fails the test.
    async fn snapshot_with_order(
        rx: &mut mpsc::UnboundedReceiver<RoostUpdate>,
        order: &[i64],
    ) -> RoostInventory {
        loop {
            let inventory = next_snapshot(rx).await;
            if inventory
                .sessions
                .iter()
                .map(|s| s.tab_id)
                .eq(order.iter().copied())
            {
                return inventory;
            }
        }
    }

    /// The next snapshot carrying `session_id`.
    ///
    /// A restart lands wherever it lands in a cycle, so a snapshot the previous
    /// instance's cycle had already published can still be in the channel when
    /// the caller starts looking. Skipping to the id under test removes that
    /// race without weakening anything: under the bug these tests exist for, the
    /// id never arrives at all and [`next_update`]'s timeout fails the test.
    ///
    /// The one thing it no longer skips past is a snapshot built from a *dead*
    /// incarnation — `observe_once` refuses a mismatched identify/subscribe pair
    /// before it lists, so that inventory is never published in the first place.
    async fn snapshot_from_daemon(
        rx: &mut mpsc::UnboundedReceiver<RoostUpdate>,
        session_id: &str,
    ) -> RoostInventory {
        loop {
            let inventory = next_snapshot(rx).await;
            if inventory.daemon_session_id == session_id {
                return inventory;
            }
        }
    }

    fn entry(name: &str) -> SshEndpoint {
        SshEndpoint {
            name: name.to_string(),
            host: name.to_string(),
            user: None,
            ssh_port: 22,
            known_hosts: None,
            identity_file: None,
        }
    }

    /// The tab the vendored `tab.list` vector carries that this suite drives.
    const TAB: i64 = 5;

    fn owned(detail: &str) -> serde_json::Value {
        ownership("opencode", "ses_test", detail, 1_700_000_060)
    }

    // ---- the reaches ----

    #[tokio::test]
    async fn a_local_session_is_the_socket_when_it_exists_and_names_it_when_it_does_not() {
        let fake = FakeRoost::start().await;
        let present = LocalSession::new("localhost", fake.socket_path());
        assert_eq!(
            present.ensure().await.expect("the socket is there"),
            RoostEndpoint::Unix(fake.socket_path().to_path_buf())
        );

        let missing_path = fake.socket_path().with_file_name("nothing.sock");
        let missing = LocalSession::new("localhost", &missing_path);
        let err = missing.ensure().await.expect_err("nothing is bound there");
        assert!(
            err.to_string()
                .contains(&missing_path.display().to_string()),
            "the reason must name the path that was tried: {err}"
        );
        // Never spawns: a failed `ensure` leaves nothing behind.
        assert!(!missing_path.exists());
    }

    /// The resolver's whole candidate ladder reaches the error message — "no
    /// roost-session" with no path in it is the least actionable thing this
    /// could say.
    #[test]
    fn the_default_local_reach_reports_every_path_it_looked_at() {
        let resolved = local_session_socket();
        let reach = LocalSession::default_local();
        assert_eq!(reach.label(), "localhost");
        assert_eq!(reach.socket(), resolved.path.as_path());
        assert_eq!(reach.tried, resolved.tried);
        assert!(reach.tried.len() >= 2, "release and the -dev sibling");
    }

    #[tokio::test]
    async fn a_labelled_port_is_the_port_and_a_fixed_port_reaches_roost_too() {
        let reach = LabelledPort::new("mini3", 41234);
        assert_eq!(reach.label(), "mini3");
        assert_eq!(
            reach.ensure().await.expect("a handed-over port is ready"),
            RoostEndpoint::TcpLoopback(41234)
        );
        reach.invalidate().await;
        assert_eq!(
            reach.ensure().await.expect("still ready"),
            RoostEndpoint::TcpLoopback(41234),
            "invalidating a port somebody else owns must not move it"
        );

        let pinned = FixedPort(41234);
        assert_eq!(
            RoostReach::ensure(&pinned).await.expect("ready"),
            RoostEndpoint::TcpLoopback(41234)
        );
    }

    #[tokio::test]
    async fn an_unreachable_reach_says_why() {
        let reach = UnreachableReach::new("mini9", "no roost transport is mapped for mini9");
        assert_eq!(reach.label(), "mini9");
        let err = reach.ensure().await.expect_err("it is unreachable by name");
        assert!(err.to_string().contains("mini9"), "{err}");
    }

    // ---- the watcher ----

    /// Both transports, because the TCP one goes through a socketpair and a copy
    /// pump that a Unix-only test would never touch.
    #[tokio::test]
    async fn the_first_snapshot_of_a_cycle_is_the_list_over_both_transports() {
        let fake = FakeRoost::start().await;

        let (unix_watcher, mut unix_rx) =
            watch(Arc::new(LocalSession::new("localhost", fake.socket_path())));
        let over_unix = next_snapshot(&mut unix_rx).await;
        unix_watcher.stop();

        let (tcp_watcher, mut tcp_rx) =
            watch(Arc::new(LabelledPort::new("mini3", fake.tcp_port())));
        let over_tcp = next_snapshot(&mut tcp_rx).await;
        tcp_watcher.stop();

        assert_eq!(over_unix.host_label, "roost-host");
        assert_eq!(over_unix.revision, Some(fake.revision()));
        assert_eq!(over_unix.daemon_session_id, fake.session_id());
        assert_eq!(
            over_unix.sessions, over_tcp.sessions,
            "the transport must not change what the inventory says"
        );
    }

    /// **shed watches, and takes nothing to do it.** Since session protocol 5
    /// there has been no stream classification to ask about — every subscriber is a
    /// peer — so what is worth pinning is the other half: a plain watcher opens
    /// exactly ONE stream and issues nothing that changes the session it is
    /// looking at, which is what makes it safe to point at somebody's machine.
    #[tokio::test]
    async fn the_watcher_subscribes_and_takes_nothing() {
        let fake = FakeRoost::start().await;
        let (watcher, mut rx) = watch(Arc::new(LocalSession::new("localhost", fake.socket_path())));
        next_snapshot(&mut rx).await;

        assert_eq!(fake.stream_count(), 1, "one cycle, one stream");
        assert!(
            fake.written(TAB).is_empty(),
            "a watcher wrote into somebody's tab"
        );
        assert!(
            fake.agent_hooks_calls().is_empty(),
            "a watcher wired somebody's hooks"
        );
        watcher.stop();
    }

    /// **A pushed batch is the whole update path.** The change arrives on the
    /// stream and is folded in; the inventory is re-read exactly once per cycle,
    /// which is what the `tab.list` counter pins.
    #[tokio::test]
    async fn an_axis_change_arrives_as_a_batch_without_re_reading_the_list() {
        let fake = FakeRoost::start().await;
        fake.set_tab_axes(TAB, "working", Some(owned("session_status")), false);

        let (watcher, mut rx) = watch(Arc::new(LocalSession::new("localhost", fake.socket_path())));
        let first = next_snapshot(&mut rx).await;
        let before = first
            .sessions
            .iter()
            .find(|s| s.tab_id == TAB)
            .expect("the owned tab is a row");
        assert_eq!(before.activity(), Some(RcActivity::Working));
        assert!(!before.attention);
        assert_eq!(fake.tab_list_calls(), 1);

        fake.set_tab_axes(TAB, "waiting", Some(owned("permission_asked")), true);
        let second = next_snapshot(&mut rx).await;
        let after = second
            .sessions
            .iter()
            .find(|s| s.tab_id == TAB)
            .expect("still a row");
        assert_eq!(after.activity(), Some(RcActivity::NeedsApproval));
        assert!(after.attention, "roost's sticky notification bit");
        assert!(second.revision > first.revision);
        assert_eq!(
            fake.tab_list_calls(),
            1,
            "a pushed change must not cost a snapshot re-read"
        );
        watcher.stop();
    }

    /// **Only a row change is news.** An empty commit and a tab nobody's adapter
    /// owns both advance the revision and publish nothing — and the control that
    /// follows says the silence was a decision and not a dead watcher.
    #[tokio::test]
    async fn an_empty_commit_and_a_hidden_tab_emit_nothing() {
        let fake = FakeRoost::start().await;
        fake.set_tab_axes(TAB, "working", Some(owned("session_status")), false);
        let reach: Arc<dyn RoostReach> =
            Arc::new(LocalSession::new("localhost", fake.socket_path()));

        let (watcher, mut rx) = watch(Arc::clone(&reach));
        let first = next_snapshot(&mut rx).await;
        assert_eq!(first.sessions.len(), 1);

        // A commit that produced no events. roost pushes it anyway, which is
        // what makes a skipped revision mean loss — but it changes no row.
        fake.bump_revision();
        stays_silent(&mut rx).await;

        // A plain shell tab: it opens, the fold remembers it so a later claim can
        // promote it, and it is not a session row.
        let opened = tab_open(
            reach.as_ref(),
            TabOpenParams {
                title: "zsh".to_string(),
                ..Default::default()
            },
        )
        .await
        .expect("tab.open");
        stays_silent(&mut rx).await;

        // The control.
        fake.set_tab_axes(TAB, "waiting", Some(owned("question_asked")), false);
        let second = next_snapshot(&mut rx).await;
        assert_eq!(second.sessions.len(), 1);
        assert!(
            second.revision > first.revision,
            "the quiet commits advanced the revision even though nothing emitted"
        );
        assert!(
            !second.sessions.iter().any(|s| s.tab_id == opened.id),
            "an unowned tab is somebody's terminal, not a session row"
        );
        assert_eq!(fake.tab_list_calls(), 1);
        watcher.stop();
    }

    /// **A hidden tab VANISHING is news, even though its opening was not.**
    ///
    /// The asymmetry is the point. A client can be holding a row of its own for
    /// a tab it opened and no adapter has claimed yet — the Tauri client inserts
    /// one optimistically so a launch appears at once — and if the launched
    /// process dies before it ever reports, every event about that tab lands in
    /// the hidden half. Suppressing the close as "hidden churn" would leave that
    /// client showing a card for a tab that no longer exists, with no next poll
    /// to repair it.
    #[tokio::test]
    async fn a_vanished_hidden_tab_emits_a_snapshot() {
        let fake = FakeRoost::start().await;
        fake.set_tab_axes(TAB, "working", Some(owned("session_status")), false);
        let reach: Arc<dyn RoostReach> =
            Arc::new(LocalSession::new("localhost", fake.socket_path()));

        let (watcher, mut rx) = watch(Arc::clone(&reach));
        let first = next_snapshot(&mut rx).await;
        assert_eq!(first.sessions.len(), 1);

        // Opening it emits nothing — the suppression the test above pins.
        let opened = tab_open(
            reach.as_ref(),
            TabOpenParams {
                title: "zsh".to_string(),
                ..Default::default()
            },
        )
        .await
        .expect("tab.open");
        stays_silent(&mut rx).await;

        tab_close(reach.as_ref(), opened.id)
            .await
            .expect("tab.close");
        let second = next_snapshot(&mut rx).await;
        assert!(
            !second.knows(opened.id),
            "the inventory published the tab as gone"
        );
        assert_eq!(
            second.sessions.len(),
            1,
            "and the VISIBLE row set never moved"
        );
        assert!(second.revision > first.revision);
        assert_eq!(
            fake.tab_list_calls(),
            1,
            "a vanished tab is still a pushed change, not a re-read"
        );
        watcher.stop();
    }

    /// The sticky notification bit clearing is a change like any other. It is
    /// worth its own lane because it is the one axis that moves *backwards*
    /// under normal use (roost clears it on UI focus).
    #[tokio::test]
    async fn clearing_has_notification_emits() {
        let fake = FakeRoost::start().await;
        fake.set_tab_axes(TAB, "waiting", Some(owned("question_asked")), true);

        let (watcher, mut rx) = watch(Arc::new(LocalSession::new("localhost", fake.socket_path())));
        let first = next_snapshot(&mut rx).await;
        assert!(first
            .sessions
            .iter()
            .any(|s| s.tab_id == TAB && s.attention));

        fake.set_tab_axes(TAB, "waiting", Some(owned("question_asked")), false);
        let second = next_snapshot(&mut rx).await;
        assert!(second
            .sessions
            .iter()
            .any(|s| s.tab_id == TAB && !s.attention));
        watcher.stop();
    }

    /// **A lost commit is a resync, not a `Down`.** The daemon is alive and we
    /// are behind it, so the cycle starts over at once: one more `tab.list`, a
    /// fresh fence, and the row that moved.
    #[tokio::test]
    async fn a_revision_gap_resyncs_without_a_down() {
        let fake = FakeRoost::start().await;
        fake.set_tab_axes(TAB, "working", Some(owned("session_status")), false);
        let reach = FlakyReach::new(RoostEndpoint::Unix(fake.socket_path().to_path_buf()), 0);

        let (watcher, mut rx) = watch(reach.clone());
        next_snapshot(&mut rx).await;
        assert_eq!(fake.tab_list_calls(), 1);

        // The only way to manufacture loss: advance the counter without pushing,
        // then commit. The client's own stream raises the gap before the batch
        // is ever yielded.
        fake.skip_revision();
        fake.set_tab_axes(TAB, "waiting", Some(owned("permission_asked")), false);

        // `next_snapshot` panics on a `Down`, so this asserts both halves.
        let after = next_snapshot(&mut rx).await;
        assert_eq!(
            after
                .sessions
                .iter()
                .find(|s| s.tab_id == TAB)
                .expect("still a row")
                .activity(),
            Some(RcActivity::NeedsApproval),
            "the resync's snapshot carries the state the lost batch would have"
        );
        assert_eq!(
            fake.tab_list_calls(),
            2,
            "exactly one more list — a resync, not a poll"
        );
        assert_eq!(
            reach.invalidations.load(Ordering::SeqCst),
            0,
            "a resync tears down no transport: the daemon is fine, we are behind"
        );
        watcher.stop();
    }

    /// **The subscribe/list race, which the prologue's ordering exists for.** A
    /// mutation commits between the ack and the `tab.list` reply: the batch it
    /// pushed is already in the snapshot, so it is discarded by the fence rather
    /// than mistaken for a gap, and the next commit applies normally.
    ///
    /// The fence assertions alone would **not** catch a list-first client: it
    /// would list, take the hook's commit into its snapshot, and then subscribe
    /// at that same revision, and every number below would still line up. What
    /// makes the ordering observable is the hook reading the fake's subscriber
    /// registry from *inside* the `tab.list` lock — a client that subscribed
    /// first has a stream registered by then, and a list-first one has none.
    #[tokio::test]
    async fn a_commit_between_the_ack_and_the_list_is_discarded_not_a_gap() {
        let fake = FakeRoost::start().await;
        fake.set_tab_axes(TAB, "working", Some(owned("session_status")), false);
        let acked = fake.revision();

        // Recorded rather than asserted in the hook: a panic inside the fake's
        // connection task would kill that task and time the test out, which
        // reports the wrong thing.
        let subscribed_by_list_time = Arc::new(AtomicUsize::new(usize::MAX));
        let recorder = Arc::clone(&subscribed_by_list_time);
        // Runs under the fake's state lock, once, just before the reply — the
        // exact interleaving a busy daemon produces.
        fake.before_tab_list(move |hook| {
            recorder.store(hook.stream_count(), Ordering::SeqCst);
            hook.bump_revision();
        });

        let (watcher, mut rx) = watch(Arc::new(LocalSession::new("localhost", fake.socket_path())));
        let first = next_snapshot(&mut rx).await;
        assert_eq!(
            subscribed_by_list_time.load(Ordering::SeqCst),
            1,
            "the stream must already be registered when the list is served — \
             a list-first prologue would read 0 here and turn every commit in \
             the window into a spurious gap"
        );
        assert_eq!(
            first.revision,
            Some(acked + 1),
            "the snapshot is already past the batch the stream is about to deliver"
        );

        // The queued `acked + 1` is discarded; `acked + 2` applies. A
        // list-then-subscribe prologue would have called this a gap.
        fake.set_tab_axes(TAB, "waiting", Some(owned("permission_asked")), false);
        let second = next_snapshot(&mut rx).await;
        assert_eq!(second.revision, Some(acked + 2));
        assert_eq!(
            fake.tab_list_calls(),
            1,
            "no resync happened, so the list was read exactly once"
        );
        watcher.stop();
    }

    /// **A reorder costs a re-list, on purpose.** `RoostInventory` folds no
    /// ordering, so the only way the new order reaches a client is a fresh
    /// `tab.list` — and under the old poll loop it arrived within one tick for
    /// free. An event-only watcher that ignored the two reorder events would
    /// leave a user who just dragged a tab looking at the old order until some
    /// unrelated resync.
    #[tokio::test]
    async fn a_reorder_costs_exactly_one_re_list_and_no_down() {
        let fake = FakeRoost::start().await;
        // Two owned tabs, so an order is observable at all.
        let second = {
            let reach: Arc<dyn RoostReach> =
                Arc::new(LocalSession::new("localhost", fake.socket_path()));
            tab_open(
                reach.as_ref(),
                TabOpenParams {
                    title: "second".to_string(),
                    ..Default::default()
                },
            )
            .await
            .expect("tab.open")
            .id
        };
        fake.set_tab_axes(TAB, "working", Some(owned("session_status")), false);
        fake.set_tab_axes(second, "working", Some(owned("session_status")), false);

        let (watcher, mut rx) = watch(Arc::new(LocalSession::new("localhost", fake.socket_path())));
        let before = next_snapshot(&mut rx).await;
        let order: Vec<i64> = before.sessions.iter().map(|s| s.tab_id).collect();
        assert_eq!(order, vec![TAB, second]);
        assert_eq!(fake.tab_list_calls(), 1);

        fake.reorder_tabs();
        // `next_snapshot` panics on a `Down`, so this pins "no Down" too.
        let after = snapshot_with_order(&mut rx, &[second, TAB]).await;
        assert_eq!(
            after.sessions.iter().map(|s| s.tab_id).collect::<Vec<_>>(),
            vec![second, TAB],
            "the re-list is what carries the new order"
        );
        assert_eq!(
            fake.tab_list_calls(),
            2,
            "exactly one re-list — the reorder is a resync, not a poll"
        );

        // And the bound is not spent: the applied batch reset it, so a reorder
        // storm cannot ratchet a healthy session into `Down`.
        for _ in 0..MAX_CONSECUTIVE_RESYNCS + 2 {
            fake.reorder_tabs();
            next_snapshot(&mut rx).await;
        }
        watcher.stop();
    }

    /// **A restart is an EOF, and an EOF is a resync.** No `Down`, no backoff:
    /// the next cycle re-identifies and the snapshot carries the daemon that is
    /// actually there now, with the tab ids roost persisted across it.
    #[tokio::test]
    async fn a_daemon_restart_is_a_resync_that_re_identifies() {
        let fake = FakeRoost::start().await;
        let reach = FlakyReach::new(RoostEndpoint::Unix(fake.socket_path().to_path_buf()), 0);
        let (watcher, mut rx) = watch(reach.clone());
        let before = next_snapshot(&mut rx).await;
        assert!(before.revision > Some(1), "the vector starts well above 1");

        fake.restart();
        let restarted = fake.session_id();
        // `next_snapshot` panics on a `Down`, so the whole point — that a
        // restart never renders the row stale-with-a-reason — is asserted by
        // getting here at all.
        let after = snapshot_from_daemon(&mut rx, &restarted).await;
        assert_eq!(after.revision, Some(1), "the counter is in-process");
        assert_ne!(
            after.daemon_session_id, before.daemon_session_id,
            "a restarted daemon is a new instance and the rows must say so"
        );
        assert_eq!(
            after.sessions.iter().map(|s| s.tab_id).collect::<Vec<_>>(),
            before.sessions.iter().map(|s| s.tab_id).collect::<Vec<_>>(),
            "tab ids persist across a restart, which is why rows key off them"
        );
        assert_eq!(
            reach.invalidations.load(Ordering::SeqCst),
            0,
            "the transport was never the problem"
        );
        watcher.stop();
    }

    /// **A restart landing BETWEEN the two dials is caught by the pair, not by
    /// the stream.** Conn A identifies against one incarnation, conn B's
    /// subscribe is answered by another, and the `tab.list` conn A is about to
    /// take would describe a process that is gone. The cycle ends there.
    ///
    /// The two assertions that make this mean something are the request log and
    /// the id on the published inventory: an implementation that compared the
    /// pair *after* listing, or after emitting, would satisfy "it resynced" and
    /// still have done the one thing this exists to stop.
    #[tokio::test]
    async fn a_restart_between_the_dials_resyncs_before_it_ever_lists() {
        let fake = FakeRoost::start().await;
        let dead = fake.session_id();
        let reach = FlakyReach::new(RoostEndpoint::Unix(fake.socket_path().to_path_buf()), 0);
        // Armed before the watcher starts, so the very first cycle is the
        // mismatched one and every number below is unambiguous.
        fake.restart_between_dials(1);

        let (watcher, mut rx) = watch(reach.clone());

        // `next_snapshot` panics on a `Down`, so arriving here is already half
        // the claim: the disagreement cost a cycle, not the row.
        let after = next_snapshot(&mut rx).await;
        assert_eq!(
            fake.tab_list_calls(),
            1,
            "one list, from the good cycle — the mismatched one must end before \
             it asks, because a snapshot built from the dead incarnation's tabs \
             is the whole thing this prevents"
        );
        assert_ne!(
            after.daemon_session_id, dead,
            "the first inventory published is the second cycle's; nothing from \
             the incarnation that went away ever reached the consumer"
        );
        assert_eq!(after.daemon_session_id, fake.session_id());
        assert_eq!(
            reach.invalidations.load(Ordering::SeqCst),
            0,
            "a resync tears down no transport: the daemon is fine, we are one \
             dial behind it"
        );
        watcher.stop();
    }

    /// **The resync bound, on mismatched pairs.** An immediate resync is exactly
    /// the shape that becomes a hot loop, and a daemon restarting on every
    /// subscribe would otherwise be re-dialled as fast as the loop can run. That
    /// the bound works for EOFs is no evidence that a *newly added* branch
    /// increments and exits it: four in a row, and the fourth is the `Down`.
    #[tokio::test]
    async fn a_run_of_mismatched_pairs_is_bounded_and_the_fourth_is_a_down() {
        let fake = FakeRoost::start().await;
        // One more than the bound: three silent resyncs and the one that trips
        // it. `next_down` panics on a snapshot, so the silence is asserted too.
        fake.restart_between_dials(MAX_CONSECUTIVE_RESYNCS + 1);
        let (watcher, mut rx) = watch(Arc::new(LocalSession::new("localhost", fake.socket_path())));

        let reason = next_down(&mut rx).await;
        assert!(
            reason.contains("resyncing too often"),
            "the reason has to name the bound, not the last mismatch: {reason}"
        );
        assert_eq!(
            fake.tab_list_calls(),
            0,
            "not one of the four cycles got as far as its list"
        );
        watcher.stop();
    }

    /// **The check refuses a mismatch and nothing else.** A comparison that
    /// refused every pair would pass both cells above and leave the watcher
    /// permanently down, so the agreeing case is asserted in its own right: the
    /// cycle lists, publishes, and then goes on folding on the *same* pair —
    /// the gate runs once per cycle, not once per event.
    #[tokio::test]
    async fn an_agreeing_pair_lists_publishes_and_keeps_folding() {
        let fake = FakeRoost::start().await;
        fake.set_tab_axes(TAB, "working", Some(owned("session_status")), false);
        let (watcher, mut rx) = watch(Arc::new(LocalSession::new("localhost", fake.socket_path())));

        let inventory = next_snapshot(&mut rx).await;
        assert_eq!(inventory.daemon_session_id, fake.session_id());
        assert_eq!(
            inventory
                .sessions
                .iter()
                .find(|s| s.tab_id == TAB)
                .expect("the list was read and folded")
                .activity(),
            Some(RcActivity::Working),
        );
        assert_eq!(fake.tab_list_calls(), 1, "the check let the cycle through");

        fake.set_tab_axes(TAB, "waiting", Some(owned("permission_asked")), false);
        let after = next_snapshot(&mut rx).await;
        assert_eq!(
            after
                .sessions
                .iter()
                .find(|s| s.tab_id == TAB)
                .expect("still a row")
                .activity(),
            Some(RcActivity::NeedsApproval),
            "the batch was folded on the pair the cycle started with"
        );
        assert_eq!(
            fake.tab_list_calls(),
            1,
            "still one list: a per-event comparison would have resynced here"
        );
        watcher.stop();
    }

    /// A hang-up with nothing else wrong is the same story as a restart: the
    /// stream ends, the cycle starts over, and the row never goes stale.
    #[tokio::test]
    async fn a_hangup_is_a_resync_with_a_fresh_snapshot_and_no_down() {
        let fake = FakeRoost::start().await;
        let reach = FlakyReach::new(RoostEndpoint::Unix(fake.socket_path().to_path_buf()), 0);
        let (watcher, mut rx) = watch(reach.clone());
        next_snapshot(&mut rx).await;

        fake.close_all();
        let again = next_snapshot(&mut rx).await;
        assert_eq!(again.daemon_session_id, fake.session_id());
        assert_eq!(reach.invalidations.load(Ordering::SeqCst), 0);
        watcher.stop();
    }

    /// **`stream.ended` is a resync, not a Down** — the one terminal envelope
    /// that does not mean the daemon is going away.
    ///
    /// Its only defined reason is `backend-switch`: a roost UI moving its tabs
    /// to another local backend. The daemon answers the very next request, and
    /// the workspace this stream was reading is being replaced rather than lost,
    /// so re-listing is right and reporting the machine Down would flap a card
    /// for a host that is fine. `session.stopping`, next door, IS a Down —
    /// `a_stopping_session_is_a_down_that_recovers_on_restart` is the pair to
    /// this.
    ///
    /// Asserted through [`FakeRoost::end_stream`], which pushes the envelope and
    /// **nothing else**: no hang-up, no latch. A fake that also closed the
    /// connection would make this test pass against a client that ignored the
    /// frame entirely, because the EOF alone is already a resync.
    ///
    /// A session socket never writes this frame today (it is a UI-socket one),
    /// which is exactly why a test is its only coverage.
    #[tokio::test]
    async fn a_stream_ended_is_a_resync_that_keeps_the_rows() {
        let fake = FakeRoost::start().await;
        fake.set_tab_axes(TAB, "working", Some(owned("session_status")), false);
        let reach = FlakyReach::new(RoostEndpoint::Unix(fake.socket_path().to_path_buf()), 0);
        let (watcher, mut rx) = watch(reach.clone());

        let before = next_snapshot(&mut rx).await;
        assert_eq!(fake.tab_list_calls(), 1);

        fake.end_stream("backend-switch");

        // `next_snapshot` panics on a `Down`, so arriving here is the first half
        // of the claim; the second list is the other half — a client that had
        // simply swallowed the frame would still be parked on the old stream and
        // this would time out.
        let after = next_snapshot(&mut rx).await;
        assert_eq!(
            fake.tab_list_calls(),
            2,
            "the frame started a new cycle, which re-lists"
        );
        assert_eq!(
            after.sessions, before.sessions,
            "the workspace is replaced, not lost: the rows survive the resync"
        );
        assert_eq!(after.daemon_session_id, fake.session_id());
        assert_eq!(
            reach.invalidations.load(Ordering::SeqCst),
            0,
            "a resync tears down no transport: the daemon never went away"
        );
        watcher.stop();
    }

    /// **The resync bound, on EOFs.** A daemon that ends the stream before it
    /// ever delivers a commit would otherwise be reconnected to as fast as the
    /// loop can run, forever. Three in a row are silent; the fourth is a `Down`
    /// that says so.
    #[tokio::test]
    async fn a_run_of_eofs_is_bounded_and_the_fourth_is_a_down() {
        let fake = FakeRoost::start().await;
        let (watcher, mut rx) = watch(Arc::new(LocalSession::new("localhost", fake.socket_path())));

        for attempt in 0..=MAX_CONSECUTIVE_RESYNCS {
            // `next_snapshot` panics on a `Down`, so the first
            // MAX_CONSECUTIVE_RESYNCS rounds assert the silence too.
            next_snapshot(&mut rx).await;
            assert!(
                fake.tab_list_calls() == attempt as usize + 1,
                "one list per cycle"
            );
            fake.close_all();
        }
        let reason = next_down(&mut rx).await;
        assert!(
            reason.contains("resyncing too often"),
            "the reason has to name the bound, not the last EOF: {reason}"
        );
        watcher.stop();
    }

    /// **An applied batch resets the bound.** A feed that is delivering commits
    /// and merely reconnecting a lot is healthy; only a run with no progress in
    /// it is not. Without the reset the fourth EOF below would be a `Down`.
    #[tokio::test]
    async fn an_applied_batch_resets_the_resync_bound() {
        let fake = FakeRoost::start().await;
        let (watcher, mut rx) = watch(Arc::new(LocalSession::new("localhost", fake.socket_path())));

        for _ in 0..MAX_CONSECUTIVE_RESYNCS {
            next_snapshot(&mut rx).await;
            fake.close_all();
        }

        // The cycle that makes progress: an empty commit is *applied* (it moves
        // the fence) even though it changes no row and emits nothing.
        next_snapshot(&mut rx).await;
        fake.bump_revision();
        stays_silent(&mut rx).await;
        fake.close_all();

        // Two more bare EOFs. Counting from the reset these are 2 and 3; without
        // it they would be 5 and 6, and the run would have died at 4.
        for _ in 0..2 {
            next_snapshot(&mut rx).await;
            fake.close_all();
        }
        next_snapshot(&mut rx).await;
        watcher.stop();
    }

    /// Mirrors `machine.rs`'s `a_connection_that_worked_resets_the_delay…`: the
    /// reset is keyed on the connection having WORKED, not on how it ended.
    ///
    /// The terminal event is a `session.stopping` rather than a hang-up, because
    /// a bare EOF is no longer a `Down` at all — it is a resync, and a resync
    /// never reaches the backoff this test reads.
    #[tokio::test]
    async fn a_connection_that_worked_resets_the_delay_however_it_later_ended() {
        let fake = FakeRoost::start().await;
        let (sleeper, mut waits) = ScriptedSleeper::new(3);
        // Two dead attempts, then a live one whose session then stops.
        let reach = FlakyReach::new(RoostEndpoint::Unix(fake.socket_path().to_path_buf()), 2);
        let (watcher, mut rx) = RoostWatcher::spawn_inner(
            &tokio::runtime::Handle::current(),
            reach,
            "roost-host".to_string(),
            RoostWatcherOptions::default(),
            BackoffSleeper {
                scripted: Some(sleeper),
            },
        );

        async fn next_wait(waits: &mut mpsc::UnboundedReceiver<Duration>) -> Duration {
            tokio::time::timeout(Duration::from_secs(5), waits.recv())
                .await
                .expect("the loop should reach its backoff")
                .expect("the sleeper outlives the loop")
        }

        assert_eq!(
            next_wait(&mut waits).await,
            backoff::INITIAL,
            "a first dead attempt waits the initial delay"
        );
        assert_eq!(
            next_wait(&mut waits).await,
            backoff::INITIAL * 2,
            "a second dead attempt ratchets"
        );

        // The third attempt reaches the fake and emits; then the session stops.
        // (The two dead attempts' `Down`s are queued ahead of it — each one is
        // sent before the wait that was just read.)
        snapshot_past_downs(&mut rx).await;
        fake.stop();
        assert_eq!(
            next_wait(&mut waits).await,
            backoff::INITIAL,
            "the third attempt connected and sent its snapshot, so the schedule \
             must start over — resetting only on a clean end would leave a \
             healthy feed reconnecting at the ceiling"
        );
        watcher.stop();
    }

    /// **`session.stopping` is the one thing on a stream that IS a `Down`.** The
    /// daemon is going away, so this is not a resync; the row goes
    /// stale-with-a-reason, stays that way while nothing answers, and comes back
    /// when the daemon does.
    #[tokio::test]
    async fn a_stopping_session_is_a_down_that_recovers_on_restart() {
        let fake = FakeRoost::start().await;
        let (watcher, mut rx) = watch(Arc::new(LocalSession::new("localhost", fake.socket_path())));
        next_snapshot(&mut rx).await;

        fake.stop();
        assert_eq!(
            next_down(&mut rx).await,
            "session stopping: stop",
            "the reason is roost's own, carried through"
        );
        // A stopped daemon accepts nothing, so the retry after the backoff fails
        // too — the row does not flicker back to fresh on its own.
        let while_stopped = next_down(&mut rx).await;
        assert!(!while_stopped.is_empty(), "a Down always says why");

        fake.restart();
        let after = snapshot_past_downs(&mut rx).await;
        assert_eq!(after.daemon_session_id, fake.session_id());
        watcher.stop();
    }

    /// A roost **UI** socket is never read as machine inventory, and the reason
    /// says which of the two it found.
    #[tokio::test]
    async fn a_ui_socket_is_a_down_that_names_itself() {
        let fake = FakeRoost::start().await;
        fake.serve_as_ui_socket(true);
        let (watcher, mut rx) = watch(Arc::new(LocalSession::new("localhost", fake.socket_path())));
        let reason = next_down(&mut rx).await;
        assert!(
            reason.contains("UI socket"),
            "the reason must name what it found: {reason}"
        );
        watcher.stop();
    }

    #[tokio::test]
    async fn a_protocol_mismatch_is_a_down_naming_both_numbers() {
        let fake = FakeRoost::start().await;
        let theirs = roost_ipc::messages::SESSION_PROTOCOL_VERSION + 7;
        fake.set_session_protocol(theirs);
        let (watcher, mut rx) = watch(Arc::new(LocalSession::new("localhost", fake.socket_path())));
        let reason = next_down(&mut rx).await;
        assert!(reason.contains(&theirs.to_string()), "{reason}");
        assert!(
            reason.contains(&roost_ipc::messages::SESSION_PROTOCOL_VERSION.to_string()),
            "both numbers, or the message cannot say which side to upgrade: {reason}"
        );
        watcher.stop();
    }

    /// The un-upgraded machine on the network today: a protocol-2 daemon is
    /// refused rather than limped through, and the row says so.
    #[tokio::test]
    async fn a_protocol_two_daemon_is_a_down_rather_than_a_degraded_row() {
        let fake = FakeRoost::start().await;
        fake.set_session_protocol(2);
        let (watcher, mut rx) = watch(Arc::new(LocalSession::new("localhost", fake.socket_path())));
        let reason = next_down(&mut rx).await;
        assert!(reason.contains("session protocol 2"), "{reason}");
        watcher.stop();
    }

    #[tokio::test]
    async fn stopping_a_watcher_ends_its_loop() {
        let fake = FakeRoost::start().await;
        let (watcher, mut rx) = watch(Arc::new(LocalSession::new("localhost", fake.socket_path())));
        next_snapshot(&mut rx).await;
        assert_eq!(watcher.label(), "roost-host");

        watcher.stop();
        fake.set_tab_axes(TAB, "working", Some(owned("session_status")), true);
        tokio::time::sleep(Duration::from_millis(50)).await;
        assert!(
            rx.try_recv().is_err(),
            "a stopped watcher must publish nothing, even against a live session"
        );
    }

    /// An abandoned receiver must end the task, not leak it — the watcher itself
    /// is deliberately kept alive here, so only the dropped receiver can stop
    /// the loop.
    ///
    /// Read off `ensure` calls rather than off the channel that was just
    /// dropped: one attempt is all a stopped loop ever makes, and a loop that
    /// kept resyncing against a session that keeps hanging up would climb.
    #[tokio::test]
    async fn dropping_the_receiver_ends_the_loop() {
        let fake = FakeRoost::start().await;
        let reach = FlakyReach::new(RoostEndpoint::Unix(fake.socket_path().to_path_buf()), 0);
        let (_watcher, mut rx) = watch(reach.clone());
        next_snapshot(&mut rx).await;
        assert_eq!(reach.ensures.load(Ordering::SeqCst), 1);
        drop(rx);

        // Keep giving it something to reconnect to, then something to fail on.
        for _ in 0..5 {
            fake.close_all();
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
        assert_eq!(
            reach.ensures.load(Ordering::SeqCst),
            1,
            "a loop with nobody listening must not keep reconnecting"
        );
    }

    // ---- one-shots ----

    #[tokio::test]
    async fn the_one_shots_drive_a_tab_end_to_end() {
        let fake = FakeRoost::start().await;
        // An `Arc` because the peek below keeps it: a peek outlives the call
        // that opened it and has to be able to invalidate the reach itself.
        let reach: Arc<dyn RoostReach> =
            Arc::new(LocalSession::new("localhost", fake.socket_path()));

        let tab = tab_open(
            reach.as_ref(),
            TabOpenParams {
                cwd: "/home/shed/app".to_string(),
                argv: launch_argv(&shed_lane::rc::RcKind::Opencode)
                    .expect("opencode is launchable"),
                title: "opencode".to_string(),
                ..Default::default()
            },
        )
        .await
        .expect("tab.open");
        assert_eq!(tab.cwd, "/home/shed/app");

        // No write here: a `tab.write` is not a one-shot, because a dial per
        // keystroke is an `ssh` exec per keystroke. It lives on `Conn`, which
        // keeps the connection it writes on, and is tested there.
        let dump = tab_dump(reach.as_ref(), tab.id).await.expect("dump");
        assert!(dump.rows_text.iter().any(|line| line.contains("opencode")));

        // A peek holds ONE connection across frames.
        let mut peek = RoostPeek::open(Arc::clone(&reach), tab.id)
            .await
            .expect("peek");
        assert_eq!(peek.tab_id(), tab.id);
        let first = peek.dump().await.expect("first frame");
        let second = peek.dump().await.expect("second frame on the same conn");
        assert_eq!(first.rows_text, second.rows_text);
        drop(peek);

        tab_close(reach.as_ref(), tab.id).await.expect("close");
        let gone = tab_dump(reach.as_ref(), tab.id)
            .await
            .expect_err("a closed tab leaves the list");
        assert!(gone.contains("not-found"), "{gone}");
    }

    /// **A refused title leaves the reach alone; a dead wire invalidates it.**
    /// The reach is shared with the host's watcher and lanes, so a `not-found`
    /// roost minted (the tab closed between the open and the rename) — proof
    /// the wire works — must not cost them a re-establish. A connection that
    /// drops mid-request is the case `invalidate` exists for.
    #[tokio::test]
    async fn a_refused_title_keeps_the_reach_and_a_dead_wire_invalidates_it() {
        let fake = FakeRoost::start().await;
        let reach = FlakyReach::new(RoostEndpoint::Unix(fake.socket_path().to_path_buf()), 0);

        let gone = tab_set_title(reach.as_ref(), 999_999, "x")
            .await
            .expect_err("no such tab");
        assert!(gone.contains("not-found"), "{gone}");
        fake.refuse_next_set_title("internal", "the title store is wedged");
        tab_set_title(reach.as_ref(), TAB, "x")
            .await
            .expect_err("the seeded refusal");
        assert_eq!(
            reach.invalidations.load(Ordering::SeqCst),
            0,
            "a refusal roost minted is the wire working"
        );

        // A socket that takes the request and hangs up without an answer.
        let dir = tempfile::tempdir().expect("tempdir");
        let path = dir.path().join("hangup.sock");
        let hangup = hang_up_on(&path, 1);
        let dead = FlakyReach::new(RoostEndpoint::Unix(path), 0);
        let lost = tab_set_title(dead.as_ref(), TAB, "x")
            .await
            .expect_err("the connection dropped");
        hangup.await.expect("the hang-up ran");
        assert_eq!(
            dead.invalidations.load(Ordering::SeqCst),
            1,
            "a dead wire must be rebuilt on the next ensure: {lost}"
        );
    }

    /// `tab_set_title` names the tab on the wire roost reads (the string-int64
    /// id and the title, verbatim), and a refusal comes back as an `Err` naming
    /// roost's code rather than vanishing.
    #[tokio::test]
    async fn the_title_one_shot_names_a_tab_and_reports_a_refusal() {
        let fake = FakeRoost::start().await;
        let reach: Arc<dyn RoostReach> =
            Arc::new(LocalSession::new("localhost", fake.socket_path()));
        let tab = tab_open(reach.as_ref(), TabOpenParams::default())
            .await
            .expect("tab.open");

        tab_set_title(reach.as_ref(), tab.id, "release notes")
            .await
            .expect("the tab exists");
        assert_eq!(
            fake.set_title_calls(),
            vec![serde_json::json!({ "tab_id": tab.id.to_string(), "title": "release notes" })]
        );

        let gone = tab_set_title(reach.as_ref(), 4242, "x")
            .await
            .expect_err("no such tab");
        assert!(gone.contains("not-found"), "{gone}");
    }

    /// A socket that takes each of `connections` requests and hangs up without
    /// an answer: a dead wire as a connection sees one, with no transport behind
    /// it to record why.
    fn hang_up_on(path: &Path, connections: usize) -> tokio::task::JoinHandle<()> {
        let listener = tokio::net::UnixListener::bind(path).expect("bind");
        tokio::spawn(async move {
            use tokio::io::AsyncBufReadExt as _;
            for _ in 0..connections {
                let (stream, _) = listener.accept().await.expect("accept");
                let mut lines = tokio::io::BufReader::new(stream).lines();
                let _ = lines.next_line().await;
            }
        })
    }

    /// **A one-shot the session refused keeps the reach** (plan 030, #407).
    /// The reach is shared with the host's watcher and its lanes, so a refusal
    /// roost minted — proof the wire works — must not cost them an `ssh`
    /// re-establish.
    #[tokio::test]
    async fn a_one_shot_the_session_refused_keeps_the_reach() {
        let fake = FakeRoost::start().await;
        let reach = FlakyReach::new(RoostEndpoint::Unix(fake.socket_path().to_path_buf()), 0);

        let gone = tab_dump(reach.as_ref(), 999_999)
            .await
            .expect_err("no such tab");
        assert!(gone.contains("not-found"), "{gone}");
        let gone = tab_close(reach.as_ref(), 999_999)
            .await
            .expect_err("no such tab");
        assert!(gone.contains("not-found"), "{gone}");
        fake.refuse_next_tab_open("internal", "the pty pool is wedged");
        let refused = tab_open(reach.as_ref(), TabOpenParams::default())
            .await
            .expect_err("the seeded refusal");
        assert!(refused.contains("the pty pool is wedged"), "{refused}");
        assert_eq!(
            reach.invalidations.load(Ordering::SeqCst),
            0,
            "a refusal roost minted is the wire working"
        );
    }

    /// **Nor does a one-shot the gate refused** (plan 030, #407): a daemon of
    /// another protocol and a roost UI socket describe the peer, not the pipe,
    /// and a rebuilt tunnel would meet the same one. Met by the fence read
    /// after an open that worked; the read is retried once, so two refusals
    /// each — neither got as far as the `tab.list` behind the gate.
    #[tokio::test]
    async fn a_one_shot_the_gate_refused_keeps_the_reach() {
        let mismatched = FakeRoost::start().await;
        mismatched.set_session_protocol(2);
        let ui = FakeRoost::start().await;
        ui.serve_as_ui_socket(true);
        for (gate, fake) in [("ProtocolMismatch", &mismatched), ("NotASession", &ui)] {
            let reach = FlakyReach::new(RoostEndpoint::Unix(fake.socket_path().to_path_buf()), 0);
            let (tab, fence) = tab_open_fenced(reach.as_ref(), TabOpenParams::default())
                .await
                .expect("the open itself is not gated");
            assert!(fake.tab_ids().contains(&tab.id), "{gate}: the tab opened");
            assert_eq!(fence, None, "{gate}: no fence read past the gate");
            assert_eq!(fake.tab_list_calls(), 0, "{gate}: refused at the gate");
            assert_eq!(
                reach.invalidations.load(Ordering::SeqCst),
                0,
                "{gate} describes the peer, not the pipe"
            );
        }
    }

    /// **A one-shot on a dead wire invalidates the reach**, through each door:
    /// a request the connection dropped (the case `invalidate` exists for) —
    /// answered with the drop's own text, since this reach records nothing — a
    /// connect to nothing, and an `ensure` that failed.
    #[tokio::test]
    async fn a_one_shot_on_a_dead_wire_invalidates_the_reach() {
        let dir = tempfile::tempdir().expect("tempdir");
        let path = dir.path().join("hangup.sock");
        let hangup = hang_up_on(&path, 2);
        let dead = FlakyReach::new(RoostEndpoint::Unix(path), 0);
        let lost = tab_dump(dead.as_ref(), TAB)
            .await
            .expect_err("the connection dropped");
        assert!(lost.contains("closed before the reply"), "{lost}");
        assert_eq!(dead.invalidations.load(Ordering::SeqCst), 1, "{lost}");
        let lost = tab_open(dead.as_ref(), TabOpenParams::default())
            .await
            .expect_err("the connection dropped");
        assert!(lost.contains("closed before the reply"), "{lost}");
        assert_eq!(dead.invalidations.load(Ordering::SeqCst), 2, "{lost}");
        hangup.await.expect("the hang-ups ran");

        let nothing = dir.path().join("nothing.sock");
        let unbound = FlakyReach::new(RoostEndpoint::Unix(nothing.clone()), 0);
        let refused = tab_close(unbound.as_ref(), TAB)
            .await
            .expect_err("nothing is listening");
        assert_eq!(unbound.invalidations.load(Ordering::SeqCst), 1, "{refused}");

        let asleep = FlakyReach::new(RoostEndpoint::Unix(nothing), 1);
        let unbuilt = tab_dump(asleep.as_ref(), TAB)
            .await
            .expect_err("the reach could not be built");
        assert_eq!(unbuilt, "the machine is asleep");
        assert_eq!(asleep.invalidations.load(Ordering::SeqCst), 1);
    }

    /// A reach whose record is gone the moment it is invalidated — what a
    /// concurrent `ensure` replacing the tunnel looks like to a reader that
    /// asks too late (plan 030 PC1). The cell's listener leaves the record this
    /// call's own exec would, before it hangs up — as roost's exec does — so it
    /// is newer than the watermark the call took when it dialed.
    struct ReplacedOnInvalidate {
        endpoint: RoostEndpoint,
        recorded: Arc<std::sync::Mutex<Option<RecordedReach>>>,
    }

    #[async_trait::async_trait]
    impl RoostReach for ReplacedOnInvalidate {
        fn label(&self) -> &str {
            "replaced"
        }

        async fn ensure(&self) -> Result<RoostEndpoint, ReachError> {
            Ok(self.endpoint.clone())
        }

        async fn invalidate(&self) {
            *self.recorded.lock().expect("the record") = None;
        }

        async fn last_error(&self) -> Option<RecordedReach> {
            self.recorded.lock().expect("the record").clone()
        }
    }

    /// **The classification is read before the invalidate** (plan 030 PC1):
    /// after it, the tunnel — and its record — may already be another one.
    #[tokio::test]
    async fn a_one_shot_reads_the_record_before_it_invalidates() {
        let dir = tempfile::tempdir().expect("tempdir");
        let path = dir.path().join("hangup.sock");
        let mut accepted = held_connections(&path);
        let reach = ReplacedOnInvalidate {
            endpoint: RoostEndpoint::Unix(path),
            recorded: Arc::new(std::sync::Mutex::new(None)),
        };
        let recorded = Arc::clone(&reach.recorded);
        let hangup = tokio::spawn(async move {
            let conn = accepted.recv().await.expect("the call dialed");
            *recorded.lock().expect("the record") = Some(RecordedReach {
                generation: 1,
                error: ReachError::new(
                    ReachKind::NoSession,
                    "roost.example.test has no roost session running",
                ),
            });
            drop(conn);
        });
        let lost = tab_dump(&reach, TAB).await.expect_err("the wire dropped");
        hangup.await.expect("the hang-up ran");
        assert_eq!(lost, "roost.example.test has no roost session running");
        assert_eq!(reach.last_error().await, None, "and it did invalidate");
    }

    /// **A peek is the one holder of a connection, so it is the one thing that
    /// must invalidate the reach itself.** Everything else here dials per call
    /// and routes its errors through `finish`. A peek that only held its `Conn`
    /// would, over an [`SshBridge`] whose `ssh` master has died, get
    /// `Unavailable`, be re-opened by its caller, and be handed the same dead
    /// `bridge.sock` back — which accepts and then answers nothing, forever.
    ///
    /// The second half is the discrimination: a session refusing a tab id is the
    /// wire *working*, and tearing an ssh tunnel down for a closed tab would
    /// make every stale id cost a re-establish.
    #[tokio::test]
    async fn a_peek_invalidates_on_a_dead_wire_and_not_on_a_gone_tab() {
        let fake = FakeRoost::start().await;
        let reach = FlakyReach::new(RoostEndpoint::Unix(fake.socket_path().to_path_buf()), 0);

        // A tab that is not there: the daemon read, dispatched and refused, so
        // the transport is demonstrably fine.
        let mut missing = RoostPeek::open(reach.clone(), 999_999)
            .await
            .expect("the peek opens — the tab is only checked by a dump");
        let refused = missing.dump().await.expect_err("no such tab");
        assert_eq!(
            refused.server_code(),
            Some(roost_ipc::client::ServerCode::NotFound),
            "{refused}"
        );
        assert_eq!(
            reach.invalidations.load(Ordering::SeqCst),
            0,
            "a gone tab is not a dead transport: {refused}"
        );
        drop(missing);

        // The wire dying under a live peek is the other case.
        let mut peek = RoostPeek::open(reach.clone(), TAB).await.expect("peek");
        peek.dump().await.expect("the first frame comes back");
        fake.close_all();
        // The hang-up is the only thing this connection has pending, so it is
        // processed before the next request is even written.
        tokio::time::sleep(Duration::from_millis(100)).await;

        let dead = peek.dump().await.expect_err("the connection is gone");
        assert!(dead.is_unavailable(), "a hang-up is Unavailable: {dead}");
        assert_eq!(
            reach.invalidations.load(Ordering::SeqCst),
            1,
            "the next `ensure` has to rebuild rather than hand back the dead socket"
        );
    }

    // ---- the ssh bridge ----

    #[test]
    fn a_target_omits_the_user_and_the_default_port_and_never_says_localhost() {
        let bare = ssh_target(&entry("mini3")).expect("classified");
        assert_eq!(bare.raw, "ssh://mini3");

        let mut full = entry("mini3");
        full.user = Some("charliek".into());
        full.ssh_port = 2222;
        assert_eq!(
            ssh_target(&full).expect("classified").raw,
            "ssh://charliek@mini3:2222"
        );

        // A machine literally named `localhost` is still an ssh target: the bare
        // string is roost's sentinel for THIS machine's session, resolved through
        // its build-profile-sensitive path resolver.
        let local = ssh_target(&entry("localhost")).expect("classified");
        assert_eq!(local.raw, "ssh://localhost");

        let mut hostless = entry("mini3");
        hostless.host = String::new();
        hostless.name = String::new();
        assert!(ssh_target(&hostless).is_err(), "nothing to reach");
    }

    /// **An IPv6 literal is bracketed, and only an IPv6 literal is.**
    /// `ssh://2001:db8::1:2222` has no reading that recovers the address the
    /// user configured — roost's own authority parser takes the last colon as
    /// the port separator — so the brackets are what make a port and an IPv6
    /// host expressible at the same time.
    #[test]
    fn an_ipv6_literal_is_bracketed_and_nothing_else_is() {
        let mut v6 = entry("edge");
        v6.host = "2001:db8::1".to_string();
        v6.ssh_port = 2222;
        assert_eq!(
            ssh_target(&v6).expect("classified").raw,
            "ssh://[2001:db8::1]:2222"
        );

        // The user goes before the brackets, where an authority's user always is.
        v6.user = Some("me".into());
        assert_eq!(
            ssh_target(&v6).expect("classified").raw,
            "ssh://me@[2001:db8::1]:2222"
        );

        // On the default port there is no port to disambiguate, but the address
        // is still bracketed — one spelling, and `ssh` accepts it.
        let mut v6_default = entry("edge");
        v6_default.host = "2001:db8::1".to_string();
        assert_eq!(
            ssh_target(&v6_default).expect("classified").raw,
            "ssh://[2001:db8::1]"
        );

        // An address the user already bracketed is not double-wrapped.
        let mut prebracketed = entry("edge");
        prebracketed.host = "[2001:db8::1]".to_string();
        prebracketed.ssh_port = 2222;
        assert_eq!(
            ssh_target(&prebracketed).expect("classified").raw,
            "ssh://[2001:db8::1]:2222"
        );

        // The negative control: an alias, a hostname and an IPv4 address are
        // untouched — bracketing any of them would be a target `ssh` cannot
        // resolve.
        let mut alias = entry("work");
        alias.host = "work-box".to_string();
        alias.ssh_port = 2222;
        assert_eq!(
            ssh_target(&alias).expect("classified").raw,
            "ssh://work-box:2222"
        );
        let mut v4 = entry("edge");
        v4.host = "10.0.0.4".to_string();
        assert_eq!(ssh_target(&v4).expect("classified").raw, "ssh://10.0.0.4");
    }

    /// The `Host` line of the pin keeps the address UNBRACKETED: `ssh` matches
    /// `Host` patterns against the hostname it extracted from the target, which
    /// is what was inside the brackets.
    #[test]
    fn the_pin_matches_an_ipv6_host_the_way_ssh_spells_it() {
        let mut v6 = entry("edge");
        v6.host = "2001:db8::1".to_string();
        v6.ssh_port = 2222;
        v6.known_hosts = Some("/k".to_string());

        let bridge = SshBridge::new(&v6, SshBridgeOptions::default()).expect("bridge");
        assert_eq!(bridge.target(), "ssh://[2001:db8::1]:2222");
        let body = std::fs::read_to_string(bridge.ssh_config_path().expect("a pin")).expect("read");
        assert!(
            body.starts_with("Host 2001:db8::1\n"),
            "the pattern is the hostname, not the URL authority: {body}"
        );
    }

    #[test]
    fn a_host_id_stays_a_parseable_scratch_directory_leaf() {
        assert_eq!(host_id("mini3"), "mini3");
        assert_eq!(host_id("work-box.local"), "work-box.local");
        assert_eq!(host_id("a/b c"), "a-b-c", "no path separators, no spaces");
        assert_eq!(host_id(""), "machine");
        assert_eq!(host_id(&"x".repeat(64)).len(), 32, "the sun_path budget");
        // roost reads its own directory names back; ours must survive that.
        let name = roost_ipc::ssh::scratch_dir_name(&host_id("a/b c"));
        let (parsed, _, _) =
            roost_ipc::ssh::parse_scratch_dir_name(&name).expect("roost can read it back");
        assert_eq!(parsed, "a-b-c");
    }

    /// The pin has to win over the user's own config, which means it has to come
    /// FIRST — `ssh` takes the first value it obtains for a keyword.
    #[test]
    fn a_pinned_config_puts_the_pin_above_the_user_config_it_includes() {
        let dir = tempfile::tempdir().expect("tempdir");
        let user = dir.path().join("user_config");
        std::fs::write(&user, "Host mini3\n  HostName 10.0.0.4\n").expect("write");

        let body = pinned_ssh_config(
            "mini3",
            Some("/home/me/.shed/known_hosts"),
            None,
            Some(&user),
        );
        let lines: Vec<&str> = body.lines().collect();
        assert_eq!(lines[0], "Host mini3");
        assert_eq!(
            lines[1],
            "  UserKnownHostsFile \"/home/me/.shed/known_hosts\""
        );
        assert_eq!(lines[2], "  StrictHostKeyChecking yes");
        assert_eq!(lines[3], format!("Include \"{}\"", user.display()));

        // A user config that is not there is not included at all.
        let absent = dir.path().join("nope");
        assert_eq!(
            pinned_ssh_config("mini3", Some("/k"), None, Some(&absent))
                .lines()
                .count(),
            3
        );
    }

    #[test]
    fn a_tilde_in_known_hosts_expands_against_home() {
        let home = std::env::var("HOME").expect("a HOME on this host");
        let body = pinned_ssh_config("mini3", Some("~/.ssh/known_hosts_mini3"), None, None);
        assert!(
            body.contains(&format!(
                "UserKnownHostsFile \"{home}/.ssh/known_hosts_mini3\""
            )),
            "{body}"
        );
        // An absolute path is left exactly as written.
        assert!(pinned_ssh_config("mini3", Some("/etc/kh"), None, None)
            .contains("UserKnownHostsFile \"/etc/kh\""));
    }

    /// **A `known_hosts` path with a space in it must survive as one path.**
    /// `UserKnownHostsFile` takes a whitespace-separated LIST, so an unquoted
    /// `.../Application Support/...` reaches `ssh` as two files that do not
    /// exist — and with `StrictHostKeyChecking yes` directly beneath it, that is
    /// not a loose pin, it is a host that can never be connected to. The
    /// `Include` line has always been quoted for the same reason; this is the
    /// other half.
    #[test]
    fn a_known_hosts_path_with_a_space_is_quoted() {
        let spaced = "/Users/me/Library/Application Support/shed/known_hosts";
        let body = pinned_ssh_config("mini3", Some(spaced), None, None);
        assert!(
            body.contains(&format!("  UserKnownHostsFile \"{spaced}\"\n")),
            "the path has to arrive as one quoted argument: {body}"
        );
        // Not "quoted somewhere" — quoted around the WHOLE path, so the line
        // holds exactly one file.
        let line = body
            .lines()
            .find(|line| line.contains("UserKnownHostsFile"))
            .expect("the pin line");
        assert_eq!(
            line.matches('"').count(),
            2,
            "one opening and one closing quote: {line}"
        );

        // A `~` path with a space expands AND stays quoted — the expansion must
        // not be what breaks the quoting.
        let home = std::env::var("HOME").expect("a HOME on this host");
        let expanded = pinned_ssh_config("mini3", Some("~/known hosts"), None, None);
        assert!(
            expanded.contains(&format!("UserKnownHostsFile \"{home}/known hosts\"")),
            "{expanded}"
        );
    }

    /// A `machines:` entry with `known_hosts` writes the pin file up front (it
    /// has to exist before roost renders its own config, which existence-checks
    /// what it includes) and hands it over as the user config.
    #[test]
    fn a_known_hosts_entry_generates_the_per_machine_config() {
        let mut pinned = entry("mini3");
        pinned.known_hosts = Some("/home/me/.shed/known_hosts".to_string());
        let bridge = SshBridge::new(&pinned, SshBridgeOptions::default()).expect("bridge");

        let path = bridge.ssh_config_path().expect("a pin generates a config");
        let body = std::fs::read_to_string(path).expect("the file is written at construction");
        assert!(body.contains("Host mini3\n"), "{body}");
        assert!(
            body.contains("  UserKnownHostsFile \"/home/me/.shed/known_hosts\"\n"),
            "{body}"
        );
        assert!(body.contains("  StrictHostKeyChecking yes\n"), "{body}");
        assert_eq!(bridge.options.config_paths.user.as_deref(), Some(path));
        assert!(!bridge.options.jail_fs_root, "never from the environment");

        // No pin, no generated file — the user's own config and strictness apply.
        let plain = SshBridge::new(&entry("mini3"), SshBridgeOptions::default()).expect("bridge");
        assert!(plain.ssh_config_path().is_none());
    }

    /// The generated config directory is this bridge's, and it goes when the
    /// bridge does.
    #[test]
    fn a_bridges_config_directory_is_removed_with_it() {
        let mut pinned = entry("mini3");
        pinned.known_hosts = Some("/k".to_string());
        let bridge = SshBridge::new(&pinned, SshBridgeOptions::default()).expect("bridge");
        let dir = bridge
            .ssh_config_path()
            .and_then(Path::parent)
            .expect("a config lives in a directory")
            .to_path_buf();
        assert!(dir.exists());
        drop(bridge);
        assert!(!dir.exists(), "the scratch directory outlived the bridge");
    }

    // -- the fake ssh --

    /// A stand-in for `ssh` that pipes a connection's stdio to a Unix socket.
    ///
    /// Modelled on roost's own `tools/roosttest/fixtures/fake-ssh.sh` and cut
    /// down to the two behaviours this suite needs a real [`SshTunnel`] to see:
    ///
    /// * **`-O exit` is a recorded no-op** that removes the control socket, the
    ///   way the real master does on its way out. Teardown ordering — exit the
    ///   master while its socket is still on disk — is otherwise invisible.
    /// * **A remote command of exactly `true` is honoured literally**, because
    ///   that is what roost's warm-up (`establish_argv`) runs. Everything else
    ///   is a connection, and gets pumped.
    /// * **A `<dir>/no-session` marker turns every later CONNECTION into the far
    ///   side's own refusal** (`client-bridge: no session` on stderr, exit 1)
    ///   while the warm-up keeps succeeding. That asymmetry is the whole point:
    ///   it is what a real host does when `roost-session` is installed and not
    ///   running, and it is the only way to produce a LATE record on the tunnel
    ///   (plan 019 §3.6). `establish` ran `true` and got a zero; the
    ///   classification only exists once a per-connection exec has died, which
    ///   is why nothing but the tunnel itself can report it.
    ///
    /// The pump is `python3` rather than `nc -U`/`socat`: `python3` is the only
    /// one of the three that can be relied on, and a half-close has to be a real
    /// `shutdown(SHUT_WR)` or the far side never sees EOF.
    fn write_fake_ssh(dir: &Path, socket: &Path, log: &Path) -> PathBuf {
        let script = format!(
            r#"#!/bin/sh
set -u
ctl=
want=0
prev=
is_exit=0
remote=
for arg in "$@"; do
    if [ "$want" -eq 1 ]; then
        ctl="$arg"
        want=0
    elif [ "$arg" = "-S" ]; then
        want=1
    fi
    if [ "$prev" = "-O" ] && [ "$arg" = "exit" ]; then is_exit=1; fi
    prev="$arg"
    remote="$arg"
done
if [ "$is_exit" -eq 1 ]; then
    printf 'exit\n' >>'{log}'
    if [ -n "$ctl" ]; then rm -f "$ctl"; fi
    exit 0
fi
if [ -n "$ctl" ] && [ ! -e "$ctl" ]; then : >"$ctl"; fi
if [ "$remote" = "true" ]; then
    printf 'establish\n' >>'{log}'
    exit 0
fi
if [ -e '{no_session}' ]; then
    printf 'no-session\n' >>'{log}'
    printf '%s\n' 'client-bridge: no session is listening at /run/user/1000/roost/session.sock' >&2
    exit 1
fi
printf 'connect\n' >>'{log}'
exec python3 -c '
import os, socket, sys, threading
s = socket.socket(socket.AF_UNIX)
s.connect(sys.argv[1])
def up():
    try:
        while True:
            chunk = os.read(0, 65536)
            if not chunk:
                break
            s.sendall(chunk)
    except Exception:
        pass
    try:
        s.shutdown(socket.SHUT_WR)
    except Exception:
        pass
threading.Thread(target=up, daemon=True).start()
try:
    while True:
        chunk = s.recv(65536)
        if not chunk:
            break
        os.write(1, chunk)
except Exception:
    pass
' '{socket}'
"#,
            log = log.display(),
            socket = socket.display(),
            no_session = no_session_marker(dir).display(),
        );
        write_staged_script(dir, "ssh", &script)
    }

    /// Writes `script` to `<dir>/<name>`, mode `0700`, through
    /// [`crate::testing::write_script`]: from a child process, so no fork of
    /// this one can hold it open for writing when it is exec'd (ETXTBSY).
    fn write_staged_script(dir: &Path, name: &str, script: &str) -> PathBuf {
        let path = dir.join(name);
        crate::testing::write_script(&path, script, 0o700);
        path
    }

    /// Wait until the fake at `path` has been exec'd once (plan 026 C3b), by
    /// running it with `args`: **macOS's first-exec assessment** holds a
    /// freshly written executable's FIRST exec on the system's check of it,
    /// about 0.25 s on macOS 26, longer than [`PS_WAIT`] and than some steps'
    /// bounds. Later execs do not wait. (ETXTBSY is not a reason: every fake
    /// is written from a child process, [`crate::testing::write_script`], so
    /// no exec of one can be refused that way, and an error here fails the
    /// test.)
    ///
    /// `args` must make the fake do nothing that a test counts or reads:
    /// [`write_exec_ssh`]'s fake answers `-O exit` with a bare `exit 0`, and
    /// the counting `ps` fakes answer `--settle` before they count.
    fn settle_exec(path: &Path, args: &[&str]) {
        if let Err(e) = std::process::Command::new(path)
            .args(args)
            .stdin(std::process::Stdio::null())
            .stdout(std::process::Stdio::null())
            .stderr(std::process::Stdio::null())
            .status()
        {
            panic!("could not run {}: {e}", path.display());
        }
    }

    fn ran(log: &Path) -> Vec<String> {
        std::fs::read_to_string(log)
            .unwrap_or_default()
            .lines()
            .map(str::to_string)
            .collect()
    }

    /// A bridge to `name`, made unique to this process and this call
    /// (`<name>-<pid>-<n>`), that spawns `ssh` and scratches inside the test's
    /// own directory.
    ///
    /// The scratch parent is short, and ours: roost length-checks the whole
    /// `<parent>/<leaf>/bridge.sock` against `sun_path`, and sweeping a shared
    /// /tmp would meet other tests' leftovers. The empty [`SshConfigPaths`] is
    /// the same isolation for the config — a developer's own `~/.ssh/config`
    /// must not reach the fake ssh.
    ///
    /// **The name is unique here, not at each caller.** roost's `open` sweeps
    /// `/tmp` for every `roost-ssh-<host>-*` directory and refuses when one
    /// from another process still answers ("another Roost is connected to
    /// …"), or deletes it as stale while that process is still binding it. Two
    /// runs of this suite at once — a gate's loop beside another — each held a
    /// bridge to the same fixed name (`mini-late`), and one of them failed its
    /// first `ensure` (item 12). The caller's word stays a prefix, so a message
    /// that names the machine still contains it.
    fn faked_bridge(name: &str, ssh: PathBuf) -> SshBridge {
        static NEXT: AtomicUsize = AtomicUsize::new(0);
        let name = format!(
            "{name}-{}-{}",
            std::process::id(),
            NEXT.fetch_add(1, Ordering::Relaxed)
        );
        SshBridge::new(
            &entry(&name),
            SshBridgeOptions {
                ssh_bin: Some(ssh),
                // NOT the per-test tempdir: on macOS that is
                // `/var/folders/<..>/T/.tmpXXXX`, and roost refuses a scratch
                // parent that leaves no room for its `<dir>/ctl.<16 hex>` under
                // the 103-byte AF_UNIX limit (the macOS CI job runs this suite
                // there). `/tmp` is short on every platform, and roost's own
                // per-attempt `roost-ssh-<host>-<pid>-<seq>` naming keeps two
                // processes apart under it — for the SCRATCH. The liveness
                // sweep is per host NAME, not per pid: `ensure` refuses when
                // another process's live `roost-ssh-<host>-*` bridge sits under
                // the parent (its own are skipped), so `name` must be one no
                // real process on the developer's box could hold a bridge to. A
                // test that said `mini3` failed the moment a running desktop
                // app was connected to that machine.
                scratch_parents: vec![PathBuf::from("/tmp")],
                config_paths: Some(SshConfigPaths {
                    user: None,
                    system: None,
                }),
                ..SshBridgeOptions::default()
            },
        )
        .expect("bridge")
    }

    /// The whole bridge against a real [`SshTunnel`]: establish, answer
    /// `session.identify` through the bridge socket, then re-establish on a fresh
    /// scratch directory after an `invalidate`.
    #[tokio::test]
    async fn an_ssh_bridge_establishes_answers_and_re_establishes_after_invalidate() {
        let fake = FakeRoost::start().await;
        let dir = tempfile::tempdir().expect("tempdir");
        let log = dir.path().join("ssh.log");
        let ssh = write_fake_ssh(dir.path(), fake.socket_path(), &log);
        // Unique per run ([`faked_bridge`]), so not even a `mini-bridge` alias
        // on this box collides.
        let bridge = faked_bridge("mini-bridge", ssh);

        let first = bridge.ensure().await.expect("the tunnel establishes");
        let RoostEndpoint::Unix(first_socket) = first.clone() else {
            panic!("an ssh bridge is always a unix socket: {first:?}");
        };
        assert!(first_socket.exists(), "establish binds the bridge socket");
        assert_eq!(ran(&log), vec!["establish"], "the warm-up runs `true`");

        // The wire actually works through it.
        let mut conn = Conn::endpoint(&first).await.expect("dial the bridge");
        let identify = conn.session_identify().await.expect("session.identify");
        assert_eq!(identify.session_id, fake.session_id());
        drop(conn);

        // A held, un-invalidated tunnel is reused rather than rebuilt.
        assert_eq!(bridge.ensure().await.expect("still held"), first);

        bridge.invalidate().await;
        let second = bridge.ensure().await.expect("it re-establishes");
        let RoostEndpoint::Unix(second_socket) = second else {
            panic!("still a unix socket");
        };
        assert_ne!(
            second_socket, first_socket,
            "roost names a scratch directory per ATTEMPT, so the endpoint moves"
        );
        assert!(second_socket.exists());
        // The old tunnel is gone, and its master was exited before the new
        // attempt's warm-up (the log below pins that order). What this CANNOT
        // observe is the reason the order is pinned: roost's sweep reclaims
        // *this process's own* leftovers with no probe, so in one process the
        // two orderings end identically. The refusal the order avoids is
        // another process's live `bridge.sock`, which no unit test can stand up.
        assert!(!first_socket.exists(), "the old scratch directory is gone");
        assert_eq!(
            ran(&log),
            vec!["establish", "connect", "exit", "establish"],
            "one warm-up per attempt, the identify over its own exec, and the \
             old master exited before the new attempt"
        );
    }

    /// A bridge that cannot reach anything fails as a reason, not a panic — and
    /// the message names the machine the way the user addressed it.
    #[tokio::test]
    async fn an_ssh_bridge_that_cannot_connect_names_the_machine() {
        let dir = tempfile::tempdir().expect("tempdir");
        let ssh = dir.path().join("no-such-ssh");
        let bridge = faked_bridge("mini9", ssh);
        let err = bridge.ensure().await.expect_err("there is no ssh to spawn");
        assert!(err.to_string().contains("machine:mini9"), "{err}");
    }

    /// The watcher over the real SSH transport, end to end.
    #[tokio::test]
    async fn a_watcher_reads_an_inventory_through_an_ssh_bridge() {
        let fake = FakeRoost::start().await;
        let dir = tempfile::tempdir().expect("tempdir");
        let log = dir.path().join("ssh.log");
        let ssh = write_fake_ssh(dir.path(), fake.socket_path(), &log);
        fake.set_tab_axes(TAB, "working", Some(owned("session_status")), false);

        // A machine name of its own, and it is load-bearing: roost's `open`
        // sweeps THIS PROCESS's older scratch directories for the same host id
        // with no liveness probe, so two concurrent tests sharing a name have
        // one of them delete the other's `bridge.sock` out from under it.
        let bridge = faked_bridge("mini-watch", ssh);
        let (watcher, mut rx) = watch(Arc::new(bridge));
        let inventory = next_snapshot(&mut rx).await;
        assert_eq!(inventory.host_label, "roost-host");
        assert!(inventory
            .sessions
            .iter()
            .any(|s| s.tab_id == TAB && s.activity() == Some(RcActivity::Working)));
        watcher.stop();
    }

    // ---- typed reach errors (plan 019 C6) ----

    /// Where the `no-session` marker lives for a fake-ssh directory. Shared by
    /// the writer (which bakes the path into the script) and the tests that
    /// create it, so the two cannot drift.
    fn no_session_marker(dir: &Path) -> PathBuf {
        dir.join("no-session")
    }

    /// One row of `stderr-classes.json`'s `reach_kinds` section.
    #[derive(serde::Deserialize)]
    struct ReachKindRow {
        name: String,
        class: String,
        kind: String,
    }

    #[derive(serde::Deserialize)]
    struct ClassRow {
        name: String,
        exit_code: Option<i32>,
        stderr: String,
        class: String,
    }

    #[derive(serde::Deserialize)]
    struct StderrClasses {
        classes: Vec<ClassRow>,
        reach_kinds: Vec<ReachKindRow>,
    }

    fn stderr_classes() -> StderrClasses {
        let path = Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("../fixtures/roost-vectors/stderr-classes.json");
        let text = std::fs::read_to_string(&path)
            .unwrap_or_else(|e| panic!("reading {}: {e}", path.display()));
        serde_json::from_str(&text).expect("stderr-classes.json")
    }

    /// **The shed-app leg of `stderr-classes.json`** — the one plan 019 §3.3
    /// names beside Go's and C2 could not yet write, because `ReachError` did
    /// not exist.
    ///
    /// It asserts the composition rather than the mapping in isolation: each
    /// pinned stderr blob goes through roost's LIVE classifier and then through
    /// `ReachError::from_ssh_failure`, and the kind that comes out is the one
    /// the golden says. So a roost bump that re-routes a family, and a shed edit
    /// that re-routes one, both fail here — which is the whole reason the two
    /// sections live in one file.
    #[test]
    fn the_stderr_classes_golden_maps_onto_reach_kinds() {
        let golden = stderr_classes();
        let by_class: std::collections::BTreeMap<&str, &str> = golden
            .reach_kinds
            .iter()
            .map(|row| (row.class.as_str(), row.kind.as_str()))
            .collect();

        for case in &golden.classes {
            let failure = roost_ipc::ssh::classify_ssh_failure(case.exit_code, &case.stderr);
            let error = ReachError::from_ssh_failure(&failure, "mini3");
            let want = by_class.get(case.class.as_str()).unwrap_or_else(|| {
                panic!(
                    "`classes` case {} is class {:?}, which `reach_kinds` does not map",
                    case.name, case.class
                )
            });
            assert_eq!(
                error.kind.as_str(),
                *want,
                "reach kind for the {} case",
                case.name
            );
            // roost's own copy, not a shed paraphrase of it: the sentence a user
            // reads about a changed host key is one nobody should be rewriting.
            assert_eq!(error.message, failure.message("mini3"));
        }

        // Every row of `reach_kinds` names a class the classifier can produce,
        // and every class the classifier can produce has a row. A half-covered
        // mapping would pass the loop above while leaving a branch unasserted.
        let mapped: std::collections::BTreeSet<&str> = by_class.keys().copied().collect();
        assert_eq!(
            mapped,
            std::collections::BTreeSet::from([
                "auth",
                "changed-host-key",
                "host-key-unknown",
                "no-session",
                "not-found",
                "transport",
            ])
        );
        // Every declared kind is a spelling this enum actually has. Without
        // this a typo in the golden would look like a *code* bug on whichever
        // class carried it, rather than like the fixture edit it was.
        let spellings: std::collections::BTreeSet<&str> = [
            ReachKind::NotInstalled,
            ReachKind::NoSession,
            ReachKind::Unreachable,
            ReachKind::Other,
        ]
        .iter()
        .map(ReachKind::as_str)
        .collect();
        for row in &golden.reach_kinds {
            assert!(
                spellings.contains(row.kind.as_str()),
                "{} names kind {:?}, which no ReachKind spells",
                row.name,
                row.kind
            );
            // And `other` is reachable from NO class — the property the
            // section's comment claims. It is what a failure that never ran an
            // ssh exec reports.
            assert_ne!(
                row.kind, "other",
                "{} maps an ssh classification onto `other`",
                row.name
            );
        }
    }

    /// A local session that is not there is a **start** offer, not an install
    /// offer: the resolver looked for a socket, and a socket's absence says
    /// nothing about the binary.
    #[tokio::test]
    async fn a_missing_local_session_is_a_no_session_kind() {
        let dir = tempfile::tempdir().expect("tempdir");
        let reach = LocalSession::new("localhost", dir.path().join("nope.sock"));
        let error = reach.ensure().await.expect_err("no socket");
        assert_eq!(error.kind, ReachKind::NoSession);
        assert!(error.message.contains("nope.sock"), "{error}");
    }

    /// A bridge that cannot even spawn `ssh` has no family: roost's `Local` arm
    /// is this side's own failure, and there is no remedy on the far host.
    #[tokio::test]
    async fn a_bridge_that_cannot_spawn_ssh_has_no_family() {
        let dir = tempfile::tempdir().expect("tempdir");
        let bridge = faked_bridge("mini8", dir.path().join("no-such-ssh"));
        let error = bridge.ensure().await.expect_err("there is no ssh");
        assert_eq!(error.kind, ReachKind::Other);
    }

    /// A reach whose `ensure` always fails the same way, and which reports one
    /// fixed transport record.
    ///
    /// The two halves are independent on purpose: that is exactly the live
    /// shape — a transport that recorded something once, and a loop that keeps
    /// failing afterwards for reasons of its own — and it is what makes the
    /// watermark observable without a real `ssh`.
    struct ScriptedReach {
        fallback: ReachError,
        recorded: Option<RecordedReach>,
    }

    #[async_trait::async_trait]
    impl RoostReach for ScriptedReach {
        fn label(&self) -> &str {
            "scripted"
        }

        async fn ensure(&self) -> Result<RoostEndpoint, ReachError> {
            Err(self.fallback.clone())
        }

        async fn invalidate(&self) {}

        async fn last_error(&self) -> Option<RecordedReach> {
            self.recorded.clone()
        }
    }

    /// A watcher whose backoff is scripted away, so a test can watch several
    /// failed attempts in its own time.
    fn watch_failing(
        reach: Arc<dyn RoostReach>,
        attempts: usize,
    ) -> (
        RoostWatcher,
        mpsc::UnboundedReceiver<RoostUpdate>,
        Arc<ScriptedSleeper>,
    ) {
        let (sleeper, _waits) = ScriptedSleeper::new(attempts);
        let (watcher, rx) = RoostWatcher::spawn_inner(
            &tokio::runtime::Handle::current(),
            reach,
            "roost-host".to_string(),
            RoostWatcherOptions::default(),
            BackoffSleeper {
                scripted: Some(sleeper.clone()),
            },
        );
        (watcher, rx, sleeper)
    }

    async fn next_down_full(rx: &mut mpsc::UnboundedReceiver<RoostUpdate>) -> (String, ReachKind) {
        match next_update(rx).await {
            RoostUpdate::Down { reason, kind } => (reason, kind),
            other => panic!("expected Down, got {other:?}"),
        }
    }

    /// **Every kind survives to the row.** A reach that fails typed is reported
    /// typed: this is the half of plan 019 §3.6 that has nothing to do with a
    /// tunnel, and it is what a probe result turned into an `UnreachableReach`
    /// rides out on.
    #[tokio::test]
    async fn every_reach_error_kind_reaches_down_kind() {
        for kind in [
            ReachKind::NotInstalled,
            ReachKind::NoSession,
            ReachKind::Unreachable,
            ReachKind::Other,
        ] {
            let reach = UnreachableReach::typed(
                "mini3",
                ReachError::new(kind, format!("the {} case", kind.as_str())),
            );
            let (watcher, mut rx, _sleeper) = watch_failing(Arc::new(reach), 1);
            let (reason, got) = next_down_full(&mut rx).await;
            assert_eq!(got, kind, "kind for {reason}");
            assert_eq!(reason, format!("the {} case", kind.as_str()));
            watcher.stop();
        }
    }

    /// **A record is news exactly once.** The first `Down` after a classified
    /// failure carries it; the second carries the loop's own generic reason,
    /// because nothing new has failed since.
    ///
    /// This is the watermark, observed through the real loop. Without it,
    /// `last_error` — which roost never clears for a tunnel's life — would make
    /// every later drop on that transport report the first one's family, and a
    /// client would keep offering "start a session" long after the reason for
    /// the row being down had changed.
    #[tokio::test]
    async fn a_stale_record_is_not_re_reported_as_a_fresh_reason() {
        let reach = ScriptedReach {
            fallback: ReachError::other("the connection closed"),
            recorded: Some(RecordedReach {
                generation: 7,
                error: ReachError::new(ReachKind::NoSession, "mini3 has no roost session running"),
            }),
        };
        let (watcher, mut rx, _sleeper) = watch_failing(Arc::new(reach), 4);

        let (reason, kind) = next_down_full(&mut rx).await;
        assert_eq!(kind, ReachKind::NoSession);
        assert_eq!(reason, "mini3 has no roost session running");

        // Generation 7 again, and 7 is not greater than 7.
        let (reason, kind) = next_down_full(&mut rx).await;
        assert_eq!(
            kind,
            ReachKind::Other,
            "a generation already reported is not news"
        );
        assert_eq!(reason, "the connection closed");
        watcher.stop();
    }

    /// The other side of the same rule: a **newer** generation IS news, even
    /// though one was already shown.
    ///
    /// Asserted against the overlay directly rather than through the loop,
    /// because the interesting sequence is three records in a row and a watcher
    /// cannot be handed three different transports.
    #[tokio::test]
    async fn a_newer_generation_replaces_the_reason_and_advances_the_watermark() {
        let generic = || ReachError::other("the connection closed");
        let mut seen = 0;

        let reach = ScriptedReach {
            fallback: generic(),
            recorded: Some(RecordedReach {
                generation: 3,
                error: ReachError::new(ReachKind::NoSession, "no session"),
            }),
        };
        let first = overlay_reach_reason(&reach, TransportId::HELD, &mut seen, generic()).await;
        assert_eq!(first.kind, ReachKind::NoSession);
        assert_eq!(seen, 3, "the watermark advances to what was shown");

        // Older than the watermark: a straggler from an exec that died before
        // the one already reported.
        let stale = ScriptedReach {
            fallback: generic(),
            recorded: Some(RecordedReach {
                generation: 2,
                error: ReachError::new(ReachKind::NotInstalled, "not installed"),
            }),
        };
        let second = overlay_reach_reason(&stale, TransportId::HELD, &mut seen, generic()).await;
        assert_eq!(second.kind, ReachKind::Other);
        assert_eq!(seen, 3, "a stale record does not move the watermark");

        // Newer: the ladder fell off its end this time.
        let newer = ScriptedReach {
            fallback: generic(),
            recorded: Some(RecordedReach {
                generation: 4,
                error: ReachError::new(ReachKind::NotInstalled, "not installed"),
            }),
        };
        let third = overlay_reach_reason(&newer, TransportId::HELD, &mut seen, generic()).await;
        assert_eq!(third.kind, ReachKind::NotInstalled);
        assert_eq!(third.message, "not installed");
        assert_eq!(seen, 4);
    }

    /// A reach the test moves while a watcher runs on it: where it points, and
    /// what its one transport has recorded.
    struct MovableReach {
        endpoint: std::sync::Mutex<RoostEndpoint>,
        record: std::sync::Mutex<Option<RecordedReach>>,
    }

    #[async_trait::async_trait]
    impl RoostReach for MovableReach {
        fn label(&self) -> &str {
            "movable"
        }

        async fn ensure(&self) -> Result<RoostEndpoint, ReachError> {
            Ok(self.endpoint.lock().expect("the endpoint").clone())
        }

        async fn invalidate(&self) {}

        async fn last_error(&self) -> Option<RecordedReach> {
            self.record.lock().expect("the record").clone()
        }
    }

    /// **A silent resync leaves the verdict that ended the stream unread, and
    /// the next failure reports it.** The stream's exec dies saying
    /// `no-session`: roost records it, the watcher sees a bare EOF and
    /// resyncs without a `Down`. The next cycle's connect fails (the socket is
    /// gone): its `Down` carries the `no-session` the watcher never showed,
    /// not the generic connect error. Once a later cycle's session has
    /// answered, that record is older than an answer and is no later
    /// failure's reason. A resync whose cycle publishes a snapshot emits no
    /// `Down` (`next_snapshot` panics on one).
    #[tokio::test]
    async fn a_connect_failure_after_a_silent_resync_reports_the_verdict_it_never_read() {
        for answered_between in [false, true] {
            let fake = FakeRoost::start().await;
            let dir = tempfile::tempdir().expect("tempdir");
            let reach = Arc::new(MovableReach {
                endpoint: std::sync::Mutex::new(RoostEndpoint::Unix(
                    fake.socket_path().to_path_buf(),
                )),
                record: std::sync::Mutex::new(None),
            });
            let (watcher, mut rx) = watch(reach.clone());
            next_snapshot(&mut rx).await;

            *reach.record.lock().expect("the record") = Some(RecordedReach {
                generation: 7,
                error: ReachError::new(
                    ReachKind::NoSession,
                    format!("{LIVE_HOST} has no roost session running"),
                ),
            });
            if answered_between {
                fake.close_all();
                next_snapshot(&mut rx).await;
            }
            *reach.endpoint.lock().expect("the endpoint") =
                RoostEndpoint::Unix(dir.path().join("gone.sock"));
            fake.close_all();

            let (reason, kind) = next_down_full(&mut rx).await;
            if answered_between {
                assert_eq!(
                    kind,
                    ReachKind::Other,
                    "a record older than the session's answer was reported: {reason}"
                );
            } else {
                assert_eq!(
                    kind,
                    ReachKind::NoSession,
                    "the verdict the resync never read was not reported: {reason}"
                );
            }
            watcher.stop();
        }
    }

    /// **A verdict recorded while a healthy cycle was asking is older than the
    /// session's answer**, and no later failure's reason. Another call records
    /// `no-session` at 7 after the watcher's `ensure` (which handed it 0) and
    /// before the session answers the cycle's `tab.list`; the snapshot goes
    /// out. The daemon then comes back on another protocol and the stream
    /// ends: a silent resync on the same transport, whose next cycle's
    /// `session.identify` fails on the protocol. That `Down` must name the
    /// protocol, not the obsolete `no-session`.
    #[tokio::test]
    async fn a_verdict_recorded_before_a_healthy_answer_is_not_a_later_failures_reason() {
        let fake = FakeRoost::start().await;
        let reach = Arc::new(MovableReach {
            endpoint: std::sync::Mutex::new(RoostEndpoint::Unix(fake.socket_path().to_path_buf())),
            record: std::sync::Mutex::new(None),
        });
        fake.before_tab_list({
            let reach = reach.clone();
            move |_| {
                *reach.record.lock().expect("the record") = Some(RecordedReach {
                    generation: 7,
                    error: ReachError::new(
                        ReachKind::NoSession,
                        format!("{LIVE_HOST} has no roost session running"),
                    ),
                });
            }
        });
        let (watcher, mut rx) = watch(reach.clone());
        next_snapshot(&mut rx).await;
        assert!(
            reach.record.lock().expect("the record").is_some(),
            "the verdict was recorded during the healthy cycle"
        );

        let theirs = roost_ipc::messages::SESSION_PROTOCOL_VERSION + 7;
        fake.set_session_protocol(theirs);
        fake.close_all();

        let (reason, kind) = next_down_full(&mut rx).await;
        assert_ne!(
            kind,
            ReachKind::NoSession,
            "a verdict older than the session's answer was reported: {reason}"
        );
        assert!(
            reason.contains(&theirs.to_string()),
            "the protocol mismatch was not the reason: {reason}"
        );
        watcher.stop();
    }

    /// A tunnel with a fixed record, at **roost's own** generation — the number
    /// that is per `SshTunnel` and restarts at the bottom in every new one.
    struct ScriptedTunnel {
        socket: PathBuf,
        recorded: Option<RecordedReach>,
    }

    #[async_trait::async_trait]
    impl Tunnel for ScriptedTunnel {
        fn bridge_socket(&self) -> &Path {
            &self.socket
        }

        fn last_error(&self) -> Option<RecordedReach> {
            self.recorded.clone()
        }

        async fn shutdown(&self) {}
    }

    /// Hands out one scripted tunnel per `open`, in order — a bridge's whole
    /// life without an `ssh` in it.
    struct ScriptedOpener {
        socket: PathBuf,
        tunnels: std::sync::Mutex<std::collections::VecDeque<Option<RecordedReach>>>,
    }

    impl ScriptedOpener {
        fn new(
            socket: PathBuf,
            tunnels: impl IntoIterator<Item = Option<RecordedReach>>,
        ) -> Arc<ScriptedOpener> {
            Arc::new(ScriptedOpener {
                socket,
                tunnels: std::sync::Mutex::new(tunnels.into_iter().collect()),
            })
        }
    }

    #[async_trait::async_trait]
    impl TunnelOpener for ScriptedOpener {
        async fn open(
            &self,
            _host_id: &str,
            _target: &SshTarget,
            _options: SshTunnelOptions,
        ) -> Result<Box<dyn Tunnel>, ReachError> {
            let recorded = self
                .tunnels
                .lock()
                .expect("the scripted opener")
                .pop_front()
                .expect("the test scripted a tunnel for this open");
            Ok(Box::new(ScriptedTunnel {
                socket: self.socket.clone(),
                recorded,
            }))
        }
    }

    /// **A record from a REPLACED tunnel is news, however low its number is.**
    ///
    /// The regression test for the watermark's other end. A watcher's `seen` is
    /// per watcher and outlives any number of transports; roost's generation
    /// counter lives on the `SshTunnel` and starts again at the bottom in each
    /// one. So a bridge that reached generation 10, was invalidated, and came
    /// back as a fresh tunnel reporting `not-installed` at its own generation 1
    /// would have that record dropped as "already shown" — and the client would
    /// be told the generic connection failure, with no install offered, for a
    /// host that plainly has no `roost-session` on it.
    ///
    /// The bridge is the real one; only the transport under it is scripted,
    /// because the fact under test is precisely what a `SshTunnel` replacement
    /// does to the numbering.
    #[tokio::test]
    async fn a_record_from_a_replaced_tunnel_is_not_discarded_as_stale() {
        let dir = tempfile::tempdir().expect("tempdir");
        let opener = ScriptedOpener::new(
            dir.path().join("bridge.sock"),
            [
                Some(RecordedReach {
                    generation: 10,
                    error: ReachError::new(ReachKind::NoSession, "mini9 has no roost session"),
                }),
                // Tunnel B's FIRST failed exec. Roost numbers it from the
                // bottom because it is a different tunnel.
                Some(RecordedReach {
                    generation: 1,
                    error: ReachError::new(
                        ReachKind::NotInstalled,
                        "roost-session: command not found",
                    ),
                }),
            ],
        );
        let bridge = SshBridge::new(
            &entry("mini9"),
            SshBridgeOptions {
                opener: opener.clone(),
                config_paths: Some(SshConfigPaths {
                    user: None,
                    system: None,
                }),
                ..SshBridgeOptions::default()
            },
        )
        .expect("bridge");

        let generic = || ReachError::other("the connection closed");
        // One watermark across both tunnels — the watcher's own, which is the
        // whole point.
        let mut seen: u64 = 0;

        bridge.ensure().await.expect("tunnel A");
        let first = overlay_reach_reason(&bridge, TransportId::HELD, &mut seen, generic()).await;
        assert_eq!(first.kind, ReachKind::NoSession);
        assert_eq!(seen, 10, "the watermark advances to what was shown");

        // What the loop does after ANY failure: invalidate, then rebuild.
        bridge.invalidate().await;
        bridge.ensure().await.expect("tunnel B");

        let second = overlay_reach_reason(&bridge, TransportId::HELD, &mut seen, generic()).await;
        assert_eq!(
            second.kind,
            ReachKind::NotInstalled,
            "the replacement tunnel's own record was discarded as stale: {}",
            second.message
        );
        assert!(
            seen > 10,
            "the watermark must have advanced past the old tunnel's: {seen}"
        );
    }

    /// **The late record, end to end, over a real [`SshTunnel`].**
    ///
    /// The whole shape plan 019 §3.6 describes, with nothing stubbed between the
    /// watcher and the classification: the master warms up with `true` and
    /// succeeds, a first cycle reads a real inventory through the bridge, and
    /// only THEN does the far side start refusing per-connection execs. The
    /// bridge socket goes on accepting perfectly happily — it is a local
    /// `UnixListener` — so the loop's own evidence is an EOF and nothing more,
    /// and the reason it reports has to come off the tunnel.
    #[tokio::test]
    async fn a_late_no_session_reaches_down_kind_through_a_real_tunnel() {
        let fake = FakeRoost::start().await;
        let dir = tempfile::tempdir().expect("tempdir");
        let log = dir.path().join("ssh.log");
        let ssh = write_fake_ssh(dir.path(), fake.socket_path(), &log);

        let bridge = faked_bridge("mini-late", ssh);
        let (watcher, mut rx) = watch(Arc::new(bridge));
        next_snapshot(&mut rx).await;

        // From here the far side has no session. The master stays up.
        std::fs::write(no_session_marker(dir.path()), "").expect("the marker");
        // End the held stream, which is a resync — not a `Down` — and sends the
        // loop straight back through a connect that now fails.
        fake.close_all();

        let (reason, kind) = next_down_full(&mut rx).await;
        assert_eq!(
            kind,
            ReachKind::NoSession,
            "the tunnel's own classification did not reach the row: {reason}"
        );
        assert!(
            reason.contains("mini-late") || reason.contains("no roost session"),
            "{reason}"
        );
        assert!(
            ran(&log).contains(&"no-session".to_string()),
            "the fake ssh never refused a connection: {:?}",
            ran(&log)
        );
        watcher.stop();
    }

    /// **Another process's live bridge to the same name does not refuse a
    /// faked bridge** (item 12). Stands up what a second run of this suite
    /// leaves in `/tmp` — a `roost-ssh-<name>-<another pid>-0` directory whose
    /// `bridge.sock` answers — and establishes a [`faked_bridge`] to that
    /// name. roost refuses a host with such a directory ("another Roost is
    /// connected to …"); the bridge's own name is unique to this process, so
    /// it is never that host.
    #[tokio::test]
    async fn a_faked_bridge_is_not_refused_by_another_processs_bridge_to_its_name() {
        let fake = FakeRoost::start().await;
        let dir = tempfile::tempdir().expect("tempdir");
        let log = dir.path().join("ssh.log");
        let ssh = write_fake_ssh(dir.path(), fake.socket_path(), &log);
        let name = "squatted";
        // Another process's: a pid that is not ours, so roost probes it.
        let other = std::process::id().wrapping_add(1);
        let squat = ScratchDir(PathBuf::from(format!("/tmp/roost-ssh-{name}-{other}-0")));
        let _ = std::fs::remove_dir_all(&squat.0);
        std::fs::create_dir(&squat.0).expect("the other process's scratch directory");
        let listener =
            tokio::net::UnixListener::bind(squat.0.join("bridge.sock")).expect("its bridge socket");
        let answering = tokio::spawn(async move {
            while let Ok((stream, _)) = listener.accept().await {
                drop(stream);
            }
        });

        let bridge = faked_bridge(name, ssh);
        let ensured = bridge.ensure().await;
        answering.abort();
        bridge.shutdown().await;
        ensured.expect("a faked bridge was refused for another process's bridge to its name");
    }

    /// **A one-shot to a host with no session says so** (plan 030, #351),
    /// through a real [`SshTunnel`] whose far side refuses every connection the
    /// way a host with `roost-session` installed and not running does. The
    /// one-shot's own end of the bridge socket only sees it close; roost's
    /// sentence comes off the tunnel, as the watcher's `Down` does above.
    /// Twice: the first call's invalidate replaces the tunnel, so the second
    /// call's record is a new tunnel's, numbered past everything the first
    /// reported.
    #[tokio::test]
    async fn a_one_shot_to_a_host_with_no_session_returns_roosts_sentence() {
        let fake = FakeRoost::start().await;
        let dir = tempfile::tempdir().expect("tempdir");
        let log = dir.path().join("ssh.log");
        let ssh = write_fake_ssh(dir.path(), fake.socket_path(), &log);
        // The warm-up still succeeds: only the per-connection execs refuse.
        std::fs::write(no_session_marker(dir.path()), "").expect("the marker");
        let bridge = faked_bridge("mini-oneshot", ssh);

        let open = tab_open(&bridge, TabOpenParams::default())
            .await
            .expect_err("there is no session to open a tab in");
        let close = tab_close(&bridge, TAB)
            .await
            .expect_err("there is no session to close a tab in");
        for (op, error) in [("tab_open", open), ("tab_close", close)] {
            assert!(
                error.contains("has no roost session running"),
                "{op}: the transport's classification was not used: {error}"
            );
            assert!(!error.contains("closed before the reply"), "{op}: {error}");
        }
        let refused = ran(&log)
            .iter()
            .filter(|line| *line == "no-session")
            .count();
        assert_eq!(refused, 2, "one refused exec per call: {:?}", ran(&log));
    }

    /// **A record the reach already held is not this call's reason** (plan 030
    /// §3.7). The bridge's tunnel recorded `no-session` before the call began —
    /// another call's failure, or the watcher's — and then this call's wire
    /// drops with nothing new recorded: the answer is the drop's own text, not
    /// a stale "start a session" for a host whose session may well be up now.
    #[tokio::test]
    async fn a_one_shot_does_not_reuse_a_record_the_reach_held_before_it_dialed() {
        let dir = tempfile::tempdir().expect("tempdir");
        let socket = dir.path().join("bridge.sock");
        let hangup = hang_up_on(&socket, 1);
        let opener = ScriptedOpener::new(
            socket,
            [Some(RecordedReach {
                generation: 3,
                error: ReachError::from_ssh_failure(
                    &roost_ipc::ssh::SshFailure::NoSession,
                    "ssh://mini9",
                ),
            })],
        );
        let bridge = SshBridge::new(
            &entry("mini9"),
            SshBridgeOptions {
                opener,
                config_paths: Some(SshConfigPaths {
                    user: None,
                    system: None,
                }),
                ..SshBridgeOptions::default()
            },
        )
        .expect("bridge");
        bridge.ensure().await.expect("the tunnel");
        let held = bridge
            .last_error()
            .await
            .expect("a record held before the call");
        assert!(
            held.error.message.contains("has no roost session running"),
            "{held:?}"
        );

        let lost = tab_dump(&bridge, TAB).await.expect_err("the wire dropped");
        hangup.await.expect("the hang-up ran");
        assert!(
            !lost.contains("has no roost session running"),
            "a record from before the call was reused: {lost}"
        );
        assert!(lost.contains("closed before the reply"), "{lost}");
    }

    /// A tunnel whose record the test writes while calls are in flight on it,
    /// as roost does: an exec's verdict lands on its tunnel before that exec's
    /// client sees the close. `drained` is a verdict its shutdown records — an
    /// exec still in flight that roost's drain lets finish — and `gate`, when
    /// set, holds its shutdown until the test lets it go.
    struct LiveTunnel {
        socket: PathBuf,
        recorded: LiveRecord,
        drained: Option<RecordedReach>,
        gate: Option<ShutdownGate>,
    }

    /// Says when a [`LiveTunnel`]'s shutdown has begun, and holds it there
    /// until a permit is added.
    #[derive(Clone)]
    struct ShutdownGate {
        started: Arc<tokio::sync::Notify>,
        release: Arc<tokio::sync::Semaphore>,
    }

    impl ShutdownGate {
        fn new() -> ShutdownGate {
            ShutdownGate {
                started: Arc::new(tokio::sync::Notify::new()),
                release: Arc::new(tokio::sync::Semaphore::new(0)),
            }
        }
    }

    #[async_trait::async_trait]
    impl Tunnel for LiveTunnel {
        fn bridge_socket(&self) -> &Path {
            &self.socket
        }

        fn last_error(&self) -> Option<RecordedReach> {
            self.recorded.lock().expect("the record").clone()
        }

        async fn shutdown(&self) {
            if let Some(gate) = &self.gate {
                gate.started.notify_one();
                let _permit = gate.release.acquire().await.expect("the gate");
            }
            if let Some(drained) = self.drained.clone() {
                *self.recorded.lock().expect("the record") = Some(drained);
            }
        }
    }

    type LiveRecord = Arc<std::sync::Mutex<Option<RecordedReach>>>;

    fn live_record() -> LiveRecord {
        Arc::new(std::sync::Mutex::new(None))
    }

    /// The reserved name every bridge in these cells reaches.
    const LIVE_HOST: &str = "roost.example.test";

    fn no_session_at(generation: u64) -> RecordedReach {
        RecordedReach {
            generation,
            error: ReachError::from_ssh_failure(
                &roost_ipc::ssh::SshFailure::NoSession,
                &format!("ssh://{LIVE_HOST}"),
            ),
        }
    }

    /// One tunnel a [`LiveOpener`] hands out: where it listens, the record
    /// slot the test keeps a handle to, what its drain records, and its gate.
    struct LiveSpec {
        socket: PathBuf,
        record: LiveRecord,
        drained: Option<RecordedReach>,
        gate: Option<ShutdownGate>,
    }

    impl LiveSpec {
        fn new(socket: PathBuf, record: LiveRecord) -> LiveSpec {
            LiveSpec {
                socket,
                record,
                drained: None,
                gate: None,
            }
        }
    }

    /// Hands out one [`LiveTunnel`] per `open`, in order.
    struct LiveOpener {
        tunnels: std::sync::Mutex<std::collections::VecDeque<LiveSpec>>,
    }

    impl LiveOpener {
        /// A bridge to [`LIVE_HOST`] over these tunnels.
        fn bridge(tunnels: impl IntoIterator<Item = LiveSpec>) -> Arc<SshBridge> {
            let opener = Arc::new(LiveOpener {
                tunnels: std::sync::Mutex::new(tunnels.into_iter().collect()),
            });
            Arc::new(
                SshBridge::new(
                    &entry(LIVE_HOST),
                    SshBridgeOptions {
                        opener,
                        config_paths: Some(SshConfigPaths {
                            user: None,
                            system: None,
                        }),
                        ..SshBridgeOptions::default()
                    },
                )
                .expect("bridge"),
            )
        }
    }

    #[async_trait::async_trait]
    impl TunnelOpener for LiveOpener {
        async fn open(
            &self,
            _host_id: &str,
            _target: &SshTarget,
            _options: SshTunnelOptions,
        ) -> Result<Box<dyn Tunnel>, ReachError> {
            let spec = self
                .tunnels
                .lock()
                .expect("the live opener")
                .pop_front()
                .expect("the test scripted a tunnel for this open");
            Ok(Box::new(LiveTunnel {
                socket: spec.socket,
                recorded: spec.record,
                drained: spec.drained,
                gate: spec.gate,
            }))
        }
    }

    /// Accepts each connection on `path`, reads its request line and hands the
    /// connection to the test, which hangs it up when the scenario says: a
    /// bridge connection whose `ssh` exec is still running.
    fn held_connections(path: &Path) -> mpsc::UnboundedReceiver<tokio::net::UnixStream> {
        let listener = tokio::net::UnixListener::bind(path).expect("bind");
        let (tx, rx) = mpsc::unbounded_channel();
        tokio::spawn(async move {
            use tokio::io::AsyncBufReadExt as _;
            loop {
                let Ok((stream, _)) = listener.accept().await else {
                    return;
                };
                let mut reader = tokio::io::BufReader::new(stream);
                let mut request = String::new();
                let _ = reader.read_line(&mut request).await;
                if tx.send(reader.into_inner()).is_err() {
                    return;
                }
            }
        });
        rx
    }

    /// The probe's `session.identify` through `reach`, its refusal as
    /// `<code>: <message>`.
    async fn probe_call(reach: &dyn RoostReach, exec: &SshExec) -> String {
        let runner = BootstrapRunner {
            exec,
            reach,
            target: "roost:roost.example.test/user",
            jail_fs_root: true,
        };
        let error = runner
            .call("session.identify", serde_json::json!({}))
            .await
            .expect_err("the call failed");
        format!("{}: {}", error.code, error.message)
    }

    fn live_exec(dir: &Path) -> Arc<SshExec> {
        Arc::new(SshExec::new(&entry(LIVE_HOST), &exec_options(dir.join("ssh"))).expect("exec"))
    }

    /// **A call reports the record of the tunnel it used, even once another
    /// caller has replaced that tunnel.**
    ///
    /// The desktop's shape: three callers share one bridge — the probe a
    /// person asked for, the board's preview (a second probe) and the
    /// backend's session check (an `ensure`). The far side has no session, so
    /// both probes' execs fail and roost records `no-session` on the tunnel
    /// before either client sees its connection close. The first probe reads
    /// that record and invalidates; the session check's `ensure` replaces the
    /// tunnel; only then does the second caller's connection close. Reading
    /// the bridge's CURRENT tunnel then finds the new one, which has recorded
    /// nothing, and the second caller reports the generic "closed before the
    /// reply" — a probe answering `transport` for a host that answered
    /// `no-session`. Run for the probe's call and for a one-shot.
    #[tokio::test]
    async fn a_call_reads_the_record_of_the_tunnel_it_used_after_a_replacement() {
        type Second =
            fn(Arc<SshBridge>, Arc<SshExec>) -> futures_util::future::BoxFuture<'static, String>;
        let probe: Second =
            |bridge, exec| Box::pin(async move { probe_call(bridge.as_ref(), &exec).await });
        let one_shot: Second = |bridge, _exec| {
            Box::pin(async move {
                tab_dump(bridge.as_ref(), TAB)
                    .await
                    .expect_err("the exec failed")
            })
        };
        for (name, second) in [("probe", probe), ("one-shot", one_shot)] {
            let dir = tempfile::tempdir().expect("tempdir");
            let socket = dir.path().join("t1.sock");
            let mut accepted = held_connections(&socket);
            let first_tunnel = live_record();
            let bridge = LiveOpener::bridge([
                LiveSpec::new(socket, first_tunnel.clone()),
                LiveSpec::new(dir.path().join("t2.sock"), live_record()),
            ]);
            let exec = live_exec(dir.path());

            // Both calls dial the first tunnel and wait on their execs.
            let first = tokio::spawn(probe(bridge.clone(), exec.clone()));
            let first_conn = accepted.recv().await.expect("the first call dialed");
            let second = tokio::spawn(second(bridge.clone(), exec.clone()));
            let second_conn = accepted.recv().await.expect("the second call dialed");

            // Both execs fail: roost records the verdict on the tunnel first.
            *first_tunnel.lock().expect("the record") = Some(no_session_at(2));
            drop(first_conn);
            let first = first.await.expect("the first call");
            assert!(
                first.starts_with(reach_code::NO_SESSION),
                "{name}: the first call read its tunnel's record: {first}"
            );

            // The session check's `ensure` replaces the invalidated tunnel.
            bridge.ensure().await.expect("the replacement");
            drop(second_conn);
            let second = second.await.expect("the second call");
            assert!(
                second.contains("has no roost session running"),
                "{name}: the second call did not report its own tunnel's record: {second}"
            );
            assert!(
                !second.contains("closed before the reply"),
                "{name}: {second}"
            );
        }
    }

    /// **A verdict the old tunnel's drain records is the in-flight call's, and
    /// the successor is numbered past it** — also when the `ensure` that
    /// replaced the tunnel was aborted while it waited for the teardown (review
    /// C5, finding 1). roost's shutdown lets the connections still in flight
    /// finish, and each records its verdict before its client sees the close.
    /// A reader shown that verdict must still find the successor's first
    /// record news ([`RecordedReach::generation`]).
    ///
    /// Not aborted, the replacing `ensure` holds the bridge until the teardown
    /// is done, so the call reads the verdict once it is settled. Aborted, the
    /// call reads it while the teardown is still running (roost's drain ends
    /// before its `exit_master`), and the teardown — the bridge's, not the
    /// aborted caller's — still settles the numbering before the next `ensure`
    /// opens a successor.
    #[tokio::test]
    async fn a_verdict_recorded_by_the_drain_is_read_and_the_successor_numbers_past_it() {
        for aborted in [false, true] {
            let dir = tempfile::tempdir().expect("tempdir");
            let socket = dir.path().join("t1.sock");
            let mut accepted = held_connections(&socket);
            let gate = ShutdownGate::new();
            let first_tunnel = live_record();
            let second_tunnel = live_record();
            let bridge = LiveOpener::bridge([
                LiveSpec {
                    drained: (!aborted).then(|| no_session_at(3)),
                    gate: Some(gate.clone()),
                    ..LiveSpec::new(socket, first_tunnel.clone())
                },
                LiveSpec::new(dir.path().join("t2.sock"), second_tunnel.clone()),
            ]);
            let first_id = bridge
                .ensure_with_id()
                .await
                .expect("the first tunnel")
                .transport;

            let call = tokio::spawn({
                let bridge = bridge.clone();
                async move { tab_dump(bridge.as_ref(), TAB).await }
            });
            let conn = accepted.recv().await.expect("the call dialed");
            // Another caller's failure invalidated the tunnel; the next
            // `ensure` replaces it, and its teardown drains the call's exec.
            bridge.invalidate().await;
            let replacing = tokio::spawn({
                let bridge = bridge.clone();
                async move { bridge.ensure_with_id().await }
            });
            gate.started.notified().await;
            let replacement = if aborted {
                replacing.abort();
                let _ = replacing.await;
                // The drain lets the call's exec finish: it records, then the
                // call sees the close — while the teardown still runs.
                *first_tunnel.lock().expect("the record") = Some(no_session_at(3));
                drop(conn);
                let lost = call.await.expect("the call").expect_err("the exec failed");
                assert!(
                    lost.contains("has no roost session running"),
                    "aborted: the drained verdict was not the call's reason: {lost}"
                );
                // The next `ensure` opens no successor while the old tunnel's
                // teardown runs: the teardown settles the numbering first,
                // and roost's shutdown comes before any open.
                let successor = tokio::spawn({
                    let bridge = bridge.clone();
                    async move { bridge.ensure_with_id().await }
                });
                for _ in 0..16 {
                    tokio::task::yield_now().await;
                }
                assert!(
                    !successor.is_finished(),
                    "a successor was opened while the old tunnel's teardown ran"
                );
                gate.release.add_permits(1);
                successor
                    .await
                    .expect("the successor")
                    .expect("the successor")
                    .transport
            } else {
                gate.release.add_permits(1);
                let replacement = replacing
                    .await
                    .expect("the replacement")
                    .expect("the successor")
                    .transport;
                drop(conn);
                let lost = call.await.expect("the call").expect_err("the exec failed");
                assert!(
                    lost.contains("has no roost session running"),
                    "the drained verdict was not the call's reason: {lost}"
                );
                replacement
            };

            // A watcher shown the drained record, then the successor's first.
            let mut seen: u64 = 0;
            let generic = || ReachError::other("the connection closed");
            let shown = overlay_reach_reason(bridge.as_ref(), first_id, &mut seen, generic()).await;
            assert_eq!(shown.kind, ReachKind::NoSession, "aborted={aborted}");
            *second_tunnel.lock().expect("the record") = Some(RecordedReach {
                generation: 1,
                error: ReachError::new(ReachKind::NotInstalled, "roost-session: command not found"),
            });
            let next =
                overlay_reach_reason(bridge.as_ref(), replacement, &mut seen, generic()).await;
            assert_eq!(
                next.kind,
                ReachKind::NotInstalled,
                "aborted={aborted}: the successor's first record was discarded as stale: {}",
                next.message
            );
        }
    }

    /// `ensure` hands out the tunnel it holds, then another caller replaces
    /// that tunnel before this call connects: what a call sees when the
    /// session check's `ensure` lands between its own `ensure` and its dial.
    struct ReplacedBeforeConnect(Arc<SshBridge>);

    #[async_trait::async_trait]
    impl RoostReach for ReplacedBeforeConnect {
        fn label(&self) -> &str {
            self.0.label()
        }

        async fn ensure(&self) -> Result<RoostEndpoint, ReachError> {
            Ok(self.ensure_with_id().await?.endpoint)
        }

        async fn ensure_with_id(&self) -> Result<Ensured, ReachError> {
            let handed = self.0.ensure_with_id().await?;
            self.0.invalidate().await;
            self.0.ensure().await?;
            Ok(handed)
        }

        async fn invalidate(&self) {
            self.0.invalidate().await;
        }

        async fn last_error(&self) -> Option<RecordedReach> {
            self.0.last_error().await
        }

        async fn last_error_of(&self, id: TransportId) -> Option<RecordedReach> {
            self.0.last_error_of(id).await
        }
    }

    /// **A record the dialed tunnel held before the call began is not the
    /// call's reason** (review C5, finding 2). The tunnel holds `no-session`
    /// from an earlier call; this call's connect fails before any exec runs
    /// (nothing listens: the tunnel is gone). Its answer is the connect's own
    /// failure, `transport` — never the earlier `no-session`, which would turn
    /// a failed probe into "start a session". With and without another caller
    /// replacing the tunnel between this call's `ensure` and its connect, for
    /// the probe's call and a one-shot.
    #[tokio::test]
    async fn a_call_whose_connect_fails_does_not_take_a_record_from_before_it_began() {
        for replaced in [true, false] {
            for probe in [true, false] {
                let dir = tempfile::tempdir().expect("tempdir");
                let first_tunnel = live_record();
                *first_tunnel.lock().expect("the record") = Some(no_session_at(3));
                let bridge = LiveOpener::bridge([
                    // Nothing listens on either socket.
                    LiveSpec::new(dir.path().join("t1.sock"), first_tunnel),
                    LiveSpec::new(dir.path().join("t2.sock"), live_record()),
                    LiveSpec::new(dir.path().join("t3.sock"), live_record()),
                ]);
                // The earlier call's record, already on the tunnel.
                bridge.ensure().await.expect("the first tunnel");
                let reach: Arc<dyn RoostReach> = if replaced {
                    Arc::new(ReplacedBeforeConnect(bridge.clone()))
                } else {
                    bridge.clone()
                };
                let exec = live_exec(dir.path());
                let answer = if probe {
                    probe_call(reach.as_ref(), &exec).await
                } else {
                    tab_dump(reach.as_ref(), TAB)
                        .await
                        .expect_err("nothing listens")
                };
                let case = format!("replaced={replaced} probe={probe}");
                assert!(
                    !answer.contains("has no roost session running"),
                    "{case}: an earlier record was taken for this call's: {answer}"
                );
                if probe {
                    assert!(answer.starts_with("transport"), "{case}: {answer}");
                }
            }
        }
    }

    /// Hands out the tunnel the bridge holds, then — before the call
    /// connects — another caller invalidates it and starts replacing it; the
    /// replacement's teardown is held by `gate`, so it holds the bridge.
    struct ReplacingWhenHanded {
        bridge: Arc<SshBridge>,
        gate: ShutdownGate,
    }

    #[async_trait::async_trait]
    impl RoostReach for ReplacingWhenHanded {
        fn label(&self) -> &str {
            self.bridge.label()
        }

        async fn ensure(&self) -> Result<RoostEndpoint, ReachError> {
            Ok(self.ensure_with_id().await?.endpoint)
        }

        async fn ensure_with_id(&self) -> Result<Ensured, ReachError> {
            let handed = self.bridge.ensure_with_id().await?;
            self.bridge.invalidate().await;
            tokio::spawn({
                let bridge = self.bridge.clone();
                async move { bridge.ensure().await }
            });
            self.gate.started.notified().await;
            Ok(handed)
        }

        async fn invalidate(&self) {
            self.bridge.invalidate().await;
        }

        async fn last_error(&self) -> Option<RecordedReach> {
            self.bridge.last_error().await
        }

        async fn last_error_of(&self, id: TransportId) -> Option<RecordedReach> {
            self.bridge.last_error_of(id).await
        }
    }

    /// **A call handed an endpoint connects at once**, even while another
    /// caller's `ensure` holds the bridge replacing that tunnel: what the
    /// transport had already recorded comes with the endpoint ([`Ensured`]),
    /// never from a second read that would queue behind a teardown and an
    /// open (up to roost's 30 s) before the call could connect.
    #[tokio::test]
    async fn a_call_handed_an_endpoint_connects_without_waiting_for_a_replacement() {
        let dir = tempfile::tempdir().expect("tempdir");
        let socket = dir.path().join("t1.sock");
        let mut accepted = held_connections(&socket);
        let gate = ShutdownGate::new();
        let bridge = LiveOpener::bridge([
            LiveSpec {
                gate: Some(gate.clone()),
                ..LiveSpec::new(socket, live_record())
            },
            LiveSpec::new(dir.path().join("t2.sock"), live_record()),
        ]);
        bridge.ensure().await.expect("the first tunnel");
        let reach = Arc::new(ReplacingWhenHanded {
            bridge: bridge.clone(),
            gate: gate.clone(),
        });
        let call = tokio::spawn({
            let reach = reach.clone();
            async move { tab_dump(reach.as_ref(), TAB).await }
        });
        let connected = tokio::time::timeout(Duration::from_secs(10), accepted.recv()).await;
        gate.release.add_permits(1);
        let conn = connected
            .expect("the call waited for the replacement before it connected")
            .expect("the call dialed");
        drop(conn);
        let _ = call.await.expect("the call");
    }

    /// Hands out the tunnel the bridge holds; then, before the call connects,
    /// another call on that tunnel has its exec fail (roost records
    /// `no-session` at 1) and, when `replace` is set, the session check's
    /// `ensure` replaces the tunnel.
    struct RecordedBeforeConnect {
        bridge: Arc<SshBridge>,
        record: LiveRecord,
        replace: bool,
    }

    #[async_trait::async_trait]
    impl RoostReach for RecordedBeforeConnect {
        fn label(&self) -> &str {
            self.bridge.label()
        }

        async fn ensure(&self) -> Result<RoostEndpoint, ReachError> {
            Ok(self.ensure_with_id().await?.endpoint)
        }

        async fn ensure_with_id(&self) -> Result<Ensured, ReachError> {
            let handed = self.bridge.ensure_with_id().await?;
            *self.record.lock().expect("the record") = Some(no_session_at(1));
            if self.replace {
                self.bridge.invalidate().await;
                self.bridge.ensure().await?;
            }
            Ok(handed)
        }

        async fn invalidate(&self) {
            self.bridge.invalidate().await;
        }

        async fn last_error(&self) -> Option<RecordedReach> {
            self.bridge.last_error().await
        }

        async fn last_error_of(&self, id: TransportId) -> Option<RecordedReach> {
            self.bridge.last_error_of(id).await
        }
    }

    /// **A connect that fails answers its own error, never a verdict another
    /// call recorded since this one's `ensure`.** The connect is a local
    /// socket's and never reached roost, so no exec of this call's ran: the
    /// `no-session` on the tunnel is the other call's. The probe answers
    /// `transport`, a one-shot its connect error, and both still invalidate
    /// the bridge. With and without the tunnel replaced before the connect
    /// (the call then dials a socket that is gone).
    #[tokio::test]
    async fn a_failed_connect_answers_its_own_error_not_a_verdict_recorded_since_its_ensure() {
        for replace in [true, false] {
            for probe in [true, false] {
                let dir = tempfile::tempdir().expect("tempdir");
                let first_tunnel = live_record();
                let bridge = LiveOpener::bridge([
                    // Nothing listens on any of them.
                    LiveSpec::new(dir.path().join("t1.sock"), first_tunnel.clone()),
                    LiveSpec::new(dir.path().join("t2.sock"), live_record()),
                    LiveSpec::new(dir.path().join("t3.sock"), live_record()),
                ]);
                let reach = RecordedBeforeConnect {
                    bridge: bridge.clone(),
                    record: first_tunnel,
                    replace,
                };
                let exec = live_exec(dir.path());
                let answer = if probe {
                    probe_call(&reach, &exec).await
                } else {
                    tab_dump(&reach, TAB).await.expect_err("nothing listens")
                };
                let case = format!("replace={replace} probe={probe}");
                assert!(
                    !answer.contains("has no roost session running"),
                    "{case}: another call's verdict was taken for this call's: {answer}"
                );
                if probe {
                    assert!(answer.starts_with("transport"), "{case}: {answer}");
                }
                assert!(answer.contains("no roost-session at"), "{case}: {answer}");
                // Invalidated: the next `ensure` opens the next tunnel.
                let next = bridge.ensure_with_id().await.expect("the next tunnel");
                assert_eq!(
                    next.transport,
                    TransportId(if replace { 3 } else { 2 }),
                    "{case}: the failed connect did not invalidate the bridge"
                );
            }
        }
    }

    /// **A replaced tunnel's record is read at once**, while the `ensure`
    /// that replaced it still holds the bridge in its teardown (and would
    /// next hold it through the successor's open, up to roost's 30 s).
    #[tokio::test]
    async fn a_replaced_tunnels_record_is_read_without_waiting_for_its_replacement() {
        use futures_util::FutureExt as _;

        let dir = tempfile::tempdir().expect("tempdir");
        let gate = ShutdownGate::new();
        let first_tunnel = live_record();
        let bridge = LiveOpener::bridge([
            LiveSpec {
                gate: Some(gate.clone()),
                ..LiveSpec::new(dir.path().join("t1.sock"), first_tunnel.clone())
            },
            LiveSpec::new(dir.path().join("t2.sock"), live_record()),
        ]);
        let first = bridge
            .ensure_with_id()
            .await
            .expect("the first tunnel")
            .transport;
        *first_tunnel.lock().expect("the record") = Some(no_session_at(2));
        bridge.invalidate().await;
        let replacing = tokio::spawn({
            let bridge = bridge.clone();
            async move { bridge.ensure_with_id().await }
        });
        gate.started.notified().await;

        let read = bridge.last_error_of(first).now_or_never();
        gate.release.add_permits(1);
        replacing
            .await
            .expect("the replacement")
            .expect("the successor");
        let read = read
            .expect("the read waited for the replacement's teardown")
            .expect("the replaced tunnel's record");
        assert_eq!(read.error.kind, ReachKind::NoSession, "{read:?}");
    }

    // ---- the exec runner ----

    /// A stand-in for `ssh` that runs the remote command **locally**, in a
    /// controlled environment.
    ///
    /// The remote command is the last argument, which is what
    /// [`SshExec::argv`] puts there; stdin, stdout and stderr are inherited, so
    /// a `/bin/sh -s` really does read its script off this process's pipe. That
    /// is the point — the thing under test is the runner's stdio wiring, and a
    /// fake that answered from a table would test nothing about it.
    ///
    /// `env` is a jail: `HOME`, a `PATH` of the test's own making, and
    /// `ROOST_BOOTSTRAP_FS_ROOT`. Without it a probe would walk the ladder into
    /// the developer's own `/usr/bin/roost-session`, which on a Linux box with
    /// roost installed is exactly the binary a "cold host" test must not find.
    ///
    /// ## What this fake CANNOT tell you, and how that gap was closed
    ///
    /// It takes the remote command as its last argument and never parses
    /// options, so it is blind to real `ssh`'s own argv rules — in particular to
    /// what OpenSSH does with the `--` [`SshExec::argv`] puts after the
    /// destination. A fake that emulated that would be a second, worse
    /// implementation of the thing under test, so it does not try; the layout
    /// was checked against a **real** OpenSSH 9.6p1 server over the network
    /// instead, and this is the record of it:
    ///
    /// ```text
    /// $ ssh -o BatchMode=yes mini3 -- /bin/echo hello   → hello      (exit 0)
    /// $ echo 'echo FROM_SCRIPT' | ssh mini3 -- /bin/sh -s → FROM_SCRIPT
    /// ```
    ///
    /// `--` after the destination is consumed by ssh as its option terminator
    /// and never reaches the remote shell — which is why it is safe where it is,
    /// and why it protects a remote command that begins with a dash. The
    /// sibling Go provider (`internal/roostprovider`) ships the same shape.
    fn write_exec_ssh(dir: &Path, env: &[(&str, String)]) -> PathBuf {
        let assignments = env
            .iter()
            .map(|(key, value)| {
                format!(
                    "{key}={}",
                    shed_lane::shell_quote::shell_quote_always(value)
                )
            })
            .collect::<Vec<_>>()
            .join(" ");
        let script = format!(
            r#"#!/bin/sh
set -u
remote=
prev=
is_exit=0
for arg in "$@"; do
    if [ "$prev" = "-O" ] && [ "$arg" = exit ]; then is_exit=1; fi
    prev="$arg"
    remote="$arg"
done
# `-O exit` addresses the master and execs nothing remote. There is no master
# here, so it is a no-op — but it must not be mistaken for a remote command,
# which is what the destination word at the end would otherwise look like.
if [ "$is_exit" -eq 1 ]; then exit 0; fi
exec {env_bin} -i {assignments} /bin/sh -c "$remote"
"#,
            env_bin = real_tool("env").display(),
        );
        let ssh = write_staged_script(dir, "exec-ssh", &script);
        // Settled here, once, for every caller: a step's first exec of a
        // just-written fake waits on macOS's assessment of it (see
        // [`settle_exec`]), seen as a step that never starts within its bound.
        settle_exec(&ssh, &["-O", "exit", "settle"]);
        ssh
    }

    /// Where a utility the rig needs actually lives. A `PATH` lookup will not
    /// do: the rigs below hand their children a `PATH` of their own.
    fn real_tool(name: &str) -> PathBuf {
        ["/usr/bin", "/bin"]
            .iter()
            .map(|dir| Path::new(dir).join(name))
            .find(|path| path.exists())
            .unwrap_or_else(|| panic!("the rig needs {name} in /usr/bin or /bin"))
    }

    fn write_exec(path: &Path, body: &str) {
        crate::testing::write_exec(path, body);
    }

    fn exec_options(ssh: PathBuf) -> SshBridgeOptions {
        SshBridgeOptions {
            ssh_bin: Some(ssh),
            // A developer's own `~/.ssh/config` must not reach a fake ssh.
            config_paths: Some(SshConfigPaths {
                user: None,
                system: None,
            }),
            ..SshBridgeOptions::default()
        }
    }

    /// The argv is the wire shape, so it is asserted as one. A test that only
    /// checked "the command ran" would pass with the `ControlPath` quietly
    /// dropped, and every step of a bootstrap would then pay its own handshake.
    #[test]
    fn an_ssh_exec_pins_a_private_control_master_and_a_pinned_host_key() {
        let dir = tempfile::tempdir().expect("tempdir");
        let mut pinned = entry("mini3");
        pinned.user = Some("shed".to_string());
        pinned.ssh_port = 2222;
        pinned.known_hosts = Some("/k/known_hosts".to_string());
        let exec = SshExec::new(&pinned, &exec_options(dir.path().join("ssh"))).expect("exec");

        let argv = exec.argv("/bin/sh -s").unwrap();
        let joined = argv.join(" ");
        assert!(joined.contains("ControlMaster=auto"), "{joined}");
        assert!(joined.contains("ControlPersist=60s"), "{joined}");
        assert!(joined.contains("BatchMode=yes"), "{joined}");
        assert!(joined.contains("ConnectTimeout=5"), "{joined}");
        assert!(argv.contains(&"-T".to_string()), "{joined}");
        // The control socket is this runner's own and lives in a directory that
        // is NOT in roost's `roost-ssh-*` sweep namespace.
        let ctl = argv
            .iter()
            .find(|arg| arg.starts_with("-S") || arg.contains("/c"))
            .cloned()
            .unwrap_or_default();
        assert!(!ctl.contains("roost-ssh-"), "{ctl}");
        // Destination, `--`, then the command. In that order, or a remote
        // command beginning with a dash would be read as a flag.
        assert_eq!(
            &argv[argv.len() - 3..],
            &[
                "shed@mini3".to_string(),
                "--".to_string(),
                "/bin/sh -s".to_string()
            ]
        );
        assert!(joined.contains("-p 2222"), "{joined}");

        // The host-key pin is in the config `-F` names, reached through roost's
        // own generated wrapper.
        let config = std::fs::read_to_string(&exec.config_path).expect("the generated config");
        let included = config
            .lines()
            .find_map(|line| line.trim().strip_prefix("Include "))
            .expect("the generated config includes the pin")
            .trim_matches('"')
            .to_string();
        let pin = std::fs::read_to_string(&included).expect("the pin file");
        assert!(pin.contains("StrictHostKeyChecking yes"), "{pin}");
        assert!(pin.contains("/k/known_hosts"), "{pin}");
    }

    /// The default port is NOT forced, so a `~/.ssh/config` `Port` for that host
    /// still wins — the same rule the RC argv builder follows.
    #[test]
    fn an_ssh_exec_leaves_port_22_to_the_users_own_config() {
        let dir = tempfile::tempdir().expect("tempdir");
        let exec =
            SshExec::new(&entry("mini3"), &exec_options(dir.path().join("ssh"))).expect("exec");
        let argv = exec.argv("true").unwrap();
        assert!(!argv.contains(&"-p".to_string()), "{argv:?}");
    }

    /// **A script on stdin, through a real subprocess.** `/bin/sh -s` is the
    /// remote command every roost bootstrap script runs as, and the script
    /// itself arrives as DATA on stdin — which is the discipline that makes a
    /// path with an apostrophe in it a non-event.
    #[tokio::test]
    async fn an_ssh_exec_feeds_a_script_to_sh_on_stdin() {
        let dir = tempfile::tempdir().expect("tempdir");
        let home = dir.path().join("home");
        std::fs::create_dir_all(&home).expect("mkdir home");
        let ssh = write_exec_ssh(
            dir.path(),
            &[
                ("HOME", home.display().to_string()),
                ("PATH", "/usr/bin:/bin".to_string()),
            ],
        );
        let exec = SshExec::new(&entry("mini3"), &exec_options(ssh)).expect("exec");

        let outcome = exec
            .run(
                "/bin/sh -s",
                // An apostrophe in the payload, because that is what the
                // script-on-stdin convention exists to make boring.
                Stdin::Bytes(b"printf 'it'\\''s %s' \"$HOME\"".to_vec()),
                Duration::from_secs(10),
                4096,
                true,
            )
            .await;
        let Outcome::Exec { exit, stdout, .. } = outcome else {
            panic!("an exec step answers with an exec outcome");
        };
        assert_eq!(exit, Some(0));
        assert_eq!(
            String::from_utf8_lossy(&stdout),
            format!("it's {}", home.display())
        );
    }

    /// **A duplex is a live pipe both ways** (plan 025 C9, the desktop's craze
    /// dial): what is written reaches the far side's stdin as it is written —
    /// not at EOF — and its answers come back while the child is still running,
    /// on the same ControlMaster argv every step uses. Dropping the child kills
    /// it (`kill_on_drop`), which is how a craze connection that is let go
    /// never leaves its bridge behind.
    #[tokio::test]
    async fn an_ssh_duplex_carries_lines_both_ways_while_it_runs() {
        use tokio::io::{AsyncBufReadExt as _, AsyncWriteExt as _};

        let dir = tempfile::tempdir().expect("tempdir");
        let ssh = write_exec_ssh(dir.path(), &[("PATH", "/usr/bin:/bin".to_string())]);
        let exec = SshExec::new(&entry("mini3"), &exec_options(ssh)).expect("exec");

        // `cat` answers each line only once it has READ it, so a reply proves
        // the duplex is live, not a buffered one-shot.
        let duplex = exec.spawn_duplex("cat").await.expect("spawn");
        let mut stdin = duplex.stdin;
        let stdout = duplex.stdout;
        let _stderr = duplex.stderr;
        let exit = duplex.exit;
        let mut lines = tokio::io::BufReader::new(stdout).lines();
        for word in ["hello", "again"] {
            stdin
                .write_all(format!("{word}\n").as_bytes())
                .await
                .expect("write");
            stdin.flush().await.expect("flush");
            let line = tokio::time::timeout(Duration::from_secs(10), lines.next_line())
                .await
                .expect("an answer while the child runs")
                .expect("read")
                .expect("a line");
            assert_eq!(line, word);
        }
        assert!(!exit.done(), "still running");
        let pid = exit.pid().expect("a pid");
        drop(stdin);
        drop(lines);
        drop(exit);
        // Killed with its last handle — `kill(pid, 0)` failing (or the pid
        // being a zombie reaped by tokio's orphan queue) is what "gone" means
        // here; give the reaper a moment.
        let gone = async {
            loop {
                // SAFETY: a signal-0 probe sends nothing.
                if unsafe { libc::kill(pid as i32, 0) } != 0 {
                    return;
                }
                tokio::time::sleep(Duration::from_millis(20)).await;
            }
        };
        tokio::time::timeout(Duration::from_secs(10), gone)
            .await
            .expect("a dropped duplex child is killed and reaped");
    }

    /// A step that fails keeps its status and the **tail** of its stderr, and a
    /// step that asked for no stdout gets none however much the far side echoed.
    #[tokio::test]
    async fn an_ssh_exec_keeps_the_status_the_stderr_tail_and_honours_no_capture() {
        let dir = tempfile::tempdir().expect("tempdir");
        let ssh = write_exec_ssh(dir.path(), &[("PATH", "/usr/bin:/bin".to_string())]);
        let exec = SshExec::new(&entry("mini3"), &exec_options(ssh)).expect("exec");

        // A banner far bigger than the tail cap, and the diagnosis last: an
        // `ssh` that fails prints the far side's motd first and its own error at
        // the end, so a cap taken off the FRONT keeps the part nobody needs and
        // drops the only line worth quoting.
        let Outcome::Exec {
            exit, stderr_tail, ..
        } = exec
            .run(
                "/bin/sh -s",
                Stdin::Bytes(
                    b"i=0; while [ $i -lt 400 ]; do printf 'banner-%s-aaaaaaaaaaaaaaaaaaaa\\n' \"$i\" >&2; i=$((i+1)); done; printf 'diagnosis\\n' >&2; exit 3"
                        .to_vec(),
                ),
                Duration::from_secs(10),
                4096,
                true,
            )
            .await
        else {
            panic!("an exec outcome");
        };
        assert_eq!(exit, Some(3));
        assert!(
            stderr_tail.len() <= STDERR_TAIL_CAP,
            "{}",
            stderr_tail.len()
        );
        assert!(
            stderr_tail.trim_end().ends_with("diagnosis"),
            "{stderr_tail}"
        );
        assert!(
            !stderr_tail.contains("banner-0-"),
            "the cap kept the head of the banner instead of the tail"
        );

        let Outcome::Exec { exit, stdout, .. } = exec
            .run(
                "/bin/sh -s",
                Stdin::Bytes(b"printf 'lots and lots of echoed bytes'".to_vec()),
                Duration::from_secs(10),
                4096,
                false,
            )
            .await
        else {
            panic!("an exec outcome");
        };
        assert_eq!(exit, Some(0));
        assert!(
            stdout.is_empty(),
            "a stream step must not accumulate the far side's echo: {stdout:?}"
        );
    }

    /// **The cap is a bound on what is READ, not a trim on what was kept.**
    ///
    /// The distinction is the whole finding: `read_to_end` followed by a
    /// truncation reports the same 4 KiB and holds however many megabytes the
    /// far side felt like sending, at pipe throughput, for the whole step
    /// budget. A remote step really can stream stderr without end — `tee`
    /// complaining once per block about a full disk is the ordinary way it
    /// happens on the install path, and an `sh -x` on a chatty script is the
    /// other.
    ///
    /// The buffer's own `capacity` is the honest witness: it is what the
    /// process is holding, and under the defect it would be the size of the
    /// flood rather than of the cap. Asserted here rather than through
    /// [`SshExec::run`] because the outcome's `String` cannot say what the read
    /// behind it did — the very reason the defect survived a passing tail test.
    #[tokio::test]
    async fn a_stderr_flood_is_bounded_while_it_streams_not_trimmed_afterwards() {
        use tokio::io::AsyncReadExt as _;

        // Four megabytes of banner, then the sentence that matters. Generated,
        // not allocated: a `Vec` of the flood would put the very allocation
        // this is about in the test itself.
        const FLOOD: u64 = 4 * 1024 * 1024;
        let mut stream = tokio::io::repeat(b'x')
            .take(FLOOD)
            .chain(&b"diagnosis\n"[..]);

        let held = rolling_tail(&mut stream, STDERR_TAIL_CAP).await;

        assert_eq!(held.len(), STDERR_TAIL_CAP, "the tail is the cap, filled");
        assert!(
            held.ends_with(b"diagnosis\n"),
            "the LAST bytes are what survived, not the first"
        );
        assert!(
            held.capacity() <= 64 * 1024,
            "the read grew with the flood instead of staying bounded: {} bytes held for a \
             {STDERR_TAIL_CAP}-byte cap",
            held.capacity()
        );
    }

    /// The same bound, wired: a far side that floods stderr still ends with its
    /// status, its diagnosis and a tail no bigger than the cap.
    ///
    /// The leg [`a_stderr_flood_is_bounded_while_it_streams_not_trimmed_afterwards`]
    /// cannot cover — that a real child's stderr goes through this path at all,
    /// and that bounding it cost the step neither its exit status nor its
    /// diagnosis. **Its honest limit**, stated because the reviewer's point was
    /// exactly this: an outcome carries a `String`, so this can only see what
    /// was *kept*. Nothing asserted here would notice the read behind it going
    /// unbounded again — that claim lives one level down, where the buffer
    /// itself is visible.
    #[tokio::test]
    async fn an_ssh_exec_keeps_its_verdict_through_a_stderr_flood() {
        let dir = tempfile::tempdir().expect("tempdir");
        let ssh = write_exec_ssh(dir.path(), &[("PATH", "/usr/bin:/bin".to_string())]);
        let exec = SshExec::new(&entry("mini3"), &exec_options(ssh)).expect("exec");

        let Outcome::Exec {
            exit, stderr_tail, ..
        } = exec
            .run(
                "/bin/sh -s",
                Stdin::Bytes(
                    b"head -c 4000000 /dev/zero | tr '\\0' 'x' >&2; printf 'diagnosis\\n' >&2; exit 3"
                        .to_vec(),
                ),
                Duration::from_secs(30),
                4096,
                true,
            )
            .await
        else {
            panic!("an exec outcome");
        };
        assert_eq!(exit, Some(3), "the flood cost the step its status");
        assert!(
            stderr_tail.len() <= STDERR_TAIL_CAP,
            "{}",
            stderr_tail.len()
        );
        assert!(
            stderr_tail.trim_end().ends_with("diagnosis"),
            "{stderr_tail}"
        );
    }

    /// A budget that expires is **`exit: None`**, which the machines read as a
    /// failure. The one exception to that rule (a clean EOF with a fully-parsed
    /// stdout reported as `Some(0)`) is mobile's, for a transport that has no
    /// exit status to give; a subprocess always has one, so this runner never
    /// applies it and a timeout can never launder into a success.
    ///
    /// ## The remote sleep is SHORT, and that is load-bearing for the suite
    ///
    /// A cancelled `tokio::process::Child` is SIGKILLed by its `Drop`, but the
    /// zombie is reaped by tokio's **`GlobalOrphanQueue`**, which is a
    /// process-wide static that **every** runtime's process driver drains on
    /// every park (`tokio::runtime::process::Driver::park`). A `#[tokio::test]`
    /// runtime ends the moment its test does, so a child that outlives it sits
    /// in that global queue — and every other test's runtime in this binary then
    /// contends on the queue's lock and registers a SIGCHLD listener of its own,
    /// once per park, for as long as the child lives.
    ///
    /// With a 30-second sleep here, two `machine::tests` that wait for their own
    /// `std::process` children to appear timed out on their 60 s bound in **two
    /// runs out of six**; with this one they passed six out of six, and so did
    /// the same six runs with this test skipped altogether. So: a test in this
    /// binary may leave a child behind for a moment, never for half a minute.
    #[tokio::test]
    async fn an_ssh_exec_that_outruns_its_budget_has_no_exit_status() {
        let dir = tempfile::tempdir().expect("tempdir");
        let ssh = write_exec_ssh(dir.path(), &[("PATH", "/usr/bin:/bin".to_string())]);
        let exec = SshExec::new(&entry("mini3"), &exec_options(ssh)).expect("exec");

        let Outcome::Exec {
            exit, stderr_tail, ..
        } = exec
            .run(
                "/bin/sh -s",
                Stdin::Bytes(b"sleep 2".to_vec()),
                Duration::from_millis(200),
                4096,
                true,
            )
            .await
        else {
            panic!("an exec outcome");
        };
        assert_eq!(exit, None);
        assert!(stderr_tail.contains("did not finish"), "{stderr_tail}");
    }

    /// The scratch directory, control socket and generated config go when the
    /// runner does.
    #[tokio::test]
    async fn an_ssh_execs_scratch_directory_is_removed_with_it() {
        let dir = tempfile::tempdir().expect("tempdir");
        let ssh = write_exec_ssh(dir.path(), &[("PATH", "/usr/bin:/bin".to_string())]);
        let exec = SshExec::new(&entry("mini3"), &exec_options(ssh)).expect("exec");
        let scratch = exec.dir.0.clone();
        assert!(scratch.exists());
        drop(exec);
        assert!(
            !scratch.exists(),
            "the scratch directory outlived the runner"
        );
    }

    // ---- the bootstrap runner ----

    /// A shed's roost host is the shed's own ssh identity, restated.
    #[test]
    fn a_shed_reach_entry_is_the_sheds_own_ssh_identity() {
        let server = shed_core::config::ShedServerEntry {
            name: "popos".to_string(),
            host: "10.0.0.4".to_string(),
            ssh_port: 2222,
            auth_mode: "mtls".to_string(),
            ..Default::default()
        };
        let reach = shed_reach_entry(&server, "p019-a").unwrap();
        assert_eq!(reach.identity_file, None, "no identity file, none carried");
        assert_eq!(reach.name, "roost:popos/p019-a");
        assert_eq!(reach.host, "10.0.0.4");
        assert_eq!(reach.user.as_deref(), Some("p019-a"));
        assert_eq!(reach.ssh_port, 2222);
        assert!(
            reach
                .known_hosts
                .as_deref()
                .is_some_and(|k| k.ends_with("/.shed/known_hosts")),
            "{:?}",
            reach.known_hosts
        );
        // The grammar's token is already qualified, so nothing prefixes it
        // again — a failure about this host reads `roost:popos/p019-a`, never
        // `machine:roost:popos/p019-a`.
        assert_eq!(target_token(&reach.name), "roost:popos/p019-a");
        assert_eq!(target_token("mini3"), "machine:mini3");

        // A server whose `host` was never filled in falls back to its NAME and
        // not to the entry name, which is the grammar token and not a host.
        let bare = shed_core::config::ShedServerEntry {
            name: "popos".to_string(),
            ssh_port: 22,
            auth_mode: "open".to_string(),
            ..Default::default()
        };
        assert_eq!(shed_reach_entry(&bare, "p019-a").unwrap().host, "popos");
    }

    /// Plan 047 U2: a server entry in no mode this client uses is no reach entry, so
    /// no ssh; the refusal is the entry's, the same text as its HTTP client's. The mode
    /// is judged before the identity file (review neon PR3 6); only an entry the reader
    /// could not read is refused for that first.
    #[test]
    fn a_shed_reach_entry_is_refused_for_an_unusable_mode() {
        let dir = tempfile::tempdir().unwrap();
        let gone = dir.path().join("gone").to_str().unwrap().to_string();
        for mode in ["", "token", "secure", "quantum"] {
            for identity_file in [String::new(), gone.clone()] {
                let server = shed_core::config::ShedServerEntry {
                    name: "box".to_string(),
                    host: "box.example.test".to_string(),
                    ssh_port: 2222,
                    auth_mode: mode.to_string(),
                    identity_file,
                    ..Default::default()
                };
                assert_eq!(
                    shed_reach_entry(&server, "p019-a").unwrap_err(),
                    shed_core::config::entry_mode_refusal("box", mode),
                    "{mode:?}"
                );
            }
            let unread = shed_core::config::ShedServerEntry {
                name: "box".to_string(),
                auth_mode: mode.to_string(),
                identity_file: shed_core::identityfile::IDENTITY_FILE_ENTRY_UNREADABLE.into(),
                ..Default::default()
            };
            let err = shed_reach_entry(&unread, "p019-a").unwrap_err();
            assert!(err.starts_with("entry \"box\" cannot be used: "), "{err}");
        }
    }

    /// A key file in a temp dir, as an identity file (its contents are never
    /// read: only that it is a regular file).
    fn identity_file_in(dir: &Path) -> String {
        let path = dir.join("id work");
        std::fs::write(&path, "a key file\n").unwrap();
        path.to_str().unwrap().to_string()
    }

    /// A server entry's `identity_file` (plan 037 A8): checked when the reach
    /// entry is built — one that cannot be used is no entry at all, so no ssh,
    /// and the refusal names the server entry — and carried when it can.
    #[test]
    fn a_shed_reach_entry_carries_the_entrys_identity_file() {
        let dir = tempfile::tempdir().unwrap();
        let key = identity_file_in(dir.path());
        let server = shed_core::config::ShedServerEntry {
            name: "popos".to_string(),
            host: "10.0.0.4".to_string(),
            ssh_port: 2222,
            identity_file: key.clone(),
            auth_mode: "mtls".to_string(),
            ..Default::default()
        };
        let reach = shed_reach_entry(&server, "p019-a").unwrap();
        assert_eq!(reach.identity_file.as_deref(), Some(key.as_str()));
        // Its argv carries the key exactly where the Go CLI puts it.
        let argv = crate::ssh_endpoint::ssh_argv(&reach, &["true".into()]).unwrap();
        assert!(argv
            .windows(8)
            .any(|w| w == shed_core::identityfile::identity_args(&key).as_slice()));

        for bad in [
            "relative/key".to_string(),
            "/a#b".to_string(),
            dir.path().join("gone").to_str().unwrap().to_string(),
            shed_core::identityfile::IDENTITY_FILE_UNREADABLE.to_string(),
            shed_core::identityfile::IDENTITY_FILE_ENTRY_UNREADABLE.to_string(),
        ] {
            let server = shed_core::config::ShedServerEntry {
                identity_file: bad.clone(),
                ..server.clone()
            };
            let err = shed_reach_entry(&server, "p019-a").unwrap_err();
            let want = if bad == shed_core::identityfile::IDENTITY_FILE_ENTRY_UNREADABLE {
                "entry \"popos\" cannot be used: "
            } else {
                "entry \"popos\": identity_file"
            };
            assert!(err.starts_with(want), "{bad:?}: {err}");
        }
    }

    /// The pinned stanza with the entry's key: the four lines the Go CLI writes
    /// for an identity file, under the same Host and before the `Include`; with
    /// none, byte for byte what it was; with a key and no `known_hosts`, a
    /// stanza all the same.
    #[test]
    fn the_pinned_config_carries_the_entrys_identity_file() {
        let dir = tempfile::tempdir().unwrap();
        let user = dir.path().join("user_config");
        std::fs::write(&user, "Host *\n").unwrap();
        let with = pinned_ssh_config(
            "shed.example.test",
            Some("/home/pat/.shed/known_hosts"),
            Some("/home/pat/.ssh/id work"),
            Some(&user),
        );
        assert_eq!(
            with,
            format!(
                "Host shed.example.test\n  UserKnownHostsFile \"/home/pat/.shed/known_hosts\"\n  \
                 StrictHostKeyChecking yes\n  IdentityFile \"/home/pat/.ssh/id work\"\n  \
                 IdentitiesOnly yes\n  ControlMaster no\n  ControlPath none\nInclude \"{}\"\n",
                user.display()
            )
        );
        let without = pinned_ssh_config(
            "shed.example.test",
            Some("/home/pat/.shed/known_hosts"),
            None,
            None,
        );
        assert_eq!(
            without,
            "Host shed.example.test\n  UserKnownHostsFile \"/home/pat/.shed/known_hosts\"\n  \
             StrictHostKeyChecking yes\n"
        );
        assert_eq!(
            pinned_ssh_config("h", None, Some("/k"), None),
            "Host h\n  IdentityFile \"/k\"\n  IdentitiesOnly yes\n  ControlMaster no\n  \
             ControlPath none\n"
        );
        // An entry with a key and no `known_hosts` still gets the stanza.
        let entry = SshEndpoint {
            identity_file: Some("/k".to_string()),
            ..entry("mini3")
        };
        let pinned = pinned_config(
            &entry,
            "mini3",
            SshConfigPaths {
                user: None,
                system: None,
            },
        )
        .unwrap();
        assert!(pinned.path.is_some());
    }

    /// An exec runner for an entry with an identity file: its config pins the
    /// key, and every exec checks the file before it spawns — a key removed
    /// after the runner was built is refused, by name, and nothing is spawned.
    /// The refusal is kept typed inside the `io::Error` (a missing ssh binary is
    /// not mistaken for it), and its text is the refusal's own: the entry's name
    /// escaped, with no raw label (a newline, a terminal sequence) in front.
    #[tokio::test]
    async fn an_exec_whose_key_is_gone_spawns_nothing() {
        const NAME: &str = "roost:pop\nos\u{1b}[31m/p019-a";
        let dir = tempfile::tempdir().unwrap();
        let key = identity_file_in(dir.path());
        let entry = SshEndpoint {
            name: NAME.to_string(),
            host: "10.0.0.4".to_string(),
            user: Some("p019-a".to_string()),
            ssh_port: 2222,
            known_hosts: Some("/home/pat/.shed/known_hosts".to_string()),
            identity_file: Some(key.clone()),
        };
        // No ssh exists at this path: nothing in this test may spawn one.
        let exec = SshExec::new(&entry, &exec_options(dir.path().join("no-ssh"))).expect("exec");
        let config = std::fs::read_to_string(&exec.config_path).unwrap();
        let pinned = config
            .lines()
            .find_map(|l| l.trim().strip_prefix("Include \""))
            .and_then(|p| p.strip_suffix('"'))
            .map(|p| std::fs::read_to_string(p).unwrap())
            .expect("the pinned stanza is included");
        assert!(
            pinned.contains(&format!("  IdentityFile \"{key}\"\n")),
            "{pinned}"
        );
        assert!(exec.argv("true").is_ok());
        // With the key there, the spawn fails for the missing ssh: no refusal.
        let no_ssh = exec.spawn_duplex("true").await.unwrap_err();
        assert_eq!(
            shed_core::identityfile::refusal_in(&no_ssh),
            None,
            "{no_ssh}"
        );

        std::fs::remove_file(&key).unwrap();
        let want = format!(
            "entry \"roost:pop\\nos\\u{{1b}}[31m/p019-a\": identity_file {key:?} cannot be used: \
             the file does not exist"
        );
        assert_eq!(exec.argv("true").unwrap_err().to_string(), want);
        let refused = exec.spawn_duplex("true").await.unwrap_err();
        assert_eq!(
            refused.to_string(),
            want,
            "refused for the key, not for the missing ssh, with nothing in front"
        );
        let refusal = shed_core::identityfile::refusal_in(&refused).expect("the typed cause");
        assert_eq!(
            (refusal.entry.as_str(), refusal.path.as_str()),
            (NAME, key.as_str())
        );
    }

    /// A bridge for an entry with an identity file checks it on every `ensure`
    /// before an endpoint is handed out: once the key is removed, neither the
    /// held tunnel nor a new one is handed out, and nothing is opened. The
    /// refusal is typed ([`ReachError::identity_refusal`], and its source), and
    /// its text is the refusal's own, the entry's name escaped.
    #[tokio::test]
    async fn a_bridge_whose_key_is_gone_hands_out_nothing() {
        const NAME: &str = "mini\n9\u{1b}[31m";
        let dir = tempfile::tempdir().expect("tempdir");
        let key = identity_file_in(dir.path());
        let opener = ScriptedOpener::new(dir.path().join("bridge.sock"), [None]);
        let entry = SshEndpoint {
            name: NAME.to_string(),
            identity_file: Some(key.clone()),
            known_hosts: Some("/home/pat/.shed/known_hosts".into()),
            ..entry("mini9")
        };
        let bridge = SshBridge::new(
            &entry,
            SshBridgeOptions {
                opener: opener.clone(),
                config_paths: Some(SshConfigPaths {
                    user: None,
                    system: None,
                }),
                ..SshBridgeOptions::default()
            },
        )
        .expect("bridge");
        let pinned = std::fs::read_to_string(bridge.ssh_config_path().unwrap()).unwrap();
        assert!(
            pinned.contains(&format!("  IdentityFile \"{key}\"\n")),
            "{pinned}"
        );
        bridge.ensure().await.expect("the first tunnel");
        bridge.ensure().await.expect("the held tunnel");

        std::fs::remove_file(&key).unwrap();
        let err = bridge.ensure().await.unwrap_err();
        assert_eq!(
            err.message,
            format!(
                "entry \"mini\\n9\\u{{1b}}[31m\": identity_file {key:?} cannot be used: the \
                 file does not exist"
            )
        );
        assert_eq!(err.kind, ReachKind::Other);
        let refusal = err.identity_refusal().expect("the typed cause");
        assert_eq!(
            (refusal.entry.as_str(), refusal.path.as_str()),
            (NAME, key.as_str())
        );
        assert_eq!(shed_core::identityfile::refusal_in(&err), Some(refusal));
        bridge.invalidate().await;
        assert!(bridge.ensure().await.is_err(), "no new tunnel either");
        // The scripted opener holds no second tunnel: had one been opened, it
        // would have panicked.
    }

    /// The `roost-session` stand-in the bootstrap rig installs and starts: one
    /// `sh` script that answers `identify` and `start` the way the binary does.
    ///
    /// `start` writes the marker [`MarkerReach`] reads, because what makes a
    /// host reachable is the far side starting a session — not a flag this side
    /// sets.
    fn fake_session(protocol: u32) -> String {
        format!(
            r#"#!/bin/sh
case "$1" in
  identify)
    printf '%s\n' '{{"app_version":"0.0.19","session_protocol":{protocol},"libghostty_build":"ghostty-f2d5758f6305867d+snapshot.v1"}}'
    ;;
  start)
    : > "${{HOME}}/.session-running"
    printf 'ready pid=4242\n'
    ;;
  *) exit 2 ;;
esac
"#
        )
    }

    /// The reach a bootstrap rig hands its `Step::Call` steps: exactly the
    /// three-way answer a real transport gives, read off the far side's own
    /// filesystem.
    ///
    /// Not a stub of the machine's input — a stand-in for the TRANSPORT, which
    /// is the layer that actually classifies. A session is reachable once the
    /// far side has started one; a binary with no session is `no-session`; no
    /// binary at all is `not-installed`. Those are the same three states
    /// `ReachError` carries out of a real `SshTunnel`.
    struct MarkerReach {
        home: PathBuf,
        socket: PathBuf,
    }

    #[async_trait::async_trait]
    impl RoostReach for MarkerReach {
        fn label(&self) -> &str {
            "marker"
        }

        async fn ensure(&self) -> Result<RoostEndpoint, ReachError> {
            if self.home.join(".session-running").exists() {
                return Ok(RoostEndpoint::Unix(self.socket.clone()));
            }
            if self.home.join(".local/bin/roost-session").is_file() {
                Err(ReachError::new(
                    ReachKind::NoSession,
                    "client-bridge: no session",
                ))
            } else {
                Err(ReachError::new(
                    ReachKind::NotInstalled,
                    "roost-session: command not found",
                ))
            }
        }

        async fn invalidate(&self) {}
    }

    /// The hermetic bootstrap rig: a jailed `$HOME`, a `PATH` of the test's own
    /// making, a fake `ssh` that runs the scripts locally under both, and a real
    /// [`FakeRoost`] behind a [`MarkerReach`].
    struct BootRig {
        _dir: tempfile::TempDir,
        home: PathBuf,
        fake: FakeRoost,
        exec: SshExec,
        reach: Arc<MarkerReach>,
    }

    const BOOT_TARGET: &str = "roost:popos/p019-a";

    impl BootRig {
        async fn new() -> BootRig {
            let dir = tempfile::tempdir().expect("tempdir");
            let home = dir.path().join("home");
            let jail = dir.path().join("jail");
            let utils = dir.path().join("utils");
            for path in [&home, &jail, &utils] {
                std::fs::create_dir_all(path).expect("mkdir");
            }
            // The utilities roost's scripts need, and NOTHING else. In
            // particular `$HOME/.local/bin` is deliberately absent, which is what
            // makes the post-install PATH warning fire the way it does on a real
            // shed.
            for tool in ["sh", "mkdir", "rm", "mv", "chmod", "tee", "cat"] {
                std::os::unix::fs::symlink(real_tool(tool), utils.join(tool))
                    .expect("linking a utility");
            }
            // **`uname` is a shim, not the real one, and that is not a
            // convenience.** roost's discovery script asks the far side what it
            // is with `uname -s` / `uname -m`, and `check_os` refuses anything
            // but Linux — correctly, since `roost-session` is built for Linux
            // only. Symlinking the host's `uname` therefore made every runner
            // test that reaches discovery pass on a Linux dev box and fail on
            // macOS with "reports itself as Darwin", which is exactly what CI
            // caught. The far side these tests model is a SHED, so it answers
            // Linux wherever the test happens to run, and a fixed `x86_64` so
            // the arch assertions are deterministic rather than inherited from
            // the runner. C4's rig shims the same tool for the opposite
            // purpose — its unsupported-OS row lies the other way.
            write_staged_script(
                &utils,
                "uname",
                concat!(
                    "#!/bin/sh\n",
                    "case \"$1\" in\n",
                    "  -s) echo Linux ;;\n",
                    "  -m) echo x86_64 ;;\n",
                    "  *) echo Linux ;;\n",
                    "esac\n",
                ),
            );
            let fake = FakeRoost::start().await;
            let ssh = write_exec_ssh(
                dir.path(),
                &[
                    ("HOME", home.display().to_string()),
                    ("PATH", utils.display().to_string()),
                    ("ROOST_BOOTSTRAP_FS_ROOT", jail.display().to_string()),
                ],
            );
            let entry = SshEndpoint {
                name: BOOT_TARGET.to_string(),
                host: "10.0.0.4".to_string(),
                user: Some("p019-a".to_string()),
                ssh_port: 2222,
                known_hosts: None,
                identity_file: None,
            };
            let exec = SshExec::new(&entry, &exec_options(ssh)).expect("exec");
            let reach = Arc::new(MarkerReach {
                home: home.clone(),
                socket: fake.socket_path().to_path_buf(),
            });
            BootRig {
                _dir: dir,
                home,
                fake,
                exec,
                reach,
            }
        }

        fn runner(&self) -> BootstrapRunner<'_> {
            BootstrapRunner {
                exec: &self.exec,
                reach: self.reach.as_ref(),
                target: BOOT_TARGET,
                // The jail. Without it the ladder walks into the developer's own
                // `/usr/bin/roost-session`, which on this host exists.
                jail_fs_root: true,
            }
        }

        fn seed_session(&self, protocol: u32) {
            write_exec(
                &self.home.join(".local/bin/roost-session"),
                &fake_session(protocol),
            );
        }
    }

    /// **A cold host, probed through the real runner.** Every `Step::Exec` is a
    /// real subprocess running roost's own discovery and identity scripts; the
    /// `Step::Call` is a real reach answering the way a transport answers.
    #[tokio::test]
    async fn the_runner_probes_a_cold_host_as_missing_and_not_installed() {
        let rig = BootRig::new().await;
        let probe = rig.runner().probe().await.expect("the probe");
        assert_eq!(probe.outcome, crate::bootstrap::ProbeOutcome::Missing);
        assert_eq!(probe.session, crate::bootstrap::SessionState::NotInstalled);
        assert_eq!(probe.home, rig.home.display().to_string());
        assert_eq!(
            crate::bootstrap::Plan::for_probe(BOOT_TARGET, &probe),
            crate::bootstrap::Plan::Install {
                dest: Some(
                    rig.home
                        .join(".local/bin/roost-session")
                        .display()
                        .to_string()
                ),
            }
        );
    }

    /// A compatible binary that nothing is serving is a **Start**, and the probe
    /// says so because the transport said `no-session` rather than `not-found`.
    #[tokio::test]
    async fn the_runner_probes_an_installed_but_stopped_session_as_a_start() {
        let rig = BootRig::new().await;
        rig.seed_session(roost_ipc::messages::SESSION_PROTOCOL_VERSION);
        let probe = rig.runner().probe().await.expect("the probe");
        assert!(
            matches!(
                probe.outcome,
                crate::bootstrap::ProbeOutcome::Compatible { .. }
            ),
            "{:?}",
            probe.outcome
        );
        assert_eq!(probe.session, crate::bootstrap::SessionState::NoSession);
        assert_eq!(
            crate::bootstrap::Plan::for_probe(BOOT_TARGET, &probe),
            crate::bootstrap::Plan::Start {
                path: rig
                    .home
                    .join(".local/bin/roost-session")
                    .display()
                    .to_string(),
            }
        );
    }

    /// **The start and the hooks, through the real runner.**
    ///
    /// The payoff path in miniature: a shed with a compatible `roost-session`
    /// that is not running gets one started over the exec runner, and the hooks
    /// call goes out over the client's own connection with the arguments plan
    /// 019 pins. One op and nothing kept — the watcher's re-send needs no state
    /// from this step, only the fact that shed is the one that started it.
    #[tokio::test]
    async fn the_runner_starts_a_session_and_wires_hooks() {
        let rig = BootRig::new().await;
        rig.seed_session(roost_ipc::messages::SESSION_PROTOCOL_VERSION);
        let probe = rig.runner().probe().await.expect("the probe");

        let installed = rig
            .runner()
            .install(
                InstallRequest {
                    target: BOOT_TARGET.to_string(),
                    jail_fs_root: true,
                    fingerprint: probe.fingerprint.clone(),
                    client_label: "shed-desktop".to_string(),
                },
                None,
            )
            .await
            .expect("the install");

        assert!(
            matches!(installed.plan, crate::bootstrap::Plan::Start { .. }),
            "{:?}",
            installed.plan
        );
        assert_eq!(installed.verdict.as_deref(), Some("ready pid=4242"));
        assert!(installed.dest.is_none(), "a start writes no binary");
        // **No PATH warning on a start-only flow**, and that is roost's rule
        // rather than an omission: the warning's whole subject is the file that
        // was just written ("that shell's own roost-session won't be this one"),
        // and a start wrote nothing to contrast with. The round trip is skipped
        // with it.
        assert_eq!(installed.path_warning, None, "{installed:?}");

        let hooks = installed.hooks.expect("a start shed performed wires hooks");
        assert!(hooks.applied(), "{hooks:?}");
        // The op really reached the session, with the arguments plan 019 pins.
        let calls = rig.fake.agent_hooks_calls();
        assert_eq!(calls.len(), 1, "{calls:?}");
        assert_eq!(calls[0]["agents"], serde_json::json!(ROOST_WIRED_AGENTS));
        assert_eq!(calls[0]["client"], "shed-desktop");
    }

    /// A reach whose `ensure` always hands back an endpoint nothing is
    /// listening on — every dial fails — and whose `last_error` reports one
    /// fixed [`RecordedReach`] until `invalidate` is called, after which it
    /// reports `None`: exactly what a freshly rebuilt `SshTunnel` looks like
    /// (something classified on the OLD transport, nothing yet on the new one).
    ///
    /// The regression double for the dial-failure arms of `call`/`hooks`: those
    /// arms used to return without calling `invalidate`, so the SAME un-rebuilt
    /// transport stayed in place and kept handing back the SAME stale record —
    /// which the per-call watermark reset then turned into "a fresh reason"
    /// every single call, forever. `ensure` failing to dial at all is the
    /// simplest way to force that arm without a real `ssh`.
    struct UnrebuiltDialReach {
        /// Points nowhere a listener will ever bind.
        endpoint: RoostEndpoint,
        /// `Some` until the first `invalidate`, `None` from then on.
        live: std::sync::Mutex<Option<RecordedReach>>,
        invalidations: AtomicUsize,
    }

    impl UnrebuiltDialReach {
        fn new(endpoint: RoostEndpoint, record: RecordedReach) -> Arc<UnrebuiltDialReach> {
            Arc::new(UnrebuiltDialReach {
                endpoint,
                live: std::sync::Mutex::new(Some(record)),
                invalidations: AtomicUsize::new(0),
            })
        }
    }

    #[async_trait::async_trait]
    impl RoostReach for UnrebuiltDialReach {
        fn label(&self) -> &str {
            "unrebuilt-dial"
        }

        async fn ensure(&self) -> Result<RoostEndpoint, ReachError> {
            Ok(self.endpoint.clone())
        }

        async fn invalidate(&self) {
            self.invalidations.fetch_add(1, Ordering::SeqCst);
            *self.live.lock().expect("lock") = None;
        }

        async fn last_error(&self) -> Option<RecordedReach> {
            self.live.lock().expect("lock").clone()
        }
    }

    /// **A dial failure invalidates the reach, and no call reports a record
    /// from before it began.**
    ///
    /// The regression test for both `call`'s and `hooks`'s dial-failure arms —
    /// exercised here through `call`, the smaller of the two seams. That arm
    /// once returned its error without calling `invalidate`, so the wire was
    /// never rebuilt; the invalidation count holds it. The reach's one stale
    /// [`RecordedReach`] was left over from a transport that failed BEFORE
    /// either of these two calls ran, and neither call's exec ever ran: each
    /// call's watermark starts at what its transport had already recorded
    /// ([`CallMark::dialed`]; review C5, finding 2), so both report the plain
    /// transport error each actually had — the first too, which used to read
    /// that record as its own and answer `no-session` (offer a start) for a
    /// failed connect.
    #[tokio::test]
    async fn a_dial_failure_invalidates_the_reach_so_the_next_call_does_not_reuse_its_record() {
        let dir = tempfile::tempdir().expect("tempdir");
        let record = RecordedReach {
            generation: 7,
            error: ReachError::new(ReachKind::NoSession, "mini-x: client-bridge: no session"),
        };
        let reach = UnrebuiltDialReach::new(
            RoostEndpoint::Unix(dir.path().join("no-listener.sock")),
            record,
        );
        let exec =
            SshExec::new(&entry("mini-x"), &exec_options(dir.path().join("ssh"))).expect("exec");
        let runner = BootstrapRunner {
            exec: &exec,
            reach: reach.as_ref(),
            target: "roost:mini-x/user",
            jail_fs_root: true,
        };

        let first = runner
            .call("session.identify", serde_json::json!({}))
            .await
            .expect_err("nothing is listening on the endpoint");
        assert_eq!(
            first.code, "transport",
            "a record from before the call is not its reason: {first:?}"
        );
        assert_eq!(
            reach.invalidations.load(Ordering::SeqCst),
            1,
            "a dial failure must invalidate the reach so the wire is rebuilt"
        );

        let second = runner
            .call("session.identify", serde_json::json!({}))
            .await
            .expect_err("still nothing is listening");
        assert_eq!(
            second.code, "transport",
            "with the record gone, a bare dial failure is a plain transport error: {second:?}"
        );
    }

    // ---- keeping a bootstrapped host's hooks wired ----
    //
    // Three cells, and between them they are the whole of plan 020 §3.3's
    // safety argument (§7 AC 8). roost deleted the single-writer token that
    // used to gate `session.set_agent_hooks` and shed put nothing in its place,
    // so two things a token used to enforce are now behaviour: *whether* shed
    // sends at all is one atomic load on [`HooksRefresh::armed`] and nothing
    // else, and *recovering* from a call that did not land is the next cycle
    // sending the identical request. Both are asserted here rather than argued.

    /// A [`HooksRefresh`] and the flag it reads, kept apart so a cell can flip
    /// the entitlement **under a live watcher** — which is the shape plan 020
    /// §3.3 moved to, and the reason no watcher ever has to be replaced.
    fn hooks_entry(armed: bool) -> (HooksRefresh, Arc<AtomicBool>) {
        let flag = Arc::new(AtomicBool::new(armed));
        let refresh = HooksRefresh {
            target: "roost:popos/a".to_string(),
            client_label: "shed-desktop".to_string(),
            armed: Arc::clone(&flag),
        };
        (refresh, flag)
    }

    /// (a) **The re-send happens on every successful cycle** for a host shed
    /// bootstrapped, which is what keeps the raise honest: the host wires only
    /// the agents whose config directory exists at that moment, so an agent
    /// configured later is wired by a LATER call and by nothing else.
    ///
    /// Three cycles rather than two, deliberately. "Every" is the claim, and the
    /// failure this replaces — a table whose token went stale after the first
    /// reconnect, so the re-send died silently for the rest of the run — passes
    /// at n = 2.
    #[tokio::test]
    async fn a_watcher_re_sends_agent_hooks_on_every_connect() {
        let fake = FakeRoost::start().await;
        let reach: Arc<dyn RoostReach> = Arc::new(LocalSession::new("popos", fake.socket_path()));
        let (watcher, mut rx) = RoostWatcher::spawn_inner(
            &tokio::runtime::Handle::current(),
            reach,
            "roost:popos/a".to_string(),
            RoostWatcherOptions {
                hooks: Some(hooks_entry(true).0),
            },
            BackoffSleeper::default(),
        );

        next_snapshot(&mut rx).await;
        assert_eq!(fake.agent_hooks_calls().len(), 1, "the first connect");

        // Each reconnect: the stream ends, the loop resyncs, and the hooks go
        // again — the same request every time, with nothing carried across.
        for expected in [2, 3] {
            fake.close_all();
            next_snapshot(&mut rx).await;
            let calls = fake.agent_hooks_calls();
            assert_eq!(
                calls.len(),
                expected,
                "cycle {expected} did not re-send: {calls:?}"
            );
        }

        let calls = fake.agent_hooks_calls();
        let raised = serde_json::json!(ROOST_WIRED_AGENTS);
        assert!(calls.iter().all(|call| call["agents"] == raised));
        assert!(calls.iter().all(|call| call["client"] == "shed-desktop"));
        watcher.stop();
    }

    /// (b) **And on NO cycle for a host shed merely watches — until the moment
    /// it stops merely watching.** The entitlement came through generation 5
    /// unchanged, and it is now the only thing there is: a disarmed watcher must
    /// never wire a session shed did not start, even though at protocol 6 the
    /// far side would happily let it.
    ///
    /// Both directions in one cell, because the flag is read at SEND time and
    /// that is exactly what that buys: the SAME watcher that wired nothing over
    /// two cycles wires on its next one once the flag flips. Nothing is dropped,
    /// respawned or reconnected to make that happen — which is why a bootstrap
    /// of a host that already has a watcher needs to replace nothing, and so
    /// cannot strand a row behind a dropped watcher's still-queued `Down`.
    #[tokio::test]
    async fn a_disarmed_watcher_wires_nothing_until_the_flag_flips() {
        let fake = FakeRoost::start().await;
        let reach: Arc<dyn RoostReach> = Arc::new(LocalSession::new("popos", fake.socket_path()));
        let (hooks, armed) = hooks_entry(false);
        let (watcher, mut rx) = RoostWatcher::spawn_inner(
            &tokio::runtime::Handle::current(),
            reach,
            "roost:popos/a".to_string(),
            RoostWatcherOptions { hooks: Some(hooks) },
            BackoffSleeper::default(),
        );
        next_snapshot(&mut rx).await;
        // A second cycle too: "never" is the claim, and a first cycle alone
        // cannot tell it apart from "not yet".
        fake.close_all();
        next_snapshot(&mut rx).await;
        stays_silent(&mut rx).await;
        assert!(
            fake.agent_hooks_calls().is_empty(),
            "an observer wired somebody's hooks"
        );

        // …and now shed bootstraps this host. The live watcher picks the answer
        // up at the head of its very next cycle.
        armed.store(true, Ordering::Release);
        fake.close_all();
        next_snapshot(&mut rx).await;
        let calls = fake.agent_hooks_calls();
        assert_eq!(
            calls.len(),
            1,
            "the flag flipped and the watcher still wired nothing: {calls:?}"
        );
        assert_eq!(calls[0]["agents"], serde_json::json!(ROOST_WIRED_AGENTS));
        assert_eq!(calls[0]["client"], "shed-desktop");
        watcher.stop();
    }

    /// (c) **A cycle whose hooks call failed does not stop the next one
    /// re-sending**, which is the load-bearing half of §3.3: with no token and
    /// no retry loop, "a connection that died mid-call is a call that did not
    /// land, and the next reconnect re-sends it" is the entire recovery story.
    ///
    /// The injected failure is a reply shed cannot decode — the same shape on
    /// this side as a truncated one — and it is proven to BE a failure on a
    /// plain connection first, because a seed that quietly succeeded would make
    /// the rest of this cell assert nothing at all.
    #[tokio::test]
    async fn a_failed_hooks_cycle_does_not_stop_the_next_one_re_sending() {
        let fake = FakeRoost::start().await;
        // `wired` is a required `Vec<String>` on roost's result type.
        let undecodable = serde_json::json!({"wired": "not a list"});

        fake.set_agent_hooks_result(undecodable.clone());
        let mut conn = Conn::unix(fake.socket_path()).await.expect("dial");
        let failed = wire_agent_hooks(&mut conn, "shed-desktop").await;
        drop(conn);
        assert!(
            !failed.applied() && failed.error.is_some(),
            "the injected reply is supposed to be a failure: {failed:?}"
        );
        // The seed is a one-shot, so it is consumed by the call above; the
        // watcher below gets its own. That one call is this cell's baseline.
        let baseline = fake.agent_hooks_calls().len();
        assert_eq!(baseline, 1, "the failed call still reached the session");

        fake.set_agent_hooks_result(undecodable);
        let reach: Arc<dyn RoostReach> = Arc::new(LocalSession::new("popos", fake.socket_path()));
        let (watcher, mut rx) = RoostWatcher::spawn_inner(
            &tokio::runtime::Handle::current(),
            reach,
            "roost:popos/a".to_string(),
            RoostWatcherOptions {
                hooks: Some(hooks_entry(true).0),
            },
            BackoffSleeper::default(),
        );

        // The failing cycle still produces a snapshot: a refused hooks call is a
        // missing enrichment, never an unreadable host.
        next_snapshot(&mut rx).await;
        assert_eq!(
            fake.agent_hooks_calls().len(),
            baseline + 1,
            "the failing cycle did not send"
        );

        fake.close_all();
        next_snapshot(&mut rx).await;
        let calls = fake.agent_hooks_calls();
        assert_eq!(
            calls.len(),
            baseline + 2,
            "a failed cycle stopped the next one re-sending: {calls:?}"
        );
        assert_eq!(
            calls[baseline + 1]["agents"],
            serde_json::json!(ROOST_WIRED_AGENTS)
        );
        assert_eq!(calls[baseline + 1]["client"], "shed-desktop");
        watcher.stop();
    }

    // ---- plan 026 §3.3: the orderly shutdown's half of the reach ----

    /// A tunnel whose teardown takes a while and says when it finished — the
    /// `-O exit` roost's own shutdown ends with.
    struct SlowTunnel {
        socket: PathBuf,
        log: Arc<std::sync::Mutex<Vec<String>>>,
    }

    #[async_trait::async_trait]
    impl Tunnel for SlowTunnel {
        fn bridge_socket(&self) -> &Path {
            &self.socket
        }

        fn last_error(&self) -> Option<RecordedReach> {
            None
        }

        async fn shutdown(&self) {
            self.log
                .lock()
                .unwrap()
                .push("teardown started".to_string());
            tokio::time::sleep(Duration::from_millis(300)).await;
            self.log.lock().unwrap().push("-O exit".to_string());
        }
    }

    struct SlowOpener {
        socket: PathBuf,
        log: Arc<std::sync::Mutex<Vec<String>>>,
        opened: std::sync::atomic::AtomicUsize,
    }

    #[async_trait::async_trait]
    impl TunnelOpener for SlowOpener {
        async fn open(
            &self,
            _host_id: &str,
            _target: &SshTarget,
            _options: SshTunnelOptions,
        ) -> Result<Box<dyn Tunnel>, ReachError> {
            self.opened
                .fetch_add(1, std::sync::atomic::Ordering::SeqCst);
            Ok(Box::new(SlowTunnel {
                socket: self.socket.clone(),
                log: Arc::clone(&self.log),
            }))
        }
    }

    fn slow_bridge(
        dir: &Path,
        gate: Option<SpawnGate>,
    ) -> (
        Arc<SshBridge>,
        Arc<SlowOpener>,
        Arc<std::sync::Mutex<Vec<String>>>,
    ) {
        let log = Arc::new(std::sync::Mutex::new(Vec::new()));
        let opener = Arc::new(SlowOpener {
            socket: dir.join("bridge.sock"),
            log: Arc::clone(&log),
            opened: std::sync::atomic::AtomicUsize::new(0),
        });
        let bridge = SshBridge::new(
            &entry("mini9"),
            SshBridgeOptions {
                opener: opener.clone(),
                config_paths: Some(SshConfigPaths {
                    user: None,
                    system: None,
                }),
                spawn_gate: gate,
                ..SshBridgeOptions::default()
            },
        )
        .expect("bridge");
        (Arc::new(bridge), opener, log)
    }

    async fn logged(
        log: &Arc<std::sync::Mutex<Vec<String>>>,
        what: &str,
        within: Duration,
    ) -> bool {
        let deadline = tokio::time::Instant::now() + within;
        while tokio::time::Instant::now() < deadline {
            if log.lock().unwrap().iter().any(|line| line == what) {
                return true;
            }
            tokio::time::sleep(Duration::from_millis(5)).await;
        }
        false
    }

    /// **A probe aborted while `ensure` awaits an old tunnel's teardown does
    /// not cancel the teardown** (plan 026 §3.3, R3): the bridge's own
    /// `JoinSet` owns it, so its `-O exit` still lands.
    #[tokio::test]
    async fn a_probe_aborted_mid_teardown_does_not_cancel_the_teardown() {
        let dir = tempfile::tempdir().expect("tempdir");
        let (bridge, _opener, log) = slow_bridge(dir.path(), None);
        bridge.ensure().await.expect("the first tunnel");
        bridge.invalidate().await;

        let probing = Arc::clone(&bridge);
        let probe = tokio::spawn(async move { probing.ensure().await });
        assert!(
            logged(&log, "teardown started", Duration::from_secs(5)).await,
            "the replace path began its teardown"
        );
        probe.abort();
        let _ = probe.await;
        assert!(
            logged(&log, "-O exit", Duration::from_secs(5)).await,
            "aborting the probe cancelled the old tunnel's teardown midway: {:?}",
            log.lock().unwrap()
        );
    }

    /// **`shutdown` tears the live tunnel down, joins it, and leaves the bridge
    /// closed**: its `-O exit` has landed when it returns, and no later
    /// `ensure` establishes again.
    #[tokio::test]
    async fn a_bridge_shutdown_joins_its_teardown_and_refuses_every_later_ensure() {
        let dir = tempfile::tempdir().expect("tempdir");
        let (bridge, opener, log) = slow_bridge(dir.path(), None);
        bridge.ensure().await.expect("a tunnel");
        RoostReach::shutdown(bridge.as_ref()).await;
        assert!(
            log.lock().unwrap().iter().any(|line| line == "-O exit"),
            "shutdown returned before its teardown finished: {:?}",
            log.lock().unwrap()
        );
        let err = bridge
            .ensure()
            .await
            .expect_err("a shut-down bridge stays down");
        assert!(
            err.message.contains(crate::spawn_gate::SHUTTING_DOWN),
            "{err}"
        );
        assert_eq!(
            opener.opened.load(std::sync::atomic::Ordering::SeqCst),
            1,
            "a shut-down bridge established again"
        );
    }

    /// **A closed gate hands out no endpoint and establishes nothing**: not a
    /// new tunnel, and not even the held one — every connection to its bridge
    /// socket is a spawn inside roost (R10).
    #[tokio::test]
    async fn a_closed_gate_refuses_every_bridge_ensure() {
        let dir = tempfile::tempdir().expect("tempdir");
        let gate = SpawnGate::new();
        let (held, held_opener, _) = slow_bridge(dir.path(), Some(gate.clone()));
        held.ensure()
            .await
            .expect("a tunnel while the gate is open");
        let fresh_dir = tempfile::tempdir().expect("tempdir");
        let (fresh, fresh_opener, _) = slow_bridge(fresh_dir.path(), Some(gate.clone()));

        assert!(gate.close(Duration::from_millis(100)).await);
        for bridge in [&held, &fresh] {
            let err = bridge
                .ensure()
                .await
                .expect_err("a closed gate hands out nothing");
            assert!(
                err.message.contains(crate::spawn_gate::SHUTTING_DOWN),
                "{err}"
            );
        }
        assert_eq!(
            held_opener.opened.load(std::sync::atomic::Ordering::SeqCst),
            1
        );
        assert_eq!(
            fresh_opener
                .opened
                .load(std::sync::atomic::Ordering::SeqCst),
            0
        );
    }

    /// Where [`write_wedged_ssh`] and [`write_stubborn_ssh`] record every
    /// invocation, whatever its op: one line each (its arguments), appended as
    /// its first command.
    fn ssh_calls(log: &Path) -> PathBuf {
        log.with_extension("ssh-calls")
    }

    /// How many lines a fake's record holds; 0 before its first.
    fn recorded(path: &Path) -> usize {
        std::fs::read_to_string(path).map_or(0, |text| text.lines().count())
    }

    /// **A drop that has nothing left to do starts no process** — the
    /// structural form of "the drop did no blocking work". `SshExec`'s `Drop`
    /// blocks only on a child it starts and waits for (an `-O exit` through
    /// `ssh`, polled for up to [`MASTER_EXIT_WAIT`]); so would any check a
    /// drop might grow (`-O check` through `ssh`, an identity check through
    /// `ps`). The fakes record every one of those, so the drop's blocking is
    /// counted, not timed. `ps_calls` is the cell's `ps` record.
    ///
    /// The clock is kept as a backstop only, for a wait with no child at all,
    /// and sized against the regression it would catch: the drop's own wait,
    /// which is never shorter than [`MASTER_EXIT_WAIT`] (its loop ends early
    /// only when the child does, and these fakes' `-O exit` never does). It
    /// was 500 ms, which a host under load (48 on 16 cores) breached once in
    /// 30 suite runs with a drop that started nothing.
    fn assert_the_drop_started_nothing(
        dropped: Duration,
        log: &Path,
        ssh_before: usize,
        ps_calls: &Path,
        ps_before: usize,
    ) {
        let ssh_after = recorded(&ssh_calls(log));
        assert_eq!(
            ssh_after,
            ssh_before,
            "the drop did blocking work: it started an ssh: {}",
            std::fs::read_to_string(ssh_calls(log)).unwrap_or_default()
        );
        assert_eq!(
            recorded(ps_calls),
            ps_before,
            "the drop did blocking work: it ran ps"
        );
        assert!(
            dropped < MASTER_EXIT_WAIT,
            "the drop did blocking work: it took {dropped:?}, as long as its own -O exit wait"
        );
    }

    /// A fake `ssh` whose master WEDGES: an ordinary exec starts a "master" (a
    /// background process whose command line names the control path, its pid
    /// in `<ctl>.pid`); `-O exit` hangs for `wedge` seconds; `-O check` answers
    /// "Master running (pid=N)" while that master lives.
    fn write_wedged_ssh(dir: &Path, log: &Path, wedge: u32) -> PathBuf {
        let script = format!(
            r#"#!/bin/sh
printf '%s\n' "$*" >> '{calls}'
ctl=
want=0
prev=
op=
for arg in "$@"; do
    if [ "$want" -eq 1 ]; then ctl="$arg"; want=0; fi
    if [ "$arg" = "-S" ]; then want=1; fi
    if [ "$prev" = "-O" ]; then op="$arg"; fi
    prev="$arg"
done
case "$op" in
  exit)
    printf 'exit %s\n' "$ctl" >> '{log}'
    exec sleep {wedge}
    ;;
  check)
    if [ -e "$ctl.pid" ] && kill -0 "$(cat "$ctl.pid")" 2>/dev/null; then
        printf 'Master running (pid=%s)\r\n' "$(cat "$ctl.pid")" >&2
        exit 0
    fi
    printf 'Control socket connect(%s): No such file or directory\r\n' "$ctl" >&2
    exit 255
    ;;
esac
if [ ! -e "$ctl" ]; then
    : > "$ctl"
    /bin/sh -c 'while :; do sleep 0.2; done' "$ctl" </dev/null >/dev/null 2>&1 &
    printf '%s' "$!" > "$ctl.pid"
fi
exit 0
"#,
            log = log.display(),
            calls = ssh_calls(log).display(),
        );
        write_staged_script(dir, "wedged-ssh", &script)
    }

    /// A runner's first exec, through a fake ssh this test has just written.
    async fn first_exec(exec: &SshExec) -> Outcome {
        exec.run("true", Stdin::Empty, Duration::from_secs(10), 1024, false)
            .await
    }

    /// Fake masters a test's runners start, SIGKILLed when the test ends,
    /// pass or fail, so a failing assertion never leaves one behind (the
    /// fakes loop forever: `while :; do sleep 0.2; done`).
    ///
    /// **Armed before the first exec** (plan 026 C3b): it holds each runner's
    /// control path and reads the master's pid from the fake's `<ctl>.pid`,
    /// so a failure anywhere after the spawn is covered, even one before the
    /// test read the pid itself. The pid is KEPT once read, because a
    /// runner's directory, pid file included, goes when the runner drops,
    /// which can be before this guard does (a runner local to a loop body).
    /// [`Self::arm`] answers a [`KeepPid`] for exactly that. A pid is
    /// signalled only if it is above 1 and its command line still names its
    /// runner's control path: a master the code under test already ended may
    /// have had its pid reused.
    ///
    /// Declare it before the runners. Arm each runner right after declaring
    /// it, and bind the answer in the runner's own scope.
    #[derive(Default)]
    struct FakeMasters(std::sync::Mutex<Vec<(PathBuf, Option<i32>)>>);

    impl FakeMasters {
        /// Cover `exec`'s master. Call it before `exec`'s first run, and
        /// bind the answer (`let _kept = …`) after `exec` in `exec`'s scope.
        fn arm(&self, exec: &SshExec) -> KeepPid<'_> {
            self.covered().push((exec.ctl_path.clone(), None));
            KeepPid(self)
        }

        /// Every covered master's pid, read from its pid file once and kept.
        fn pids(&self) -> Vec<i32> {
            let mut covered = self.covered();
            for (ctl, pid) in covered.iter_mut() {
                if pid.is_none() {
                    *pid = recorded_master_pid(ctl);
                }
            }
            covered.iter().filter_map(|(_, pid)| *pid).collect()
        }

        fn covered(&self) -> std::sync::MutexGuard<'_, Vec<(PathBuf, Option<i32>)>> {
            self.0.lock().unwrap_or_else(|e| e.into_inner())
        }
    }

    /// Keeps its runner's master pid when the runner's scope ends, pass or
    /// fail. Bound after the runner, it drops BEFORE the runner, so before the
    /// runner's directory and the pid file in it go. The [`FakeMasters`] it
    /// came from then has the pid to kill even if the runner went first.
    #[must_use = "bind it after the runner, so it keeps the pid when the runner's scope ends"]
    struct KeepPid<'a>(&'a FakeMasters);

    impl Drop for KeepPid<'_> {
        fn drop(&mut self) {
            self.0.pids();
        }
    }

    impl Drop for FakeMasters {
        fn drop(&mut self) {
            let covered = self.0.get_mut().unwrap_or_else(|e| e.into_inner());
            for (ctl, pid) in covered.iter() {
                let Some(pid) = pid
                    .or_else(|| recorded_master_pid(ctl))
                    .filter(|pid| *pid > 1)
                else {
                    continue;
                };
                let args = std::process::Command::new("ps")
                    .args(["-ww", "-o", "args=", "-p", &pid.to_string()])
                    .stderr(std::process::Stdio::null())
                    .output();
                let ours = args.is_ok_and(|out| {
                    String::from_utf8_lossy(&out.stdout).contains(&*ctl.to_string_lossy())
                });
                if ours {
                    // SAFETY: the pid is above 1 and its command line names
                    // this test's own control path: a fake master it started.
                    unsafe {
                        libc::kill(pid, libc::SIGKILL);
                    }
                }
            }
        }
    }

    /// The pid a fake master recorded beside its control path, if it did.
    fn recorded_master_pid(ctl: &Path) -> Option<i32> {
        std::fs::read_to_string(format!("{}.pid", ctl.display()))
            .ok()?
            .trim()
            .parse()
            .ok()
    }

    fn master_of(exec: &SshExec) -> i32 {
        let path = PathBuf::from(format!("{}.pid", exec.ctl_path.display()));
        std::fs::read_to_string(path)
            .expect("the fake master recorded its pid")
            .trim()
            .parse()
            .expect("a pid")
    }

    async fn gone(pid: i32, within: Duration) -> bool {
        let deadline = tokio::time::Instant::now() + within;
        while tokio::time::Instant::now() < deadline {
            if !pid_exists(pid) {
                return true;
            }
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
        !pid_exists(pid)
    }

    /// **Two masters whose `-O exit` wedges both end through the pid fallback,
    /// within the bound** (plan 026 §3.3): `-O exit` is killed at 2 s, `-O
    /// check` still finds each master, its command line names its runner's own
    /// control path, and SIGTERM ends it — the two in parallel.
    #[tokio::test]
    async fn two_wedged_masters_end_through_the_pid_fallback_within_the_bound() {
        let dir = tempfile::tempdir().expect("tempdir");
        let log = dir.path().join("control.log");
        let ssh = write_wedged_ssh(dir.path(), &log, 30);
        // Ended by the shutdown when it passes; by this guard when it fails.
        let masters = FakeMasters::default();
        let a = SshExec::new(&entry("wedge-a"), &exec_options(ssh.clone())).expect("exec a");
        let _kept_a = masters.arm(&a);
        let b = SshExec::new(&entry("wedge-b"), &exec_options(ssh)).expect("exec b");
        let _kept_b = masters.arm(&b);
        for exec in [&a, &b] {
            let outcome = exec
                .run("true", Stdin::Empty, Duration::from_secs(10), 1024, false)
                .await;
            assert!(
                matches!(outcome, Outcome::Exec { exit: Some(0), .. }),
                "{outcome:?}"
            );
        }
        let (pa, pb) = (master_of(&a), master_of(&b));
        masters.pids();
        assert!(pid_exists(pa) && pid_exists(pb), "both fake masters run");

        let started = std::time::Instant::now();
        tokio::join!(a.shutdown(), b.shutdown());
        let took = started.elapsed();
        assert!(
            took < MASTER_EXIT_WAIT + MASTER_CHECK_WAIT + MASTER_KILL_WAIT + Duration::from_secs(2),
            "the masters' shutdown took {took:?}"
        );
        assert!(
            gone(pa, Duration::from_secs(2)).await,
            "master {pa} survived its shutdown"
        );
        assert!(
            gone(pb, Duration::from_secs(2)).await,
            "master {pb} survived its shutdown"
        );
        let exits = std::fs::read_to_string(&log).unwrap_or_default();
        assert_eq!(
            exits.lines().count(),
            2,
            "each master was asked to exit first: {exits}"
        );
        assert!(a.exited.load(Ordering::SeqCst) && b.exited.load(Ordering::SeqCst));
    }

    /// **`Drop`'s `-O exit` is bounded too**: a master whose `-O exit` wedges
    /// cannot hold a destructor past [`MASTER_EXIT_WAIT`].
    #[tokio::test]
    async fn a_wedged_masters_drop_is_bounded() {
        let dir = tempfile::tempdir().expect("tempdir");
        let log = dir.path().join("control.log");
        let ssh = write_wedged_ssh(dir.path(), &log, 10);
        // The fake master is this test's to clean up (`Drop` only asks), pass
        // or fail. Its pid is kept before the drop removes the pid file.
        let masters = FakeMasters::default();
        let exec = SshExec::new(&entry("wedge-d"), &exec_options(ssh)).expect("exec");
        let _kept = masters.arm(&exec);
        let outcome = exec
            .run("true", Stdin::Empty, Duration::from_secs(10), 1024, false)
            .await;
        assert!(
            matches!(outcome, Outcome::Exec { exit: Some(0), .. }),
            "{outcome:?}"
        );
        assert_eq!(masters.pids().len(), 1, "the fake master recorded its pid");

        let started = std::time::Instant::now();
        tokio::task::spawn_blocking(move || drop(exec))
            .await
            .expect("drop");
        let took = started.elapsed();
        assert!(
            took < MASTER_EXIT_WAIT + Duration::from_secs(1),
            "the destructor blocked {took:?} on a wedged -O exit"
        );
        assert!(std::fs::read_to_string(&log)
            .unwrap_or_default()
            .contains("exit "));
    }

    /// **A closed gate refuses every exec**: a step answers `shutting_down`
    /// with no exit status, a duplex is refused, and the fake ssh never ran.
    #[tokio::test]
    async fn a_closed_gate_refuses_every_exec() {
        let dir = tempfile::tempdir().expect("tempdir");
        let log = dir.path().join("ran.log");
        let ssh = dir.path().join("logging-ssh");
        write_exec(
            &ssh,
            &format!(
                "#!/bin/sh\nprintf 'ran\\n' >> '{}'\nexit 0\n",
                log.display()
            ),
        );
        let gate = SpawnGate::new();
        let mut options = exec_options(ssh);
        options.spawn_gate = Some(gate.clone());
        let exec = SshExec::new(&entry("gated"), &options).expect("exec");
        assert!(gate.close(Duration::from_millis(100)).await);

        match exec
            .run("true", Stdin::Empty, Duration::from_secs(5), 1024, false)
            .await
        {
            Outcome::Exec {
                exit: None,
                stderr_tail,
                ..
            } => assert!(
                stderr_tail.contains(crate::spawn_gate::SHUTTING_DOWN),
                "{stderr_tail}"
            ),
            other => panic!("a closed gate ran a step: {other:?}"),
        }
        let err = exec
            .spawn_duplex("craze bridge --hub")
            .await
            .expect_err("a closed gate spawns no duplex");
        assert!(
            err.to_string().contains(crate::spawn_gate::SHUTTING_DOWN),
            "{err}"
        );
        assert!(!log.exists(), "the fake ssh ran past a closed gate");
    }

    /// **A step in flight is registered with the gate, and its drain ends it**
    /// whoever is awaiting it — a bootstrap's step when the app quits.
    ///
    /// Robust under load (plan 026 C3b): the fake is settled before the step
    /// ([`settle_exec`]), so the step's one spawn is not held by macOS's
    /// first-exec assessment, and the step is awaited until it registers or
    /// ends, never against a deadline counted from its spawn. Every bound left is counted from the
    /// confirmed registration.
    #[tokio::test]
    async fn the_gates_drain_ends_a_step_in_flight() {
        let dir = tempfile::tempdir().expect("tempdir");
        let ssh = write_exec_ssh(dir.path(), &[("PATH", "/usr/bin:/bin".to_string())]);
        settle_exec(&ssh, &["-O", "exit", "settle"]);
        let gate = SpawnGate::new();
        let mut options = exec_options(ssh);
        options.spawn_gate = Some(gate.clone());
        let exec = Arc::new(SshExec::new(&entry("drained"), &options).expect("exec"));

        let running = Arc::clone(&exec);
        let step = tokio::spawn(async move {
            running
                .run(
                    "exec sleep 30",
                    Stdin::Empty,
                    Duration::from_secs(60),
                    1024,
                    false,
                )
                .await
        });
        // Registered, or ended without registering: a condition, not a clock
        // (plan 026 C3b). Under load the step's task may start late, and a
        // step that ends first says why.
        while gate.registered_exits() == 0 && !step.is_finished() {
            tokio::time::sleep(Duration::from_millis(5)).await;
        }
        if gate.registered_exits() == 0 {
            let outcome = step.await.expect("the step task");
            panic!("the step ended before it registered its child: {outcome:?}");
        }
        assert_eq!(gate.registered_exits(), 1, "the step registered its child");

        let drained = gate.kill_exits(Duration::from_secs(2)).await;
        assert_eq!(
            (drained.killed, drained.exited),
            (1, 1),
            "the drain killed the step and saw it end"
        );
        let outcome = tokio::time::timeout(Duration::from_secs(2), step)
            .await
            .expect("the killed step returned at once")
            .expect("the step task");
        assert!(
            matches!(outcome, Outcome::Exec { exit: None, .. }),
            "a killed step has no exit code: {outcome:?}"
        );
        assert_eq!(
            gate.registered_exits(),
            0,
            "the finished step left the registry"
        );
    }

    #[test]
    fn the_master_pid_is_read_from_ssh_s_own_words() {
        assert_eq!(master_pid_in("Master running (pid=4242)\r\n"), Some(4242));
        assert_eq!(
            master_pid_in("Control socket connect(/x/c): No such file"),
            None
        );
        assert_eq!(master_pid_in("Master running (pid=1)"), None, "never init");
        // F7: only the master-status record — a stray `pid=` elsewhere is not it.
        assert_eq!(
            master_pid_in(
                "debug1: mux_client: pid=99 (a diagnostic)\nMaster running (pid=4242)\r\n"
            ),
            Some(4242)
        );
        assert_eq!(
            master_pid_in("debug1: forked a helper (pid=99)\nMaster running (pid=4242)\r\n"),
            Some(4242),
            "a stray `(pid=N)` before the record"
        );
        assert_eq!(
            master_pid_in("debug1: forked a helper (pid=99)\n"),
            None,
            "a stray `(pid=N)` and no record"
        );
        assert_eq!(master_pid_in("debug1: pid=99\n"), None);
    }

    /// **The master's identity is exact** (F7): the control path as a whole
    /// argv token, or ssh's retitled master — never a substring.
    #[test]
    fn a_master_is_named_by_its_exact_control_path() {
        let ctl = Path::new("/tmp/shed-roost-xmini-1-2/c");
        assert!(names_exactly("ssh: /tmp/shed-roost-xmini-1-2/c [mux]", ctl));
        assert!(names_exactly(
            "ssh -F /x/cfg -S /tmp/shed-roost-xmini-1-2/c -N host",
            ctl
        ));
        assert!(names_exactly("ssh -S/tmp/shed-roost-xmini-1-2/c host", ctl));
        assert!(names_exactly(
            "ssh -oControlPath=/tmp/shed-roost-xmini-1-2/c host",
            ctl
        ));
        assert!(
            !names_exactly("ssh -S /tmp/shed-roost-xmini-1-2/c.log host", ctl),
            "a longer path"
        );
        assert!(
            !names_exactly("tail -f /tmp/shed-roost-xmini-1-2/c-other", ctl),
            "a prefix match"
        );
        assert!(!names_exactly(
            "ssh: /tmp/shed-roost-xmini-1-2/cc [mux]",
            ctl
        ));
        assert!(!names_exactly("", ctl), "a pid that is gone prints nothing");
    }

    // ---- plan 026 C3 fix round 1 ----

    /// An opener whose establishment never completes: it starts a real child
    /// (`kill_on_drop`, like roost's establishing `ssh`), records its pid, and
    /// parks.
    struct HungOpener {
        pid: std::sync::Mutex<Option<i32>>,
    }

    #[async_trait::async_trait]
    impl TunnelOpener for HungOpener {
        async fn open(
            &self,
            _host_id: &str,
            _target: &SshTarget,
            _options: SshTunnelOptions,
        ) -> Result<Box<dyn Tunnel>, ReachError> {
            let child = tokio::process::Command::new("/bin/sh")
                .args(["-c", "exec sleep 30"])
                .kill_on_drop(true)
                .spawn()
                .expect("the establishing child starts");
            *self.pid.lock().unwrap() = child.id().map(|id| id as i32);
            let _child = child;
            std::future::pending::<()>().await;
            unreachable!()
        }
    }

    fn hung_bridge(gate: Option<SpawnGate>) -> (Arc<SshBridge>, Arc<HungOpener>) {
        let opener = Arc::new(HungOpener {
            pid: std::sync::Mutex::new(None),
        });
        let bridge = SshBridge::new(
            &entry("mini9"),
            SshBridgeOptions {
                opener: opener.clone(),
                config_paths: Some(SshConfigPaths {
                    user: None,
                    system: None,
                }),
                spawn_gate: gate,
                ..SshBridgeOptions::default()
            },
        )
        .expect("bridge");
        (Arc::new(bridge), opener)
    }

    async fn establishing_pid(opener: &HungOpener) -> i32 {
        let deadline = tokio::time::Instant::now() + Duration::from_secs(5);
        loop {
            if let Some(pid) = *opener.pid.lock().unwrap() {
                return pid;
            }
            assert!(
                tokio::time::Instant::now() < deadline,
                "the establishment never started"
            );
            tokio::time::sleep(Duration::from_millis(5)).await;
        }
    }

    /// **A bridge's shutdown does not wait on an establishment in flight** (F3):
    /// it never completes (roost allows 30 s), and phase 3 still finishes at
    /// once — the establishment is abandoned, its child dead.
    #[tokio::test]
    async fn a_bridge_shutdown_abandons_an_establishment_in_flight() {
        let (bridge, opener) = hung_bridge(None);
        let ensuring = Arc::clone(&bridge);
        let ensure = tokio::spawn(async move { ensuring.ensure().await });
        let pid = establishing_pid(&opener).await;

        let started = std::time::Instant::now();
        tokio::time::timeout(
            Duration::from_secs(3),
            RoostReach::shutdown(bridge.as_ref()),
        )
        .await
        .expect("the bridge's shutdown waited on the establishment");
        assert!(
            started.elapsed() < Duration::from_secs(1),
            "took {:?}",
            started.elapsed()
        );
        let err = tokio::time::timeout(Duration::from_secs(2), ensure)
            .await
            .expect("the abandoned ensure returned")
            .expect("the ensure task")
            .expect_err("an abandoned establishment hands out nothing");
        assert!(
            err.message.contains(crate::spawn_gate::SHUTTING_DOWN),
            "{err}"
        );
        assert!(
            gone(pid, Duration::from_secs(2)).await,
            "the establishing child {pid} survived"
        );
    }

    /// **The gate's close abandons an establishment too** (F3), so the close's
    /// own wait is not spent on it: the section ends with the abandoned open,
    /// and the close drains in time.
    #[tokio::test]
    async fn the_gates_close_abandons_an_establishment_in_flight() {
        let gate = SpawnGate::new();
        let (bridge, opener) = hung_bridge(Some(gate.clone()));
        let ensuring = Arc::clone(&bridge);
        let ensure = tokio::spawn(async move { ensuring.ensure().await });
        let pid = establishing_pid(&opener).await;

        assert!(
            gate.close(Duration::from_secs(2)).await,
            "the close waited out its bound on an establishment"
        );
        assert!(ensure.await.expect("the ensure task").is_err());
        assert!(
            gone(pid, Duration::from_secs(2)).await,
            "the establishing child {pid} survived"
        );
    }

    /// A fake `ssh` whose `-O check` names a DECOY: a process whose command
    /// line carries this runner's control path only as a PREFIX (`<ctl>.log`).
    fn write_decoy_ssh(dir: &Path) -> PathBuf {
        let script = r#"#!/bin/sh
ctl=
want=0
prev=
op=
for arg in "$@"; do
    if [ "$want" -eq 1 ]; then ctl="$arg"; want=0; fi
    if [ "$arg" = "-S" ]; then want=1; fi
    if [ "$prev" = "-O" ]; then op="$arg"; fi
    prev="$arg"
done
case "$op" in
  exit)
    printf 'exit\n' >> "$ctl.exits"
    exec sleep 30
    ;;
  check)
    printf 'Master running (pid=%s)\r\n' "$(cat "$ctl.pid")" >&2
    exit 0
    ;;
esac
if [ ! -e "$ctl" ]; then
    : > "$ctl"
    /bin/sh -c 'while :; do sleep 0.2; done' "$ctl.log" </dev/null >/dev/null 2>&1 &
    printf '%s' "$!" > "$ctl.pid"
fi
exit 0
"#
        .to_string();
        write_staged_script(dir, "decoy-ssh", &script)
    }

    /// **A pid whose command line only CONTAINS the control path is not
    /// signalled** (F7): the master is unconfirmed, gets its retried `-O exit`
    /// inside the shutdown (R2-1), and is reported not ended.
    #[tokio::test]
    async fn a_prefix_path_decoy_is_never_signalled() {
        let dir = tempfile::tempdir().expect("tempdir");
        let ssh = write_decoy_ssh(dir.path());
        let decoys = FakeMasters::default();
        let exec = SshExec::new(&entry("decoy"), &exec_options(ssh)).expect("exec");
        let _kept = decoys.arm(&exec);
        let outcome = exec
            .run("true", Stdin::Empty, Duration::from_secs(10), 1024, false)
            .await;
        assert!(
            matches!(outcome, Outcome::Exec { exit: Some(0), .. }),
            "{outcome:?}"
        );
        let decoy = master_of(&exec);
        decoys.pids();

        let ended = exec.shutdown().await;
        assert!(
            !ended,
            "a master that was never matched is not reported ended"
        );
        assert!(pid_exists(decoy), "the decoy {decoy} was signalled");
        assert!(
            exec.exited.load(Ordering::SeqCst),
            "its drop's retry ran inside the shutdown"
        );
    }

    /// **Unconfirmed masters get their retry in parallel, inside one bound,
    /// and their drops do nothing** (R2-1; F7, grok 3). Three runners whose
    /// `-O exit` wedges and whose `ps` cannot answer: `ps` is retried, still
    /// silent — so no master is signalled — and each runner's shutdown sends
    /// the `-O exit` its `Drop` would have (a second `exit` each in the log),
    /// all three side by side within [`MASTER_SHUTDOWN_BOUND`]. Each is
    /// reported unconfirmed, and each runner is marked, so dropping all three
    /// afterwards is free — not three serial 2 s destructor waits.
    #[tokio::test]
    async fn unconfirmed_masters_get_their_retry_in_parallel_and_their_drops_are_free() {
        let dir = tempfile::tempdir().expect("tempdir");
        let log = dir.path().join("control.log");
        let ssh = write_wedged_ssh(dir.path(), &log, 30);
        let ps_calls = dir.path().join("ps-calls");
        let slow_ps = write_staged_script(
            dir.path(),
            "slow-ps",
            &format!("#!/bin/sh\necho >> '{}'\nsleep 2\n", ps_calls.display()),
        );
        let masters = FakeMasters::default();
        let mut execs = Vec::new();
        for name in ["uncertain-a", "uncertain-b", "uncertain-c"] {
            let mut exec = SshExec::new(&entry(name), &exec_options(ssh.clone())).expect("exec");
            // Keeps this runner's pid when the loop body ends, pass or fail,
            // while the runner (loop-local until it is pushed) still exists.
            let _kept = masters.arm(&exec);
            exec.ps_bin = Some(slow_ps.clone());
            let outcome = first_exec(&exec).await;
            assert!(
                matches!(outcome, Outcome::Exec { exit: Some(0), .. }),
                "{outcome:?}"
            );
            execs.push(exec);
        }
        // Kept now: the runners are dropped below, and their pid files with them.
        let pids = masters.pids();
        assert_eq!(pids.len(), 3, "every fake master recorded its pid");

        let started = std::time::Instant::now();
        let ended = futures_util::future::join_all(execs.iter().map(SshExec::shutdown)).await;
        let took = started.elapsed();
        assert_eq!(
            ended,
            vec![false; 3],
            "an unverified master is not reported ended"
        );
        assert!(
            took < MASTER_SHUTDOWN_BOUND + Duration::from_secs(1),
            "three runners' shutdowns took {took:?}, not one bound"
        );
        for pid in &pids {
            assert!(pid_exists(*pid), "an unverified pid {pid} was signalled");
        }
        let exits = std::fs::read_to_string(&log).unwrap_or_default();
        assert_eq!(
            exits.lines().count(),
            6,
            "each runner sent its -O exit and its retry: {exits}"
        );
        assert!(
            execs.iter().all(|exec| exec.exited.load(Ordering::SeqCst)),
            "every runner is marked, so its drop does nothing more"
        );

        let ssh_before = recorded(&ssh_calls(&log));
        let ps_before = recorded(&ps_calls);
        let dropping = std::time::Instant::now();
        drop(execs);
        assert_the_drop_started_nothing(dropping.elapsed(), &log, ssh_before, &ps_calls, ps_before);
        assert_eq!(
            std::fs::read_to_string(&log)
                .unwrap_or_default()
                .lines()
                .count(),
            6,
            "a drop asked a master to exit again"
        );
        drop(masters);
    }

    /// [`write_wedged_ssh`]'s fake, with a master that IGNORES SIGTERM.
    fn write_stubborn_ssh(dir: &Path, log: &Path, wedge: u32) -> PathBuf {
        let script = format!(
            r#"#!/bin/sh
printf '%s\n' "$*" >> '{calls}'
ctl=
want=0
prev=
op=
for arg in "$@"; do
    if [ "$want" -eq 1 ]; then ctl="$arg"; want=0; fi
    if [ "$arg" = "-S" ]; then want=1; fi
    if [ "$prev" = "-O" ]; then op="$arg"; fi
    prev="$arg"
done
case "$op" in
  exit)
    printf 'exit %s\n' "$ctl" >> '{log}'
    exec sleep {wedge}
    ;;
  check)
    if [ -e "$ctl.pid" ] && kill -0 "$(cat "$ctl.pid")" 2>/dev/null; then
        printf 'Master running (pid=%s)\r\n' "$(cat "$ctl.pid")" >&2
        exit 0
    fi
    printf 'Control socket connect(%s): No such file or directory\r\n' "$ctl" >&2
    exit 255
    ;;
esac
if [ ! -e "$ctl" ]; then
    : > "$ctl"
    /bin/sh -c 'trap "" TERM; while :; do sleep 0.2; done' "$ctl" </dev/null >/dev/null 2>&1 &
    printf '%s' "$!" > "$ctl.pid"
fi
exit 0
"#,
            log = log.display(),
            calls = ssh_calls(log).display(),
        );
        write_staged_script(dir, "stubborn-ssh", &script)
    }

    /// **A master that outlives its SIGTERM, whose re-verification cannot
    /// answer, is UNCONFIRMED** (C3 round 3): `-O exit` wedges, the first
    /// identity check matches, SIGTERM is ignored, and every `ps` after the
    /// first times out — so no SIGKILL is sent. The runner is counted
    /// unconfirmed (its shutdown answers `false`), the retried `-O exit` runs
    /// inside its bound (a second `exit` in the log), and it is still marked
    /// done, so its drop does nothing more.
    #[tokio::test]
    async fn a_master_outliving_sigterm_unverified_is_unconfirmed_and_retried() {
        let dir = tempfile::tempdir().expect("tempdir");
        let log = dir.path().join("control.log");
        let ssh = write_stubborn_ssh(dir.path(), &log, 30);
        let calls = dir.path().join("ps-calls");
        // The real `ps` for the first call, then one that never answers.
        let flaky_ps = write_staged_script(
            dir.path(),
            "flaky-ps",
            &format!(
                "#!/bin/sh\n[ \"$1\" = --settle ] && exit 0\n{count}\
                 if [ \"$n\" -eq 1 ]; then exec ps \"$@\"; fi\nsleep 2\n",
                count = count_call(&calls)
            ),
        );
        // Run once, uncounted, so its first counted call answers within PS_WAIT.
        settle_exec(&flaky_ps, &["--settle"]);
        let masters = FakeMasters::default();
        let mut exec = SshExec::new(&entry("stubborn"), &exec_options(ssh)).expect("exec");
        let _kept = masters.arm(&exec);
        exec.ps_bin = Some(flaky_ps);
        let outcome = first_exec(&exec).await;
        assert!(
            matches!(outcome, Outcome::Exec { exit: Some(0), .. }),
            "{outcome:?}"
        );
        let master = master_of(&exec);
        // Kept now: the runner is dropped below, and its pid file with it.
        masters.pids();

        let started = std::time::Instant::now();
        let ended = exec.shutdown().await;
        let took = started.elapsed();
        assert!(
            !ended,
            "a master that outlived SIGTERM, unverified, is not reported ended"
        );
        assert!(
            took < MASTER_SHUTDOWN_BOUND + Duration::from_secs(1),
            "the shutdown took {took:?}"
        );
        assert!(pid_exists(master), "an unverified master was SIGKILLed");
        let ps_calls = std::fs::read_to_string(&calls)
            .expect("ps ran")
            .lines()
            .count();
        assert!(ps_calls >= 2, "the identity was re-checked after SIGTERM");
        let exits = std::fs::read_to_string(&log).unwrap_or_default();
        assert_eq!(
            exits.lines().count(),
            2,
            "its -O exit and the retry an unconfirmed master gets: {exits}"
        );
        assert!(
            exec.exited.load(Ordering::SeqCst),
            "suppression is kept apart from confirmation: the runner is marked done"
        );
        let ssh_before = recorded(&ssh_calls(&log));
        let ps_before = recorded(&calls);
        let dropping = std::time::Instant::now();
        drop(exec);
        assert_the_drop_started_nothing(dropping.elapsed(), &log, ssh_before, &calls, ps_before);
        assert_eq!(
            std::fs::read_to_string(&log)
                .unwrap_or_default()
                .lines()
                .count(),
            2,
            "the drop asked the master to exit again"
        );
    }

    /// The lines a fake that counts its calls starts with: one line appended
    /// per call, then `n` set to this call's number, from 1.
    ///
    /// **Appended, never rewritten.** The runner kills a fake it has stopped
    /// waiting for (`kill_on_drop`, past [`PS_WAIT`] or [`MASTER_CHECK_WAIT`]),
    /// and a count kept as `echo $((n + 1)) > file` is emptied by the `>`
    /// before it is written: a fake killed in between — after a `cat` fork, on
    /// a loaded host — left an empty file, which the cell read back as no
    /// count at all (`ParseIntError { kind: Empty }`). A one-byte `O_APPEND`
    /// write is whole or absent, it is the call's first command with no fork
    /// before it, and the count is read with builtins alone.
    fn count_call(counter: &Path) -> String {
        format!(
            "echo >> '{counter}'\nn=0; while read -r line; do n=$((n + 1)); done < '{counter}'\n",
            counter = counter.display()
        )
    }

    /// A fake `ssh` whose `-O exit` WEDGES (logged), whose FIRST `-O check`
    /// never answers and every later one answers "Master running" only after
    /// half a second, and whose master ignores SIGTERM.
    fn write_slow_check_ssh(dir: &Path, log: &Path) -> PathBuf {
        let checks = dir.join("checks");
        let script = format!(
            r#"#!/bin/sh
ctl=
want=0
prev=
op=
for arg in "$@"; do
    if [ "$want" -eq 1 ]; then ctl="$arg"; want=0; fi
    if [ "$arg" = "-S" ]; then want=1; fi
    if [ "$prev" = "-O" ]; then op="$arg"; fi
    prev="$arg"
done
case "$op" in
  exit)
    printf 'exit %s\n' "$ctl" >> '{log}'
    exec sleep 30
    ;;
  check)
{count}    if [ "$n" -eq 1 ]; then exec sleep 3; fi
    sleep 0.5
    printf 'Master running (pid=%s)\r\n' "$(cat "$ctl.pid")" >&2
    exit 0
    ;;
esac
if [ ! -e "$ctl" ]; then
    : > "$ctl"
    /bin/sh -c 'trap "" TERM; while :; do sleep 0.2; done' "$ctl" </dev/null >/dev/null 2>&1 &
    printf '%s' "$!" > "$ctl.pid"
fi
exit 0
"#,
            log = log.display(),
            count = count_call(&checks),
        );
        write_staged_script(dir, "slow-check-ssh", &script)
    }

    /// A `ps` that is the real one on its first call and never answers after.
    ///
    /// Settled before it is handed out (an uncounted `--settle` run), so its
    /// first counted call answers within [`PS_WAIT`].
    fn write_first_then_silent_ps(dir: &Path) -> PathBuf {
        let calls = dir.join("ps-calls");
        let ps = write_staged_script(
            dir,
            "first-then-silent-ps",
            &format!(
                "#!/bin/sh\n[ \"$1\" = --settle ] && exit 0\n{count}\
                 if [ \"$n\" -eq 1 ]; then exec ps \"$@\"; fi\nsleep 2\n",
                count = count_call(&calls)
            ),
        );
        settle_exec(&ps, &["--settle"]);
        ps
    }

    /// **The retry keeps its budget when the fallback runs to its deadline**
    /// (C3 round 4): the first `-O check` times out, the retried one answers
    /// slowly, the identity matches, the master ignores SIGTERM and its
    /// re-verification never answers — every step of the fallback spending
    /// what it may. The retried `-O exit` still runs (a second `exit` in the
    /// log), in the budget kept back for it, and the whole shutdown stays
    /// within its bound; the master is reported unconfirmed.
    #[tokio::test]
    async fn the_retry_keeps_its_budget_when_the_fallback_runs_to_its_deadline() {
        let dir = tempfile::tempdir().expect("tempdir");
        let log = dir.path().join("control.log");
        let ssh = write_slow_check_ssh(dir.path(), &log);
        let masters = FakeMasters::default();
        let mut exec = SshExec::new(&entry("slow-check"), &exec_options(ssh)).expect("exec");
        let _kept = masters.arm(&exec);
        exec.ps_bin = Some(write_first_then_silent_ps(dir.path()));
        let outcome = first_exec(&exec).await;
        assert!(
            matches!(outcome, Outcome::Exec { exit: Some(0), .. }),
            "{outcome:?}"
        );
        assert_eq!(masters.pids().len(), 1, "the fake master recorded its pid");

        let started = std::time::Instant::now();
        let ended = exec.shutdown().await;
        let took = started.elapsed();
        assert!(!ended, "an unverified master is not reported ended");
        let exits = std::fs::read_to_string(&log).unwrap_or_default();
        assert_eq!(
            exits.lines().count(),
            2,
            "the retried -O exit ran after a fallback that spent its whole budget: {exits}"
        );
        assert!(
            took < MASTER_SHUTDOWN_BOUND + Duration::from_millis(500),
            "the shutdown took {took:?}"
        );
    }

    /// **Only a reliable `ps` observation decides an identity** (C3 round 4):
    /// a `ps` killed by a signal, an odd exit code, or a success that printed
    /// nothing is UNCERTAIN — never "gone" or "not ours"; exit 1 with nothing
    /// printed is gone (procps and BSD `ps` alike); exit 0 names the master or
    /// someone else.
    #[tokio::test]
    async fn identify_trusts_only_a_reliable_ps_observation() {
        let dir = tempfile::tempdir().expect("tempdir");
        let ssh = write_exec_ssh(dir.path(), &[]);
        let mut exec = SshExec::new(&entry("identify"), &exec_options(ssh)).expect("exec");
        let ctl = exec.ctl_path.display().to_string();
        let cases = [
            ("killed-ps", "kill -9 $$".to_string(), Identity::Uncertain),
            ("odd-ps", "exit 2".to_string(), Identity::Uncertain),
            ("silent-ps", "exit 0".to_string(), Identity::Uncertain),
            ("gone-ps", "exit 1".to_string(), Identity::Gone),
            (
                "other-ps",
                "echo 'sshd: somebody else'".to_string(),
                Identity::NotOurs,
            ),
            (
                "ours-ps",
                format!("printf 'ssh: %s [mux]\\n' '{ctl}'"),
                Identity::Ours,
            ),
        ];
        let scripts: Vec<(PathBuf, Identity, &str)> = cases
            .iter()
            .map(|(name, body, want)| {
                (
                    write_staged_script(dir.path(), name, &format!("#!/bin/sh\n{body}\n")),
                    *want,
                    *name,
                )
            })
            .collect();
        // Each fake run once first: within PS_WAIT, a first exec may be held
        // by macOS's assessment of a new file.
        for (ps, _, _) in &scripts {
            settle_exec(ps, &["--settle"]);
        }
        for (ps, want, name) in scripts {
            exec.ps_bin = Some(ps);
            let deadline = tokio::time::Instant::now() + Duration::from_secs(5);
            assert_eq!(exec.identify(4242, deadline).await, want, "{name}");
        }
    }

    /// **A repeat `shutdown` answers what the first CONFIRMED** (C3 round 4):
    /// an unconfirmed master stays unconfirmed on the second call — which does
    /// no work — and a confirmed one stays confirmed.
    #[tokio::test]
    async fn a_repeat_shutdown_answers_the_first_ones_confirmation() {
        let dir = tempfile::tempdir().expect("tempdir");
        let ssh = write_decoy_ssh(dir.path());
        let decoys = FakeMasters::default();
        let exec = SshExec::new(&entry("repeat"), &exec_options(ssh.clone())).expect("exec");
        let _kept = decoys.arm(&exec);
        let outcome = first_exec(&exec).await;
        assert!(
            matches!(outcome, Outcome::Exec { exit: Some(0), .. }),
            "{outcome:?}"
        );
        assert_eq!(decoys.pids().len(), 1, "the fake master recorded its pid");
        assert!(!exec.shutdown().await, "the decoy is never confirmed");
        let again = std::time::Instant::now();
        assert!(
            !exec.shutdown().await,
            "a repeat call reported an unconfirmed master confirmed"
        );
        assert!(
            again.elapsed() < Duration::from_millis(100),
            "the repeat call did work"
        );

        // A runner that never opened a master: confirmed, and still on repeat.
        let idle = SshExec::new(&entry("repeat-idle"), &exec_options(ssh)).expect("exec");
        assert!(idle.shutdown().await);
        assert!(idle.shutdown().await);
    }

    /// **Concurrent `shutdown` calls serialize and share one teardown**:
    /// host-removal cleanup racing orderly app quit never runs overlapping
    /// control commands, waits for the active pass instead of returning early,
    /// and observes the finished pass's exact confirmation result.
    #[tokio::test]
    async fn concurrent_shutdown_calls_share_one_teardown_and_result() {
        let dir = tempfile::tempdir().expect("tempdir");
        // 1. Confirmed slow `-O exit`: second caller arrives mid-teardown,
        //    waits on `shutdown_lock`, runs zero extra `-O exit` commands, and
        //    both observe `true`.
        let log = dir.path().join("slow-exit.log");
        let slow_ssh = write_staged_script(
            dir.path(),
            "slow-confirm-ssh",
            &format!(
                r#"#!/bin/sh
ctl=""
op=""
prev=""
for a in "$@"; do
  case "$prev" in
    -S) ctl="$a" ;;
    -O) op="$a" ;;
  esac
  prev="$a"
done
if [ -n "$op" ]; then
  printf '%s\n' "$op" >> "{log}"
  if [ "$op" = "exit" ]; then
    sleep 0.3
    rm -f "$ctl"
    exit 0
  fi
  if [ "$op" = "check" ]; then
    if [ -e "$ctl" ]; then
      echo "Master running (pid=12345)" >&2
      exit 0
    fi
    echo "Control socket connect($ctl): No such file or directory" >&2
    exit 255
  fi
fi
touch "$ctl"
exit 0
"#,
                log = log.display()
            ),
        );
        settle_exec(&slow_ssh, &["-O", "check"]);
        let _ = std::fs::remove_file(&log);

        let confirming = Arc::new(
            SshExec::new(&entry("concurrent-confirm"), &exec_options(slow_ssh)).expect("exec"),
        );
        let outcome = first_exec(&confirming).await;
        assert!(
            matches!(outcome, Outcome::Exec { exit: Some(0), .. }),
            "{outcome:?}"
        );
        let first = tokio::spawn({
            let exec = Arc::clone(&confirming);
            async move { exec.shutdown().await }
        });
        tokio::time::sleep(Duration::from_millis(50)).await;
        assert!(
            !first.is_finished(),
            "first shutdown must still hold the lock during slow -O exit"
        );
        let wait_started = std::time::Instant::now();
        let second = confirming.shutdown().await;
        let wait_elapsed = wait_started.elapsed();
        let first = first.await.expect("first shutdown task");
        assert!(first && second, "both callers must observe confirmed=true");
        assert!(
            wait_elapsed >= Duration::from_millis(150),
            "second caller must wait for active pass rather than returning early (took {wait_elapsed:?})"
        );
        let ops: Vec<String> = std::fs::read_to_string(&log)
            .expect("log")
            .lines()
            .map(String::from)
            .collect();
        assert_eq!(
            ops.iter().filter(|op| op.as_str() == "exit").count(),
            1,
            "concurrent shutdowns must run exactly one -O exit, got {ops:?}"
        );

        // 2. Unconfirmed decoy: second caller arrives mid-teardown, waits for
        //    the active pass to finish (does not return an early `false`), and
        //    both observe `false`.
        let ssh = write_decoy_ssh(dir.path());
        let decoys = FakeMasters::default();
        let exec = Arc::new(
            SshExec::new(&entry("concurrent-shutdown"), &exec_options(ssh)).expect("exec"),
        );
        let _kept = decoys.arm(&exec);
        let outcome = first_exec(&exec).await;
        assert!(
            matches!(outcome, Outcome::Exec { exit: Some(0), .. }),
            "{outcome:?}"
        );
        let first = tokio::spawn({
            let exec = Arc::clone(&exec);
            async move { exec.shutdown().await }
        });
        tokio::time::sleep(Duration::from_millis(100)).await;
        assert!(
            !first.is_finished(),
            "decoy shutdown must still be running when waiter arrives"
        );
        let wait_started = std::time::Instant::now();
        let second = exec.shutdown().await;
        let wait_elapsed = wait_started.elapsed();
        let first = first.await.expect("first decoy shutdown task");
        assert!(
            !first && !second,
            "both callers must observe the same unconfirmed result"
        );
        assert!(exec.exited.load(Ordering::SeqCst));
        assert!(
            wait_elapsed >= Duration::from_millis(500),
            "second caller must wait for active decoy pass rather than timing out early (took {wait_elapsed:?})"
        );
        let decoy_exits = std::fs::read_to_string(format!("{}.exits", exec.ctl_path.display()))
            .expect("decoy exits log");
        assert_eq!(
            decoy_exits.lines().count(),
            2,
            "one teardown (initial -O exit + retry) should run, never a second teardown: {decoy_exits:?}"
        );
    }

    /// **Only ssh's own "no master" answer is Gone; a check killed before it
    /// answers is UNCERTAIN, and the retry runs** (C3 round 5). The
    /// classification, over fake checks, then the shutdown path: a check that
    /// `kill -9`s itself reads `Uncertain` (twice), the master is reported
    /// unconfirmed, and the retried `-O exit` runs — a second `exit` in the
    /// log.
    #[tokio::test]
    async fn a_check_killed_before_it_answers_is_uncertain_and_the_retry_runs() {
        let dir = tempfile::tempdir().expect("tempdir");
        let log = dir.path().join("control.log");
        let fake = |name: &str, check: &str| {
            write_staged_script(
                dir.path(),
                name,
                &format!(
                    "#!/bin/sh\nop=\nprev=\nctl=\nwant=0\nfor arg in \"$@\"; do\n    if [ \"$want\" -eq 1 ]; then ctl=\"$arg\"; want=0; fi\n    if [ \"$arg\" = \"-S\" ]; then want=1; fi\n    if [ \"$prev\" = \"-O\" ]; then op=\"$arg\"; fi\n    prev=\"$arg\"\ndone\n\
                     case \"$op\" in\n  exit) printf 'exit\\n' >> '{log}'; exit 0 ;;\n  check) {check} ;;\nesac\nexit 0\n",
                    log = log.display()
                ),
            )
        };
        let killed = fake("killed-check", "kill -9 $$");
        let cases = [
            (killed.clone(), MasterCheck::Uncertain),
            (
                fake(
                    "absent-check",
                    "printf 'Control socket connect(%s): No such file or directory\\r\\n' \"$ctl\" >&2; exit 255",
                ),
                MasterCheck::Gone,
            ),
            (
                fake(
                    "refused-check",
                    "printf 'Control socket connect(%s): Connection refused\\r\\n' \"$ctl\" >&2; exit 255",
                ),
                MasterCheck::Gone,
            ),
            (
                fake(
                    "no-path-check",
                    "printf 'No ControlPath specified for \"-O\" command\\r\\n' >&2; exit 255",
                ),
                MasterCheck::Gone,
            ),
            (
                fake(
                    "other-255-check",
                    "printf 'ssh: Could not resolve hostname x\\r\\n' >&2; exit 255",
                ),
                MasterCheck::Uncertain,
            ),
            (fake("odd-check", "exit 1"), MasterCheck::Uncertain),
            // A prefix of ssh's wording is not its wording.
            (
                fake(
                    "decoy-no-path-check",
                    "printf 'No ControlPath specified: unexpected failure\\r\\n' >&2; exit 255",
                ),
                MasterCheck::Uncertain,
            ),
            // ssh's wording, for somebody else's control path.
            (
                fake(
                    "other-path-check",
                    "printf 'Control socket connect(/x/c): No such file or directory\\r\\n' >&2; exit 255",
                ),
                MasterCheck::Uncertain,
            ),
        ];
        let mut exec =
            SshExec::new(&entry("checked"), &exec_options(killed.clone())).expect("exec");
        std::fs::write(&exec.ctl_path, "").expect("a control path to check");
        for (ssh, want) in cases {
            exec.ssh_bin = ssh.clone();
            let deadline = tokio::time::Instant::now() + Duration::from_secs(5);
            assert_eq!(exec.check_master(deadline).await, want, "{}", ssh.display());
        }

        // A control path whose lookup fails (EACCES under a 0000 directory) is
        // no answer, not "missing" — skipped as root, which ignores the mode.
        // SAFETY: geteuid has no preconditions.
        if unsafe { libc::geteuid() } != 0 {
            use std::os::unix::fs::PermissionsExt as _;
            let locked = dir.path().join("locked");
            std::fs::create_dir(&locked).expect("mkdir");
            std::fs::set_permissions(&locked, std::fs::Permissions::from_mode(0o000))
                .expect("chmod");
            let ctl = std::mem::replace(&mut exec.ctl_path, locked.join("c"));
            let deadline = tokio::time::Instant::now() + Duration::from_secs(5);
            let unreadable = exec.check_master(deadline).await;
            exec.ctl_path = ctl;
            std::fs::set_permissions(&locked, std::fs::Permissions::from_mode(0o700))
                .expect("chmod");
            assert_eq!(
                unreadable,
                MasterCheck::Uncertain,
                "an EACCES lookup read as missing"
            );
        }

        exec.ssh_bin = killed;
        let ended = exec.shutdown().await;
        assert!(
            !ended,
            "a check killed before it answered confirmed the master"
        );
        let exits = std::fs::read_to_string(&log).unwrap_or_default();
        assert_eq!(
            exits.lines().count(),
            2,
            "its -O exit and the retry an unconfirmed master gets: {exits}"
        );
        assert!(
            exec.exited.load(Ordering::SeqCst),
            "its drop does nothing more"
        );
    }

    /// **A step's exit counts only once its watcher PUBLISHED it** (F8): a
    /// watcher gone without a report — its task cancelled, a runtime going
    /// down — is not an exit, so the drain never counts it as one.
    #[tokio::test]
    async fn a_steps_exit_counts_only_once_published() {
        let (report, status) = tokio::sync::watch::channel(None);
        let (_code_tx, code) = tokio::sync::watch::channel(None);
        let child = RunChild {
            pid: None,
            status,
            code,
            kill: std::sync::Mutex::new(None),
        };
        drop(report);
        assert!(
            !child.exited(Duration::from_millis(100)).await,
            "a watcher that never reported was counted as an exit"
        );
        assert!(!child.done());
    }

    /// **A `wait()` that failed is an UNKNOWN exit, not an exit** (R2-5): the
    /// watcher is done (nothing more will be learned, so the registry lets the
    /// entry go), but the drain does not count it as seen, and the step has no
    /// exit code.
    #[tokio::test]
    async fn a_failed_wait_is_an_unknown_exit_not_a_seen_one() {
        let (report, status) = tokio::sync::watch::channel(None);
        let (_code_tx, code) = tokio::sync::watch::channel(None);
        let child = RunChild {
            pid: Some(4242),
            status,
            code,
            kill: std::sync::Mutex::new(None),
        };
        report.send(Some(RunExit::Unknown)).expect("a receiver");
        assert!(
            !child.exited(Duration::from_millis(100)).await,
            "an unknown exit was counted as seen"
        );
        assert!(child.done(), "the watcher is finished");
        assert_eq!(child.wait().await, None);
        assert_eq!(ChildExit::pid(&child), Some(4242));
        report
            .send(Some(RunExit::Reaped(Some(0))))
            .expect("a receiver");
        assert!(child.exited(Duration::from_millis(100)).await, "a reap is");
    }

    /// **A step whose future is dropped is killed AND its exit seen** (F8): the
    /// registry keeps the entry until the watcher has reaped the child, so the
    /// drain never counts a cancellation as an exit.
    #[tokio::test]
    async fn a_cancelled_steps_child_is_killed_and_its_exit_seen() {
        let dir = tempfile::tempdir().expect("tempdir");
        let ssh = write_exec_ssh(dir.path(), &[("PATH", "/usr/bin:/bin".to_string())]);
        let pidfile = dir.path().join("step.pid");
        let gate = SpawnGate::new();
        let mut options = exec_options(ssh);
        options.spawn_gate = Some(gate.clone());
        let exec = Arc::new(SshExec::new(&entry("cancelled"), &options).expect("exec"));

        let running = Arc::clone(&exec);
        let command = format!("printf '%s' $$ > '{}'; exec sleep 30", pidfile.display());
        let step = tokio::spawn(async move {
            running
                .run(&command, Stdin::Empty, Duration::from_secs(60), 1024, false)
                .await
        });
        let deadline = tokio::time::Instant::now() + Duration::from_secs(10);
        let pid: i32 = loop {
            if let Some(pid) = std::fs::read_to_string(&pidfile)
                .ok()
                .and_then(|text| text.trim().parse().ok())
            {
                break pid;
            }
            assert!(
                tokio::time::Instant::now() < deadline,
                "the step never started"
            );
            tokio::time::sleep(Duration::from_millis(5)).await;
        };
        assert_eq!(gate.registered_exits(), 1);

        step.abort();
        let _ = step.await;
        let deadline = tokio::time::Instant::now() + Duration::from_secs(3);
        while gate.registered_exits() > 0 && tokio::time::Instant::now() < deadline {
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
        assert_eq!(
            gate.registered_exits(),
            0,
            "the cancelled step's exit was never seen"
        );
        assert!(
            !pid_exists(pid),
            "the cancelled step's child {pid} survived"
        );
    }

    /// **Medium 1 teardown barrier**: once [`SshExec::shutdown`] has run on a
    /// detached runner, a surviving `Arc<SshExec>` holder can no longer spawn
    /// `ssh` via either `spawn_duplex` or `run` (cannot reopen a master after
    /// cleanup confirmed).
    #[tokio::test]
    async fn an_ssh_exec_refuses_new_spawns_after_shutdown() {
        let dir = tempfile::tempdir().expect("tempdir");
        let log = dir.path().join("ssh.log");
        let ssh = dir.path().join("recording-ssh");
        write_exec(
            &ssh,
            &format!(
                "#!/bin/sh\nprintf 'ran\\n' >> '{}'\nexit 0\n",
                log.display()
            ),
        );
        let exec =
            Arc::new(SshExec::new(&entry("post-shutdown"), &exec_options(ssh)).expect("exec"));
        assert!(exec.shutdown().await, "idle exec shutdown confirms");

        let duplex_err = exec
            .spawn_duplex("true")
            .await
            .expect_err("spawn_duplex must be refused after shutdown");
        assert!(
            duplex_err.to_string().contains("shutting_down"),
            "unexpected duplex error: {duplex_err}"
        );
        let outcome = exec
            .run("true", Stdin::Empty, Duration::from_secs(5), 1024, false)
            .await;
        match outcome {
            Outcome::Exec {
                exit, stderr_tail, ..
            } => {
                assert!(exit.is_none(), "no ssh child should run after shutdown");
                assert!(
                    stderr_tail.contains("shutting_down"),
                    "unexpected run error: {stderr_tail}"
                );
            }
            other => panic!("unexpected outcome: {other:?}"),
        }
        assert!(
            !log.exists(),
            "zero ssh processes may spawn after SshExec::shutdown"
        );
    }
}
