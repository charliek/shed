//! The shed-core-backed data layer shared by every client: it owns one HTTP
//! client per configured server (+ a create store) and performs the reads,
//! lifecycle actions, and creates. In test mode every client is pointed at the
//! single mock base URL (hermetic).
//!
//! Env-agnostic: [`from_env_parts`](Backend::from_env_parts) takes the resolved
//! `(test_mode, mock_base_url, config_path)` rather than a client's `SHED_*_` env
//! struct, so the GTK + Tauri clients share one implementation.

use std::collections::{HashMap, HashSet};
use std::path::Path;
use std::sync::Arc;

use tokio::runtime::Handle;

use shed_core::config::AuthMode;
use shed_core::config::ShedConfig;
use shed_core::create::{CreateProgress, CreateStore};
use shed_core::http::{new_request_id, ApiFailure, Client, ShedError, SourceError};
use shed_core::models::{
    display_source_text, CloudUsage, CreateShedRequest, Shed, ShedStatus, SourceDocument,
    SourceUnbound, SystemDiskUsage, MAX_EXTEND_HOURS, SOURCE_TEXT_MAX_BYTES,
};
use shed_core::terminal::{self, TerminalCommand};
use shed_core::token::{ControlTokenProvider, TokenMinter};

use crate::auth_modes::AuthModeRegistry;
use crate::extend::{incarnation, lease_end, ExtendBook, NotAdmitted, UnknownExtend};

/// The code [`Backend::extend`] refuses hours outside 1 to [`MAX_EXTEND_HOURS`] with,
/// before anything is sent: the IPC vocabulary's `bad_request`.
pub const EXTEND_BAD_HOURS: &str = "bad_request";

pub struct Backend {
    /// (server_name, client) — shed-core stamps each shed's `host` with the name.
    clients: Vec<(String, Client)>,
    /// (server_name, ssh host+port) for `terminal.preview`, from config. Built for
    /// EVERY configured server (not the client-filtered set): SSH is independent of
    /// the HTTP client, and unlike the HTTP path it's never mock-redirected.
    ssh_targets: Vec<(String, SshTarget)>,
    /// The config's `default_server`, used to resolve host-less lifecycle/create
    /// ops (`ShedConfig` sorts servers by name, so "first" is not the default).
    default_server: Option<String>,
    /// Pull-based store of in-flight creates (the pure shed-core orchestration).
    creates: CreateStore,
    /// Each cloud shed's extend in flight or with an unknown outcome
    /// ([`crate::extend`]).
    extends: ExtendBook,
}

/// A server's SSH endpoint (from config) — where `terminal.preview` points ssh.
struct SshTarget {
    host: String,
    port: u16,
    /// The entry's `identity_file` as config.yaml holds it ("" for none), checked at each
    /// use before it reaches an argv.
    identity_file: String,
    /// The entry's refusal for SSH, as its HTTP client's ([`entry_refusal`]): an entry
    /// the reader did not read says how to repair it; one in no mode this client uses
    /// (plan 047 U2) is refused for its mode. Nothing is dialled.
    refusal: Option<String>,
}

/// Everything `shed-app::rc` needs to build the RC ssh argv for one shed, resolved
/// from config here — so `RcService` never couples to `Backend`. `server_name`
/// (= `Shed.host`, the config server name) backs the `--target shed:<shed>@<server>`
/// arg; `known_hosts` pins the server's key (`~/.shed/known_hosts`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RcTarget {
    pub server_name: String,
    pub ssh_host: String,
    pub ssh_port: u16,
    pub known_hosts: String,
}

impl Backend {
    /// Build from a client's resolved env parts: load the config file, then
    /// construct the per-server clients.
    ///
    /// Hermeticity: test mode must have a mock to redirect every client to; a
    /// partial test env (`test_mode` without `mock_base_url`) builds NO clients
    /// rather than dialing the developer's real hosts.
    pub fn from_env_parts(
        test_mode: bool,
        mock_base_url: Option<&str>,
        config_path: &Path,
    ) -> Self {
        Self::from_env_parts_with_minter(
            test_mode,
            mock_base_url,
            config_path,
            None,
            &HashSet::new(),
        )
    }

    /// As [`from_env_parts`](Self::from_env_parts), but threads a control-token
    /// `minter` (the desktop's `shed-source` SSH-bootstrap minter) into every non-mock
    /// `auth_mode: mtls` server's client, so it mints/refreshes its control certificate
    /// through it and fails closed on a mint failure (F6). Without one, an mtls entry is
    /// refused.
    ///
    /// `unreachable_hosts` is a TEST-ONLY per-host down simulation consulted only in
    /// the mock arm (see [`from_config_with_minter`](Self::from_config_with_minter)).
    pub fn from_env_parts_with_minter(
        test_mode: bool,
        mock_base_url: Option<&str>,
        config_path: &Path,
        minter: Option<&Arc<dyn TokenMinter>>,
        unreachable_hosts: &HashSet<String>,
    ) -> Self {
        Self::from_env_parts_with_credentials(
            test_mode,
            mock_base_url,
            config_path,
            minter,
            None,
            unreachable_hosts,
        )
    }

    /// As [`from_env_parts_with_minter`](Self::from_env_parts_with_minter), but
    /// also SEEDS `modes` from the config's `auth_mode` entries and attaches it
    /// as the [`CredentialObserver`] of every provider it builds (plan 002 §7 P1
    /// / P5), so a certificate adopted marks its `mtls` entry learned.
    ///
    /// The registry is passed in rather than returned because the desktop builds it
    /// before the Backend and reports it (`hosts.auth`) on its own.
    pub fn from_env_parts_with_credentials(
        test_mode: bool,
        mock_base_url: Option<&str>,
        config_path: &Path,
        minter: Option<&Arc<dyn TokenMinter>>,
        modes: Option<&Arc<AuthModeRegistry>>,
        unreachable_hosts: &HashSet<String>,
    ) -> Self {
        // The mock URL (either form, `crate::mock_url_for`) is a test-mode seam: outside
        // test mode it is ignored, so a stray variable never redirects a real client.
        let mock_base_url = if test_mode { mock_base_url } else { None };
        if test_mode && mock_base_url.is_none() {
            return Self {
                clients: Vec::new(),
                ssh_targets: Vec::new(),
                default_server: None,
                creates: CreateStore::new(),
                extends: ExtendBook::default(),
            };
        }
        let config = ShedConfig::load(&config_path.to_string_lossy());
        // A file the reader refuses whole (plan 037 A8) lists no server; the app's log says
        // why.
        if let Some(reason) = &config.refused {
            tracing::warn!(
                path = %config_path.display(),
                "config.yaml is not read, so no server is listed: {reason}"
            );
        }
        if let Some(modes) = modes {
            modes.seed_from_config(&config);
        }
        Self::from_config_with_credentials(&config, mock_base_url, minter, modes, unreachable_hosts)
    }

    /// Build clients from an already-parsed config. When `mock_base_url` is set
    /// (test mode) every server is redirected to a hermetic mock — the one it names,
    /// or the server's own override in it ([`crate::mock_url_for`]) — plain HTTP, no
    /// pin, no credential, so no real host is touched. An entry in no mode this client
    /// uses is refused there too.
    pub fn from_config(config: &ShedConfig, mock_base_url: Option<&str>) -> Self {
        Self::from_config_with_minter(config, mock_base_url, None, &HashSet::new())
    }

    /// As [`from_config`](Self::from_config), but threads a control-certificate
    /// `minter` into every non-mock `auth_mode: mtls` server (see
    /// [`from_env_parts_with_minter`](Self::from_env_parts_with_minter)). The mock
    /// path never gets a minter (hermetic — a credential-less mock).
    ///
    /// `unreachable_hosts` is a TEST-ONLY per-host down simulation: in the mock arm
    /// a server whose NAME is in the set is pointed at a closed port
    /// (`http://127.0.0.1:1`, a fast deterministic ECONNREFUSED) instead of the
    /// mock, so the harness can exercise the per-host error row end-to-end.
    /// Mock-mode-only by construction — the production `None` arm never consults it.
    pub fn from_config_with_minter(
        config: &ShedConfig,
        mock_base_url: Option<&str>,
        minter: Option<&Arc<dyn TokenMinter>>,
        unreachable_hosts: &HashSet<String>,
    ) -> Self {
        Self::from_config_with_credentials(config, mock_base_url, minter, None, unreachable_hosts)
    }

    /// As [`from_config_with_minter`](Self::from_config_with_minter), but
    /// attaches `modes` as each provider's [`CredentialObserver`] so the mode
    /// the core ADOPTS is learned (in memory — this client persists nothing).
    pub fn from_config_with_credentials(
        config: &ShedConfig,
        mock_base_url: Option<&str>,
        minter: Option<&Arc<dyn TokenMinter>>,
        modes: Option<&Arc<AuthModeRegistry>>,
        unreachable_hosts: &HashSet<String>,
    ) -> Self {
        let clients = config
            .servers
            .iter()
            .filter_map(|s| {
                let client =
                    Self::client_for_entry(s, mock_base_url, minter, modes, unreachable_hosts)
                        .ok()?;
                Some((s.name.clone(), client))
            })
            .collect();
        let ssh_targets = config
            .servers
            .iter()
            .map(|s| {
                (
                    s.name.clone(),
                    SshTarget {
                        host: s.host.clone(),
                        port: s.ssh_port,
                        identity_file: s.identity_file.clone(),
                        refusal: entry_refusal(s),
                    },
                )
            })
            .collect();
        Self {
            clients,
            ssh_targets,
            default_server: config.default_server.clone(),
            creates: CreateStore::new(),
            extends: ExtendBook::default(),
        }
    }

    /// One entry's client (plan 047 §2). The entry's mode decides it, in mock mode too:
    /// an entry in no mode this client uses is [`Client::refused`] with its refusal and
    /// nothing is dialled; `open` presents nothing and never mints; `mtls` mints its
    /// control certificate through `minter` (none: refused). An `Err` leaves the server
    /// out, as a pin on a non-https URL always has.
    fn client_for_entry(
        s: &shed_core::config::ShedServerEntry,
        mock_base_url: Option<&str>,
        minter: Option<&Arc<dyn TokenMinter>>,
        modes: Option<&Arc<AuthModeRegistry>>,
        unreachable_hosts: &HashSet<String>,
    ) -> Result<Client, ShedError> {
        let name = s.name.clone();
        // An entry the config reader did not read at all (plan 037 A8: a line in it is
        // not a plain `key: value`, or its host is null) has no host to trust: its
        // client sends nothing anywhere, and every request is the refusal, so the entry
        // is still listed and says why.
        if let Some(refusal) = entry_refusal(s) {
            return Client::refused(name, refusal);
        }
        let mode = match s.auth_mode() {
            Ok(mode) => mode,
            Err(refusal) => return Client::refused(name, refusal),
        };
        if let Some(mock) = mock_base_url {
            let url = if unreachable_hosts.contains(&s.name) {
                "http://127.0.0.1:1".to_string()
            } else {
                crate::mock_url::mock_url_for(mock, &s.name)
            };
            return Client::new(url, name, None, None);
        }
        // A pin on a non-https URL fails closed in Client::new → that server is skipped
        // rather than sent plaintext.
        let r = s.resolved_endpoint();
        let pin = (!r.pin.is_empty()).then_some(r.pin);
        match mode {
            AuthMode::Open => Client::new(r.base_url, name, pin, None),
            AuthMode::Mtls => {
                let Some(m) = minter else {
                    return Client::refused(
                        name,
                        format!(
                            "server {}: an auth.mode: mtls entry needs a client certificate, \
                             and this client cannot enrol one",
                            shed_core::token::display_server_name(&s.name)
                        ),
                    );
                };
                // An entry whose `identity_file` cannot be used (its value breaks the
                // rule, or the reader could not read it exactly): the client's every
                // credential is that refusal and nothing is minted (plan 037 A8).
                let provider = match identity_refusal(s) {
                    Some(refusal) => ControlTokenProvider::new(
                        s.name.clone(),
                        Arc::new(RefusingMinter(refusal)) as Arc<dyn TokenMinter>,
                    ),
                    // Held to the entry's `user`: a certificate issued for another named
                    // user, or one that names none, is refused (plan 037 §3.2.2). The
                    // entry is read once, at start; a changed `user` needs a restart.
                    None => {
                        let held_user = (!s.user.is_empty()).then(|| s.user.clone());
                        let p = ControlTokenProvider::new(s.name.clone(), Arc::clone(m))
                            .with_held_user(held_user);
                        // Bound to the server this entry names now (review sol 6).
                        match modes {
                            Some(modes) => p.with_observer(modes.observer_for(s)),
                            None => p,
                        }
                    }
                };
                // An mtls entry without a pinned https URL is refused by name rather
                // than left out: a certificate is never presented without a pin.
                Client::with_provider(r.base_url, name.clone(), pin, Arc::new(provider))
                    .or_else(|e| Client::refused(name, e.to_string()))
            }
        }
    }

    /// Resolve a client by host name; a host-less op targets the config's
    /// `default_server`, falling back to the first configured host.
    fn client_for(&self, host: Option<&str>) -> Result<&Client, ShedError> {
        resolve(&self.clients, self.default_server.as_deref(), host)
            .ok_or_else(|| no_configured_host(host))
    }

    /// Fan `call` out across every configured host concurrently, tagging each
    /// result with its server name. `join_all` so a slow/down host never
    /// serializes the others (each bounded by shed-core's per-request timeout).
    /// The shared plumbing behind `refresh`/`system_df`/`sources` — each
    /// caller decides whether a per-host `Err` is rolled up, kept as an error
    /// row, or dropped.
    async fn per_host<T>(
        &self,
        call: impl AsyncFn(&Client) -> Result<T, ShedError>,
    ) -> Vec<(String, Result<T, ShedError>)> {
        let call = &call;
        let fetches = self
            .clients
            .iter()
            .map(|(name, c)| async move { (name.clone(), call(c).await) });
        futures::future::join_all(fetches)
            .await
            .into_iter()
            .collect()
    }

    /// Fetch sheds from every configured host concurrently (host-stamped by
    /// shed-core). `join_all` so a slow/down host doesn't serialize the others —
    /// each is bounded by shed-core's per-request timeout. A per-host failure is
    /// dropped rather than blanking the whole dashboard; surfacing per-host errors
    /// is A1a-add (the reachability rollup).
    pub async fn list_sheds(&self) -> Vec<Shed> {
        let fetches = self.clients.iter().map(|(_, client)| client.list_sheds());
        futures::future::join_all(fetches)
            .await
            .into_iter()
            .filter_map(Result::ok)
            .flatten()
            .collect()
    }

    /// The configured server names with a working client — i.e. the hosts a
    /// create/lifecycle op can target (the New-Shed dialog's host picker), even
    /// ones that have no sheds yet.
    pub fn host_names(&self) -> Vec<String> {
        self.clients.iter().map(|(name, _)| name.clone()).collect()
    }

    /// Every configured host paired with its read client.
    ///
    /// For the long-lived per-host SUBSCRIBERS (the live-activity SSE watcher),
    /// which need a client each and outlive any single request. `Client` clones
    /// cheaply — the transport and token cache are Arc-backed — so each watcher
    /// owning one shares the same token machinery rather than duplicating it.
    pub fn host_clients(&self) -> Vec<(String, Client)> {
        self.clients
            .iter()
            .map(|(name, c)| (name.clone(), c.clone()))
            .collect()
    }

    // -- lifecycle --------------------------------------------------------

    pub async fn start(&self, host: Option<&str>, name: &str) -> Result<(), ShedError> {
        self.client_for(host)?.start(name).await
    }
    pub async fn stop(&self, host: Option<&str>, name: &str) -> Result<(), ShedError> {
        self.client_for(host)?.stop(name).await
    }
    pub async fn reset(&self, host: Option<&str>, name: &str) -> Result<(), ShedError> {
        self.client_for(host)?.reset(name).await
    }
    pub async fn delete(&self, host: Option<&str>, name: &str) -> Result<(), ShedError> {
        self.client_for(host)?.delete(name).await
    }

    /// Dispatch a lifecycle action by name — the single `start`/`stop`/`reset`/
    /// `delete` string map shared by the clients' `shed.*` IPC ops (and the Tauri
    /// `invoke` command), which each used to hand-roll it. An unrecognized action
    /// is a config error, never a silent fallthrough.
    pub async fn shed_action(
        &self,
        host: Option<&str>,
        name: &str,
        action: &str,
    ) -> Result<(), ShedError> {
        match action {
            "start" => self.start(host, name).await,
            "stop" => self.stop(host, name).await,
            "reset" => self.reset(host, name).await,
            "delete" => self.delete(host, name).await,
            other => Err(ShedError::Config(format!("unknown action: {other}"))),
        }
    }

    /// Move a cloud shed's lease `hours` later (plan 041) and return the shed as its
    /// server answered it. As the other actions, it does not refresh: whoever shows
    /// the rows refreshes after it resolves. A refusal keeps its code and reason
    /// ([`ApiFailure`]).
    ///
    /// `hours` outside 1 to [`MAX_EXTEND_HOURS`] is refused here, never sent:
    /// [`EXTEND_BAD_HOURS`] with no status. This is the one check every shell's
    /// entry point goes through (the Tauri command and the IPC op alike).
    pub async fn extend(
        &self,
        host: Option<&str>,
        name: &str,
        hours: i64,
    ) -> Result<Shed, ApiFailure> {
        let hours = u32::try_from(hours)
            .ok()
            .filter(|h| (1..=MAX_EXTEND_HOURS).contains(&i64::from(*h)))
            .ok_or_else(|| ApiFailure {
                status: None,
                code: EXTEND_BAD_HOURS.to_string(),
                message: format!("hours is a whole number from 1 to {MAX_EXTEND_HOURS}"),
                reason: String::new(),
            })?;
        let (server, client) = resolve_entry(&self.clients, self.default_server.as_deref(), host)
            .ok_or_else(|| ApiFailure::from_shed(&no_configured_host(host)))?;
        // One extend per shed at a time, and none while an earlier one's outcome is
        // unknown: that one is settled by what the listings show (`crate::extend`),
        // never by sending again, so the lease never moves twice.
        let pending = || ApiFailure {
            status: None,
            code: crate::cloud::EXTEND_PENDING.to_string(),
            message: crate::cloud::EXTEND_PENDING_WORDS.to_string(),
            reason: String::new(),
        };
        // The shed's turn is taken before its lease is read, so no other extend of
        // it can move the lease between that read and this send. The turn is given
        // back if this future is dropped before anything is sent, and an extend
        // dropped while it is being sent is recorded as unknown ([`Turn`]).
        self.extends.reserve(server, name).map_err(|_| pending())?;
        let mut turn = Turn {
            book: &self.extends,
            host: server,
            name,
            sending: None,
            done: false,
        };
        // The shed as it is now: its incarnation and its lease's end before the
        // extend, which is how an unknown outcome is later settled. A failed read
        // gives the turn back, sends nothing, and settles nothing. A read during
        // which a listing settled an earlier unknown extend may predate the lease
        // moving, so the shed is read again (at most once: that settling happens
        // once per turn).
        let before = loop {
            let read_at = self.extends.now();
            let read = client.shed_document(name).await.and_then(|doc| {
                let mut shed: Shed = serde_json::from_value(doc)
                    .map_err(|e| ApiFailure::from_shed(&ShedError::Decode(e.to_string())))?;
                shed.host = server.clone();
                Ok(shed)
            });
            let shed = match read {
                Ok(shed) => shed,
                Err(e) => return Err(if turn.release() { pending() } else { e }),
            };
            match self.extends.admit(server, name, &shed, read_at) {
                Ok(()) => break shed,
                Err(NotAdmitted::Reread) => continue,
                Err(NotAdmitted::Busy) => {
                    turn.done = true; // admit put the turn back
                    return Err(pending());
                }
            }
        };
        let request_id = new_request_id();
        let unknown = UnknownExtend {
            incarnation: incarnation(&before),
            hours,
            before: lease_end(&before),
            request_id: request_id.clone(),
            at: 0,
        };
        turn.sending = Some(unknown.clone());
        let out = client
            .extend_with_request_id(name, hours, &request_id)
            .await;
        turn.done = true;
        if !out.unresolved {
            self.extends.finish(server, name, None);
            return out.result;
        }
        self.extends.finish(server, name, Some(unknown));
        out.result.map_err(|e| ApiFailure {
            code: crate::cloud::EXTEND_UNKNOWN.to_string(),
            message: crate::cloud::EXTEND_UNKNOWN_WORDS.to_string(),
            reason: String::new(),
            ..e
        })
    }

    /// The hours of `name`'s extend on `host` whose outcome is not known, if any:
    /// until it settles every extend of the shed is refused unsent.
    pub fn unresolved_extend(&self, host: &str, name: &str) -> Option<u32> {
        self.extends.unknown_hours(host, name)
    }

    /// This backend with another wait before an unmoved lease settles an unknown
    /// extend as not applied ([`crate::extend::EXTEND_SETTLE_S`]): a test
    /// seam.
    pub fn with_extend_settle_s(mut self, secs: i64) -> Self {
        self.extends = std::mem::take(&mut self.extends).with_settle_s(secs);
        self
    }

    /// `host`'s cloud usage (`GET /api/cloud/usage`): the caller's machines and the
    /// organization's against the account service's limits. `host` names a
    /// configured server exactly.
    pub async fn cloud_usage(&self, host: &str) -> Result<CloudUsage, ApiFailure> {
        let client = self
            .client_for(Some(host))
            .map_err(|e| ApiFailure::from_shed(&e))?;
        client.cloud_usage().await
    }

    // -- a shed's network (plan 043 §3.9) ---------------------------------

    /// The configured server `host` (named exactly), as an [`ApiFailure`] when there is
    /// none.
    fn named_client(&self, host: &str) -> Result<&Client, ApiFailure> {
        self.client_for(Some(host))
            .map_err(|e| ApiFailure::from_shed(&e))
    }

    /// `host`'s `/api/info` feature tokens (what it serves; plan 043's
    /// `network_rules` says it has the network routes), read through the bounded reader.
    pub async fn server_features(&self, host: &str) -> Result<Vec<String>, ApiFailure> {
        let client = self.named_client(host)?;
        client.info_bounded().await.map(|i| i.features)
    }

    /// `GET /api/sheds/{name}` on `host`, undecoded: the shed's record as its server sends
    /// it now (an older server's network mode is its `network_profile`).
    pub async fn shed_document(
        &self,
        host: &str,
        name: &str,
    ) -> Result<serde_json::Value, ApiFailure> {
        self.named_client(host)?.shed_document(name).await
    }

    /// `GET /api/sheds/{name}/network` on `host`, for the incarnation `created_at` names.
    pub async fn shed_network(
        &self,
        host: &str,
        name: &str,
        created_at: Option<&str>,
    ) -> Result<shed_core::network::ShedNetwork, ApiFailure> {
        self.named_client(host)?
            .shed_network(name, created_at)
            .await
    }

    /// `GET /api/sheds/{name}/network/log` on `host`: the newest `limit` decisions with
    /// one of `verdicts`, of the incarnation `created_at` names, newest first.
    pub async fn shed_network_log(
        &self,
        host: &str,
        name: &str,
        created_at: Option<&str>,
        verdicts: &[&str],
        limit: Option<u32>,
    ) -> Result<shed_core::network::NetworkLog, ApiFailure> {
        self.named_client(host)?
            .shed_network_log(name, created_at, verdicts, limit)
            .await
    }

    // -- create (on the pure shed-core CreateStore) -----------------------

    /// Start a create on `host`; the SSE stream runs on `rt` in the background.
    /// Returns the id the caller polls via [`create_status`](Self::create_status).
    pub fn create_start(
        &self,
        rt: &Handle,
        host: Option<&str>,
        req: CreateShedRequest,
    ) -> Result<String, ShedError> {
        let client = self.client_for(host)?;
        Ok(self.creates.start(rt, client, req))
    }

    pub fn create_status(&self, id: &str) -> Option<CreateProgress> {
        self.creates.status(id)
    }

    pub fn create_cancel(&self, id: &str) {
        self.creates.cancel(id);
    }

    // -- A1a-add: reachability rollup (additive; GTK ignores it) ----------

    /// Like [`list_sheds`](Self::list_sheds) but ALSO rolls up per-host failures
    /// into a `last_error` summary (`0 → None`, `1 → that error`, `2+ → "N hosts
    /// unreachable"`) — the reachability rollup. Additive:
    /// `list_sheds` keeps its error-dropping contract (GTK uses it and never
    /// surfaces the rollup); the Tauri client surfaces `last_error`.
    pub async fn refresh(&self) -> Reachability {
        let mut sheds = Vec::new();
        let mut host_errors = Vec::new();
        let mut delivery = HashMap::new();
        let mut features = HashMap::new();
        // A server whose rows carry `cloud` (plan 041) has its `/api/info` features
        // read right after its list, on every refresh: never kept, so a server that
        // changes is seen on the next one. One that could not be read is left out:
        // its rows then offer nothing that needs a feature.
        // The listings' mark, taken before any is sent: a listing settles only the
        // unknown outcomes recorded before then (`crate::extend`).
        let mark = self.extends.listing_mark();
        let list = async |c: &Client| {
            let rows = c.list_sheds_with_delivery().await?;
            let host_features = if rows.iter().any(|(s, _)| s.cloud.is_some()) {
                c.info().await.ok().map(|i| i.features)
            } else {
                None
            };
            Ok::<_, ShedError>((rows, host_features))
        };
        for (name, result) in self.per_host(list).await {
            match result {
                Ok((rows, host_features)) => {
                    // A listing that answered settles what it shows of an extend
                    // whose outcome was unknown; a failed one settles nothing.
                    let listed: Vec<Shed> = rows.iter().map(|(s, _)| s.clone()).collect();
                    self.extends.observe(&name, &listed, mark);
                    if let Some(f) = host_features {
                        features.insert(name, f);
                    }
                    for (s, d) in rows {
                        if let Some(d) = d {
                            delivery.insert((s.host.clone(), s.name.clone()), d);
                        }
                        sheds.push(s);
                    }
                }
                Err(e) => host_errors.push(HostFailure::from_error(&name, &e)),
            }
        }
        let last_error = match host_errors.as_slice() {
            [] => None,
            [only] => Some(only.summary.clone()),
            many => Some(format!("{} hosts unreachable", many.len())),
        };
        let extend_unresolved = self.extends.snapshot();
        Reachability {
            sheds,
            last_error,
            host_errors,
            delivery,
            features,
            extend_unresolved,
        }
    }

    /// Per-host disk usage (`GET /api/system/df`) for the System pane. Unlike
    /// `list_sheds`, a per-host failure is KEPT as an error row (the pane shows
    /// which host is unreachable + why). Concurrent.
    pub async fn system_df(&self) -> Vec<HostDiskUsage> {
        self.per_host(async |c: &Client| c.system_df().await)
            .await
            .into_iter()
            .map(|(host, result)| match result {
                Ok(usage) => HostDiskUsage {
                    host,
                    usage: Some(usage),
                    error: None,
                },
                Err(e) => HostDiskUsage {
                    host,
                    usage: None,
                    error: Some(e.to_string()),
                },
            })
            .collect()
    }

    // -- credential sources (plan 035 §3.4) -------------------------------

    /// Per-host credential source (`GET /api/sources`): which machine answers for this
    /// user on each configured server. Like [`system_df`](Self::system_df), a per-host
    /// failure is KEPT as an error row; a server older than the route is a row with
    /// `supported: false` and no error. `this_machine` is this machine's id when known,
    /// so each row can say whether the source is the machine the caller runs on.
    /// Concurrent.
    pub async fn source_status(&self, this_machine: Option<&str>) -> Vec<HostSource> {
        self.per_host(async |c: &Client| Ok(c.source_status().await))
            .await
            .into_iter()
            .map(|(host, result)| match result {
                Ok(Ok(doc)) => HostSource::from_document(host, &doc, this_machine),
                Ok(Err(e)) => HostSource::from_error(host, &e),
                Err(e) => HostSource::from_error(host, &SourceError::Shed(e)),
            })
            .collect()
    }

    /// Make `machine_id` the machine that answers for this user on `host`
    /// (`POST /api/sources/use`), and return that host's row as the server answered it.
    /// `host` names a configured server exactly; there is no default for a move.
    pub async fn source_use(
        &self,
        host: &str,
        machine_id: &str,
    ) -> Result<HostSource, SourceError> {
        let client = resolve(&self.clients, None, Some(host))
            .ok_or_else(|| SourceError::Shed(no_configured_host(Some(host))))?;
        let doc = client.source_use(machine_id).await?;
        Ok(HostSource::from_document(
            host.to_string(),
            &doc,
            Some(machine_id),
        ))
    }

    /// Clear this user's credential source on `host` (`POST /api/sources/unbind`): the
    /// server forgets the binding and the machines it remembered, and ends the user's
    /// streams. `host` names a configured server exactly.
    pub async fn source_unbind(&self, host: &str) -> Result<SourceUnbound, SourceError> {
        let client = resolve(&self.clients, None, Some(host))
            .ok_or_else(|| SourceError::Shed(no_configured_host(Some(host))))?;
        client.source_unbind().await
    }

    // -- terminal (A1c-2) -------------------------------------------------

    /// Resolve the ssh command that opens a shell in `shed` on `host` (host-less →
    /// default server), pinning the server's key in `~/.shed/known_hosts`. A pure
    /// build, NO spawn — backs `terminal.preview`; the preset openers are the
    /// clients' platform-specific job.
    pub fn terminal_preview(
        &self,
        host: Option<&str>,
        shed: &str,
        session: Option<&str>,
    ) -> Result<TerminalCommand, ShedError> {
        let (name, target) = resolve_entry(&self.ssh_targets, self.default_server.as_deref(), host)
            .ok_or_else(|| no_configured_host(host))?;
        if let Some(refusal) = &target.refusal {
            return Err(ShedError::Config(refusal.clone()));
        }
        // The entry's own SSH key, checked now (its value, and the file is a regular
        // file): one that cannot be used never reaches an argv (plan 037 A8, the Go
        // CLI's `baseSSHArgs`).
        let identity = shed_core::identityfile::identity_file_args(name, &target.identity_file)
            .map_err(|e| ShedError::Config(e.to_string()))?;
        Ok(terminal::ssh_command_with_identity(
            shed,
            &target.host,
            target.port,
            &shed_core::config::known_hosts_path(),
            &identity,
            session,
        ))
    }

    // -- RC targets (B2.2) — resolved here so `shed-app::rc::RcService` never
    //    couples to `Backend`; the ipc layer passes these into launch()/list(). --

    /// The RC ssh target for a single op (launch/kill) — host-less → default →
    /// first, the same resolution as `terminal.preview`. It carries the resolved
    /// server *name* (for the `--target shed:<shed>@<server>` arg) and the
    /// `known_hosts` path.
    pub fn resolve_rc_target(&self, host: Option<&str>) -> Result<RcTarget, ShedError> {
        let (name, target) = resolve_entry(&self.ssh_targets, self.default_server.as_deref(), host)
            .ok_or_else(|| no_configured_host(host))?;
        if let Some(refusal) = &target.refusal {
            return Err(ShedError::Config(refusal.clone()));
        }
        Ok(RcTarget {
            server_name: name.clone(),
            ssh_host: target.host.clone(),
            ssh_port: target.port,
            known_hosts: shed_core::config::known_hosts_path(),
        })
    }

    /// The RC ssh targets for every RUNNING shed (optionally filtered by
    /// host/shed) — what `rc.list` fans out over. Pairs each running shed with the
    /// resolved ssh endpoint of its host, so `RcService::list` can probe them all
    /// without touching `Backend`.
    pub async fn rc_targets(
        &self,
        host: Option<&str>,
        shed: Option<&str>,
    ) -> Vec<(Shed, RcTarget)> {
        self.list_sheds()
            .await
            .into_iter()
            .filter(|s| {
                s.status == ShedStatus::Running
                    && host.is_none_or(|h| s.host == h)
                    && shed.is_none_or(|n| s.name == n)
            })
            .filter_map(|s| self.resolve_rc_target(Some(&s.host)).ok().map(|t| (s, t)))
            .collect()
    }
}

/// Resolve a `(name, T)` entry by host name: an explicit host matches by name; a
/// host-less op prefers `default_server`, else the first entry. Shared by
/// `client_for` (HTTP), `terminal_preview` (SSH — it needs the server *name* for an
/// identity-file refusal), and `resolve_rc_target` (RC — it needs the resolved server
/// *name* too, for the `--target` arg).
/// An extend's turn ([`ExtendBook::reserve`]) while [`Backend::extend`] holds it:
/// if its future is dropped, a turn whose extend was not sent is given back, and one
/// whose extend was being sent (`sending`) is recorded as an unknown outcome, since
/// the send may have been acted on. `done` once the extend took care of it.
struct Turn<'a> {
    book: &'a ExtendBook,
    host: &'a str,
    name: &'a str,
    sending: Option<UnknownExtend>,
    done: bool,
}

impl Turn<'_> {
    /// Give the turn back, nothing sent ([`ExtendBook::release`]).
    fn release(&mut self) -> bool {
        self.done = true;
        self.book.release(self.host, self.name)
    }
}

impl Drop for Turn<'_> {
    fn drop(&mut self) {
        if self.done {
            return;
        }
        match self.sending.take() {
            Some(u) => self.book.finish(self.host, self.name, Some(u)),
            None => {
                self.book.release(self.host, self.name);
            }
        }
    }
}

fn resolve_entry<'a, T>(
    items: &'a [(String, T)],
    default_server: Option<&str>,
    host: Option<&str>,
) -> Option<&'a (String, T)> {
    let by_name = |n: &str| items.iter().find(|(name, _)| name == n);
    match host {
        Some(h) => by_name(h),
        None => default_server.and_then(by_name).or_else(|| items.first()),
    }
}

/// As [`resolve_entry`], but yields only the value (the common case).
fn resolve<'a, T>(
    items: &'a [(String, T)],
    default_server: Option<&str>,
    host: Option<&str>,
) -> Option<&'a T> {
    resolve_entry(items, default_server, host).map(|(_, t)| t)
}

/// Why an entry's control client must present nothing, for its `identity_file` (plan 037
/// A8): its value cannot be used (it breaks the value rule, or the config reader could not
/// read it, or the entry, exactly). `None` for every other entry.
fn identity_refusal(s: &shed_core::config::ShedServerEntry) -> Option<String> {
    shed_core::identityfile::check_entry_value(&s.name, &s.identity_file)
        .err()
        .map(|e| e.to_string())
}

/// Why an entry is used by no way in, before its mode decides anything: one the config
/// reader did not read at all says how to repair it (plan 037 A8), which comes first,
/// since its `auth_mode` was never read either; else its mode refusal (plan 047 U2).
fn entry_refusal(s: &shed_core::config::ShedServerEntry) -> Option<String> {
    entry_unread(s)
        .then(|| identity_refusal(s))
        .flatten()
        .or_else(|| s.auth_mode().err())
}

/// Whether the config reader read none of the entry ([`ShedServerEntry`]'s
/// unreadable form: [`shed_core::identityfile::IDENTITY_FILE_ENTRY_UNREADABLE`]).
///
/// [`ShedServerEntry`]: shed_core::config::ShedServerEntry
fn entry_unread(s: &shed_core::config::ShedServerEntry) -> bool {
    s.identity_file == shed_core::identityfile::IDENTITY_FILE_ENTRY_UNREADABLE
}

/// The minter of a client that must present nothing: every mint is the refusal it was
/// built with ([`identity_refusal`]). It never runs ssh and never answers a credential.
struct RefusingMinter(String);

#[async_trait::async_trait]
impl TokenMinter for RefusingMinter {
    async fn mint_credential(
        &self,
        _server: &str,
        _req: &shed_core::token::CredentialRequest,
    ) -> Result<shed_core::token::MintedCertificate, ShedError> {
        Err(ShedError::Config(self.0.clone()))
    }
}

fn no_configured_host(host: Option<&str>) -> ShedError {
    let which = host.map(|h| format!(": {h}")).unwrap_or_default();
    ShedError::Config(format!("no configured host{which}"))
}

/// All hosts' sheds + a rollup of per-host reachability failures (what the
/// dashboard surfaces as "N hosts unreachable").
#[derive(Debug, Clone, serde::Serialize)]
pub struct Reachability {
    pub sheds: Vec<Shed>,
    pub last_error: Option<String>,
    /// The per-host failures in presentation shape — plural, because one failed
    /// host is not the only case (plan 006 D6). `last_error` stays as the
    /// pre-existing string rollup; consumers that can render structure use this.
    pub host_errors: Vec<HostFailure>,
    /// Each listed shed's delivery record (plan 039 §3.6), keyed by `(host, name)`, as
    /// its server sent it. A shed from a server older than delivery has none.
    #[serde(skip)]
    pub delivery: HashMap<(String, String), serde_json::Value>,
    /// The `/api/info` features of each server whose rows carry `cloud` (plan 041),
    /// by server name; a server that could not be read is absent. What a cloud row
    /// may offer ([`crate::cloud::CloudCaps::from_features`]).
    #[serde(skip)]
    pub features: HashMap<String, Vec<String>>,
    /// Each cloud shed's extend whose outcome is not known, by (server, shed): its
    /// incarnation ([`crate::extend::incarnation`]) and hours, as of this refresh.
    #[serde(skip)]
    pub extend_unresolved: HashMap<(String, String), (String, u32)>,
}

impl Reachability {
    /// `shed`'s cloud row at `now` ([`crate::cloud::cloud_row`]), with its server's
    /// caps and its extend whose outcome is not known, if any; `None` for a shed
    /// with no `cloud`.
    pub fn cloud_row(&self, shed: &Shed, now: i64) -> Option<crate::cloud::CloudRow> {
        let pending = self
            .extend_unresolved
            .get(&(shed.host.clone(), shed.name.clone()))
            .filter(|(inc, _)| *inc == incarnation(shed))
            .map(|&(_, h)| i64::from(h));
        crate::cloud::cloud_row(shed, self.cloud_caps(&shed.host), now)
            .map(|r| r.with_unresolved_extend(pending))
    }

    /// What `host`'s cloud rows may offer, from its features (nothing when they
    /// could not be read: fail closed).
    pub fn cloud_caps(&self, host: &str) -> crate::cloud::CloudCaps {
        self.features
            .get(host)
            .map(|f| crate::cloud::CloudCaps::from_features(f))
            .unwrap_or_default()
    }
}

/// One host's failure in presentation shape (plan 006 D6 / shed#300): `kind` is
/// what a UI branches on, `summary` is the one-line banner text with the REMEDY
/// FIRST (banners truncate from the end), `detail` is the tooltip/log body.
#[derive(Debug, Clone, PartialEq, serde::Serialize)]
pub struct HostFailure {
    pub server: String,
    pub kind: HostFailureKind,
    pub summary: String,
    pub detail: String,
}

/// Why a host could not be listed, for a UI to branch on. `Other` is the open
/// set — a failure renders generically but still names its host.
#[derive(Debug, Clone, Copy, PartialEq, Eq, serde::Serialize)]
#[serde(rename_all = "snake_case")]
pub enum HostFailureKind {
    Other,
}

impl HostFailure {
    /// Presentation mapping for one host's error: the summary leads with the host
    /// name so multi-host strips stay scannable.
    pub fn from_error(server: &str, e: &ShedError) -> Self {
        let detail = e.to_string();
        Self {
            server: server.to_string(),
            kind: HostFailureKind::Other,
            summary: format!("{server}: {detail}"),
            detail,
        }
    }
}

/// One host's disk usage, or the error that host returned — the System pane shows
/// an error row per host rather than dropping unreachable hosts (unlike list_sheds).
#[derive(Debug, Clone, serde::Serialize)]
pub struct HostDiskUsage {
    pub host: String,
    pub usage: Option<SystemDiskUsage>,
    pub error: Option<String>,
}

/// One host's credential source, in presentation shape (plan 035 §3.4): whether the
/// server supports sources at all, which machine answers (its id and name, cleaned for
/// display), whether that is the machine the caller runs on, and whether it is connected
/// now — or why the server could not say.
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize)]
pub struct HostSource {
    pub host: String,
    /// False for a server older than the route (a plain 404), and for a host that
    /// could not be asked at all (then `error` says why).
    pub supported: bool,
    /// The machine that answers, or `None` when no machine is bound yet (or the server
    /// could not be read).
    pub source: Option<SourceMachineRow>,
    /// On a directory server, the account service when it answers for this user there
    /// instead of any machine (plan 040 §3.2); then `source` is `None`. Absent from the
    /// row otherwise.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub service: Option<SourceServiceRow>,
    /// A person's row only (plan 042 §3.5): `allowed` where a machine of theirs may be
    /// bound on that server instead of the account service, `refused` where only the
    /// service answers. Absent for a local user (and from an older server).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub machine_source: Option<&'static str>,
    /// While a machine answers for a person: the account service, which answers again
    /// after an unbind. Absent otherwise.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub fallback: Option<SourceServiceRow>,
    /// Whether `source` is this machine.
    pub this_machine: bool,
    /// Whether `source` holds a live subscription right now.
    pub connected: bool,
    /// The server was busy (`503 SOURCE_BUSY`, still so after the core's bounded
    /// retries): the source is UNKNOWN for now, not absent. `source` is `None` and
    /// `error` is `None`; whoever shows the row keeps what it last knew for this host
    /// and reads again later.
    pub busy: bool,
    /// The server could not be reached, or its answer could not be read (a transport
    /// failure, an undecodable body, a 5xx with no API error body — what a server
    /// restart looks like): whether it supports sources, and which machine answers, are
    /// UNKNOWN for now — never "not supported". `supported` is false and `error` says
    /// why; whoever shows the row keeps what it last knew for this host, notes that the
    /// server cannot be reached, and reads again later.
    pub unreachable: bool,
    /// Why the row is in error: the fixed words of [`Self::error_class`]
    /// ([`source_error_words`]), never the server's text or a decode error's.
    pub error: Option<String>,
    /// `error` as a closed classification ([`SOURCE_ERROR_CLASSES`]); `None` when there
    /// is no error. Not serialized: the `source.status` shape is unchanged.
    #[serde(skip)]
    pub error_class: Option<&'static str>,
}

/// Every [`HostSource::error_class`]: `unreachable` (no answer, or one that could not be
/// read), `busy`, `unauthorized`, `forbidden`, `source_is_service`, `refused` (another
/// API refusal), `failed` (anything else).
pub const SOURCE_ERROR_CLASSES: &[&str] = &[
    "unreachable",
    "busy",
    "unauthorized",
    "forbidden",
    "source_is_service",
    "refused",
    "failed",
];

/// The closed classification of a failed source call ([`SOURCE_ERROR_CLASSES`]); `None`
/// for a server older than the routes (no error: it has none to show).
pub fn source_error_class(e: &SourceError) -> Option<&'static str> {
    Some(match e {
        SourceError::Unsupported => return None,
        SourceError::Busy { .. } => "busy",
        _ if is_unreachable(e) => "unreachable",
        SourceError::Api { code, .. } if code == shed_core::models::SOURCE_IS_SERVICE => {
            "source_is_service"
        }
        SourceError::Api { status: 401, .. } | SourceError::Shed(ShedError::BadStatus(401)) => {
            "unauthorized"
        }
        SourceError::Api { status: 403, .. } | SourceError::Shed(ShedError::BadStatus(403)) => {
            "forbidden"
        }
        SourceError::Api { .. } => "refused",
        SourceError::Shed(_) => "failed",
    })
}

/// The fixed words for a [`source_error_class`]: never a server's.
pub fn source_error_words(class: &str) -> &'static str {
    match class {
        "unreachable" => "the server could not be reached, or its answer could not be read",
        "busy" => "the server is busy; it is asked again later",
        "unauthorized" => "the server refused this app's credentials",
        "forbidden" => "the server does not let this client see its credential source",
        "source_is_service" => "the account service answers for you on this server",
        "refused" => "the server refused to say who answers",
        _ => "the server could not be asked who answers",
    }
}

/// A machine as a source row shows it. Both strings came from other machines by way of
/// the server and are cleaned ([`display_source_text`]); `name` is empty when the
/// server did not list the bound machine.
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize)]
pub struct SourceMachineRow {
    pub id: String,
    pub name: String,
}

/// The account service as a source row shows it: its URL and, when the server says so,
/// `not_delivering` (the service does not deliver to that server). Both came from the
/// server and are cleaned ([`display_source_text`]).
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize)]
pub struct SourceServiceRow {
    pub url: String,
    /// `not_delivering`, or `None`.
    pub state: Option<String>,
}

/// The most of the account service's URL a row shows.
pub const SOURCE_SERVICE_URL_MAX_BYTES: usize = 256;

impl HostSource {
    /// Whether a machine of this user's may be bound on that server instead of the
    /// account service (the document's `machine_source` is `allowed`).
    pub fn machines_allowed(&self) -> bool {
        self.machine_source == Some(shed_core::models::MACHINE_SOURCE_ALLOWED)
    }

    /// The row a source document gives, as seen from the machine whose id is
    /// `this_machine` (`None`: not known, so no row is "this machine").
    pub fn from_document(host: String, doc: &SourceDocument, this_machine: Option<&str>) -> Self {
        let source_id = doc.source_machine_id();
        let entry = source_id.and_then(|id| doc.machine(id));
        let source = source_id.map(|id| SourceMachineRow {
            id: display_source_text(id, SOURCE_TEXT_MAX_BYTES),
            name: entry
                .map(|m| display_source_text(&m.name, SOURCE_TEXT_MAX_BYTES))
                .unwrap_or_default(),
        });
        let service_row = |r: &shed_core::models::SourceRef| SourceServiceRow {
            url: display_source_text(&r.url, SOURCE_SERVICE_URL_MAX_BYTES),
            state: (r.state == shed_core::models::SOURCE_STATE_NOT_DELIVERING)
                .then(|| r.state.clone()),
        };
        let machine_source = match doc.machine_source.as_str() {
            shed_core::models::MACHINE_SOURCE_ALLOWED => {
                Some(shed_core::models::MACHINE_SOURCE_ALLOWED)
            }
            shed_core::models::MACHINE_SOURCE_REFUSED => {
                Some(shed_core::models::MACHINE_SOURCE_REFUSED)
            }
            _ => None,
        };
        Self {
            host,
            supported: true,
            this_machine: source_id.is_some() && source_id == this_machine,
            connected: entry.is_some_and(|m| m.connected),
            source,
            service: doc.service().map(service_row),
            machine_source,
            fallback: doc.fallback_service().map(service_row),
            busy: false,
            unreachable: false,
            error: None,
            error_class: None,
        }
    }

    /// The row for a host whose source could not be read. Only an older server (a
    /// plain 404) is `supported: false` with no error: it simply has none to show. A
    /// server that could not be reached or read is `unreachable` — unknown, not
    /// unsupported.
    pub fn from_error(host: String, e: &SourceError) -> Self {
        let class = source_error_class(e);
        // The class's fixed words: the server's message, a decode error's quoted input
        // and an echoed token never reach the row.
        let words = || class.map(|c| source_error_words(c).to_string());
        let (supported, error) = match e {
            SourceError::Unsupported => (false, None),
            // Transient: it has sources, and could not say which right now.
            SourceError::Busy { .. } => (true, None),
            // The server answered the route with a refusal: it has sources, and said
            // why this caller cannot see them.
            SourceError::Api { .. } => (true, words()),
            SourceError::Shed(_) => (false, words()),
        };
        Self {
            host,
            supported,
            source: None,
            service: None,
            machine_source: None,
            fallback: None,
            this_machine: false,
            connected: false,
            busy: matches!(e, SourceError::Busy { .. }),
            unreachable: is_unreachable(e),
            error,
            error_class: class,
        }
    }
}

/// Whether a failed source read says nothing about the server but that it could not be
/// reached or read just now: a transport failure, an answer that could not be decoded,
/// or a 5xx with no API error body (a restarting server, a proxy in front of one).
fn is_unreachable(e: &SourceError) -> bool {
    matches!(
        e,
        SourceError::Shed(ShedError::Transport(_) | ShedError::Decode(_))
    ) || matches!(e, SourceError::Shed(ShedError::BadStatus(s)) if *s >= 500)
}

#[cfg(test)]
mod tests {
    use super::*;
    use httpmock::prelude::*;
    use std::path::PathBuf;

    /// A backend with clients pointed at explicit URLs (bypasses config + the
    /// mock-redirect) so the multi-host concurrent path is exercised directly.
    fn backend_with(clients: Vec<(String, Client)>) -> Backend {
        Backend {
            clients,
            ssh_targets: Vec::new(),
            default_server: None,
            creates: CreateStore::new(),
            extends: ExtendBook::default(),
        }
    }

    fn client_at(name: &str, base_url: String) -> (String, Client) {
        let client = Client::new(base_url, name.to_string(), None, None).unwrap();
        (name.to_string(), client)
    }

    /// The presentation mapping (plan 006 D6 / shed#300): a failure names its
    /// host and is `Other`.
    #[test]
    fn host_failure_presentation_mapping() {
        let other = HostFailure::from_error("mini3", &ShedError::BadStatus(500));
        assert_eq!(other.kind, HostFailureKind::Other);
        assert!(other.summary.starts_with("mini3: "), "{}", other.summary);
        assert_eq!(other.detail, ShedError::BadStatus(500).to_string());
    }

    fn server_entry(name: &str) -> shed_core::config::ShedServerEntry {
        shed_core::config::ShedServerEntry {
            name: name.into(),
            host: "127.0.0.1".into(),
            http_port: 8080,
            ssh_port: 2222,
            auth_mode: "open".into(),
            ..Default::default()
        }
    }

    /// A minter that answers every mint with the same certificate: one a 0.10
    /// server issued for user `pat` (the shared two-language fixture). Its key is
    /// not the provider's, so it can never be ADOPTED — what it shows is whether
    /// the provider refused it for its user first, which only a provider held to
    /// the entry's `user` does.
    struct PatCertMinter;

    #[async_trait::async_trait]
    impl TokenMinter for PatCertMinter {
        async fn mint_credential(
            &self,
            _server: &str,
            _req: &shed_core::token::CredentialRequest,
        ) -> Result<shed_core::token::MintedCertificate, ShedError> {
            Ok(shed_core::token::MintedCertificate {
                cert_pem: include_str!("../../fixtures/clientuser/issued-pat.pem").into(),
                serial: "01".into(),
                expires_at_unix: Some(4_102_444_800),
            })
        }
    }

    /// Counts its mints, each a refusal (so nothing is ever adopted or sent).
    struct CountingMinter(std::sync::atomic::AtomicUsize);

    #[async_trait::async_trait]
    impl TokenMinter for CountingMinter {
        async fn mint_credential(
            &self,
            _server: &str,
            _req: &shed_core::token::CredentialRequest,
        ) -> Result<shed_core::token::MintedCertificate, ShedError> {
            self.0.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
            Err(ShedError::Config("counted mint".into()))
        }
    }

    /// A pin no server answers with: an mtls entry needs one, and the tests below
    /// never get as far as a connection.
    fn some_pin() -> String {
        format!("sha256:{}", "a".repeat(64))
    }

    /// A config of one `auth_mode: mtls` server, held to `user`, at a pinned https
    /// URL nothing listens on: every outcome below is decided before a connection.
    fn held_config(user: &str) -> ShedConfig {
        ShedConfig {
            servers: vec![shed_core::config::ShedServerEntry {
                name: "shed".into(),
                host: "127.0.0.1".into(),
                api_url: "https://127.0.0.1:1".into(),
                tls_cert_fingerprint: some_pin(),
                auth_mode: "mtls".into(),
                user: user.into(),
                ..Default::default()
            }],
            ..Default::default()
        }
    }

    /// A config of one server at `url` in `auth_mode` (`""`: none).
    fn mode_config(url: &str, auth_mode: &str) -> ShedConfig {
        ShedConfig {
            servers: vec![shed_core::config::ShedServerEntry {
                name: "shed".into(),
                host: "127.0.0.1".into(),
                api_url: url.into(),
                auth_mode: auth_mode.into(),
                ..Default::default()
            }],
            ..Default::default()
        }
    }

    /// Both minter arms build a provider held to the entry's `user` (plan 037
    /// §3.2.2): pat's certificate on an entry held to admin is refused with the
    /// held-user message, and with nothing held the request is that refusal, never
    /// sent (plan 047 U1).
    #[tokio::test]
    async fn both_minter_arms_hold_the_entrys_user() {
        let minter: Arc<dyn TokenMinter> = Arc::new(PatCertMinter);
        let modes = Arc::new(crate::auth_modes::AuthModeRegistry::new());
        let config = held_config("admin");
        for (arm, observer) in [("observer", Some(&modes)), ("no observer", None)] {
            let backend = Backend::from_config_with_credentials(
                &config,
                None,
                Some(&minter),
                observer,
                &HashSet::new(),
            );
            let clients = backend.host_clients();
            assert_eq!(clients.len(), 1, "{arm}");
            let err = clients[0].1.list_sheds().await.unwrap_err();
            let ShedError::Config(msg) = &err else {
                panic!("{arm}: the refusal is ShedError::Config, got {err:?}");
            };
            assert!(
                msg.starts_with(
                    "server \"shed\": the server issued a certificate for user \"pat\", \
                     but this entry is held to \"admin\"; it was not used."
                ),
                "{arm}: {msg}"
            );
        }

        // The control: with no `user` the same certificate passes the user rule
        // and fails only on its key — so the message above came from the hold.
        let backend = Backend::from_config_with_credentials(
            &held_config(""),
            None,
            Some(&minter),
            None,
            &HashSet::new(),
        );
        let err = backend.host_clients()[0].1.list_sheds().await.unwrap_err();
        assert!(err.to_string().contains("unusable"), "{err}");
        assert!(!err.to_string().contains("held to"), "{err}");
    }

    /// Plan 047 §2, the Backend's three arms: an `auth_mode: open` entry builds no
    /// provider (the minter is never asked) and its requests go out with no
    /// credential; an mtls entry with no minter, and an entry in no mode this client
    /// uses, are `Client::refused` with their message, and nothing is sent.
    #[tokio::test]
    async fn an_entrys_mode_decides_its_client() {
        let server = MockServer::start_async().await;
        let sheds = server
            .mock_async(|w, t| {
                w.method(GET).path("/api/sheds");
                t.status(200).body(r#"{"sheds":[]}"#);
            })
            .await;
        let counting = Arc::new(CountingMinter(std::sync::atomic::AtomicUsize::new(0)));
        let minter: Arc<dyn TokenMinter> = counting.clone();

        // open: listed, sent, never minted for — with a minter installed.
        for mode in ["open", "OPEN"] {
            let backend = Backend::from_config_with_credentials(
                &mode_config(&server.base_url(), mode),
                None,
                Some(&minter),
                None,
                &HashSet::new(),
            );
            backend.host_clients()[0].1.list_sheds().await.unwrap();
        }
        assert_eq!(sheds.calls_async().await, 2);
        assert_eq!(
            counting.0.load(std::sync::atomic::Ordering::SeqCst),
            0,
            "an open entry is never minted for"
        );

        // Refused by mode: absent, token, secure, an unknown mode. Nothing is sent,
        // nothing is minted, and the entry is still listed with its refusal.
        for mode in ["", "token", "secure", "quantum"] {
            let backend = Backend::from_config_with_credentials(
                &mode_config(&server.base_url(), mode),
                None,
                Some(&minter),
                None,
                &HashSet::new(),
            );
            let clients = backend.host_clients();
            assert_eq!(clients.len(), 1, "{mode:?}: still listed");
            match clients[0].1.list_sheds().await {
                Err(ShedError::Config(m)) => assert_eq!(
                    m,
                    shed_core::config::entry_mode_refusal("shed", mode),
                    "{mode:?}"
                ),
                other => panic!("{mode:?}: want the refusal, got {other:?}"),
            }
        }

        // mtls with no minter: refused, it cannot enrol.
        let backend = Backend::from_config_with_credentials(
            &held_config(""),
            None,
            None,
            None,
            &HashSet::new(),
        );
        let err = backend.host_clients()[0].1.list_sheds().await.unwrap_err();
        assert!(err.to_string().contains("cannot enrol"), "{err}");

        // mtls with no pin: refused by name, not left out.
        let backend = Backend::from_config_with_credentials(
            &mode_config(&server.base_url(), "mtls"),
            None,
            Some(&minter),
            None,
            &HashSet::new(),
        );
        let clients = backend.host_clients();
        assert_eq!(clients.len(), 1);
        let err = clients[0].1.list_sheds().await.unwrap_err();
        assert!(
            err.to_string().contains("needs a pinned https URL"),
            "{err}"
        );

        assert_eq!(
            sheds.calls_async().await,
            2,
            "no refused entry sent anything"
        );
        assert_eq!(counting.0.load(std::sync::atomic::Ordering::SeqCst), 0);
    }

    /// Mock mode follows the same rule: an entry in no mode this client uses is
    /// refused there too, and an open or mtls one goes to the mock with nothing.
    #[tokio::test]
    async fn mock_mode_refuses_an_entry_in_no_usable_mode() {
        let server = MockServer::start_async().await;
        let sheds = server
            .mock_async(|w, t| {
                w.method(GET).path("/api/sheds");
                t.status(200).body(r#"{"sheds":[]}"#);
            })
            .await;
        for (mode, sent) in [
            ("open", true),
            ("mtls", true),
            ("", false),
            ("token", false),
        ] {
            let backend = Backend::from_config_with_credentials(
                &mode_config("https://never.example.test", mode),
                Some(&server.base_url()),
                None,
                None,
                &HashSet::new(),
            );
            let got = backend.host_clients()[0].1.list_sheds().await;
            assert_eq!(got.is_ok(), sent, "{mode:?}: {got:?}");
        }
        assert_eq!(sheds.calls_async().await, 2);
    }

    /// Plan 047 U2: SSH is refused for an entry in no mode this client uses, as HTTP
    /// is, before any argv is built.
    #[test]
    fn ssh_targets_carry_the_mode_refusal() {
        let backend = Backend::from_config_with_credentials(
            &mode_config("https://never.example.test", "token"),
            None,
            None,
            None,
            &HashSet::new(),
        );
        let want = shed_core::config::entry_mode_refusal("shed", "token");
        match backend.terminal_preview(Some("shed"), "box", None) {
            Err(ShedError::Config(m)) => assert_eq!(m, want),
            other => panic!("terminal: {other:?}"),
        }
        match backend.resolve_rc_target(Some("shed")) {
            Err(ShedError::Config(m)) => assert_eq!(m, want),
            other => panic!("rc: {other:?}"),
        }
        let open = Backend::from_config_with_credentials(
            &mode_config("https://never.example.test", "open"),
            None,
            None,
            None,
            &HashSet::new(),
        );
        open.terminal_preview(Some("shed"), "box", None).unwrap();
        open.resolve_rc_target(Some("shed")).unwrap();
    }

    /// A key file as an identity file in `dir` (its contents are never read).
    fn identity_file_in(dir: &Path) -> String {
        let path = dir.join("id work");
        std::fs::write(&path, "a key file\n").unwrap();
        path.to_str().unwrap().to_string()
    }

    /// An entry whose `identity_file` cannot be used (its value breaks the rule,
    /// or the config reader could not read it, or the entry, exactly) is not
    /// used by any arm (plan 037 A8): its client's credential is the refusal,
    /// naming the entry, and the minter is never asked (so no ssh runs). An
    /// entry whose identity file can be used builds the arms as before.
    #[tokio::test]
    async fn an_identity_file_that_cannot_be_used_refuses_every_arm() {
        let counting = Arc::new(CountingMinter(std::sync::atomic::AtomicUsize::new(0)));
        let minter: Arc<dyn TokenMinter> = counting.clone();
        let modes = Arc::new(crate::auth_modes::AuthModeRegistry::new());
        for bad in [
            "relative/key",
            shed_core::identityfile::IDENTITY_FILE_UNREADABLE,
            shed_core::identityfile::IDENTITY_FILE_ENTRY_UNREADABLE,
        ] {
            let mut config = held_config("");
            config.servers[0].identity_file = bad.to_string();
            for (minter, observer) in [(Some(&minter), Some(&modes)), (Some(&minter), None)] {
                let backend = Backend::from_config_with_credentials(
                    &config,
                    None,
                    minter,
                    observer,
                    &HashSet::new(),
                );
                let err = backend.host_clients()[0].1.list_sheds().await.unwrap_err();
                let want = if bad == shed_core::identityfile::IDENTITY_FILE_ENTRY_UNREADABLE {
                    "entry \"shed\" cannot be used: "
                } else {
                    "entry \"shed\": identity_file"
                };
                assert!(err.to_string().starts_with(want), "{bad:?}: {err}");
            }
        }
        assert_eq!(counting.0.load(std::sync::atomic::Ordering::SeqCst), 0);

        // A usable identity file: the minter is asked, as before.
        let dir = tempfile::tempdir().unwrap();
        let mut config = held_config("");
        config.servers[0].identity_file = identity_file_in(dir.path());
        let backend = Backend::from_config_with_credentials(
            &config,
            None,
            Some(&minter),
            None,
            &HashSet::new(),
        );
        let err = backend.host_clients()[0].1.list_sheds().await.unwrap_err();
        assert!(err.to_string().contains("counted mint"), "{err}");
        assert_eq!(counting.0.load(std::sync::atomic::Ordering::SeqCst), 1);
    }

    /// An entry the config reader did not read (plan 037 A8: a line in it is not a
    /// plain `key: value`, such as the fields as a flow mapping) is still a host the
    /// dashboard lists, whose every request is the refusal naming it, and nothing is
    /// sent anywhere: not to a host it never read, and not even to one an entry in
    /// that state happens to carry.
    #[tokio::test]
    async fn an_entry_the_reader_refused_is_listed_and_sends_nothing() {
        let server = MockServer::start_async().await;
        let any = server
            .mock_async(|w, t| {
                w.any_request();
                t.status(200).body(r#"{"sheds":[]}"#);
            })
            .await;
        let config = shed_core::config::ShedConfig::parse(
            "servers:\n    prod: {host: prod.example.test, identity_file: /keys/prod}\n",
        );
        assert_eq!(config.servers.len(), 1, "never dropped silently");
        // The same state with a host it could reach: still nothing is sent.
        let mut reachable = mode_config(&server.base_url(), "open");
        reachable.servers[0].identity_file =
            shed_core::identityfile::IDENTITY_FILE_ENTRY_UNREADABLE.to_string();
        for (config, name) in [(config, "prod"), (reachable, "shed")] {
            let backend =
                Backend::from_config_with_credentials(&config, None, None, None, &HashSet::new());
            let clients = backend.host_clients();
            assert_eq!(clients.len(), 1);
            let err = clients[0].1.list_sheds().await.unwrap_err();
            assert!(
                matches!(&err, ShedError::Config(m)
                    if m.starts_with(&format!("entry {name:?} cannot be used: shed reads a server entry"))),
                "{err}"
            );
            let r = backend.refresh().await;
            assert_eq!(r.host_errors.len(), 1);
            assert!(r
                .last_error
                .unwrap()
                .contains("write its fields one per line"));
            // Review CR8: SSH says the same repair, not the mode refusal of an
            // `auth_mode` the reader never read.
            for err in [
                backend
                    .terminal_preview(Some(name), "box", None)
                    .unwrap_err(),
                backend.resolve_rc_target(Some(name)).unwrap_err(),
            ] {
                assert!(
                    matches!(&err, ShedError::Config(m)
                        if m.starts_with(&format!("entry {name:?} cannot be used: shed reads a server entry"))),
                    "{err}"
                );
            }
        }
        assert_eq!(any.calls_async().await, 0, "nothing was sent");
    }

    /// P-b in `terminal.preview`: the entry's key goes on the ssh line exactly
    /// where the Go CLI puts it, checked first; a key that cannot be used is the
    /// error, and no command is built.
    #[test]
    fn terminal_preview_carries_the_entrys_identity_file() {
        use shed_core::config::{ShedConfig, ShedServerEntry};
        let dir = tempfile::tempdir().unwrap();
        let key = identity_file_in(dir.path());
        let mut config = ShedConfig {
            servers: vec![ShedServerEntry {
                name: "prod".into(),
                host: "10.0.0.9".into(),
                http_port: 8080,
                ssh_port: 2200,
                identity_file: key.clone(),
                auth_mode: "open".into(),
                ..Default::default()
            }],
            default_server: Some("prod".into()),
            ..Default::default()
        };
        let backend = Backend::from_config(&config, Some("http://mock"));
        let cmd = backend.terminal_preview(None, "web", None).unwrap();
        let at = cmd.argv.iter().position(|a| a == "web@10.0.0.9").unwrap();
        assert_eq!(
            cmd.argv[at - 8..at],
            shed_core::identityfile::identity_args(&key)[..]
        );
        assert!(cmd.argv[at - 9].starts_with("UserKnownHostsFile="));

        std::fs::remove_file(&key).unwrap();
        let err = backend.terminal_preview(None, "web", None).unwrap_err();
        assert!(
            err.to_string().starts_with("entry \"prod\": identity_file"),
            "{err}"
        );
        config.servers[0].identity_file = String::new();
        let plain = Backend::from_config(&config, Some("http://mock"))
            .terminal_preview(None, "web", None)
            .unwrap();
        assert!(!plain.argv.iter().any(|a| a == "-i"));
    }

    /// The mock URL, in either form, is honoured only in test mode: outside it every
    /// server is reached at its configured endpoint.
    #[tokio::test]
    async fn a_mock_url_outside_test_mode_is_ignored() {
        let shed = |name: &str| format!(r#"{{"sheds":[{{"name":"{name}","status":"running"}}]}}"#);
        let mock = MockServer::start_async().await;
        let body = shed("from-mock");
        mock.mock_async(|w, t| {
            w.method(GET).path("/api/sheds");
            t.status(200).body(body);
        })
        .await;
        let real = MockServer::start_async().await;
        let body = shed("from-config");
        real.mock_async(|w, t| {
            w.method(GET).path("/api/sheds");
            t.status(200).body(body);
        })
        .await;
        let dir = std::env::temp_dir().join(format!("shed-app-mockurl-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join("config.yaml");
        std::fs::write(
            &path,
            format!(
                "servers:\n    real:\n        host: 127.0.0.1\n        http_port: {}\n        auth_mode: open\ndefault_server: real\n",
                real.port()
            ),
        )
        .unwrap();
        let names = |b: Backend| async move {
            b.list_sheds()
                .await
                .into_iter()
                .map(|s| s.name)
                .collect::<Vec<_>>()
        };
        let one = mock.base_url();
        let per_server = format!("{one},real={one}");
        for url in [&one, &per_server] {
            assert_eq!(
                names(Backend::from_env_parts(false, Some(url), &path)).await,
                ["from-config"],
                "{url} redirected a client outside test mode"
            );
            assert_eq!(
                names(Backend::from_env_parts(true, Some(url), &path)).await,
                ["from-mock"],
                "{url} in test mode"
            );
        }
        std::fs::remove_dir_all(&dir).ok();
    }

    #[tokio::test]
    async fn from_env_parts_test_mode_without_mock_builds_no_clients() {
        // Hermeticity: a partial test env must not dial the developer's real hosts.
        let backend = Backend::from_env_parts(true, None, &PathBuf::from("/does/not/matter"));
        assert!(backend.list_sheds().await.is_empty());
    }

    #[tokio::test]
    async fn list_sheds_zero_hosts_is_empty() {
        assert!(backend_with(Vec::new()).list_sheds().await.is_empty());
    }

    #[tokio::test]
    async fn list_sheds_keeps_healthy_host_when_another_fails() {
        // One host 500s, the other returns a shed → only the healthy one's sheds;
        // the failing host doesn't blank the dashboard (concurrent join_all).
        let bad = MockServer::start_async().await;
        bad.mock_async(|w, t| {
            w.method(GET).path("/api/sheds");
            t.status(500);
        })
        .await;
        let good = MockServer::start_async().await;
        good.mock_async(|w, t| {
            w.method(GET).path("/api/sheds");
            t.status(200)
                .body(r#"{"sheds":[{"name":"g","status":"running"}]}"#);
        })
        .await;
        let backend = backend_with(vec![
            client_at("bad", bad.base_url()),
            client_at("good", good.base_url()),
        ]);
        let sheds = backend.list_sheds().await;
        assert_eq!(sheds.len(), 1);
        assert_eq!(sheds[0].name, "g");
        assert_eq!(sheds[0].host, "good");
    }

    #[tokio::test]
    async fn refresh_keys_each_delivery_record_by_host_and_shed() {
        let a = MockServer::start_async().await;
        a.mock_async(|w, t| {
            w.method(GET).path("/api/sheds");
            t.status(200).body(
                r#"{"sheds":[{"name":"w","status":"running","delivery":{"state":"partial"}},
                             {"name":"old","status":"running"}]}"#,
            );
        })
        .await;
        let b = MockServer::start_async().await;
        b.mock_async(|w, t| {
            w.method(GET).path("/api/sheds");
            t.status(200)
                .body(r#"{"sheds":[{"name":"w","status":"running","delivery":{"state":"none"}}]}"#);
        })
        .await;
        let backend = backend_with(vec![
            client_at("a", a.base_url()),
            client_at("b", b.base_url()),
        ]);
        let r = backend.refresh().await;
        assert_eq!(r.sheds.len(), 3);
        let state = |h: &str, n: &str| {
            r.delivery
                .get(&(h.to_string(), n.to_string()))
                .map(|d| d["state"].as_str().unwrap().to_string())
        };
        assert_eq!(state("a", "w").as_deref(), Some("partial"));
        assert_eq!(state("b", "w").as_deref(), Some("none"));
        assert_eq!(state("a", "old"), None);
    }

    #[tokio::test]
    async fn host_less_op_falls_back_to_first_when_default_missing() {
        // A `default_server` naming a server that isn't configured resolves a
        // host-less lifecycle op to the FIRST client (Vec order) — not an error,
        // and not the (alphabetically-first) second. The second client points at an
        // unused address, so a wrong fallback surfaces as a transport failure rather
        // than a false pass.
        let first = MockServer::start_async().await;
        let hit = first
            .mock_async(|w, t| {
                w.method(POST).path("/api/sheds/thing/start");
                t.status(200);
            })
            .await;
        let backend = Backend {
            clients: vec![
                client_at("z-first", first.base_url()),
                client_at("a-second", "http://127.0.0.1:1".to_string()),
            ],
            ssh_targets: Vec::new(),
            default_server: Some("nonexistent".to_string()),
            creates: CreateStore::new(),
            extends: ExtendBook::default(),
        };
        backend
            .start(None, "thing")
            .await
            .expect("host-less op falls back to the first configured client");
        hit.assert_async().await;
    }

    #[tokio::test]
    async fn shed_action_dispatches_by_name_and_rejects_unknown() {
        let server = MockServer::start_async().await;
        let started = server
            .mock_async(|w, t| {
                w.method(POST).path("/api/sheds/x/start");
                t.status(200);
            })
            .await;
        let backend = backend_with(vec![client_at("s", server.base_url())]);
        backend
            .shed_action(Some("s"), "x", "start")
            .await
            .expect("start dispatched");
        started.assert_async().await;
        // an unknown action is a config error, not a silent delete fallthrough
        let e = backend
            .shed_action(Some("s"), "x", "bogus")
            .await
            .unwrap_err();
        assert!(matches!(e, ShedError::Config(_)));
    }

    #[tokio::test]
    async fn list_sheds_decodes_null_sheds_as_empty() {
        // Defensive decode: `{"sheds": null}` → [] (never an error), per shed-core.
        let server = MockServer::start_async().await;
        server
            .mock_async(|w, t| {
                w.method(GET).path("/api/sheds");
                t.status(200).body(r#"{"sheds": null}"#);
            })
            .await;
        let backend = backend_with(vec![client_at("s", server.base_url())]);
        assert!(backend.list_sheds().await.is_empty());
    }

    #[tokio::test]
    async fn refresh_rolls_up_reachability() {
        let good = MockServer::start_async().await;
        good.mock_async(|w, t| {
            w.method(GET).path("/api/sheds");
            t.status(200)
                .body(r#"{"sheds":[{"name":"g","status":"running"}]}"#);
        })
        .await;
        let down = || async {
            let s = MockServer::start_async().await;
            s.mock_async(|w, t| {
                w.method(GET).path("/api/sheds");
                t.status(500);
            })
            .await;
            s
        };
        let bad1 = down().await;
        let bad2 = down().await;

        // all healthy → sheds, no rollup error
        let r = backend_with(vec![client_at("g", good.base_url())])
            .refresh()
            .await;
        assert_eq!(r.sheds.len(), 1);
        assert!(r.last_error.is_none());

        // one host down → that host's error (not the plural summary)
        let r = backend_with(vec![client_at("b1", bad1.base_url())])
            .refresh()
            .await;
        assert!(r.sheds.is_empty());
        assert!(r
            .last_error
            .as_deref()
            .is_some_and(|e| e.starts_with("b1:")));

        // two down → "2 hosts unreachable"
        let r = backend_with(vec![
            client_at("b1", bad1.base_url()),
            client_at("b2", bad2.base_url()),
        ])
        .refresh()
        .await;
        assert_eq!(r.last_error.as_deref(), Some("2 hosts unreachable"));
    }

    #[tokio::test]
    async fn system_df_keeps_error_row_for_down_host() {
        let good = MockServer::start_async().await;
        good.mock_async(|w, t| {
            w.method(GET).path("/api/system/df");
            t.status(200).body(
                r#"{"server_name":"g","backend":"vz","totals":{"all":{"logical_bytes":42,"physical_bytes":42}}}"#,
            );
        })
        .await;
        let bad = MockServer::start_async().await;
        bad.mock_async(|w, t| {
            w.method(GET).path("/api/system/df");
            t.status(500);
        })
        .await;
        let rows = backend_with(vec![
            client_at("good", good.base_url()),
            client_at("bad", bad.base_url()),
        ])
        .system_df()
        .await;
        assert_eq!(rows.len(), 2);
        // healthy host → usage present, no error
        let g = rows.iter().find(|r| r.host == "good").unwrap();
        assert_eq!(g.usage.as_ref().unwrap().totals.all.logical_bytes, 42);
        assert!(g.error.is_none());
        // down host → KEPT as an error row (not dropped), usage absent
        let b = rows.iter().find(|r| r.host == "bad").unwrap();
        assert!(b.usage.is_none());
        assert!(b.error.is_some());
    }

    #[tokio::test]
    async fn a_sheds_network_is_read_from_the_named_server_only() {
        let a = MockServer::start_async().await;
        a.mock_async(|w, t| {
            w.method(GET).path("/api/info");
            t.status(200)
                .body(r#"{"name":"a","version":"1","features":["network_modes","network_rules"]}"#);
        })
        .await;
        a.mock_async(|w, t| {
            w.method(GET)
                .path("/api/sheds/box/network")
                .query_param("created_at", "2026-11-14T09:00:00Z");
            t.status(200)
                .body(include_str!("../../fixtures/network/shed-gated.json"));
        })
        .await;
        let log = a
            .mock_async(|w, t| {
                w.method(GET)
                    .path("/api/sheds/box/network/log")
                    .query_param("verdict", "deny")
                    .query_param("limit", "50")
                    .query_param("created_at", "2026-11-14T09:00:00Z");
                t.status(200)
                    .body(include_str!("../../fixtures/network/log-refusals.json"));
            })
            .await;
        a.mock_async(|w, t| {
            w.method(GET).path("/api/sheds/box");
            t.status(200)
                .body(r#"{"name":"box","network_profile":"isolated"}"#);
        })
        .await;
        let b = MockServer::start_async().await;
        let backend = backend_with(vec![
            client_at("a", a.base_url()),
            client_at("b", b.base_url()),
        ]);
        assert!(backend
            .server_features("a")
            .await
            .unwrap()
            .iter()
            .any(|f| f == shed_core::network::FEATURE_NETWORK_RULES));
        let s = backend
            .shed_network("a", "box", Some("2026-11-14T09:00:00Z"))
            .await
            .unwrap();
        assert_eq!(s.missing_rule_sets, ["old"]);
        let l = backend
            .shed_network_log(
                "a",
                "box",
                Some("2026-11-14T09:00:00Z"),
                &["deny"],
                Some(50),
            )
            .await
            .unwrap();
        log.assert_async().await;
        assert_eq!(l.lines.len(), 8);
        let doc = backend.shed_document("a", "box").await.unwrap();
        assert_eq!(doc["network_profile"], "isolated");
        // A server that is not configured is refused before anything is sent.
        let e = backend.shed_network("nope", "box", None).await.unwrap_err();
        assert_eq!(e.status, None);
        // `b` has no such route: its 404 is the answer, not another server's.
        let e = backend.shed_network("b", "box", None).await.unwrap_err();
        assert_eq!(e.status, Some(404));
    }

    const THIS_ID: &str = "0123456789abcdef0123456789abcdef";
    const OTHER_ID: &str = "fedcba9876543210fedcba9876543210";

    fn sources_body(source: &str, name: &str, connected: bool) -> String {
        serde_json::json!({
            "user": "ada",
            "binding": {
                "delivery": [{"kind": "machine", "id": source}],
                "signing": [{"kind": "machine", "id": source}],
                "bound_at": "2026-11-16T10:00:00Z", "bound_by": "ada", "generation": 1,
            },
            "machines": [{"id": source, "name": name, "connected": connected}],
        })
        .to_string()
    }

    /// One row per host, whatever each answered: a pinning server's row names its
    /// source (cleaned) and says whether it is this machine; an older server is
    /// unsupported with no error; a down host and a refusing one keep their error.
    #[tokio::test]
    async fn source_status_keeps_a_row_per_host() {
        let pinning = MockServer::start_async().await;
        pinning
            .mock_async(|w, t| {
                w.method(GET).path("/api/sources");
                t.status(200)
                    .body(sources_body(OTHER_ID, "desk\u{202E}\u{7}", true));
            })
            .await;
        let mine = MockServer::start_async().await;
        mine.mock_async(|w, t| {
            w.method(GET).path("/api/sources");
            t.status(200).body(sources_body(THIS_ID, "box", false));
        })
        .await;
        let old = MockServer::start_async().await;
        old.mock_async(|w, t| {
            w.method(GET).path("/api/sources");
            t.status(404).body("404 page not found\n");
        })
        .await;
        let refusing = MockServer::start_async().await;
        refusing
            .mock_async(|w, t| {
                w.method(GET).path("/api/sources");
                t.status(403)
                    .body(r#"{"error":{"code":"FORBIDDEN","message":"service clients may not"}}"#);
            })
            .await;
        // Busy on every ask (Retry-After 0 keeps the core's retries instant).
        let busy = MockServer::start_async().await;
        let busy_asks = busy
            .mock_async(|w, t| {
                w.method(GET).path("/api/sources");
                t.status(503).header("retry-after", "0").body(
                    r#"{"error":{"code":"SOURCE_BUSY","message":"being saved; retry in a moment"}}"#,
                );
            })
            .await;
        let rows = backend_with(vec![
            client_at("pinning", pinning.base_url()),
            client_at("mine", mine.base_url()),
            client_at("old", old.base_url()),
            client_at("refusing", refusing.base_url()),
            client_at("down", "http://127.0.0.1:1".to_string()),
            client_at("busy", busy.base_url()),
        ])
        .source_status(Some(THIS_ID))
        .await;
        let row = |h: &str| rows.iter().find(|r| r.host == h).unwrap().clone();
        assert_eq!(rows.len(), 6);

        // Busy is transient: supported, unknown (not "no source"), no error row, and
        // asked the bounded number of times.
        let b = row("busy");
        assert!(b.supported && b.busy, "{b:?}");
        assert!(b.error.is_none() && b.source.is_none(), "{b:?}");
        busy_asks
            .assert_calls_async(shed_core::http::SOURCE_BUSY_ATTEMPTS)
            .await;
        assert!(!row("pinning").busy && !row("refusing").busy && !row("down").busy);

        let p = row("pinning");
        assert!(p.supported && p.error.is_none());
        assert_eq!(
            p.source,
            Some(SourceMachineRow {
                id: OTHER_ID.into(),
                name: "desk".into()
            })
        );
        assert!(!p.this_machine);
        assert!(p.connected);

        let m = row("mine");
        assert!(m.this_machine);
        assert!(!m.connected);

        let o = row("old");
        assert!(!o.supported && o.error.is_none() && o.source.is_none());

        let r = row("refusing");
        assert!(r.supported);
        // The refusal's class in fixed words, never the server's message.
        assert_eq!(
            r.error.as_deref(),
            Some("the server does not let this client see its credential source"),
            "{r:?}"
        );

        let d = row("down");
        assert!(!d.supported && d.error.is_some());
        assert!(
            d.unreachable,
            "a transport failure is unknown, never unsupported: {d:?}"
        );
        // Only those that could not be reached or read are unreachable.
        for h in ["pinning", "mine", "old", "refusing", "busy"] {
            assert!(!row(h).unreachable, "{h}: {:?}", row(h));
        }

        // Without this machine's id, no row is "this machine".
        let rows = backend_with(vec![client_at("mine", mine.base_url())])
            .source_status(None)
            .await;
        assert!(!rows[0].this_machine);
    }

    /// Only a plain 404 means "not supported". A server that cannot be reached or read
    /// right now — a refused connection, a 502 or 503 page with no API error body (a
    /// restarting server behind a proxy), a 200 whose body is not the document — is
    /// `unreachable`: unknown, so whoever shows the row keeps what it last knew and reads
    /// again. Anything else with no API body (a bare 401) stays a plain error row.
    #[tokio::test]
    async fn an_unreachable_server_is_unknown_never_unsupported() {
        let answering = |status: u16, body: &'static str| async move {
            let s = MockServer::start_async().await;
            s.mock_async(|w, t| {
                w.method(GET).path("/api/sources");
                t.status(status).body(body);
            })
            .await;
            s
        };
        let gateway = answering(502, "<html>Bad Gateway</html>").await;
        let restarting = answering(503, "").await;
        let garbled = answering(200, "{not the document").await;
        let bare_401 = answering(401, "").await;
        let old = answering(404, "404 page not found\n").await;
        let rows = backend_with(vec![
            client_at("refused", "http://127.0.0.1:1".to_string()),
            client_at("gateway", gateway.base_url()),
            client_at("restarting", restarting.base_url()),
            client_at("garbled", garbled.base_url()),
            client_at("bare-401", bare_401.base_url()),
            client_at("old", old.base_url()),
        ])
        .source_status(Some(THIS_ID))
        .await;
        let row = |h: &str| rows.iter().find(|r| r.host == h).unwrap().clone();
        for h in ["refused", "gateway", "restarting", "garbled"] {
            let r = row(h);
            assert!(r.unreachable, "{h}: {r:?}");
            assert!(
                r.error.is_some() && r.source.is_none() && !r.busy,
                "{h}: {r:?}"
            );
        }
        let r = row("bare-401");
        assert!(!r.unreachable && r.error.is_some(), "{r:?}");
        let r = row("old");
        assert!(!r.unreachable && !r.supported && r.error.is_none(), "{r:?}");
    }

    #[tokio::test]
    async fn source_use_targets_the_named_host_only() {
        let a = MockServer::start_async().await;
        let moved = a
            .mock_async(|w, t| {
                w.method(POST)
                    .path("/api/sources/use")
                    .json_body(serde_json::json!({ "machine_id": THIS_ID }));
                t.status(200).body(sources_body(THIS_ID, "box", true));
            })
            .await;
        let b = MockServer::start_async().await;
        let untouched = b
            .mock_async(|w, t| {
                w.path_includes("/api/");
                t.status(200);
            })
            .await;
        let backend = backend_with(vec![
            client_at("a", a.base_url()),
            client_at("b", b.base_url()),
        ]);
        let row = backend.source_use("a", THIS_ID).await.unwrap();
        moved.assert_async().await;
        untouched.assert_calls_async(0).await;
        assert_eq!(row.host, "a");
        assert!(row.this_machine && row.connected);
        assert_eq!(row.source.unwrap().name, "box");
        // An unknown host is an error, never the default server.
        let e = backend.source_use("nope", THIS_ID).await.unwrap_err();
        assert!(
            matches!(e, SourceError::Shed(ShedError::Config(_))),
            "{e:?}"
        );
    }

    /// A directory user's document (the shared fixtures, `crates/fixtures/sources/`):
    /// the row names the account service with its URL (and `not_delivering` when the
    /// server says so), and no machine. A machine's row carries no service member.
    #[tokio::test]
    async fn source_status_reads_the_account_service() {
        let answering = |body: &'static str| async move {
            let s = MockServer::start_async().await;
            s.mock_async(|w, t| {
                w.method(GET).path("/api/sources");
                t.status(200).body(body);
            })
            .await;
            s
        };
        let svc = answering(include_str!("../../fixtures/sources/service.json")).await;
        let off = answering(include_str!(
            "../../fixtures/sources/service-not-delivering.json"
        ))
        .await;
        let machine = MockServer::start_async().await;
        machine
            .mock_async(|w, t| {
                w.method(GET).path("/api/sources");
                t.status(200).body(sources_body(OTHER_ID, "desk", true));
            })
            .await;
        let rows = backend_with(vec![
            client_at("svc", svc.base_url()),
            client_at("off", off.base_url()),
            client_at("machine", machine.base_url()),
        ])
        .source_status(Some(THIS_ID))
        .await;
        let row = |h: &str| rows.iter().find(|r| r.host == h).unwrap().clone();
        let s = row("svc");
        assert!(
            s.supported && s.source.is_none() && !s.this_machine,
            "{s:?}"
        );
        assert_eq!(
            s.service,
            Some(SourceServiceRow {
                url: "https://accounts.example.test".into(),
                state: None
            })
        );
        assert_eq!(
            row("off").service.unwrap().state.as_deref(),
            Some("not_delivering")
        );
        let m = row("machine");
        assert_eq!(m.service, None);
        let shown = serde_json::to_value(&m).unwrap();
        assert!(shown.get("service").is_none(), "{shown}");
        // Neither person member on a local user's row, nor where the service only answers
        // but for `machine_source: refused`.
        assert!(shown.get("machine_source").is_none() && shown.get("fallback").is_none());
        assert!(!m.machines_allowed());
        assert_eq!(s.machine_source, Some("refused"));
        assert!(!s.machines_allowed() && s.fallback.is_none());
    }

    /// Plan 042 §3.5: a person's rows. Where machines are allowed and none is bound the
    /// row is the service's and says so; once one is bound the row is that machine's,
    /// with the service as its fallback (`not_delivering` carried), and no service.
    #[tokio::test]
    async fn source_status_reads_a_persons_machine_source() {
        const LAPTOP: &str = "9a60b03902c5bf02d5b6da8f8cc14657";
        let answering = |body: String| async move {
            let s = MockServer::start_async().await;
            s.mock_async(|w, t| {
                w.method(GET).path("/api/sources");
                t.status(200).body(body);
            })
            .await;
            s
        };
        let allowed = answering(
            include_str!("../../fixtures/sources/service-machine-allowed.json").to_string(),
        )
        .await;
        let bound =
            answering(include_str!("../../fixtures/sources/machine-over-service.json").to_string())
                .await;
        let off = answering(
            include_str!("../../fixtures/sources/machine-over-service.json").replace(
                r#""url": "https://accounts.example.test"
  }"#,
                r#""url": "https://accounts.example.test", "state": "not_delivering"
  }"#,
            ),
        )
        .await;
        let rows = backend_with(vec![
            client_at("allowed", allowed.base_url()),
            client_at("bound", bound.base_url()),
            client_at("off", off.base_url()),
        ])
        .source_status(Some(LAPTOP))
        .await;
        let row = |h: &str| rows.iter().find(|r| r.host == h).unwrap().clone();
        let a = row("allowed");
        assert!(a.service.is_some() && a.source.is_none() && a.fallback.is_none());
        assert!(a.machines_allowed());
        let b = row("bound");
        assert!(
            b.service.is_none() && b.this_machine && b.connected,
            "{b:?}"
        );
        assert!(b.machines_allowed());
        assert_eq!(
            b.fallback,
            Some(SourceServiceRow {
                url: "https://accounts.example.test".into(),
                state: None
            })
        );
        let shown = serde_json::to_value(&b).unwrap();
        assert_eq!(shown["machine_source"], "allowed");
        assert_eq!(shown["fallback"]["url"], "https://accounts.example.test");
        assert_eq!(
            row("off").fallback.unwrap().state.as_deref(),
            Some("not_delivering")
        );
    }

    /// A failed source call is classed from a closed list: no server's words, codes or
    /// decode text reach the class.
    #[test]
    fn source_errors_are_classed_from_a_closed_list() {
        let api = |status: u16, code: &str| SourceError::Api {
            status,
            code: code.into(),
            message: "ghp_SENTINEL".into(),
        };
        let cases = [
            (SourceError::Unsupported, None),
            (
                SourceError::Busy {
                    retry_after: None,
                    message: "x".into(),
                },
                Some("busy"),
            ),
            (
                SourceError::Shed(ShedError::Transport("ghp_SENTINEL".into())),
                Some("unreachable"),
            ),
            (
                SourceError::Shed(ShedError::Decode("ghp_SENTINEL".into())),
                Some("unreachable"),
            ),
            (
                SourceError::Shed(ShedError::BadStatus(502)),
                Some("unreachable"),
            ),
            (
                SourceError::Shed(ShedError::BadStatus(401)),
                Some("unauthorized"),
            ),
            (api(401, "UNAUTHORIZED"), Some("unauthorized")),
            (api(403, "ghp_SENTINEL_CODE"), Some("forbidden")),
            (
                api(409, shed_core::models::SOURCE_IS_SERVICE),
                Some("source_is_service"),
            ),
            (api(418, "ghp_SENTINEL_CODE"), Some("refused")),
            (
                SourceError::Shed(ShedError::Config("ghp_SENTINEL".into())),
                Some("failed"),
            ),
        ];
        for (e, want) in cases {
            let got = source_error_class(&e);
            assert_eq!(got, want, "{e:?}");
            assert!(got.is_none_or(|c| SOURCE_ERROR_CLASSES.contains(&c)));
            let row = HostSource::from_error("h".into(), &e);
            assert_eq!(row.error_class, want);
            assert_eq!(
                row.error.as_deref(),
                match &e {
                    SourceError::Unsupported | SourceError::Busy { .. } => None,
                    _ => want.map(source_error_words),
                }
            );
            let shown = serde_json::to_string(&row).unwrap();
            assert!(!shown.contains("SENTINEL"), "{shown}");
        }
    }

    #[tokio::test]
    async fn source_unbind_targets_the_named_host_only() {
        let a = MockServer::start_async().await;
        let unbound = a
            .mock_async(|w, t| {
                w.method(POST)
                    .path("/api/sources/unbind")
                    .json_body(serde_json::json!({}));
                t.status(200).body(format!(
                    r#"{{"user":"ada","unbound":true,"previous":{{"id":"{THIS_ID}","name":"box"}},"forgotten_machines":2}}"#
                ));
            })
            .await;
        let b = MockServer::start_async().await;
        let untouched = b
            .mock_async(|w, t| {
                w.path_includes("/api/");
                t.status(200);
            })
            .await;
        let backend = backend_with(vec![
            client_at("a", a.base_url()),
            client_at("b", b.base_url()),
        ]);
        let got = backend.source_unbind("a").await.unwrap();
        unbound.assert_async().await;
        untouched.assert_calls_async(0).await;
        assert!(got.unbound);
        assert_eq!(got.forgotten_machines, 2);
        assert_eq!(got.previous.unwrap().id, THIS_ID);
        let e = backend.source_unbind("nope").await.unwrap_err();
        assert!(
            matches!(e, SourceError::Shed(ShedError::Config(_))),
            "{e:?}"
        );
    }

    #[tokio::test]
    async fn from_config_with_unreachable_host_yields_error_row() {
        // The mock-arm per-host down override (backs SHED_*_MOCK_UNREACHABLE_HOSTS):
        // a config-built backend whose `down` server is in the set points that
        // client at a closed port while `mock` reaches the httpmock — so
        // system_df keeps `down` as an error row (the e2e
        // down-host contract, verified at the constructor level rather than only
        // via hand-built clients).
        let mock = MockServer::start_async().await;
        mock.mock_async(|w, t| {
            w.method(GET).path("/api/system/df");
            t.status(200).body(
                r#"{"server_name":"mock","backend":"vz","totals":{"all":{"logical_bytes":1,"physical_bytes":1}}}"#,
            );
        })
        .await;
        let config = ShedConfig {
            servers: vec![server_entry("mock"), server_entry("down")],
            default_server: Some("mock".into()),
            ..Default::default()
        };
        let unreachable: HashSet<String> = ["down".to_string()].into_iter().collect();
        let backend =
            Backend::from_config_with_minter(&config, Some(&mock.base_url()), None, &unreachable);

        // system_df: `mock` reaches the httpmock (decoded); `down` is KEPT as an
        // error row (redirected to the closed port) with no usage, never a dropped host.
        let df = backend.system_df().await;
        assert_eq!(df.len(), 2);
        let m = df.iter().find(|r| r.host == "mock").unwrap();
        assert!(m.usage.is_some() && m.error.is_none());
        let d = df.iter().find(|r| r.host == "down").unwrap();
        assert!(d.usage.is_none() && d.error.is_some());
    }

    #[test]
    fn terminal_preview_targets_the_configured_ssh_endpoint() {
        use shed_core::config::{ShedConfig, ShedServerEntry};
        let config = ShedConfig {
            servers: vec![ShedServerEntry {
                name: "prod".into(),
                host: "10.0.0.9".into(),
                http_port: 8080,
                ssh_port: 2200,
                auth_mode: "open".into(),
                ..Default::default()
            }],
            default_server: Some("prod".into()),
            ..Default::default()
        };
        let backend = Backend::from_config(&config, Some("http://mock"));
        // host-less → default "prod": ssh web@10.0.0.9 -p 2200, tmux-attaching "main".
        let cmd = backend.terminal_preview(None, "web", Some("main")).unwrap();
        assert!(cmd.argv.contains(&"web@10.0.0.9".to_string()));
        assert!(cmd.command.contains("-p 2200"));
        assert_eq!(
            &cmd.argv[cmd.argv.len() - 4..],
            ["tmux", "attach", "-t", "main"]
        );
        // an unknown host is a config error, not a silent default.
        assert!(backend.terminal_preview(Some("nope"), "web", None).is_err());
    }

    // ---- cloud sheds (plan 041) ----

    const CLOUD_SHEDS: &str = include_str!("../../fixtures/cloud/sheds.json");
    const CLOUD_EXTEND: &str = include_str!("../../fixtures/cloud/extend.json");

    /// `extend` returns the shed its server answered (host stamped), and a refusal
    /// keeps its status, code and reason.
    /// Hours outside 1 to 720 are refused here, `bad_request` with no status, and
    /// nothing is sent: every shell's entry point goes through this one check.
    #[tokio::test]
    async fn extend_refuses_out_of_range_hours_before_sending() {
        let server = MockServer::start_async().await;
        shed_doc(&server).await;
        let any = server
            .mock_async(|w, t| {
                w.method(POST).path("/api/sheds/widgets/extend");
                t.status(200).body(CLOUD_EXTEND);
            })
            .await;
        let backend = backend_with(vec![client_at("cloud-a", server.base_url())]);
        for hours in [0, -6, MAX_EXTEND_HOURS + 1, i64::from(u32::MAX) + 1] {
            let e = backend.extend(None, "widgets", hours).await.unwrap_err();
            assert_eq!(
                (e.status, e.code.as_str()),
                (None, EXTEND_BAD_HOURS),
                "{hours}"
            );
        }
        assert_eq!(any.calls_async().await, 0, "nothing was sent");
        for hours in [1, MAX_EXTEND_HOURS] {
            backend.extend(None, "widgets", hours).await.unwrap();
        }
        assert_eq!(any.calls_async().await, 2);
    }

    #[tokio::test]
    async fn extend_returns_the_updated_shed() {
        let server = MockServer::start_async().await;
        shed_doc(&server).await;
        let ok = server
            .mock_async(|w, t| {
                w.method(POST)
                    .path("/api/sheds/widgets/extend")
                    .body_includes(r#""hours":6"#);
                t.status(200).body(CLOUD_EXTEND);
            })
            .await;
        server
            .mock_async(|w, t| {
                w.method(POST)
                    .path("/api/sheds/widgets/extend")
                    .body_includes(r#""hours":720"#);
                t.status(409)
                    .body(include_str!("../../fixtures/cloud/extend-at-cap.json"));
            })
            .await;
        let backend = backend_with(vec![client_at("cloud-a", server.base_url())]);
        let shed = backend.extend(Some("cloud-a"), "widgets", 6).await.unwrap();
        ok.assert_async().await;
        assert_eq!(
            (shed.host.as_str(), shed.name.as_str()),
            ("cloud-a", "widgets")
        );
        let want: Shed = serde_json::from_str(CLOUD_EXTEND).unwrap();
        assert_eq!(shed.cloud, want.cloud);
        assert!(shed.cloud.unwrap().lease.unwrap().extendable);
        let e = backend.extend(None, "widgets", 720).await.unwrap_err();
        assert_eq!((e.status, e.code.as_str()), (Some(409), "LEASE_AT_CAP"));
        let e = backend
            .extend(Some("nope"), "widgets", 6)
            .await
            .unwrap_err();
        assert_eq!(e.status, None);
        assert!(e.message.contains("no configured host"), "{}", e.message);
    }

    /// `GET /api/sheds/widgets`: the recorded shed (the read before an extend).
    async fn shed_doc(server: &MockServer) -> httpmock::Mock<'_> {
        server
            .mock_async(|w, t| {
                w.method(GET).path("/api/sheds/widgets");
                t.status(200).body(CLOUD_EXTEND);
            })
            .await
    }

    /// The recorded shed's lease end, in unix seconds.
    fn recorded_end() -> i64 {
        let shed: Shed = serde_json::from_str(CLOUD_EXTEND).unwrap();
        crate::extend::lease_end(&shed).unwrap()
    }

    /// The `expires_at` wire form [`listing`] writes for a lease ending at `end`.
    fn expires_at(end: i64) -> String {
        crate::timefmt::format_iso8601(end)
    }

    /// Characterisation (plan 050 R4): [`expires_at`]'s output, recorded from the
    /// chrono implementation.
    #[test]
    fn characterise_the_listing_expiry_form() {
        let end = recorded_end();
        assert_eq!(expires_at(end), crate::timefmt::format_iso8601(end));
        assert_eq!(expires_at(1_764_000_000), "2025-11-24T16:00:00Z");
        assert_eq!(expires_at(951_868_799), "2000-02-29T23:59:59Z");
    }

    /// `GET /api/sheds` listing the recorded shed with its lease ending at `end` and
    /// created at `created` (its incarnation).
    async fn listing<'a>(
        server: &'a MockServer,
        end: i64,
        created: Option<&str>,
    ) -> httpmock::Mock<'a> {
        let mut v: serde_json::Value = serde_json::from_str(CLOUD_EXTEND).unwrap();
        v["cloud"]["lease"]["expires_at"] = serde_json::json!(expires_at(end));
        if let Some(c) = created {
            v["created_at"] = serde_json::json!(c);
        }
        let body = serde_json::json!({ "sheds": [v] }).to_string();
        server
            .mock_async(|w, t| {
                w.method(GET).path("/api/sheds");
                t.status(200).body(body);
            })
            .await
    }

    /// A backend over `server` whose clock reads `t`.
    fn clocked(server: &MockServer, t: &Arc<std::sync::atomic::AtomicI64>) -> Backend {
        let t = t.clone();
        Backend {
            extends: ExtendBook::with_clock(Arc::new(move || {
                t.load(std::sync::atomic::Ordering::SeqCst)
            })),
            ..backend_with(vec![client_at("cloud-a", server.base_url())])
        }
    }

    /// Every send of an extend unanswered (5xx): its outcome is unknown. Until a
    /// listing settles it, every extend of the shed is refused here, unsent, the same
    /// hours too; the row says so. A lease still at its old end 150 s on: not
    /// applied, settled.
    #[tokio::test]
    async fn an_unknown_extend_refuses_every_extend_until_a_listing_settles_it() {
        use std::sync::atomic::{AtomicI64, Ordering};
        let server = MockServer::start_async().await;
        shed_doc(&server).await;
        let down = server
            .mock_async(|w, t| {
                w.method(POST).path("/api/sheds/widgets/extend");
                t.status(503)
                    .body(r#"{"error":{"code":"COMPUTE_UNAVAILABLE","message":"SERVER TEXT"}}"#);
            })
            .await;
        let t0 = 1_764_000_000;
        let t = Arc::new(AtomicI64::new(t0));
        let backend = clocked(&server, &t);
        let e = backend.extend(None, "widgets", 6).await.unwrap_err();
        assert_eq!(
            (e.status, e.code.as_str(), e.message.as_str()),
            (
                Some(503),
                crate::cloud::EXTEND_UNKNOWN,
                crate::cloud::EXTEND_UNKNOWN_WORDS
            )
        );
        assert_eq!(
            crate::CloudFailure::from_api(&e).words,
            crate::cloud::EXTEND_UNKNOWN_WORDS
        );
        assert_eq!(down.calls_async().await, shed_core::http::EXTEND_ATTEMPTS);
        assert_eq!(backend.unresolved_extend("cloud-a", "widgets"), Some(6));

        // Any extend now, the same hours too: refused here, unsent.
        for hours in [6, 12] {
            let e = backend
                .extend(Some("cloud-a"), "widgets", hours)
                .await
                .unwrap_err();
            assert_eq!(
                (e.status, e.code.as_str()),
                (None, crate::cloud::EXTEND_PENDING)
            );
            assert_eq!(
                crate::CloudFailure::from_api(&e).words,
                crate::cloud::EXTEND_PENDING_WORDS
            );
        }
        assert_eq!(down.calls_async().await, shed_core::http::EXTEND_ATTEMPTS);

        // A listing with the lease still at its old end, too soon: kept, and the
        // row says so.
        let list = listing(&server, recorded_end(), None).await;
        t.store(t0 + 10, Ordering::SeqCst);
        let r = backend.refresh().await;
        let row = r.cloud_row(&r.sheds[0], t0).unwrap();
        assert_eq!(row.extend_unresolved_h, Some(6));
        assert_eq!(
            row.extend_unresolved_words.as_deref(),
            Some("An extend by 6 h: not known whether it was applied; Extend stays unavailable until that is known")
        );
        // 150 s after the unknown outcome, the same end: not applied, settled.
        t.store(t0 + crate::extend::EXTEND_SETTLE_S, Ordering::SeqCst);
        let r = backend.refresh().await;
        assert!(r.extend_unresolved.is_empty());
        assert_eq!(
            r.cloud_row(&r.sheds[0], t0).unwrap().extend_unresolved_h,
            None
        );
        assert_eq!(backend.unresolved_extend("cloud-a", "widgets"), None);
        list.delete_async().await;
        // Settled: the next extend is sent, under a new request id.
        backend.extend(None, "widgets", 12).await.unwrap_err();
        assert_eq!(
            down.calls_async().await,
            2 * shed_core::http::EXTEND_ATTEMPTS
        );
    }

    /// A listing whose lease moved by the hours settles it as applied; one of another
    /// incarnation, or with the shed gone, settles it too.
    #[tokio::test]
    async fn a_listing_settles_an_applied_extend_and_a_replaced_or_gone_shed() {
        use std::sync::atomic::AtomicI64;
        for (end_h, created, gone) in [
            (6, None, false),
            (0, Some("2030-01-01T00:00:00Z"), false),
            (0, None, true),
        ] {
            let server = MockServer::start_async().await;
            shed_doc(&server).await;
            server
                .mock_async(|w, t| {
                    w.method(POST).path("/api/sheds/widgets/extend");
                    t.status(502);
                })
                .await;
            let t = Arc::new(AtomicI64::new(1_764_000_000));
            let backend = clocked(&server, &t);
            backend.extend(None, "widgets", 6).await.unwrap_err();
            assert_eq!(backend.unresolved_extend("cloud-a", "widgets"), Some(6));
            if gone {
                server
                    .mock_async(|w, t| {
                        w.method(GET).path("/api/sheds");
                        t.status(200).body(r#"{"sheds":[]}"#);
                    })
                    .await;
            } else {
                listing(&server, recorded_end() + end_h * 3600, created).await;
            }
            let r = backend.refresh().await;
            assert!(r.extend_unresolved.is_empty(), "{end_h} {created:?} {gone}");
            assert_eq!(backend.unresolved_extend("cloud-a", "widgets"), None);
        }
    }

    /// A listing or a read that fails (authentication refused here) settles nothing,
    /// whatever the time short of the age limit.
    #[tokio::test]
    async fn an_authentication_failure_never_settles_it() {
        use std::sync::atomic::{AtomicI64, Ordering};
        let server = MockServer::start_async().await;
        let doc = shed_doc(&server).await;
        server
            .mock_async(|w, t| {
                w.method(POST).path("/api/sheds/widgets/extend");
                t.status(503);
            })
            .await;
        let t0 = 1_764_000_000;
        let t = Arc::new(AtomicI64::new(t0));
        let backend = clocked(&server, &t);
        backend.extend(None, "widgets", 6).await.unwrap_err();
        doc.delete_async().await;
        for path in ["/api/sheds", "/api/sheds/widgets"] {
            server
                .mock_async(|w, tt| {
                    w.method(GET).path(path);
                    tt.status(401)
                        .body(r#"{"error":{"code":"UNAUTHORIZED","message":"no"}}"#);
                })
                .await;
        }
        t.store(t0 + 3600, Ordering::SeqCst);
        let r = backend.refresh().await;
        assert_eq!(r.host_errors.len(), 1);
        assert_eq!(backend.unresolved_extend("cloud-a", "widgets"), Some(6));
        // An extend whose read fails is refused as pending, not as the read's error,
        // and settles nothing.
        let e = backend.extend(None, "widgets", 6).await.unwrap_err();
        assert_eq!(e.code, crate::cloud::EXTEND_PENDING);
        assert_eq!(backend.unresolved_extend("cloud-a", "widgets"), Some(6));
    }

    /// The shed's turn is taken before its lease is read: a second extend that
    /// arrives while the first is still reading is refused at once, unread and
    /// unsent, so its baseline can never predate the first one's move.
    #[tokio::test]
    async fn a_second_extend_during_the_first_ones_read_is_refused_unsent() {
        let server = MockServer::start_async().await;
        let doc = server
            .mock_async(|w, t| {
                w.method(GET).path("/api/sheds/widgets");
                t.status(200)
                    .delay(std::time::Duration::from_millis(800))
                    .body(CLOUD_EXTEND);
            })
            .await;
        let post = server
            .mock_async(|w, t| {
                w.method(POST).path("/api/sheds/widgets/extend");
                t.status(200).body(CLOUD_EXTEND);
            })
            .await;
        let backend = backend_with(vec![client_at("cloud-a", server.base_url())]);
        let (first, second) = tokio::join!(backend.extend(None, "widgets", 6), async {
            tokio::time::sleep(std::time::Duration::from_millis(200)).await;
            backend.extend(None, "widgets", 6).await
        });
        first.unwrap();
        let e = second.unwrap_err();
        assert_eq!(
            (e.status, e.code.as_str()),
            (None, crate::cloud::EXTEND_PENDING)
        );
        assert_eq!(doc.calls_async().await, 1, "the second read nothing");
        assert_eq!(post.calls_async().await, 1, "and sent nothing");
        assert!(!backend.extends.in_flight("cloud-a", "widgets"));
    }

    /// A listing sent before an extend's outcome was found unknown settles nothing of
    /// it, even one that answers after: here it was sent before the extend and does
    /// not list the shed, which would otherwise read as gone. The next listing does.
    #[tokio::test]
    async fn a_listing_held_while_an_extend_ends_unknown_does_not_clear_it() {
        use std::sync::atomic::AtomicI64;
        let server = MockServer::start_async().await;
        shed_doc(&server).await;
        server
            .mock_async(|w, t| {
                w.method(POST).path("/api/sheds/widgets/extend");
                t.status(503);
            })
            .await;
        // Answers once every send of the extend has ended.
        let held = server
            .mock_async(|w, t| {
                w.method(GET).path("/api/sheds");
                t.status(200)
                    .delay(std::time::Duration::from_millis(
                        2_000 * shed_core::http::EXTEND_ATTEMPTS as u64 + 1_000,
                    ))
                    .body(r#"{"sheds":[]}"#);
            })
            .await;
        let t = Arc::new(AtomicI64::new(1_764_000_000));
        let backend = clocked(&server, &t);
        let (r, e) = tokio::join!(backend.refresh(), async {
            tokio::time::sleep(std::time::Duration::from_millis(200)).await;
            backend.extend(None, "widgets", 6).await
        });
        assert_eq!(e.unwrap_err().code, crate::cloud::EXTEND_UNKNOWN);
        assert!(r.sheds.is_empty() && r.host_errors.is_empty());
        assert_eq!(held.calls_async().await, 1);
        assert_eq!(
            backend.unresolved_extend("cloud-a", "widgets"),
            Some(6),
            "the earlier listing settles nothing"
        );
        held.delete_async().await;
        server
            .mock_async(|w, t| {
                w.method(GET).path("/api/sheds");
                t.status(200).body(r#"{"sheds":[]}"#);
            })
            .await;
        backend.refresh().await;
        assert_eq!(backend.unresolved_extend("cloud-a", "widgets"), None);
    }

    /// An extend whose future is dropped while it reads the shed gives the turn
    /// back (nothing was sent): the next extend of the shed is admitted and sent.
    /// One dropped while it is being sent is recorded as unknown (the send may have
    /// been acted on).
    #[tokio::test]
    async fn a_dropped_extend_gives_back_its_turn_or_records_its_unknown_outcome() {
        let server = MockServer::start_async().await;
        let slow_doc = server
            .mock_async(|w, t| {
                w.method(GET).path("/api/sheds/widgets");
                t.status(200)
                    .delay(std::time::Duration::from_secs(5))
                    .body(CLOUD_EXTEND);
            })
            .await;
        let post = server
            .mock_async(|w, t| {
                w.method(POST).path("/api/sheds/widgets/extend");
                t.status(200).body(CLOUD_EXTEND);
            })
            .await;
        let backend = backend_with(vec![client_at("cloud-a", server.base_url())]);
        let dropped = tokio::time::timeout(
            std::time::Duration::from_millis(200),
            backend.extend(None, "widgets", 6),
        )
        .await;
        assert!(dropped.is_err(), "dropped during the read");
        assert!(!backend.extends.in_flight("cloud-a", "widgets"));
        assert_eq!(post.calls_async().await, 0);
        slow_doc.delete_async().await;
        shed_doc(&server).await;
        backend.extend(None, "widgets", 6).await.unwrap();
        assert_eq!(post.calls_async().await, 1);

        // Dropped while being sent: unknown, and the shed's extends refused unsent.
        post.delete_async().await;
        let slow_post = server
            .mock_async(|w, t| {
                w.method(POST).path("/api/sheds/widgets/extend");
                t.status(200)
                    .delay(std::time::Duration::from_secs(5))
                    .body(CLOUD_EXTEND);
            })
            .await;
        let dropped = tokio::time::timeout(
            std::time::Duration::from_millis(500),
            backend.extend(None, "widgets", 12),
        )
        .await;
        assert!(dropped.is_err(), "dropped during the send");
        assert_eq!(backend.unresolved_extend("cloud-a", "widgets"), Some(12));
        let e = backend.extend(None, "widgets", 6).await.unwrap_err();
        assert_eq!(e.code, crate::cloud::EXTEND_PENDING);
        assert_eq!(slow_post.calls_async().await, 1);
    }

    /// An answer (a refusal too) keeps nothing, and a read that fails before the
    /// extend sends nothing.
    #[tokio::test]
    async fn a_refused_extend_keeps_nothing() {
        let server = MockServer::start_async().await;
        let doc = shed_doc(&server).await;
        let post = server
            .mock_async(|w, t| {
                w.method(POST).path("/api/sheds/widgets/extend");
                t.status(409)
                    .body(include_str!("../../fixtures/cloud/extend-at-cap.json"));
            })
            .await;
        let backend = backend_with(vec![client_at("cloud-a", server.base_url())]);
        let e = backend.extend(None, "widgets", 720).await.unwrap_err();
        assert_eq!((e.status, e.code.as_str()), (Some(409), "LEASE_AT_CAP"));
        assert!(backend.extends.snapshot().is_empty());
        assert!(!backend.extends.in_flight("cloud-a", "widgets"));
        let e = backend.extend(None, "widgets", 6).await.unwrap_err();
        assert_eq!(e.code, "LEASE_AT_CAP");
        assert_eq!(post.calls_async().await, 2);
        doc.delete_async().await;
        server
            .mock_async(|w, t| {
                w.method(GET).path("/api/sheds/widgets");
                t.status(404)
                    .body(r#"{"error":{"code":"SHED_NOT_FOUND","message":"no"}}"#);
            })
            .await;
        let e = backend.extend(None, "widgets", 6).await.unwrap_err();
        assert_eq!((e.status, e.code.as_str()), (Some(404), "SHED_NOT_FOUND"));
        assert_eq!(post.calls_async().await, 2, "nothing was sent");
    }

    #[tokio::test]
    async fn cloud_usage_is_per_host() {
        let server = MockServer::start_async().await;
        server
            .mock_async(|w, t| {
                w.method(GET).path("/api/cloud/usage");
                t.status(200)
                    .body(include_str!("../../fixtures/cloud/usage-person.json"));
            })
            .await;
        let backend = backend_with(vec![client_at("cloud-a", server.base_url())]);
        let u = backend.cloud_usage("cloud-a").await.unwrap();
        assert!(u.person.is_some());
        assert!(backend.cloud_usage("other").await.is_err());
    }

    /// A refresh reads the features of a server whose rows carry `cloud`, every time;
    /// a server with none is not asked.
    #[tokio::test]
    async fn refresh_reads_the_features_of_cloud_servers_only() {
        let cloud = MockServer::start_async().await;
        cloud
            .mock_async(|w, t| {
                w.method(GET).path("/api/sheds");
                t.status(200).body(CLOUD_SHEDS);
            })
            .await;
        let cloud_info = cloud
            .mock_async(|w, t| {
                w.method(GET).path("/api/info");
                t.status(200)
                    .body(r#"{"name":"c","version":"1","features":["overview","lease"]}"#);
            })
            .await;
        let local = MockServer::start_async().await;
        local
            .mock_async(|w, t| {
                w.method(GET).path("/api/sheds");
                t.status(200)
                    .body(r#"{"sheds":[{"name":"x","status":"running","backend":"vz"}]}"#);
            })
            .await;
        let local_info = local
            .mock_async(|w, t| {
                w.method(GET).path("/api/info");
                t.status(200).body(r#"{"name":"l","version":"1"}"#);
            })
            .await;
        let backend = backend_with(vec![
            client_at("cloud-a", cloud.base_url()),
            client_at("local", local.base_url()),
        ]);
        for _ in 0..2 {
            let r = backend.refresh().await;
            assert_eq!(r.sheds.len(), 3);
            assert_eq!(
                r.features.get("cloud-a").map(Vec::as_slice),
                Some(&["overview".to_string(), "lease".to_string()][..])
            );
            assert!(!r.features.contains_key("local"));
        }
        assert_eq!(cloud_info.calls_async().await, 2, "read on each refresh");
        assert_eq!(local_info.calls_async().await, 0);
    }

    /// A server whose features cannot be read is left out (its rows offer no
    /// extend).
    #[tokio::test]
    async fn unreadable_features_are_left_out() {
        let cloud = MockServer::start_async().await;
        cloud
            .mock_async(|w, t| {
                w.method(GET).path("/api/sheds");
                t.status(200).body(CLOUD_SHEDS);
            })
            .await;
        let info = cloud
            .mock_async(|w, t| {
                w.method(GET).path("/api/info");
                t.status(503);
            })
            .await;
        let backend = backend_with(vec![client_at("cloud-a", cloud.base_url())]);
        for _ in 0..2 {
            assert!(backend.refresh().await.features.is_empty());
        }
        assert_eq!(info.calls_async().await, 2);
    }
}
