//! The client's in-memory record of each configured server's mode (plan 002 §7 P1,
//! plan 047 §2).
//!
//! # Why in memory, and nowhere else
//!
//! `~/.shed/config.yaml` is CLI-owned. This layer's parser is read-only and lossy (it
//! models a subset of the keys), so writing anything back would drop every key it does
//! not model, race the CLI, and wake the config watcher into rebuilding clients
//! mid-mint.
//!
//! # What it holds
//!
//! An entry's mode comes from config alone ([`Self::seed_from_config`]): `mtls`, `open`,
//! or the entry's refusal (absent, `token`, anything else). Nothing switches mode on its
//! own: a server that changes mode needs the entry re-added or refetched with the CLI.
//! The core's [`CredentialObserver`] marks an `mtls` server `learned` once a certificate
//! minted in this session was adopted, which is what a driver asserts to tell "the CLI
//! recorded mtls" from "a mint proved it".
//!
//! A reseed rebuilds the map from the config as it reads now (plan 047 U9): an entry
//! that left the config leaves the registry, and `learned` survives only while the
//! entry is still `mtls` and still names the same server (its endpoint, pin, SSH
//! endpoint, user and identity file): a certificate proved one server, not the next.
//! An adoption arrives on the provider's own thread, possibly after a reseed, so each
//! provider reports through an observer bound to the server its entry named when it was
//! built and to the reseed it was built after ([`AuthModeRegistry::observer_for`]): an
//! event from a provider built before the last reseed marks nothing, even for an entry
//! that names the same server again.

use std::collections::HashMap;
use std::sync::{Arc, Mutex};

use shed_core::config::{AuthMode, ShedConfig, ShedServerEntry};
use shed_core::token::{CredentialAdopted, CredentialObserver};

/// What is known about one server's mode.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct AuthModeState {
    /// The entry's mode, or its refusal ([`shed_core::config::entry_mode_refusal`]).
    pub mode: Result<AuthMode, String>,
    /// `true` once a certificate minted in THIS session was adopted; `false` while the
    /// value is only the config entry's claim.
    pub learned: bool,
}

/// Per-server mode state, rendered by the app surface. Interior-mutable so it can be
/// handed to the providers before the Backend that seeds it exists.
#[derive(Default)]
pub struct AuthModeRegistry {
    modes: Mutex<HashMap<String, AuthModeState>>,
    /// Each entry's server as last seeded ([`server_of`]), so a reseed can tell an
    /// entry that now names another server.
    servers: Mutex<HashMap<String, String>>,
    /// Counts the reseeds; changed under the `modes` lock.
    generation: std::sync::atomic::AtomicU64,
}

impl AuthModeRegistry {
    pub fn new() -> Self {
        Self::default()
    }

    /// Rebuild from the parsed config: one entry per configured server, none for a
    /// server that left it. An entry still in `auth_mode: mtls` and naming the same
    /// server keeps what this session learned; any other change starts it unlearned.
    pub fn seed_from_config(&self, config: &ShedConfig) {
        let mut modes = self.modes.lock().unwrap();
        let mut servers = self.servers.lock().unwrap();
        let mut fresh_servers = HashMap::new();
        let fresh = config
            .servers
            .iter()
            .map(|s| {
                let mode = s.auth_mode();
                let server = server_of(s);
                let learned = mode == Ok(AuthMode::Mtls)
                    && servers.get(&s.name) == Some(&server)
                    && modes
                        .get(&s.name)
                        .is_some_and(|e| e.learned && e.mode == Ok(AuthMode::Mtls));
                fresh_servers.insert(s.name.clone(), server);
                (s.name.clone(), AuthModeState { mode, learned })
            })
            .collect();
        *modes = fresh;
        *servers = fresh_servers;
        self.generation
            .fetch_add(1, std::sync::atomic::Ordering::SeqCst);
    }

    /// The observer for a provider built for `entry` as it reads now, after the last
    /// reseed: it marks the entry learned only while the registry still holds the entry
    /// naming that same server ([`server_of`]) and has not been reseeded since, so an
    /// adoption that arrives after a reseed, or from a provider built before one, marks
    /// nothing (review sol 6, neon r2 4).
    pub fn observer_for(self: &Arc<Self>, entry: &ShedServerEntry) -> Arc<dyn CredentialObserver> {
        Arc::new(BoundObserver {
            registry: Arc::clone(self),
            name: entry.name.clone(),
            server: server_of(entry),
            generation: self.generation.load(std::sync::atomic::Ordering::SeqCst),
        })
    }

    /// Mark `name` learned when it is still `mtls` and, with a binding given, still names
    /// that server in that reseed. Both maps are read under their locks, in
    /// [`Self::seed_from_config`]'s order.
    fn learn(&self, name: &str, bound: Option<(&str, u64)>) {
        let mut modes = self.modes.lock().unwrap();
        let servers = self.servers.lock().unwrap();
        let generation = self.generation.load(std::sync::atomic::Ordering::SeqCst);
        if bound.is_some_and(|(server, seeded)| {
            seeded != generation || servers.get(name).map(String::as_str) != Some(server)
        }) {
            return;
        }
        if let Some(e) = modes.get_mut(name) {
            if e.mode == Ok(AuthMode::Mtls) {
                e.learned = true;
            }
        }
    }

    /// The state known for `server`, or `None` for a name not configured.
    pub fn get(&self, server: &str) -> Option<AuthModeState> {
        self.modes.lock().unwrap().get(server).cloned()
    }

    /// Every known server + its state, sorted by name (a stable wire order for the app
    /// surface / the harness).
    pub fn snapshot(&self) -> Vec<(String, AuthModeState)> {
        let mut v: Vec<_> = self
            .modes
            .lock()
            .unwrap()
            .iter()
            .map(|(k, e)| (k.clone(), e.clone()))
            .collect();
        v.sort_by(|a, b| a.0.cmp(&b.0));
        v
    }
}

/// The server an entry names, as one comparable value: its endpoint and pin, its SSH
/// endpoint, its user and its identity file.
fn server_of(s: &ShedServerEntry) -> String {
    let r = s.resolved_endpoint();
    format!(
        "{:?}",
        (
            r.base_url,
            r.pin,
            &s.host,
            s.ssh_port,
            &s.user,
            &s.identity_file
        )
    )
}

/// The §7 P1 consumer: an adopted certificate marks its server learned, and NOTHING is
/// persisted. Only an `mtls` entry builds a provider, so only one can adopt; a server
/// not (or no longer) configured as `mtls` is left as the config says.
impl CredentialObserver for AuthModeRegistry {
    fn on_credential_adopted(&self, event: &CredentialAdopted) {
        self.learn(&event.server, None);
    }
}

/// [`AuthModeRegistry::observer_for`]'s observer: one entry, as it named its server when
/// the provider was built.
struct BoundObserver {
    registry: Arc<AuthModeRegistry>,
    name: String,
    server: String,
    generation: u64,
}

impl CredentialObserver for BoundObserver {
    fn on_credential_adopted(&self, event: &CredentialAdopted) {
        if event.server == self.name {
            self.registry
                .learn(&self.name, Some((&self.server, self.generation)));
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use shed_core::config::entry_mode_refusal;

    fn config(yaml: &str) -> ShedConfig {
        ShedConfig::parse(yaml)
    }

    fn adopted(server: &str) -> CredentialAdopted {
        CredentialAdopted {
            server: server.into(),
            expires_at_unix: None,
        }
    }

    #[test]
    fn config_seed_reads_every_mode_and_refuses_the_rest() {
        let r = AuthModeRegistry::new();
        r.seed_from_config(&config(
            "servers:\n  a:\n    host: a\n    auth_mode: mtls\n  b:\n    host: b\n  \
             c:\n    host: c\n    auth_mode: open\n  d:\n    host: d\n    auth_mode: token\n",
        ));
        let state = |mode| AuthModeState {
            mode,
            learned: false,
        };
        assert_eq!(r.get("a"), Some(state(Ok(AuthMode::Mtls))));
        assert_eq!(r.get("b"), Some(state(Err(entry_mode_refusal("b", "")))));
        assert_eq!(r.get("c"), Some(state(Ok(AuthMode::Open))));
        assert_eq!(
            r.get("d"),
            Some(state(Err(entry_mode_refusal("d", "token"))))
        );
        assert_eq!(r.get("never-heard-of-it"), None);
    }

    /// Plan 047 U9: a reload drops an entry that left the config, and `learned` survives
    /// only while the entry is still mtls.
    #[test]
    fn a_reseed_drops_stale_entries_and_keeps_learned_only_for_mtls() {
        let r = AuthModeRegistry::new();
        r.seed_from_config(&config(
            "servers:\n  a:\n    host: a\n    auth_mode: mtls\n  b:\n    host: b\n    \
             auth_mode: mtls\n  gone:\n    host: g\n    auth_mode: open\n",
        ));
        r.on_credential_adopted(&adopted("a"));
        r.on_credential_adopted(&adopted("b"));
        assert!(r.get("a").unwrap().learned);

        r.seed_from_config(&config(
            "servers:\n  a:\n    host: a\n    auth_mode: mtls\n  b:\n    host: b\n    \
             auth_mode: open\n",
        ));
        assert_eq!(
            r.snapshot().into_iter().map(|(n, _)| n).collect::<Vec<_>>(),
            vec!["a".to_string(), "b".to_string()],
            "the stale entry is gone"
        );
        assert!(r.get("a").unwrap().learned, "still mtls: still learned");
        assert_eq!(
            r.get("b"),
            Some(AuthModeState {
                mode: Ok(AuthMode::Open),
                learned: false
            })
        );
    }

    /// Review O6: an mtls entry that now names another server (its URL, pin, SSH
    /// endpoint, user or identity file) starts unlearned; the same entry keeps it.
    #[test]
    fn a_reseed_to_another_server_starts_unlearned() {
        let base = "servers:\n  a:\n    host: a.example.test\n    api_url: \
                    https://a.example.test:18443\n    tls_cert_fingerprint: sha256:aa\n    \
                    ssh_port: 2222\n    auth_mode: mtls\n";
        let changes = [
            base.replace(
                "api_url: https://a.example.test:18443",
                "api_url: https://b.example.test:18443",
            ),
            base.replace("sha256:aa", "sha256:bb"),
            base.replace("host: a.example.test", "host: b.example.test"),
            base.replace("ssh_port: 2222", "ssh_port: 2223"),
            format!("{base}    user: bob\n"),
            format!("{base}    identity_file: /keys/b\n"),
        ];
        let r = AuthModeRegistry::new();
        for changed in &changes {
            r.seed_from_config(&config(base));
            r.on_credential_adopted(&adopted("a"));
            r.seed_from_config(&config(base));
            assert!(
                r.get("a").unwrap().learned,
                "the same server: still learned"
            );
            r.seed_from_config(&config(changed));
            assert!(!r.get("a").unwrap().learned, "another server: {changed}");
        }
    }

    #[test]
    fn the_observer_marks_only_an_mtls_entry_learned() {
        let r = AuthModeRegistry::new();
        r.seed_from_config(&config(
            "servers:\n  a:\n    host: a\n    auth_mode: mtls\n  o:\n    host: o\n    \
             auth_mode: open\n",
        ));
        r.on_credential_adopted(&adopted("a"));
        r.on_credential_adopted(&adopted("o"));
        r.on_credential_adopted(&adopted("unknown"));
        assert!(r.get("a").unwrap().learned);
        assert!(!r.get("o").unwrap().learned);
        assert_eq!(r.get("unknown"), None, "the observer adds no server");
    }

    /// Review sol 6: an adoption is bound to the server its provider was built for. One
    /// from a provider for the earlier server, arriving after a reseed to another, marks
    /// nothing; the provider built for the entry as it reads now does.
    #[test]
    fn a_late_adoption_for_an_earlier_server_marks_nothing() {
        let entry = |host: &str| {
            format!(
                "servers:\n  a:\n    host: {host}\n    api_url: https://{host}:18443\n    \
                 tls_cert_fingerprint: sha256:aa\n    ssh_port: 2222\n    auth_mode: mtls\n"
            )
        };
        let r = Arc::new(AuthModeRegistry::new());
        let old = config(&entry("a.example.test"));
        r.seed_from_config(&old);
        let old_observer = r.observer_for(&old.servers[0]);

        let new = config(&entry("b.example.test"));
        r.seed_from_config(&new);
        old_observer.on_credential_adopted(&adopted("a"));
        assert!(!r.get("a").unwrap().learned, "the earlier server's event");

        let new_observer = r.observer_for(&new.servers[0]);
        new_observer.on_credential_adopted(&adopted("other"));
        assert!(!r.get("a").unwrap().learned, "another entry's name");
        new_observer.on_credential_adopted(&adopted("a"));
        assert!(r.get("a").unwrap().learned);
    }

    /// Review neon r2 4: A, then B, then A again. A provider built for the first A
    /// names the same server as the entry does now, but was built before the reseeds:
    /// its late event marks nothing. The provider built after the last reseed does.
    #[test]
    fn a_late_adoption_from_before_a_reseed_marks_nothing_after_a_to_b_to_a() {
        let entry = |host: &str| {
            format!(
                "servers:\n  a:\n    host: {host}\n    api_url: https://{host}:18443\n    \
                 tls_cert_fingerprint: sha256:aa\n    ssh_port: 2222\n    auth_mode: mtls\n"
            )
        };
        let r = Arc::new(AuthModeRegistry::new());
        let a = config(&entry("a.example.test"));
        r.seed_from_config(&a);
        let p1 = r.observer_for(&a.servers[0]);
        r.seed_from_config(&config(&entry("b.example.test")));
        r.seed_from_config(&a);

        p1.on_credential_adopted(&adopted("a"));
        assert!(
            !r.get("a").unwrap().learned,
            "P1's event is from before the reseeds"
        );
        r.observer_for(&a.servers[0])
            .on_credential_adopted(&adopted("a"));
        assert!(r.get("a").unwrap().learned);
    }

    #[test]
    fn snapshot_is_name_sorted() {
        let r = AuthModeRegistry::new();
        r.seed_from_config(&config(
            "servers:\n  z:\n    host: z\n    auth_mode: open\n  a:\n    host: a\n    \
             auth_mode: mtls\n",
        ));
        let names: Vec<_> = r.snapshot().into_iter().map(|(n, _)| n).collect();
        assert_eq!(names, vec!["a".to_string(), "z".to_string()]);
    }
}
