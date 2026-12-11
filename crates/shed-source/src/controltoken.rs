//! The control-credential provider — a Rust port of the retired Go daemon's
//! `controltoken.go`. It resolves servers through an injected [`ServerResolver`] (plan
//! 039 §3.7): this crate has no YAML parser, so the embedder passes the reader.
//!
//! [`ControlTokenProvider`] relays the app's CSR over a server's SSH `_bootstrap`
//! channel in the CONTROL scope and returns the certificate the server issued for it.
//! Minting is BROAD: it can mint for any server in the shed CLI config the SSH key is
//! allowlisted on. It **always mints fresh**: the result belongs to the caller's keypair,
//! and a restarted server silently invalidates control credentials.

use std::sync::Arc;

use shed_core::config::AuthMode;

use crate::minter::{Minter, SCOPE_CONTROL};
use crate::target::ServerTarget;
use crate::time::rfc3339_utc;

/// The shed CLI config (`~/.shed/config.yaml`) the control-credential provider resolves
/// servers from in single-server mode (mirror `config.go:DefaultDiscoverySource`).
/// The single canonical definition: the broker's `config` re-exports it, because its
/// discovery `apply_defaults` uses it too.
pub const DEFAULT_DISCOVERY_SOURCE: &str = "~/.shed/config.yaml";

/// Reads the shed CLI config at a (tilde-expanded) path and returns one
/// [`ServerTarget`] per registered server; `Err(message)` when the file cannot be read
/// or parsed. A missing file is not an error (an empty list).
///
/// Injected into [`ControlTokenProvider::new`] because the reader is not this crate's:
/// the broker passes its saphyr-backed `discovery::load_discovered_servers`. Whatever
/// is passed must keep that reader's rule that an entry without `ssh_port` reads as
/// port 0 ("no ssh endpoint"), never 22, or a control credential would be minted
/// against a port the config never named.
pub type ServerResolver = Arc<dyn Fn(&str) -> Result<Vec<ServerTarget>, String> + Send + Sync>;

/// A CONTROL-scoped certificate minted for a CALLER-SUPPLIED CSR.
///
/// It carries no private key, and that is the entire point: the app generates its own
/// keypair, sends only the CSR, and keeps the private half in its own process (plan 001
/// D6's ownership table). The provider is a RELAY here, not a credential holder.
#[derive(Clone, PartialEq, Eq)]
pub struct MintedControlCredential {
    /// The PEM leaf issued for the submitted CSR.
    pub client_cert: String,
    /// The issued certificate's serial in lower-case hex.
    pub cert_serial: String,
    /// RFC3339 UTC, whole seconds. `None` when the server reported no expiry.
    pub expires_at: Option<String>,
}

impl std::fmt::Debug for MintedControlCredential {
    /// The certificate is public material but is elided — it is long, and its serial
    /// identifies it.
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("MintedControlCredential")
            .field("client_cert_len", &self.client_cert.len())
            .field("cert_serial", &self.cert_serial)
            .field("expires_at", &self.expires_at)
            .finish()
    }
}

/// Mints a CONTROL-scoped certificate for a CSR the caller generated. The production
/// implementation is [`ControlTokenProvider`].
#[async_trait::async_trait]
pub trait ControlCredentialMinter: Send + Sync {
    /// Run a control-scope bootstrap for `server`, passing `csr_base64` through VERBATIM,
    /// and return the certificate the server issued. An empty CSR is refused before any
    /// SSH (plan 047 U4).
    ///
    /// This path deliberately does NOT generate a keypair: a certificate issued for a key
    /// the provider holds would be useless to the app that has to present it.
    async fn mint_control_credential(
        &self,
        server: &str,
        csr_base64: &str,
    ) -> Result<MintedControlCredential, String>;
}

/// Answers the app's control-credential requests by relaying its CSR over SSH (mirror
/// `controltoken.go:controlTokenProvider`).
pub struct ControlTokenProvider {
    minter: Arc<dyn Minter>,
    /// The shed CLI config to resolve servers from (tilde-expanded).
    source_path: String,
    /// Reads `source_path` ([`ServerResolver`]).
    resolve_servers: ServerResolver,
}

impl ControlTokenProvider {
    /// `resolve_servers` reads the shed CLI config at `source_path` (tilde-expanded
    /// here first); see [`ServerResolver`].
    pub fn new(
        minter: Arc<dyn Minter>,
        source_path: &str,
        resolve_servers: ServerResolver,
    ) -> Self {
        Self {
            minter,
            source_path: crate::paths::expand_tilde(source_path),
            resolve_servers,
        }
    }

    /// Look the server up by name in the shed CLI config. Minting requires an entry in
    /// `auth_mode: mtls` (plan 047 U3: the mode, not the transport, selects minting; an
    /// unusable mode and `open` are refused first, as Go does), an SSH endpoint (to
    /// bootstrap over) and a pinned https server. Rejects **before any mint**, in that
    /// order.
    fn resolve(&self, name: &str) -> Result<ServerTarget, String> {
        let targets = (self.resolve_servers)(&self.source_path)
            .map_err(|e| format!("reading server config: {e}"))?;
        // Every message shows the name escaped: a hand-edited one can carry control
        // characters.
        let shown = shed_core::token::display_server_name(name);
        for t in targets {
            if t.name == name {
                match t.mode()? {
                    AuthMode::Mtls => {}
                    AuthMode::Open => {
                        return Err(format!(
                            "server {shown} runs auth.mode: open; it takes no credential, so \
                             none is minted"
                        ))
                    }
                }
                if t.ssh_host.is_empty() || t.ssh_port == 0 {
                    return Err(format!(
                        "server {shown} has no ssh endpoint to mint a control credential over"
                    ));
                }
                if !t.is_https() {
                    return Err(format!(
                        "server {shown} is not a secure (https) server; control-credential minting is unavailable"
                    ));
                }
                // The pin too (plan 047 U1): a certificate is never presented without
                // one, so none is minted for an entry that has none.
                t.usable()?;
                return Ok(t);
            }
        }
        Err(format!("unknown server {shown}"))
    }
}

#[async_trait::async_trait]
impl ControlCredentialMinter for ControlTokenProvider {
    /// Always FRESH and never cached: the result belongs to the CALLER's keypair, so
    /// caching it would mean handing one app's credential to whoever asked next.
    async fn mint_control_credential(
        &self,
        server: &str,
        csr_base64: &str,
    ) -> Result<MintedControlCredential, String> {
        let target = self.resolve(server)?;
        let relayed = self
            .minter
            .mint_relayed(&target, SCOPE_CONTROL, csr_base64)
            .await
            .map_err(|e| e.message().to_string())?;
        Ok(MintedControlCredential {
            client_cert: relayed.client_cert,
            cert_serial: relayed.cert_serial,
            expires_at: relayed.expiry.map(rfc3339_utc),
        })
    }
}

#[cfg(test)]
#[path = "controltoken_tests.rs"]
mod tests;
