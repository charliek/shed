//! A resolved shed server the source mints for: [`ServerTarget`], pure data.
//!
//! Moved here from the retired broker's `discovery` module (plan 039 §3.7).

/// A resolved shed server this agent brokers for (mirror `config.go:ServerTarget`).
/// `name` is the identity key (empty in single-server mode); `url` is the broker base
/// URL. `ssh_host`/`ssh_port` are the SSH endpoint used to mint over `_bootstrap`;
/// `ssh_port == 0` means the entry omitted it (the agent can't self-mint).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ServerTarget {
    pub name: String,
    pub url: String,
    pub tls_fingerprint: String,
    pub ssh_host: String,
    pub ssh_port: u16,
    /// The entry's mode as recorded in the shed CLI config (`"mtls"`, `"open"`, or
    /// anything else, `""` for an entry with none), kept verbatim. Mirror
    /// `config.go:ServerTarget.AuthMode`. Interpreted by [`Self::mode`]: `mtls` mints a
    /// certificate over SSH, `open` takes no credential, and anything else is refused
    /// with the entry's refusal, nothing dialled (plan 047 §2).
    pub auth_mode: String,
    /// The named user the shed CLI recorded for this entry (`user`; empty when absent or
    /// null; [`shed_core::config::USER_NOT_A_STRING`] when it is a list or a map).
    /// The credential sources hold their certificates to it: one issued for another named
    /// user, or one that names no user, is refused (plan 037 §3.2.2). Part of the target,
    /// so a changed `user` restarts the server's sources (the supervisor's whole-target
    /// compare).
    pub user: String,
    /// The SSH key the shed CLI recorded for this entry (`identity_file`; empty when absent
    /// or null; [`shed_core::identityfile::IDENTITY_FILE_UNREADABLE`] when it is a list, a
    /// map, or a value not read exactly, and
    /// [`shed_core::identityfile::IDENTITY_FILE_ENTRY_UNREADABLE`] for an entry with a merge
    /// key or a tagged key, each of which every check refuses). The minter runs ssh with it (`-i <path> -o
    /// IdentitiesOnly=yes -o ControlMaster=no -o ControlPath=none`), checking the file
    /// first (plan 037 A8). Part of the target, so a changed `identity_file` restarts the
    /// server's sources.
    pub identity_file: String,
}

impl ServerTarget {
    /// Whether the server is reached over https (scheme, not fingerprint presence).
    /// A certificate is only ever presented to a pinned https server; this is the
    /// transport half of that rule, [`Self::mode`] the other.
    pub fn is_https(&self) -> bool {
        self.url.to_lowercase().starts_with("https://")
    }

    /// The mode this server is used in: `mtls` or `open` (any case, mirror
    /// `strings.EqualFold`), else the entry's refusal
    /// ([`shed_core::config::entry_mode_refusal`]), the same text every way in reports.
    pub fn mode(&self) -> Result<shed_core::config::AuthMode, String> {
        if self.auth_mode.eq_ignore_ascii_case("mtls") {
            Ok(shed_core::config::AuthMode::Mtls)
        } else if self.auth_mode.eq_ignore_ascii_case("open") {
            Ok(shed_core::config::AuthMode::Open)
        } else {
            Err(shed_core::config::entry_mode_refusal(
                &self.name,
                &self.auth_mode,
            ))
        }
    }

    /// [`Self::mode`], with the transport rule the control path applies too (plan 047
    /// U1): an `mtls` entry is used only at a pinned https URL, since its certificate
    /// is never presented without a pin. One that has none is refused with the text
    /// shed-core's client gives the same entry, and nothing is minted or dialled.
    pub fn usable(&self) -> Result<shed_core::config::AuthMode, String> {
        let mode = self.mode()?;
        if mode == shed_core::config::AuthMode::Mtls
            && (!self.is_https() || self.tls_fingerprint.is_empty())
        {
            return Err(format!(
                "server {}: an auth.mode: mtls entry needs a pinned https URL \
                 (tls_cert_fingerprint); nothing is sent without one",
                shed_core::token::display_server_name(&self.name)
            ));
        }
        Ok(mode)
    }
}
