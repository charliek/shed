//! A [`shed_core::token::TokenMinter`] over this crate's control-credential provider
//! ([`crate::controltoken::ControlTokenProvider`]) (plan 039 §3.7, commit 2): what an
//! embedder hands shed-core's `Backend` as its control minter.
//!
//! Two different types share the name `ControlTokenProvider`: shed-core's (the FSM in
//! front of a [`TokenMinter`], which generates the keypair and sends the CSR) and this
//! crate's (which runs the SSH bootstrap). [`SourceTokenMinter`] sits between them: it
//! relays shed-core's CSR verbatim and maps the issued certificate onto shed-core's,
//! refusing every shape that is not exactly one complete certificate
//! ([`credential_from_parts`]), so a bad mint sends nothing.

use std::sync::Arc;

use shed_core::http::ShedError;
use shed_core::token::{limits, CredentialRequest, MintedCertificate, TokenMinter};

use crate::controltoken::{ControlCredentialMinter, ControlTokenProvider, MintedControlCredential};
use crate::time::parse_rfc3339_to_unix;

/// shed-core's [`TokenMinter`] over the control-credential provider.
pub struct SourceTokenMinter {
    credentials: Arc<dyn ControlCredentialMinter>,
}

impl SourceTokenMinter {
    /// Over the provider (production).
    pub fn new(provider: Arc<ControlTokenProvider>) -> Self {
        Self::over(provider as Arc<dyn ControlCredentialMinter>)
    }

    /// Over any control-credential minter (tests drive it against a stand-in).
    pub fn over(credentials: Arc<dyn ControlCredentialMinter>) -> Self {
        SourceTokenMinter { credentials }
    }
}

#[async_trait::async_trait]
impl TokenMinter for SourceTokenMinter {
    /// Relays shed-core's CSR (the provider holds the private half; nothing here makes
    /// a second keypair) and maps the issued certificate.
    async fn mint_credential(
        &self,
        server: &str,
        req: &CredentialRequest,
    ) -> Result<MintedCertificate, ShedError> {
        let minted = self
            .credentials
            .mint_control_credential(server, req.csr_base64())
            .await
            .map_err(ShedError::Config)?;
        credential_from_parts(minted, server)
    }
}

/// The certificate-shape rules: sizes first, a present expiry must parse, and the
/// certificate must be there.
pub fn credential_from_parts(
    m: MintedControlCredential,
    server: &str,
) -> Result<MintedCertificate, ShedError> {
    let refuse = |msg: String| Err(ShedError::Config(msg));
    // The entry's name as the config holds it may carry control characters: shown
    // escaped, in every refusal.
    let server = shed_core::token::display_server_name(server);
    if m.client_cert.len() > limits::MAX_CLIENT_CERT_BYTES {
        return refuse(format!(
            "the minter returned an oversized certificate for {server}; refusing"
        ));
    }
    if m.cert_serial.len() > limits::MAX_CERT_SERIAL_BYTES {
        return refuse(format!(
            "the minter returned an oversized certificate serial for {server}; refusing"
        ));
    }
    let expires_at_unix = match m.expires_at.as_deref().filter(|e| !e.is_empty()) {
        None => None,
        Some(raw) => match parse_rfc3339_to_unix(raw) {
            Ok(Some(s)) => Some(s.max(0) as u64),
            _ => {
                return refuse(format!(
                    "the minter returned an unparseable expiry {raw:?} for {server}; refusing"
                ))
            }
        },
    };
    if m.client_cert.is_empty() {
        return refuse(format!("the minter returned no certificate for {server}"));
    }
    Ok(MintedCertificate {
        cert_pem: m.client_cert,
        serial: m.cert_serial,
        expires_at_unix,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::Mutex;

    /// Records the CSR it was handed and answers with `answer`.
    struct Creds {
        seen: Mutex<Vec<(String, String)>>,
        answer: Result<MintedControlCredential, String>,
    }

    #[async_trait::async_trait]
    impl ControlCredentialMinter for Creds {
        async fn mint_control_credential(
            &self,
            server: &str,
            csr: &str,
        ) -> Result<MintedControlCredential, String> {
            self.seen
                .lock()
                .unwrap()
                .push((server.to_string(), csr.to_string()));
            self.answer.clone()
        }
    }

    fn cred(cert: &str, serial: &str) -> MintedControlCredential {
        MintedControlCredential {
            client_cert: cert.into(),
            cert_serial: serial.into(),
            expires_at: Some("2030-01-01T00:00:00Z".into()),
        }
    }

    fn minter(answer: Result<MintedControlCredential, String>) -> (SourceTokenMinter, Arc<Creds>) {
        let creds = Arc::new(Creds {
            seen: Mutex::new(Vec::new()),
            answer,
        });
        (SourceTokenMinter::over(creds.clone()), creds)
    }

    #[tokio::test]
    async fn the_csr_is_relayed_verbatim_and_a_certificate_comes_back() {
        let (m, creds) = minter(Ok(cred("PEM", "0a")));
        let req = CredentialRequest::with_csr("Q1NS");
        let c = m.mint_credential("prod", &req).await.unwrap();
        assert_eq!((c.cert_pem.as_str(), c.serial.as_str()), ("PEM", "0a"));
        assert_eq!(c.expires_at_unix, Some(1_893_456_000));
        assert_eq!(
            creds.seen.lock().unwrap().as_slice(),
            &[("prod".to_string(), "Q1NS".to_string())]
        );
    }

    #[tokio::test]
    async fn every_bad_shape_fails_closed() {
        let cases = [
            (
                Err("ssh: host key mismatch".to_string()),
                "host key mismatch",
            ),
            (Ok(cred("", "")), "no certificate"),
            (
                Ok(cred(&"c".repeat(limits::MAX_CLIENT_CERT_BYTES + 1), "")),
                "oversized certificate",
            ),
            (
                Ok(cred("PEM", &"0".repeat(limits::MAX_CERT_SERIAL_BYTES + 1))),
                "oversized certificate serial",
            ),
            (
                Ok(MintedControlCredential {
                    expires_at: Some("next tuesday".into()),
                    ..cred("PEM", "")
                }),
                "unparseable expiry",
            ),
        ];
        for (answer, want) in cases {
            let (m, _) = minter(answer);
            let req = CredentialRequest::with_csr("Q1NS");
            match m.mint_credential("prod", &req).await {
                Err(ShedError::Config(msg)) => assert!(msg.contains(want), "{want}: {msg}"),
                other => panic!("{want}: {other:?}"),
            }
        }
    }

    /// Every refusal shows the entry's name escaped (review sol 7 / neon 8): a name
    /// carrying an escape sequence or a newline never reaches a message raw.
    #[tokio::test]
    async fn a_refusal_shows_the_name_escaped() {
        let name = "pr\u{1b}[2J\nod";
        let shapes = [
            cred("", ""),
            cred(&"c".repeat(limits::MAX_CLIENT_CERT_BYTES + 1), ""),
            cred("PEM", &"0".repeat(limits::MAX_CERT_SERIAL_BYTES + 1)),
            MintedControlCredential {
                expires_at: Some("next tuesday".into()),
                ..cred("PEM", "")
            },
        ];
        for shape in shapes {
            let (m, _) = minter(Ok(shape));
            let req = CredentialRequest::with_csr("Q1NS");
            match m.mint_credential(name, &req).await {
                Err(ShedError::Config(msg)) => {
                    assert!(!msg.contains('\u{1b}') && !msg.contains('\n'), "{msg:?}");
                    assert!(msg.contains(r#""pr\u{1b}[2J\nod""#), "{msg:?}");
                }
                other => panic!("{other:?}"),
            }
        }
    }

    /// Over the real provider, through this crate's discovery: an entry with no
    /// `ssh_port`, and an `auth_mode: open` entry, refuse before any mint, as
    /// shed-core's provider will see them.
    #[tokio::test]
    async fn over_the_provider_a_refused_entry_never_mints() {
        use crate::minter::{Minted, Minter, MinterError};
        use crate::target::ServerTarget;
        struct Never;
        #[async_trait::async_trait]
        impl Minter for Never {
            async fn mint(&self, _: &ServerTarget, _: &str) -> Result<Minted, MinterError> {
                panic!("no mint")
            }
            async fn mint_relayed(
                &self,
                _: &ServerTarget,
                _: &str,
                _: &str,
            ) -> Result<crate::minter::RelayedCredential, MinterError> {
                panic!("no mint")
            }
        }
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("config.yaml");
        std::fs::write(
            &path,
            "servers:\n    prod:\n        host: prod.example.test\n        api_url: https://prod.example.test:18443\n        tls_cert_fingerprint: sha256:00\n        auth_mode: mtls\n    open:\n        host: 127.0.0.1\n        ssh_port: 2222\n        auth_mode: open\n",
        )
        .unwrap();
        let provider = Arc::new(ControlTokenProvider::new(
            Arc::new(Never),
            path.to_str().unwrap(),
            crate::discovery::resolver(),
        ));
        let m = SourceTokenMinter::new(provider);
        let req = CredentialRequest::with_csr("Q1NS");
        for (server, want) in [("prod", "no ssh endpoint"), ("open", "auth.mode: open")] {
            match m.mint_credential(server, &req).await {
                Err(ShedError::Config(msg)) => assert!(msg.contains(want), "{msg}"),
                other => panic!("{other:?}"),
            }
        }
    }
}
