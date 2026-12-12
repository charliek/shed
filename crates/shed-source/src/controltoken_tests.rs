//! The control-credential provider ([`crate::controltoken`]), resolving servers from a
//! real shed CLI config through [`crate::discovery::resolver`], the resolver production
//! passes (plan 039 PR B; these moved here from the retired broker, which resolved
//! through its own reader).

use crate::controltoken::*;
use crate::minter::{Minted, Minter, MinterError, RelayedCredential};
use crate::target::ServerTarget;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};

/// The provider as production builds it: resolving through this crate's discovery.
fn provider(minter: Arc<dyn Minter>, source_path: &str) -> ControlTokenProvider {
    ControlTokenProvider::new(minter, source_path, crate::discovery::resolver())
}

fn write_config(content: &str) -> (tempfile::TempDir, String) {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("config.yaml");
    std::fs::write(&path, content).unwrap();
    (dir, path.to_string_lossy().into_owned())
}

const PROD_SECURE: &str = "\
servers:
  prod:
    api_url: https://prod.example.test:8443
    host: prod.example.test
    tls_cert_fingerprint: sha256:0000000000000000000000000000000000000000000000000000000000000000
    ssh_port: 2222
    auth_mode: mtls
";

/// Every entry the resolver refuses, each before any SSH round trip, in the gate order:
/// the mode (plan 047 U3: the mode, not the transport, selects minting; `open` refused
/// with it), then the SSH endpoint, then https, then the pin (plan 047 U1).
const REFUSED: &str = "\
servers:
  no-ssh:
    api_url: https://nossh.example.test:8443
    host: nossh.example.test
    tls_cert_fingerprint: sha256:0000000000000000000000000000000000000000000000000000000000000000
    auth_mode: mtls
  no-mode:
    api_url: https://nomode.example.test:8443
    host: nomode.example.test
    ssh_port: 2222
  no-mode-no-ssh:
    api_url: https://nomodenossh.example.test:8443
    host: nomodenossh.example.test
  open-no-ssh:
    api_url: https://opennossh.example.test:8443
    host: opennossh.example.test
    auth_mode: open
  token:
    api_url: https://token.example.test:8443
    host: token.example.test
    ssh_port: 2222
    auth_mode: token
  open-http:
    host: open.example.test
    http_port: 8080
    ssh_port: 2222
    auth_mode: open
  open-https:
    api_url: https://openhttps.example.test:8443
    host: openhttps.example.test
    ssh_port: 2222
    auth_mode: open
  mtls-http:
    host: mtlshttp.example.test
    http_port: 8080
    ssh_port: 2222
    auth_mode: mtls
  mtls-unpinned:
    api_url: https://unpinned.example.test:8443
    host: unpinned.example.test
    ssh_port: 2222
    auth_mode: mtls
";

/// A `Minter` that records the relayed CSR + scope and answers with a scripted bundle.
struct RelayMinter {
    reply: RelayedCredential,
    seen: Mutex<Vec<(String, String)>>, // (scope, csr)
    calls: AtomicUsize,
}
impl RelayMinter {
    fn new(reply: RelayedCredential) -> Arc<Self> {
        Arc::new(Self {
            reply,
            seen: Mutex::new(Vec::new()),
            calls: AtomicUsize::new(0),
        })
    }
}
#[async_trait::async_trait]
impl Minter for RelayMinter {
    async fn mint(&self, _t: &ServerTarget, _scope: &str) -> Result<Minted, MinterError> {
        panic!("the relay must not mint with a key of its own")
    }
    async fn mint_relayed(
        &self,
        _t: &ServerTarget,
        scope: &str,
        csr_base64: &str,
    ) -> Result<RelayedCredential, MinterError> {
        self.calls.fetch_add(1, Ordering::SeqCst);
        self.seen
            .lock()
            .unwrap()
            .push((scope.to_string(), csr_base64.to_string()));
        Ok(self.reply.clone())
    }
}

fn certificate() -> RelayedCredential {
    RelayedCredential {
        client_cert: "-----BEGIN CERTIFICATE-----\nMIIB\n-----END CERTIFICATE-----\n".into(),
        cert_serial: "0a1b".into(),
        expiry: Some(1_893_456_000),
    }
}

#[tokio::test]
async fn every_refused_entry_is_refused_before_any_mint() {
    let (_d, cfg) = write_config(REFUSED);
    let rm = RelayMinter::new(certificate());
    let p = provider(rm.clone(), &cfg);
    let err = |name: &'static str| {
        let p = &p;
        async move { p.mint_control_credential(name, "QUJD").await.unwrap_err() }
    };

    assert_eq!(err("missing").await, "unknown server \"missing\"");
    assert_eq!(
        err("no-ssh").await,
        "server \"no-ssh\" has no ssh endpoint to mint a control credential over"
    );
    assert_eq!(
        err("no-mode").await,
        shed_core::config::entry_mode_refusal("no-mode", "")
    );
    assert_eq!(
        err("token").await,
        shed_core::config::entry_mode_refusal("token", "token")
    );
    // Review neon PR3 5: the mode is judged before the SSH endpoint.
    assert_eq!(
        err("no-mode-no-ssh").await,
        shed_core::config::entry_mode_refusal("no-mode-no-ssh", "")
    );
    // An open entry is never minted for, over https or not, with or without SSH.
    for name in ["open-http", "open-https", "open-no-ssh"] {
        assert_eq!(
            err(name).await,
            format!(
                "server \"{name}\" runs auth.mode: open; it takes no credential, so none is minted"
            )
        );
    }
    assert_eq!(
        err("mtls-http").await,
        "server \"mtls-http\" is not a secure (https) server; control-credential minting is unavailable"
    );
    // Review neon 7: the pin is checked before SSH too.
    assert_eq!(
        err("mtls-unpinned").await,
        "server \"mtls-unpinned\": an auth.mode: mtls entry needs a pinned https URL \
         (tls_cert_fingerprint); nothing is sent without one"
    );
    assert_eq!(rm.calls.load(Ordering::SeqCst), 0, "no SSH round trip");
}

/// Review O5: every refusal shows a hand-edited name escaped, never its control
/// characters, before any mint.
#[tokio::test]
async fn a_refusal_shows_the_name_escaped() {
    let rm = RelayMinter::new(certificate());
    let entry = |name: &str, url: &str, ssh_port: u16, mode: &str| ServerTarget {
        name: name.into(),
        url: url.into(),
        tls_fingerprint: String::new(),
        ssh_host: "127.0.0.1".into(),
        ssh_port,
        auth_mode: mode.into(),
        user: String::new(),
        identity_file: String::new(),
    };
    let targets = vec![
        entry("open\u{1b}[2J", "https://127.0.0.1:18443", 2222, "open"),
        entry("plain\r", "http://127.0.0.1:8080", 2222, "mtls"),
        entry("nossh\u{7}", "https://127.0.0.1:18443", 0, "mtls"),
    ];
    let p = ControlTokenProvider::new(
        rm.clone(),
        "/unused",
        Arc::new(move |_: &str| Ok(targets.clone())),
    );
    let err = |name: &'static str| {
        let p = &p;
        async move { p.mint_control_credential(name, "QUJD").await.unwrap_err() }
    };
    assert_eq!(
        err("open\u{1b}[2J").await,
        "server \"open\\u{1b}[2J\" runs auth.mode: open; it takes no credential, so none is minted"
    );
    assert_eq!(
        err("plain\r").await,
        "server \"plain\\r\" is not a secure (https) server; control-credential minting is unavailable"
    );
    assert_eq!(
        err("nossh\u{7}").await,
        "server \"nossh\\u{7}\" has no ssh endpoint to mint a control credential over"
    );
    assert_eq!(err("gone\n").await, "unknown server \"gone\\n\"");
    assert_eq!(rm.calls.load(Ordering::SeqCst), 0, "no SSH round trip");
}

/// The relay passes the caller's CSR through verbatim on the CONTROL scope, never
/// generates a keypair, and maps the bundle onto the certificate fields.
#[tokio::test]
async fn credential_get_relays_the_callers_csr() {
    let (_d, cfg) = write_config(PROD_SECURE);
    let rm = RelayMinter::new(certificate());
    let p = provider(rm.clone(), &cfg);

    let got = p
        .mint_control_credential("prod", "QUJDREVG==")
        .await
        .unwrap();
    assert_eq!(got.cert_serial, "0a1b");
    assert!(got.client_cert.contains("BEGIN CERTIFICATE"));
    assert_eq!(got.expires_at.as_deref(), Some("2030-01-01T00:00:00Z"));

    assert_eq!(
        *rm.seen.lock().unwrap(),
        vec![("control".to_string(), "QUJDREVG==".to_string())],
        "the CSR must cross verbatim on the control scope"
    );

    // Debug elides the certificate.
    assert!(!format!("{got:?}").contains("BEGIN CERTIFICATE"));
}

/// The mode gate is case-insensitive (Go's EqualFold); the endpoint gate still applies.
#[tokio::test]
async fn credential_get_resolves_the_mode_case_insensitively() {
    let (_d, cfg) = write_config(
        "\
servers:
  certs-shouty:
    api_url: https://certs2.example.test:8443
    host: certs2.example.test
    tls_cert_fingerprint: sha256:0000000000000000000000000000000000000000000000000000000000000000
    ssh_port: 2222
    auth_mode: MTLS
",
    );
    let rm = RelayMinter::new(certificate());
    let p = provider(rm.clone(), &cfg);
    p.mint_control_credential("certs-shouty", "QUJD")
        .await
        .unwrap();
    assert_eq!(rm.calls.load(Ordering::SeqCst), 1);
}

/// Concurrent asks do NOT coalesce: two requests carry two different CSRs, so one
/// answer cannot serve both.
#[tokio::test]
async fn credential_get_does_not_coalesce() {
    struct GatedRelay {
        calls: AtomicUsize,
        release: tokio::sync::Semaphore,
    }
    #[async_trait::async_trait]
    impl Minter for GatedRelay {
        async fn mint(&self, _t: &ServerTarget, _s: &str) -> Result<Minted, MinterError> {
            unreachable!()
        }
        async fn mint_relayed(
            &self,
            _t: &ServerTarget,
            _scope: &str,
            _csr: &str,
        ) -> Result<RelayedCredential, MinterError> {
            self.calls.fetch_add(1, Ordering::SeqCst);
            let _p = self.release.acquire().await.unwrap();
            Ok(certificate())
        }
    }
    let (_d, cfg) = write_config(PROD_SECURE);
    let gm = Arc::new(GatedRelay {
        calls: AtomicUsize::new(0),
        release: tokio::sync::Semaphore::new(0),
    });
    let p = Arc::new(provider(gm.clone(), &cfg));

    let mut handles = Vec::new();
    for i in 0..3 {
        let p = p.clone();
        handles.push(tokio::spawn(async move {
            p.mint_control_credential("prod", &format!("CSR{i}")).await
        }));
    }
    tokio::time::sleep(std::time::Duration::from_millis(50)).await;
    gm.release.add_permits(3);
    for h in handles {
        h.await.unwrap().unwrap();
    }
    assert_eq!(
        gm.calls.load(Ordering::SeqCst),
        3,
        "each request carries its own CSR and must get its own mint"
    );
}

// The `load_discovered_servers` unit + golden tests moved to `discovery.rs`
// alongside the hoisted function (the ssh_port=0-vs-22 + empty-host + sort +
// malformed divergences it pins).
