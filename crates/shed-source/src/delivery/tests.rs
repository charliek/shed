use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use rustls::sign::CertifiedKey;
use tokio::sync::{watch, Notify};

use super::fake::Fake;
use super::*;

pub(crate) const MACHINE_ID: &str = "5f0c6e2a9b8d4c1e7a3f2b6d8e9c0a1b";

pub(crate) fn machine() -> MachineIdentity {
    MachineIdentity {
        id: MACHINE_ID.into(),
        name: "ada laptop".into(),
    }
}

pub(crate) fn fast() -> Timing {
    Timing {
        min_backoff: Duration::from_millis(20),
        max_backoff: Duration::from_millis(200),
        held_reset: Duration::from_secs(60),
        silence: Duration::from_secs(10),
        answer_timeout: Duration::from_secs(5),
        header_timeout: Duration::from_secs(5),
        refresh_check: Duration::from_secs(60),
        service_recheck: Duration::from_secs(60),
        machine_recheck: Duration::from_secs(60),
    }
}

pub(crate) fn target(url: &str) -> ServerTarget {
    ServerTarget {
        name: "mini".into(),
        url: url.into(),
        tls_fingerprint: String::new(),
        ssh_host: "127.0.0.1".into(),
        ssh_port: 0,
        auth_mode: String::new(),
        user: String::new(),
        identity_file: String::new(),
    }
}

/// A `request` event for request `id`, deadline `deadline`.
pub(crate) fn request_event(id: &str, deadline: &str) -> String {
    request_event_in(2, id, deadline)
}

/// A `request` event of contract `version` for request `id`, deadline `deadline`.
pub(crate) fn request_event_in(version: u32, id: &str, deadline: &str) -> String {
    format!(
        "event: request\ndata: {{\"version\":{version},\"id\":\"{id}\",\"reason\":\"create\",\"deadline\":\"{deadline}\",\"user\":\"ada\",\"shed\":{{\"name\":\"widgets\",\"id\":\"q6c3g4ymb5m2dkxwe7kyz5hhzu\",\"backend\":\"firecracker\"}}}}\n\n"
    )
}

pub(crate) const FAR: &str = "2999-01-01T00:00:00Z";

/// Answers every request with no items, after `gate` (when set) is released; records
/// the requests and the outcomes.
#[derive(Default)]
pub(crate) struct Recorder {
    pub gate: Option<Arc<Notify>>,
    pub requests: Mutex<Vec<String>>,
    pub outcomes: Mutex<Vec<(String, AnswerOutcome)>>,
    pub decline: bool,
}

#[async_trait::async_trait]
impl Answerer for Recorder {
    async fn answer(&self, _server: &str, request: Request) -> Option<Answer> {
        self.requests.lock().unwrap().push(request.id.clone());
        if let Some(g) = &self.gate {
            g.notified().await;
        }
        (!self.decline).then(|| Answer::empty(&request, Vec::new()))
    }
    fn outcome(&self, _server: &str, request_id: &str, outcome: &AnswerOutcome) {
        self.outcomes
            .lock()
            .unwrap()
            .push((request_id.to_string(), outcome.clone()));
    }
}

struct Running {
    status: SharedStatus,
    stop: watch::Sender<bool>,
    task: tokio::task::JoinHandle<()>,
}

impl Running {
    async fn stop(self) -> StreamStatus {
        self.stop.send(true).unwrap();
        tokio::time::timeout(Duration::from_secs(10), self.task)
            .await
            .expect("the client stops")
            .unwrap();
        self.status.lock().unwrap().clone()
    }
    fn status(&self) -> StreamStatus {
        self.status.lock().unwrap().clone()
    }
    async fn wait_status(&self, what: &str, cond: impl Fn(&StreamStatus) -> bool) {
        let deadline = tokio::time::Instant::now() + Duration::from_secs(10);
        while !cond(&self.status()) {
            assert!(
                tokio::time::Instant::now() < deadline,
                "timed out waiting for {what}: {:?}",
                self.status()
            );
            tokio::time::sleep(Duration::from_millis(5)).await;
        }
    }
}

fn run(fake: &Fake, creds: Arc<dyn StreamCredentials>, answerer: Arc<dyn Answerer>) -> Running {
    let client = DeliveryClient::new(&target(&fake.url), machine(), creds)
        .unwrap()
        .with_timing(fast());
    let status = new_status();
    let (stop, rx) = watch::channel(false);
    let st = status.clone();
    let task = tokio::spawn(async move { client.run(answerer, st, rx).await });
    Running { status, stop, task }
}

#[tokio::test]
async fn a_request_is_answered_on_its_stream_with_the_machine_headers() {
    let fake = Fake::start().await;
    let rec = Arc::new(Recorder::default());
    let r = run(&fake, Arc::new(NoCredentials), rec.clone());
    let stream = fake.wait_streams(1).await;
    let opened = &fake.streams()[0];
    assert_eq!(opened.machine_id.as_deref(), Some(MACHINE_ID));
    assert_eq!(opened.machine_name.as_deref(), Some("ada%20laptop"));
    let id = "0123456789abcdef0123456789abcdef";
    // A comment, an event of another type and a keepalive are not requests.
    fake.push(": keepalive\n\nevent: other\ndata: x\n\n");
    fake.push(&request_event(id, FAR));
    fake.wait("one answer", |_, p| p.len() == 1).await;
    let post = &fake.posts()[0];
    assert_eq!(post.request_id, id);
    assert_eq!(post.stream.as_deref(), Some(stream.as_str()));
    assert_eq!(post.machine_id.as_deref(), Some(MACHINE_ID));
    let body: serde_json::Value = serde_json::from_slice(&post.body).unwrap();
    assert_eq!(body["id"], id);
    assert_eq!(body["version"], 2);
    r.wait_status("answered", |s| s.answered == 1).await;
    let s = r.stop().await;
    assert_eq!((s.streams, s.requests, s.answered), (1, 1, 1));
    assert_eq!(s.state, StreamState::Stopped);
    assert_eq!(
        rec.outcomes.lock().unwrap().as_slice(),
        &[(id.to_string(), AnswerOutcome::Accepted)]
    );
}

/// A request whose stream ends before its answer is on its way is dropped, never
/// posted, and never answered on the next stream.
#[tokio::test]
async fn a_request_dies_with_its_stream() {
    let fake = Fake::start().await;
    let gate = Arc::new(Notify::new());
    let rec = Arc::new(Recorder {
        gate: Some(gate.clone()),
        ..Recorder::default()
    });
    let r = run(&fake, Arc::new(NoCredentials), rec.clone());
    fake.wait_streams(1).await;
    let first = "11111111111111111111111111111111";
    fake.push(&request_event(first, FAR));
    r.wait_status("the request read", |s| s.requests == 1).await;
    fake.end_stream();
    r.wait_status("the answer dropped", |s| s.dropped == 1)
        .await;
    let second_stream = fake.wait_streams(2).await;
    // The answerer finishes late: nothing is posted for the ended stream.
    gate.notify_one();
    let second = "22222222222222222222222222222222";
    fake.push(&request_event(second, FAR));
    r.wait_status("the second read", |s| s.requests == 2).await;
    gate.notify_one();
    fake.wait("the second answer", |_, p| !p.is_empty()).await;
    let posts = fake.posts();
    assert_eq!(posts.len(), 1, "{posts:?}");
    assert_eq!(posts[0].request_id, second);
    assert_eq!(posts[0].stream.as_deref(), Some(second_stream.as_str()));
    let s = r.stop().await;
    assert_eq!((s.dropped, s.answered), (1, 1));
    assert!(rec
        .outcomes
        .lock()
        .unwrap()
        .contains(&(first.to_string(), AnswerOutcome::DroppedStreamEnded)));
}

#[tokio::test]
async fn an_answer_past_its_deadline_is_dropped() {
    let fake = Fake::start().await;
    let rec = Arc::new(Recorder::default());
    let r = run(&fake, Arc::new(NoCredentials), rec.clone());
    fake.wait_streams(1).await;
    let id = "33333333333333333333333333333333";
    fake.push(&request_event(id, "2000-01-01T00:00:00Z"));
    r.wait_status("dropped", |s| s.dropped == 1).await;
    assert!(fake.posts().is_empty());
    r.stop().await;
    assert_eq!(
        rec.outcomes.lock().unwrap().as_slice(),
        &[(id.to_string(), AnswerOutcome::DroppedDeadline)]
    );
}

#[tokio::test]
async fn an_unreadable_request_is_counted_and_not_answered() {
    let fake = Fake::start().await;
    let rec = Arc::new(Recorder::default());
    let r = run(&fake, Arc::new(NoCredentials), rec.clone());
    fake.wait_streams(1).await;
    fake.push("event: request\ndata: {\"version\":2}\n\n");
    r.wait_status("unreadable", |s| s.unreadable == 1).await;
    let s = r.stop().await;
    assert_eq!(s.requests, 0);
    assert!(rec.requests.lock().unwrap().is_empty());
    assert!(fake.posts().is_empty());
}

#[tokio::test]
async fn refusals_set_the_state_and_are_retried() {
    let fake = Fake::start().await;
    fake.refuse_next_stream(
        403,
        r#"{"error":{"code":"SOURCE_NOT_BOUND","message":"x"},"source":{"machine_id":"fedcba9876543210fedcba9876543210","machine_name":"desk"}}"#,
        &[],
    );
    fake.refuse_next_stream(
        409,
        r#"{"error":{"code":"SOURCE_DUPLICATE_STREAM","message":"x"}}"#,
        &[],
    );
    let r = run(
        &fake,
        Arc::new(NoCredentials),
        Arc::new(Recorder::default()),
    );
    fake.wait_streams(1).await;
    r.wait_status("connected", |s| s.state == StreamState::Connected)
        .await;
    let refused: Vec<_> = fake.streams().iter().map(|s| s.id.is_some()).collect();
    assert_eq!(refused, vec![false, false, true]);
    assert_eq!(r.status().last_error, None, "a 200 clears the last error");
    r.stop().await;
}

#[tokio::test]
async fn not_bound_is_the_state_while_it_lasts() {
    let fake = Fake::start().await;
    for _ in 0..50 {
        fake.refuse_next_stream(403, r#"{"error":{"code":"SOURCE_NOT_BOUND"}}"#, &[]);
    }
    let r = run(
        &fake,
        Arc::new(NoCredentials),
        Arc::new(Recorder::default()),
    );
    r.wait_status("not bound", |s| s.state == StreamState::NotBound)
        .await;
    assert_eq!(r.status().last_error, Some(ErrorClass::NotBound));
    let s = r.stop().await;
    assert_eq!(s.state, StreamState::Stopped);
}

/// A `429`'s `Retry-After` is waited out whole, even when the backoff is shorter.
#[tokio::test]
async fn a_rate_limit_waits_its_retry_after() {
    let fake = Fake::start().await;
    fake.refuse_next_stream(
        429,
        r#"{"error":{"code":"SOURCE_RATE_LIMITED"}}"#,
        &[("Retry-After", "1")],
    );
    let r = run(
        &fake,
        Arc::new(NoCredentials),
        Arc::new(Recorder::default()),
    );
    fake.wait_streams(1).await;
    let s = fake.streams();
    let waited = s[1].at - s[0].at;
    assert!(waited >= Duration::from_secs(1), "{waited:?}");
    r.stop().await;
}

/// Counts mints: `ready` after a `refused` is a mint.
#[derive(Default)]
struct CountingCreds {
    readies: AtomicUsize,
    refusals: AtomicUsize,
}

#[async_trait::async_trait]
impl StreamCredentials for CountingCreds {
    async fn ready(&self) -> Result<(), String> {
        self.readies.fetch_add(1, Ordering::SeqCst);
        Ok(())
    }
    fn certificate(&self) -> Option<Arc<CertifiedKey>> {
        None
    }
    fn refused(&self) {
        self.refusals.fetch_add(1, Ordering::SeqCst);
    }
}

/// A 401 on the stream marks the credential refused; a 401 on an answer does too, and
/// ends the stream (its requests die), never re-sending the answer on another identity.
#[tokio::test]
async fn a_401_marks_the_credential_refused_and_ends_the_stream() {
    let fake = Fake::start().await;
    fake.refuse_next_stream(401, r#"{"error":{"code":"UNAUTHORIZED"}}"#, &[]);
    let creds = Arc::new(CountingCreds::default());
    let rec = Arc::new(Recorder::default());
    let r = run(&fake, creds.clone(), rec.clone());
    fake.wait_streams(1).await;
    assert_eq!(creds.refusals.load(Ordering::SeqCst), 1);
    fake.script_post(401, r#"{"error":{"code":"UNAUTHORIZED"}}"#);
    let id = "44444444444444444444444444444444";
    fake.push(&request_event(id, FAR));
    r.wait_status("refused", |s| s.refused == 1).await;
    fake.wait_streams(2).await;
    assert_eq!(fake.posts().len(), 1, "not re-sent");
    assert!(creds.refusals.load(Ordering::SeqCst) >= 2);
    assert!(rec.outcomes.lock().unwrap().contains(&(
        id.to_string(),
        AnswerOutcome::Failed {
            class: ErrorClass::Unauthorized
        }
    )));
    r.stop().await;
}

#[tokio::test]
async fn already_answered_counts_as_answered_and_refusals_carry_their_rule() {
    let fake = Fake::start().await;
    let rec = Arc::new(Recorder::default());
    let r = run(&fake, Arc::new(NoCredentials), rec.clone());
    fake.wait_streams(1).await;
    fake.script_post(409, r#"{"error":{"code":"already_answered"}}"#);
    fake.script_post(
        422,
        r#"{"error":{"code":"answer_refused","message":"m"},"rule":"duplicate_target"}"#,
    );
    fake.push(&request_event("66666666666666666666666666666666", FAR));
    r.wait_status("one", |s| s.answered == 1).await;
    fake.push(&request_event("77777777777777777777777777777777", FAR));
    r.wait_status("two", |s| s.refused == 1).await;
    r.stop().await;
    let outcomes = rec.outcomes.lock().unwrap().clone();
    assert_eq!(outcomes[0].1, AnswerOutcome::AlreadyAnswered);
    assert_eq!(
        outcomes[1].1,
        AnswerOutcome::Refused {
            status: 422,
            code: "answer_refused".into(),
            rule: Some("duplicate_target".into()),
        }
    );
}

/// A refusal's code and rule are reported from the contract's closed lists only: a
/// server that echoes anything else there is reported as `unknown`.
#[tokio::test]
async fn refusal_fields_outside_the_closed_lists_are_unknown() {
    let fake = Fake::start().await;
    let rec = Arc::new(Recorder::default());
    let r = run(&fake, Arc::new(NoCredentials), rec.clone());
    fake.wait_streams(1).await;
    fake.script_post(
        422,
        r#"{"error":{"code":"ghp_SENTINEL_CODE","message":"ghp_SENTINEL_MSG"},"rule":"ghp_SENTINEL_RULE"}"#,
    );
    fake.push(&request_event("12121212121212121212121212121212", FAR));
    r.wait_status("refused", |s| s.refused == 1).await;
    r.stop().await;
    let outcome = rec.outcomes.lock().unwrap()[0].1.clone();
    assert_eq!(
        outcome,
        AnswerOutcome::Refused {
            status: 422,
            code: UNKNOWN.into(),
            rule: Some(UNKNOWN.into()),
        }
    );
    assert!(!serde_json::to_string(&outcome)
        .unwrap()
        .contains("SENTINEL"));
    assert_eq!(known_code("not_stream_owner"), "not_stream_owner");
    assert_eq!(known_code("SOURCE_NOT_BOUND"), "SOURCE_NOT_BOUND");
    assert_eq!(known_code("SOURCE_IS_SERVICE"), "SOURCE_IS_SERVICE");
    assert_eq!(known_code("source_not_bound"), UNKNOWN);
    assert_eq!(known_code(""), "");
    assert_eq!(known_rule("duplicate_target"), "duplicate_target");
    assert_eq!(known_rule("gate_value_in_item"), "gate_value_in_item");
    assert_eq!(known_rule("Duplicate_Target"), UNKNOWN);
}

/// A server that accepts the stream's request and never sends its headers is given up
/// on after the header bound, and the next stream is tried.
#[tokio::test]
async fn a_stream_whose_headers_never_come_is_given_up() {
    let fake = Fake::start().await;
    fake.refuse_next_stream(0, "", &[]);
    let client = DeliveryClient::new(&target(&fake.url), machine(), Arc::new(NoCredentials))
        .unwrap()
        .with_timing(Timing {
            header_timeout: Duration::from_millis(300),
            ..fast()
        });
    let status = new_status();
    let (stop, rx) = watch::channel(false);
    let st = status.clone();
    let task = tokio::spawn(async move { client.run(Arc::new(Recorder::default()), st, rx).await });
    fake.wait_streams(1).await;
    stop.send(true).unwrap();
    task.await.unwrap();
    assert_eq!(fake.streams().len(), 2, "the hung one, then a good one");
}

#[tokio::test]
async fn a_silent_stream_is_dead_and_a_closed_one_reconnects() {
    let fake = Fake::start().await;
    let client = DeliveryClient::new(&target(&fake.url), machine(), Arc::new(NoCredentials))
        .unwrap()
        .with_timing(Timing {
            silence: Duration::from_millis(300),
            ..fast()
        });
    let status = new_status();
    let (stop, rx) = watch::channel(false);
    let st = status.clone();
    let task = tokio::spawn(async move { client.run(Arc::new(Recorder::default()), st, rx).await });
    // Nothing is pushed: each stream goes silent, is taken as dead, and is replaced.
    fake.wait_streams(3).await;
    stop.send(true).unwrap();
    task.await.unwrap();
    let s = status.lock().unwrap().clone();
    assert!(s.streams >= 2, "{s:?}");
}

#[tokio::test]
async fn a_stream_without_a_valid_id_is_a_protocol_error() {
    let fake = Fake::start().await;
    fake.refuse_next_stream(200, "", &[]);
    let r = run(
        &fake,
        Arc::new(NoCredentials),
        Arc::new(Recorder::default()),
    );
    r.wait_status("protocol", |s| s.last_error == Some(ErrorClass::Protocol))
        .await;
    r.stop().await;
}

#[tokio::test]
async fn a_declined_request_is_not_posted() {
    let fake = Fake::start().await;
    let rec = Arc::new(Recorder {
        decline: true,
        ..Recorder::default()
    });
    let r = run(&fake, Arc::new(NoCredentials), rec.clone());
    fake.wait_streams(1).await;
    fake.push(&request_event("88888888888888888888888888888888", FAR));
    r.wait_status("read", |s| s.requests == 1).await;
    let s = r.stop().await;
    assert_eq!((s.answered, s.dropped, s.refused), (0, 0, 0));
    assert!(fake.posts().is_empty());
}

#[test]
fn the_backoff_schedule() {
    let t = Timing::default();
    let s = Duration::from_secs;
    assert_eq!(next_backoff(&t, None, s(0), None), s(1));
    assert_eq!(next_backoff(&t, Some(s(1)), s(0), None), s(2));
    assert_eq!(next_backoff(&t, Some(s(16)), s(59), None), s(30));
    assert_eq!(next_backoff(&t, Some(s(30)), s(5), None), s(30));
    assert_eq!(next_backoff(&t, Some(s(30)), s(60), None), s(1));
    assert_eq!(next_backoff(&t, Some(s(1)), s(0), Some(s(7))), s(7));
    assert_eq!(next_backoff(&t, Some(s(16)), s(0), Some(s(7))), s(30));
}

#[test]
fn refusals_are_classified_by_status_and_code() {
    let c = |status, body: &str| classify_refusal(status, body.as_bytes());
    assert_eq!(c(401, ""), ErrorClass::Unauthorized);
    assert_eq!(
        c(403, r#"{"error":{"code":"SOURCE_NOT_BOUND"}}"#),
        ErrorClass::NotBound
    );
    assert_eq!(
        c(403, r#"{"error":{"code":"SOURCE_MACHINE_ID_REQUIRED"}}"#),
        ErrorClass::MachineIdRequired
    );
    assert_eq!(
        c(403, r#"{"error":{"code":"FORBIDDEN"}}"#),
        ErrorClass::Forbidden
    );
    assert_eq!(c(403, "{not json"), ErrorClass::Forbidden);
    assert_eq!(
        c(409, r#"{"error":{"code":"SOURCE_DUPLICATE_STREAM"}}"#),
        ErrorClass::Duplicate
    );
    assert_eq!(
        c(
            409,
            include_str!("../../../fixtures/sources/source-is-service.json")
        ),
        ErrorClass::SourceIsService
    );
    assert_eq!(
        c(403, r#"{"error":{"code":"SOURCE_IS_SERVICE"}}"#),
        ErrorClass::Forbidden
    );
    assert_eq!(c(409, "{}"), ErrorClass::BadStatus);
    assert_eq!(c(429, ""), ErrorClass::RateLimited);
    assert_eq!(c(404, "404 page not found\n"), ErrorClass::Unsupported);
    assert_eq!(c(503, ""), ErrorClass::Unavailable);
    assert_eq!(c(500, ""), ErrorClass::BadStatus);
}

#[test]
fn a_client_is_refused_for_a_bad_endpoint_or_identity() {
    let creds = || Arc::new(NoCredentials) as Arc<dyn StreamCredentials>;
    let ok = |url: &str| DeliveryClient::new(&target(url), machine(), creds());
    // https: only with a pin.
    let mut https = target("https://mini.example.test:18443");
    let err = DeliveryClient::new(&https, machine(), creds())
        .err()
        .unwrap();
    assert!(err.contains("pinned"), "{err}");
    https.tls_fingerprint = "sha256:00".into();
    assert!(DeliveryClient::new(&https, machine(), creds()).is_ok());
    // http: only on loopback, and never with a pin.
    for url in [
        "http://127.0.0.1:1",
        "http://127.9.8.7:8080",
        "http://[::1]:8080",
        "http://localhost:8080",
    ] {
        assert!(ok(url).is_ok(), "{url}");
    }
    for url in [
        "http://mini.example.test:8080",
        "http://10.0.0.5:8080",
        "http://[::ffff:10.0.0.5]:8080",
        "http://0.0.0.0:8080",
        "http://localhost.example.test:8080",
    ] {
        let err = ok(url).err().unwrap();
        assert!(err.contains("loopback"), "{url}: {err}");
    }
    let mut http = target("http://127.0.0.1:1");
    http.tls_fingerprint = "sha256:00".into();
    let err = DeliveryClient::new(&http, machine(), creds())
        .err()
        .unwrap();
    assert!(err.contains("non-https"), "{err}");
    let bad = MachineIdentity {
        id: "nope".into(),
        name: "x".into(),
    };
    assert!(DeliveryClient::new(&target("http://127.0.0.1:1"), bad, creds()).is_err());
    assert!(ok("ftp://x").is_err());
    assert!(ok("not a url").is_err());
}

#[test]
fn the_machine_name_is_percent_encoded() {
    assert_eq!(percent_encode_name("ada's mac"), "ada%27s%20mac");
    assert_eq!(percent_encode_name("é"), "%C3%A9");
    assert_eq!(percent_encode_name("a-b.c_d~e"), "a-b.c_d~e");
}

// ---- one certificate per stream, over mTLS ----

/// A CA, a server certificate, and client certificates A and B the CA issued.
struct Pki {
    server: Arc<rustls::ServerConfig>,
    pin: String,
    clients: Vec<(Vec<u8>, Arc<CertifiedKey>)>,
}

fn pki() -> Pki {
    pki_asking(None)
}

/// A server's client-certificate verifier that asks for a certificate only while `ask`
/// reads `true` (per handshake): with it off, the server never requests one.
#[derive(Debug)]
struct AskWhile {
    inner: Arc<dyn rustls::server::danger::ClientCertVerifier>,
    ask: Arc<std::sync::atomic::AtomicBool>,
}

impl rustls::server::danger::ClientCertVerifier for AskWhile {
    fn offer_client_auth(&self) -> bool {
        self.ask.load(Ordering::SeqCst)
    }
    fn client_auth_mandatory(&self) -> bool {
        self.ask.load(Ordering::SeqCst)
    }
    fn root_hint_subjects(&self) -> &[rustls::DistinguishedName] {
        self.inner.root_hint_subjects()
    }
    fn verify_client_cert(
        &self,
        end_entity: &rustls::pki_types::CertificateDer<'_>,
        intermediates: &[rustls::pki_types::CertificateDer<'_>],
        now: rustls::pki_types::UnixTime,
    ) -> Result<rustls::server::danger::ClientCertVerified, rustls::Error> {
        self.inner
            .verify_client_cert(end_entity, intermediates, now)
    }
    fn verify_tls12_signature(
        &self,
        message: &[u8],
        cert: &rustls::pki_types::CertificateDer<'_>,
        dss: &rustls::DigitallySignedStruct,
    ) -> Result<rustls::client::danger::HandshakeSignatureValid, rustls::Error> {
        self.inner.verify_tls12_signature(message, cert, dss)
    }
    fn verify_tls13_signature(
        &self,
        message: &[u8],
        cert: &rustls::pki_types::CertificateDer<'_>,
        dss: &rustls::DigitallySignedStruct,
    ) -> Result<rustls::client::danger::HandshakeSignatureValid, rustls::Error> {
        self.inner.verify_tls13_signature(message, cert, dss)
    }
    fn supported_verify_schemes(&self) -> Vec<rustls::SignatureScheme> {
        self.inner.supported_verify_schemes()
    }
}

/// [`pki`], its server asking for a client certificate only while `ask` (when given)
/// reads `true`.
fn pki_asking(ask: Option<Arc<std::sync::atomic::AtomicBool>>) -> Pki {
    use rustls::pki_types::{PrivateKeyDer, PrivatePkcs8KeyDer};
    let provider = Arc::new(rustls::crypto::ring::default_provider());
    let ca_key = rcgen::KeyPair::generate().unwrap();
    let mut ca = rcgen::CertificateParams::new(Vec::<String>::new()).unwrap();
    ca.is_ca = rcgen::IsCa::Ca(rcgen::BasicConstraints::Unconstrained);
    ca.distinguished_name
        .push(rcgen::DnType::CommonName, "test-ca");
    let ca = ca.self_signed(&ca_key).unwrap();
    let mut clients = Vec::new();
    for (serial, name) in [(0xA, "a"), (0xB, "b")] {
        let key = rcgen::KeyPair::generate().unwrap();
        let mut p = rcgen::CertificateParams::new(Vec::<String>::new()).unwrap();
        p.distinguished_name.push(rcgen::DnType::CommonName, name);
        p.extended_key_usages = vec![rcgen::ExtendedKeyUsagePurpose::ClientAuth];
        p.serial_number = Some(rcgen::SerialNumber::from(serial as u64));
        let cert = p.signed_by(&key, &ca, &ca_key).unwrap();
        let der = cert.der().to_vec();
        let signing = rustls::crypto::ring::sign::any_supported_type(&PrivateKeyDer::Pkcs8(
            PrivatePkcs8KeyDer::from(key.serialize_der()),
        ))
        .unwrap();
        clients.push((
            der,
            Arc::new(CertifiedKey::new(vec![cert.der().clone()], signing)),
        ));
    }
    let server_key = rcgen::KeyPair::generate().unwrap();
    let server_cert = rcgen::CertificateParams::new(vec!["127.0.0.1".to_string()])
        .unwrap()
        .self_signed(&server_key)
        .unwrap();
    let mut roots = rustls::RootCertStore::empty();
    roots.add(ca.der().clone()).unwrap();
    let verifier = rustls::server::WebPkiClientVerifier::builder_with_provider(
        Arc::new(roots),
        provider.clone(),
    )
    .build()
    .unwrap();
    let verifier: Arc<dyn rustls::server::danger::ClientCertVerifier> = match ask {
        Some(ask) => Arc::new(AskWhile {
            inner: verifier,
            ask,
        }),
        None => verifier,
    };
    let server = rustls::ServerConfig::builder_with_provider(provider)
        .with_safe_default_protocol_versions()
        .unwrap()
        .with_client_cert_verifier(verifier)
        .with_single_cert(
            vec![server_cert.der().clone()],
            PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(server_key.serialize_der())),
        )
        .unwrap();
    Pki {
        server: Arc::new(server),
        pin: shed_core::tls::fingerprint(server_cert.der()),
        clients,
    }
}

/// A credential whose certificate a test swaps, and whose renewal it asks for.
struct SwapCreds {
    cert: Mutex<Arc<CertifiedKey>>,
    renew: std::sync::atomic::AtomicBool,
}

#[async_trait::async_trait]
impl StreamCredentials for SwapCreds {
    async fn ready(&self) -> Result<(), String> {
        self.renew.store(false, Ordering::SeqCst);
        Ok(())
    }
    fn certificate(&self) -> Option<Arc<CertifiedKey>> {
        Some(self.cert.lock().unwrap().clone())
    }
    fn refused(&self) {}
    fn needs_refresh(&self) -> bool {
        self.renew.load(Ordering::SeqCst)
    }
}

/// A stream opened with certificate A answers with A even after the credential moved
/// to B; when the credential asks for renewal the stream ends, and the next stream and
/// its answers present B. The server sees each answer's certificate match its stream's.
#[tokio::test]
async fn a_stream_and_its_answers_present_one_certificate() {
    let pki = pki();
    let labels = vec![
        (pki.clients[0].0.clone(), "A".to_string()),
        (pki.clients[1].0.clone(), "B".to_string()),
    ];
    let fake = Fake::start_tls(pki.server.clone(), labels).await;
    let creds = Arc::new(SwapCreds {
        cert: Mutex::new(pki.clients[0].1.clone()),
        renew: Default::default(),
    });
    let mut t = target(&fake.url);
    t.tls_fingerprint = pki.pin.clone();
    let client = DeliveryClient::new(&t, machine(), creds.clone())
        .unwrap()
        .with_timing(Timing {
            refresh_check: Duration::from_millis(50),
            ..fast()
        });
    let status = new_status();
    let (stop, rx) = watch::channel(false);
    let st = status.clone();
    let task = tokio::spawn(async move { client.run(Arc::new(Recorder::default()), st, rx).await });
    let first = fake.wait_streams(1).await;
    assert_eq!(fake.streams()[0].peer.as_deref(), Some("A"));

    // The credential moves to B, but this stream's answers stay A's.
    *creds.cert.lock().unwrap() = pki.clients[1].1.clone();
    fake.push(&request_event("a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1", FAR));
    fake.wait("the first answer", |_, p| p.len() == 1).await;
    let p = &fake.posts()[0];
    assert_eq!(
        (p.peer.as_deref(), p.stream.as_deref()),
        (Some("A"), Some(first.as_str()))
    );

    // Renewal ends the stream; the next is B's, and so are its answers.
    creds.renew.store(true, Ordering::SeqCst);
    let second = fake.wait_streams(2).await;
    let streams = fake.streams();
    assert_eq!(streams.last().unwrap().peer.as_deref(), Some("B"));
    fake.push(&request_event("b2b2b2b2b2b2b2b2b2b2b2b2b2b2b2b2", FAR));
    fake.wait("the second answer", |_, p| p.len() == 2).await;
    let p = &fake.posts()[1];
    assert_eq!(
        (p.peer.as_deref(), p.stream.as_deref()),
        (Some("B"), Some(second.as_str()))
    );
    assert!(fake.posts().iter().all(|p| p.status == 204));
    stop.send(true).unwrap();
    task.await.unwrap();
}

// ---- the silence deadline, and plaintext's proxy and name pins ----

/// The refresh timer ticks more often than the silence bound (as in production) and
/// still a stream that hears nothing is ended at the bound.
#[tokio::test]
async fn refresh_ticks_do_not_restart_the_silence_deadline() {
    let fake = Fake::start().await;
    let client = DeliveryClient::new(&target(&fake.url), machine(), Arc::new(NoCredentials))
        .unwrap()
        .with_timing(Timing {
            silence: Duration::from_millis(400),
            refresh_check: Duration::from_millis(50),
            ..fast()
        });
    let status = new_status();
    let (stop, rx) = watch::channel(false);
    let st = status.clone();
    let task = tokio::spawn(async move { client.run(Arc::new(Recorder::default()), st, rx).await });
    fake.wait_streams(2).await;
    let s = fake.streams();
    let held = s[1].at - s[0].at;
    assert!(
        held < Duration::from_secs(3),
        "the silent stream held {held:?}"
    );
    stop.send(true).unwrap();
    task.await.unwrap();
}

/// A proxy in the environment (not loopback) is never used for loopback plain HTTP:
/// the fake still receives the stream directly.
#[tokio::test]
#[allow(clippy::await_holding_lock)] // the env lock is held across the run on purpose
async fn a_proxy_in_the_environment_is_never_used_for_plaintext() {
    let _env = crate::env_lock();
    let vars = ["HTTP_PROXY", "http_proxy", "ALL_PROXY", "all_proxy"];
    let saved: Vec<_> = vars.iter().map(|v| (*v, std::env::var_os(v))).collect();
    for v in vars {
        std::env::set_var(v, "http://192.0.2.1:9");
    }
    std::env::remove_var("NO_PROXY");
    std::env::remove_var("no_proxy");
    let fake = Fake::start().await;
    let r = run(
        &fake,
        Arc::new(NoCredentials),
        Arc::new(Recorder::default()),
    );
    let reached = tokio::time::timeout(Duration::from_secs(5), fake.wait_streams(1)).await;
    r.stop().await;
    for (v, old) in saved {
        match old {
            Some(o) => std::env::set_var(v, o),
            None => std::env::remove_var(v),
        }
    }
    assert!(reached.is_ok(), "the stream went through the proxy");
}

/// `localhost` is looked up once, when the client is made; its loopback answer is
/// where every connection goes, whatever a later lookup would say. The fake listens
/// on 127.0.0.3 only, so a second (system) lookup of `localhost` would miss it.
#[cfg(target_os = "linux")]
#[tokio::test]
async fn a_validated_name_connects_only_to_its_validated_address() {
    let probe = std::net::TcpListener::bind("127.0.0.3:0").unwrap();
    let port = probe.local_addr().unwrap().port();
    drop(probe);
    let Some(fake) = Fake::start_at(&format!("127.0.0.3:{port}")).await else {
        return;
    };
    let lookups = std::sync::atomic::AtomicUsize::new(0);
    let lookup = |_: &str, port: u16| -> std::io::Result<Vec<std::net::SocketAddr>> {
        let n = lookups.fetch_add(1, Ordering::SeqCst);
        let ip = if n == 0 { "127.0.0.3" } else { "10.0.0.1" };
        Ok(vec![std::net::SocketAddr::new(ip.parse().unwrap(), port)])
    };
    let client = DeliveryClient::with_lookup(
        &target(&format!("http://localhost:{port}")),
        machine(),
        Arc::new(NoCredentials),
        &lookup,
    )
    .unwrap()
    .with_timing(fast());
    assert_eq!(lookups.load(Ordering::SeqCst), 1);
    let status = new_status();
    let (stop, rx) = watch::channel(false);
    let st = status.clone();
    let task = tokio::spawn(async move { client.run(Arc::new(Recorder::default()), st, rx).await });
    let reached = tokio::time::timeout(Duration::from_secs(5), fake.wait_streams(1)).await;
    stop.send(true).unwrap();
    task.await.unwrap();
    assert!(
        reached.is_ok(),
        "the stream did not reach the validated address"
    );
    assert_eq!(lookups.load(Ordering::SeqCst), 1, "never looked up again");

    // A name whose lookup is not all loopback is refused.
    let mixed = |_: &str, port: u16| -> std::io::Result<Vec<std::net::SocketAddr>> {
        Ok(vec![
            std::net::SocketAddr::new("127.0.0.1".parse().unwrap(), port),
            std::net::SocketAddr::new("10.0.0.1".parse().unwrap(), port),
        ])
    };
    assert!(DeliveryClient::with_lookup(
        &target("http://localhost:8080"),
        machine(),
        Arc::new(NoCredentials),
        &mixed
    )
    .is_err());
}

/// The `409 SOURCE_IS_SERVICE` body the server answers on every source route for a user
/// the account service answers for (the shared fixture, `crates/fixtures/sources/`).
pub(crate) const SOURCE_IS_SERVICE_BODY: &str =
    include_str!("../../../fixtures/sources/source-is-service.json");

/// A check that answers from a script (then `then`), counting its calls.
pub(crate) fn scripted_check(
    script: Vec<ServiceCheck>,
    then: ServiceCheck,
) -> (SourceCheck, Arc<AtomicUsize>) {
    let calls = Arc::new(AtomicUsize::new(0));
    let script = Arc::new(Mutex::new(std::collections::VecDeque::from(script)));
    let counted = calls.clone();
    let check: SourceCheck = Arc::new(move |t: &ServerTarget| {
        assert_eq!(t.name, "mini");
        counted.fetch_add(1, Ordering::SeqCst);
        let next = script.lock().unwrap().pop_front().unwrap_or(then);
        Box::pin(async move { next })
    });
    (check, calls)
}

fn run_checked(fake: &Fake, timing: Timing, check: Option<SourceCheck>) -> Running {
    let client = DeliveryClient::new(&target(&fake.url), machine(), Arc::new(NoCredentials))
        .unwrap()
        .with_timing(timing)
        .with_service_check(check, None);
    let status = new_status();
    let (stop, rx) = watch::channel(false);
    let st = status.clone();
    let task = tokio::spawn(async move { client.run(Arc::new(Recorder::default()), st, rx).await });
    Running { status, stop, task }
}

/// `409 SOURCE_IS_SERVICE` is settled, not a failure: the state says the account
/// service answers, the class is from the closed list (never the server's words), and
/// no stream is tried again on the backoff, however short it is.
#[tokio::test]
async fn the_account_service_is_a_settled_state_with_no_reconnect() {
    let fake = Fake::start().await;
    for _ in 0..20 {
        fake.refuse_next_stream(409, SOURCE_IS_SERVICE_BODY, &[]);
    }
    let (check, calls) = scripted_check(Vec::new(), ServiceCheck::Service);
    let r = run_checked(&fake, fast(), Some(check));
    r.wait_status("settled on the service", |s| {
        s.state == StreamState::Service
    })
    .await;
    // Ten floors of the backoff, and then some: not one more attempt.
    tokio::time::sleep(Duration::from_millis(400)).await;
    assert_eq!(fake.streams().len(), 1, "{:?}", fake.streams());
    let s = r.status();
    assert_eq!(s.state, StreamState::Service);
    assert_eq!(s.last_error, Some(ErrorClass::SourceIsService));
    assert_eq!(s.service_checks, 0, "the timer has not come round");
    assert_eq!(calls.load(Ordering::SeqCst), 0);
    let shown = serde_json::to_string(&s).unwrap();
    assert!(shown.contains(r#""state":"service""#), "{shown}");
    assert!(
        shown.contains(r#""last_error":"source_is_service""#),
        "{shown}"
    );
    assert!(
        !shown.contains("account service is"),
        "no server text: {shown}"
    );
    // A shutdown while settled ends it at once.
    assert_eq!(r.stop().await.state, StreamState::Stopped);
}

/// A settled stream checks on its timer: while the check says the service still
/// answers, or cannot tell, it stays settled and tries no stream; once it says
/// otherwise, the stream is opened again at once (from the backoff's floor).
#[tokio::test]
async fn a_settled_stream_rechecks_on_its_timer_and_reopens_when_the_service_stops() {
    let fake = Fake::start().await;
    fake.refuse_next_stream(409, SOURCE_IS_SERVICE_BODY, &[]);
    let (check, calls) = scripted_check(
        vec![
            ServiceCheck::Refused,
            ServiceCheck::Unknown,
            ServiceCheck::Refused,
        ],
        ServiceCheck::NotService,
    );
    let r = run_checked(
        &fake,
        Timing {
            service_recheck: Duration::from_millis(60),
            ..fast()
        },
        Some(check),
    );
    fake.wait_streams(1).await;
    r.wait_status("connected again", |s| s.state == StreamState::Connected)
        .await;
    assert_eq!(
        calls.load(Ordering::SeqCst),
        4,
        "three that stayed, one that left"
    );
    let opened = fake.streams();
    assert_eq!(opened.len(), 2, "the refused one, then the reopened one");
    let rested = opened[1].at - opened[0].at;
    assert!(rested >= Duration::from_millis(4 * 60), "{rested:?}");
    let s = r.stop().await;
    assert_eq!(s.service_checks, 4);
    assert_eq!(s.last_error, None, "the 200 cleared it");
}

/// With no check (no control-scope client to ask), the timer alone wakes a settled
/// stream, which tries the stream itself again.
#[tokio::test]
async fn with_no_check_the_timer_tries_the_stream_again() {
    let fake = Fake::start().await;
    fake.refuse_next_stream(409, SOURCE_IS_SERVICE_BODY, &[]);
    fake.refuse_next_stream(409, SOURCE_IS_SERVICE_BODY, &[]);
    let r = run_checked(
        &fake,
        Timing {
            service_recheck: Duration::from_millis(150),
            machine_recheck: Duration::from_millis(10),
            ..fast()
        },
        None,
    );
    fake.wait_streams(1).await;
    let opened = fake.streams();
    assert_eq!(opened.len(), 3);
    // With no check nothing can say machines are allowed: the longer clock, always.
    for pair in opened.windows(2) {
        assert!(
            pair[1].at - pair[0].at >= Duration::from_millis(150),
            "{opened:?}"
        );
    }
    assert_eq!(r.stop().await.service_checks, 2);
}

/// A change of the server list wakes a settled stream at once, long before its timer;
/// a change from before it settled does not count.
#[tokio::test]
async fn a_server_list_change_rechecks_at_once() {
    let fake = Fake::start().await;
    fake.refuse_next_stream(409, SOURCE_IS_SERVICE_BODY, &[]);
    let (check, calls) = scripted_check(vec![ServiceCheck::Service], ServiceCheck::NotService);
    let (list, list_rx) = watch::channel(0u64);
    list.send_modify(|n| *n += 1);
    let client = DeliveryClient::new(&target(&fake.url), machine(), Arc::new(NoCredentials))
        .unwrap()
        .with_timing(fast())
        .with_service_check(Some(check), Some(list_rx));
    let status = new_status();
    let (stop, rx) = watch::channel(false);
    let st = status.clone();
    let task = tokio::spawn(async move { client.run(Arc::new(Recorder::default()), st, rx).await });
    let r = Running { status, stop, task };
    r.wait_status("settled", |s| s.state == StreamState::Service)
        .await;
    tokio::time::sleep(Duration::from_millis(100)).await;
    assert_eq!(
        calls.load(Ordering::SeqCst),
        0,
        "the earlier change is not one"
    );
    // The first change: the service still answers.
    list.send_modify(|n| *n += 1);
    r.wait_status("one check", |s| s.service_checks == 1).await;
    assert_eq!(r.status().state, StreamState::Service);
    // The second: it no longer does, and the stream opens.
    list.send_modify(|n| *n += 1);
    fake.wait_streams(1).await;
    assert_eq!(calls.load(Ordering::SeqCst), 2);
    r.stop().await;
}

/// The re-check's clock (plan 042 §3.7): the shorter interval while machines may answer
/// there and before any check has said, never longer than the other; the longer once a
/// check said they may not; an unknown answer changes nothing.
#[test]
fn the_recheck_is_shorter_where_machines_are_allowed() {
    let t = Timing::default();
    assert_eq!(t.recheck(Some(true)), MACHINE_RECHECK);
    assert_eq!(t.recheck(None), MACHINE_RECHECK);
    assert_eq!(t.recheck(Some(false)), SERVICE_RECHECK);
    assert_eq!(
        (MACHINE_RECHECK, SERVICE_RECHECK),
        (Duration::from_secs(30), Duration::from_secs(300))
    );
    // Shortened for a test, the other bound still holds.
    let short = Timing {
        service_recheck: Duration::from_millis(400),
        ..Timing::default()
    };
    assert_eq!(short.recheck(Some(true)), Duration::from_millis(400));
}

/// A check that answers from a script (then `then`), recording when it was asked.
fn timed_check(
    script: Vec<ServiceCheck>,
    then: ServiceCheck,
) -> (SourceCheck, Arc<Mutex<Vec<tokio::time::Instant>>>) {
    let at = Arc::new(Mutex::new(Vec::new()));
    let script = Arc::new(Mutex::new(std::collections::VecDeque::from(script)));
    let seen = at.clone();
    let check: SourceCheck = Arc::new(move |_t: &ServerTarget| {
        seen.lock().unwrap().push(tokio::time::Instant::now());
        let next = script.lock().unwrap().pop_front().unwrap_or(then);
        Box::pin(async move { next })
    });
    (check, at)
}

/// The first re-check comes on the shorter clock (nothing has said yet); after a check
/// that says no machine may answer (`refused`) the next waits the longer one, after one
/// that says machines may, the shorter again. A bind the re-check then sees
/// (`NotService`) opens the stream, which connects.
#[tokio::test]
async fn the_recheck_follows_what_the_last_check_said_and_a_bind_reopens_the_stream() {
    let fake = Fake::start().await;
    fake.refuse_next_stream(409, SOURCE_IS_SERVICE_BODY, &[]);
    let (check, at) = timed_check(
        vec![
            ServiceCheck::Refused,
            ServiceCheck::Allowed,
            ServiceCheck::Unknown,
        ],
        ServiceCheck::NotService,
    );
    let r = run_checked(
        &fake,
        Timing {
            machine_recheck: Duration::from_millis(50),
            service_recheck: Duration::from_millis(700),
            ..fast()
        },
        Some(check),
    );
    fake.wait_streams(1).await;
    r.wait_status("connected after the bind", |s| {
        s.state == StreamState::Connected
    })
    .await;
    let at = at.lock().unwrap().clone();
    assert_eq!(at.len(), 4, "{at:?}");
    let gaps: Vec<Duration> = at.windows(2).map(|w| w[1] - w[0]).collect();
    assert!(gaps[0] >= Duration::from_millis(700), "refused: {gaps:?}");
    assert!(gaps[1] >= Duration::from_millis(50), "allowed: {gaps:?}");
    assert!(gaps[1] < Duration::from_millis(600), "allowed: {gaps:?}");
    assert!(
        gaps[2] >= Duration::from_millis(50) && gaps[2] < Duration::from_millis(600),
        "an unknown answer keeps the shorter clock: {gaps:?}"
    );
    assert_eq!(
        fake.streams().len(),
        2,
        "the refused one, then the bound one"
    );
    r.stop().await;
}

/// `Present`: the server allows a machine and does not know this one. Each such
/// re-check makes exactly ONE stream attempt (refused again, so remembered), and the
/// stream settles again, on the shorter clock, without reconnecting on its backoff; an
/// `Allowed` re-check makes none. A later bind opens it.
#[tokio::test]
async fn present_makes_one_attempt_per_recheck_and_settles_again() {
    let fake = Fake::start().await;
    for _ in 0..3 {
        fake.refuse_next_stream(409, SOURCE_IS_SERVICE_BODY, &[]);
    }
    let (check, calls) = scripted_check(
        vec![
            ServiceCheck::Present,
            ServiceCheck::Allowed,
            ServiceCheck::Present,
            ServiceCheck::Allowed,
        ],
        ServiceCheck::NotService,
    );
    let r = run_checked(
        &fake,
        Timing {
            machine_recheck: Duration::from_millis(80),
            ..fast()
        },
        Some(check),
    );
    fake.wait_streams(1).await;
    r.wait_status("connected after the bind", |s| {
        s.state == StreamState::Connected
    })
    .await;
    assert_eq!(calls.load(Ordering::SeqCst), 5);
    let opened = fake.streams();
    assert_eq!(
        opened.len(),
        4,
        "the first refusal, one per Present, then the bound one: {opened:?}"
    );
    // Each attempt waited out a re-check (two for the last, which followed an
    // `Allowed`), never the backoff's 20 ms floor.
    let gaps: Vec<Duration> = opened.windows(2).map(|w| w[1].at - w[0].at).collect();
    assert!(gaps[0] >= Duration::from_millis(80), "{gaps:?}");
    assert!(gaps[1] >= Duration::from_millis(160), "{gaps:?}");
    assert!(gaps[2] >= Duration::from_millis(160), "{gaps:?}");
    let s = r.stop().await;
    assert_eq!(s.service_checks, 5);
}

/// A `Present` attempt the server now admits (a bind landed meanwhile) is simply the
/// stream: it connects at once.
#[tokio::test]
async fn a_present_attempt_that_is_admitted_connects() {
    let fake = Fake::start().await;
    fake.refuse_next_stream(409, SOURCE_IS_SERVICE_BODY, &[]);
    let (check, calls) = scripted_check(Vec::new(), ServiceCheck::Present);
    let r = run_checked(
        &fake,
        Timing {
            machine_recheck: Duration::from_millis(50),
            ..fast()
        },
        Some(check),
    );
    r.wait_status("connected", |s| s.state == StreamState::Connected)
        .await;
    assert_eq!(calls.load(Ordering::SeqCst), 1);
    assert_eq!(fake.streams().len(), 2);
    r.stop().await;
}

const RATE_LIMITED_BODY: &str = r#"{"error":{"code":"SOURCE_RATE_LIMITED","message":"slow down"}}"#;

/// A `Present` attempt that fails before admission (here a `429` while the server would
/// remember it) is not a stream to reconnect on the backoff: the client goes back to its
/// settled checks, the next one after the `Retry-After`, and stays `service`.
#[tokio::test]
async fn a_failed_presentation_goes_back_to_the_checks_after_retry_after() {
    let fake = Fake::start().await;
    fake.refuse_next_stream(409, SOURCE_IS_SERVICE_BODY, &[]);
    fake.refuse_next_stream(429, RATE_LIMITED_BODY, &[("Retry-After", "1")]);
    let (check, at) = timed_check(
        vec![ServiceCheck::Present, ServiceCheck::Allowed],
        ServiceCheck::NotService,
    );
    let r = run_checked(
        &fake,
        Timing {
            machine_recheck: Duration::from_millis(50),
            ..fast()
        },
        Some(check),
    );
    fake.wait("the refused presentation", |s, _| s.len() >= 2)
        .await;
    r.wait_status("settled again", |s| {
        s.state == StreamState::Service && s.last_error == Some(ErrorClass::RateLimited)
    })
    .await;
    r.wait_status("connected", |s| s.state == StreamState::Connected)
        .await;
    let at = at.lock().unwrap().clone();
    let opened = fake.streams();
    assert_eq!(opened.len(), 3, "409, the 429, then the open: {opened:?}");
    assert_eq!(at.len(), 3, "{at:?}");
    // The check after the 429 waited out its Retry-After, not the 20 ms backoff floor.
    let after = at[1] - tokio::time::Instant::from_std(opened[1].at);
    assert!(after >= Duration::from_millis(950), "{after:?}");
    r.stop().await;
}

/// The clock follows the latest document even when it opened the stream: a check that
/// finds a machine bound over the service (`MachineBound`) keeps the shorter clock, so
/// after the service answers again (an unbind) the next check is not 300 s away.
#[tokio::test]
async fn a_machine_bound_over_the_service_keeps_the_shorter_clock() {
    let fake = Fake::start().await;
    fake.refuse_next_stream(409, SOURCE_IS_SERVICE_BODY, &[]);
    fake.refuse_next_stream(409, SOURCE_IS_SERVICE_BODY, &[]);
    let (check, at) = timed_check(
        vec![ServiceCheck::Refused, ServiceCheck::MachineBound],
        ServiceCheck::NotService,
    );
    let r = run_checked(
        &fake,
        Timing {
            machine_recheck: Duration::from_millis(50),
            service_recheck: Duration::from_millis(700),
            ..fast()
        },
        Some(check),
    );
    fake.wait_streams(1).await;
    let at = at.lock().unwrap().clone();
    assert_eq!(at.len(), 3, "{at:?}");
    assert!(at[1] - at[0] >= Duration::from_millis(700), "{at:?}");
    assert!(
        at[2] - at[1] < Duration::from_millis(600),
        "after MachineBound, the shorter clock: {at:?}"
    );
    r.stop().await;
}

fn run_woken(
    fake: &Fake,
    timing: Timing,
    check: Option<SourceCheck>,
) -> (Running, watch::Sender<u64>) {
    let (wake, wake_rx) = watch::channel(0u64);
    let client = DeliveryClient::new(&target(&fake.url), machine(), Arc::new(NoCredentials))
        .unwrap()
        .with_timing(timing)
        .with_service_check(check, None)
        .with_wake(Some(wake_rx));
    let status = new_status();
    let (stop, rx) = watch::channel(false);
    let st = status.clone();
    let task = tokio::spawn(async move { client.run(Arc::new(Recorder::default()), st, rx).await });
    (Running { status, stop, task }, wake)
}

/// A wake opens a settled stream at once, with no check; skips a backoff; and leaves a
/// stream the server admitted alone (it is spent on it).
#[tokio::test]
async fn a_wake_opens_a_settled_stream_skips_a_backoff_and_keeps_an_admitted_one() {
    let fake = Fake::start().await;
    fake.refuse_next_stream(409, SOURCE_IS_SERVICE_BODY, &[]);
    let (check, calls) = scripted_check(Vec::new(), ServiceCheck::Allowed);
    let (r, wake) = run_woken(&fake, fast(), Some(check));
    r.wait_status("settled", |s| s.state == StreamState::Service)
        .await;
    wake.send_modify(|n| *n += 1);
    fake.wait_streams(1).await;
    assert_eq!(
        calls.load(Ordering::SeqCst),
        0,
        "no check: the wake opens it"
    );
    r.wait_status("connected", |s| s.state == StreamState::Connected)
        .await;
    // Admitted: another wake changes nothing.
    wake.send_modify(|n| *n += 1);
    tokio::time::sleep(Duration::from_millis(200)).await;
    assert_eq!(fake.streams().len(), 2, "the admitted stream is kept");
    // That wake was spent on the admitted stream: when it ends, the reconnect waits
    // its backoff floor (20 ms) as usual and opens one stream.
    fake.end_stream();
    fake.wait_streams(2).await;
    assert_eq!(fake.streams().len(), 3);
    r.stop().await;

    // A backoff is cut short: a long floor, and a wake.
    let fake = Fake::start().await;
    fake.refuse_next_stream(
        503,
        r#"{"error":{"code":"DELIVERY_DISABLED","message":"x"}}"#,
        &[],
    );
    let (r, wake) = run_woken(
        &fake,
        Timing {
            min_backoff: Duration::from_secs(30),
            ..fast()
        },
        None,
    );
    r.wait_status("backing off", |s| s.state == StreamState::Offline)
        .await;
    wake.send_modify(|n| *n += 1);
    fake.wait_streams(1).await;
    r.stop().await;
}

/// A wake that arrives while a settled re-check is under way opens the stream at once,
/// without waiting for that check; the attempt it asked for is acknowledged
/// (`wake_done`) once it resolves.
#[tokio::test]
async fn a_wake_during_a_recheck_opens_at_once_and_is_acknowledged() {
    let fake = Fake::start().await;
    fake.refuse_next_stream(409, SOURCE_IS_SERVICE_BODY, &[]);
    fake.refuse_next_stream(409, SOURCE_IS_SERVICE_BODY, &[]);
    let asked = Arc::new(AtomicUsize::new(0));
    let seen = asked.clone();
    // A check that never answers: the re-check hangs.
    let check: SourceCheck = Arc::new(move |_t: &ServerTarget| {
        seen.fetch_add(1, Ordering::SeqCst);
        Box::pin(std::future::pending::<ServiceCheck>())
    });
    let (r, wake) = run_woken(
        &fake,
        Timing {
            machine_recheck: Duration::from_millis(30),
            ..fast()
        },
        Some(check),
    );
    tokio::time::timeout(Duration::from_secs(10), async {
        while asked.load(Ordering::SeqCst) == 0 {
            tokio::time::sleep(Duration::from_millis(5)).await;
        }
    })
    .await
    .expect("the re-check never started");
    wake.send_replace(7);
    fake.wait("the woken attempt", |s, _| s.len() >= 2).await;
    r.wait_status("the wake answered", |s| s.wake_done >= 7)
        .await;
    assert_eq!(r.status().state, StreamState::Service);
    r.stop().await;
}

/// A wake while the server holds the stream admitted is answered by that stream: no new
/// stream, and `wake_done` reaches it.
#[tokio::test]
async fn a_wake_while_admitted_is_answered_by_the_stream() {
    let fake = Fake::start().await;
    let (r, wake) = run_woken(&fake, fast(), None);
    fake.wait_streams(1).await;
    r.wait_status("connected", |s| s.state == StreamState::Connected)
        .await;
    wake.send_replace(3);
    r.wait_status("the wake answered", |s| s.wake_done >= 3)
        .await;
    assert_eq!(fake.streams().len(), 1);
    r.stop().await;
}

/// A wake during a `429`'s backoff is kept until its `Retry-After` and then opens the
/// stream, still well before the (longer) ordinary backoff.
#[tokio::test]
async fn a_wake_waits_out_a_retry_after_in_the_backoff() {
    let fake = Fake::start().await;
    fake.refuse_next_stream(429, RATE_LIMITED_BODY, &[("Retry-After", "1")]);
    let (r, wake) = run_woken(
        &fake,
        Timing {
            min_backoff: Duration::from_secs(30),
            ..fast()
        },
        None,
    );
    r.wait_status("rate limited", |s| {
        s.last_error == Some(ErrorClass::RateLimited)
    })
    .await;
    tokio::time::sleep(Duration::from_millis(100)).await;
    wake.send_replace(5);
    tokio::time::sleep(Duration::from_millis(300)).await;
    assert_eq!(fake.streams().len(), 1, "no stream before the Retry-After");
    fake.wait_streams(1).await;
    let s = fake.streams();
    let waited = s[1].at - s[0].at;
    assert!(waited >= Duration::from_millis(950), "{waited:?}");
    assert!(
        waited < Duration::from_secs(10),
        "the backoff was not cut short: {waited:?}"
    );
    r.wait_status("the wake answered", |s| s.wake_done >= 5)
        .await;
    r.stop().await;
}

/// A wake while settled after a refused presentation (a `429`) is kept until its
/// `Retry-After`, then opens the stream with no check.
#[tokio::test]
async fn a_wake_waits_out_a_retry_after_while_settled() {
    let fake = Fake::start().await;
    fake.refuse_next_stream(409, SOURCE_IS_SERVICE_BODY, &[]);
    fake.refuse_next_stream(429, RATE_LIMITED_BODY, &[("Retry-After", "1")]);
    let (check, at) = timed_check(vec![ServiceCheck::Present], ServiceCheck::Allowed);
    let (r, wake) = run_woken(
        &fake,
        Timing {
            machine_recheck: Duration::from_millis(50),
            ..fast()
        },
        Some(check),
    );
    fake.wait("the refused presentation", |s, _| s.len() >= 2)
        .await;
    let refused_at = fake.streams()[1].at;
    wake.send_replace(9);
    tokio::time::sleep(Duration::from_millis(300)).await;
    assert_eq!(fake.streams().len(), 2, "no stream before the Retry-After");
    fake.wait_streams(1).await;
    let opened = fake.streams();
    assert_eq!(opened.len(), 3, "{opened:?}");
    let waited = opened[2].at - refused_at;
    assert!(waited >= Duration::from_millis(950), "{waited:?}");
    assert_eq!(
        at.lock().unwrap().len(),
        1,
        "the wake opened it, not a check"
    );
    r.stop().await;
}

/// After a refused presentation, a server-list change does not bring the next check
/// (and so no presentation) before the server's Retry-After.
#[tokio::test]
async fn a_list_change_does_not_cut_a_retry_after_short() {
    let fake = Fake::start().await;
    fake.refuse_next_stream(409, SOURCE_IS_SERVICE_BODY, &[]);
    fake.refuse_next_stream(429, RATE_LIMITED_BODY, &[("Retry-After", "1")]);
    let (check, at) = timed_check(vec![ServiceCheck::Present], ServiceCheck::Allowed);
    let (list, list_rx) = watch::channel(0u64);
    let client = DeliveryClient::new(&target(&fake.url), machine(), Arc::new(NoCredentials))
        .unwrap()
        .with_timing(Timing {
            machine_recheck: Duration::from_millis(50),
            ..fast()
        })
        .with_service_check(Some(check), Some(list_rx));
    let status = new_status();
    let (stop, rx) = watch::channel(false);
    let st = status.clone();
    let task = tokio::spawn(async move { client.run(Arc::new(Recorder::default()), st, rx).await });
    let r = Running { status, stop, task };
    fake.wait("the refused presentation", |s, _| s.len() >= 2)
        .await;
    let refused_at = tokio::time::Instant::from_std(fake.streams()[1].at);
    list.send_modify(|n| *n += 1);
    tokio::time::sleep(Duration::from_millis(100)).await;
    list.send_modify(|n| *n += 1);
    r.wait_status("a check after the Retry-After", |s| s.service_checks >= 2)
        .await;
    let at = at.lock().unwrap().clone();
    assert!(
        at[1] - refused_at >= Duration::from_millis(950),
        "{:?}",
        at[1] - refused_at
    );
    assert_eq!(fake.streams().len(), 2, "no presentation meanwhile");
    r.stop().await;
}

/// Every document read sets the clock: after `MachineBound` (allowed) the shorter one,
/// after `Refused` the longer one, and after `Service` (a document that does not say,
/// from an older server) the shorter one again.
#[tokio::test]
async fn every_document_sets_the_clock() {
    let fake = Fake::start().await;
    for _ in 0..2 {
        fake.refuse_next_stream(409, SOURCE_IS_SERVICE_BODY, &[]);
    }
    let (check, at) = timed_check(
        vec![
            ServiceCheck::MachineBound,
            ServiceCheck::Refused,
            ServiceCheck::Service,
        ],
        ServiceCheck::NotService,
    );
    let r = run_checked(
        &fake,
        Timing {
            machine_recheck: Duration::from_millis(50),
            service_recheck: Duration::from_millis(700),
            ..fast()
        },
        Some(check),
    );
    fake.wait_streams(1).await;
    let at = at.lock().unwrap().clone();
    assert_eq!(at.len(), 4, "{at:?}");
    assert!(at[1] - at[0] < Duration::from_millis(600), "{at:?}");
    assert!(at[2] - at[1] >= Duration::from_millis(700), "{at:?}");
    assert!(at[3] - at[2] < Duration::from_millis(600), "{at:?}");
    assert!(
        !ServiceCheck::Unknown.read_something(),
        "an unknown answer changes nothing"
    );
    r.stop().await;
}

/// A server upgraded under a running app (plan 042 §3.7): the last document read was a
/// v0.12 service document, with no `machine_source` (`Service`). It is checked again on
/// the shorter clock, not the longer, so the upgraded server's first allowed document
/// (one that does not know this machine: `Present`) is seen within it, and this
/// machine presents itself with one attempt, refused and settled again.
#[tokio::test]
async fn a_server_upgraded_from_v012_is_noticed_on_the_shorter_clock() {
    let fake = Fake::start().await;
    for _ in 0..2 {
        fake.refuse_next_stream(409, SOURCE_IS_SERVICE_BODY, &[]);
    }
    let (check, at) = timed_check(
        vec![
            ServiceCheck::Service,
            ServiceCheck::Service,
            ServiceCheck::Present,
        ],
        ServiceCheck::NotService,
    );
    let r = run_checked(
        &fake,
        Timing {
            machine_recheck: Duration::from_millis(50),
            service_recheck: Duration::from_millis(5_000),
            ..fast()
        },
        Some(check),
    );
    fake.wait_streams(1).await;
    let at = at.lock().unwrap().clone();
    assert_eq!(at.len(), 4, "{at:?}");
    for pair in at.windows(2) {
        assert!(pair[1] - pair[0] < Duration::from_millis(2_000), "{at:?}");
    }
    let opened = fake.streams();
    assert_eq!(
        opened.len(),
        3,
        "the refused one, the presentation, then the bound one: {opened:?}"
    );
    r.stop().await;
}

// ---- contract v3: the versions header, the request's version label, and the echo ----

const SENTINEL: &str = "SENTINELgate0123456789abcdefXYZ";

/// A provider of one env item holding [`SENTINEL`], bound at the gate.
struct GateToy;

impl shed_provision::Provider for GateToy {
    fn name(&self) -> &str {
        "toy"
    }
    fn only(&self) -> Option<&shed_provision::Only> {
        None
    }
    fn provide(
        &self,
        _ctx: &shed_provision::Context<'_>,
        _reader: &dyn shed_provision::Reader,
    ) -> shed_provision::Contribution {
        shed_provision::Contribution {
            items: vec![shed_provision::Draft {
                name: "toy.token".into(),
                body: shed_provision::ItemBody::Env(shed_provision::EnvItem {
                    variable: "TOY_TOKEN".into(),
                    value: SENTINEL.into(),
                }),
                expires_at: None,
            }],
            gate: vec![shed_provision::GateCredential {
                name: "toy".into(),
                value: SENTINEL.into(),
                rules: vec![shed_provision::GateRule {
                    host: "api.example.test".into(),
                    header: "Authorization".into(),
                    scheme: shed_provision::GateScheme::Bearer,
                    username: None,
                }],
            }],
            ..shed_provision::Contribution::default()
        }
    }
}

/// Answers as the desktop does: the builder over [`GateToy`].
struct Building;

#[async_trait::async_trait]
impl Answerer for Building {
    async fn answer(&self, server: &str, request: Request) -> Option<Answer> {
        let built = shed_provision::build_answer(
            &request,
            server,
            crate::time::now_unix(),
            None,
            &[&GateToy],
            &shed_provision::NoReader,
            &shed_provision::FingerprintKey::from_bytes([1; 32]),
        )
        .expect("the builder keeps the rules");
        Some(built.answer)
    }
    fn outcome(&self, _server: &str, _request_id: &str, _outcome: &AnswerOutcome) {}
}

fn holds_sentinel(body: &[u8]) -> bool {
    shed_provision::gate::holds_value(body, SENTINEL.as_bytes())
}

/// The stream's `GET` carries the versions this machine speaks; no answer does. A v3
/// server's echo is recorded on the stream's status; a v2 server's absence of one is
/// version 2.
#[tokio::test]
async fn the_versions_go_on_the_get_and_the_echo_is_recorded() {
    for v3 in [true, false] {
        let fake = Fake::start().await;
        fake.speak_v3(v3);
        let r = run(
            &fake,
            Arc::new(NoCredentials),
            Arc::new(Recorder::default()),
        );
        fake.wait_streams(1).await;
        let opened = &fake.streams()[0];
        assert_eq!(opened.versions, vec!["2,3".to_string()]);
        assert_eq!(opened.echoed, v3);
        let want = if v3 { 3 } else { 2 };
        r.wait_status("the stream's version", |s| s.version == want)
            .await;
        let id = "0123456789abcdef0123456789abcdef";
        fake.push(&request_event_in(want, id, FAR));
        fake.wait("one answer", |_, p| p.len() == 1).await;
        let post = &fake.posts()[0];
        assert!(
            post.versions.is_empty(),
            "an answer carries no versions header"
        );
        let body: serde_json::Value = serde_json::from_slice(&post.body).unwrap();
        assert_eq!(body["version"], want);
        r.stop().await;
    }
}

/// P1(b) at the client: every answer is labelled with its request's version, whatever
/// the stream said, and gate credentials go only when the request is v3 and the stream's
/// echo said 3 (CONTRACT.md §3a). A v2 request (an older server, or a v3 stream whose
/// server sent one) carries no gate and no item holding a gate value; so does a v3
/// request on a stream whose echo was stripped: it is answered as v2 is, labelled 3.
#[tokio::test]
async fn the_request_labels_every_answer_and_the_echo_gates_the_gate() {
    // (the server speaks v3, the request's version, the stream's version)
    for (server_v3, request, stream) in [(true, 2, 3), (false, 2, 2), (false, 3, 2), (true, 3, 3)] {
        let fake = Fake::start().await;
        fake.speak_v3(server_v3);
        let r = run(&fake, Arc::new(NoCredentials), Arc::new(Building));
        fake.wait_streams(1).await;
        r.wait_status("the stream's version", |s| s.version == stream)
            .await;
        let id = "0123456789abcdef0123456789abcdef";
        fake.push(&request_event_in(request, id, FAR));
        fake.wait("one answer", |_, p| p.len() == 1).await;
        let post = &fake.posts()[0];
        let body: serde_json::Value = serde_json::from_slice(&post.body).unwrap();
        assert_eq!(body["version"], request, "{body}");
        if request == 2 || stream == 2 {
            assert!(!holds_sentinel(&post.body), "a gate value on a v2 stream");
            assert!(body.get("gate").is_none());
            assert_eq!(body["items"].as_array().unwrap().len(), 0);
            assert_eq!(body["problems"][0]["code"], "missing_input");
        } else {
            assert_eq!(body["gate"][0]["name"], "toy");
            assert_eq!(body["items"][0]["name"], "toy.token");
        }
        r.stop().await;
    }
}

/// An answer in another version than its request's is never sent as it is: one with
/// no item and a problem goes instead.
#[test]
fn an_answer_in_another_version_is_not_sent() {
    let parse = |v: u32| {
        shed_provision::parse_request(
            request_event_in(v, "0123456789abcdef0123456789abcdef", FAR)
                .trim_start_matches("event: request\ndata: ")
                .trim_end()
                .as_bytes(),
        )
        .unwrap()
    };
    let (v2, v3) = (parse(2), parse(3));
    let built = |req: &Request| {
        shed_provision::build_answer(
            req,
            "mini",
            0,
            None,
            &[&GateToy],
            &shed_provision::NoReader,
            &shed_provision::FingerprintKey::from_bytes([1; 32]),
        )
        .unwrap()
        .answer
    };
    let v3_answer = built(&v3);
    assert_eq!(in_request_version(&v3, 3, v3_answer.clone()), v3_answer);
    // A v3 answer holding gate credentials on a stream whose echo did not say 3 is
    // not sent: an empty one with a fixed problem, still labelled 3, goes instead.
    assert!(!v3_answer.gate.is_empty());
    let sent = in_request_version(&v3, 2, v3_answer.clone());
    assert_eq!((sent.version, sent.items.len(), sent.gate.len()), (3, 0, 0));
    assert_eq!(sent.problems[0].message, UNCONFIRMED_GATE);
    assert_eq!(
        sent.problems[0].code,
        shed_provision::ProblemCode::MissingInput
    );
    assert!(!holds_sentinel(&sent.to_json()));
    sent.validate(&v3).unwrap();
    for wrong in [
        v3_answer.clone(),
        Answer {
            version: 2,
            ..v3_answer.clone()
        },
    ] {
        let sent = in_request_version(&v2, 3, wrong);
        assert_eq!((sent.version, sent.items.len(), sent.gate.len()), (2, 0, 0));
        assert_eq!(sent.problems[0].provider, CLIENT_PROVIDER);
        assert!(!holds_sentinel(&sent.to_json()));
        sent.validate(&v2).unwrap();
    }
    let v2_answer = built(&v2);
    assert_eq!(in_request_version(&v2, 3, v2_answer.clone()), v2_answer);
    assert_eq!(in_request_version(&v2, 2, v2_answer.clone()), v2_answer);
    assert!(!holds_sentinel(&v2_answer.to_json()));
}

#[test]
fn a_stream_is_v3_only_on_exactly_one_echo_of_3() {
    use reqwest::header::{HeaderMap, HeaderValue};
    let map = |vals: &[&str]| {
        let mut h = HeaderMap::new();
        for v in vals {
            h.append(HEADER_VERSION, HeaderValue::from_str(v).unwrap());
        }
        h
    };
    assert_eq!(stream_version(&map(&["3"])), 3);
    for v2 in [&[][..], &["2"], &["3", "3"], &["2,3"], &["03"], &["3 "]] {
        assert_eq!(stream_version(&map(v2)), 2, "{v2:?}");
    }
}

/// A credential that needs a certificate (an `mtls` server's) and holds none after
/// `ready`: the certificate was withdrawn between readiness and the stream.
#[derive(Default)]
struct NoCertCreds {
    readies: AtomicUsize,
}

#[async_trait::async_trait]
impl StreamCredentials for NoCertCreds {
    async fn ready(&self) -> Result<(), String> {
        self.readies.fetch_add(1, Ordering::SeqCst);
        Ok(())
    }
    fn certificate(&self) -> Option<Arc<CertifiedKey>> {
        None
    }
    fn refused(&self) {}
    fn requires_certificate(&self) -> bool {
        true
    }
}

/// Plan 047 U1 (review O1): a credential that needs a certificate and finds none held
/// after `ready` opens no connection. Each stream ends as a credential failure, and the
/// server sees nothing, however many are tried.
#[tokio::test]
async fn a_certificate_credential_with_none_held_dials_nothing() {
    let pki = pki();
    let fake = Fake::start_tls(pki.server.clone(), Vec::new()).await;
    let creds = Arc::new(NoCertCreds::default());
    let mut t = target(&fake.url);
    t.tls_fingerprint = pki.pin.clone();
    let client = DeliveryClient::new(&t, machine(), creds.clone())
        .unwrap()
        .with_timing(fast());
    let status = new_status();
    let (stop, rx) = watch::channel(false);
    let st = status.clone();
    let task = tokio::spawn(async move { client.run(Arc::new(Recorder::default()), st, rx).await });
    let r = Running { status, stop, task };
    r.wait_status("a credential failure", |s| {
        s.last_error == Some(ErrorClass::Credentials)
    })
    .await;
    let deadline = tokio::time::Instant::now() + Duration::from_secs(10);
    while creds.readies.load(Ordering::SeqCst) < 3 {
        assert!(
            tokio::time::Instant::now() < deadline,
            "streams are tried again"
        );
        tokio::time::sleep(Duration::from_millis(5)).await;
    }
    assert_eq!(fake.accepts(), 0, "no connection was built");
    assert!(fake.streams().is_empty());
    r.stop().await;
}

/// Plan 047 U1 (review O1): a credential that needs a certificate is used only at a
/// pinned https URL, as the control path's client; at plain http (even loopback) the
/// client is refused and nothing is dialled.
#[tokio::test]
async fn a_certificate_credential_is_refused_without_a_pinned_https_url() {
    let fake = Fake::start().await;
    let creds = Arc::new(NoCertCreds::default());
    let Err(err) = DeliveryClient::new(&target(&fake.url), machine(), creds.clone()) else {
        panic!("refused");
    };
    assert_eq!(
        err,
        "server \"mini\": an auth.mode: mtls entry needs a pinned https URL \
         (tls_cert_fingerprint); nothing is sent without one"
    );
    // The same plain-http target takes a credential that presents nothing.
    DeliveryClient::new(&target(&fake.url), machine(), Arc::new(NoCredentials)).unwrap();
    assert_eq!(creds.readies.load(Ordering::SeqCst), 0);
    assert_eq!(fake.accepts(), 0);
}

/// Review sol 1: a stream's certificate is proven sent before any HTTP byte, on the
/// stream's GET and on each answer's POST. A pinned server that does not ask for it
/// receives no request: first no stream opens at all; then, with a stream open, an
/// answer on a new connection the server does not ask on is never posted.
#[tokio::test]
async fn a_server_that_does_not_ask_for_the_certificate_receives_nothing() {
    let ask = Arc::new(std::sync::atomic::AtomicBool::new(false));
    let pki = pki_asking(Some(ask.clone()));
    let labels = vec![(pki.clients[0].0.clone(), "A".to_string())];
    let fake = Fake::start_tls(pki.server.clone(), labels).await;
    let creds = Arc::new(SwapCreds {
        cert: Mutex::new(pki.clients[0].1.clone()),
        renew: Default::default(),
    });
    let mut t = target(&fake.url);
    t.tls_fingerprint = pki.pin.clone();
    let client = DeliveryClient::new(&t, machine(), creds.clone())
        .unwrap()
        .with_timing(fast());
    let status = new_status();
    let (stop, rx) = watch::channel(false);
    let st = status.clone();
    let task = tokio::spawn(async move { client.run(Arc::new(Recorder::default()), st, rx).await });
    let r = Running { status, stop, task };

    // The GET: handshakes are made and refused before the request.
    let deadline = tokio::time::Instant::now() + Duration::from_secs(10);
    while fake.accepts() < 3 {
        assert!(tokio::time::Instant::now() < deadline, "streams are tried");
        tokio::time::sleep(Duration::from_millis(5)).await;
    }
    assert!(fake.streams().is_empty(), "no stream request was sent");

    // The POST: the stream opens once the server asks, then the answer's own
    // connection is not asked.
    ask.store(true, Ordering::SeqCst);
    fake.wait_streams(1).await;
    assert_eq!(fake.streams()[0].peer.as_deref(), Some("A"));
    ask.store(false, Ordering::SeqCst);
    fake.push(&request_event("c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3", FAR));
    r.wait_status("the answer failed", |s| s.refused == 1).await;
    assert!(fake.posts().is_empty(), "no answer was posted");
    r.stop().await;
}

/// Review sol 7: every refusal of a stream client shows the entry's name escaped, so a
/// hand-edited name's escape sequence or newline never reaches a message raw.
#[test]
fn a_refused_client_shows_the_name_escaped() {
    let cases = [
        ("not a url", ""),
        ("https://127.0.0.1:18443", ""),
        ("http://127.0.0.1:8080", "sha256:00"),
        ("http://192.0.2.1:8080", ""),
        ("ftp://127.0.0.1", ""),
    ];
    for (url, pin) in cases {
        let mut t = target(url);
        t.name = "mi\u{1b}[2J\nni".into();
        t.tls_fingerprint = pin.into();
        let Err(err) = DeliveryClient::new(&t, machine(), Arc::new(NoCredentials)) else {
            panic!("{url}: refused");
        };
        assert!(
            err.starts_with(r#"server "mi\u{1b}[2J\nni": "#),
            "{url}: {err:?}"
        );
        assert!(!err.contains('\u{1b}') && !err.contains('\n'), "{err:?}");
    }
}

/// A credential due for renewal whose renewals never yield another certificate.
struct DueCreds {
    cert: Arc<CertifiedKey>,
    readies: AtomicUsize,
}

#[async_trait::async_trait]
impl StreamCredentials for DueCreds {
    async fn ready(&self) -> Result<(), String> {
        self.readies.fetch_add(1, Ordering::SeqCst);
        Ok(())
    }
    fn certificate(&self) -> Option<Arc<CertifiedKey>> {
        Some(self.cert.clone())
    }
    fn refused(&self) {}
    fn needs_refresh(&self) -> bool {
        true
    }
    fn requires_certificate(&self) -> bool {
        true
    }
}

/// Review neon r2 1: a renewal that is due but yields nothing new runs beside the
/// stream, which stays open on its certificate: one stream however many checks pass.
#[tokio::test]
async fn a_renewal_that_yields_nothing_new_keeps_the_stream() {
    let pki = pki();
    let labels = vec![(pki.clients[0].0.clone(), "A".to_string())];
    let fake = Fake::start_tls(pki.server.clone(), labels).await;
    let creds = Arc::new(DueCreds {
        cert: pki.clients[0].1.clone(),
        readies: AtomicUsize::new(0),
    });
    let mut t = target(&fake.url);
    t.tls_fingerprint = pki.pin.clone();
    let client = DeliveryClient::new(&t, machine(), creds.clone())
        .unwrap()
        .with_timing(Timing {
            refresh_check: Duration::from_millis(20),
            ..fast()
        });
    let status = new_status();
    let (stop, rx) = watch::channel(false);
    let st = status.clone();
    let task = tokio::spawn(async move { client.run(Arc::new(Recorder::default()), st, rx).await });
    let r = Running { status, stop, task };
    fake.wait_streams(1).await;
    let deadline = tokio::time::Instant::now() + Duration::from_secs(10);
    while creds.readies.load(Ordering::SeqCst) < 6 {
        assert!(tokio::time::Instant::now() < deadline, "renewals run");
        tokio::time::sleep(Duration::from_millis(5)).await;
    }
    assert_eq!(fake.streams().len(), 1, "no stream churn");
    assert_eq!(r.status.lock().unwrap().streams, 1);
    r.stop().await;
}

/// A credential whose certificate is held when a stream opens and withdrawn by the next
/// check, every time.
struct WithdrawnCreds {
    cert: Arc<CertifiedKey>,
    reads: AtomicUsize,
}

#[async_trait::async_trait]
impl StreamCredentials for WithdrawnCreds {
    async fn ready(&self) -> Result<(), String> {
        Ok(())
    }
    fn certificate(&self) -> Option<Arc<CertifiedKey>> {
        self.reads
            .fetch_add(1, Ordering::SeqCst)
            .is_multiple_of(2)
            .then(|| self.cert.clone())
    }
    fn refused(&self) {}
    fn requires_certificate(&self) -> bool {
        true
    }
}

/// Review neon r2 1: a stream ended because its certificate was withdrawn, with none
/// adopted, reconnects on the growing backoff, not from the floor each time.
#[tokio::test]
async fn a_withdrawn_certificate_backs_off_as_a_failure() {
    let pki = pki();
    let labels = vec![(pki.clients[0].0.clone(), "A".to_string())];
    let fake = Fake::start_tls(pki.server.clone(), labels).await;
    let creds = Arc::new(WithdrawnCreds {
        cert: pki.clients[0].1.clone(),
        reads: AtomicUsize::new(0),
    });
    let mut t = target(&fake.url);
    t.tls_fingerprint = pki.pin.clone();
    let client = DeliveryClient::new(&t, machine(), creds.clone())
        .unwrap()
        .with_timing(Timing {
            min_backoff: Duration::from_millis(10),
            max_backoff: Duration::from_secs(2),
            refresh_check: Duration::from_millis(10),
            ..fast()
        });
    let status = new_status();
    let (stop, rx) = watch::channel(false);
    let st = status.clone();
    let task = tokio::spawn(async move { client.run(Arc::new(Recorder::default()), st, rx).await });
    let r = Running { status, stop, task };
    fake.wait_streams(1).await;
    tokio::time::sleep(Duration::from_millis(1500)).await;
    // 10, 20, 40 ... 640 ms: about eight streams in the time; from the floor, dozens.
    let streams = fake.streams().len();
    assert!((2..=12).contains(&streams), "{streams} streams");
    r.stop().await;
}
