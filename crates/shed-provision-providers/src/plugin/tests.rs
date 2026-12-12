//! The plugin provider over a [`FakeReader`]: the document it sends, the
//! answer it makes, every failure's code, what never leaves the machine,
//! the limits, and `describe`.

use std::path::Path;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::Mutex;

use serde_json::{json, Value};
use shed_provision::testing::FakeReader;
use shed_provision::{parse_request, Captured, CommandOutput, FileData, FingerprintKey, Request};

use super::*;
use crate::{build_answer, preview, Settings};

const HOME: &str = "/home/ada";
const PROGRAM: &str = "/home/ada/bin/shed-plugin-vault";
const NOW: i64 = 1_795_428_000;

fn request(extra: &str, user: &str) -> Request {
    let body = format!(
        "{{\"version\":3,\"id\":\"0123456789abcdef0123456789abcdef\",\"reason\":\"create\",\"deadline\":\"2026-11-23T10:00:30Z\",\"user\":\"{user}\",\"shed\":{{\"name\":\"widgets\",\"id\":\"q6c3\",\"backend\":\"firecracker\"{extra}}}}}"
    );
    parse_request(body.as_bytes()).unwrap()
}

fn widgets() -> Request {
    request(
        ",\"repo\":{\"url\":\"git@git.example.test:example/widgets.git\",\"name\":\"example/widgets\"},\"project_dir\":\"/home/shed/widgets\"",
        "ada",
    )
}

fn key() -> FingerprintKey {
    FingerprintKey::from_bytes([3; 32])
}

const SETTINGS: &str = r#"
[plugins.vault]
enabled = true
command = ["~/bin/shed-plugin-vault", "--profile", "dev"]
[plugins.vault.env]
VAULT_TOKEN_FILE = "/home/ada/.config/vault/token"
[plugins.vault.config]
vault = "Dev"
per_repo = true
"#;

const PROVIDE: [&str; 4] = [PROGRAM, "--profile", "dev", "provide"];

fn settings(text: &str) -> Settings {
    Settings::parse(text).unwrap_or_else(|e| panic!("{e}"))
}

fn ok(stdout: &str, stderr: &str) -> Captured {
    Captured {
        status: Ok(Some(0)),
        stdout: stdout.as_bytes().to_vec(),
        stderr: stderr.as_bytes().to_vec(),
    }
}

/// One run as [`Kept`] keeps it: the plugin, the verb, the outcome, the refused
/// class, the details and the stderr.
type KeptRun = (
    String,
    Verb,
    RunOutcome,
    Option<RefuseClass>,
    Vec<String>,
    Vec<u8>,
);

/// A log that keeps every run.
#[derive(Default)]
struct Kept(Mutex<Vec<KeptRun>>);

impl PluginLog for Kept {
    fn record(&self, plugin: &str, run: &PluginRun<'_>) {
        self.0.lock().unwrap().push((
            plugin.to_string(),
            run.verb,
            run.outcome,
            run.refused,
            run.details.to_vec(),
            run.stderr.to_vec(),
        ));
    }
}

fn opts_with(log: &Arc<Kept>) -> PluginOpts {
    PluginOpts {
        log: log.clone(),
        ..PluginOpts::default()
    }
}

fn stdin_of(r: &FakeReader) -> Value {
    let ran = r.ran();
    let c = ran.last().expect("a run");
    serde_json::from_slice(c.stdin.as_ref().expect("stdin")).unwrap()
}

#[test]
fn the_provide_document_for_a_delivery_and_a_check() {
    let r = FakeReader::new(HOME).captured(&PROVIDE, ok("{\"version\":1}", ""));
    let s = settings(SETTINGS);
    let b = build_answer(&s, &widgets(), "work", NOW, None, &r, &key()).unwrap();
    assert!(b.answer.items.is_empty() && b.answer.problems.is_empty());
    let ran = r.ran();
    assert_eq!(ran.len(), 1);
    assert_eq!(ran[0].program, PROGRAM, "~/ expanded");
    assert_eq!(ran[0].args, ["--profile", "dev", "provide"]);
    assert_eq!(
        ran[0].env,
        [(
            "VAULT_TOKEN_FILE".to_string(),
            "/home/ada/.config/vault/token".to_string()
        )]
    );
    assert_eq!(ran[0].max_stderr, Some(MAX_STDERR));
    // Its own time starts at the call: the run is given what is left of it.
    assert!(ran[0].timeout <= DEFAULT_TIMEOUT);
    assert!(ran[0].timeout > DEFAULT_TIMEOUT - Duration::from_secs(1));
    let doc = stdin_of(&r);
    assert_eq!(
        doc,
        json!({
            "version": 1,
            "config": {"per_repo": true, "vault": "Dev"},
            "server": "work",
            "reason": "create",
            "deadline": "2026-11-23T10:00:30Z",
            "user": "ada",
            "shed": {"name": "widgets", "id": "q6c3", "backend": "firecracker",
                     "repo": {"url": "git@git.example.test:example/widgets.git",
                              "name": "example/widgets"},
                     "project_dir": "/home/shed/widgets"},
        })
    );
    // A Check: `check`, its own deadline, no user when the request has none.
    let r = FakeReader::new(HOME).captured(&PROVIDE, ok("{\"version\":1}", ""));
    let opts = PluginOpts {
        check: true,
        budget: Some(Instant::now() + Duration::from_secs(60)),
        deadline: Some("2026-11-23T10:01:00Z".into()),
        ..PluginOpts::default()
    };
    let req = request(",\"local_dir\":\"widgets\"", "");
    crate::build_answer_with(&s, &opts, &req, "work", NOW, None, &r, &key()).unwrap();
    let doc = stdin_of(&r);
    assert_eq!(doc["check"], true);
    assert_eq!(doc["deadline"], "2026-11-23T10:01:00Z");
    assert!(doc.get("user").is_none());
    assert_eq!(
        doc["shed"],
        json!({"name": "widgets", "id": "q6c3", "backend": "firecracker", "local_dir": "widgets"})
    );
    assert!(r.ran()[0].timeout <= Duration::from_secs(60));
    // A version a describe named is the one spoken.
    let r = FakeReader::new(HOME).captured(&PROVIDE, ok("{\"version\":1}", ""));
    let opts = PluginOpts {
        versions: [("vault".to_string(), 1)].into_iter().collect(),
        ..PluginOpts::default()
    };
    crate::build_answer_with(&s, &opts, &widgets(), "work", NOW, None, &r, &key()).unwrap();
    assert_eq!(stdin_of(&r)["version"], 1);
}

#[test]
fn no_plugin_runs_without_a_server() {
    let r = FakeReader::new(HOME).captured(&PROVIDE, ok("{\"version\":1}", ""));
    let p = preview(&settings(SETTINGS), NOW, &r, &key());
    assert!(r.ran().is_empty());
    assert_eq!(p.providers.len(), 1);
    assert!(!p.providers[0].ran, "reported as not run");
    // Off, it is not asked at all.
    let off = SETTINGS.replace("enabled = true", "enabled = false");
    let b = build_answer(&settings(&off), &widgets(), "work", NOW, None, &r, &key()).unwrap();
    assert!(b.preview.providers.is_empty() && r.ran().is_empty());
}

#[test]
fn items_are_named_under_the_plugin() {
    let answer = r#"{"version":1,"items":[
        {"name":"npmrc","kind":"file","base":"home","path":".npmrc","text":"x"},
        {"name":"token","kind":"env","variable":"TOKEN","value":"abc","expires_at":"2026-12-01T00:00:00Z"},
        {"name":"cert","kind":"file","base":"project","path":"certs/dev.pem","content":"eA=="}]}"#;
    let r = FakeReader::new(HOME).captured(&PROVIDE, ok(answer, ""));
    let b = build_answer(
        &settings(SETTINGS),
        &widgets(),
        "work",
        NOW,
        None,
        &r,
        &key(),
    )
    .unwrap();
    let names: Vec<(&str, &str)> = b
        .answer
        .items
        .iter()
        .map(|i| (i.name.as_str(), i.provider.as_str()))
        .collect();
    assert_eq!(
        names,
        [
            ("vault.npmrc", "vault"),
            ("vault.token", "vault"),
            ("vault.cert", "vault")
        ]
    );
    assert_eq!(
        b.answer.items[1].expires_at.as_deref(),
        Some("2026-12-01T00:00:00Z")
    );
    // No project directory: the project item is left out, as a built-in's.
    let b = build_answer(
        &settings(SETTINGS),
        &request("", "ada"),
        "work",
        NOW,
        None,
        &r,
        &key(),
    )
    .unwrap();
    assert_eq!(b.answer.items.len(), 2);
}

/// Each way a run can fail, its code and its words; a timeout of any kind is
/// `timed_out`.
#[test]
fn each_failure_has_its_code() {
    let s = settings(SETTINGS);
    let run = |r: &FakeReader| {
        let b = build_answer(&s, &widgets(), "work", NOW, None, r, &key()).unwrap();
        assert!(b.answer.items.is_empty());
        assert_eq!(b.answer.problems.len(), 1, "{:?}", b.answer.problems);
        let p = &b.answer.problems[0];
        assert_eq!(p.provider, "vault");
        (p.code, p.message.clone())
    };
    let captured = |status| {
        FakeReader::new(HOME).captured(
            &PROVIDE,
            Captured {
                status,
                stdout: b"{\"version\":1}".to_vec(),
                stderr: Vec::new(),
            },
        )
    };
    let cases: Vec<(FakeReader, ProblemCode, &str)> = vec![
        (
            captured(Err(RunError::TimedOut)),
            ProblemCode::TimedOut,
            "The plugin vault did not answer in time.",
        ),
        (
            captured(Ok(Some(3))),
            ProblemCode::CommandFailed,
            "The plugin vault exited with status 3; details are in the plugin's log on this machine.",
        ),
        (
            captured(Ok(None)),
            ProblemCode::CommandFailed,
            "The plugin vault was ended by a signal; details are in the plugin's log on this machine.",
        ),
        (
            captured(Err(RunError::OutputTooLarge)),
            ProblemCode::CommandFailed,
            "The plugin vault gave an answer that was refused (too_large).",
        ),
        (
            captured(Err(RunError::Failed)),
            ProblemCode::CommandFailed,
            "The plugin vault could not be run.",
        ),
        (
            FakeReader::new(HOME).file_error(PROGRAM, ReadError::NotFound),
            ProblemCode::MissingInput,
            "The plugin vault was not run: its program was not found.",
        ),
        (
            FakeReader::new(HOME).file(PROGRAM, "#!/bin/sh\n", 0o775),
            ProblemCode::MissingInput,
            "The plugin vault was not run: its program must be a file only you (or root) can change.",
        ),
        (
            FakeReader::new(HOME).captured(&PROVIDE, ok("not json", "")),
            ProblemCode::CommandFailed,
            "The plugin vault gave an answer that was refused (not_json).",
        ),
        (
            FakeReader::new(HOME).captured(&PROVIDE, ok("{\"version\":1,\"id\":\"x\"}", "")),
            ProblemCode::CommandFailed,
            "The plugin vault gave an answer that was refused (unknown_member).",
        ),
    ];
    for (r, code, words) in cases {
        assert_eq!(run(&r), (code, words.to_string()));
    }
    // The program check comes before any run: a group-writable program is
    // never started.
    let r = FakeReader::new(HOME)
        .file(PROGRAM, "#!/bin/sh\n", 0o775)
        .captured(&PROVIDE, ok("{\"version\":1}", ""));
    run(&r);
    assert!(r.ran().is_empty(), "a group-writable program ran");
    // A budget already spent starts nothing.
    let r = FakeReader::new(HOME).captured(&PROVIDE, ok("{\"version\":1}", ""));
    let opts = PluginOpts {
        budget: Some(Instant::now()),
        ..PluginOpts::default()
    };
    let b = crate::build_answer_with(&s, &opts, &widgets(), "work", NOW, None, &r, &key()).unwrap();
    assert_eq!(b.answer.problems[0].code, ProblemCode::TimedOut);
    assert!(r.ran().is_empty());
}

/// What never leaves the machine: a problem's detail, the program's stderr
/// and a refused item's content are in no answer, preview or message; an
/// item's value is in the answer and nowhere else. The log holds detail and
/// stderr.
#[test]
fn sentinels_stay_on_the_machine() {
    let answer = r#"{"version":1,"items":[
        {"name":"token","kind":"env","variable":"TOKEN","value":"SENTINEL-VALUE"},
        {"name":"keys","kind":"file","base":"home","path":".ssh/authorized_keys","text":"SENTINEL-REFUSED"}],
        "problems":[{"code":"signed_out","detail":"SENTINEL-DETAIL"}]}"#;
    let r = FakeReader::new(HOME).captured(&PROVIDE, ok(answer, "SENTINEL-STDERR\n"));
    let log = Arc::new(Kept::default());
    let b = crate::build_answer_with(
        &settings(SETTINGS),
        &opts_with(&log),
        &widgets(),
        "work",
        NOW,
        None,
        &r,
        &key(),
    )
    .unwrap();
    let wire = String::from_utf8(b.answer.to_json()).unwrap();
    assert!(wire.contains("SENTINEL-VALUE"));
    for s in ["SENTINEL-DETAIL", "SENTINEL-STDERR", "SENTINEL-REFUSED"] {
        assert!(!wire.contains(s), "{s} in the answer");
    }
    let shown = serde_json::to_string(&b.preview).unwrap();
    assert!(!shown.contains("SENTINEL"), "{shown}");
    let codes: Vec<ProblemCode> = b.answer.problems.iter().map(|p| p.code).collect();
    assert_eq!(codes, [ProblemCode::SignedOut, ProblemCode::MissingInput]);
    let kept = log.0.lock().unwrap();
    assert_eq!(kept.len(), 1);
    let (name, verb, outcome, refused, details, stderr) = &kept[0];
    assert_eq!(
        (name.as_str(), *verb, *outcome, *refused),
        ("vault", Verb::Provide, RunOutcome::Exited(0), None)
    );
    assert_eq!(details, &["SENTINEL-DETAIL"]);
    assert_eq!(stderr, b"SENTINEL-STDERR\n");
    // A refused answer and a failure are logged too, stderr included.
    let r = FakeReader::new(HOME).captured(
        &PROVIDE,
        Captured {
            status: Err(RunError::TimedOut),
            stdout: Vec::new(),
            stderr: b"SENTINEL-LATE".to_vec(),
        },
    );
    let log = Arc::new(Kept::default());
    crate::build_answer_with(
        &settings(SETTINGS),
        &opts_with(&log),
        &widgets(),
        "work",
        NOW,
        None,
        &r,
        &key(),
    )
    .unwrap();
    let kept = log.0.lock().unwrap();
    assert_eq!(kept[0].2, RunOutcome::TimedOut);
    assert_eq!(kept[0].5, b"SENTINEL-LATE");
    drop(kept);
    // stdout past its bound is logged as the refused class `too_large`, its bytes
    // discarded.
    let r = FakeReader::new(HOME).captured(
        &PROVIDE,
        Captured {
            status: Err(RunError::OutputTooLarge),
            stdout: b"SENTINEL-OVERFLOW".to_vec(),
            stderr: Vec::new(),
        },
    );
    let log = Arc::new(Kept::default());
    let b = crate::build_answer_with(
        &settings(SETTINGS),
        &opts_with(&log),
        &widgets(),
        "work",
        NOW,
        None,
        &r,
        &key(),
    )
    .unwrap();
    assert!(!String::from_utf8(b.answer.to_json())
        .unwrap()
        .contains("SENTINEL"));
    let kept = log.0.lock().unwrap();
    assert_eq!(
        (kept[0].2, kept[0].3),
        (RunOutcome::OutputTooLarge, Some(RefuseClass::TooLarge))
    );
}

/// A `describe` waiting for a slot spends its own five seconds: with every slot
/// held it times out without running, and once a slot frees it runs with only what
/// is left.
#[test]
fn a_describe_waits_for_a_slot_within_its_time() {
    let s = settings(SETTINGS);
    let p = &s.plugins["vault"];
    let limiter = Arc::new(PluginLimiter::default());
    let held: Vec<_> = (0..PluginLimiter::MAX)
        .map(|_| limiter.acquire(None).unwrap())
        .collect();
    let reader = Slow::new(Duration::ZERO);
    let started = Instant::now();
    let e = describe_plugin("vault", p, &reader, Some(&limiter), &NoLog).unwrap_err();
    assert_eq!(e, DescribeError::Run(RunOutcome::TimedOut));
    assert!(started.elapsed() >= DESCRIBE_TIMEOUT);
    assert!(reader.timeouts.lock().unwrap().is_empty(), "it ran");
    // A slot freed after a wait: the run gets what is left of the five seconds.
    let wait = Duration::from_millis(400);
    std::thread::scope(|scope| {
        let mut held = held;
        scope.spawn(move || {
            std::thread::sleep(wait);
            held.pop();
        });
        let _ = describe_plugin("vault", p, &reader, Some(&limiter), &NoLog);
    });
    let t = reader.timeouts.lock().unwrap();
    assert_eq!(t.len(), 1);
    assert!(t[0] <= DESCRIBE_TIMEOUT - wait, "{t:?}");
}

/// A reader whose every run takes `hold` and counts how many run at once,
/// and keeps the timeout each was given.
struct Slow {
    hold: Duration,
    alive: AtomicUsize,
    most: AtomicUsize,
    timeouts: Mutex<Vec<Duration>>,
}

impl Slow {
    fn new(hold: Duration) -> Slow {
        Slow {
            hold,
            alive: AtomicUsize::new(0),
            most: AtomicUsize::new(0),
            timeouts: Mutex::new(Vec::new()),
        }
    }
}

impl Reader for Slow {
    fn home(&self) -> &Path {
        Path::new(HOME)
    }
    fn read_file(&self, _: &Path, _: usize) -> Result<FileData, ReadError> {
        Err(ReadError::NotFound)
    }
    fn run(&self, _: &shed_provision::Command) -> Result<CommandOutput, RunError> {
        Err(RunError::Failed)
    }
    fn check_program(&self, _: &Path) -> Result<(), ReadError> {
        Ok(())
    }
    fn run_captured(&self, c: &shed_provision::Command) -> Captured {
        self.timeouts.lock().unwrap().push(c.timeout);
        let n = self.alive.fetch_add(1, Ordering::SeqCst) + 1;
        self.most.fetch_max(n, Ordering::SeqCst);
        std::thread::sleep(self.hold.min(c.timeout));
        self.alive.fetch_sub(1, Ordering::SeqCst);
        ok("{\"version\":1}", "")
    }
}

#[test]
fn at_most_four_run_at_once() {
    let reader = Slow::new(Duration::from_millis(150));
    let limiter = Arc::new(PluginLimiter::default());
    let s = settings(SETTINGS);
    let p = PluginProvider::new(
        "vault",
        s.plugins["vault"].clone(),
        PluginOpts {
            limiter: Some(limiter.clone()),
            ..PluginOpts::default()
        },
    );
    let req = widgets();
    std::thread::scope(|scope| {
        for _ in 0..5 {
            scope.spawn(|| {
                let ctx = Context::answer("work", &req, NOW, None);
                let c = p.provide(&ctx, &reader);
                assert!(c.problems.is_empty(), "{:?}", c.problems);
            });
        }
    });
    assert_eq!(reader.timeouts.lock().unwrap().len(), 5, "all five ran");
    assert!(reader.most.load(Ordering::SeqCst) <= PluginLimiter::MAX);
    assert_eq!(limiter.running(), 0, "every slot given back");
    // A run that cannot get a slot before its budget is timed out.
    let held: Vec<_> = (0..4).map(|_| limiter.acquire(None).unwrap()).collect();
    let soon = Instant::now() + Duration::from_millis(50);
    assert!(limiter.acquire(Some(soon)).is_none());
    drop(held);
    assert!(limiter.acquire(Some(soon)).is_some());
}

/// A Check's plugins share one budget: the second is given only what the
/// first left.
#[test]
fn a_checks_plugins_share_one_budget() {
    let reader = Slow::new(Duration::from_millis(300));
    let text = format!("{SETTINGS}\n[plugins.zeta]\nenabled = true\ncommand = [\"/opt/zeta\"]\n");
    let budget = Duration::from_millis(500);
    let opts = PluginOpts {
        check: true,
        budget: Some(Instant::now() + budget),
        deadline: Some("2026-11-23T10:01:00Z".into()),
        ..PluginOpts::default()
    };
    crate::build_answer_with(
        &settings(&text),
        &opts,
        &widgets(),
        "work",
        NOW,
        None,
        &reader,
        &key(),
    )
    .unwrap();
    let t = reader.timeouts.lock().unwrap();
    assert_eq!(t.len(), 2);
    assert!(t[0] <= budget);
    assert!(
        t[1] <= budget - Duration::from_millis(300),
        "the second got more than was left: {t:?}"
    );
}

#[test]
fn describe_reads_the_descriptor_or_says_why_not() {
    let s = settings(SETTINGS);
    let p = &s.plugins["vault"];
    let describe = [PROGRAM, "--profile", "dev", "describe"];
    let body = r#"{"version":1,"title":"Vault","summary":"S","lands":"L","fields":[
        {"key":"vault","kind":"text","title":"Vault","required":true},
        {"key":"scope","kind":"choice","title":"Scope","choices":["all","env only"],"default":"all"}]}"#;
    let r = FakeReader::new(HOME).captured(&describe, ok(body, ""));
    let log = Kept::default();
    let d = describe_plugin("vault", p, &r, None, &log).unwrap();
    assert_eq!(d.fields.len(), 2);
    let ran = r.ran();
    assert_eq!(ran[0].stdin.as_deref(), Some(&b"{\"versions\":[1]}"[..]));
    assert!(ran[0].timeout <= DESCRIBE_TIMEOUT);
    assert!(ran[0].timeout > DESCRIBE_TIMEOUT - Duration::from_secs(1));
    assert_eq!(ran[0].env.len(), 1, "env is given to describe too");
    // As a built-in's descriptor: a choice is text with choices.
    let v = serde_json::to_value(&d).unwrap();
    assert_eq!(v["name"], "vault");
    assert_eq!(v["fields"][1]["kind"], "text");
    assert_eq!(v["fields"][1]["choices"], json!(["all", "env only"]));
    assert_eq!(v["fields"][1]["place"], "machine");
    assert_eq!(v["fields"][0]["help"], "");
    for (captured, class) in [
        (ok("{}", ""), "missing_member"),
        (
            Captured {
                status: Ok(Some(2)),
                stdout: Vec::new(),
                stderr: b"x".to_vec(),
            },
            "exit_status",
        ),
        (
            Captured {
                status: Err(RunError::TimedOut),
                stdout: Vec::new(),
                stderr: Vec::new(),
            },
            "timed_out",
        ),
        (
            Captured {
                status: Err(RunError::OutputTooLarge),
                stdout: Vec::new(),
                stderr: Vec::new(),
            },
            "too_large",
        ),
    ] {
        let r = FakeReader::new(HOME).captured(&describe, captured);
        let e = describe_plugin("vault", p, &r, None, &log).unwrap_err();
        assert_eq!(e.as_str(), class);
    }
    // The overflow is the refused class, in the error and in the log.
    {
        let kept = log.0.lock().unwrap();
        let last = kept.last().unwrap();
        assert_eq!(
            (last.2, last.3),
            (RunOutcome::OutputTooLarge, Some(RefuseClass::TooLarge))
        );
    }
    let r = FakeReader::new(HOME).file(PROGRAM, "x", 0o602);
    let e = describe_plugin("vault", p, &r, None, &log).unwrap_err();
    assert_eq!(e.as_str(), "program_unsafe");
    assert!(r.ran().is_empty());
    assert_eq!(log.0.lock().unwrap().len(), 6, "every describe is logged");
}

#[test]
fn a_registration_revision_follows_argv_env_and_timeout() {
    let s = settings(SETTINGS);
    let base = s.plugins["vault"].registration_revision("vault");
    assert_eq!(base, s.plugins["vault"].registration_revision("vault"));
    assert_ne!(base, s.plugins["vault"].registration_revision("other"));
    let mut p = s.plugins["vault"].clone();
    p.command.push("x".into());
    assert_ne!(base, p.registration_revision("vault"));
    let mut p = s.plugins["vault"].clone();
    p.env.insert("A".into(), "1".into());
    assert_ne!(base, p.registration_revision("vault"));
    let mut p = s.plugins["vault"].clone();
    p.timeout_seconds = Some(15);
    assert_ne!(base, p.registration_revision("vault"));
    // The form's values and the switch are not part of it.
    let mut p = s.plugins["vault"].clone();
    p.enabled = false;
    p.config.clear();
    assert_eq!(base, p.registration_revision("vault"));
    // Its Debug shows no argument and no value.
    let shown = format!("{:?}", s.plugins["vault"]);
    assert!(
        !shown.contains("profile") && !shown.contains("token"),
        "{shown}"
    );
}

/// A reader whose home is not UTF-8, and that fails the test if anything is
/// checked or run.
struct OddHome(std::path::PathBuf);

impl Reader for OddHome {
    fn home(&self) -> &Path {
        &self.0
    }
    fn read_file(&self, _: &Path, _: usize) -> Result<FileData, ReadError> {
        Err(ReadError::NotFound)
    }
    fn run(&self, _: &shed_provision::Command) -> Result<CommandOutput, RunError> {
        panic!("a program ran");
    }
    fn check_program(&self, _: &Path) -> Result<(), ReadError> {
        panic!("a program was checked");
    }
    fn run_captured(&self, _: &shed_provision::Command) -> Captured {
        panic!("a program ran");
    }
}

/// A `~/` program under a home that is not UTF-8 cannot be named to the
/// reader as the same path it would be checked at: it is refused as an
/// unsafe program, never checked at one path and started at another.
#[test]
fn a_program_path_that_is_not_text_is_refused() {
    use std::os::unix::ffi::OsStrExt as _;
    let home = std::path::PathBuf::from(std::ffi::OsStr::from_bytes(b"/home/\xffada"));
    let r = OddHome(home);
    let s = settings("[plugins.vault]\nenabled = true\ncommand = [\"~/bin/shed-plugin-vault\"]\n");
    let p = &s.plugins["vault"];
    let log = Kept::default();
    assert_eq!(
        describe_plugin("vault", p, &r, None, &log),
        Err(DescribeError::Run(RunOutcome::Unsafe))
    );
    let b = build_answer(&s, &widgets(), "work", NOW, None, &r, &key()).unwrap();
    assert_eq!(b.answer.problems.len(), 1);
    assert_eq!(b.answer.problems[0].code, ProblemCode::MissingInput);
    assert_eq!(
        b.answer.problems[0].message,
        "The plugin vault was not run: its program must be a file only you (or root) can change."
    );
}
