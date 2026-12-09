//! Plugins on the disk, with real `/bin/sh` programs: `describe` in the background, the
//! log, and a plugin through the runtime (a delivery, a Check, Recent deliveries), with
//! sentinels that must stay on this machine. Every wait is on a condition.

use std::os::unix::fs::MetadataExt as _;
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant};

use serde_json::{json, Value};
use shed_provision::{Backend, Reason, Request, RequestRepo, RequestShed};
use shed_provision_providers::plugin::{RunOutcome, Verb};
use shed_source::machine::MachineIdentity;

use super::*;
use crate::delivery::runtime::{DeliveryOptions, DeliveryRuntime, PreviewOf, RESCAN};
use crate::delivery::settings_file::load;

fn mode_of(path: &Path) -> u32 {
    std::fs::metadata(path).unwrap().permissions().mode() & 0o777
}

/// Waits, at most 20 s, until `cond` holds.
fn wait_until(what: &str, mut cond: impl FnMut() -> bool) {
    let deadline = Instant::now() + Duration::from_secs(20);
    while !cond() {
        assert!(Instant::now() < deadline, "{what}: not within 20 s");
        std::thread::sleep(Duration::from_millis(10));
    }
}

/// A plugin program: `describe` answers `describe` (after `gate` exists, when given),
/// `provide` answers `provide` and writes `stderr` to stderr; the document it was given
/// is kept in `<dir>/stdin.<verb>`.
fn program(dir: &Path, name: &str, describe: &str, provide: &str, gate: Option<&Path>) -> PathBuf {
    let p = dir.join(name);
    let wait = gate
        .map(|g| format!("while [ ! -e '{}' ]; do sleep 0.02; done\n", g.display()))
        .unwrap_or_default();
    let body = format!(
        "#!/bin/sh\nverb=\"$1\"\ncat > '{dir}/stdin.'\"$verb\"\ncase \"$verb\" in\n\
         describe)\n{wait}printf '%s' '{describe}'\n;;\n\
         provide)\necho SENTINEL-STDERR >&2\nprintf '%s' '{provide}'\n;;\n\
         *) exit 9 ;;\nesac\n",
        dir = dir.display()
    );
    std::fs::write(&p, body).unwrap();
    std::fs::set_permissions(&p, std::fs::Permissions::from_mode(0o755)).unwrap();
    p
}

const DESCRIBE: &str = r#"{"version":1,"title":"Vault","summary":"Seeds credentials.","lands":"Wherever.","fields":[{"key":"vault","kind":"text","title":"Vault","required":true},{"key":"scope","kind":"choice","title":"Scope","choices":["all","env only"],"default":"all"},{"key":"per_repo","kind":"switch","title":"Per repo","default":false}]}"#;

const PROVIDE: &str = r#"{"version":1,"items":[{"name":"token","kind":"env","variable":"VAULT_TOKEN","value":"SENTINEL-VALUE"},{"name":"keys","kind":"file","base":"home","path":".ssh/authorized_keys","text":"SENTINEL-REFUSED"},{"name":"npmrc","kind":"file","base":"home","path":".npmrc","text":"registry\n"}],"problems":[{"code":"signed_out","detail":"SENTINEL-DETAIL"}]}"#;

fn settings_text(program: &Path, enabled: bool) -> String {
    format!(
        "[plugins.vault]\nenabled = {enabled}\ncommand = [\"{}\"]\n[plugins.vault.config]\nvault = \"Dev\"\n",
        program.display()
    )
}

fn write_settings(path: &Path, text: &str) {
    std::fs::write(path, text).unwrap();
    std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o600)).unwrap();
}

fn test_key() -> shed_provision::FingerprintKey {
    shed_provision::FingerprintKey::from_bytes([5; 32])
}

fn host(dir: &Path) -> Arc<PluginHost> {
    PluginHost::new(DiskReader::new(dir, None), dir.join("logs"), test_key())
}

#[test]
fn describe_runs_in_the_background_pending_then_ok() {
    let dir = tempfile::tempdir().unwrap();
    let gate = dir.path().join("go");
    let p = program(dir.path(), "vault", DESCRIBE, PROVIDE, Some(&gate));
    let path = dir.path().join("delivery.toml");
    // Off: described all the same.
    write_settings(&path, &settings_text(&p, false));
    let h = host(dir.path());
    let started = Instant::now();
    let v = h.describe_view(&load(&path));
    assert!(started.elapsed() < Duration::from_secs(2), "it waited");
    let entry = &v["providers"].as_array().unwrap()[5];
    assert_eq!(entry["name"], "vault");
    assert_eq!(entry["title"], "vault");
    assert_eq!(entry["fields"], json!([]));
    assert_eq!(entry["plugin"]["state"], "pending");
    std::fs::write(&gate, "").unwrap();
    let loaded = load(&path);
    wait_until("described", || {
        matches!(
            h.described("vault", &loaded.usable().unwrap().plugins["vault"]),
            Some(Described::Ok(_))
        )
    });
    let v = h.describe_view(&loaded);
    let entry = &v["providers"].as_array().unwrap()[5];
    assert_eq!(entry["plugin"]["state"], "ok");
    assert_eq!(entry["title"], "Vault");
    assert_eq!(entry["fields"][1]["kind"], "text");
    assert_eq!(entry["fields"][1]["choices"], json!(["all", "env only"]));
    assert!(entry["plugin"]["revision"].is_string());
    assert_eq!(
        std::fs::read_to_string(dir.path().join("stdin.describe")).unwrap(),
        "{\"versions\":[1]}"
    );
    // Asked again, nothing runs again: the entry is for this registration.
    std::fs::remove_file(dir.path().join("stdin.describe")).unwrap();
    h.describe_view(&loaded);
    assert!(!dir.path().join("stdin.describe").exists());
    // A changed argv is a new registration: pending, described again.
    let other = program(dir.path(), "vault2", DESCRIBE, PROVIDE, None);
    write_settings(&path, &settings_text(&other, false));
    let loaded = load(&path);
    h.refresh(&loaded);
    let p2 = loaded.usable().unwrap().plugins["vault"].clone();
    wait_until("described again", || {
        matches!(h.described("vault", &p2), Some(Described::Ok(_)))
    });
    assert!(dir.path().join("stdin.describe").exists());
    // A reload runs it once more.
    std::fs::remove_file(dir.path().join("stdin.describe")).unwrap();
    assert!(h.reload(&loaded, "vault"));
    assert!(!h.reload(&loaded, "nope"));
    wait_until("reloaded", || dir.path().join("stdin.describe").exists());
    wait_until("ok after reload", || {
        matches!(h.described("vault", &p2), Some(Described::Ok(_)))
    });
}

#[test]
fn a_failed_describe_says_its_class() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("delivery.toml");
    for (body, class) in [
        (
            r#"{"version":2,"title":"T","summary":"S","lands":"L","fields":[]}"#,
            "unsupported_version",
        ),
        ("not json", "not_json"),
    ] {
        let p = program(dir.path(), "bad", body, PROVIDE, None);
        write_settings(&path, &settings_text(&p, true));
        let h = host(dir.path());
        let loaded = load(&path);
        h.refresh(&loaded);
        let s = loaded.usable().unwrap();
        wait_until("failed", || {
            matches!(
                h.described("vault", &s.plugins["vault"]),
                Some(Described::Failed(_))
            )
        });
        let v = h.describe_view(&loaded);
        let entry = &v["providers"][5];
        assert_eq!(entry["plugin"]["state"], "failed");
        assert_eq!(entry["plugin"]["error"], class);
        assert!(h.descriptors(&s).is_empty());
    }
    // A program others may change is never run, and fails as such.
    let p = program(dir.path(), "open", DESCRIBE, PROVIDE, None);
    std::fs::set_permissions(&p, std::fs::Permissions::from_mode(0o775)).unwrap();
    write_settings(&path, &settings_text(&p, true));
    let h = host(dir.path());
    let loaded = load(&path);
    let _ = std::fs::remove_file(dir.path().join("stdin.describe"));
    h.refresh(&loaded);
    let s = loaded.usable().unwrap();
    wait_until("refused", || {
        h.described("vault", &s.plugins["vault"])
            == Some(Described::Failed(DescribeError::Run(RunOutcome::Unsafe)))
    });
    assert!(!dir.path().join("stdin.describe").exists(), "it ran");
}

#[test]
fn nothing_is_described_while_plugins_are_off() {
    let dir = tempfile::tempdir().unwrap();
    let p = program(dir.path(), "vault", DESCRIBE, PROVIDE, None);
    let path = dir.path().join("delivery.toml");
    write_settings(&path, &settings_text(&p, true));
    std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o620)).unwrap();
    let h = host(dir.path());
    let loaded = load(&path);
    assert!(loaded.plugins_unsafe);
    let v = h.describe_view(&loaded);
    assert_eq!(v["providers"].as_array().unwrap().len(), 5);
    assert_eq!(
        v["plugins_unsafe"],
        crate::delivery::settings_file::PLUGINS_UNSAFE
    );
    assert!(!h.reload(&loaded, "vault"));
    // Give a describe the chance it must not take.
    std::thread::sleep(Duration::from_millis(300));
    assert!(!dir.path().join("stdin.describe").exists());
}

fn run<'a>(
    verb: Verb,
    outcome: RunOutcome,
    details: &'a [String],
    stderr: &'a [u8],
) -> PluginRun<'a> {
    PluginRun {
        verb,
        outcome,
        refused: None,
        details,
        stderr,
    }
}

#[test]
fn the_log_is_private_replaced_whole_and_kept_on_every_outcome() {
    let dir = tempfile::tempdir().unwrap();
    let logs = dir.path().join("delivery").join("plugins");
    let log = FileLog::new(&logs);
    let details = vec!["SENTINEL-DETAIL".to_string()];
    log.record(
        "vault",
        &run(Verb::Provide, RunOutcome::Exited(0), &details, b"warn\n"),
    );
    let file = log.path("vault");
    assert_eq!(mode_of(&logs), 0o700);
    assert_eq!(mode_of(&file), 0o600);
    let text = std::fs::read_to_string(&file).unwrap();
    assert!(text.contains("verb: provide") && text.contains("outcome: exit status 0"));
    assert!(text.contains("detail: SENTINEL-DETAIL") && text.contains("warn"));
    let first = std::fs::metadata(&file).unwrap().ino();
    // A failure, then a timeout: each replaces the file by a rename (a new inode), the
    // stderr cut to its last 16 KiB, and nothing temporary is left.
    let mut big = vec![b'a'; 40 << 10];
    big.extend_from_slice(b"THE-END");
    log.record(
        "vault",
        &run(Verb::Provide, RunOutcome::Exited(3), &[], &big),
    );
    let text = std::fs::read_to_string(&file).unwrap();
    assert!(text.contains("exit status 3") && !text.contains("SENTINEL-DETAIL"));
    assert!(text.contains("THE-END"));
    assert!(text.len() < (16 << 10) + 512, "{}", text.len());
    assert_ne!(std::fs::metadata(&file).unwrap().ino(), first);
    let refused = PluginRun {
        refused: Some(shed_provision::plugin::RefuseClass::BadItem),
        ..run(Verb::Describe, RunOutcome::TimedOut, &[], b"")
    };
    log.record("vault", &refused);
    let text = std::fs::read_to_string(&file).unwrap();
    assert!(text.contains("verb: describe") && text.contains("timed out"));
    assert!(text.contains("refused: bad_item"));
    assert_eq!(mode_of(&file), 0o600);
    let names: Vec<String> = std::fs::read_dir(&logs)
        .unwrap()
        .map(|e| e.unwrap().file_name().to_string_lossy().into_owned())
        .collect();
    assert_eq!(names, ["vault.log"]);
    // A directory made too open is narrowed again.
    std::fs::set_permissions(&logs, std::fs::Permissions::from_mode(0o755)).unwrap();
    log.record(
        "vault",
        &run(Verb::Provide, RunOutcome::Signalled, &[], b""),
    );
    assert_eq!(mode_of(&logs), 0o700);
}

fn request() -> Request {
    Request {
        version: 2,
        id: "0123456789abcdef0123456789abcdef".into(),
        reason: Reason::Create,
        deadline: shed_provision::format_time(shed_source::time::now_unix() + 60),
        user: "ada".into(),
        shed: RequestShed {
            name: "widgets".into(),
            id: "q6c3g4ymb5m2dkxwe7kyz5hhzu".into(),
            backend: Backend::Firecracker,
            repo: Some(RequestRepo {
                url: "git@git.example.test:example/widgets.git".into(),
                name: Some("example/widgets".into()),
            }),
            local_dir: None,
            project_dir: Some("/home/shed/widgets".into()),
        },
    }
}

async fn runtime(dir: &Path) -> Arc<DeliveryRuntime> {
    let opts = DeliveryOptions {
        shed_config_path: PathBuf::new(),
        settings_path: dir.join("delivery.toml"),
        key_path: dir.join("state").join("delivery").join("fingerprint.key"),
        known_hosts: String::new(),
        mock_base_url: None,
        unreachable_hosts: Default::default(),
        reader: DiskReader::new(dir, None),
        rescan: RESCAN,
        service_recheck: shed_source::delivery::SERVICE_RECHECK,
        paused_path: dir.join("paused.json"),
    };
    let machine = MachineIdentity {
        id: "5f0c6e2a9b8d4c1e7a3f2b6d8e9c0a1b".into(),
        name: "ada laptop".into(),
    };
    tokio::task::spawn_blocking(move || {
        DeliveryRuntime::start(&tokio::runtime::Handle::current(), opts, Ok(machine), None)
    })
    .await
    .unwrap()
}

/// A plugin through the runtime: a delivery carries its items under its name, an item's
/// value is in the answer and nowhere else, and the detail, the stderr and a refused
/// item's content are in no answer, preview, status, settings view or Recent delivery:
/// only in the plugin's log.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_plugins_secrets_stay_on_this_machine() {
    use shed_source::delivery::Answerer as _;
    let dir = tempfile::tempdir().unwrap();
    let p = program(dir.path(), "vault", DESCRIBE, PROVIDE, None);
    write_settings(&dir.path().join("delivery.toml"), &settings_text(&p, true));
    let rt = runtime(dir.path()).await;
    let answering = crate::delivery::runtime::tests_answering(&rt);
    let answer = answering.answer("work", request()).await.unwrap();
    let wire = String::from_utf8(answer.to_json()).unwrap();
    let names: Vec<&str> = answer.items.iter().map(|i| i.name.as_str()).collect();
    assert_eq!(names, ["vault.token", "vault.npmrc"]);
    assert!(answer.items.iter().all(|i| i.provider == "vault"));
    assert!(wire.contains("SENTINEL-VALUE"));
    let given: Value =
        serde_json::from_str(&std::fs::read_to_string(dir.path().join("stdin.provide")).unwrap())
            .unwrap();
    assert_eq!(given["server"], "work");
    assert_eq!(given["config"], json!({"vault": "Dev"}));
    assert!(given.get("check").is_none());
    let preview = rt
        .preview(
            "work",
            PreviewOf::Target {
                backend: "firecracker".into(),
                repo: Some("example/widgets".into()),
            },
            None,
            None,
        )
        .await
        .unwrap();
    let given: Value =
        serde_json::from_str(&std::fs::read_to_string(dir.path().join("stdin.provide")).unwrap())
            .unwrap();
    assert_eq!(given["check"], true);
    // No stream to "work" was given 3: the Check is drawn in v2, and says so.
    assert_eq!(preview["version"], 2);
    let shown = [
        wire.replace("SENTINEL-VALUE", ""),
        preview.to_string(),
        rt.status().to_string(),
        rt.settings().to_string(),
        rt.describe().to_string(),
        serde_json::to_string(&rt.recent()).unwrap(),
    ];
    for (i, text) in shown.iter().enumerate() {
        assert!(!text.contains("SENTINEL"), "{i}: {text}");
    }
    let log = std::fs::read_to_string(rt.plugin_log_path("vault")).unwrap();
    assert!(log.contains("SENTINEL-DETAIL") && log.contains("SENTINEL-STDERR"));
    assert!(rt
        .plugin_log_path("vault")
        .starts_with(dir.path().join("state").join("delivery").join("plugins")));
    rt.drain();
}

/// A Check lists each plugin it will run with its registration revision and holds the
/// run to that list: a command edited by hand between the note and the run is refused.
/// The everything preview runs none and lists each as not run.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_check_names_its_plugins_and_refuses_a_changed_command() {
    let dir = tempfile::tempdir().unwrap();
    let p = program(dir.path(), "vault", DESCRIBE, PROVIDE, None);
    let path = dir.path().join("delivery.toml");
    write_settings(&path, &settings_text(&p, true));
    let rt = runtime(dir.path()).await;
    let target = || PreviewOf::Target {
        backend: "vz".into(),
        repo: None,
    };
    let first = rt.preview("work", target(), None, None).await.unwrap();
    let runs: Vec<String> = serde_json::from_value(first["runs"].clone()).unwrap();
    let revisions: Vec<String> = serde_json::from_value(first["run_revisions"].clone()).unwrap();
    assert_eq!(runs.len(), 1);
    assert!(runs[0].starts_with("plugin:vault:"), "{runs:?}");
    let names: Vec<&str> = first["preview"]["items"]
        .as_array()
        .unwrap()
        .iter()
        .map(|i| i["name"].as_str().unwrap())
        .collect();
    assert_eq!(names, ["vault.token", "vault.npmrc"]);
    rt.preview(
        "work",
        target(),
        Some(runs.clone()),
        Some(revisions.clone()),
    )
    .await
    .unwrap();
    let other = program(dir.path(), "vault-new", DESCRIBE, PROVIDE, None);
    write_settings(&path, &settings_text(&other, true));
    let _ = std::fs::remove_file(dir.path().join("stdin.provide"));
    let e = rt
        .preview("work", target(), Some(runs), Some(revisions))
        .await
        .unwrap_err();
    assert_eq!(e.0, "settings_changed");
    assert!(!dir.path().join("stdin.provide").exists(), "it ran");
    let all = rt
        .preview("work", PreviewOf::Everything, None, None)
        .await
        .unwrap();
    assert_eq!(all["runs"], json!([]));
    assert_eq!(
        all["not_run"],
        json!([{"provider": "vault", "why": crate::delivery::runtime::PICK_A_SERVER}])
    );
    assert!(!dir.path().join("stdin.provide").exists(), "it ran");
    rt.drain();
}

/// Plugins off (the file is group-writable): the built-in providers still answer, no
/// plugin runs, and the answer says why under the runtime's own provider.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn unsafe_settings_run_no_plugin_and_the_builtins_still_answer() {
    use shed_source::delivery::Answerer as _;
    let dir = tempfile::tempdir().unwrap();
    let p = program(dir.path(), "vault", DESCRIBE, PROVIDE, None);
    let npmrc = dir.path().join("npmrc");
    std::fs::write(&npmrc, "x").unwrap();
    std::fs::set_permissions(&npmrc, std::fs::Permissions::from_mode(0o600)).unwrap();
    let path = dir.path().join("delivery.toml");
    write_settings(
        &path,
        &format!(
            "[files]\nenabled = true\n[[files.file]]\nfrom = \"{}\"\nto = \".npmrc\"\n\n{}",
            npmrc.display(),
            settings_text(&p, true)
        ),
    );
    std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o620)).unwrap();
    let rt = runtime(dir.path()).await;
    let answer = crate::delivery::runtime::tests_answering(&rt)
        .answer("work", request())
        .await
        .unwrap();
    let names: Vec<&str> = answer.items.iter().map(|i| i.name.as_str()).collect();
    assert_eq!(names, ["files..npmrc"]);
    assert_eq!(answer.problems.len(), 1);
    assert_eq!(answer.problems[0].provider, "delivery");
    assert_eq!(
        answer.problems[0].message,
        crate::delivery::settings_file::PLUGINS_UNSAFE
    );
    assert!(!dir.path().join("stdin.provide").exists());
    assert_eq!(
        rt.settings()["plugins_unsafe"],
        crate::delivery::settings_file::PLUGINS_UNSAFE
    );
    rt.drain();
}

/// A settings write judges a plugin's change by the descriptor held for the
/// registration it reads, inside its lock, and a Reload waits for the write's commit:
/// a change under a registration whose `describe` was reloaded is `not_described`.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_write_and_a_reload_do_not_interleave() {
    let dir = tempfile::tempdir().unwrap();
    let gate = dir.path().join("gate");
    std::fs::write(&gate, "").unwrap();
    let p = program(dir.path(), "vault", DESCRIBE, PROVIDE, Some(&gate));
    let path = dir.path().join("delivery.toml");
    write_settings(&path, &settings_text(&p, false));
    let rt = runtime(dir.path()).await;
    rt.describe();
    let host = rt.plugin_host().clone();
    let loaded = load(&path);
    let reg = loaded.plugins().unwrap()["vault"].clone();
    let deadline = Instant::now() + Duration::from_secs(10);
    while host.descriptor("vault", &reg).is_none() {
        assert!(Instant::now() < deadline, "never described");
        std::thread::sleep(Duration::from_millis(20));
    }
    // A Reload waits for a write holding the commit lock (and its describe then waits
    // for the gate, so the registration stays undescribed).
    std::fs::remove_file(&gate).unwrap();
    let held = host.commit();
    let (h2, l2) = (host.clone(), load(&path));
    let reload = std::thread::spawn(move || h2.reload(&l2, "vault"));
    std::thread::sleep(Duration::from_millis(200));
    assert!(
        host.descriptor("vault", &reg).is_some(),
        "reloaded under a write"
    );
    drop(held);
    assert!(reload.join().unwrap());
    // The registration is pending again: only turning it off is taken.
    let view = rt.settings_view(false);
    let row = view["providers"]
        .as_array()
        .unwrap()
        .iter()
        .find(|r| r["name"] == "vault")
        .unwrap()
        .clone();
    assert!(host.descriptor("vault", &reg).is_none());
    let mut on = row["config"].clone();
    on["enabled"] = json!(true);
    let e = rt
        .set_with_revision("vault", &on, None, row["revision"].as_str())
        .unwrap_err();
    assert_eq!(e.0, "not_described");
    std::fs::write(&gate, "").unwrap();
    rt.drain();
}
