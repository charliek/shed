//! The example plugin `examples/credential-plugins/onepassword/shed-plugin-1password`
//! (plan 042 §4.6, §6.6): its own tests (`tests/test_plugin.py`, against a fake `op`)
//! are run here, so CI runs them, and its answers are read by this crate's strict
//! parsers and handed to the answer builder as the app would. Without `python3` these
//! tests FAIL, never skip: the example is part of what the gate checks.

use std::collections::BTreeMap;
use std::io::Write;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::time::{SystemTime, UNIX_EPOCH};

use shed_provision::plugin::{
    describe_request, parse_describe, parse_provide, provide_request, ConfigValue, PluginFieldKind,
    VERSIONS,
};
use shed_provision::{
    build_answer, parse_request, Base, FingerprintKey, ItemBody, NoReader, Prepared, ProblemCode,
};

const TOKEN: &str = "ops_FAKE-SENTINEL-TOKEN-0123456789";

fn example() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../../examples/credential-plugins/onepassword")
}

fn plugin() -> PathBuf {
    example().join("shed-plugin-1password")
}

/// Runs the plugin with `verb` as the app does (the file itself, by its `#!` line),
/// `stdin` written to it, `OP_BIN` naming the fake `op` and the token in the
/// environment: its exit status, stdout and stderr.
fn run(verb: &str, stdin: &[u8]) -> (Option<i32>, Vec<u8>, String) {
    let tests = example().join("tests");
    let mut child = Command::new(plugin())
        .arg(verb)
        .env("OP_BIN", tests.join("fake-op"))
        .env("FAKE_OP_DIR", tests.join("fixtures"))
        .env("FAKE_OP_TOKEN", TOKEN)
        .env("OP_SERVICE_ACCOUNT_TOKEN", TOKEN)
        .env_remove("OP_SERVICE_ACCOUNT_TOKEN_FILE")
        .env_remove("FAKE_OP_LOG")
        .env_remove("FAKE_OP_SLEEP")
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .expect("python3 is required to test the example plugin (it must be on PATH)");
    child.stdin.take().unwrap().write_all(stdin).unwrap();
    let out = child.wait_with_output().unwrap();
    let err = String::from_utf8_lossy(&out.stderr).into_owned();
    assert!(!err.contains(TOKEN), "the token is never on stderr");
    (out.status.code(), out.stdout, err)
}

fn request() -> shed_provision::Request {
    parse_request(
        br#"{"version":3,"id":"0123456789abcdef0123456789abcdef","reason":"create","deadline":"2999-01-01T00:00:00Z","user":"ada","shed":{"name":"widgets","id":"q6c3","backend":"firecracker","repo":{"url":"git@git.example.test:example/widgets.git","name":"example/widgets"},"project_dir":"/home/shed/widgets"}}"#,
    )
    .expect("a valid request")
}

fn config(pairs: &[(&str, ConfigValue)]) -> BTreeMap<String, ConfigValue> {
    pairs
        .iter()
        .map(|(k, v)| (k.to_string(), v.clone()))
        .collect()
}

fn now() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_secs() as i64
}

fn mode(p: &Path) -> u32 {
    use std::os::unix::fs::PermissionsExt;
    std::fs::metadata(p).unwrap().permissions().mode()
}

/// The example's own tests, against the fake `op`: env and file fields, `per_repo`,
/// signed out, `op` missing, a refused target, the deadline and strict reading. The
/// runner exits non-zero on any failure, and on any skipped test.
#[test]
fn onepassword_own_tests_pass() {
    let out = Command::new("python3")
        .arg(example().join("tests/test_plugin.py"))
        .output()
        .expect("python3 is required to test the example plugin (it must be on PATH)");
    assert!(
        out.status.success(),
        "the example's tests failed:\n{}{}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    );
}

#[test]
fn onepassword_and_its_fake_op_are_executable() {
    for p in [plugin(), example().join("tests/fake-op")] {
        assert_ne!(
            mode(&p) & 0o100,
            0,
            "{} is executable by its owner",
            p.display()
        );
        let text = std::fs::read_to_string(&p).unwrap();
        assert!(text.starts_with("#!/usr/bin/env python3\n"));
    }
}

#[test]
fn onepassword_describes_its_three_fields() {
    let (status, out, err) = run("describe", &describe_request(&VERSIONS));
    assert_eq!(status, Some(0), "stderr: {err}");
    let d = parse_describe("onepassword", &out, &VERSIONS).expect("a version 1 descriptor");
    assert_eq!((d.version, d.title.as_str()), (1, "1Password"));
    let kinds: Vec<(&str, PluginFieldKind, bool)> = d
        .fields
        .iter()
        .map(|f| (f.key.as_str(), f.kind, f.required))
        .collect();
    assert_eq!(
        kinds,
        [
            ("vault", PluginFieldKind::Text, true),
            ("tag", PluginFieldKind::Text, false),
            ("per_repo", PluginFieldKind::Switch, false),
        ]
    );
    assert_eq!(
        d.field("tag").unwrap().default,
        Some(ConfigValue::Text("shed".into()))
    );
    assert_eq!(
        d.field("per_repo").unwrap().default,
        Some(ConfigValue::Switch(false))
    );
}

/// An item with a refused target: the plugin emits it, its answer parses, and the
/// builder leaves that one item out with a problem and delivers the others.
#[test]
fn onepassword_a_refused_target_is_left_out_and_the_others_delivered() {
    let req = request();
    let body = provide_request(
        1,
        &config(&[("vault", ConfigValue::Text("Refused".into()))]),
        "work",
        false,
        &req,
        "2999-01-01T00:00:00Z",
    );
    let (status, out, err) = run("provide", &body);
    assert_eq!(status, Some(0), "stderr: {err}");
    let a = parse_provide(&out, 1).expect("a version 1 answer");
    assert!(a.problems.is_empty());
    let targets: Vec<String> = a
        .items
        .iter()
        .map(|i| match &i.body {
            ItemBody::File(f) => f.path.clone(),
            ItemBody::Env(e) => e.variable.clone(),
        })
        .collect();
    assert_eq!(
        targets,
        ["API_TOKEN", ".ssh/authorized_keys", ".config/tool/token"]
    );
    let prepared = Prepared {
        name: "onepassword".into(),
        only: None,
        contribution: a.into_contribution("onepassword"),
    };
    let built = build_answer(
        &req,
        "work",
        now(),
        None,
        &[&prepared],
        &NoReader,
        &FingerprintKey::from_bytes([7; 32]),
    )
    .expect("the builder's answer meets the contract");
    let delivered: Vec<(&str, &str, &str)> = built
        .answer
        .items
        .iter()
        .map(|i| (i.name.as_str(), i.provider.as_str(), i.target()))
        .collect();
    assert_eq!(delivered.len(), 2, "{delivered:?}");
    assert!(delivered
        .iter()
        .all(|(n, p, _)| n.starts_with("onepassword.") && *p == "onepassword"));
    assert_eq!(
        delivered.iter().map(|d| d.2).collect::<Vec<_>>(),
        ["API_TOKEN", ".config/tool/token"]
    );
    assert_eq!(built.answer.problems.len(), 1);
    let p = &built.answer.problems[0];
    assert_eq!(
        (p.provider.as_str(), p.code),
        ("onepassword", ProblemCode::MissingInput)
    );
    assert!(p.message.contains("refused_target"), "{}", p.message);
    // The preview carries no value.
    let shown = format!("{:?}", built.preview);
    assert!(!shown.contains("SENTINEL"), "{shown}");
}

/// With `per_repo`, the repository's items are delivered too, a `project:` file in
/// the project directory, and the builder keeps every one.
#[test]
fn onepassword_per_repo_items_reach_the_project_directory() {
    let req = request();
    let body = provide_request(
        1,
        &config(&[
            ("vault", ConfigValue::Text("Dev".into())),
            ("per_repo", ConfigValue::Switch(true)),
        ]),
        "work",
        false,
        &req,
        "2999-01-01T00:00:00Z",
    );
    let (status, out, err) = run("provide", &body);
    assert_eq!(status, Some(0), "stderr: {err}");
    let a = parse_provide(&out, 1).expect("a version 1 answer");
    assert!(a.problems.is_empty());
    let project: Vec<&str> = a
        .items
        .iter()
        .filter_map(|i| match &i.body {
            ItemBody::File(f) if f.base == Base::Project => Some(f.path.as_str()),
            _ => None,
        })
        .collect();
    assert_eq!(project, [".env.local"]);
    let prepared = Prepared {
        name: "onepassword".into(),
        only: None,
        contribution: a.into_contribution("onepassword"),
    };
    let built = build_answer(
        &req,
        "work",
        now(),
        None,
        &[&prepared],
        &NoReader,
        &FingerprintKey::from_bytes([7; 32]),
    )
    .expect("the builder's answer meets the contract");
    assert!(
        built.answer.problems.is_empty(),
        "{:?}",
        built.answer.problems
    );
    let mut targets: Vec<&str> = built.answer.items.iter().map(|i| i.target()).collect();
    targets.sort_unstable();
    assert_eq!(
        targets,
        [
            ".config/widgets/config.toml",
            ".env.local",
            ".npmrc",
            "NPM_TOKEN",
            "WIDGETS_KEY"
        ]
    );
}
