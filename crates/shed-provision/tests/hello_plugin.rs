//! The example plugin `examples/credential-plugins/hello/shed-plugin-hello` speaks
//! protocol version 1 exactly (plan 042 §4.6, §6.5): both verbs are run with the system
//! `python3` and their answers read by this crate's strict parsers. Without `python3`
//! these tests FAIL, never skip: the example is part of what the gate checks.

use std::collections::BTreeMap;
use std::io::Write;
use std::path::PathBuf;
use std::process::{Command, Stdio};

use shed_provision::plugin::{
    describe_request, parse_describe, parse_provide, provide_request, ConfigValue, PluginFieldKind,
    VERSIONS,
};
use shed_provision::{parse_request, Base, ItemBody};

fn hello() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("../../examples/credential-plugins/hello/shed-plugin-hello")
}

/// Runs the example with `verb`, `stdin` written to it: its exit status, stdout and
/// stderr.
fn run(verb: &str, stdin: &[u8]) -> (Option<i32>, Vec<u8>, String) {
    let mut child = Command::new("python3")
        .arg(hello())
        .arg(verb)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .expect("python3 is required to test the example plugin (it must be on PATH)");
    child.stdin.take().unwrap().write_all(stdin).unwrap();
    let out = child.wait_with_output().unwrap();
    (
        out.status.code(),
        out.stdout,
        String::from_utf8_lossy(&out.stderr).into_owned(),
    )
}

fn request() -> shed_provision::Request {
    parse_request(
        br#"{"version":3,"id":"0123456789abcdef0123456789abcdef","reason":"create","deadline":"2999-01-01T00:00:00Z","user":"ada","shed":{"name":"widgets","id":"q6c3","backend":"vz","repo":{"url":"git@git.example.test:example/widgets.git","name":"example/widgets"},"project_dir":"/home/shed/widgets"}}"#,
    )
    .expect("a valid request")
}

#[test]
fn hello_is_executable() {
    use std::os::unix::fs::PermissionsExt;
    let mode = std::fs::metadata(hello()).unwrap().permissions().mode();
    assert_ne!(mode & 0o100, 0, "the example is executable by its owner");
    let text = std::fs::read_to_string(hello()).unwrap();
    assert!(text.starts_with("#!/usr/bin/env python3\n"));
}

#[test]
fn hello_describes_one_field_of_each_kind() {
    let (status, out, err) = run("describe", &describe_request(&VERSIONS));
    assert_eq!(status, Some(0), "stderr: {err}");
    let d = parse_describe("hello", &out, &VERSIONS).expect("a version 1 descriptor");
    assert_eq!(
        (d.name.as_str(), d.version, d.title.as_str()),
        ("hello", 1, "Hello")
    );
    let kinds: Vec<(&str, PluginFieldKind)> =
        d.fields.iter().map(|f| (f.key.as_str(), f.kind)).collect();
    assert_eq!(
        kinds,
        [
            ("greeting", PluginFieldKind::Text),
            ("loud", PluginFieldKind::Switch),
            ("punctuation", PluginFieldKind::Choice),
        ]
    );
    assert_eq!(
        d.field("greeting").unwrap().default,
        Some(ConfigValue::Text("hello".into()))
    );
    assert_eq!(d.field("punctuation").unwrap().choices, ["!", ".", "?"]);
    // A version it does not speak is not answered.
    let (status, _, _) = run("describe", br#"{"versions":[2]}"#);
    assert_eq!(status, Some(1));
}

#[test]
fn hello_provides_a_variable_and_a_file_built_from_its_settings() {
    let mut config = BTreeMap::new();
    config.insert("greeting".to_string(), ConfigValue::Text("howdy".into()));
    config.insert("loud".to_string(), ConfigValue::Switch(true));
    let body = provide_request(
        1,
        &config,
        "work",
        false,
        &request(),
        "2999-01-01T00:00:00Z",
    );
    let (status, out, err) = run("provide", &body);
    assert_eq!(status, Some(0), "stderr: {err}");
    let a = parse_provide(&out, 1).expect("a version 1 answer");
    assert!(a.problems.is_empty());
    assert_eq!(a.items.len(), 2);
    let env = a.items.iter().find(|i| i.name == "greeting").unwrap();
    match &env.body {
        ItemBody::Env(e) => {
            assert_eq!(
                (e.variable.as_str(), e.value.as_str()),
                ("HELLO_GREETING", "HOWDY, WORK!")
            )
        }
        other => panic!("not an env item: {other:?}"),
    }
    let file = a.items.iter().find(|i| i.name == "file").unwrap();
    match &file.body {
        ItemBody::File(f) => {
            assert_eq!(f.base, Base::Home);
            assert_eq!(f.path, ".config/hello/greeting.txt");
            assert_eq!(f.content, b"HOWDY, WORK!\n");
        }
        other => panic!("not a file item: {other:?}"),
    }
    // Delivered under the plugin's name.
    let c = a.into_contribution("hello");
    let names: Vec<&str> = c.items.iter().map(|d| d.name.as_str()).collect();
    assert_eq!(names, ["hello.greeting", "hello.file"]);
}

#[test]
fn hello_takes_its_defaults_and_reports_a_problem_when_it_can_answer() {
    // An empty stored table: the plugin applies its own defaults.
    let body = provide_request(
        1,
        &BTreeMap::new(),
        "work",
        true,
        &request(),
        "2999-01-01T00:00:00Z",
    );
    let (status, out, err) = run("provide", &body);
    assert_eq!(status, Some(0), "stderr: {err}");
    let a = parse_provide(&out, 1).unwrap();
    let env = a.items.iter().find(|i| i.name == "greeting").unwrap();
    assert!(matches!(&env.body, ItemBody::Env(e) if e.value == "hello, work!"));
    // An empty greeting: exit 0 with a problem, its detail for the log alone.
    let mut config = BTreeMap::new();
    config.insert("greeting".to_string(), ConfigValue::Text(" ".into()));
    let body = provide_request(
        1,
        &config,
        "work",
        false,
        &request(),
        "2999-01-01T00:00:00Z",
    );
    let (status, out, _) = run("provide", &body);
    assert_eq!(status, Some(0));
    let a = parse_provide(&out, 1).unwrap();
    assert!(a.items.is_empty());
    assert_eq!(a.problems.len(), 1);
    assert_eq!(a.problems[0].code.as_str(), "missing_input");
    // Not a document: a failure, with words on stderr only.
    let (status, out, err) = run("provide", b"not json");
    assert_eq!(status, Some(1));
    assert!(out.is_empty() && err.contains("shed-plugin-hello"));
}

/// A greeting that cannot be an env value (a space at an end) is a problem, and
/// neither item is delivered: the plugin never answers what the builder would drop.
#[test]
fn hello_reports_a_greeting_it_cannot_deliver() {
    for greeting in [" hello", "hello\u{a0}", "hi\u{2028}there"] {
        let mut config = BTreeMap::new();
        config.insert("greeting".to_string(), ConfigValue::Text(greeting.into()));
        let body = provide_request(
            1,
            &config,
            "work",
            false,
            &request(),
            "2999-01-01T00:00:00Z",
        );
        let (status, out, err) = run("provide", &body);
        assert_eq!(status, Some(0), "{greeting:?}: {err}");
        let a = parse_provide(&out, 1).unwrap();
        assert!(a.items.is_empty(), "{greeting:?}");
        assert_eq!(a.problems.len(), 1);
        assert_eq!(a.problems[0].code.as_str(), "missing_input");
    }
    // A stored value of the wrong type, or outside the choices: a problem too.
    let mut config = BTreeMap::new();
    config.insert("loud".to_string(), ConfigValue::Text("yes".into()));
    let body = provide_request(
        1,
        &config,
        "work",
        false,
        &request(),
        "2999-01-01T00:00:00Z",
    );
    let a = parse_provide(&run("provide", &body).1, 1).unwrap();
    assert!(a.items.is_empty() && a.problems.len() == 1);
    let mut config = BTreeMap::new();
    config.insert("punctuation".to_string(), ConfigValue::Text(";".into()));
    let body = provide_request(
        1,
        &config,
        "work",
        false,
        &request(),
        "2999-01-01T00:00:00Z",
    );
    let a = parse_provide(&run("provide", &body).1, 1).unwrap();
    assert!(a.items.is_empty() && a.problems.len() == 1);
}

/// The plugin reads its requests as strictly as the app reads its answers: anything
/// outside protocol version 1 is refused (exit 1, words on stderr, nothing on stdout).
#[test]
fn hello_refuses_documents_outside_version_1() {
    let good = String::from_utf8(provide_request(
        1,
        &BTreeMap::new(),
        "work",
        false,
        &request(),
        "2999-01-01T00:00:00Z",
    ))
    .unwrap();
    let (status, _, err) = run("provide", good.as_bytes());
    assert_eq!(status, Some(0), "the control: {err}");
    // A stored key the form no longer shows is kept by the app and ignored here.
    let kept = good.replacen("\"config\":{}", "\"config\":{\"old_key\":\"x\"}", 1);
    let (status, out, err) = run("provide", kept.as_bytes());
    assert_eq!(status, Some(0), "an old key: {err}");
    assert_eq!(parse_provide(&out, 1).unwrap().items.len(), 2);
    let provide_cases: Vec<(&str, Vec<u8>)> = vec![
        (
            "a repeated member",
            good.replacen("{\"version\":1,", "{\"version\":1,\"version\":1,", 1)
                .into_bytes(),
        ),
        (
            "a null",
            good.replacen("\"reason\":\"create\"", "\"reason\":null", 1)
                .into_bytes(),
        ),
        (
            "an unknown member",
            good.replacen("{\"version\":1,", "{\"version\":1,\"extra\":1,", 1)
                .into_bytes(),
        ),
        (
            "an unknown shed member",
            good.replacen(
                "\"name\":\"widgets\"",
                "\"name\":\"widgets\",\"extra\":\"x\"",
                1,
            )
            .into_bytes(),
        ),
        (
            "a version 1.0",
            good.replacen("{\"version\":1,", "{\"version\":1.0,", 1)
                .into_bytes(),
        ),
        (
            "a version true",
            good.replacen("{\"version\":1,", "{\"version\":true,", 1)
                .into_bytes(),
        ),
        (
            "a version 2",
            good.replacen("{\"version\":1,", "{\"version\":2,", 1)
                .into_bytes(),
        ),
        (
            "no server",
            good.replacen("\"server\":\"work\",", "", 1).into_bytes(),
        ),
        (
            "no shed",
            good.split(",\"shed\":")
                .next()
                .unwrap()
                .to_string()
                .into_bytes()
                .into_iter()
                .chain(*b"}")
                .collect(),
        ),
        (
            "check false",
            good.replacen(
                "\"server\":\"work\"",
                "\"server\":\"work\",\"check\":false",
                1,
            )
            .into_bytes(),
        ),
        (
            "a config number",
            good.replacen("\"config\":{}", "\"config\":{\"loud\":1}", 1)
                .into_bytes(),
        ),
        (
            "NaN",
            good.replacen("{\"version\":1,", "{\"version\":NaN,", 1)
                .into_bytes(),
        ),
        (
            "not UTF-8",
            [&good.as_bytes()[..good.len() - 2], b"\xff\"}"].concat(),
        ),
        ("an array", b"[1]".to_vec()),
        (
            "a reason it does not name",
            good.replacen("\"reason\":\"create\"", "\"reason\":\"surprise\"", 1)
                .into_bytes(),
        ),
        (
            "a deadline not a time",
            good.replacen(
                "\"deadline\":\"2999-01-01T00:00:00Z\"",
                "\"deadline\":\"tomorrow\"",
                1,
            )
            .into_bytes(),
        ),
        (
            "a leap second",
            good.replacen("2999-01-01T00:00:00Z", "2999-01-01T00:00:60Z", 1)
                .into_bytes(),
        ),
        (
            "a backend it does not name",
            good.replacen("\"backend\":\"vz\"", "\"backend\":\"docker\"", 1)
                .into_bytes(),
        ),
        (
            "a lone surrogate in user",
            good.replacen("\"user\":\"ada\"", "\"user\":\"\\ud800\"", 1)
                .into_bytes(),
        ),
        (
            "a lone surrogate in the greeting",
            good.replacen("\"config\":{}", "\"config\":{\"greeting\":\"\\udc00\"}", 1)
                .into_bytes(),
        ),
        (
            "a config key it does not allow",
            good.replacen("\"config\":{}", "\"config\":{\"Bad-Key\":true}", 1)
                .into_bytes(),
        ),
        (
            "a config value over 1,024 bytes",
            good.replacen(
                "\"config\":{}",
                &format!("\"config\":{{\"greeting\":\"{}\"}}", "a".repeat(1025)),
                1,
            )
            .into_bytes(),
        ),
        (
            "a control character in config",
            good.replacen("\"config\":{}", "\"config\":{\"greeting\":\"a\\u0007\"}", 1)
                .into_bytes(),
        ),
        (
            "nesting past 16",
            good.replacen(
                "\"config\":{}",
                &format!("\"config\":{{\"x\":{}1{}}}", "[".repeat(20), "]".repeat(20)),
                1,
            )
            .into_bytes(),
        ),
        (
            "nesting past the decoder",
            good.replacen(
                "\"config\":{}",
                &format!(
                    "\"config\":{{\"x\":{}1{}}}",
                    "[".repeat(100_000),
                    "]".repeat(100_000)
                ),
                1,
            )
            .into_bytes(),
        ),
    ];
    for (what, body) in &provide_cases {
        assert_ne!(
            body.as_slice(),
            good.as_bytes(),
            "{what}: the case changed nothing"
        );
        let (status, out, err) = run("provide", body);
        assert_eq!(status, Some(1), "{what}");
        assert!(out.is_empty(), "{what}");
        assert!(err.starts_with("shed-plugin-hello: "), "{what}: {err}");
        assert!(!err.contains("Traceback"), "{what}: {err}");
    }
    for (what, body) in [
        ("versions of 1.0", &br#"{"versions":[1.0]}"#[..]),
        ("versions true", br#"{"versions":[true]}"#),
        ("an unknown member", br#"{"versions":[1],"x":1}"#),
        ("a repeated member", br#"{"versions":[1],"versions":[1]}"#),
        ("no versions", br#"{}"#),
        ("a null", br#"{"versions":null}"#),
    ] {
        let (status, out, _) = run("describe", body);
        assert_eq!(status, Some(1), "{what}");
        assert!(out.is_empty(), "{what}");
    }
}
