//! The protocol's fixtures (`fixtures/plugin-v1/`): every accept fixture is
//! read, and every refuse fixture is refused with the class its name starts
//! with (`<class>--<what>.json`).

use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::path::{Path, PathBuf};

use super::*;
use crate::bundle::check_draft;
use crate::request::{Backend, Reason, RequestRepo, RequestShed};

fn dir(rel: &str) -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("fixtures/plugin-v1")
        .join(rel)
}

fn files(rel: &str) -> Vec<(String, Vec<u8>)> {
    let mut out: Vec<(String, Vec<u8>)> = fs::read_dir(dir(rel))
        .unwrap_or_else(|e| panic!("{rel}: {e}"))
        .map(|e| e.unwrap().path())
        .filter(|p| p.extension().is_some_and(|x| x == "json"))
        .map(|p| {
            (
                p.file_name().unwrap().to_string_lossy().into_owned(),
                fs::read(&p).unwrap(),
            )
        })
        .collect();
    out.sort();
    assert!(!out.is_empty(), "{rel} has no fixture");
    out
}

/// The class a refuse fixture is named for.
fn class_of(name: &str) -> RefuseClass {
    let (class, _) = name
        .split_once("--")
        .unwrap_or_else(|| panic!("{name}: not <class>--<what>.json"));
    RefuseClass::from_name(class).unwrap_or_else(|| panic!("{name}: no class {class}"))
}

#[test]
fn every_fixture_is_read_as_its_name_says() {
    let mut seen = BTreeSet::new();
    for (name, body) in files("describe/accept") {
        parse_describe("vault", &body, &VERSIONS).unwrap_or_else(|c| panic!("{name}: {c}"));
    }
    for (name, body) in files("describe/refuse") {
        let want = class_of(&name);
        seen.insert(want.as_str());
        assert_eq!(
            parse_describe("vault", &body, &VERSIONS),
            Err(want),
            "{name}"
        );
    }
    for (name, body) in files("provide/accept") {
        parse_provide(&body, 1).unwrap_or_else(|c| panic!("{name}: {c}"));
    }
    for (name, body) in files("provide/refuse") {
        let want = class_of(&name);
        seen.insert(want.as_str());
        assert_eq!(parse_provide(&body, 1), Err(want), "{name}");
    }
    // Every class but the byte bound has a fixture; that one is below, a
    // fixture over 6 MiB being no use in a repository.
    let all: BTreeSet<&str> = RefuseClass::ALL
        .iter()
        .map(|c| c.as_str())
        .filter(|c| *c != "too_large")
        .collect();
    assert_eq!(seen, all);
}

#[test]
fn a_document_over_its_bound_is_too_large() {
    let pad = " ".repeat(DESCRIBE_MAX_BYTES);
    let body = format!(
        "{{\"version\":1,\"title\":\"T\",\"summary\":\"S\",\"lands\":\"L\",\"fields\":[]}}{pad}"
    );
    assert_eq!(
        parse_describe("x", body.as_bytes(), &VERSIONS),
        Err(RefuseClass::TooLarge)
    );
    let pad = " ".repeat(PROVIDE_MAX_BYTES);
    let body = format!("{{\"version\":1}}{pad}");
    assert_eq!(
        parse_provide(body.as_bytes(), 1),
        Err(RefuseClass::TooLarge)
    );
    // At the bound, white space after the object is fine.
    let body = format!(
        "{{\"version\":1}}{}",
        " ".repeat(PROVIDE_MAX_BYTES - "{\"version\":1}".len())
    );
    assert!(parse_provide(body.as_bytes(), 1).is_ok());
}

#[test]
fn the_documented_descriptor_is_read_field_by_field() {
    let body = fs::read(dir("describe/accept/each-field-kind.json")).unwrap();
    let d = parse_describe("vault", &body, &VERSIONS).unwrap();
    assert_eq!((d.name.as_str(), d.version), ("vault", 1));
    assert_eq!(d.title, "Vault");
    let kinds: Vec<_> = d.fields.iter().map(|f| f.kind).collect();
    assert_eq!(
        kinds,
        [
            PluginFieldKind::Text,
            PluginFieldKind::Text,
            PluginFieldKind::Choice,
            PluginFieldKind::Switch
        ]
    );
    assert!(d.fields[0].required && d.fields[0].default.is_none());
    assert_eq!(d.fields[1].default, Some(ConfigValue::Text("shed".into())));
    assert_eq!(d.fields[2].choices, ["all", "env only"]);
    assert_eq!(d.fields[3].default, Some(ConfigValue::Switch(false)));
    assert_eq!(d.field("scope").unwrap().title, "Deliver");
    // A version 1 plugin answers 1 to any offer holding it; 1 not offered
    // is refused.
    assert!(parse_describe("vault", &body, &[1, 2]).is_ok());
    assert_eq!(
        parse_describe("vault", &body, &[2]),
        Err(RefuseClass::UnsupportedVersion)
    );
    assert_eq!(describe_request(&VERSIONS), b"{\"versions\":[1]}");
}

#[test]
fn an_answer_is_read_item_by_item() {
    let a = parse_provide(
        &fs::read(dir("provide/accept/both-bases-both-stages.json")).unwrap(),
        1,
    )
    .unwrap();
    let shape: Vec<(String, Base, Stage, Mode)> = a
        .items
        .iter()
        .map(|i| match &i.body {
            ItemBody::File(f) => (i.name.clone(), f.base, f.stage, f.mode),
            ItemBody::Env(_) => panic!("a file"),
        })
        .collect();
    assert_eq!(
        shape,
        [
            ("home-1".into(), Base::Home, Stage::One, Mode::M0600),
            ("home-2".into(), Base::Home, Stage::Two, Mode::M0600),
            ("project-2".into(), Base::Project, Stage::Two, Mode::M0600),
            ("public".into(), Base::Home, Stage::One, Mode::M0644),
            ("readonly".into(), Base::Home, Stage::One, Mode::M0400),
        ]
    );
    let a = parse_provide(
        &fs::read(dir("provide/accept/text-empty-and-controls.json")).unwrap(),
        1,
    )
    .unwrap();
    let content = |i: usize| match &a.items[i].body {
        ItemBody::File(f) => f.content.clone(),
        ItemBody::Env(_) => panic!("a file"),
    };
    assert_eq!(content(0), b"");
    assert_eq!(content(1), "a\u{1}b\tc\r\n\u{7f}".as_bytes());
    let a = parse_provide(
        &fs::read(dir("provide/accept/file-text-and-content.json")).unwrap(),
        1,
    )
    .unwrap();
    match &a.items[1].body {
        ItemBody::File(f) => {
            assert_eq!(f.content, b"-----BEGIN CERTIFICATE-----\n");
            assert_eq!((f.base, f.stage), (Base::Project, Stage::Two));
        }
        ItemBody::Env(_) => panic!("a file"),
    }
    let a = parse_provide(
        &fs::read(dir("provide/accept/env-with-expiry.json")).unwrap(),
        1,
    )
    .unwrap();
    assert_eq!(
        a.items[0].expires_at.as_deref(),
        Some("2026-12-01T00:00:00Z")
    );
    // A provide in another version is held to that version.
    assert_eq!(
        parse_provide(b"{\"version\":1}", 2),
        Err(RefuseClass::UnsupportedVersion)
    );
}

#[test]
fn a_contribution_names_items_under_the_plugin_and_carries_no_detail() {
    let body = br#"{"version":1,
        "items":[{"name":"token","kind":"env","variable":"TOKEN","value":"SENTINEL-VALUE"},
                 {"name":"bad","kind":"file","base":"home","path":".ssh/authorized_keys","text":"SENTINEL-REFUSED"}],
        "problems":[{"code":"signed_out","detail":"SENTINEL-DETAIL"},{"code":"expired"}]}"#;
    let a = parse_provide(body, 1).unwrap();
    assert_eq!(a.details(), ["SENTINEL-DETAIL"]);
    let shown = format!("{a:?}");
    assert!(!shown.contains("SENTINEL"), "{shown}");
    let c = a.into_contribution("vault");
    let names: Vec<&str> = c.items.iter().map(|d| d.name.as_str()).collect();
    assert_eq!(names, ["vault.token", "vault.bad"]);
    // The refused target is the builder's to judge: a rule, not a refusal.
    assert!(check_draft(&c.items[0], None).is_none());
    assert!(check_draft(&c.items[1], None).is_some());
    let words: Vec<(ProblemCode, &str)> = c
        .problems
        .iter()
        .map(|p| (p.code, p.message.as_str()))
        .collect();
    assert_eq!(
        words,
        [
            (
                ProblemCode::SignedOut,
                "The plugin vault reported: it is signed out."
            ),
            (
                ProblemCode::Expired,
                "The plugin vault reported: what it holds has expired."
            ),
        ]
    );
    for code in ProblemCode::ALL {
        assert!(crate::valid_message(
            &reported("a".repeat(31).as_str(), code).message
        ));
    }
    for class in RefuseClass::ALL {
        let p = refused("vault", class);
        assert_eq!(p.code, ProblemCode::CommandFailed);
        assert!(p.message.contains(class.as_str()));
    }
}

fn request() -> Request {
    Request {
        version: 2,
        id: "0123456789abcdef0123456789abcdef".into(),
        reason: Reason::Create,
        deadline: "2026-11-28T10:00:30Z".into(),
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

#[test]
fn the_provide_document_holds_each_member() {
    let mut config = BTreeMap::new();
    config.insert("vault".to_string(), ConfigValue::Text("Dev \"x\"".into()));
    config.insert("per_repo".to_string(), ConfigValue::Switch(false));
    let doc = provide_request(
        1,
        &config,
        "work",
        false,
        &request(),
        "2026-11-28T10:00:28Z",
    );
    assert_eq!(
        String::from_utf8(doc).unwrap(),
        concat!(
            r#"{"version":1,"config":{"per_repo":false,"vault":"Dev \"x\""},"server":"work","#,
            r#""reason":"create","deadline":"2026-11-28T10:00:28Z","user":"ada","#,
            r#""shed":{"name":"widgets","id":"q6c3g4ymb5m2dkxwe7kyz5hhzu","backend":"firecracker","#,
            r#""repo":{"url":"git@git.example.test:example/widgets.git","name":"example/widgets"},"#,
            r#""project_dir":"/home/shed/widgets"}}"#
        )
    );
    // A Check: `check`, no user when empty, no repo when none.
    let mut r = request();
    r.user = String::new();
    r.shed.repo = None;
    r.shed.project_dir = None;
    r.shed.local_dir = Some("widgets".into());
    r.reason = Reason::Provision;
    let doc = provide_request(1, &BTreeMap::new(), "work", true, &r, "D");
    assert_eq!(
        String::from_utf8(doc).unwrap(),
        concat!(
            r#"{"version":1,"config":{},"server":"work","check":true,"reason":"provision","#,
            r#""deadline":"D","shed":{"name":"widgets","id":"q6c3g4ymb5m2dkxwe7kyz5hhzu","#,
            r#""backend":"firecracker","local_dir":"widgets"}}"#
        )
    );
}

#[test]
fn names_keys_and_revisions() {
    for ok in ["vault", "a", "my-plugin_2", &"a".repeat(31)] {
        assert!(valid_plugin_name(ok), "{ok}");
    }
    for bad in [
        "",
        "Op",
        "-x",
        "a.b",
        &"a".repeat(32),
        "files",
        "git-config",
        "delivery",
        "plugins",
    ] {
        assert!(!valid_plugin_name(bad), "{bad}");
    }
    assert!(valid_field_key("per_repo") && !valid_field_key("Per") && !valid_field_key("_x"));
    assert_eq!(revision(&[b"a", b"b"]), revision(&[b"a", b"b"]));
    assert_ne!(revision(&[b"ab", b""]), revision(&[b"a", b"b"]));
    assert_eq!(revision(&[b"x"]).len(), 24);
}
