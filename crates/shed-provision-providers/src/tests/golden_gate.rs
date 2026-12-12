//! The gate golden (plan 048, H2): the desktop's v3 answers with gate
//! settings, byte for byte, their redacted previews and the commands they
//! ran, held against `fixtures/golden-gate-v3.json`, which was written by the
//! providers before the binding moved to [`crate::gate`]. The cases: `github`
//! with `at_gate` on, each preset, a custom rule, a variable no env file sets,
//! and craze's file held back.
//!
//! `SHED_GOLDEN_WRITE=1` writes the fixture instead of comparing; it was run
//! once, before the move.

use std::collections::BTreeMap;

use serde_json::{json, Value};
use shed_provision::testing::FakeReader;
use shed_provision::Request;

use super::{key, v3, widgets, ANTHROPIC, HOME, NOW, OPENAI, TOKEN};
use crate::Settings;

const FIXTURE: &str = concat!(env!("CARGO_MANIFEST_DIR"), "/fixtures/golden-gate-v3.json");

const CODEX: &str = "sk-SENTINELcodex-0004";
const EXAMPLE: &str = "ex-SENTINELexample-0005";

/// `gh` signed in, craze's file holding a key, and one env file setting
/// each preset's variable, a variable of no preset and one marked for none.
fn reader() -> FakeReader {
    FakeReader::new(HOME)
        .command(
            &["gh", "auth", "token", "--hostname", "github.com"],
            0,
            &format!("{TOKEN}\n"),
        )
        .command(
            &[
                "gh",
                "api",
                "user",
                "--hostname",
                "github.com",
                "--jq",
                ".login",
            ],
            0,
            "ada-example\n",
        )
        .file(
            "~/.craze/native/providers.toml",
            format!("[anthropic]\napi_key = \"{ANTHROPIC}\"\n"),
            0o600,
        )
        .file(
            "~/.config/shed/keys.env",
            format!(
                "ANTHROPIC_API_KEY={ANTHROPIC}\nOPENAI_API_KEY={OPENAI}\nCODEX_API_KEY={CODEX}\nEXAMPLE_API_KEY={EXAMPLE}\nPLAIN=nothing-secret\n"
            ),
            0o600,
        )
}

const GITHUB_AT_GATE: &str = "[github]\nenabled = true\nat_gate = true\n";
const API_KEYS: &str = "[api-keys]\nenabled = true\nenv_files = [\"~/.config/shed/keys.env\"]\n";

fn entry(variable: &str) -> String {
    format!("[[api-keys.gate]]\nvariable = \"{variable}\"\n")
}

fn custom(variable: &str, host: &str, header: &str, scheme: &str) -> String {
    format!(
        "[[api-keys.gate]]\nvariable = \"{variable}\"\nhost = \"{host}\"\nheader = \"{header}\"\nscheme = \"{scheme}\"\n"
    )
}

fn ran(r: &FakeReader) -> Value {
    json!(r
        .ran()
        .iter()
        .map(|c| std::iter::once(c.program.clone())
            .chain(c.args.iter().cloned())
            .collect::<Vec<_>>()
            .join(" "))
        .collect::<Vec<_>>())
}

// Each case owns its reader, so the cases read as one list.
#[allow(clippy::needless_pass_by_value)]
fn case(
    out: &mut BTreeMap<String, Value>,
    name: &str,
    settings: &str,
    r: FakeReader,
    req: &Request,
) {
    let s = Settings::parse(settings).unwrap_or_else(|e| panic!("{e}"));
    let b = crate::build_answer(&s, req, "work", NOW, None, &r, &key()).unwrap();
    assert_eq!(b.answer.version, 3, "case {name}");
    let answer = String::from_utf8(b.answer.to_json()).unwrap();
    let prev = out.insert(
        name.to_string(),
        json!({"answer": answer, "preview": b.preview, "ran": ran(&r)}),
    );
    assert!(prev.is_none(), "case {name} twice");
}

fn cases() -> BTreeMap<String, Value> {
    let mut out = BTreeMap::new();
    let o = &mut out;
    let req = v3(widgets());

    // github with at_gate on: the token bound, hosts.yml kept for the
    // placeholder; off, the token written as before.
    case(o, "github-at-gate", GITHUB_AT_GATE, reader(), &req);
    case(
        o,
        "github-at-gate-off",
        "[github]\nenabled = true\nat_gate = false\n",
        reader(),
        &req,
    );
    // A token read and a login that failed: no item, so nothing is bound;
    // the token is protected all the same.
    case(
        o,
        "github-at-gate-no-login",
        GITHUB_AT_GATE,
        FakeReader::new(HOME)
            .command(
                &["gh", "auth", "token", "--hostname", "github.com"],
                0,
                &format!("{TOKEN}\n"),
            )
            .command(
                &[
                    "gh",
                    "api",
                    "user",
                    "--hostname",
                    "github.com",
                    "--jq",
                    ".login",
                ],
                1,
                "",
            ),
        &req,
    );

    // Each preset alone (craze's file held back each time).
    for (name, variable) in [
        ("preset-anthropic", "ANTHROPIC_API_KEY"),
        ("preset-openai", "OPENAI_API_KEY"),
        ("preset-codex", "CODEX_API_KEY"),
    ] {
        case(
            o,
            name,
            &format!("{API_KEYS}{}", entry(variable)),
            reader(),
            &req,
        );
    }
    // A custom rule, for a variable of no preset and over a preset.
    case(
        o,
        "custom-rule",
        &format!(
            "{API_KEYS}{}",
            custom("EXAMPLE_API_KEY", "api.example.test", "x-key", "basic")
        ),
        reader(),
        &req,
    );
    case(
        o,
        "custom-rule-over-preset",
        &format!(
            "{API_KEYS}{}",
            custom(
                "ANTHROPIC_API_KEY",
                "llm.example.test",
                "Authorization",
                "bearer"
            )
        ),
        reader(),
        &req,
    );
    // A variable no env file sets: a problem, no credential.
    case(
        o,
        "missing-variable",
        &format!(
            "{API_KEYS}{}",
            custom("MISSING_KEY", "api.example.test", "Authorization", "bearer")
        ),
        reader(),
        &req,
    );
    // No gate entry: craze's file is delivered (the contrast to held back).
    case(o, "craze-not-held-back", API_KEYS, reader(), &req);
    // Everything at once.
    let all = format!(
        "{GITHUB_AT_GATE}{API_KEYS}{}{}{}{}{}",
        entry("ANTHROPIC_API_KEY"),
        entry("OPENAI_API_KEY"),
        entry("CODEX_API_KEY"),
        custom("EXAMPLE_API_KEY", "api.example.test", "x-key", "raw"),
        custom("MISSING_KEY", "api.example.test", "Authorization", "bearer"),
    );
    case(o, "everything", &all, reader(), &req);
    let s = Settings::parse(&all).unwrap();
    let r = reader();
    let p = crate::preview(&s, NOW, &r, &key());
    out.insert(
        "everything-preview".to_string(),
        json!({"preview": p, "ran": ran(&r)}),
    );
    out
}

#[test]
fn golden_gate_v3_is_unchanged() {
    let got = Value::Object(cases().into_iter().collect());
    let text = serde_json::to_string_pretty(&got).unwrap() + "\n";
    if std::env::var_os("SHED_GOLDEN_WRITE").is_some() {
        std::fs::write(FIXTURE, text).unwrap();
        return;
    }
    let want = std::fs::read_to_string(FIXTURE).unwrap();
    if text != want {
        // Name the first case that differs, then fail on the bytes.
        let want_v: Value = serde_json::from_str(&want).unwrap();
        for (name, w) in want_v.as_object().unwrap() {
            assert_eq!(got.get(name), Some(w), "case {name}");
        }
        assert_eq!(text, want, "the golden's bytes");
    }
}
