//! Contract v3's answer rules through the Rust mirror: every P-A rule
//! refused, in its order, located by names (never a value); gate on a v2
//! request; the version judged against the request's; the server's
//! substitution and the size rules after it; and the leftover check in each
//! of its forms. The cases are also written out as a v3 fixture folder for
//! the contract reader's own test (`contract_tests`).

use std::collections::BTreeMap;

use base64::Engine as _;

use crate::answer::{judge_answer, parse_answer, ItemBody};
use crate::limits::{MAX_ENV_FILE_BYTES, MAX_FILE_BYTES, MAX_TOTAL_FILE_BYTES, MAX_VALUE_BYTES};
use crate::request::{parse_request, Request};
use crate::rules::Rule;

/// A gate value, and a second one neither inside nor holding it.
pub(crate) const V: &str = "SENTINELgate0123456789abcdefXYZ";
pub(crate) const W: &str = "OTHERvalue-0123456789.abcdef~z";
/// The placeholder the cases give credential `github`.
pub(crate) const P: &str = "shedgate_abcdefghijklmnopqrstuvwxyz234567";
pub(crate) const ID: &str = "0123456789abcdef0123456789abcdef";

pub(crate) fn request_json(version: u32) -> String {
    format!(
        "{{\"version\":{version},\"id\":\"{ID}\",\"reason\":\"create\",\"deadline\":\"2026-11-23T10:00:30Z\",\"user\":\"ada\",\"shed\":{{\"name\":\"widgets\",\"id\":\"q6c3g4ymb5m2dkxwe7kyz5hhzu\",\"backend\":\"firecracker\",\"repo\":{{\"url\":\"git@git.example.test:example/widgets.git\",\"name\":\"example/widgets\"}},\"project_dir\":\"/home/shed/widgets\"}}}}"
    )
}

pub(crate) fn request(version: u32) -> Request {
    parse_request(request_json(version).as_bytes()).unwrap()
}

fn b64(s: &[u8]) -> String {
    base64::engine::general_purpose::STANDARD.encode(s)
}

/// A file item.
fn file(name: &str, path: &str, content: &[u8]) -> String {
    format!(
        "{{\"name\":\"{name}\",\"provider\":\"github\",\"kind\":\"file\",\"stage\":1,\"base\":\"home\",\"path\":\"{path}\",\"mode\":\"0600\",\"content\":\"{}\",\"fingerprint\":\"fp\"}}",
        b64(content)
    )
}

/// An env item.
fn env(name: &str, variable: &str, value: &str) -> String {
    format!(
        "{{\"name\":\"{name}\",\"provider\":\"api-keys\",\"kind\":\"env\",\"variable\":\"{variable}\",\"value\":\"{value}\",\"fingerprint\":\"fp\"}}"
    )
}

fn rule(host: &str, header: &str, scheme: &str) -> String {
    format!("{{\"host\":\"{host}\",\"header\":\"{header}\",\"scheme\":\"{scheme}\"}}")
}

fn cred(name: &str, value: &str, rules: &[String]) -> String {
    format!(
        "{{\"name\":\"{name}\",\"value\":\"{value}\",\"rules\":[{}]}}",
        rules.join(",")
    )
}

fn api() -> String {
    rule("api.example.test", "Authorization", "bearer")
}

/// An answer in `version` with `items`, `problems` and, when given, `gate`.
pub(crate) fn answer(
    version: u32,
    items: &[String],
    problems: &[String],
    gate: Option<&[String]>,
) -> String {
    let gate = gate.map_or(String::new(), |g| format!(",\"gate\":[{}]", g.join(",")));
    format!(
        "{{\"version\":{version},\"id\":\"{ID}\",\"items\":[{}],\"problems\":[{}]{gate}}}",
        items.join(","),
        problems.join(",")
    )
}

fn hosts_yml(value: &str) -> Vec<u8> {
    format!("github.com:\n    user: ada\n    oauth_token: {value}\n").into_bytes()
}

/// One case: an answer to a request of `request`'s version, and what the
/// server makes of it.
pub(crate) struct Case {
    pub name: &'static str,
    pub request: u32,
    pub body: String,
    pub want: Option<Rule>,
}

fn case(name: &'static str, request: u32, body: String, want: Option<Rule>) -> Case {
    Case {
        name,
        request,
        body,
        want,
    }
}

/// The cases, in the order of the rules they break (the accepted ones
/// first).
pub(crate) fn cases() -> Vec<Case> {
    let g = |creds: &[String]| answer(3, &[], &[], Some(creds));
    let ok = cred("github", V, &[api()]);
    let delivered = vec![
        file("github", ".config/gh/hosts.yml", &hosts_yml(V)),
        env("api-keys.example", "EXAMPLE_API_KEY", V),
    ];
    vec![
        case(
            "gate-accepted",
            3,
            answer(
                3,
                &delivered,
                &[],
                Some(&[
                    cred(
                        "github",
                        V,
                        &[
                            "{\"host\":\"git.example.test\",\"header\":\"Authorization\",\"scheme\":\"basic\",\"username\":\"ada\"}"
                                .to_string(),
                            api(),
                        ],
                    ),
                    cred("other", W, &[rule("model.example.test", "x-api-key", "raw")]),
                ]),
            ),
            None,
        ),
        case("gate-empty", 3, g(&[]), None),
        case("gate-absent", 3, answer(3, &[], &[], None), None),
        case("v2-answer-to-v2", 2, answer(2, &[], &[], None), None),
        case(
            "gate-on-v2-request",
            2,
            answer(2, &[], &[], Some(std::slice::from_ref(&ok))),
            Some(Rule::UnknownMember),
        ),
        case(
            "version-3-to-v2-request",
            2,
            answer(3, &[], &[], None),
            Some(Rule::UnsupportedVersion),
        ),
        case(
            "version-2-to-v3-request",
            3,
            answer(2, &[], &[], None),
            Some(Rule::UnsupportedVersion),
        ),
        case(
            "gate-not-a-list",
            3,
            format!("{{\"version\":3,\"id\":\"{ID}\",\"items\":[],\"problems\":[],\"gate\":{{}}}}"),
            Some(Rule::WrongType),
        ),
        case(
            "gate-too-many-credentials",
            3,
            g(&(0..65)
                .map(|i| cred(&format!("c{i}"), &format!("{V}{i:03}"), &[api()]))
                .collect::<Vec<_>>()),
            Some(Rule::GateTooManyCredentials),
        ),
        case("gate-credential-not-object", 3, g(&["[]".into()]), Some(Rule::WrongType)),
        case(
            "gate-credential-unknown-member",
            3,
            g(&[format!("{{\"name\":\"github\",\"value\":\"{V}\",\"rules\":[{}],\"extra\":1}}", api())]),
            Some(Rule::UnknownMember),
        ),
        case(
            "gate-credential-missing-rules",
            3,
            g(&[format!("{{\"name\":\"github\",\"value\":\"{V}\"}}")]),
            Some(Rule::MissingMember),
        ),
        case(
            "gate-value-wrong-type",
            3,
            g(&[format!("{{\"name\":\"github\",\"value\":1,\"rules\":[{}]}}", api())]),
            Some(Rule::WrongType),
        ),
        case("gate-bad-name", 3, g(&[cred("GitHub", V, &[api()])]), Some(Rule::GateBadName)),
        case(
            "gate-value-short",
            3,
            g(&[cred("github", "fifteen-bytes-x", &[api()])]),
            Some(Rule::GateValueInvalid),
        ),
        case(
            "gate-value-long",
            3,
            g(&[cred("github", &"a".repeat(1025), &[api()])]),
            Some(Rule::GateValueInvalid),
        ),
        case(
            "gate-value-space",
            3,
            g(&[cred("github", "has a space in it ok", &[api()])]),
            Some(Rule::GateValueInvalid),
        ),
        case(
            "gate-value-placeholder",
            3,
            g(&[cred("github", P, &[api()])]),
            Some(Rule::GateValueInvalid),
        ),
        case("gate-no-rules", 3, g(&[cred("github", V, &[])]), Some(Rule::GateNoRules)),
        case(
            "gate-too-many-rules",
            3,
            g(&[cred("github", V, &vec![api(); 17])]),
            Some(Rule::GateTooManyRules),
        ),
        case(
            "gate-rule-not-object",
            3,
            g(&[cred("github", V, &["\"x\"".into()])]),
            Some(Rule::WrongType),
        ),
        case(
            "gate-rule-missing-scheme",
            3,
            g(&[cred("github", V, &["{\"host\":\"a.test\",\"header\":\"x\"}".into()])]),
            Some(Rule::MissingMember),
        ),
        case(
            "gate-rule-unknown-member",
            3,
            g(&[cred(
                "github",
                V,
                &["{\"host\":\"a.test\",\"header\":\"x\",\"scheme\":\"raw\",\"port\":443}".into()],
            )]),
            Some(Rule::UnknownMember),
        ),
        case(
            "gate-bad-host-wildcard",
            3,
            g(&[cred("github", V, &[rule("*.example.test", "x", "raw")])]),
            Some(Rule::GateBadHost),
        ),
        case(
            "gate-bad-host-upper",
            3,
            g(&[cred("github", V, &[rule("API.example.test", "x", "raw")])]),
            Some(Rule::GateBadHost),
        ),
        case(
            "gate-bad-host-address",
            3,
            g(&[cred("github", V, &[rule("127.0.0.1", "x", "raw")])]),
            Some(Rule::GateBadHost),
        ),
        case(
            "gate-bad-host-dot",
            3,
            g(&[cred("github", V, &[rule("api.example.test.", "x", "raw")])]),
            Some(Rule::GateBadHost),
        ),
        case(
            "gate-bad-header",
            3,
            g(&[cred("github", V, &[rule("a.test", "x api", "raw")])]),
            Some(Rule::GateBadHeader),
        ),
        case(
            "gate-refused-header",
            3,
            g(&[cred("github", V, &[rule("a.test", "Proxy-Authorization", "raw")])]),
            Some(Rule::GateRefusedHeader),
        ),
        case(
            "gate-refused-header-host",
            3,
            g(&[cred("github", V, &[rule("a.test", "host", "raw")])]),
            Some(Rule::GateRefusedHeader),
        ),
        case(
            "gate-bad-scheme",
            3,
            g(&[cred("github", V, &[rule("a.test", "x", "Bearer")])]),
            Some(Rule::GateBadScheme),
        ),
        case(
            "gate-bad-username-scheme",
            3,
            g(&[cred(
                "github",
                V,
                &["{\"host\":\"a.test\",\"header\":\"x\",\"scheme\":\"bearer\",\"username\":\"ada\"}".into()],
            )]),
            Some(Rule::GateBadUsername),
        ),
        case(
            "gate-bad-username-colon",
            3,
            g(&[cred(
                "github",
                V,
                &["{\"host\":\"a.test\",\"header\":\"x\",\"scheme\":\"basic\",\"username\":\"a:b\"}".into()],
            )]),
            Some(Rule::GateBadUsername),
        ),
        case(
            "gate-duplicate-name",
            3,
            g(&[ok.clone(), cred("github", W, &[api()])]),
            Some(Rule::GateDuplicateName),
        ),
        case(
            "gate-duplicate-value",
            3,
            g(&[ok.clone(), cred("other", V, &[api()])]),
            Some(Rule::GateDuplicateValue),
        ),
        case(
            "gate-nested-value",
            3,
            g(&[ok.clone(), cred("other", &V[1..25], &[api()])]),
            Some(Rule::GateNestedValue),
        ),
        case(
            "gate-value-in-path",
            3,
            answer(3, &[file("github", &format!("x/{V}"), b"x")], &[], Some(std::slice::from_ref(&ok))),
            Some(Rule::GateValueInItem),
        ),
        case(
            "gate-value-in-content-base64",
            3,
            answer(
                3,
                &[file("docker", ".docker/config.json", format!("{{\"auth\":\"{}\"}}", b64(format!("ada:{V}").as_bytes())).as_bytes())],
                &[],
                Some(std::slice::from_ref(&ok)),
            ),
            Some(Rule::GateValueInItem),
        ),
        case(
            "gate-value-in-env-hex",
            3,
            answer(
                3,
                &[env("api-keys.hex", "HEX", &V.bytes().map(|b| format!("{b:02X}")).collect::<String>())],
                &[],
                Some(std::slice::from_ref(&ok)),
            ),
            Some(Rule::GateValueInItem),
        ),
        case(
            "gate-value-in-content-percent",
            3,
            answer(
                3,
                &[file("netrc", ".netrc", V.bytes().map(|b| format!("%{b:02x}")).collect::<String>().as_bytes())],
                &[],
                Some(std::slice::from_ref(&ok)),
            ),
            Some(Rule::GateValueInItem),
        ),
        case(
            "gate-value-in-content-json-escape",
            3,
            answer(
                3,
                &[file("json", "a.json", V.chars().map(|c| format!("\\u{:04x}", c as u32)).collect::<String>().as_bytes())],
                &[],
                Some(std::slice::from_ref(&ok)),
            ),
            Some(Rule::GateValueInItem),
        ),
        case(
            "gate-value-in-problem",
            3,
            answer(
                3,
                &[],
                &[format!("{{\"provider\":\"github\",\"code\":\"unreadable\",\"message\":\"token {V}\"}}")],
                Some(&[ok]),
            ),
            Some(Rule::GateValueInItem),
        ),
    ]
}

/// A refusal's location is member names and indexes.
fn names_only(at: &str) -> bool {
    at.split('.').all(|seg| {
        let name = seg.split('[').next().unwrap_or("");
        name == "*"
            || name
                .bytes()
                .all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || c == b'_')
    })
}

fn placeholders() -> BTreeMap<String, String> {
    BTreeMap::from([("github".to_string(), P.to_string())])
}

#[test]
fn every_gate_rule_is_refused_where_and_in_order() {
    let mut covered = std::collections::HashSet::new();
    for c in cases() {
        let req = request(c.request);
        let got = judge_answer(c.body.as_bytes(), &req, &placeholders());
        match (c.want, got) {
            (None, Ok(_)) => {}
            (Some(want), Err(r)) => {
                assert_eq!(r.rule, want, "{}: {r}", c.name);
                assert!(names_only(&r.at), "{}: {:?}", c.name, r.at);
                assert!(!r.at.contains(V) && !r.at.contains(W), "{}", c.name);
                covered.insert(want);
            }
            (want, got) => panic!("{}: want {want:?}, got {got:?}", c.name),
        }
    }
    for rule in crate::rules::ANSWER_RULES
        .iter()
        .filter(|r| r.as_str().starts_with("gate_"))
    {
        assert!(covered.contains(rule), "no case for {rule}");
    }
}

/// The source's own view (no substitution, no leftover check) is what it
/// validates before sending: a v3 answer carries its values in its items.
#[test]
fn the_source_view_keeps_the_values_the_server_replaces() {
    let c = cases()
        .into_iter()
        .find(|c| c.name == "gate-accepted")
        .unwrap();
    let req = request(3);
    let sent = parse_answer(c.body.as_bytes(), Some(&req)).unwrap();
    assert_eq!(sent.version, 3);
    assert_eq!(sent.gate.len(), 2);
    assert_eq!(sent.gate[0].rules[0].username.as_deref(), Some("ada"));
    // Its encoding round-trips, gate and all.
    assert_eq!(parse_answer(&sent.to_json(), Some(&req)).unwrap(), sent);
    let judged = judge_answer(c.body.as_bytes(), &req, &placeholders()).unwrap();
    for it in &judged.items {
        let hay = match &it.body {
            ItemBody::File(f) => f.content.clone(),
            ItemBody::Env(e) => e.value.clone().into_bytes(),
        };
        let text = String::from_utf8(hay).unwrap();
        assert!(!text.contains(V), "{text}");
        assert!(text.contains(P), "{text}");
    }
    // A credential with no placeholder given gets one of the form.
    let judged = judge_answer(c.body.as_bytes(), &req, &BTreeMap::new()).unwrap();
    let ItemBody::Env(e) = &judged.items[1].body else {
        panic!()
    };
    assert!(
        e.value.starts_with("shedgate_") && e.value.len() == 41,
        "{}",
        e.value
    );
}

/// A v2 answer never carries `gate`, whatever it holds; a v3 one only when
/// it has credentials.
#[test]
fn gate_is_written_on_v3_only() {
    let c = cases()
        .into_iter()
        .find(|c| c.name == "gate-accepted")
        .unwrap();
    let mut a = parse_answer(c.body.as_bytes(), Some(&request(3))).unwrap();
    assert!(String::from_utf8(a.to_json())
        .unwrap()
        .contains("\"gate\":["));
    a.version = 2;
    let text = String::from_utf8(a.to_json()).unwrap();
    assert!(!text.contains("\"gate\"") && !text.contains(W), "{text}");
    a.version = 3;
    a.gate.clear();
    assert!(!String::from_utf8(a.to_json()).unwrap().contains("\"gate\""));
}

/// A placeholder is longer than most values: the size rules are kept again
/// after substitution, in v2's order.
#[test]
fn the_size_rules_hold_after_substitution() {
    let ok = cred("github", V, &[api()]);
    let grow = P.len() - V.len();
    let at_limit = |n: usize| {
        let mut c = V.as_bytes().to_vec();
        c.resize(n, b'a');
        c
    };
    let req = request(3);
    let judge = |items: Vec<String>| {
        judge_answer(
            answer(3, &items, &[], Some(std::slice::from_ref(&ok))).as_bytes(),
            &req,
            &placeholders(),
        )
        .map(|_| ())
        .map_err(|r| (r.rule, r.at))
    };
    // Fits before, not after.
    assert_eq!(
        judge(vec![file("f", "f", &at_limit(MAX_FILE_BYTES))]),
        Err((Rule::FileTooLarge, "items[0].content".into()))
    );
    assert_eq!(
        judge(vec![file("f", "f", &at_limit(MAX_FILE_BYTES - grow))]),
        Ok(())
    );
    let value = String::from_utf8(at_limit(MAX_VALUE_BYTES)).unwrap();
    assert_eq!(
        judge(vec![env("e", "E", &value)]),
        Err((Rule::ValueTooLong, "items[0].value".into()))
    );
    // Five files, every one within its own limit after, together over.
    let quarter = MAX_TOTAL_FILE_BYTES / 4;
    let short = V.len() + grow / 2;
    let files = vec![
        file("f0", "f0", &vec![b'a'; quarter]),
        file("f1", "f1", &vec![b'a'; quarter]),
        file("f2", "f2", &vec![b'a'; quarter]),
        file("f3", "f3", &vec![b'a'; quarter - short]),
        file("f4", "f4", V.as_bytes()),
    ];
    let before = judge_answer(
        answer(3, &files, &[], None).as_bytes(),
        &req,
        &placeholders(),
    );
    assert!(before.is_ok(), "{before:?}");
    assert_eq!(judge(files), Err((Rule::TotalTooLarge, "items".into())));
    // Env lines that fit, until the value in the last grows.
    let line = |var: &str, len: usize| var.len() + 1 + len + 1;
    let target = MAX_ENV_FILE_BYTES - grow / 2;
    let last = line("E99", V.len());
    let mut items = Vec::new();
    let mut used = 0;
    let mut i = 0;
    while used + line("E00", 8000) + last + line("PAD", 1) <= target {
        items.push(env(
            &format!("e{i}"),
            &format!("E{i:02}"),
            &"a".repeat(8000),
        ));
        used += line("E00", 8000);
        i += 1;
    }
    let pad = target - used - last - line("PAD", 0);
    assert!((1..=MAX_VALUE_BYTES).contains(&pad));
    items.push(env("pad", "PAD", &"b".repeat(pad)));
    items.push(env("last", "E99", V));
    let before = judge_answer(
        answer(3, &items, &[], None).as_bytes(),
        &req,
        &placeholders(),
    );
    assert!(before.is_ok(), "{before:?}");
    assert_eq!(judge(items), Err((Rule::EnvTooLarge, "items".into())));
}

/// P-H, with more than one rule broken at once: the cross-credential rules
/// are full passes (name, then value, then nesting); the size re-check is
/// v2's first pass (each item's own rule in order, then the total, then the
/// env file); the leftover check names the first place in document order
/// (`id`, each item's members, each problem's provider, code, message).
#[test]
fn competing_violations_follow_p_h() {
    let req = request(3);
    let judge = |items: &[String], problems: &[String], gate: &[String]| {
        judge_answer(
            answer(3, items, problems, Some(gate)).as_bytes(),
            &req,
            &placeholders(),
        )
        .map(|_| ())
        .map_err(|r| (r.rule, r.at))
    };
    // A later duplicate name before an earlier duplicate value.
    let (v1, v2) = ("1".repeat(16), "2".repeat(16));
    assert_eq!(
        judge(
            &[],
            &[],
            &[
                cred("a", &v1, &[api()]),
                cred("b", &v1, &[api()]),
                cred("a", &v2, &[api()])
            ]
        ),
        Err((Rule::GateDuplicateName, "gate[2].name".into()))
    );
    // A later duplicate value before an earlier nesting.
    let long = format!("{}xx", "C".repeat(16));
    let short = "C".repeat(16);
    assert_eq!(
        judge(
            &[],
            &[],
            &[
                cred("a", &long, &[api()]),
                cred("b", &short, &[api()]),
                cred("c", &long, &[api()])
            ]
        ),
        Err((Rule::GateDuplicateValue, "gate[2].value".into()))
    );

    // Sizes: an item's own rule before the total, in item order.
    let ok = cred("github", V, &[api()]);
    let grow = P.len() - V.len();
    let at_limit = |n: usize| {
        let mut c = V.as_bytes().to_vec();
        c.resize(n, b'a');
        c
    };
    let big_file = file("f", "f", &at_limit(MAX_FILE_BYTES));
    let big_env = env(
        "e",
        "E",
        &String::from_utf8(at_limit(MAX_VALUE_BYTES)).unwrap(),
    );
    let g = std::slice::from_ref(&ok);
    assert_eq!(
        judge(&[big_file.clone(), big_env.clone()], &[], g),
        Err((Rule::FileTooLarge, "items[0].content".into()))
    );
    assert_eq!(
        judge(&[big_env.clone(), big_file], &[], g),
        Err((Rule::ValueTooLong, "items[0].value".into()))
    );
    let quarter = MAX_TOTAL_FILE_BYTES / 4;
    let mut files = vec![
        file("f0", "f0", &vec![b'a'; quarter]),
        file("f1", "f1", &vec![b'a'; quarter]),
        file("f2", "f2", &vec![b'a'; quarter]),
        file("f3", "f3", &vec![b'a'; quarter - V.len() - grow / 2]),
        file("f4", "f4", V.as_bytes()),
    ];
    let mut with_env = files.clone();
    with_env.push(big_env);
    assert_eq!(
        judge(&with_env, &[], g),
        Err((Rule::ValueTooLong, "items[5].value".into()))
    );
    // The total before the env file: 32 lines of 8,000 bytes, 19 values in
    // each, fit before (256,160) and not after.
    let mut line = V.repeat(19);
    line.push_str(&"b".repeat(8_000 - line.len()));
    files.extend((0..32).map(|i| env(&format!("e{i}"), &format!("E{i:02}"), &line)));
    assert_eq!(
        judge(&files, &[], g),
        Err((Rule::TotalTooLarge, "items".into()))
    );
    files.drain(..5);
    assert_eq!(
        judge(&files, &[], g),
        Err((Rule::EnvTooLarge, "items".into()))
    );

    // Leftover: the id first (a value of 16 hex characters is in it).
    let in_id = cred("github", &ID[..16], &[api()]);
    let named = |name: &str| {
        format!(
            "{{\"name\":\"{name}\",\"provider\":\"api-keys\",\"kind\":\"env\",\"variable\":\"N\",\"value\":\"v\",\"fingerprint\":\"fp\"}}"
        )
    };
    assert_eq!(
        judge(&[named(&ID[..16])], &[], std::slice::from_ref(&in_id)),
        Err((Rule::GateValueInItem, "id".into()))
    );
    // In document order: items[0]'s value (upper-case hex) before items[1]'s name.
    let lower = "abcdefghijklmnopqrst";
    let lc = cred("github", lower, &[api()]);
    let upper_hex: String = lower.bytes().map(|b| format!("{b:02X}")).collect();
    assert_eq!(
        judge(
            &[env("a", "A", &upper_hex), named(lower)],
            &[],
            std::slice::from_ref(&lc)
        ),
        Err((Rule::GateValueInItem, "items[0].value".into()))
    );
    // Hex in mixed case is no form.
    let first = upper_hex.find(|c: char| c.is_ascii_uppercase()).unwrap();
    let mixed = format!(
        "{}{}",
        &upper_hex[..=first],
        upper_hex[first + 1..].to_lowercase()
    );
    assert_eq!(
        judge(&[env("a", "A", &mixed)], &[], std::slice::from_ref(&lc)),
        Ok(())
    );
    // A problem's provider before its message.
    let problem =
        format!("{{\"provider\":\"{lower}\",\"code\":\"unreadable\",\"message\":\"{lower}\"}}");
    assert_eq!(
        judge(&[], &[problem], std::slice::from_ref(&lc)),
        Err((Rule::GateValueInItem, "problems[0].provider".into()))
    );
    // A file's content as written: its base64 is the value.
    let written = cred("github", "QUJDREVGR0hJSktM", &[api()]);
    assert_eq!(
        judge(
            &[file("f", "f", b"ABCDEFGHIJKL")],
            &[],
            std::slice::from_ref(&written)
        ),
        Err((Rule::GateValueInItem, "items[0].content".into()))
    );
    // Base64 percent-encoded, as in a query string.
    let q = b64(format!("user:{V}").as_bytes())
        .replace('+', "%2B")
        .replace('/', "%2F");
    assert_eq!(
        judge(&[env("q", "Q", &q)], &[], g),
        Err((Rule::GateValueInItem, "items[0].value".into()))
    );
    // A JSON escape past ASCII and a surrogate pair, then the value with a
    // letter escaped, in a content (the server replaces only the raw value).
    let escaped = format!("\\u00e9\\ud83d\\ude00{}", V.replacen('L', "\\u004c", 1));
    assert_eq!(
        judge(&[file("f", "f", escaped.as_bytes())], &[], g),
        Err((Rule::GateValueInItem, "items[0].content".into()))
    );
}

/// P-I: the gate member's own fields (each credential's name, each rule's
/// host, header, scheme and username) are searched last, against every
/// gate value, in the forms and views of P-H, and a hit refuses the answer
/// at that field.
#[test]
fn the_gate_members_own_fields_are_searched_last() {
    let req = request(3);
    let judge = |items: &[String], problems: &[String], gate: &[String]| {
        judge_answer(
            answer(3, items, problems, Some(gate)).as_bytes(),
            &req,
            &placeholders(),
        )
        .map(|_| ())
        .map_err(|r| (r.rule, r.at))
    };
    let lower = "abcdefghijklmnopqrst";
    let other = cred("b", lower, &[api()]);
    let refused_at = |at: &str| Err((Rule::GateValueInItem, at.to_string()));
    // A name holding another credential's value.
    assert_eq!(
        judge(&[], &[], &[cred(lower, V, &[api()]), other.clone()]),
        refused_at("gate[0].name")
    );
    // A rule's host and header.
    let host = rule(&format!("{lower}.example.test"), "Authorization", "bearer");
    assert_eq!(
        judge(&[], &[], &[cred("a", V, &[api(), host]), other.clone()]),
        refused_at("gate[0].rules[1].host")
    );
    let header = rule("api.example.test", &format!("x-{lower}"), "raw");
    assert_eq!(
        judge(&[], &[], &[cred("a", V, &[header]), other.clone()]),
        refused_at("gate[0].rules[0].header")
    );
    // A username, even holding the credential's own value (hex, upper case).
    let upper_hex: String = lower.bytes().map(|b| format!("{b:02X}")).collect();
    let basic = format!(
        "{{\"host\":\"git.example.test\",\"header\":\"Authorization\",\"scheme\":\"basic\",\"username\":\"u{upper_hex}\"}}"
    );
    assert_eq!(
        judge(&[], &[], &[cred("b", lower, &[api(), basic])]),
        refused_at("gate[0].rules[1].username")
    );
    // Last in order: an item's and a problem's places come first.
    let gate = [cred(lower, V, &[api()]), other.clone()];
    assert_eq!(
        judge(&[env("a", "A", &upper_hex)], &[], &gate),
        refused_at("items[0].value")
    );
    let problem =
        format!("{{\"provider\":\"keys\",\"code\":\"unreadable\",\"message\":\"{upper_hex}\"}}");
    assert_eq!(
        judge(&[], &[problem], &gate),
        refused_at("problems[0].message")
    );
    // Fields that hold no value are accepted.
    assert_eq!(judge(&[], &[], &[cred("a", V, &[api()]), other]), Ok(()));
}

/// The leftover rule reads the places in the document's order: the items
/// and the problems in the order the answer gives them, and each item's
/// members in its order; a substituted text the one pass broke holds a
/// value at its place.
#[test]
fn the_leftover_rule_follows_the_documents_order() {
    let req = request(3);
    let judge = |body: String| {
        judge_answer(body.as_bytes(), &req, &placeholders())
            .map(|_| ())
            .map_err(|r| (r.rule, r.at))
    };
    let refused_at = |at: &str| Err((Rule::GateValueInItem, at.to_string()));
    let gate = format!(",\"gate\":[{}]", cred("k", V, &[api()]));
    let problem =
        format!("{{\"provider\":\"api-keys\",\"code\":\"unreadable\",\"message\":\"m {V}\"}}");
    // Problems written before items: the problem's place is the first.
    let item = format!(
        "{{\"name\":\"api-keys.k\",\"provider\":\"api-keys\",\"kind\":\"env\",\"variable\":\"K\",\"value\":\"x\",\"fingerprint\":\"f-{V}\"}}"
    );
    assert_eq!(
        judge(format!(
            "{{\"version\":3,\"id\":\"{ID}\",\"problems\":[{problem}],\"items\":[{item}]{gate}}}"
        )),
        refused_at("problems[0].message")
    );
    assert_eq!(
        judge(format!(
            "{{\"version\":3,\"id\":\"{ID}\",\"items\":[{item}],\"problems\":[{problem}]{gate}}}"
        )),
        refused_at("items[0].fingerprint")
    );
    // An item's members in its order: the fingerprint written before the
    // path.
    let hex: String = V.bytes().map(|b| format!("{b:02x}")).collect();
    let file = format!(
        "{{\"fingerprint\":\"f-{V}\",\"name\":\"files.a\",\"provider\":\"files\",\"kind\":\"file\",\"stage\":1,\"base\":\"home\",\"path\":\"{hex}\",\"mode\":\"0600\",\"content\":\"\"}}"
    );
    assert_eq!(
        judge(format!(
            "{{\"version\":3,\"id\":\"{ID}\",\"items\":[{file}],\"problems\":[]{gate}}}"
        )),
        refused_at("items[0].fingerprint")
    );
    // A broken text, at its place, though nothing of a value is left in what
    // the substitution wrote.
    let overlap = "XYZ-Fixture-0000XYZ";
    let body = answer(
        3,
        &[env(
            "api-keys.k",
            "K",
            &format!("{overlap}-Fixture-0000XYZ"),
        )],
        &[],
        Some(&[cred("self", overlap, &[api()])]),
    );
    assert_eq!(judge(body), refused_at("items[0].value"));
}

/// Branch review item 9: contract v2 is unchanged. A v3 name (`gate`, and
/// `rules`, `host`, `header`, `scheme`, `username`) in a v2 answer, or in a
/// request, is a source's own text and is located `*`, exactly as v2 wrote
/// it before v3 existed; only a v3 answer names them.
#[test]
fn v3_names_are_located_only_in_a_v3_answer() {
    use crate::rules::Refusal;
    let v2 = request(2);
    let refused = |r: &Request, body: &str| parse_answer(body.as_bytes(), Some(r)).unwrap_err();
    let ok = cred("github", V, &[api()]);
    // A `gate` member in a v2 answer: the exact v2 refusal.
    let r = refused(&v2, &answer(2, &[], &[], Some(std::slice::from_ref(&ok))));
    assert_eq!((r.rule, r.at.as_str()), (Rule::UnknownMember, "*"), "{r}");
    assert_eq!(r.to_string(), "refused: unknown_member at *");
    let item = |extra: &str| {
        let f = file("files.x", ".x", b"x");
        format!("{},{extra}}}", &f[..f.len() - 1])
    };
    let problem = |extra: &str| {
        format!("{{\"provider\":\"github\",\"code\":\"unreadable\",\"message\":\"m\",{extra}}}")
    };
    let cases: Vec<(String, Refusal)> = vec![
        (
            answer(2, &[item("\"host\":\"h\"")], &[], None),
            Refusal { rule: Rule::UnknownMember, at: "items[0].*".into() },
        ),
        (
            answer(2, &[], &[problem("\"scheme\":\"raw\"")], None),
            Refusal { rule: Rule::UnknownMember, at: "problems[0].*".into() },
        ),
        // Where the parser locates (a duplicate, a null), too.
        (
            format!("{{\"version\":2,\"id\":\"{ID}\",\"items\":[],\"problems\":[],\"gate\":[],\"gate\":[]}}"),
            Refusal { rule: Rule::DuplicateMember, at: "*".into() },
        ),
        (
            format!("{{\"version\":2,\"id\":\"{ID}\",\"items\":[],\"problems\":[],\"gate\":[{{\"rules\":[{{\"username\":null}}]}}]}}"),
            Refusal { rule: Rule::NullValue, at: "*[0].*[0].*".into() },
        ),
    ];
    for (body, want) in cases {
        assert_eq!(refused(&v2, &body), want, "{body}");
    }
    // A v3 answer names them.
    let v3 = request(3);
    assert_eq!(
        refused(&v3, &answer(3, &[item("\"host\":\"h\"")], &[], None)),
        Refusal {
            rule: Rule::UnknownMember,
            at: "items[0].host".into()
        }
    );
    assert_eq!(
        refused(&v3, &answer(3, &[], &[problem("\"username\":\"u\"")], None)),
        Refusal {
            rule: Rule::UnknownMember,
            at: "problems[0].username".into()
        }
    );
    // A request, of either version, never does.
    for version in [2, 3] {
        let body = request_json(version).replacen('{', "{\"gate\":[],", 1);
        let r = parse_request(body.as_bytes()).unwrap_err();
        assert_eq!(
            r,
            Refusal {
                rule: Rule::UnknownMember,
                at: "*".into()
            },
            "v{version}"
        );
    }
}

/// One answer's bytes from the machine encoding, pinned (Z3: `to_json` did
/// not change when `to_json_values` came beside it).
const PINNED: &str = concat!(
    "{\"version\":3,\"id\":\"0123456789abcdef0123456789abcdef\",\"items\":[",
    "{\"name\":\"api-keys.plain\",\"provider\":\"api-keys\",\"kind\":\"env\",\"variable\":\"PLAIN\",\"value\":\"nothing-secret\",\"fingerprint\":\"fp\"}",
    "],\"problems\":[",
    "{\"provider\":\"api-keys\",\"code\":\"missing_input\",\"message\":\"MISSING_KEY is not set\"}",
    "]}"
);

/// Z3: the values encoding writes `gate` always (`[]` when empty), and is
/// otherwise the machine encoding's bytes; the machine encoding is unchanged
/// (it writes `gate` only when there are credentials).
#[test]
fn the_values_encoding_always_writes_gate() {
    let mut a = parse_answer(PINNED.as_bytes(), Some(&request(3))).unwrap();
    assert!(a.gate.is_empty());
    assert_eq!(String::from_utf8(a.to_json()).unwrap(), PINNED);
    let want = format!("{},\"gate\":[]}}", PINNED.strip_suffix('}').unwrap());
    assert_eq!(String::from_utf8(a.to_json_values()).unwrap(), want);

    // With credentials, the two are the same bytes.
    let c = cases()
        .into_iter()
        .find(|c| c.name == "gate-accepted")
        .unwrap();
    let b = parse_answer(c.body.as_bytes(), Some(&request(3))).unwrap();
    assert!(!b.gate.is_empty());
    assert_eq!(b.to_json_values(), b.to_json());
    assert!(String::from_utf8(b.to_json())
        .unwrap()
        .contains("\"gate\":[{"));
    // Its credentials, in an answer with no other member, too.
    a.gate = b.gate.clone();
    let text = String::from_utf8(a.to_json_values()).unwrap();
    assert_eq!(text.as_bytes(), a.to_json().as_slice());
    assert!(
        text.starts_with(PINNED.strip_suffix('}').unwrap()),
        "{text}"
    );

    // Both parse back to the same answer.
    a.gate.clear();
    let back = parse_answer(&a.to_json_values(), Some(&request(3))).unwrap();
    assert_eq!(back, a);
}
