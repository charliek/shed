//! The contract reader: `tests/provision-contract/v2/` and `v3/`, each read
//! as a copy of the contract would be, by the same readers. Every answer
//! fixture (accept and refuse, each judged against the request fixture it
//! names, as the server judges it), every request, every record (accept and
//! refuse), every stream transcript, and the manifest — each with the
//! outcome and rule the fixture expects. The fixture language is the one
//! `CONTRACT.md` ("The fixtures") defines, held strictly: a member outside
//! it fails the fixture. v3's adds `placeholders` to an answer fixture (the
//! placeholders the judge puts in place of each gate value) and `request`
//! to a transcript (the stream request's headers).
//!
//! The v3 tests run when `v3/` is in the tree (the build script sets
//! `contract_v3`); without it they are reported ignored, naming why.

use std::collections::{BTreeMap, HashSet};
use std::fs;
use std::path::{Path, PathBuf};

use base64::Engine as _;
use sha2::{Digest, Sha256};

use crate::answer::{judge_answer, parse_answer};
use crate::json::{parse_with, Kind, Node};
use crate::limits::{HEADER_VERSION, HEADER_VERSIONS, PLACEHOLDER_PREFIX, VERSION, VERSION_3};
use crate::record::{parse_record, State};
use crate::request::{parse_request, Request};
use crate::rules::{answer_rules, Rule, RECORD_RULES};
use crate::stream::{read_event, EventReader, StreamItem};
use crate::text::valid_id;

/// Every answer fixture answers this request.
const FIXTURE_REQUEST_ID: &str = "0123456789abcdef0123456789abcdef";

/// The fixture wrapper is a document of its own, one level above the
/// answer it carries: it may nest deeper than the contract's limit.
const FIXTURE_DEPTH: usize = 64;

/// One version of the contract: its folder, `tests/provision-contract/v<n>`
/// (or, for the readers' own test, a folder made for it).
#[derive(Debug, Clone)]
struct Contract {
    version: u32,
    folder: Option<PathBuf>,
}

const V2: Contract = Contract {
    version: VERSION,
    folder: None,
};
const V3: Contract = Contract {
    version: VERSION_3,
    folder: None,
};

impl Contract {
    fn root(&self) -> PathBuf {
        self.folder.clone().unwrap_or_else(|| {
            Path::new(env!("CARGO_MANIFEST_DIR"))
                .join(format!("../../tests/provision-contract/v{}", self.version))
        })
    }

    fn v3(&self) -> bool {
        self.version >= VERSION_3
    }
}

/// The `.json` files directly under `v<n>/<dir>`, by path under `v<n>/`;
/// failing when there are none (a check over an empty folder would pass
/// vacuously).
fn json_files(c: &Contract, dir: &str) -> Vec<String> {
    let path = c.root().join(dir);
    let mut out: Vec<String> = fs::read_dir(&path)
        .unwrap_or_else(|e| {
            panic!(
                "list {}: {e} (is tests/provision-contract/ present?)",
                path.display()
            )
        })
        .map(|e| e.expect("dir entry"))
        .filter(|e| e.file_type().expect("file type").is_file())
        .map(|e| e.file_name().into_string().expect("utf-8 name"))
        .filter(|n| n.ends_with(".json"))
        .map(|n| format!("{dir}/{n}"))
        .collect();
    out.sort();
    assert!(!out.is_empty(), "no .json files in {dir}");
    out
}

fn stem(rel: &str) -> &str {
    rel.rsplit('/').next().unwrap().trim_end_matches(".json")
}

/// A fixture file: its text and its parsed tree.
struct FixtureDoc {
    text: Vec<u8>,
    root: Node,
}

impl FixtureDoc {
    fn load(c: &Contract, rel: &str, allowed: &[&str]) -> FixtureDoc {
        let text = fs::read(c.root().join(rel)).unwrap_or_else(|e| panic!("read {rel}: {e}"));
        let (root, first) =
            parse_with(&text, FIXTURE_DEPTH).unwrap_or_else(|()| panic!("{rel}: not JSON"));
        assert!(first.is_none(), "{rel}: {first:?}");
        assert_eq!(root.kind, Kind::Object, "{rel}: not an object");
        strict(&root, allowed, rel);
        let d = FixtureDoc { text, root };
        assert_eq!(d.str("name"), stem(rel), "{rel}: name is not the file's");
        assert!(!d.str("description").is_empty(), "{rel}: no description");
        d
    }

    fn get(&self, name: &str) -> Option<&Node> {
        self.root.get(name)
    }

    fn str(&self, name: &str) -> String {
        match self.get(name) {
            Some(n) if n.kind == Kind::String => n.text.clone(),
            other => panic!("{name}: not a string: {other:?}"),
        }
    }

    /// The exact bytes of member `name`'s value as the file writes it.
    fn raw(&self, name: &str) -> Vec<u8> {
        let n = self.get(name).unwrap_or_else(|| panic!("no {name}"));
        self.text[n.span.0..n.span.1].to_vec()
    }
}

/// `n` has no member outside `allowed` (the fixture language).
fn strict(n: &Node, allowed: &[&str], what: &str) {
    for (m, _) in &n.members {
        assert!(
            allowed.contains(&m.as_str()),
            "{what}: member {m:?} is not in the fixture language"
        );
    }
}

fn number(n: &Node, what: &str) -> usize {
    assert_eq!(n.kind, Kind::Number, "{what}: not a number");
    n.text
        .parse()
        .unwrap_or_else(|_| panic!("{what}: not a whole number"))
}

/// One answer fixture, checked against its language.
struct AnswerFixture {
    contract: Contract,
    rel: String,
    doc: FixtureDoc,
    request: String,
    result: String,
    status: Option<usize>,
    rule: Option<String>,
    /// v3: the placeholder the judge puts in place of each gate value, by
    /// credential name.
    placeholders: BTreeMap<String, String>,
}

/// Whether `s` is of the placeholder's form: `shedgate_` and 32 of `a-z2-7`.
fn placeholder_form(s: &str) -> bool {
    s.strip_prefix(PLACEHOLDER_PREFIX).is_some_and(|b| {
        b.len() == 32
            && b.bytes()
                .all(|c| c.is_ascii_lowercase() || (b'2'..=b'7').contains(&c))
    })
}

impl AnswerFixture {
    fn load(c: &Contract, rel: &str) -> AnswerFixture {
        let mut allowed = vec![
            "name",
            "description",
            "request",
            "answer",
            "answer_text",
            "answer_base64",
            "fill",
            "expect",
        ];
        if c.v3() {
            allowed.push("placeholders");
        }
        let doc = FixtureDoc::load(c, rel, &allowed);
        let mut placeholders = BTreeMap::new();
        if let Some(p) = doc.get("placeholders") {
            assert_eq!(p.kind, Kind::Object, "{rel}: placeholders is not an object");
            for (name, v) in &p.members {
                assert!(
                    v.kind == Kind::String && placeholder_form(&v.text),
                    "{rel}: placeholders.{name} is not a placeholder"
                );
                placeholders.insert(name.clone(), v.text.clone());
            }
        }
        let forms = ["answer", "answer_text", "answer_base64"]
            .iter()
            .filter(|m| doc.get(m).is_some())
            .count();
        assert_eq!(
            forms, 1,
            "{rel}: exactly one of answer, answer_text and answer_base64"
        );
        if doc.get("fill").is_some() {
            assert!(
                doc.get("answer").is_some(),
                "{rel}: fill goes with answer only"
            );
        }
        let expect = doc
            .get("expect")
            .unwrap_or_else(|| panic!("{rel}: no expect"));
        strict(expect, &["result", "status", "rule"], rel);
        let result = expect.get("result").expect("expect.result").text.clone();
        let status = expect.get("status").map(|n| number(n, "expect.status"));
        let rule = expect.get("rule").map(|n| n.text.clone());
        match result.as_str() {
            "accepted" => assert!(
                status.is_none() && rule.is_none(),
                "{rel}: an accepted fixture names no status or rule"
            ),
            "refused" => assert!(
                status.is_some() && rule.is_some(),
                "{rel}: a refused fixture names its status and rule"
            ),
            other => panic!("{rel}: expect.result {other:?}"),
        }
        let request = doc.str("request");
        assert!(!request.is_empty(), "{rel}: no request");
        AnswerFixture {
            contract: c.clone(),
            rel: rel.to_string(),
            doc,
            request,
            result,
            status,
            rule,
            placeholders,
        }
    }

    /// The server's verdict on `body` as an answer to `req`.
    fn judge(
        &self,
        body: &[u8],
        req: &Request,
    ) -> Result<crate::answer::Answer, crate::rules::Refusal> {
        judge_answer(body, req, &self.placeholders)
    }

    /// The bytes a source posts for `request_id`: the answer with its fill
    /// applied, the fixtures' request id replaced by `request_id`.
    fn body(&self, request_id: &str) -> Vec<u8> {
        let mut body = if self.doc.get("answer_text").is_some() {
            self.doc.str("answer_text").into_bytes()
        } else if self.doc.get("answer_base64").is_some() {
            base64::engine::general_purpose::STANDARD
                .decode(self.doc.str("answer_base64"))
                .unwrap_or_else(|e| panic!("{}: answer_base64: {e}", self.rel))
        } else if let Some(fill) = self.doc.get("fill") {
            self.filled(fill)
        } else {
            self.doc.raw("answer")
        };
        if request_id != FIXTURE_REQUEST_ID {
            body = replace_all(&body, FIXTURE_REQUEST_ID.as_bytes(), request_id.as_bytes());
        }
        body
    }

    /// The answer with each `fill` applied: `items[item].content` set to the
    /// padded standard base64 of `bytes` bytes, each `a`.
    fn filled(&self, fill: &Node) -> Vec<u8> {
        let mut answer = self.doc.get("answer").expect("answer").clone();
        assert_eq!(fill.kind, Kind::Array, "{}: fill is not a list", self.rel);
        for f in &fill.elems {
            strict(f, &["item", "bytes"], &self.rel);
            let i = number(f.get("item").expect("fill.item"), "fill.item");
            let n = number(f.get("bytes").expect("fill.bytes"), "fill.bytes");
            let items = answer.get_mut("items").expect("the answer has items");
            let item = items
                .elems
                .get_mut(i)
                .unwrap_or_else(|| panic!("{}: fill item {i}", self.rel));
            assert_eq!(
                item.kind,
                Kind::Object,
                "{}: fill item {i} is not an object",
                self.rel
            );
            let content = base64::engine::general_purpose::STANDARD.encode(vec![b'a'; n]);
            match item.get_mut("content") {
                Some(c) => *c = Node::string(&content),
                None => item
                    .members
                    .push(("content".into(), Node::string(&content))),
            }
        }
        let mut out = String::new();
        answer.write(&mut out);
        out.into_bytes()
    }

    /// The request fixture this answer is judged against; its id must be the
    /// fixtures' request id.
    fn request(&self) -> Request {
        let req = load_request(
            &self.contract,
            &format!("fixtures/requests/{}.json", self.request),
        );
        assert_eq!(
            req.id, FIXTURE_REQUEST_ID,
            "{}: request {} has another id",
            self.rel, self.request
        );
        req
    }
}

fn replace_all(hay: &[u8], from: &[u8], to: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(hay.len());
    let mut i = 0;
    while i < hay.len() {
        if hay[i..].starts_with(from) {
            out.extend_from_slice(to);
            i += from.len();
        } else {
            out.push(hay[i]);
            i += 1;
        }
    }
    out
}

fn load_request(c: &Contract, rel: &str) -> Request {
    let doc = FixtureDoc::load(c, rel, &["name", "description", "request"]);
    parse_request(&doc.raw("request")).unwrap_or_else(|r| panic!("{rel}: request refused: {r}"))
}

/// A refusal's location is member names and indexes, or nothing:
/// `^$|^([a-z0-9_]+|\*)(\[[0-9]+\])?(\.([a-z0-9_]+|\*)(\[[0-9]+\])?)*$`.
fn location_is_names(at: &str) -> bool {
    at.is_empty()
        || at.split('.').all(|seg| {
            let (name, idx) = match seg.find('[') {
                Some(i) => (&seg[..i], Some(&seg[i..])),
                None => (seg, None),
            };
            let name_ok = name == "*"
                || (!name.is_empty()
                    && name
                        .bytes()
                        .all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || c == b'_'));
            let idx_ok = idx.is_none_or(|s| {
                s.len() > 2
                    && s.ends_with(']')
                    && s[1..s.len() - 1].bytes().all(|c| c.is_ascii_digit())
            });
            name_ok && idx_ok
        })
}

/// Fails with every message in `failures`, one per line: a fixture run
/// reports each fixture it disagrees with, not only the first.
fn report(failures: &[String]) {
    assert!(
        failures.is_empty(),
        "{} fixture check(s) failed:\n{}",
        failures.len(),
        failures.join("\n")
    );
}

fn answer_accept_fixtures(c: &Contract) {
    let mut failures = Vec::new();
    for rel in json_files(c, "fixtures/answers/accept") {
        let f = AnswerFixture::load(c, &rel);
        assert_eq!(f.result, "accepted", "{rel}: expect.result in accept/");
        let req = f.request();
        let body = f.body(FIXTURE_REQUEST_ID);
        if let Err(r) = f.judge(&body, &req) {
            failures.push(format!(
                "{rel}: refused under {} ({r}); want accepted",
                r.rule
            ));
            continue;
        }
        // As its source sent it (gate values still in place), its own
        // encoding is accepted and decodes to the same answer.
        let a = match parse_answer(&body, Some(&req)) {
            Ok(a) => a,
            Err(r) => {
                failures.push(format!("{rel}: the source's view refuses it: {r}"));
                continue;
            }
        };
        match parse_answer(&a.to_json(), Some(&req)) {
            Ok(again) if again == a => {}
            Ok(_) => failures.push(format!("{rel}: round trip changed the answer")),
            Err(r) => failures.push(format!("{rel}: its own encoding is refused: {r}")),
        }
    }
    report(&failures);
}

fn answer_refuse_fixtures(c: &Contract) {
    let rules = answer_rules(c.version);
    let mut covered = HashSet::new();
    let mut failures = Vec::new();
    for rel in json_files(c, "fixtures/answers/refuse") {
        let f = AnswerFixture::load(c, &rel);
        assert_eq!(f.result, "refused", "{rel}: expect.result in refuse/");
        let name = f.rule.clone().unwrap();
        let rule = Rule::from_name(&name)
            .filter(|r| rules.contains(r))
            .unwrap_or_else(|| {
                panic!(
                    "{rel}: expect.rule {name:?} is not a v{} answer rule",
                    c.version
                )
            });
        covered.insert(rule);
        assert_eq!(
            f.status,
            Some(usize::from(rule.status())),
            "{rel}: status is not {rule}'s"
        );
        match f.judge(&f.body(FIXTURE_REQUEST_ID), &f.request()) {
            Ok(_) => failures.push(format!("{rel}: accepted; want refused under {rule}")),
            Err(r) if r.rule != rule => failures.push(format!(
                "{rel}: refused under {} ({r}); want {rule}",
                r.rule
            )),
            Err(r) if !location_is_names(&r.at) => failures.push(format!(
                "{rel}: location {:?} is not member names and indexes",
                r.at
            )),
            Err(_) => {}
        }
    }
    for &rule in rules {
        // body_too_large is generated (contract_body_too_large), and an
        // echoed credential exists only on the hosted transport.
        if rule != Rule::BodyTooLarge && rule != Rule::EchoesCredential && !covered.contains(&rule)
        {
            failures.push(format!("no refuse fixture for {rule}"));
        }
    }
    report(&failures);
}

/// Every answer fixture posted to another request id, as a live harness
/// posts it, is judged as it is for the fixtures' own.
fn fixtures_answer_any_request(c: &Contract) {
    const OTHER: &str = "00112233445566778899aabbccddeeff";
    let mut failures = Vec::new();
    for dir in ["fixtures/answers/accept", "fixtures/answers/refuse"] {
        for rel in json_files(c, dir) {
            let f = AnswerFixture::load(c, &rel);
            let mut req = f.request();
            req.id = OTHER.to_string();
            let got = match f.judge(&f.body(OTHER), &req).map(|_| ()) {
                Ok(()) => "accepted".to_string(),
                Err(r) => r.rule.as_str().to_string(),
            };
            let want = f.rule.clone().unwrap_or_else(|| "accepted".into());
            if got != want {
                failures.push(format!("{rel} posted to {OTHER}: {got}, want {want}"));
            }
        }
    }
    report(&failures);
}

fn body_too_large(c: &Contract) {
    // A request of the contract's own version (v3's folder also holds v2
    // requests, for its cross-version fixtures).
    let req = json_files(c, "fixtures/requests")
        .iter()
        .map(|rel| load_request(c, rel))
        .find(|r| r.version == c.version && r.id == FIXTURE_REQUEST_ID)
        .expect("a request of the contract's version with the fixtures' id");
    let mut body = format!(
        "{{\"version\":{},\"id\":\"{FIXTURE_REQUEST_ID}\",\"items\":[],\"problems\":[],\"x\":\"",
        c.version
    )
    .into_bytes();
    body.extend(std::iter::repeat_n(b'a', crate::limits::MAX_BODY_BYTES));
    body.extend_from_slice(b"\"}");
    let r = parse_answer(&body, Some(&req)).unwrap_err();
    assert_eq!((r.rule, r.rule.status()), (Rule::BodyTooLarge, 413));
    body.truncate(crate::limits::MAX_BODY_BYTES);
    assert_eq!(
        parse_answer(&body, Some(&req)).unwrap_err().rule,
        Rule::NotJson
    );
}

fn request_fixtures(c: &Contract) {
    let mut own = 0;
    for rel in json_files(c, "fixtures/requests") {
        let req = load_request(c, &rel);
        assert!(valid_id(&req.id), "{rel}");
        assert!(
            req.version <= c.version,
            "{rel}: a request of a later version"
        );
        own += usize::from(req.version == c.version);
    }
    assert!(own > 0, "no request of version {}", c.version);
}

fn record_fixture(c: &Contract, rel: &str) -> (FixtureDoc, Vec<u8>, String, Option<String>) {
    let doc = FixtureDoc::load(
        c,
        rel,
        &["name", "description", "record", "record_text", "expect"],
    );
    let body = match (doc.get("record"), doc.get("record_text")) {
        (Some(_), None) => doc.raw("record"),
        (None, Some(_)) => doc.str("record_text").into_bytes(),
        _ => panic!("{rel}: exactly one of record and record_text"),
    };
    let expect = doc
        .get("expect")
        .unwrap_or_else(|| panic!("{rel}: no expect"));
    strict(expect, &["result", "rule"], rel);
    let result = expect.get("result").expect("expect.result").text.clone();
    let rule = expect.get("rule").map(|n| n.text.clone());
    (doc, body, result, rule)
}

fn record_accept_fixtures(c: &Contract) {
    let mut seen = HashSet::new();
    let mut failures = Vec::new();
    for rel in json_files(c, "fixtures/records/accept") {
        let (_, body, result, rule) = record_fixture(c, &rel);
        assert!(
            result == "accepted" && rule.is_none(),
            "{rel}: expect in accept/"
        );
        match parse_record(&body) {
            Ok(rec) => {
                seen.insert(rec.state.as_str());
            }
            Err(r) => failures.push(format!(
                "{rel}: refused under {} ({r}); want accepted",
                r.rule
            )),
        }
    }
    for s in State::ALL {
        if !seen.contains(s.as_str()) {
            failures.push(format!("no record fixture in state {}", s.as_str()));
        }
    }
    report(&failures);
}

fn record_refuse_fixtures(c: &Contract) {
    let mut covered = HashSet::new();
    let mut failures = Vec::new();
    for rel in json_files(c, "fixtures/records/refuse") {
        let (_, body, result, rule) = record_fixture(c, &rel);
        assert_eq!(result, "refused", "{rel}");
        let name = rule.unwrap_or_else(|| panic!("{rel}: no rule"));
        let rule = Rule::from_name(&name)
            .filter(|r| answer_rules(c.version).contains(r) || RECORD_RULES.contains(r))
            .unwrap_or_else(|| panic!("{rel}: expect.rule {name:?} is not a rule"));
        covered.insert(rule);
        match parse_record(&body) {
            Ok(_) => failures.push(format!("{rel}: accepted; want refused under {rule}")),
            Err(r) if r.rule != rule => failures.push(format!(
                "{rel}: refused under {} ({r}); want {rule}",
                r.rule
            )),
            Err(r) if !location_is_names(&r.at) => {
                failures.push(format!("{rel}: location {:?}", r.at))
            }
            Err(_) => {}
        }
    }
    for rule in RECORD_RULES {
        if !covered.contains(&rule) {
            failures.push(format!("no record refuse fixture for {rule}"));
        }
    }
    report(&failures);
}

/// The version a server gives a stream whose `GET` carried `values` of
/// `X-Shed-Delivery-Versions` (P-B): v3 when there is exactly one line, a
/// comma list of 1 to 16 numbers of 1 to 3 digits (no leading zero), no
/// spaces, no number twice, at most 64 bytes, naming 3; anything else is v2.
fn negotiated(values: &[String]) -> u32 {
    let [v] = values else { return VERSION };
    let nums: Vec<&str> = v.split(',').collect();
    let well_formed = v.len() <= 64
        && nums.len() <= 16
        && nums.iter().all(|n| {
            (1..=3).contains(&n.len())
                && !n.starts_with('0')
                && n.bytes().all(|c| c.is_ascii_digit())
        })
        && nums.iter().collect::<HashSet<_>>().len() == nums.len();
    if well_formed && nums.contains(&"3") {
        VERSION_3
    } else {
        VERSION
    }
}

/// The body of a v3 stream refused for its version (426).
const VERSION_REFUSAL_CODE: &str = "DELIVERY_VERSION_UNSUPPORTED";
const VERSION_REFUSAL_MESSAGE: &str =
    "this server speaks delivery version 3 only: upgrade the shed app to v0.15 or later";

/// A v3 transcript of a stream refused for its version: 426, its two
/// headers exactly (`Content-Type: application/json`, `Cache-Control:
/// no-store`), the error body, no chunk and no request expected. Nothing
/// of it is read as a stream.
fn refused_transcript(rel: &str, doc: &FixtureDoc) {
    let resp = doc.get("response").expect("response");
    strict(resp, &["status", "headers", "body"], rel);
    assert_eq!(
        number(resp.get("status").expect("status"), "status"),
        426,
        "{rel}: a stream that is not given v3 is refused"
    );
    let h: BTreeMap<&str, &str> = resp
        .get("headers")
        .expect("headers")
        .members
        .iter()
        .map(|(k, v)| (k.as_str(), v.text.as_str()))
        .collect();
    assert_eq!(
        h,
        BTreeMap::from([
            ("Cache-Control", "no-store"),
            ("Content-Type", "application/json")
        ]),
        "{rel}: a refused stream's headers"
    );
    let body = resp.get("body").expect("a refused stream's body");
    strict(body, &["error"], rel);
    let err = body.get("error").expect("body.error");
    strict(err, &["code", "message"], rel);
    assert_eq!(
        err.get("code").map(|n| n.text.as_str()),
        Some(VERSION_REFUSAL_CODE),
        "{rel}: code"
    );
    assert_eq!(
        err.get("message").map(|n| n.text.as_str()),
        Some(VERSION_REFUSAL_MESSAGE),
        "{rel}: message"
    );
    assert!(
        doc.get("chunks").expect("chunks").elems.is_empty(),
        "{rel}: a refused stream has no chunk"
    );
    let expect = doc.get("expect").expect("expect");
    strict(expect, &["requests"], rel);
    assert!(
        expect.get("requests").expect("requests").elems.is_empty(),
        "{rel}: a refused stream carries no request"
    );
}

/// Each transcript is read as a source reads a stream: the response's
/// status and headers (three; four on a v3 stream, the fourth
/// `X-Shed-Delivery-Version: 3`, which is what a source takes a v3 stream
/// by), then its chunks in time order through the event reader, whole and
/// split into single bytes; the requests read are the ones `expect` names,
/// in order, and each is in the version the stream was given (P-D: a v3
/// request only on a stream negotiated to v3). In v3 a stream that does
/// not name 3 is not given a version: it is refused (`refused_transcript`).
fn stream_transcripts(c: &Contract) {
    let mut allowed = vec!["name", "description", "response", "chunks", "expect"];
    if c.v3() {
        allowed.push("request");
    }
    for rel in json_files(c, "fixtures/stream") {
        let doc = FixtureDoc::load(c, &rel, &allowed);
        // The request's headers, each name with its lines.
        let mut sent: Vec<String> = Vec::new();
        if let Some(r) = doc.get("request") {
            strict(r, &["headers"], &rel);
            let headers = r.get("headers").expect("request.headers");
            assert_eq!(headers.kind, Kind::Object, "{rel}: request.headers");
            for (name, lines) in &headers.members {
                assert_eq!(lines.kind, Kind::Array, "{rel}: request.headers.{name}");
                if name.eq_ignore_ascii_case(HEADER_VERSIONS) {
                    sent.extend(lines.elems.iter().map(|l| {
                        assert_eq!(l.kind, Kind::String, "{rel}: request.headers.{name}");
                        l.text.clone()
                    }));
                }
            }
        }
        let want_version = if c.v3() { negotiated(&sent) } else { VERSION };
        if c.v3() && want_version != VERSION_3 {
            refused_transcript(&rel, &doc);
            continue;
        }
        let resp = doc.get("response").expect("response");
        strict(resp, &["status", "headers"], &rel);
        assert_eq!(
            number(resp.get("status").expect("status"), "status"),
            200,
            "{rel}"
        );
        let headers = resp.get("headers").expect("headers");
        let h: BTreeMap<&str, &str> = headers
            .members
            .iter()
            .map(|(k, v)| (k.as_str(), v.text.as_str()))
            .collect();
        let v3_stream = h.get(HEADER_VERSION) == Some(&"3");
        assert_eq!(
            v3_stream,
            want_version == VERSION_3,
            "{rel}: the stream's version, by its {HEADER_VERSIONS} {sent:?}"
        );
        assert_eq!(
            h.len(),
            if v3_stream { 4 } else { 3 },
            "{rel}: headers {h:?}"
        );
        assert_eq!(h.get("Content-Type"), Some(&"text/event-stream"), "{rel}");
        assert_eq!(h.get("Cache-Control"), Some(&"no-store"), "{rel}");
        assert!(
            h.get(crate::limits::HEADER_STREAM)
                .is_some_and(|s| valid_id(s)),
            "{rel}: stream id"
        );

        let chunks = doc.get("chunks").expect("chunks");
        let mut texts = Vec::new();
        let mut last = 0;
        for c in &chunks.elems {
            strict(c, &["at_ms", "text"], &rel);
            let at = number(c.get("at_ms").expect("at_ms"), "at_ms");
            assert!(
                at >= last,
                "{rel}: chunk at {at} ms before the one before it"
            );
            last = at;
            texts.push(c.get("text").expect("text").text.clone());
        }
        let expect = doc.get("expect").expect("expect");
        strict(expect, &["requests"], &rel);
        let want: Vec<String> = expect
            .get("requests")
            .expect("requests")
            .elems
            .iter()
            .map(|n| n.text.clone())
            .collect();

        let read = |pieces: Vec<Vec<u8>>| -> Vec<String> {
            let mut r = EventReader::new();
            let mut ids = Vec::new();
            for p in pieces {
                for ev in r.push(&p).unwrap_or_else(|e| panic!("{rel}: {e}")) {
                    match read_event(&ev) {
                        StreamItem::Request(req) => {
                            assert_eq!(
                                req.version, want_version,
                                "{rel}: request {} is v{} on a stream given v{want_version}",
                                req.id, req.version
                            );
                            ids.push(req.id)
                        }
                        other => {
                            panic!("{rel}: an event that is not a readable request: {other:?}")
                        }
                    }
                }
            }
            ids
        };
        let whole: Vec<Vec<u8>> = texts.iter().map(|t| t.as_bytes().to_vec()).collect();
        assert_eq!(read(whole), want, "{rel}: requests by chunk");
        let bytes: Vec<Vec<u8>> = texts
            .concat()
            .into_bytes()
            .into_iter()
            .map(|b| vec![b])
            .collect();
        assert_eq!(read(bytes), want, "{rel}: requests byte by byte");
    }
}

/// v<n>/ against MANIFEST.sha256: every file but the manifest listed with
/// its SHA-256, sorted by path, and nothing else — `sha256sum -c` in a copy.
fn manifest(c: &Contract) {
    let root = c.root();
    let mut files = BTreeMap::new();
    let mut stack = vec![root.clone()];
    while let Some(dir) = stack.pop() {
        for e in fs::read_dir(&dir).unwrap_or_else(|e| panic!("list {}: {e}", dir.display())) {
            let e = e.expect("dir entry");
            let ft = e.file_type().expect("file type");
            let path = e.path();
            if ft.is_dir() {
                stack.push(path);
                continue;
            }
            let rel = path
                .strip_prefix(&root)
                .expect("under the root")
                .components()
                .map(|c| c.as_os_str().to_str().expect("utf-8 path"))
                .collect::<Vec<_>>()
                .join("/");
            if rel == "MANIFEST.sha256" {
                continue;
            }
            assert!(ft.is_file(), "{rel} is not a regular file");
            let sum = Sha256::digest(fs::read(&path).expect("read"));
            files.insert(
                rel,
                sum.iter().map(|b| format!("{b:02x}")).collect::<String>(),
            );
        }
    }
    assert!(!files.is_empty(), "no files under v{}/", c.version);
    let text = fs::read_to_string(root.join("MANIFEST.sha256")).expect("read the manifest");
    assert!(
        text.ends_with('\n'),
        "the manifest does not end with a newline"
    );
    let mut listed = BTreeMap::new();
    let mut order = Vec::new();
    for (i, line) in text.trim_end_matches('\n').split('\n').enumerate() {
        let (sum, path) = line
            .split_once("  ")
            .unwrap_or_else(|| panic!("manifest line {} is not `<sha256>  <path>`", i + 1));
        assert!(
            sum.len() == 64
                && sum
                    .bytes()
                    .all(|c| c.is_ascii_digit() || (b'a'..=b'f').contains(&c))
                && !path.is_empty(),
            "manifest line {} is not `<sha256>  <path>`",
            i + 1
        );
        assert!(
            listed.insert(path.to_string(), sum.to_string()).is_none(),
            "the manifest lists {path} twice"
        );
        order.push(path.to_string());
    }
    let mut sorted = order.clone();
    sorted.sort();
    assert_eq!(order, sorted, "the manifest is not sorted by path");
    for (path, sum) in &files {
        match listed.get(path) {
            None => panic!("{path} is not in the manifest"),
            Some(want) => assert_eq!(want, sum, "{path} changed"),
        }
    }
    for path in listed.keys() {
        assert!(
            files.contains_key(path),
            "the manifest lists {path}, which is missing"
        );
    }
}

/// Each reader as a test of v2 (`contract_<reader>`) and of v3
/// (`contract_v3_<reader>`); v3's run when `v3/` is in the tree, and are
/// reported ignored, naming why, when it is not.
macro_rules! contract_tests {
    ($($reader:ident => $v2:ident, $v3:ident;)*) => {
        $(
            #[test]
            fn $v2() {
                $reader(&V2);
            }

            #[test]
            #[cfg_attr(
                not(contract_v3),
                ignore = "tests/provision-contract/v3/ is not in this tree: the v3 fixtures are not read"
            )]
            fn $v3() {
                assert!(
                    V3.root().is_dir(),
                    "tests/provision-contract/v3/ is not in this tree (rebuild after adding it)"
                );
                $reader(&V3);
            }
        )*
    };
}

contract_tests! {
    answer_accept_fixtures => contract_answer_accept_fixtures, contract_v3_answer_accept_fixtures;
    answer_refuse_fixtures => contract_answer_refuse_fixtures, contract_v3_answer_refuse_fixtures;
    fixtures_answer_any_request => contract_fixtures_answer_any_request, contract_v3_fixtures_answer_any_request;
    body_too_large => contract_body_too_large, contract_v3_body_too_large;
    request_fixtures => contract_request_fixtures, contract_v3_request_fixtures;
    record_accept_fixtures => contract_record_accept_fixtures, contract_v3_record_accept_fixtures;
    record_refuse_fixtures => contract_record_refuse_fixtures, contract_v3_record_refuse_fixtures;
    stream_transcripts => contract_stream_transcripts, contract_v3_stream_transcripts;
    manifest => contract_manifest, contract_v3_manifest;
}

/// The stream negotiation the transcripts are held to (P-B), on its own.
#[test]
fn contract_versions_header_negotiates() {
    let v = |lines: &[&str]| negotiated(&lines.iter().map(|s| s.to_string()).collect::<Vec<_>>());
    assert_eq!(v(&["2,3"]), VERSION_3);
    assert_eq!(v(&["3"]), VERSION_3);
    assert_eq!(v(&["3,999,2"]), VERSION_3);
    for v2 in [
        &[][..],
        &[""],
        &["2"],
        &["2,3", "2,3"],
        &["2, 3"],
        &["2,3,3"],
        &["03"],
        &["3,1000"],
        &["x,3"],
        &["2;3"],
    ] {
        assert_eq!(v(v2), VERSION, "{v2:?}");
    }
    let long = (1..=16)
        .map(|n| (n + 100).to_string())
        .collect::<Vec<_>>()
        .join(",");
    assert_eq!(v(&[&format!("{long},3")]), VERSION);
}

/// A folder removed when dropped.
struct TempFolder(PathBuf);

impl Drop for TempFolder {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

fn copy_tree(from: &Path, to: &Path) {
    fs::create_dir_all(to).expect("mkdir");
    for e in fs::read_dir(from).expect("list") {
        let e = e.expect("entry");
        let dest = to.join(e.file_name());
        if e.file_type().expect("type").is_dir() {
            copy_tree(&e.path(), &dest);
        } else {
            fs::copy(e.path(), dest).expect("copy");
        }
    }
}

/// The v3 readers, over a v3 folder made here (v2's fixtures but `hosted/`
/// and `stream/`, the v3 cases of `answer_v3_tests` as answer fixtures, a
/// v3 request, and a negotiated transcript and refused (426) ones, under a
/// manifest), hold the v3 fixture language: `placeholders`,
/// `request.headers`, four response headers on a v3 stream, and a refused
/// stream's 426. What `tests/provision-contract/v3/` will be read
/// by, run before it exists.
#[test]
fn contract_v3_readers_read_a_v3_folder() {
    use crate::answer_v3_tests::{cases, request_json, P};
    let nanos = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_nanos();
    let tmp = TempFolder(
        std::env::temp_dir().join(format!("shed-provision-v3-{}-{nanos}", std::process::id())),
    );
    let root = tmp.0.join("v3");
    let f = root.join("fixtures");
    // v2's streams are not copied: in v3 a stream that does not name 3 is
    // refused, and the transcripts below are v3's.
    for dir in ["answers", "records", "requests"] {
        copy_tree(&V2.root().join("fixtures").join(dir), &f.join(dir));
    }
    fs::create_dir_all(f.join("stream")).expect("mkdir");
    let write = |rel: &str, text: String| fs::write(f.join(rel), text).expect("write");
    write(
        "requests/v3-create-repo.json",
        format!(
            "{{\"name\":\"v3-create-repo\",\"description\":\"A v3 request.\",\"request\":{}}}\n",
            request_json(3)
        ),
    );
    for c in cases() {
        let (dir, expect) = match c.want {
            None => ("accept", "{\"result\":\"accepted\"}".to_string()),
            Some(r) => (
                "refuse",
                format!(
                    "{{\"result\":\"refused\",\"status\":{},\"rule\":\"{r}\"}}",
                    r.status()
                ),
            ),
        };
        let request = if c.request == 3 {
            "v3-create-repo"
        } else {
            "create-repo"
        };
        let placeholders = if c.name == "gate-accepted" {
            format!(",\"placeholders\":{{\"github\":\"{P}\"}}")
        } else {
            String::new()
        };
        write(
            &format!("answers/{dir}/{}.json", c.name),
            format!(
                "{{\"name\":\"{}\",\"description\":\"A v3 case.\",\"request\":\"{request}\",\"answer\":{}{placeholders},\"expect\":{expect}}}\n",
                c.name, c.body
            ),
        );
    }
    let event = |version: u32| {
        format!(
            "event: request\ndata: {}\n\n",
            request_json(version).replace('"', "\\\"")
        )
    };
    let transcript = |name: &str, sent: &str, v3: bool, version: u32| {
        let echo = if v3 {
            ",\"X-Shed-Delivery-Version\":\"3\""
        } else {
            ""
        };
        format!(
            "{{\"name\":\"{name}\",\"description\":\"A v3 transcript.\",\"request\":{{\"headers\":{{\"X-Shed-Delivery-Versions\":{sent}}}}},\"response\":{{\"status\":200,\"headers\":{{\"Content-Type\":\"text/event-stream\",\"Cache-Control\":\"no-store\",\"X-Shed-Delivery-Stream\":\"a1b2c3d4e5f60718293a4b5c6d7e8f90\"{echo}}}}},\"chunks\":[{{\"at_ms\":0,\"text\":\"{}\"}}],\"expect\":{{\"requests\":[\"{FIXTURE_REQUEST_ID}\"]}}}}\n",
            event(version).replace('\n', "\\n")
        )
    };
    // A refused stream's transcript, with chunks or not.
    let refused = |name: &str, sent: &str, chunks: &str| {
        format!(
            "{{\"name\":\"{name}\",\"description\":\"A refused v3 transcript.\",\"request\":{{\"headers\":{{\"X-Shed-Delivery-Versions\":{sent}}}}},\"response\":{{\"status\":426,\"headers\":{{\"Content-Type\":\"application/json\",\"Cache-Control\":\"no-store\"}},\"body\":{{\"error\":{{\"code\":\"{VERSION_REFUSAL_CODE}\",\"message\":\"{VERSION_REFUSAL_MESSAGE}\"}}}}}},\"chunks\":[{chunks}],\"expect\":{{\"requests\":[]}}}}\n"
        )
    };
    write(
        "stream/v3-negotiated.json",
        transcript("v3-negotiated", "[\"2,3\"]", true, VERSION_3),
    );
    for (name, sent) in [
        ("v3-duplicated", "[\"2,3\",\"2,3\"]"),
        ("v3-malformed", "[\"2, 3\"]"),
        ("v3-without-3", "[\"2,4\"]"),
    ] {
        write(&format!("stream/{name}.json"), refused(name, sent, ""));
    }
    // The manifest, as the contract's own is made.
    let mut files = BTreeMap::new();
    let mut stack = vec![root.clone()];
    while let Some(dir) = stack.pop() {
        for e in fs::read_dir(&dir).unwrap() {
            let e = e.unwrap();
            if e.file_type().unwrap().is_dir() {
                stack.push(e.path());
                continue;
            }
            let rel = e
                .path()
                .strip_prefix(&root)
                .unwrap()
                .to_str()
                .unwrap()
                .replace('\\', "/");
            let sum = Sha256::digest(fs::read(e.path()).unwrap());
            files.insert(
                rel,
                sum.iter().map(|b| format!("{b:02x}")).collect::<String>(),
            );
        }
    }
    let listed: String = files.iter().map(|(p, s)| format!("{s}  {p}\n")).collect();
    fs::write(root.join("MANIFEST.sha256"), listed).unwrap();

    let v3 = Contract {
        version: VERSION_3,
        folder: Some(root),
    };
    answer_accept_fixtures(&v3);
    answer_refuse_fixtures(&v3);
    fixtures_answer_any_request(&v3);
    body_too_large(&v3);
    request_fixtures(&v3);
    record_accept_fixtures(&v3);
    record_refuse_fixtures(&v3);
    stream_transcripts(&v3);
    manifest(&v3);

    // A stream that does not name 3 given a 200 and a request, and a
    // refused one with a chunk, are caught.
    for (what, text) in [
        (
            "a 200 to a stream that does not name 3",
            transcript("v3-duplicated", "[\"2,3\",\"2,3\"]", false, VERSION_3),
        ),
        (
            "a refused stream with a chunk",
            refused(
                "v3-duplicated",
                "[\"2,3\",\"2,3\"]",
                "{\"at_ms\":0,\"text\":\": keepalive\\n\"}",
            ),
        ),
    ] {
        let bad = tmp.0.join("bad");
        fs::create_dir_all(bad.join("fixtures/stream")).unwrap();
        fs::write(bad.join("fixtures/stream/v3-duplicated.json"), text).unwrap();
        let bad = Contract {
            version: VERSION_3,
            folder: Some(bad),
        };
        let caught =
            std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| stream_transcripts(&bad)));
        assert!(caught.is_err(), "{what} was let through");
    }
}
