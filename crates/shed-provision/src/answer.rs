//! The answer (`CONTRACT.md`, section 2): what a source sends for one
//! request, its items and problems, and every rule that judges it, in the
//! contract's order (`internal/delivery/answer.go`).

use base64::Engine as _;

use crate::gate::{
    across_refusal, forms_of, holds_any_value, raw_rule_rule, GateCredential, GateRule, GateScheme,
};
use crate::json::{
    check_members_in, check_types, index, join, parse_document_in, write_string, Kind, Names, Node,
};
use crate::limits::{
    HOME_DIR, MAX_BODY_BYTES, MAX_ENV_FILE_BYTES, MAX_FILE_BYTES, MAX_GATE_CREDENTIALS,
    MAX_GATE_RULES, MAX_ITEMS, MAX_MESSAGE_BYTES, MAX_PROBLEMS, MAX_PROJECT_DIR_BYTES,
    MAX_TOTAL_FILE_BYTES, MAX_VALUE_BYTES, PLACEHOLDER_PREFIX, VERSION, VERSION_3,
};
use crate::request::Request;
use crate::rules::{Refusal, Rule};
use crate::substitute::{substitute_text, Substituted};
use crate::text::{
    bounded_text, canonical_absolute, check_path, check_value, check_variable, printable,
    refused_home_target, valid_fingerprint, valid_id, valid_name, valid_time,
};

/// An item's kind.
#[derive(Debug, Clone, Copy, PartialEq, Eq, serde::Serialize)]
#[serde(rename_all = "snake_case")]
pub enum ItemKind {
    /// A file.
    File,
    /// An env variable.
    Env,
}

impl ItemKind {
    /// The kind as the contract writes it.
    pub fn as_str(self) -> &'static str {
        match self {
            ItemKind::File => "file",
            ItemKind::Env => "env",
        }
    }
}

/// The directory a file item's path is relative to.
#[derive(Debug, Clone, Copy, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Base {
    /// The shed user's home directory.
    Home,
    /// The project directory (stage 2 only).
    Project,
}

impl Base {
    /// The base as the contract writes it.
    pub fn as_str(self) -> &'static str {
        match self {
            Base::Home => "home",
            Base::Project => "project",
        }
    }
}

/// A file item's mode.
#[derive(Debug, Clone, Copy, PartialEq, Eq, serde::Serialize)]
pub enum Mode {
    /// `0400`
    #[serde(rename = "0400")]
    M0400,
    /// `0600`
    #[serde(rename = "0600")]
    M0600,
    /// `0644`: a public key only, by the providers' convention.
    #[serde(rename = "0644")]
    M0644,
}

impl Mode {
    /// The mode as the contract writes it.
    pub fn as_str(self) -> &'static str {
        match self {
            Mode::M0400 => "0400",
            Mode::M0600 => "0600",
            Mode::M0644 => "0644",
        }
    }

    /// The mode written `s`, if it is one the contract allows.
    pub fn from_name(s: &str) -> Option<Mode> {
        match s {
            "0400" => Some(Mode::M0400),
            "0600" => Some(Mode::M0600),
            "0644" => Some(Mode::M0644),
            _ => None,
        }
    }
}

/// The stage a file item is written at.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, serde::Serialize)]
pub enum Stage {
    /// Before the clone.
    #[serde(rename = "1")]
    One,
    /// After the clone.
    #[serde(rename = "2")]
    Two,
}

impl Stage {
    /// The stage as a number.
    pub fn number(self) -> u8 {
        match self {
            Stage::One => 1,
            Stage::Two => 2,
        }
    }
}

/// A file item's own members. Its `Debug` shows the content's length,
/// never the content.
#[derive(Clone, PartialEq, Eq)]
pub struct FileItem {
    /// `1` or `2`; a `project` base is stage 2 only.
    pub stage: Stage,
    /// What `path` is relative to.
    pub base: Base,
    /// Relative and canonical (the path rules).
    pub path: String,
    /// The file's mode.
    pub mode: Mode,
    /// The decoded content.
    pub content: Vec<u8>,
}

/// An env item's own members. An env item is written at stage 1. Its
/// `Debug` shows the value's length, never the value.
#[derive(Clone, PartialEq, Eq)]
pub struct EnvItem {
    /// `[A-Z_][A-Z0-9_]{0,127}`, not refused.
    pub variable: String,
    /// 1 to 8,192 bytes of printable characters, no space at either end,
    /// used byte for byte.
    pub value: String,
}

impl std::fmt::Debug for FileItem {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("FileItem")
            .field("stage", &self.stage)
            .field("base", &self.base)
            .field("path", &self.path)
            .field("mode", &self.mode)
            .field("content", &format_args!("<{} bytes>", self.content.len()))
            .finish()
    }
}

impl std::fmt::Debug for EnvItem {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("EnvItem")
            .field("variable", &self.variable)
            .field("value", &format_args!("<{} bytes>", self.value.len()))
            .finish()
    }
}

/// What an item writes.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ItemBody {
    /// A file.
    File(FileItem),
    /// An env variable.
    Env(EnvItem),
}

/// One thing to write into the shed.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Item {
    /// Unique in the answer, `[a-z0-9][a-z0-9._-]{0,63}`.
    pub name: String,
    /// The provider that made it, same alphabet.
    pub provider: String,
    /// The file or the variable.
    pub body: ItemBody,
    /// 1 to 64 of `[A-Za-z0-9_-]`, chosen by the source.
    pub fingerprint: String,
    /// A time after which the item is stale.
    pub expires_at: Option<String>,
}

impl Item {
    /// The item's kind.
    pub fn kind(&self) -> ItemKind {
        match self.body {
            ItemBody::File(_) => ItemKind::File,
            ItemBody::Env(_) => ItemKind::Env,
        }
    }

    /// The stage it is written at: an env item's is 1.
    pub fn stage(&self) -> Stage {
        match &self.body {
            ItemBody::File(f) => f.stage,
            ItemBody::Env(_) => Stage::One,
        }
    }

    /// What it writes: a file's base-relative path, or a variable.
    pub fn target(&self) -> &str {
        match &self.body {
            ItemBody::File(f) => &f.path,
            ItemBody::Env(e) => &e.variable,
        }
    }

    /// The size of what it carries: a file's decoded content, or an env
    /// value's bytes.
    pub fn size(&self) -> usize {
        match &self.body {
            ItemBody::File(f) => f.content.len(),
            ItemBody::Env(e) => e.value.len(),
        }
    }
}

/// The closed list of a problem's code.
#[derive(Debug, Clone, Copy, PartialEq, Eq, serde::Serialize)]
#[serde(rename_all = "snake_case")]
pub enum ProblemCode {
    /// The provider needs something the person has not set.
    MissingInput,
    /// An input exists but could not be read.
    Unreadable,
    /// The provider's tool is not signed in.
    SignedOut,
    /// A key has a passphrase, and keys with one are not delivered.
    PassphraseProtected,
    /// Two providers produced the same target, and neither was delivered.
    Conflict,
    /// A command the provider runs failed.
    CommandFailed,
    /// The provider ran out of the request's time.
    TimedOut,
    /// What the provider holds has itself expired.
    Expired,
}

impl ProblemCode {
    /// Every code, in the contract's order.
    pub const ALL: [ProblemCode; 8] = [
        ProblemCode::MissingInput,
        ProblemCode::Unreadable,
        ProblemCode::SignedOut,
        ProblemCode::PassphraseProtected,
        ProblemCode::Conflict,
        ProblemCode::CommandFailed,
        ProblemCode::TimedOut,
        ProblemCode::Expired,
    ];

    /// The code as the contract writes it.
    pub fn as_str(self) -> &'static str {
        match self {
            ProblemCode::MissingInput => "missing_input",
            ProblemCode::Unreadable => "unreadable",
            ProblemCode::SignedOut => "signed_out",
            ProblemCode::PassphraseProtected => "passphrase_protected",
            ProblemCode::Conflict => "conflict",
            ProblemCode::CommandFailed => "command_failed",
            ProblemCode::TimedOut => "timed_out",
            ProblemCode::Expired => "expired",
        }
    }

    /// The code written `s`, if there is one.
    pub fn from_name(s: &str) -> Option<ProblemCode> {
        ProblemCode::ALL.into_iter().find(|c| c.as_str() == s)
    }
}

/// Something a provider could not deliver, and why. The message is for
/// people, at most 256 printable bytes, and never holds a value.
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize)]
pub struct Problem {
    /// The provider, item-name alphabet.
    pub provider: String,
    /// What went wrong.
    pub code: ProblemCode,
    /// For people.
    pub message: String,
}

/// What a source sends for one request.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Answer {
    /// The contract version it is in: always the request's.
    pub version: u32,
    /// The id of the request it answers.
    pub id: String,
    /// At most 64 items.
    pub items: Vec<Item>,
    /// At most 16 problems.
    pub problems: Vec<Problem>,
    /// v3 only: at most 64 gate credentials, which the server binds at the
    /// shed's gate. Never written in a v2 answer.
    pub gate: Vec<GateCredential>,
}

impl Answer {
    /// An answer in `request`'s version with no item, no gate credential and
    /// `problems`.
    pub fn empty(request: &Request, problems: Vec<Problem>) -> Answer {
        Answer {
            version: request.version,
            id: request.id.clone(),
            items: Vec::new(),
            problems,
            gate: Vec::new(),
        }
    }

    /// The answer's wire form: compact JSON, each item with the members of
    /// its kind only, content as padded standard base64; `gate` only in a
    /// v3 answer that has gate credentials.
    pub fn to_json(&self) -> Vec<u8> {
        self.encode(false)
    }

    /// The values encoding (plan 048, Z3): [`Answer::to_json`]'s bytes with
    /// `gate` always written, `[]` when there are no gate credentials. An
    /// answer to a hosted values request is encoded with it, so a `200`
    /// without the member is never an answer that released nothing.
    pub fn to_json_values(&self) -> Vec<u8> {
        self.encode(true)
    }

    /// The wire form; `gate_always` writes `gate` even when it is empty.
    fn encode(&self, gate_always: bool) -> Vec<u8> {
        let mut out = String::with_capacity(
            256 + self
                .items
                .iter()
                .map(|i| i.size() * 4 / 3 + 200)
                .sum::<usize>(),
        );
        out.push_str("{\"version\":");
        out.push_str(&self.version.to_string());
        out.push_str(",\"id\":");
        write_string(&mut out, &self.id);
        out.push_str(",\"items\":[");
        for (i, it) in self.items.iter().enumerate() {
            if i > 0 {
                out.push(',');
            }
            write_item(&mut out, it);
        }
        out.push_str("],\"problems\":[");
        for (i, p) in self.problems.iter().enumerate() {
            if i > 0 {
                out.push(',');
            }
            out.push_str("{\"provider\":");
            write_string(&mut out, &p.provider);
            out.push_str(",\"code\":");
            write_string(&mut out, p.code.as_str());
            out.push_str(",\"message\":");
            write_string(&mut out, &p.message);
            out.push('}');
        }
        out.push(']');
        if gate_always || (self.version >= VERSION_3 && !self.gate.is_empty()) {
            out.push_str(",\"gate\":[");
            for (i, c) in self.gate.iter().enumerate() {
                if i > 0 {
                    out.push(',');
                }
                write_credential(&mut out, c);
            }
            out.push(']');
        }
        out.push('}');
        out.into_bytes()
    }

    /// Holds the answer to the contract against `request`: it is encoded
    /// and parsed as the server would parse it.
    pub fn validate(&self, request: &Request) -> Result<(), Refusal> {
        parse_answer(&self.to_json(), Some(request)).map(|_| ())
    }
}

fn write_credential(out: &mut String, c: &GateCredential) {
    out.push_str("{\"name\":");
    write_string(out, &c.name);
    out.push_str(",\"value\":");
    write_string(out, &c.value);
    out.push_str(",\"rules\":[");
    for (i, r) in c.rules.iter().enumerate() {
        if i > 0 {
            out.push(',');
        }
        out.push_str("{\"host\":");
        write_string(out, &r.host);
        out.push_str(",\"header\":");
        write_string(out, &r.header);
        out.push_str(",\"scheme\":");
        write_string(out, r.scheme.as_str());
        if let Some(u) = &r.username {
            out.push_str(",\"username\":");
            write_string(out, u);
        }
        out.push('}');
    }
    out.push_str("]}");
}

fn write_item(out: &mut String, it: &Item) {
    let field = |out: &mut String, name: &str, first: bool| {
        if !first {
            out.push(',');
        }
        write_string(out, name);
        out.push(':');
    };
    out.push('{');
    field(out, "name", true);
    write_string(out, &it.name);
    field(out, "provider", false);
    write_string(out, &it.provider);
    field(out, "kind", false);
    write_string(out, it.kind().as_str());
    match &it.body {
        ItemBody::File(f) => {
            field(out, "stage", false);
            out.push_str(if f.stage == Stage::One { "1" } else { "2" });
            field(out, "base", false);
            write_string(out, f.base.as_str());
            field(out, "path", false);
            write_string(out, &f.path);
            field(out, "mode", false);
            write_string(out, f.mode.as_str());
            field(out, "content", false);
            write_string(
                out,
                &base64::engine::general_purpose::STANDARD.encode(&f.content),
            );
        }
        ItemBody::Env(e) => {
            field(out, "variable", false);
            write_string(out, &e.variable);
            field(out, "value", false);
            write_string(out, &e.value);
        }
    }
    field(out, "fingerprint", false);
    write_string(out, &it.fingerprint);
    if let Some(t) = &it.expires_at {
        field(out, "expires_at", false);
        write_string(out, t);
    }
    out.push('}');
}

const ANSWER_MEMBERS: &[&str] = &["version", "id", "items", "problems"];
const ANSWER_MEMBERS_V3: &[&str] = &["version", "id", "items", "problems", "gate"];
const ANSWER_TYPES: &[(&str, Kind)] = &[
    ("version", Kind::Number),
    ("id", Kind::String),
    ("items", Kind::Array),
    ("problems", Kind::Array),
    ("gate", Kind::Array),
];
const CREDENTIAL_MEMBERS: &[&str] = &["name", "value", "rules"];
const CREDENTIAL_TYPES: &[(&str, Kind)] = &[
    ("name", Kind::String),
    ("value", Kind::String),
    ("rules", Kind::Array),
];
const GATE_RULE_MEMBERS: &[&str] = &["host", "header", "scheme", "username"];
const GATE_RULE_REQUIRED: &[&str] = &["host", "header", "scheme"];
const GATE_RULE_TYPES: &[(&str, Kind)] = &[
    ("host", Kind::String),
    ("header", Kind::String),
    ("scheme", Kind::String),
    ("username", Kind::String),
];
const ITEM_FILE: &[&str] = &["stage", "base", "path", "mode", "content"];
const ITEM_ENV: &[&str] = &["variable", "value"];
const ITEM_ALL: &[&str] = &[
    "name",
    "provider",
    "kind",
    "fingerprint",
    "expires_at",
    "stage",
    "base",
    "path",
    "mode",
    "content",
    "variable",
    "value",
];
const ITEM_COMMON_REQUIRED: &[&str] = &["name", "provider", "kind", "fingerprint"];
const ITEM_TYPES: &[(&str, Kind)] = &[
    ("name", Kind::String),
    ("provider", Kind::String),
    ("kind", Kind::String),
    ("fingerprint", Kind::String),
    ("expires_at", Kind::String),
    ("stage", Kind::Number),
    ("base", Kind::String),
    ("path", Kind::String),
    ("mode", Kind::String),
    ("content", Kind::String),
    ("variable", Kind::String),
    ("value", Kind::String),
];
const PROBLEM_MEMBERS: &[&str] = &["provider", "code", "message"];
const PROBLEM_TYPES: &[(&str, Kind)] = &[
    ("provider", Kind::String),
    ("code", Kind::String),
    ("message", Kind::String),
];

/// Decodes `body` as an answer to `request` and applies every rule of the
/// contract, in the contract's order, returning the answer or the first
/// rule broken. One bad item refuses the whole answer.
///
/// The answer is judged against its request: its version (an answer is in
/// its request's version: a v2 request's answer has no `gate`, and an
/// answer claiming another version is `unsupported_version`), its id, and
/// the shed's project directory, which places every `base: project` item at
/// an absolute path so that the target rules (refused, duplicate and nested
/// targets) see where each file really lands, across both bases. With no
/// request, the answer is judged as v2's and its id, which must still be
/// well formed, matches nothing (`id_mismatch`).
///
/// This is the answer as its source sends it: a v3 answer's gate values are
/// still in its items. The server's judgement, which first puts the shed's
/// placeholders in their place, is [`judge_answer`].
pub fn parse_answer(body: &[u8], request: Option<&Request>) -> Result<Answer, Refusal> {
    let (version, request_id, project_dir) = match request {
        Some(r) => (r.version, r.id.as_str(), r.shed.project_dir.as_deref()),
        None => (VERSION, "", None),
    };
    // The placement below is lexical, so it holds only for a canonical
    // absolute directory. parse_request checks that; a request built in
    // code is checked here, never trusted.
    if let Some(d) = project_dir {
        if !bounded_text(d, MAX_PROJECT_DIR_BYTES) || !canonical_absolute(d) {
            return Err(Refusal::new(Rule::BadValue, "shed.project_dir"));
        }
    }
    if body.len() > MAX_BODY_BYTES {
        return Err(Refusal::new(Rule::BodyTooLarge, ""));
    }
    // A refusal is located in its version's names: in a v2 answer a v3 name
    // (`gate`, `host`) is a source's own text, written `*` as v2 writes it.
    let names = answer_names(version);
    let root = parse_document_in(body, names)?;
    let allowed = if version >= VERSION_3 {
        ANSWER_MEMBERS_V3
    } else {
        ANSWER_MEMBERS
    };
    check_members_in(&root, "", allowed, ANSWER_MEMBERS, names)?;
    check_types(&root, "", ANSWER_TYPES)?;
    if !crate::limits::VERSIONS.contains(&version)
        || root.get("version").map(|v| v.text.as_str()) != Some(version.to_string().as_str())
    {
        return Err(Refusal::new(Rule::UnsupportedVersion, "version"));
    }
    let id = root.get("id").map(|v| v.text.clone()).unwrap_or_default();
    if !valid_id(&id) {
        return Err(Refusal::new(Rule::BadId, "id"));
    }
    if id != request_id {
        return Err(Refusal::new(Rule::IdMismatch, "id"));
    }
    let item_nodes = &root.get("items").expect("checked").elems;
    let problem_nodes = &root.get("problems").expect("checked").elems;
    if item_nodes.len() > MAX_ITEMS {
        return Err(Refusal::new(Rule::TooManyItems, "items"));
    }
    if problem_nodes.len() > MAX_PROBLEMS {
        return Err(Refusal::new(Rule::TooManyProblems, "problems"));
    }
    let gate_nodes: &[Node] = root.get("gate").map_or(&[], |g| g.elems.as_slice());
    if gate_nodes.len() > MAX_GATE_CREDENTIALS {
        return Err(Refusal::new(Rule::GateTooManyCredentials, "gate"));
    }
    let mut items = Vec::with_capacity(item_nodes.len());
    for (i, n) in item_nodes.iter().enumerate() {
        items.push(parse_item(n, &index("items", i), project_dir, names)?);
    }
    check_across(&items, project_dir)?;
    if env_file_size(&items) > MAX_ENV_FILE_BYTES {
        return Err(Refusal::new(Rule::EnvTooLarge, "items"));
    }
    let mut problems = Vec::with_capacity(problem_nodes.len());
    for (i, n) in problem_nodes.iter().enumerate() {
        problems.push(parse_problem(n, &index("problems", i), names)?);
    }
    let mut gate: Vec<GateCredential> = Vec::with_capacity(gate_nodes.len());
    for (i, n) in gate_nodes.iter().enumerate() {
        gate.push(parse_credential(n, &index("gate", i))?);
    }
    if let Some((rule, j, at)) = across_refusal(&gate) {
        return Err(Refusal::new(rule, join(&index("gate", j), at)));
    }
    Ok(Answer {
        version,
        id,
        items,
        problems,
        gate,
    })
}

/// The names an answer in `version` locates a refusal by.
fn answer_names(version: u32) -> Names {
    if version >= VERSION_3 {
        Names::V3Answer
    } else {
        Names::Base
    }
}

/// Judges `body` as the server judges an answer to `request` (contract v3,
/// steps 1 to 6): [`parse_answer`]; then each gate value replaced, in every
/// item's content and every env value, by its credential's placeholder (from
/// `placeholders`, by credential name; one the map lacks is given one of
/// the placeholder's form), each text in one pass ([`substitute`]); then the
/// size rules again, in v2's order (`file_too_large`, `value_too_long`,
/// `total_too_large`, `env_too_large`); and last `gate_value_in_item`: a
/// substituted text the substitution broke, or any form of a value
/// ([`crate::gate::holds_value`]) left anywhere but `gate` (a substituted
/// text read with each placeholder as `shedgate_` and one separator byte, a
/// file's content also as the answer carried it), or in a credential's name or a
/// rule's host, header, scheme or username (P-I), refuses the whole answer,
/// located by where it is in the document's order, never by what. Returns
/// the answer as the server would write it.
pub fn judge_answer(
    body: &[u8],
    request: &Request,
    placeholders: &std::collections::BTreeMap<String, String>,
) -> Result<Answer, Refusal> {
    let mut a = parse_answer(body, Some(request))?;
    if a.gate.is_empty() {
        return Ok(a);
    }
    // Parsed already: the document's order of members, for the leftover rule.
    let root = parse_document_in(body, answer_names(a.version))?;
    let pairs: Vec<(String, String)> = a
        .gate
        .iter()
        .enumerate()
        .map(|(k, c)| {
            let placeholder = placeholders
                .get(&c.name)
                .cloned()
                .unwrap_or_else(|| stand_in_placeholder(&c.name, k));
            (c.value.clone(), placeholder)
        })
        .collect();
    let scans = substitute(&mut a.items, &pairs);
    for (i, it) in a.items.iter().enumerate() {
        match &it.body {
            ItemBody::File(f) if f.content.len() > MAX_FILE_BYTES => {
                return Err(Refusal::new(
                    Rule::FileTooLarge,
                    join(&index("items", i), "content"),
                ))
            }
            ItemBody::Env(e) if e.value.len() > MAX_VALUE_BYTES => {
                return Err(Refusal::new(
                    Rule::ValueTooLong,
                    join(&index("items", i), "value"),
                ))
            }
            _ => {}
        }
    }
    let total: usize = a
        .items
        .iter()
        .map(|it| match &it.body {
            ItemBody::File(f) => f.content.len(),
            ItemBody::Env(_) => 0,
        })
        .sum();
    if total > MAX_TOTAL_FILE_BYTES {
        return Err(Refusal::new(Rule::TotalTooLarge, "items"));
    }
    if env_file_size(&a.items) > MAX_ENV_FILE_BYTES {
        return Err(Refusal::new(Rule::EnvTooLarge, "items"));
    }
    if let Some(at) = leftover(&a, &root, &scans) {
        return Err(Refusal::new(Rule::GateValueInItem, at));
    }
    Ok(a)
}

/// Every `(value, placeholder)` of `pairs` substituted in each item's
/// decoded content and each env value, as the server does (G3): each text
/// read once from its first byte ([`substitute_text`]). Returns, item by
/// item, the text as the leftover rule reads it and whether the
/// substitution broke an occurrence (its `out` moved into the item).
pub(crate) fn substitute(items: &mut [Item], pairs: &[(String, String)]) -> Vec<Substituted> {
    let creds: Vec<(&[u8], &[u8])> = pairs
        .iter()
        .map(|(v, p)| (v.as_bytes(), p.as_bytes()))
        .collect();
    let forms: Vec<Vec<Vec<u8>>> = pairs.iter().map(|(v, _)| forms_of(v.as_bytes())).collect();
    items
        .iter_mut()
        .map(|it| match &mut it.body {
            ItemBody::File(f) => {
                let mut st = substitute_text(&f.content, &creds, &forms, true);
                f.content = std::mem::take(&mut st.out);
                st
            }
            ItemBody::Env(e) => {
                let mut st = substitute_text(e.value.as_bytes(), &creds, &forms, false);
                // Values and placeholders are ASCII, replaced whole: the
                // result is UTF-8 whenever the value was.
                e.value = String::from_utf8(std::mem::take(&mut st.out))
                    .expect("ASCII replaced whole in UTF-8 stays UTF-8");
                st
            }
        })
        .collect()
}

/// `it` with its substituted text (content or env value) set to `text`:
/// the item as the leftover rule reads it, when `text` is its scan.
pub(crate) fn with_text(it: &Item, text: &[u8]) -> Item {
    let mut out = it.clone();
    match &mut out.body {
        ItemBody::File(f) => f.content = text.to_vec(),
        ItemBody::Env(e) => e.value = String::from_utf8_lossy(text).into_owned(),
    }
    out
}

/// A placeholder of the server's form (`shedgate_` and 32 of `a-z2-7`) for
/// credential `name`, the `k`th: what [`judge_answer`] uses for one it was
/// given none for. Every verdict depends only on a placeholder's form.
pub(crate) fn stand_in_placeholder(name: &str, k: usize) -> String {
    use sha2::Digest as _;
    const B32: &[u8; 32] = b"abcdefghijklmnopqrstuvwxyz234567";
    let sum = sha2::Sha256::digest(format!("{k}:{name}").as_bytes());
    let body: String = sum
        .iter()
        .take(32)
        .map(|b| B32[usize::from(b & 31)] as char)
        .collect();
    format!("{PLACEHOLDER_PREFIX}{body}")
}

/// Each place of `it` a value could be in, by member name, in the
/// answer's document order (P-H): its name, provider and kind; a file's
/// stage, base, path, mode and content (decoded, then as written: its
/// standard base64); an env item's variable and value; its fingerprint and
/// expiry.
pub(crate) fn item_places(it: &Item) -> Vec<(&'static str, std::borrow::Cow<'_, [u8]>)> {
    use base64::Engine as _;
    use std::borrow::Cow;
    let mut places: Vec<(&'static str, Cow<'_, [u8]>)> = vec![
        ("name", Cow::Borrowed(it.name.as_bytes())),
        ("provider", Cow::Borrowed(it.provider.as_bytes())),
        ("kind", Cow::Borrowed(it.kind().as_str().as_bytes())),
    ];
    match &it.body {
        ItemBody::File(f) => {
            places.push((
                "stage",
                Cow::Owned(f.stage.number().to_string().into_bytes()),
            ));
            places.push(("base", Cow::Borrowed(f.base.as_str().as_bytes())));
            places.push(("path", Cow::Borrowed(f.path.as_bytes())));
            places.push(("mode", Cow::Borrowed(f.mode.as_str().as_bytes())));
            places.push(("content", Cow::Borrowed(&f.content)));
            places.push((
                "content",
                Cow::Owned(
                    base64::engine::general_purpose::STANDARD
                        .encode(&f.content)
                        .into_bytes(),
                ),
            ));
        }
        ItemBody::Env(e) => {
            places.push(("variable", Cow::Borrowed(e.variable.as_bytes())));
            places.push(("value", Cow::Borrowed(e.value.as_bytes())));
        }
    }
    places.push(("fingerprint", Cow::Borrowed(it.fingerprint.as_bytes())));
    if let Some(t) = &it.expires_at {
        places.push(("expires_at", Cow::Borrowed(t.as_bytes())));
    }
    places
}

/// Each place of a gate credential that is not its value, as P-I names
/// them under `at` (`gate[i]`): its name, then each rule's host, header,
/// scheme and username. These are kept in the shed's credential metadata,
/// so no value may be in them.
pub(crate) fn credential_places<'a>(c: &'a GateCredential, at: &str) -> Vec<(String, &'a [u8])> {
    let mut out = vec![(join(at, "name"), c.name.as_bytes())];
    for (j, r) in c.rules.iter().enumerate() {
        let rat = index(&join(at, "rules"), j);
        out.push((join(&rat, "host"), r.host.as_bytes()));
        out.push((join(&rat, "header"), r.header.as_bytes()));
        out.push((join(&rat, "scheme"), r.scheme.as_str().as_bytes()));
        if let Some(u) = &r.username {
            out.push((join(&rat, "username"), u.as_bytes()));
        }
    }
    out
}

/// Each place of `a` a value could be in but a credential's value, in the
/// order [`Answer::to_json`] writes them (P-H, P-I): `id`; each item's
/// places ([`item_places`]); each problem's provider, code and message; and
/// last each gate credential's places ([`credential_places`]). Each is named
/// by its location. The source's own answer is held to these; the server's
/// judgement follows the document it is given ([`judge_answer`]).
pub(crate) fn answer_places(a: &Answer) -> Vec<(String, std::borrow::Cow<'_, [u8]>)> {
    use std::borrow::Cow;
    let mut out: Vec<(String, Cow<'_, [u8]>)> = vec![("id".into(), Cow::Borrowed(a.id.as_bytes()))];
    for (i, it) in a.items.iter().enumerate() {
        let at = index("items", i);
        out.extend(
            item_places(it)
                .into_iter()
                .map(|(m, hay)| (join(&at, m), hay)),
        );
    }
    for (j, p) in a.problems.iter().enumerate() {
        let at = index("problems", j);
        out.push((join(&at, "provider"), Cow::Borrowed(p.provider.as_bytes())));
        out.push((join(&at, "code"), Cow::Borrowed(p.code.as_str().as_bytes())));
        out.push((join(&at, "message"), Cow::Borrowed(p.message.as_bytes())));
    }
    for (i, c) in a.gate.iter().enumerate() {
        out.extend(
            credential_places(c, &index("gate", i))
                .into_iter()
                .map(|(at, hay)| (at, Cow::Borrowed(hay))),
        );
    }
    out
}

/// Where a gate value of `a` is left over anywhere but a credential's value
/// (P5(d) as P-H and P-I pin it, `internal/delivery/gate.go`'s `leftover`):
/// the first place, in the order of `root` (the answer's document), that
/// holds one in a form [`crate::gate::holds_value`] knows: `id`; then the items and the
/// problems in the document's order, each one's members in its order (a
/// file's content and an env value read as `scans` has them, each
/// placeholder `shedgate_` and one separator byte; a file's content also as
/// the answer carried it, each base64 group of a replaced byte one separator
/// byte; a text the substitution broke holds one there); then each gate
/// credential's places ([`credential_places`]).
fn leftover(a: &Answer, root: &Node, scans: &[Substituted]) -> Option<String> {
    let values: Vec<&[u8]> = a.gate.iter().map(|c| c.value.as_bytes()).collect();
    let holds = |hay: &[u8]| holds_any_value(hay, &values);
    if holds(a.id.as_bytes()) {
        return Some("id".into());
    }
    for (top, list) in &root.members {
        match top.as_str() {
            "items" => {
                for (i, (n, st)) in list.elems.iter().zip(scans).enumerate() {
                    for (m, v) in &n.members {
                        let hit = match m.as_str() {
                            "content" => st.broken || holds(&st.scan) || holds(&st.sent),
                            "value" => st.broken || holds(&st.scan),
                            _ => holds(v.text.as_bytes()),
                        };
                        if hit {
                            return Some(join(&index("items", i), m));
                        }
                    }
                }
            }
            "problems" => {
                for (j, n) in list.elems.iter().enumerate() {
                    if let Some((m, _)) = n.members.iter().find(|(_, v)| holds(v.text.as_bytes())) {
                        return Some(join(&index("problems", j), m));
                    }
                }
            }
            _ => {}
        }
    }
    a.gate.iter().enumerate().find_map(|(i, c)| {
        credential_places(c, &index("gate", i))
            .into_iter()
            .find(|(_, hay)| holds(hay))
            .map(|(at, _)| at)
    })
}

/// One gate credential, in the contract's order: its members and their
/// types, `gate_bad_name`, `gate_value_invalid`, `gate_no_rules`,
/// `gate_too_many_rules`, then each rule in order.
fn parse_credential(n: &Node, at: &str) -> Result<GateCredential, Refusal> {
    if n.kind != Kind::Object {
        return Err(Refusal::new(Rule::WrongType, at));
    }
    check_members_in(
        n,
        at,
        CREDENTIAL_MEMBERS,
        CREDENTIAL_MEMBERS,
        Names::V3Answer,
    )?;
    check_types(n, at, CREDENTIAL_TYPES)?;
    let s = |name: &str| n.get(name).map(|v| v.text.clone()).unwrap_or_default();
    let name = s("name");
    if !valid_name(&name) {
        return Err(Refusal::new(Rule::GateBadName, join(at, "name")));
    }
    let value = s("value");
    if !crate::gate::valid_gate_value(&value) {
        return Err(Refusal::new(Rule::GateValueInvalid, join(at, "value")));
    }
    let rule_nodes = &n.get("rules").expect("checked").elems;
    if rule_nodes.is_empty() {
        return Err(Refusal::new(Rule::GateNoRules, join(at, "rules")));
    }
    if rule_nodes.len() > MAX_GATE_RULES {
        return Err(Refusal::new(Rule::GateTooManyRules, join(at, "rules")));
    }
    let mut rules = Vec::with_capacity(rule_nodes.len());
    for (j, r) in rule_nodes.iter().enumerate() {
        let rat = index(&join(at, "rules"), j);
        if r.kind != Kind::Object {
            return Err(Refusal::new(Rule::WrongType, rat));
        }
        check_members_in(
            r,
            &rat,
            GATE_RULE_MEMBERS,
            GATE_RULE_REQUIRED,
            Names::V3Answer,
        )?;
        check_types(r, &rat, GATE_RULE_TYPES)?;
        let rs = |name: &str| r.get(name).map(|v| v.text.clone()).unwrap_or_default();
        let (host, header, scheme) = (rs("host"), rs("header"), rs("scheme"));
        let username = r.get("username").map(|v| v.text.clone());
        if let Some((rule, m)) = raw_rule_rule(&host, &header, &scheme, username.as_deref()) {
            return Err(Refusal::new(rule, join(&rat, m)));
        }
        rules.push(GateRule {
            host,
            header,
            scheme: GateScheme::from_name(&scheme).expect("checked"),
            username,
        });
    }
    Ok(GateCredential { name, value, rules })
}

fn parse_item(
    n: &Node,
    at: &str,
    project_dir: Option<&str>,
    names: Names,
) -> Result<Item, Refusal> {
    if n.kind != Kind::Object {
        return Err(Refusal::new(Rule::WrongType, at));
    }
    check_members_in(n, at, ITEM_ALL, &[], names)?;
    // The kind decides the rest.
    let kind = match n.get("kind") {
        None => return Err(Refusal::new(Rule::MissingMember, join(at, "kind"))),
        Some(k) if k.kind != Kind::String => {
            return Err(Refusal::new(Rule::WrongType, join(at, "kind")))
        }
        Some(k) if k.text == "file" => ItemKind::File,
        Some(k) if k.text == "env" => ItemKind::Env,
        Some(_) => return Err(Refusal::new(Rule::BadKind, join(at, "kind"))),
    };
    let (own, other) = match kind {
        ItemKind::File => (ITEM_FILE, ITEM_ENV),
        ItemKind::Env => (ITEM_ENV, ITEM_FILE),
    };
    for (name, _) in &n.members {
        if other.contains(&name.as_str()) {
            return Err(Refusal::new(Rule::WrongKindMember, join(at, name)));
        }
    }
    let required: Vec<&str> = ITEM_COMMON_REQUIRED
        .iter()
        .chain(own.iter())
        .copied()
        .collect();
    check_members_in(n, at, ITEM_ALL, &required, names)?;
    check_types(n, at, ITEM_TYPES)?;
    let s = |name: &str| n.get(name).map(|v| v.text.clone()).unwrap_or_default();

    let name = s("name");
    let provider = s("provider");
    if !valid_name(&name) {
        return Err(Refusal::new(Rule::BadName, join(at, "name")));
    }
    if !valid_name(&provider) {
        return Err(Refusal::new(Rule::BadProvider, join(at, "provider")));
    }
    let body = match kind {
        ItemKind::File => {
            let stage = match s("stage").as_str() {
                "1" => Stage::One,
                "2" => Stage::Two,
                _ => return Err(Refusal::new(Rule::BadStage, join(at, "stage"))),
            };
            let base = match s("base").as_str() {
                "home" => Base::Home,
                "project" => Base::Project,
                _ => return Err(Refusal::new(Rule::BadBase, join(at, "base"))),
            };
            if base == Base::Project && stage != Stage::Two {
                return Err(Refusal::new(Rule::ProjectBaseStage, join(at, "base")));
            }
            let path = s("path");
            if let Some(rule) = check_path(&path) {
                return Err(Refusal::new(rule, join(at, "path")));
            }
            if let Some(rel) =
                landing(base, &path, project_dir).strip_prefix(&format!("{HOME_DIR}/"))
            {
                if refused_home_target(rel) {
                    return Err(Refusal::new(Rule::RefusedTarget, join(at, "path")));
                }
            }
            let mode = Mode::from_name(&s("mode"))
                .ok_or_else(|| Refusal::new(Rule::BadMode, join(at, "mode")))?;
            let content = decode_content(&s("content"))
                .ok_or_else(|| Refusal::new(Rule::BadBase64, join(at, "content")))?;
            if content.len() > MAX_FILE_BYTES {
                return Err(Refusal::new(Rule::FileTooLarge, join(at, "content")));
            }
            ItemBody::File(FileItem {
                stage,
                base,
                path,
                mode,
                content,
            })
        }
        ItemKind::Env => {
            let variable = s("variable");
            if let Some(rule) = check_variable(&variable) {
                return Err(Refusal::new(rule, join(at, "variable")));
            }
            let value = s("value");
            if let Some(rule) = check_value(&value) {
                return Err(Refusal::new(rule, join(at, "value")));
            }
            ItemBody::Env(EnvItem { variable, value })
        }
    };
    let fingerprint = s("fingerprint");
    if !valid_fingerprint(&fingerprint) {
        return Err(Refusal::new(Rule::BadFingerprint, join(at, "fingerprint")));
    }
    let expires_at = n.get("expires_at").map(|v| v.text.clone());
    if let Some(t) = &expires_at {
        if !valid_time(t) {
            return Err(Refusal::new(Rule::BadTime, join(at, "expires_at")));
        }
    }
    Ok(Item {
        name,
        provider,
        body,
        fingerprint,
        expires_at,
    })
}

/// Decodes padded standard base64 with no line break and zero padding
/// bits.
pub(crate) fn decode_content(s: &str) -> Option<Vec<u8>> {
    if s.contains(['\r', '\n']) {
        return None;
    }
    base64::engine::general_purpose::STANDARD.decode(s).ok()
}

/// Where a file item lands: an absolute path, its base's directory joined
/// with its path. A `base: project` item of a request with no project
/// directory has no place; it is keyed in a space of its own
/// (`project:<path>`), compared only with other such items, and is never
/// written.
pub fn landing(base: Base, path: &str, project_dir: Option<&str>) -> String {
    match (base, project_dir) {
        (Base::Project, None) => format!("project:{path}"),
        (Base::Project, Some("/")) => format!("/{path}"),
        (Base::Project, Some(d)) => format!("{d}/{path}"),
        (Base::Home, _) => format!("{HOME_DIR}/{path}"),
    }
}

/// The key two items are compared by: where a file lands, or an env
/// item's variable.
pub(crate) fn target_key(it: &Item, project_dir: Option<&str>) -> String {
    match &it.body {
        ItemBody::Env(e) => format!("env:{}", e.variable),
        ItemBody::File(f) => landing(f.base, &f.path, project_dir),
    }
}

/// Whether one key is a directory prefix of the other.
pub(crate) fn nested(a: &str, b: &str) -> bool {
    let under =
        |x: &str, y: &str| x.len() > y.len() && x.starts_with(y) && x.as_bytes()[y.len()] == b'/';
    under(a, b) || under(b, a)
}

/// The rules that compare items, in order: a name used twice, a target
/// named twice, a file landing at a directory prefix of where another
/// lands, and the file contents together.
fn check_across(items: &[Item], project_dir: Option<&str>) -> Result<(), Refusal> {
    for j in 0..items.len() {
        for i in 0..j {
            if items[i].name == items[j].name {
                return Err(Refusal::new(
                    Rule::DuplicateName,
                    format!("{}.name", index("items", j)),
                ));
            }
        }
    }
    let keys: Vec<String> = items.iter().map(|it| target_key(it, project_dir)).collect();
    for j in 0..items.len() {
        for i in 0..j {
            if keys[i] == keys[j] {
                return Err(Refusal::new(Rule::DuplicateTarget, index("items", j)));
            }
        }
    }
    for j in 0..items.len() {
        for i in 0..j {
            if items[i].kind() == ItemKind::File
                && items[j].kind() == ItemKind::File
                && nested(&keys[i], &keys[j])
            {
                return Err(Refusal::new(Rule::NestedTarget, index("items", j)));
            }
        }
    }
    let total: usize = items
        .iter()
        .map(|it| match &it.body {
            ItemBody::File(f) => f.content.len(),
            ItemBody::Env(_) => 0,
        })
        .sum();
    if total > MAX_TOTAL_FILE_BYTES {
        return Err(Refusal::new(Rule::TotalTooLarge, "items"));
    }
    Ok(())
}

/// The size of the env file the env items among `items` are written as:
/// one `VARIABLE=value` line each, with its line feed.
pub fn env_file_size(items: &[Item]) -> usize {
    items
        .iter()
        .map(|it| match &it.body {
            ItemBody::Env(e) => e.variable.len() + 1 + e.value.len() + 1,
            ItemBody::File(_) => 0,
        })
        .sum()
}

/// Whether `m` is a valid problem message: at most 256 bytes, every
/// character printable (it may be empty).
pub fn valid_message(m: &str) -> bool {
    m.len() <= MAX_MESSAGE_BYTES && printable(m)
}

/// One problem, an unknown member located in `names` (the document's).
pub(crate) fn parse_problem(n: &Node, at: &str, names: Names) -> Result<Problem, Refusal> {
    if n.kind != Kind::Object {
        return Err(Refusal::new(Rule::WrongType, at));
    }
    check_members_in(n, at, PROBLEM_MEMBERS, PROBLEM_MEMBERS, names)?;
    check_types(n, at, PROBLEM_TYPES)?;
    let s = |name: &str| n.get(name).map(|v| v.text.clone()).unwrap_or_default();
    let provider = s("provider");
    if !valid_name(&provider) {
        return Err(Refusal::new(Rule::BadProvider, join(at, "provider")));
    }
    let code = ProblemCode::from_name(&s("code"))
        .ok_or_else(|| Refusal::new(Rule::BadProblemCode, join(at, "code")))?;
    let message = s("message");
    if !valid_message(&message) {
        return Err(Refusal::new(Rule::BadProblemMessage, join(at, "message")));
    }
    Ok(Problem {
        provider,
        code,
        message,
    })
}
