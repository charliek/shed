//! Credential plugins, protocol version 1 (plan 042 §4.2): the two
//! documents a plugin's program is given and the two it answers, read
//! strictly, and an answer made into a [`Contribution`].
//!
//! A plugin is a program registered by hand in `delivery.toml`. The app
//! runs it once per call with one more argument, the verb (`describe` or
//! `provide`), writes one JSON document to its stdin and reads one from its
//! stdout. This module is pure: the documents' types, the strict reading
//! (with the crate's own JSON reader), the limits, the closed list of
//! [`RefuseClass`]es, and the mapping of a parsed answer to items and
//! problems. Running the program is a [`Reader`](crate::Reader)'s
//! ([`Reader::run_checked`](crate::Reader::run_checked)).
//!
//! **What leaves the machine.** From an answer: each item (its name made
//! `<plugin>.<name>`) and each problem's **code**, with words this module
//! writes ([`reported`]). A problem's `detail`, the program's stderr and any
//! other byte of its stdout never go into a [`Contribution`]: the caller
//! hands them to the plugin's log on the machine and nowhere else.

use std::collections::{BTreeMap, HashSet};
use std::fmt;

use base64::Engine as _;
use serde::ser::{Serialize, SerializeStruct, Serializer};
use sha2::{Digest, Sha256};

use crate::answer::{decode_content, Base, EnvItem, FileItem, ItemBody, Mode, ProblemCode, Stage};
use crate::json::{parse_with, write_string, Kind, Node};
use crate::limits::{MAX_BODY_BYTES, MAX_ITEMS, MAX_NESTING, MAX_PROBLEMS};
use crate::provider::{Contribution, Draft, ProblemDraft};
use crate::request::Request;
use crate::text::{has_control, printable, valid_name};

/// The protocol versions this side speaks, offered to every `describe`.
pub const VERSIONS: [u32; 1] = [1];
/// The version a `provide` is sent in when no `describe` named another.
pub const DEFAULT_VERSION: u32 = 1;
/// The largest `describe` answer read.
pub const DESCRIBE_MAX_BYTES: usize = 256 << 10;
/// The largest `provide` answer read: the contract's answer body bound.
pub const PROVIDE_MAX_BYTES: usize = MAX_BODY_BYTES;
/// The most fields a descriptor may have.
pub const MAX_FIELDS: usize = 16;
/// The most choices a `choice` field may offer.
pub const MAX_CHOICES: usize = 64;
/// The longest problem `detail`.
pub const MAX_DETAIL_BYTES: usize = 1024;
/// The longest `text` default, and the longest stored config string.
pub const MAX_TEXT_BYTES: usize = 1024;
/// The longest plugin name: with `.` and an item name of at most 32 bytes,
/// the contract's 64.
pub const MAX_PLUGIN_NAME_BYTES: usize = 31;
/// The longest item name in a plugin's answer.
pub const MAX_ITEM_NAME_BYTES: usize = 32;
/// The names a plugin may not take: the built-in providers', the git config
/// item's, the runtime's own problems' and the settings table's.
pub const RESERVED_NAMES: [&str; 8] = [
    "ssh-key",
    "github",
    "api-keys",
    "envsecrets-login",
    "files",
    "git-config",
    "delivery",
    "plugins",
];
/// The keys a field may not take: the registration's own keys, which the
/// app's flat form shares with the fields.
pub const RESERVED_FIELD_KEYS: [&str; 5] = ["enabled", "only", "command", "env", "timeout_seconds"];

/// Whether `s` may name a plugin: `[a-z0-9][a-z0-9_-]{0,30}`, not one of
/// [`RESERVED_NAMES`]. No dot, so the TOML key needs no quotes.
pub fn valid_plugin_name(s: &str) -> bool {
    s.len() <= MAX_PLUGIN_NAME_BYTES
        && valid_name(s)
        && !s.contains('.')
        && !RESERVED_NAMES.contains(&s)
}

/// Whether `s` may be a field's key or a stored config key:
/// `[a-z][a-z0-9_]{0,31}`.
pub fn valid_field_key(s: &str) -> bool {
    let b = s.as_bytes();
    !b.is_empty()
        && b.len() <= 32
        && b[0].is_ascii_lowercase()
        && b[1..]
            .iter()
            .all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || *c == b'_')
}

/// Whether `s` may name an item in a plugin's answer:
/// `[a-z0-9][a-z0-9._-]{0,31}`.
fn valid_item_name(s: &str) -> bool {
    s.len() <= MAX_ITEM_NAME_BYTES && valid_name(s)
}

/// Whether `s` may be a `text` value (a default or a stored config
/// string): at most [`MAX_TEXT_BYTES`], no control character.
pub fn valid_config_text(s: &str) -> bool {
    s.len() <= MAX_TEXT_BYTES && !has_control(s)
}

/// Why a plugin's document was refused whole: a closed list, so the words
/// a person or a server sees name a class and never the document.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum RefuseClass {
    /// Not UTF-8, not one JSON object, nested too deep, trailing bytes, a
    /// member named twice or a `null`.
    NotJson,
    /// A member the protocol does not define where it stands.
    UnknownMember,
    /// A required member is absent.
    MissingMember,
    /// A member of the wrong JSON type.
    WrongType,
    /// A version that was not offered (or not the request's).
    UnsupportedVersion,
    /// A descriptor's text or a field breaks its rule.
    BadField,
    /// An item breaks a rule of the protocol's own.
    BadItem,
    /// A problem breaks its rule.
    BadProblem,
    /// More fields, choices, items or problems than allowed.
    TooMany,
    /// The document is over its byte bound.
    TooLarge,
}

impl RefuseClass {
    /// Every class.
    pub const ALL: [RefuseClass; 10] = [
        RefuseClass::NotJson,
        RefuseClass::UnknownMember,
        RefuseClass::MissingMember,
        RefuseClass::WrongType,
        RefuseClass::UnsupportedVersion,
        RefuseClass::BadField,
        RefuseClass::BadItem,
        RefuseClass::BadProblem,
        RefuseClass::TooMany,
        RefuseClass::TooLarge,
    ];

    /// The class's name.
    pub fn as_str(self) -> &'static str {
        match self {
            RefuseClass::NotJson => "not_json",
            RefuseClass::UnknownMember => "unknown_member",
            RefuseClass::MissingMember => "missing_member",
            RefuseClass::WrongType => "wrong_type",
            RefuseClass::UnsupportedVersion => "unsupported_version",
            RefuseClass::BadField => "bad_field",
            RefuseClass::BadItem => "bad_item",
            RefuseClass::BadProblem => "bad_problem",
            RefuseClass::TooMany => "too_many",
            RefuseClass::TooLarge => "too_large",
        }
    }

    /// The class named `s`.
    pub fn from_name(s: &str) -> Option<RefuseClass> {
        RefuseClass::ALL.into_iter().find(|c| c.as_str() == s)
    }
}

impl fmt::Display for RefuseClass {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// One stored config value: what a form's field holds.
#[derive(Clone, PartialEq, Eq)]
pub enum ConfigValue {
    /// A `text` or `choice` field's value.
    Text(String),
    /// A `switch` field's value.
    Switch(bool),
}

impl fmt::Debug for ConfigValue {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            ConfigValue::Text(s) => write!(f, "Text(<{} bytes>)", s.len()),
            ConfigValue::Switch(b) => write!(f, "Switch({b})"),
        }
    }
}

impl Serialize for ConfigValue {
    fn serialize<S: Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
        match self {
            ConfigValue::Text(t) => s.serialize_str(t),
            ConfigValue::Switch(b) => s.serialize_bool(*b),
        }
    }
}

/// A field's kind.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PluginFieldKind {
    /// One line of text, with a default.
    Text,
    /// On or off.
    Switch,
    /// One of a few values.
    Choice,
}

impl PluginFieldKind {
    /// The kind as the protocol writes it.
    pub fn as_str(self) -> &'static str {
        match self {
            PluginFieldKind::Text => "text",
            PluginFieldKind::Switch => "switch",
            PluginFieldKind::Choice => "choice",
        }
    }
}

/// One field of a plugin's form, as its `describe` gave it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PluginField {
    /// The key in `[plugins.<name>.config]`.
    pub key: String,
    /// What it holds.
    pub kind: PluginFieldKind,
    /// What a person calls it.
    pub title: String,
    /// One line of help (empty when none was given).
    pub help: String,
    /// Whether the plugin can deliver nothing without it (never a switch).
    pub required: bool,
    /// Its value when none is stored.
    pub default: Option<ConfigValue>,
    /// A `choice` field's values.
    pub choices: Vec<String>,
}

/// Written as a built-in [`Field`](../../shed_provision_providers/struct.Field.html)
/// is: `place` is `machine`, and a `choice` is kind `text` with `choices`.
impl Serialize for PluginField {
    fn serialize<S: Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
        let n = 6 + usize::from(self.default.is_some()) + usize::from(!self.choices.is_empty());
        let mut st = s.serialize_struct("Field", n)?;
        st.serialize_field("key", &self.key)?;
        st.serialize_field(
            "kind",
            match self.kind {
                PluginFieldKind::Switch => "switch",
                PluginFieldKind::Text | PluginFieldKind::Choice => "text",
            },
        )?;
        st.serialize_field("title", &self.title)?;
        st.serialize_field("help", &self.help)?;
        st.serialize_field("required", &self.required)?;
        st.serialize_field("place", "machine")?;
        if let Some(d) = &self.default {
            st.serialize_field("default", d)?;
        }
        if !self.choices.is_empty() {
            st.serialize_field("choices", &self.choices)?;
        }
        st.end()
    }
}

/// A plugin, as its `describe` gave it: what its row and form are drawn
/// from. It serialises as a built-in `Descriptor` does
/// (`{name, title, summary, lands, fields}`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PluginDescriptor {
    /// The plugin's name (its table's), set by the app.
    pub name: String,
    /// The protocol version its `describe` chose.
    pub version: u32,
    /// What a person calls it.
    pub title: String,
    /// One line on what it does.
    pub summary: String,
    /// Where its items land.
    pub lands: String,
    /// Its form's fields, in order.
    pub fields: Vec<PluginField>,
}

impl Serialize for PluginDescriptor {
    fn serialize<S: Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
        let mut st = s.serialize_struct("Descriptor", 5)?;
        st.serialize_field("name", &self.name)?;
        st.serialize_field("title", &self.title)?;
        st.serialize_field("summary", &self.summary)?;
        st.serialize_field("lands", &self.lands)?;
        st.serialize_field("fields", &self.fields)?;
        st.end()
    }
}

impl PluginField {
    /// Whether `v` may be this field's value: a switch's boolean, a
    /// `text` field's [`valid_config_text`], or one of a `choice` field's
    /// choices.
    pub fn accepts(&self, v: &ConfigValue) -> bool {
        match (self.kind, v) {
            (PluginFieldKind::Switch, ConfigValue::Switch(_)) => true,
            (PluginFieldKind::Text, ConfigValue::Text(t)) => valid_config_text(t),
            (PluginFieldKind::Choice, ConfigValue::Text(t)) => self.choices.contains(t),
            _ => false,
        }
    }
}

impl PluginDescriptor {
    /// The field keyed `key`.
    pub fn field(&self, key: &str) -> Option<&PluginField> {
        self.fields.iter().find(|f| f.key == key)
    }
}

/// The document a `describe` is given: the versions offered.
pub fn describe_request(offered: &[u32]) -> Vec<u8> {
    let list: Vec<String> = offered.iter().map(u32::to_string).collect();
    format!("{{\"versions\":[{}]}}", list.join(",")).into_bytes()
}

/// Reads `body` strictly as one document of at most `max` bytes: an
/// object, its first duplicate member or `null` refusing it.
fn document(body: &[u8], max: usize) -> Result<Node, RefuseClass> {
    if body.len() > max {
        return Err(RefuseClass::TooLarge);
    }
    match parse_with(body, MAX_NESTING) {
        Ok((root, None)) if root.kind == Kind::Object => Ok(root),
        _ => Err(RefuseClass::NotJson),
    }
}

/// Checks `n`'s members against `spec` (each member the object may have,
/// with its JSON type when one is fixed): none outside `spec`, every one of
/// `required`, and each present member of its type, in `spec`'s order.
fn members(n: &Node, spec: &[(&str, Option<Kind>)], required: &[&str]) -> Result<(), RefuseClass> {
    if n.members
        .iter()
        .any(|(name, _)| !spec.iter().any(|(m, _)| *m == name.as_str()))
    {
        return Err(RefuseClass::UnknownMember);
    }
    if required.iter().any(|r| n.get(r).is_none()) {
        return Err(RefuseClass::MissingMember);
    }
    for (name, kind) in spec {
        if let (Some(v), Some(kind)) = (n.get(name), kind) {
            if v.kind != *kind {
                return Err(RefuseClass::WrongType);
            }
        }
    }
    Ok(())
}

/// A version number's value: an integer as written, else `None`.
fn version_of(n: &Node) -> Option<u32> {
    if n.text.bytes().all(|b| b.is_ascii_digit()) {
        n.text.parse().ok()
    } else {
        None
    }
}

/// 1 to `max` bytes of printable text.
fn short_text(s: &str, max: usize) -> bool {
    !s.is_empty() && s.len() <= max && printable(s)
}

/// Reads a `describe` answer from the plugin `name`, which was offered
/// `offered`: a descriptor, or the class it was refused with.
pub fn parse_describe(
    name: &str,
    body: &[u8],
    offered: &[u32],
) -> Result<PluginDescriptor, RefuseClass> {
    let root = document(body, DESCRIBE_MAX_BYTES)?;
    members(
        &root,
        &[
            ("version", Some(Kind::Number)),
            ("title", Some(Kind::String)),
            ("summary", Some(Kind::String)),
            ("lands", Some(Kind::String)),
            ("fields", Some(Kind::Array)),
        ],
        &["version", "title", "summary", "lands", "fields"],
    )?;
    let version = version_of(root.get("version").expect("required"))
        .filter(|v| offered.contains(v))
        .ok_or(RefuseClass::UnsupportedVersion)?;
    let text = |m: &str| root.get(m).expect("required").text.clone();
    let (title, summary, lands) = (text("title"), text("summary"), text("lands"));
    if !short_text(&title, 64) || !short_text(&summary, 256) || !short_text(&lands, 256) {
        return Err(RefuseClass::BadField);
    }
    let list = &root.get("fields").expect("required").elems;
    if list.len() > MAX_FIELDS {
        return Err(RefuseClass::TooMany);
    }
    let mut fields: Vec<PluginField> = Vec::with_capacity(list.len());
    for f in list {
        let field = parse_field(f)?;
        if fields.iter().any(|x| x.key == field.key) {
            return Err(RefuseClass::BadField);
        }
        fields.push(field);
    }
    Ok(PluginDescriptor {
        name: name.to_string(),
        version,
        title,
        summary,
        lands,
        fields,
    })
}

fn parse_field(f: &Node) -> Result<PluginField, RefuseClass> {
    if f.kind != Kind::Object {
        return Err(RefuseClass::WrongType);
    }
    members(
        f,
        &[
            ("key", Some(Kind::String)),
            ("kind", Some(Kind::String)),
            ("title", Some(Kind::String)),
            ("help", Some(Kind::String)),
            ("required", Some(Kind::Bool)),
            ("default", None),
            ("choices", Some(Kind::Array)),
        ],
        &["key", "kind", "title"],
    )?;
    let key = f.get("key").expect("required").text.clone();
    if !valid_field_key(&key) || RESERVED_FIELD_KEYS.contains(&key.as_str()) {
        return Err(RefuseClass::BadField);
    }
    let kind = match f.get("kind").expect("required").text.as_str() {
        "text" => PluginFieldKind::Text,
        "switch" => PluginFieldKind::Switch,
        "choice" => PluginFieldKind::Choice,
        _ => return Err(RefuseClass::BadField),
    };
    let title = f.get("title").expect("required").text.clone();
    if !short_text(&title, 64) {
        return Err(RefuseClass::BadField);
    }
    let help = f.get("help").map(|h| h.text.clone()).unwrap_or_default();
    if help.len() > 256 || !printable(&help) {
        return Err(RefuseClass::BadField);
    }
    let required = f.get("required").is_some_and(|r| r.boolean);
    if f.get("required").is_some() && kind == PluginFieldKind::Switch {
        return Err(RefuseClass::BadField);
    }
    let choices = match (kind, f.get("choices")) {
        (PluginFieldKind::Choice, None) => return Err(RefuseClass::MissingMember),
        (PluginFieldKind::Choice, Some(c)) => {
            if c.elems.len() > MAX_CHOICES {
                return Err(RefuseClass::TooMany);
            }
            let mut out: Vec<String> = Vec::with_capacity(c.elems.len());
            for e in &c.elems {
                if e.kind != Kind::String {
                    return Err(RefuseClass::WrongType);
                }
                if !short_text(&e.text, 128) || out.contains(&e.text) {
                    return Err(RefuseClass::BadField);
                }
                out.push(e.text.clone());
            }
            if out.is_empty() {
                return Err(RefuseClass::BadField);
            }
            out
        }
        (_, Some(_)) => return Err(RefuseClass::BadField),
        (_, None) => Vec::new(),
    };
    let default = match f.get("default") {
        None => None,
        Some(d) => Some(match (kind, d.kind) {
            (PluginFieldKind::Switch, Kind::Bool) => ConfigValue::Switch(d.boolean),
            (PluginFieldKind::Text | PluginFieldKind::Choice, Kind::String) => {
                ConfigValue::Text(d.text.clone())
            }
            _ => return Err(RefuseClass::WrongType),
        }),
    };
    let field = PluginField {
        key,
        kind,
        title,
        help,
        required,
        default,
        choices,
    };
    if field.default.as_ref().is_some_and(|d| !field.accepts(d)) {
        return Err(RefuseClass::BadField);
    }
    Ok(field)
}

/// The document a `provide` is given, in `version`: the stored `config` as
/// it is, the `server` (the one member the app vouches for), `check` on a
/// Check only, and the request's members, with `deadline` in place of the
/// request's own (a Check's is the end of its budget). `user` is left out
/// when empty; the shed's `repo`, `local_dir` and `project_dir` when the
/// request has none.
pub fn provide_request(
    version: u32,
    config: &BTreeMap<String, ConfigValue>,
    server: &str,
    check: bool,
    request: &Request,
    deadline: &str,
) -> Vec<u8> {
    let mut out = String::with_capacity(512);
    out.push_str("{\"version\":");
    out.push_str(&version.to_string());
    out.push_str(",\"config\":{");
    for (i, (k, v)) in config.iter().enumerate() {
        if i > 0 {
            out.push(',');
        }
        write_string(&mut out, k);
        out.push(':');
        match v {
            ConfigValue::Text(t) => write_string(&mut out, t),
            ConfigValue::Switch(b) => out.push_str(if *b { "true" } else { "false" }),
        }
    }
    out.push_str("},\"server\":");
    write_string(&mut out, server);
    if check {
        out.push_str(",\"check\":true");
    }
    out.push_str(",\"reason\":");
    write_string(&mut out, request.reason.as_str());
    out.push_str(",\"deadline\":");
    write_string(&mut out, deadline);
    if !request.user.is_empty() {
        out.push_str(",\"user\":");
        write_string(&mut out, &request.user);
    }
    let shed = &request.shed;
    out.push_str(",\"shed\":{\"name\":");
    write_string(&mut out, &shed.name);
    out.push_str(",\"id\":");
    write_string(&mut out, &shed.id);
    out.push_str(",\"backend\":");
    write_string(&mut out, shed.backend.as_str());
    if let Some(r) = &shed.repo {
        out.push_str(",\"repo\":{\"url\":");
        write_string(&mut out, &r.url);
        if let Some(n) = &r.name {
            out.push_str(",\"name\":");
            write_string(&mut out, n);
        }
        out.push('}');
    }
    if let Some(l) = &shed.local_dir {
        out.push_str(",\"local_dir\":");
        write_string(&mut out, l);
    }
    if let Some(p) = &shed.project_dir {
        out.push_str(",\"project_dir\":");
        write_string(&mut out, p);
    }
    out.push_str("}}");
    out.into_bytes()
}

/// One item of a plugin's answer, its name as the plugin gave it.
#[derive(Clone, PartialEq, Eq)]
pub struct PluginItem {
    /// `[a-z0-9][a-z0-9._-]{0,31}`; delivered as `<plugin>.<name>`.
    pub name: String,
    /// The file or the variable.
    pub body: ItemBody,
    /// When it goes stale, as the plugin wrote it (held to the contract's
    /// time rule by the builder).
    pub expires_at: Option<String>,
}

impl fmt::Debug for PluginItem {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let (kind, size) = match &self.body {
            ItemBody::File(x) => ("file", x.content.len()),
            ItemBody::Env(x) => ("env", x.value.len()),
        };
        f.debug_struct("PluginItem")
            .field("name", &self.name)
            .field("kind", &kind)
            .field("size", &size)
            .finish()
    }
}

/// One problem of a plugin's answer.
#[derive(Clone, PartialEq, Eq)]
pub struct PluginProblem {
    /// What went wrong: one of the contract's codes.
    pub code: ProblemCode,
    /// The plugin's own words: for its log on the machine, never anywhere
    /// else.
    pub detail: Option<String>,
}

impl fmt::Debug for PluginProblem {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("PluginProblem")
            .field("code", &self.code)
            .field("detail", &self.detail.as_ref().map(String::len))
            .finish()
    }
}

/// A plugin's `provide` answer, read.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct ProvideAnswer {
    /// Its items, in order.
    pub items: Vec<PluginItem>,
    /// Its problems, in order.
    pub problems: Vec<PluginProblem>,
}

const ITEM_MEMBERS: [(&str, Option<Kind>); 11] = [
    ("name", Some(Kind::String)),
    ("kind", Some(Kind::String)),
    ("base", Some(Kind::String)),
    ("stage", Some(Kind::Number)),
    ("path", Some(Kind::String)),
    ("mode", Some(Kind::String)),
    ("content", Some(Kind::String)),
    ("text", Some(Kind::String)),
    ("variable", Some(Kind::String)),
    ("value", Some(Kind::String)),
    ("expires_at", Some(Kind::String)),
];
const FILE_ONLY: [&str; 6] = ["base", "stage", "path", "mode", "content", "text"];
const ENV_ONLY: [&str; 2] = ["variable", "value"];

/// Reads a `provide` answer to a request sent in `version`.
pub fn parse_provide(body: &[u8], version: u32) -> Result<ProvideAnswer, RefuseClass> {
    let root = document(body, PROVIDE_MAX_BYTES)?;
    members(
        &root,
        &[
            ("version", Some(Kind::Number)),
            ("items", Some(Kind::Array)),
            ("problems", Some(Kind::Array)),
        ],
        &["version"],
    )?;
    if version_of(root.get("version").expect("required")) != Some(version) {
        return Err(RefuseClass::UnsupportedVersion);
    }
    let items = root.get("items").map(|n| n.elems.as_slice()).unwrap_or(&[]);
    let problems = root
        .get("problems")
        .map(|n| n.elems.as_slice())
        .unwrap_or(&[]);
    if items.len() > MAX_ITEMS || problems.len() > MAX_PROBLEMS {
        return Err(RefuseClass::TooMany);
    }
    let mut out = ProvideAnswer::default();
    let mut names = HashSet::new();
    for n in items {
        let item = parse_item(n)?;
        if !names.insert(item.name.clone()) {
            return Err(RefuseClass::BadItem);
        }
        out.items.push(item);
    }
    for n in problems {
        out.problems.push(parse_problem(n)?);
    }
    Ok(out)
}

fn parse_item(n: &Node) -> Result<PluginItem, RefuseClass> {
    if n.kind != Kind::Object {
        return Err(RefuseClass::WrongType);
    }
    members(n, &ITEM_MEMBERS, &["name", "kind"])?;
    let has = |m: &str| n.get(m).is_some();
    let text = |m: &str| n.get(m).map(|v| v.text.clone());
    let name = text("name").expect("required");
    let body = match n.get("kind").expect("required").text.as_str() {
        "file" => {
            if ENV_ONLY.iter().any(|m| has(m)) {
                return Err(RefuseClass::UnknownMember);
            }
            if !has("base") || !has("path") {
                return Err(RefuseClass::MissingMember);
            }
            let base = match text("base").as_deref() {
                Some("home") => Base::Home,
                Some("project") => Base::Project,
                _ => return Err(RefuseClass::BadItem),
            };
            let stage = match n.get("stage").map(|s| s.text.as_str()) {
                None if base == Base::Project => Stage::Two,
                None => Stage::One,
                Some("1") if base == Base::Home => Stage::One,
                Some("2") => Stage::Two,
                Some(_) => return Err(RefuseClass::BadItem),
            };
            let mode = match text("mode") {
                None => Mode::M0600,
                Some(m) => Mode::from_name(&m).ok_or(RefuseClass::BadItem)?,
            };
            let content = match (n.get("content"), n.get("text")) {
                (Some(c), None) => decode_content(&c.text).ok_or(RefuseClass::BadItem)?,
                (None, Some(t)) => t.text.clone().into_bytes(),
                _ => return Err(RefuseClass::BadItem),
            };
            ItemBody::File(FileItem {
                stage,
                base,
                path: text("path").expect("checked"),
                mode,
                content,
            })
        }
        "env" => {
            if FILE_ONLY.iter().any(|m| has(m)) {
                return Err(RefuseClass::UnknownMember);
            }
            if !has("variable") || !has("value") {
                return Err(RefuseClass::MissingMember);
            }
            ItemBody::Env(EnvItem {
                variable: text("variable").expect("checked"),
                value: text("value").expect("checked"),
            })
        }
        _ => return Err(RefuseClass::BadItem),
    };
    if !valid_item_name(&name) {
        return Err(RefuseClass::BadItem);
    }
    Ok(PluginItem {
        name,
        body,
        expires_at: text("expires_at"),
    })
}

fn parse_problem(n: &Node) -> Result<PluginProblem, RefuseClass> {
    if n.kind != Kind::Object {
        return Err(RefuseClass::WrongType);
    }
    members(
        n,
        &[("code", Some(Kind::String)), ("detail", Some(Kind::String))],
        &["code"],
    )?;
    let code = ProblemCode::from_name(&n.get("code").expect("required").text)
        .ok_or(RefuseClass::BadProblem)?;
    let detail = n.get("detail").map(|d| d.text.clone());
    if detail.as_ref().is_some_and(|d| d.len() > MAX_DETAIL_BYTES) {
        return Err(RefuseClass::BadProblem);
    }
    Ok(PluginProblem { code, detail })
}

impl ProvideAnswer {
    /// The problems' details, in order: what goes to the plugin's log.
    pub fn details(&self) -> Vec<String> {
        self.problems
            .iter()
            .filter_map(|p| p.detail.clone())
            .collect()
    }

    /// What the plugin `plugin` contributes: each item named
    /// `<plugin>.<name>`, each problem its code with this module's words
    /// ([`reported`]). No detail goes into it.
    pub fn into_contribution(self, plugin: &str) -> Contribution {
        Contribution {
            items: self
                .items
                .into_iter()
                .map(|i| Draft {
                    name: format!("{plugin}.{}", i.name),
                    body: i.body,
                    expires_at: i.expires_at,
                })
                .collect(),
            git_config: Vec::new(),
            problems: self
                .problems
                .into_iter()
                .map(|p| reported(plugin, p.code))
                .collect(),
            // A plugin binds nothing at the gate (its protocol has no `gate`).
            gate: Vec::new(),
            protected: Default::default(),
        }
    }
}

/// The app's words for a problem code a plugin reported.
pub fn code_words(code: ProblemCode) -> &'static str {
    match code {
        ProblemCode::MissingInput => "something it needs is not set",
        ProblemCode::Unreadable => "something it reads could not be read",
        ProblemCode::SignedOut => "it is signed out",
        ProblemCode::PassphraseProtected => "a key it holds has a passphrase",
        ProblemCode::Conflict => "two of its items conflict",
        ProblemCode::CommandFailed => "a command it runs failed",
        ProblemCode::TimedOut => "it ran out of time",
        ProblemCode::Expired => "what it holds has expired",
    }
}

/// A problem the plugin `plugin` reported, in the app's words:
/// `The plugin <name> reported: <words>.`
pub fn reported(plugin: &str, code: ProblemCode) -> ProblemDraft {
    ProblemDraft::new(
        code,
        format!("The plugin {plugin} reported: {}.", code_words(code)),
    )
}

/// The problem for an answer of the plugin `plugin` refused whole:
/// `command_failed`, naming the class.
pub fn refused(plugin: &str, class: RefuseClass) -> ProblemDraft {
    ProblemDraft::new(
        ProblemCode::CommandFailed,
        format!(
            "The plugin {plugin} gave an answer that was refused ({}).",
            class.as_str()
        ),
    )
}

/// A short digest of `parts` (each length-prefixed, so no two lists share
/// one): what a registration's and a descriptor's revisions are made of.
pub fn revision(parts: &[&[u8]]) -> String {
    let mut h = Sha256::new();
    for p in parts {
        h.update((p.len() as u64).to_be_bytes());
        h.update(p);
    }
    base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(&h.finalize()[..18])
}

#[cfg(test)]
mod tests;
