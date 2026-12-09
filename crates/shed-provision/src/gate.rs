//! Gate credentials (contract v3): a value the server binds at the shed's
//! gate, and the rules saying where the gate may send it. The server, not the
//! source, writes the placeholder into the guest: it replaces each occurrence
//! of a value in the items with the credential's placeholder before anything
//! is written, and refuses the whole answer if any form of a value is left
//! over (`gate_value_in_item`).
//!
//! The checks here are the contract's, rule for rule: [`credential_rule`],
//! [`across_refusal`], and the leftover forms and views of [`holds_value`]
//! (P-H). [`source_holds`] is the source's own, stricter search for a value
//! it must not send, and [`Protected`] the values it read for the gate.
//!
//! A protected value under 16 bytes (one the gate cannot carry) is searched
//! for as itself only: as a plain substring when it is 8 bytes or more, and
//! only as a whole word below that, so a value of one or two characters
//! does not match inside every key, token and word. Such a short value is
//! not searched for in its encoded forms.

use std::fmt;

use base64::Engine as _;

use crate::limits::{
    MAX_GATE_HEADER_BYTES, MAX_GATE_HOST_BYTES, MAX_GATE_RULES, MAX_GATE_USERNAME_BYTES,
    MAX_GATE_VALUE_BYTES, MIN_GATE_VALUE_BYTES, PLACEHOLDER_PREFIX,
};
use crate::rules::Rule;
use crate::text::valid_name;

/// How the gate writes a value into the header a rule names.
#[derive(Debug, Clone, Copy, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum GateScheme {
    /// `Bearer <value>`.
    Bearer,
    /// `Basic base64(<username>:<value>)`; with no username, the guest's.
    Basic,
    /// The value itself.
    Raw,
}

impl GateScheme {
    /// The scheme as the contract writes it.
    pub fn as_str(self) -> &'static str {
        match self {
            GateScheme::Bearer => "bearer",
            GateScheme::Basic => "basic",
            GateScheme::Raw => "raw",
        }
    }

    /// The scheme written `s` (lower case only), if there is one.
    pub fn from_name(s: &str) -> Option<GateScheme> {
        match s {
            "bearer" => Some(GateScheme::Bearer),
            "basic" => Some(GateScheme::Basic),
            "raw" => Some(GateScheme::Raw),
            _ => None,
        }
    }
}

/// Where a gate credential's value may go: one exact host, in one header,
/// written by one scheme. Its `Debug` shows the scheme and only the lengths
/// of the host, the header and the username: they come from the settings
/// and are screened for values read (P-I) only when the answer is built.
#[derive(Clone, PartialEq, Eq)]
pub struct GateRule {
    /// An exact host name (no `*`, lower case, no trailing dot, no address).
    pub host: String,
    /// 1 to 128 token characters, not a hop-by-hop or framing header.
    pub header: String,
    /// How the value is written.
    pub scheme: GateScheme,
    /// The `basic` user; with none, the gate keeps the guest's.
    pub username: Option<String>,
}

impl fmt::Debug for GateRule {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("GateRule")
            .field("host", &format_args!("<{} bytes>", self.host.len()))
            .field("header", &format_args!("<{} bytes>", self.header.len()))
            .field("scheme", &self.scheme)
            .field(
                "username",
                &self
                    .username
                    .as_ref()
                    .map(|u| format_args!("<{} bytes>", u.len()).to_string()),
            )
            .finish()
    }
}

/// One gate credential: its name, its value (never written into the shed:
/// the server puts a placeholder there) and its rules.
#[derive(Clone, PartialEq, Eq)]
pub struct GateCredential {
    /// Unique in the answer, `[a-z0-9][a-z0-9._-]{0,63}`.
    pub name: String,
    /// 16 to 1,024 bytes of `[A-Za-z0-9._~+/=-]`, never holding the
    /// placeholder prefix.
    pub value: String,
    /// 1 to 16 rules.
    pub rules: Vec<GateRule>,
}

impl fmt::Debug for GateCredential {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("GateCredential")
            .field("name", &self.name)
            .field("value", &format_args!("<{} bytes>", self.value.len()))
            .field("rules", &self.rules)
            .finish()
    }
}

/// Whether `v` is a value the gate can carry (P5(a)): 16 to 1,024 bytes of
/// `[A-Za-z0-9._~+/=-]`, not holding `shedgate_` (so no verdict ever depends
/// on which placeholder the server drew).
pub fn valid_gate_value(v: &str) -> bool {
    (MIN_GATE_VALUE_BYTES..=MAX_GATE_VALUE_BYTES).contains(&v.len())
        && v.bytes().all(|c| {
            c.is_ascii_alphanumeric() || matches!(c, b'.' | b'_' | b'~' | b'+' | b'/' | b'=' | b'-')
        })
        && !v.contains(PLACEHOLDER_PREFIX)
}

/// Whether `h` is an exact host in the gate's grammar: a lower-case DNS name
/// in its ASCII form of at most 253 bytes, labels of 1 to 63 of `a-z`, `0-9`
/// and `-` (not first or last), no `*`, no trailing dot, and a last label
/// that is not numeric (no address literal in any spelling).
pub fn valid_gate_host(h: &str) -> bool {
    if h.is_empty() || h.len() > MAX_GATE_HOST_BYTES || h.ends_with('.') {
        return false;
    }
    let labels: Vec<&str> = h.split('.').collect();
    for l in &labels {
        let b = l.as_bytes();
        if b.is_empty() || b.len() > 63 {
            return false;
        }
        for (i, c) in b.iter().enumerate() {
            match c {
                b'a'..=b'z' | b'0'..=b'9' => {}
                b'-' if i > 0 && i < b.len() - 1 => {}
                _ => return false,
            }
        }
    }
    !numeric_label(labels[labels.len() - 1])
}

fn numeric_label(l: &str) -> bool {
    match l.strip_prefix("0x") {
        Some(hex) => hex
            .bytes()
            .all(|c| c.is_ascii_digit() || (b'a'..=b'f').contains(&c)),
        None => l.bytes().all(|c| c.is_ascii_digit()),
    }
}

/// Whether `h` is a header name: 1 to 128 token characters (RFC 9110).
pub fn valid_header_name(h: &str) -> bool {
    !h.is_empty()
        && h.len() <= MAX_GATE_HEADER_BYTES
        && h.bytes()
            .all(|c| c.is_ascii_alphanumeric() || b"!#$%&'*+-.^_`|~".contains(&c))
}

/// Whether a credential may not set header `h`: a hop-by-hop or framing
/// header, in any case.
pub fn refused_header(h: &str) -> bool {
    let l = h.to_ascii_lowercase();
    matches!(
        l.as_str(),
        "host"
            | "content-length"
            | "transfer-encoding"
            | "connection"
            | "upgrade"
            | "te"
            | "trailer"
            | "keep-alive"
    ) || l.starts_with("proxy-")
}

/// Whether `u` is a username a `basic` rule may name: 1 to 255 bytes of
/// printable ASCII, no `:`.
pub fn valid_gate_username(u: &str) -> bool {
    !u.is_empty()
        && u.len() <= MAX_GATE_USERNAME_BYTES
        && u.bytes().all(|c| (0x20..=0x7e).contains(&c) && c != b':')
}

/// The rule a gate rule breaks on its own, in the contract's order, and the
/// member it breaks it at.
pub fn rule_rule(r: &GateRule) -> Option<(Rule, &'static str)> {
    raw_rule_rule(&r.host, &r.header, r.scheme.as_str(), r.username.as_deref())
}

/// [`rule_rule`] over a rule's members as written: `gate_bad_host`,
/// `gate_bad_header`, `gate_refused_header`, `gate_bad_scheme`,
/// `gate_bad_username`, in that order.
pub(crate) fn raw_rule_rule(
    host: &str,
    header: &str,
    scheme: &str,
    username: Option<&str>,
) -> Option<(Rule, &'static str)> {
    if host.contains('*') || !valid_gate_host(host) {
        return Some((Rule::GateBadHost, "host"));
    }
    if !valid_header_name(header) {
        return Some((Rule::GateBadHeader, "header"));
    }
    if refused_header(header) {
        return Some((Rule::GateRefusedHeader, "header"));
    }
    let Some(scheme) = GateScheme::from_name(scheme) else {
        return Some((Rule::GateBadScheme, "scheme"));
    };
    if let Some(u) = username {
        if scheme != GateScheme::Basic || !valid_gate_username(u) {
            return Some((Rule::GateBadUsername, "username"));
        }
    }
    None
}

/// The rule a gate credential breaks on its own, in the contract's order,
/// and where (`name`, `value`, `rules`, or `rules[j].<member>`).
pub fn credential_rule(c: &GateCredential) -> Option<(Rule, String)> {
    if !valid_name(&c.name) {
        return Some((Rule::GateBadName, "name".into()));
    }
    if !valid_gate_value(&c.value) {
        return Some((Rule::GateValueInvalid, "value".into()));
    }
    if c.rules.is_empty() {
        return Some((Rule::GateNoRules, "rules".into()));
    }
    if c.rules.len() > MAX_GATE_RULES {
        return Some((Rule::GateTooManyRules, "rules".into()));
    }
    c.rules
        .iter()
        .enumerate()
        .find_map(|(j, r)| rule_rule(r).map(|(rule, at)| (rule, format!("rules[{j}].{at}"))))
}

/// The first rule a list of gate credentials breaks across credentials
/// (P5(b), P-H): each rule is a full pass over all credentials, in the order
/// `gate_duplicate_name`, `gate_duplicate_value`, `gate_nested_value`;
/// within a pass the first credential that collides with an earlier one is
/// where it is broken. Returns the rule, that credential's index and the
/// member (`name` or `value`).
pub fn across_refusal(gate: &[GateCredential]) -> Option<(Rule, usize, &'static str)> {
    let pass = |collides: &dyn Fn(&GateCredential, &GateCredential) -> bool| {
        (0..gate.len()).find(|&j| gate[..j].iter().any(|e| collides(e, &gate[j])))
    };
    if let Some(j) = pass(&|e, c| e.name == c.name) {
        return Some((Rule::GateDuplicateName, j, "name"));
    }
    if let Some(j) = pass(&|e, c| e.value == c.value) {
        return Some((Rule::GateDuplicateValue, j, "value"));
    }
    if let Some(j) = pass(&|e, c| nested(&e.value, &c.value)) {
        return Some((Rule::GateNestedValue, j, "value"));
    }
    None
}

/// Whether one of two values is inside the other (equal ones included).
pub(crate) fn nested(a: &str, b: &str) -> bool {
    a.contains(b) || b.contains(a)
}

/// Values the settings mark for the gate that a source read from its
/// machine, whether or not a gate credential was bound for them (the
/// fail-closed rule R0): no item holding one is sent, except, on a v3
/// request, holding one that this answer sends as a gate credential (the
/// server puts the placeholder there). Its `Debug` shows how many, never
/// what.
#[derive(Clone, Default, PartialEq, Eq)]
pub struct Protected(Vec<String>);

impl Protected {
    /// Adds `v` (nothing when empty or already held).
    pub fn add(&mut self, v: impl Into<String>) {
        let v = v.into();
        if !v.is_empty() && !self.0.contains(&v) {
            self.0.push(v);
        }
    }

    /// Adds every value of `other`.
    pub fn extend(&mut self, other: Protected) {
        for v in other.0 {
            self.add(v);
        }
    }

    /// The values, in the order first added.
    pub fn values(&self) -> &[String] {
        &self.0
    }

    /// Whether none is held.
    pub fn is_empty(&self) -> bool {
        self.0.is_empty()
    }
}

impl fmt::Debug for Protected {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "Protected(<{} values>)", self.0.len())
    }
}

/// Whether `hay` holds `value` in any form of the contract's leftover check
/// (P5(d) as P-H pins it): any **form** of the value in any **view** of the
/// text. Views: the text as is; percent-decoded once (an invalid escape kept
/// as written); with JSON `\uXXXX` (surrogate pairs included) and `\/`
/// decoded once. Forms: the value; the standard and the URL-safe base64 of
/// the value, of `x` and the value, and of `xx` and the value, each with
/// every quantum that holds a byte outside the value trimmed (the three
/// alignments), unpadded; the value in lower-case and in upper-case hex. A
/// guard that refuses known encodings, not a proof.
pub fn holds_value(hay: &[u8], value: &[u8]) -> bool {
    holds_any_value(hay, &[value])
}

/// Whether `hay` holds any of `values` in any form ([`holds_value`]).
pub fn holds_any<'a>(hay: &[u8], values: impl IntoIterator<Item = &'a str>) -> bool {
    let values: Vec<&[u8]> = values.into_iter().map(str::as_bytes).collect();
    holds_any_value(hay, &values)
}

/// [`holds_value`] for many values, the text's views made once.
pub fn holds_any_value(hay: &[u8], values: &[&[u8]]) -> bool {
    let values: Vec<&[u8]> = values.iter().copied().filter(|v| !v.is_empty()).collect();
    if values.is_empty() || hay.is_empty() {
        return false;
    }
    in_views(&views(hay), &values)
}

fn in_views(views: &[View<'_>], values: &[&[u8]]) -> bool {
    values.iter().any(|v| {
        let forms = forms_of(v);
        views
            .iter()
            .any(|view| forms.iter().any(|f| find(&view.text, f)))
    })
}

/// The source's own search for values it must not send, stricter than the
/// contract's ([`holds_value`]), in each view of [`holds_value`]:
///
/// - a value under 16 bytes (one the gate cannot carry) is looked for as
///   itself only: as a plain substring when it is 8 bytes or more
///   ([`MIN_SUBSTRING_BYTES`]), and below that only as a whole word: not
///   next to a letter, a digit or one of `+ / _ -` (the base64 alphabets),
///   so a value of one or two characters does not match inside every key,
///   token and word;
/// - a longer one in every form of [`holds_value`], and also inside base64
///   wrapped across lines or encoded twice: each run of base64 characters
///   (ASCII white space inside it ignored; it ends at `=`) of at least 22
///   characters (a 16-byte value's base64 unpadded) is decoded at each of
///   its four offsets, its last partial quantum too, and searched again,
///   and the runs inside that decoded once more.
pub fn source_holds(hay: &[u8], value: &[u8]) -> bool {
    source_holds_any(hay, &[value])
}

/// [`source_holds`] for many values, the text's views made once.
pub fn source_holds_any(hay: &[u8], values: &[&[u8]]) -> bool {
    source_scan(hay, values, true)
}

/// [`source_holds_any`] without the search inside base64 runs: for a text
/// that is itself the base64 of one already searched (a file's content as
/// written), whose runs decode back to it.
pub(crate) fn source_holds_shallow(hay: &[u8], values: &[&[u8]]) -> bool {
    source_scan(hay, values, false)
}

fn source_scan(hay: &[u8], values: &[&[u8]], deep: bool) -> bool {
    if hay.is_empty() {
        return false;
    }
    let (short, long): (Vec<&[u8]>, Vec<&[u8]>) = values
        .iter()
        .copied()
        .filter(|v| !v.is_empty())
        .partition(|v| v.len() < MIN_GATE_VALUE_BYTES);
    if short.is_empty() && long.is_empty() {
        return false;
    }
    let views = views(hay);
    if short.iter().any(|v| {
        views.iter().any(|view| {
            if v.len() >= MIN_SUBSTRING_BYTES {
                find(&view.text, v)
            } else {
                find_word(&view.text, v)
            }
        })
    }) {
        return true;
    }
    !long.is_empty() && (in_views(&views, &long) || (deep && in_base64_runs(hay, &long, 1)))
}

/// A character of a word a short value is not matched inside: a letter, a
/// digit, or one of the base64 alphabets' others.
fn word_char(c: u8) -> bool {
    c.is_ascii_alphanumeric() || matches!(c, b'+' | b'/' | b'_' | b'-')
}

/// Whether `needle` is in `hay` with no [`word_char`] on either side.
fn find_word(hay: &[u8], needle: &[u8]) -> bool {
    if needle.is_empty() || hay.len() < needle.len() {
        return false;
    }
    (0..=hay.len() - needle.len()).any(|at| {
        &hay[at..at + needle.len()] == needle
            && (at == 0 || !word_char(hay[at - 1]))
            && hay.get(at + needle.len()).is_none_or(|c| !word_char(*c))
    })
}

/// The shortest value under 16 bytes [`source_holds`] looks for as a plain
/// substring; a shorter one only as a whole word.
pub const MIN_SUBSTRING_BYTES: usize = 8;

/// The shortest run of base64 characters [`source_holds`] decodes: the
/// unpadded base64 of the shortest value the gate carries (16 bytes).
const MIN_BASE64_RUN: usize = 22;

/// The engine runs are decoded with: padding optional, a last partial
/// quantum decoded (its spare bits ignored), so a value in a run's last
/// bytes is found.
const LENIENT: base64::engine::GeneralPurpose = base64::engine::GeneralPurpose::new(
    &base64::alphabet::STANDARD,
    base64::engine::GeneralPurposeConfig::new()
        .with_decode_padding_mode(base64::engine::DecodePaddingMode::Indifferent)
        .with_decode_allow_trailing_bits(true),
);

fn base64_char(c: u8) -> Option<u8> {
    match c {
        b'A'..=b'Z' | b'a'..=b'z' | b'0'..=b'9' | b'+' | b'/' => Some(c),
        b'-' => Some(b'+'),
        b'_' => Some(b'/'),
        _ => None,
    }
}

/// Whether a run of base64 in `hay`, decoded, holds one of `values` in a
/// form of [`holds_value`], or (with `depth` left) in such a run inside it.
fn in_base64_runs(hay: &[u8], values: &[&[u8]], depth: u8) -> bool {
    let mut i = 0;
    while i < hay.len() {
        if base64_char(hay[i]).is_none() {
            i += 1;
            continue;
        }
        let mut run = Vec::new();
        let mut j = i;
        while j < hay.len() {
            match base64_char(hay[j]) {
                Some(c) => run.push(c),
                None if hay[j].is_ascii_whitespace() => {}
                None => break,
            }
            j += 1;
        }
        if run.len() >= MIN_BASE64_RUN {
            for offset in 0..4 {
                let body = &run[offset..];
                // A lone last character carries no whole byte.
                let body = if body.len() % 4 == 1 {
                    &body[..body.len() - 1]
                } else {
                    body
                };
                let Ok(bytes) = LENIENT.decode(body) else {
                    continue;
                };
                if holds_any_value(&bytes, values)
                    || (depth > 0 && in_base64_runs(&bytes, values, depth - 1))
                {
                    return true;
                }
            }
        }
        i = j.max(i + 1);
    }
    false
}

/// The forms of `value` (P-H): itself (always the first); its base64 at the
/// three alignments, standard and URL-safe; its hex in lower and in upper
/// case.
pub(crate) fn forms_of(value: &[u8]) -> Vec<Vec<u8>> {
    let mut forms: Vec<Vec<u8>> = vec![value.to_vec()];
    for k in 0..3usize {
        let mut buf = vec![b'x'; k];
        buf.extend_from_slice(value);
        // The quanta that hold the value's bytes alone: from the first that
        // starts at or after it, to the last complete one (a quantum cut
        // short holds a following byte wherever the value is embedded).
        let first = k.div_ceil(3);
        let last = buf.len() / 3;
        if last <= first {
            continue;
        }
        for engine in [
            &base64::engine::general_purpose::STANDARD,
            &base64::engine::general_purpose::URL_SAFE,
        ] {
            let enc = engine.encode(&buf);
            let f = enc.as_bytes()[4 * first..4 * last].to_vec();
            if !forms.contains(&f) {
                forms.push(f);
            }
        }
    }
    let lower: String = value.iter().map(|b| format!("{b:02x}")).collect();
    forms.push(lower.to_ascii_uppercase().into_bytes());
    forms.push(lower.into_bytes());
    forms
}

/// One view of a text (P-H): the text as it is, or decoded once.
pub(crate) struct View<'a> {
    pub text: std::borrow::Cow<'a, [u8]>,
    /// Whether the view is decoded (not the text as it is).
    pub decoded: bool,
    /// When kept, each view byte's source: the bytes `[from, to)` of the text
    /// it was read from (an escape's bytes for a byte decoded from one).
    src: Option<Vec<(u32, u32)>>,
}

impl View<'_> {
    /// The bytes of the text that the view's bytes `[s, e)` (`e > s`) were
    /// read from. A view made without its sources is taken as the text.
    pub(crate) fn source(&self, s: usize, e: usize) -> (usize, usize) {
        match &self.src {
            Some(src) => (src[s].0 as usize, src[e - 1].1 as usize),
            None => (s, e),
        }
    }
}

/// The views of `hay` the forms are looked for in (P-H): as is,
/// percent-decoded once, and with JSON's `\u` and `\/` escapes decoded once.
fn views(hay: &[u8]) -> Vec<View<'_>> {
    views_of(hay, false)
}

/// [`views`], each decoded view keeping its bytes' sources when `keep`
/// (`internal/delivery/substitute.go`'s `viewsOf`).
pub(crate) fn views_of(hay: &[u8], keep: bool) -> Vec<View<'_>> {
    let mut out = vec![View {
        text: std::borrow::Cow::Borrowed(hay),
        decoded: false,
        src: None,
    }];
    if hay.contains(&b'%') {
        out.push(percent_view(hay, keep));
    }
    if hay.contains(&b'\\') {
        out.push(json_view(hay, keep));
    }
    out
}

/// Builds a decoded view, keeping each byte's source when asked.
struct ViewWriter {
    text: Vec<u8>,
    src: Option<Vec<(u32, u32)>>,
}

impl ViewWriter {
    fn new(n: usize, keep: bool) -> ViewWriter {
        ViewWriter {
            text: Vec::with_capacity(n),
            src: keep.then(|| Vec::with_capacity(n)),
        }
    }

    /// Adds `out`, read from the text's bytes `[from, to)`.
    fn write(&mut self, out: &[u8], from: usize, to: usize) {
        self.text.extend_from_slice(out);
        if let Some(src) = &mut self.src {
            // A text is at most the body's 6 MiB.
            let span = (from as u32, to as u32);
            src.extend(std::iter::repeat_n(span, out.len()));
        }
    }

    fn view(self) -> View<'static> {
        View {
            text: std::borrow::Cow::Owned(self.text),
            decoded: true,
            src: self.src,
        }
    }
}

fn find(hay: &[u8], needle: &[u8]) -> bool {
    if needle.is_empty() || hay.len() < needle.len() {
        return false;
    }
    let first = needle[0];
    let last_start = hay.len() - needle.len();
    let mut i = 0;
    while i <= last_start {
        match hay[i..=last_start].iter().position(|&c| c == first) {
            None => return false,
            Some(p) => {
                let at = i + p;
                if &hay[at..at + needle.len()] == needle {
                    return true;
                }
                i = at + 1;
            }
        }
    }
    false
}

fn hex_digit(c: u8) -> Option<u8> {
    match c {
        b'0'..=b'9' => Some(c - b'0'),
        b'a'..=b'f' => Some(c - b'a' + 10),
        b'A'..=b'F' => Some(c - b'A' + 10),
        _ => None,
    }
}

/// `hay` with each `%XX` (either case) made its byte; an invalid escape is
/// kept as written.
fn percent_view(hay: &[u8], keep: bool) -> View<'static> {
    let mut w = ViewWriter::new(hay.len(), keep);
    let mut i = 0;
    while i < hay.len() {
        if hay[i] == b'%' && i + 2 < hay.len() {
            if let (Some(h), Some(l)) = (hex_digit(hay[i + 1]), hex_digit(hay[i + 2])) {
                w.write(&[h << 4 | l], i, i + 3);
                i += 3;
                continue;
            }
        }
        w.write(&hay[i..=i], i, i + 1);
        i += 1;
    }
    w.view()
}

/// The code unit of a `\uXXXX` escape at `hay[i..]`, if there is one.
fn json_unit(hay: &[u8], i: usize) -> Option<u32> {
    if hay.get(i) != Some(&b'\\') || hay.get(i + 1) != Some(&b'u') || i + 6 > hay.len() {
        return None;
    }
    hay[i + 2..i + 6].iter().try_fold(0u32, |acc, c| {
        hex_digit(*c).map(|d| acc << 4 | u32::from(d))
    })
}

/// `hay` with JSON's escapes P-H names decoded once, in one pass from the
/// left: `\/` made `/`, and `\uXXXX` made the UTF-8 of its code point (a high
/// surrogate followed by a `\u` low surrogate made the pair's one code
/// point); a lone surrogate (each of its bytes its own), and every other
/// byte, kept as written, the reading going on at the next byte.
fn json_view(hay: &[u8], keep: bool) -> View<'static> {
    let mut w = ViewWriter::new(hay.len(), keep);
    let mut buf = [0u8; 4];
    let mut i = 0;
    while i < hay.len() {
        if hay[i] == b'\\' && hay.get(i + 1) == Some(&b'/') {
            w.write(b"/", i, i + 2);
            i += 2;
            continue;
        }
        if let Some(u) = json_unit(hay, i) {
            let (cp, used) = match u {
                0xD800..=0xDBFF => match json_unit(hay, i + 6) {
                    Some(lo @ 0xDC00..=0xDFFF) => {
                        (Some(0x10000 + ((u - 0xD800) << 10) + (lo - 0xDC00)), 12)
                    }
                    _ => (None, 6),
                },
                0xDC00..=0xDFFF => (None, 6),
                _ => (Some(u), 6),
            };
            match cp.and_then(char::from_u32) {
                Some(c) => w.write(c.encode_utf8(&mut buf).as_bytes(), i, i + used),
                None => {
                    for k in i..i + used {
                        w.write(&hay[k..=k], k, k + 1);
                    }
                }
            }
            i += used;
            continue;
        }
        w.write(&hay[i..=i], i, i + 1);
        i += 1;
    }
    w.view()
}

#[cfg(test)]
mod tests {
    use super::*;

    const V: &str = "SENTINELabcdef0123456789-_.~+/=xyz";

    fn rule(host: &str, header: &str, scheme: GateScheme, username: Option<&str>) -> GateRule {
        GateRule {
            host: host.into(),
            header: header.into(),
            scheme,
            username: username.map(str::to_string),
        }
    }

    #[test]
    fn values_the_gate_carries() {
        assert!(valid_gate_value(&"a".repeat(16)));
        assert!(valid_gate_value(&"a".repeat(1024)));
        assert!(valid_gate_value(V));
        for bad in [
            "a".repeat(15),
            "a".repeat(1025),
            format!("{}{}", "a".repeat(16), " "),
            format!("{}{}", "a".repeat(16), "!"),
            format!("{}{}", "a".repeat(16), "é"),
            format!("x{PLACEHOLDER_PREFIX}{}", "a".repeat(16)),
        ] {
            assert!(!valid_gate_value(&bad), "{bad:?}");
        }
    }

    #[test]
    fn hosts_in_the_gate_grammar() {
        for good in [
            "github.com",
            "api.example.test",
            "a",
            "x-1.example.test",
            "1a.b2",
        ] {
            assert!(valid_gate_host(good), "{good}");
        }
        for bad in [
            "",
            "*",
            "*.example.test",
            "a.*.test",
            "Example.test",
            "example.test.",
            "127.0.0.1",
            "a.0x7f",
            "2130706433",
            "-a.test",
            "a-.test",
            "a..test",
            "a_b.test",
            "[::1]",
            "a.test:443",
        ] {
            assert!(!valid_gate_host(bad), "{bad}");
        }
        assert!(valid_gate_host(&format!("{}.test", "a".repeat(63))));
        assert!(!valid_gate_host(&format!("{}.test", "a".repeat(64))));
        let long = vec!["a".repeat(49); 5].join(".");
        assert_eq!(long.len(), 249);
        assert!(valid_gate_host(&long));
        assert!(!valid_gate_host(&format!("{long}.abcd")));
    }

    #[test]
    fn headers_and_usernames() {
        assert!(valid_header_name("x-api-key"));
        assert!(valid_header_name("Authorization"));
        assert!(!valid_header_name(""));
        assert!(!valid_header_name("a b"));
        assert!(!valid_header_name(&"a".repeat(129)));
        for h in [
            "Host",
            "content-length",
            "Transfer-Encoding",
            "CONNECTION",
            "upgrade",
            "TE",
            "trailer",
            "Keep-Alive",
            "Proxy-Authorization",
            "proxy-x",
        ] {
            assert!(refused_header(h), "{h}");
        }
        assert!(!refused_header("authorization"));
        assert!(valid_gate_username("x-access-token"));
        for bad in ["", "a:b", "a\u{7f}", "a\tb"] {
            assert!(!valid_gate_username(bad), "{bad:?}");
        }
        assert!(!valid_gate_username(&"a".repeat(256)));
    }

    #[test]
    fn each_rule_in_order() {
        let ok = rule(
            "api.example.test",
            "Authorization",
            GateScheme::Bearer,
            None,
        );
        assert_eq!(rule_rule(&ok), None);
        let basic = rule(
            "git.example.test",
            "Authorization",
            GateScheme::Basic,
            Some("ada"),
        );
        assert_eq!(rule_rule(&basic), None);
        let cases = [
            (
                rule("*.example.test", "Host", GateScheme::Raw, Some("")),
                Rule::GateBadHost,
            ),
            (
                rule("a.test", "a b", GateScheme::Raw, Some("")),
                Rule::GateBadHeader,
            ),
            (
                rule("a.test", "Proxy-Authorization", GateScheme::Raw, Some("")),
                Rule::GateRefusedHeader,
            ),
            (
                rule("a.test", "x", GateScheme::Bearer, Some("ada")),
                Rule::GateBadUsername,
            ),
            (
                rule("a.test", "x", GateScheme::Basic, Some("")),
                Rule::GateBadUsername,
            ),
        ];
        for (r, want) in cases {
            assert_eq!(rule_rule(&r).map(|x| x.0), Some(want), "{r:?}");
        }
        for scheme in ["Bearer", "BASIC", "", "token"] {
            assert_eq!(
                raw_rule_rule("a.test", "x", scheme, Some("")).map(|x| x.0),
                Some(Rule::GateBadScheme),
                "{scheme}"
            );
        }
        let cred = |name: &str, value: &str, rules: Vec<GateRule>| GateCredential {
            name: name.into(),
            value: value.into(),
            rules,
        };
        assert_eq!(credential_rule(&cred("github", V, vec![ok.clone()])), None);
        assert_eq!(
            credential_rule(&cred("GitHub", "short", vec![])).map(|x| x.0),
            Some(Rule::GateBadName)
        );
        assert_eq!(
            credential_rule(&cred("github", "short", vec![])).map(|x| x.0),
            Some(Rule::GateValueInvalid)
        );
        assert_eq!(
            credential_rule(&cred("github", V, vec![])).map(|x| x.0),
            Some(Rule::GateNoRules)
        );
        assert_eq!(
            credential_rule(&cred("github", V, vec![ok.clone(); 17])).map(|x| x.0),
            Some(Rule::GateTooManyRules)
        );
        let mut rules = vec![ok.clone(); 16];
        rules[3].host = "Bad".into();
        assert_eq!(
            credential_rule(&cred("github", V, rules)),
            Some((Rule::GateBadHost, "rules[3].host".to_string()))
        );
        let a = cred("a", V, vec![ok.clone()]);
        let at = across_refusal;
        assert_eq!(
            at(&[a.clone(), cred("a", &"b".repeat(16), vec![])]),
            Some((Rule::GateDuplicateName, 1, "name"))
        );
        assert_eq!(
            at(&[a.clone(), cred("b", V, vec![])]),
            Some((Rule::GateDuplicateValue, 1, "value"))
        );
        assert_eq!(
            at(&[a.clone(), cred("b", &V[2..20], vec![])]),
            Some((Rule::GateNestedValue, 1, "value"))
        );
        assert_eq!(
            at(&[a.clone(), cred("b", &format!("{V}x"), vec![])]),
            Some((Rule::GateNestedValue, 1, "value"))
        );
        assert_eq!(at(&[a, cred("b", &"b".repeat(16), vec![])]), None);
    }

    /// P-H: each cross-credential rule is a full pass, name then value then
    /// nesting, so a later credential's duplicate name is found before an
    /// earlier one's duplicate value, and a later duplicate value before an
    /// earlier nesting.
    #[test]
    fn the_cross_rules_are_passes_in_order() {
        let c = |name: &str, value: &str| GateCredential {
            name: name.into(),
            value: value.into(),
            rules: vec![],
        };
        let (v1, v2) = ("1".repeat(16), "2".repeat(16));
        assert_eq!(
            across_refusal(&[c("a", &v1), c("b", &v1), c("a", &v2)]),
            Some((Rule::GateDuplicateName, 2, "name"))
        );
        let long = format!("{}xx", "C".repeat(16));
        let short = "C".repeat(16);
        assert_eq!(
            across_refusal(&[c("a", &long), c("b", &short), c("c", &long)]),
            Some((Rule::GateDuplicateValue, 2, "value"))
        );
        assert_eq!(
            across_refusal(&[c("a", &long), c("b", &short)]),
            Some((Rule::GateNestedValue, 1, "value"))
        );
    }

    #[test]
    fn protected_values_are_never_shown() {
        let mut p = Protected::default();
        p.add(V);
        p.add(V);
        p.add("");
        assert_eq!(p.values(), [V.to_string()]);
        let d = format!("{p:?} {:#?}", p);
        assert!(!d.contains("SENTINEL") && d.contains("1 values"), "{d}");
    }

    #[test]
    fn a_debug_never_shows_the_value() {
        let c = GateCredential {
            name: "github".into(),
            value: V.into(),
            rules: vec![rule(
                "sentinel-host.example",
                "x-sentinel-header",
                GateScheme::Basic,
                Some("SENTINEL-user"),
            )],
        };
        let d = format!("{c:?} {c:#?}");
        assert!(!d.contains(V) && d.contains("github"), "{d}");
        // The rule's metadata, read from the settings before P-I screens
        // it, shows as lengths only.
        assert!(!d.to_ascii_lowercase().contains("sentinel"), "{d}");
        assert!(d.contains("<21 bytes>") && d.contains("<13 bytes>"), "{d}");
    }

    /// Every form the leftover check knows is found, wherever it sits.
    #[test]
    fn every_form_is_found() {
        let v = V.as_bytes();
        let b64 = |e: &base64::engine::GeneralPurpose, pre: &[u8]| {
            let mut d = pre.to_vec();
            d.extend_from_slice(v);
            d.extend_from_slice(b"tail");
            e.encode(d).into_bytes()
        };
        let mut forms: Vec<Vec<u8>> = vec![format!("x{V}y").into_bytes()];
        for e in [
            &base64::engine::general_purpose::STANDARD,
            &base64::engine::general_purpose::URL_SAFE,
            &base64::engine::general_purpose::STANDARD_NO_PAD,
        ] {
            for pre in [&b""[..], b"u", b"us", b"use", b"user:"] {
                forms.push(b64(e, pre));
            }
        }
        let hex: String = v.iter().map(|b| format!("{b:02x}")).collect();
        forms.push(format!("0x{hex}").into_bytes());
        forms.push(hex.to_uppercase().into_bytes());
        // Base64 percent-encoded, as in a query string (the percent view holds
        // the base64 form).
        forms.push(
            base64::engine::general_purpose::STANDARD
                .encode(format!("user:{V}"))
                .replace('+', "%2B")
                .replace('/', "%2F")
                .into_bytes(),
        );
        // A non-ASCII `\u` escape and a surrogate pair decode before the value.
        forms.push(format!("\\u00e9\\ud83d\\ude00{}", V.replace('/', "\\/")).into_bytes());
        let pct: String = v.iter().map(|b| format!("%{b:02X}")).collect();
        forms.push(pct.clone().into_bytes());
        forms.push(pct.to_lowercase().into_bytes());
        forms.push(V.replace('/', "%2F").replace('+', "%2b").into_bytes());
        let ju: String = V.chars().map(|c| format!("\\u{:04X}", c as u32)).collect();
        forms.push(ju.into_bytes());
        forms.push(V.replace('/', "\\/").into_bytes());
        for f in forms {
            assert!(holds_value(&f, v), "{}", String::from_utf8_lossy(&f));
        }
        // The first letter upper-case, the rest lower: neither form.
        let first = hex.find(|c: char| c.is_ascii_lowercase()).unwrap();
        let mixed = format!(
            "{}{}{}",
            &hex[..first],
            hex[first..=first].to_uppercase(),
            &hex[first + 1..]
        );
        assert!(hex[first + 1..].contains(|c: char| c.is_ascii_lowercase()));
        for clean in [
            &b""[..],
            b"nothing here",
            &V.as_bytes()[..V.len() - 1],
            b"shedgate_abcdefghijklmnopqrstuvwxyz234567",
            // Hex in mixed case is neither form (P-H: lower or upper).
            mixed.as_bytes(),
        ] {
            assert!(!holds_value(clean, v), "{}", String::from_utf8_lossy(clean));
        }
        assert!(holds_any(
            format!("[{V}]").as_bytes(),
            ["nope-nope-nope-nope", V]
        ));
        assert!(!holds_any(b"x", ["nope-nope-nope-nope"]));
    }

    /// The forms are exactly P-H's: the quanta of the value alone at each
    /// alignment (none holding a byte before or after it), unpadded.
    #[test]
    fn the_base64_forms_are_whole_quanta_of_the_value() {
        let forms = forms_of(b"abcdefghijklmnop");
        let std = |b: &[u8]| base64::engine::general_purpose::STANDARD.encode(b);
        // k = 0: "abc def ghi jkl mno" (the "p" quantum is cut short).
        assert!(forms.contains(&std(b"abcdefghijklmno").into_bytes()));
        // k = 1: "xab" is trimmed, then "cde" to "mno"; k = 2: "xxa", then "bcd" to "nop".
        assert!(forms.contains(&std(b"cdefghijklmno").as_bytes()[..16].to_vec()));
        assert!(forms.contains(&std(b"bcdefghijklmnop").into_bytes()));
        assert!(forms.iter().all(|f| !f.contains(&b'=')));
        assert!(forms.contains(&b"6162636465666768696a6b6c6d6e6f70".to_vec()));
        assert!(forms.contains(&b"6162636465666768696A6B6C6D6E6F70".to_vec()));
    }

    /// The source's own search: a short value as itself only; a long one also
    /// in base64 wrapped across lines and in base64 of base64.
    #[test]
    fn the_source_search_is_stricter_and_short_values_are_raw_only() {
        let short = b"x";
        // "x" in base64 is "eA"; in hex "78": neither is searched for, nor
        // an "x" inside a word.
        assert!(!source_holds(b"eA== 78 ssh-rsa AAAAxB3 exist", short));
        assert!(source_holds(b"KEY=x\n", short));
        assert!(source_holds(b"KEY=\"x\"", short));
        assert!(source_holds(b"a x b", short));
        assert!(source_holds(b"x", short));
        assert!(source_holds(b"(%78)", short), "the views still apply");
        assert!(source_holds(b"KEY=x", short));
        assert!(!source_holds(b"KEY=xy /x/ x-y", short));
        let v = V.as_bytes();
        let blob = [b"header ".as_slice(), v, b" trailer of some length"].concat();
        let wrapped: String = base64::engine::general_purpose::STANDARD
            .encode(&blob)
            .as_bytes()
            .chunks(12)
            .map(|c| std::str::from_utf8(c).unwrap())
            .collect::<Vec<_>>()
            .join("\n");
        assert!(!holds_value(wrapped.as_bytes(), v), "not a contract form");
        assert!(source_holds(wrapped.as_bytes(), v));
        let twice = base64::engine::general_purpose::STANDARD
            .encode(base64::engine::general_purpose::STANDARD.encode(&blob));
        assert!(!holds_value(twice.as_bytes(), v));
        assert!(source_holds(twice.as_bytes(), v));
        assert!(!source_holds(
            b"the quick brown fox jumps over the lazy dog again",
            v
        ));
    }

    /// C4 r6 item 8: base64 wrapped across lines is decoded to its end. A
    /// 16-byte value alone (22 characters and `==`), and a value ending a
    /// blob whose length is not a multiple of 3 (its last quantum partial),
    /// are found however the text is wrapped.
    #[test]
    fn wrapped_base64_is_searched_to_its_last_byte() {
        let wrap = |b: &[u8], w: usize| -> Vec<u8> {
            base64::engine::general_purpose::STANDARD
                .encode(b)
                .as_bytes()
                .chunks(w)
                .collect::<Vec<_>>()
                .join(&b'\n')
        };
        let v16 = b"Sixteen-ByteKey1";
        assert_eq!(v16.len(), 16);
        for w in [8, 10, 12, 16] {
            let t = wrap(v16, w);
            assert!(source_holds(&t, v16), "{}", String::from_utf8_lossy(&t));
        }
        let v = V.as_bytes();
        for pre in 0..12 {
            let mut blob = b"ANTHROPIC_API_KEY=".to_vec();
            blob.extend(std::iter::repeat_n(b'p', pre));
            blob.extend_from_slice(v);
            for tail in [&b""[..], b"\n"] {
                let mut b = blob.clone();
                b.extend_from_slice(tail);
                let t = wrap(&b, 76);
                assert!(source_holds(&t, v), "pre {pre} tail {tail:?}");
            }
        }
    }

    /// C4 r6 item 9: a protected value of 8 to 15 bytes is found as a plain
    /// substring (inside a longer word too); one under 8 only as a whole
    /// word.
    #[test]
    fn a_short_value_of_eight_bytes_or_more_is_a_substring() {
        let eight = b"k3y-v4lu";
        assert!(source_holds(b"xx k3y-v4luyy", eight));
        assert!(source_holds(b"token_k3y-v4lu_tail", eight));
        assert!(source_holds(b"(%6b3y-v4lu)", eight), "the views apply");
        assert!(!source_holds(b"a3y-v4lu", eight));
        let seven = b"k3y-v4l";
        assert!(!source_holds(b"xxk3y-v4lyy", seven));
        assert!(source_holds(b"KEY=k3y-v4l\n", seven));
    }
}
