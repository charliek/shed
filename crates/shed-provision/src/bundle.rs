//! The bundle builder: every provider's contribution assembled into one
//! answer that keeps the contract's rules (so the server never refuses what
//! the source sends), and a redacted preview of it.
//!
//! In order: the providers whose `only` matches are selected; each one is
//! started only while the budget lasts (one it cannot start in time is a
//! `timed_out` problem and is skipped); each item it drafts is
//! held to the item rules, and one that breaks a rule becomes a problem;
//! the git config fragments are merged into one `.config/git/config` item
//! that replaces the file whole; `base: project` items are left out when
//! the shed gets no stage 2 (no project directory, or a mounted host
//! directory); items with one target, one name, or targets one inside the
//! other are all left out, with a `conflict` problem for each provider
//! involved (a `files` entry on `.config/git/config` and the git config
//! item are one such pair); the limits on items, file content and env size
//! are kept by leaving out what does not fit, with a problem; each item is
//! fingerprinted; problems past sixteen are dropped. The answer is then
//! encoded and parsed against the request, as the server will.
//!
//! Gate credentials (contract v3) are settled last ([`build_answer`]),
//! failing closed (R0): every value a provider read for the gate is
//! protected whether or not it was bound, and whether or not the delivery
//! asked that provider: one its `only` leaves out still protects what its
//! settings mark ([`Provider::protect`]), since another may copy what holds
//! it. One too late to start, or one that could not finish reading what it
//! marks, is asked too:
//! it reads its local files past the budget (a bounded read), and when what
//! it marks needs a command that cannot be run (none past the budget), every
//! item is left out instead (fail closed), with a problem. Each path is read once per
//! assembly, so what one provider marks is byte for byte what another
//! copies, even when the file changes meanwhile. Each credential is held to
//! the contract's rules before it is sent (P5(a)(b)); one that breaks a rule
//! is not sent, two of one value (or one inside the other) are both not sent,
//! and every item holding a value not sent is left out. On a v2 request (an
//! older server, or a stream whose header was stripped) there is no gate:
//! every item holding any such value is left out, with a `missing_input`
//! problem, so a value meant for the gate never reaches a shed through a v2
//! answer. On v3 the server is simulated per item, and an item it could not
//! put its placeholder in is left out too. Every problem is redacted after
//! the cap, and a last look at the answer as the server would write it
//! sends an empty answer instead of one that still holds a value.

use std::collections::HashMap;
use std::time::Instant;

use serde::Serialize;

use crate::answer::{
    answer_places, credential_places, env_file_size, item_places, landing, stand_in_placeholder,
    substitute, valid_message, with_text, Answer, Base, FileItem, Item, ItemBody, ItemKind, Mode,
    Problem, ProblemCode, Stage,
};
use crate::fingerprint::{fingerprint_body, FingerprintKey};
use crate::gate::{
    credential_rule, nested, source_holds_any, source_holds_shallow, GateCredential, Protected,
};
use crate::limits::{
    HOME_DIR, MAX_ENV_FILE_BYTES, MAX_FILE_BYTES, MAX_GATE_CREDENTIALS, MAX_ITEMS, MAX_PROBLEMS,
    MAX_TOTAL_FILE_BYTES, MAX_VALUE_BYTES, MIN_GATE_VALUE_BYTES, VERSION_3,
};
use crate::provider::{Context, Draft, GitSection, Provider};
use crate::reader::{OnceReader, Reader};
use crate::request::Request;
use crate::rules::{Refusal, Rule};
use crate::substitute::Substituted;
use crate::text::{
    check_path, check_value, check_variable, refused_home_target, valid_name, valid_time,
};

/// The git config item's name and provider.
pub const GIT_CONFIG_NAME: &str = "git-config";
/// Where the git config item lands, under home.
pub const GIT_CONFIG_PATH: &str = ".config/git/config";

/// A built answer and its preview.
#[derive(Debug, Clone)]
pub struct Built {
    /// The answer to send.
    pub answer: Answer,
    /// What it holds, with no value.
    pub preview: Preview,
}

/// What a delivery holds, with no value and no content: what the desktop's
/// Preferences preview and its delivery log show.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct Preview {
    /// Each item: its name, provider, target, size and fingerprint.
    pub items: Vec<PreviewItem>,
    /// What could not be delivered.
    pub problems: Vec<Problem>,
    /// Each provider asked, and what came of it.
    pub providers: Vec<ProviderReport>,
    /// What is held at the gate rather than delivered (v3): each credential
    /// by name and the hosts it may go to, never its value. Absent when
    /// nothing is held there (and always on v2, which has no gate).
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub gate: Vec<PreviewGate>,
}

/// One credential held at the gate, redacted: its name and where the gate
/// may use it. No value.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct PreviewGate {
    /// The credential's name.
    pub name: String,
    /// Where its value may go.
    pub rules: Vec<PreviewGateRule>,
}

/// Where the gate may use a credential: one host, one header, one scheme.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct PreviewGateRule {
    /// The host.
    pub host: String,
    /// The header the value is written into.
    pub header: String,
    /// How it is written (`bearer`, `basic` or `raw`).
    pub scheme: String,
}

impl PreviewGate {
    /// The redacted form of `c`.
    pub fn of(c: &GateCredential) -> PreviewGate {
        PreviewGate {
            name: c.name.clone(),
            rules: c
                .rules
                .iter()
                .map(|r| PreviewGateRule {
                    host: r.host.clone(),
                    header: r.header.clone(),
                    scheme: r.scheme.as_str().to_string(),
                })
                .collect(),
        }
    }
}

/// One item, redacted.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct PreviewItem {
    /// The item's name.
    pub name: String,
    /// Its provider.
    pub provider: String,
    /// File or env.
    pub kind: ItemKind,
    /// The stage it is written at.
    pub stage: u8,
    /// A file's base.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub base: Option<Base>,
    /// A file's path, or an env item's variable.
    pub target: String,
    /// A file's mode.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub mode: Option<Mode>,
    /// Bytes of content or value.
    pub size: usize,
    /// The fingerprint.
    pub fingerprint: String,
    /// When it goes stale.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub expires_at: Option<String>,
}

impl PreviewItem {
    /// The redacted form of `item`.
    pub fn of(item: &Item) -> PreviewItem {
        let (base, mode) = match &item.body {
            ItemBody::File(f) => (Some(f.base), Some(f.mode)),
            ItemBody::Env(_) => (None, None),
        };
        PreviewItem {
            name: item.name.clone(),
            provider: item.provider.clone(),
            kind: item.kind(),
            stage: item.stage().number(),
            base,
            target: item.target().to_string(),
            mode,
            size: item.size(),
            fingerprint: item.fingerprint.clone(),
            expires_at: item.expires_at.clone(),
        }
    }
}

/// What became of one provider.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct ProviderReport {
    /// The provider.
    pub provider: String,
    /// Whether it ran: false when its `only` rules left this delivery out,
    /// or when it could not be started before the budget passed (a
    /// `timed_out` problem says so).
    pub ran: bool,
    /// Whether it has `only` rules (a preview does not judge them).
    pub restricted: bool,
}

/// Builds the answer to `request`, from the server named `server`, out of
/// `providers` (the enabled ones, in order), reading through `reader` and
/// fingerprinting under `key`. `now` is the host's wall clock (Unix
/// seconds) and `budget` the instant by which the answer must be given
/// (the request's deadline less a margin; `None` for no bound): a provider
/// that cannot be started before it is skipped with a `timed_out` problem.
/// An error is a refusal of the built answer by the contract's own rules,
/// which the builder exists to prevent: a bug, not a person's mistake.
pub fn build_answer(
    request: &Request,
    server: &str,
    now: i64,
    budget: Option<Instant>,
    providers: &[&dyn Provider],
    reader: &dyn Reader,
    key: &FingerprintKey,
) -> Result<Built, Refusal> {
    build_answer_noted(
        request,
        server,
        now,
        budget,
        providers,
        reader,
        key,
        Vec::new(),
    )
}

/// The most notes [`build_answer_noted`] keeps.
pub const MAX_NOTES: usize = 4;

/// [`build_answer`], with `notes` (at most [`MAX_NOTES`]): problems the
/// caller says first, such as the desktop's word that plugins run unsafely.
/// Their room is kept before the gate's problems are capped, so neither is
/// dropped unsaid. Every problem, the notes too, is held to the gate's
/// values last.
#[allow(clippy::too_many_arguments)]
pub fn build_answer_noted(
    request: &Request,
    server: &str,
    now: i64,
    budget: Option<Instant>,
    providers: &[&dyn Provider],
    reader: &dyn Reader,
    key: &FingerprintKey,
    notes: Vec<Problem>,
) -> Result<Built, Refusal> {
    let ctx = Context::answer(server, request, now, budget);
    let assembled = assemble(&ctx, providers, reader, key);
    let mut problems: Vec<Problem> = notes.into_iter().take(MAX_NOTES).collect();
    let settled = settle_gate(
        request.version,
        assembled.items,
        assembled.gate,
        assembled.protected,
        MAX_PROBLEMS - problems.len(),
    );
    // The gate's problems next, so the cap never drops them.
    problems.extend(settled.problems);
    problems.extend(assembled.problems);
    problems.truncate(MAX_PROBLEMS);
    // Every diagnostic is redacted after the cap, whoever wrote it.
    let problems = problems
        .into_iter()
        .map(|p| redacted(p, &settled.values))
        .collect();
    let (answer, guard) = guarded(
        Answer {
            version: request.version,
            id: request.id.clone(),
            items: settled.items,
            problems,
            gate: settled.gate,
        },
        request,
        &settled.values,
    );
    answer.validate(request)?;
    // The preview is local, never sent: when the last look sent the bare
    // answer, it says why the delivery came back empty.
    let problems = match guard {
        Guard::Bare => vec![problem(
            GATE_PROBLEM_PROVIDER,
            ProblemCode::MissingInput,
            GUARD_BARE_NOTE,
        )],
        Guard::Passed | Guard::Fixed => answer.problems.clone(),
    };
    let preview = Preview {
        items: answer.items.iter().map(PreviewItem::of).collect(),
        problems,
        providers: assembled.reports,
        gate: answer.gate.iter().map(PreviewGate::of).collect(),
    };
    Ok(Built { answer, preview })
}

/// What `providers` would deliver, with no request, at `now` (Unix seconds):
/// every `only` rule is let through (the report says which providers have
/// them), project items are kept, every problem is kept, and there is no
/// budget.
pub fn preview(
    now: i64,
    providers: &[&dyn Provider],
    reader: &dyn Reader,
    key: &FingerprintKey,
) -> Preview {
    let assembled = assemble(&Context::preview(now), providers, reader, key);
    // Held to every value read for the gate, as an answer's places are:
    // each problem as [`redacted`] holds it, each item's name and target as
    // [`unless_holds`] does.
    let mut read = assembled.protected;
    for (_, c) in &assembled.gate {
        read.add(c.value.clone());
    }
    let values = Values {
        kept: Vec::new(),
        withheld: read.values().to_vec(),
    };
    let all = values.all();
    // The credentials a delivery would send, by the rule it applies
    // ([`eligible_gate`]): the same list, so a Check cannot show as held
    // what a delivery refuses.
    let gate = eligible_gate(assembled.gate.clone(), &all)
        .0
        .iter()
        .map(PreviewGate::of)
        .collect();
    let items = assembled
        .items
        .iter()
        .map(|it| {
            let mut p = PreviewItem::of(it);
            p.name = unless_holds(&p.name, &all, "an item").to_string();
            p.target = unless_holds(&p.target, &all, "a target").to_string();
            p
        })
        .collect();
    Preview {
        items,
        problems: assembled
            .problems
            .into_iter()
            .map(|p| redacted(p, &values))
            .collect(),
        providers: assembled.reports,
        gate,
    }
}

struct Assembled {
    items: Vec<Item>,
    problems: Vec<Problem>,
    reports: Vec<ProviderReport>,
    /// Each gate credential, by the provider that bound it, in order.
    gate: Vec<(String, GateCredential)>,
    /// Every value a provider read for the gate.
    protected: Protected,
}

/// The provider a problem is put under when the one it is about cannot be
/// named (its own name would repeat a gate value).
pub const GATE_PROBLEM_PROVIDER: &str = "delivery";

/// The one problem of an answer the last look stopped ([`guarded`]).
pub const GUARD_MESSAGE: &str =
    "the answer held a value meant for the gate where it may not go, so nothing was delivered";

/// The local note (a [`Preview`]'s problem, never sent) when the last look
/// sent the bare answer: even [`GUARD_MESSAGE`] held a value read for the
/// gate, so the answer that went says nothing.
pub const GUARD_BARE_NOTE: &str = "the answer held a value meant for the gate where it may not go, and so did the problem saying so: an empty answer with no problem was sent";

/// What the last look ([`guarded`]) did.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Guard {
    /// The answer went as built.
    Passed,
    /// An empty answer with [`GUARD_MESSAGE`] went in its place.
    Fixed,
    /// The bare answer (the request's version and id only) went.
    Bare,
}

/// The items and gate credentials an answer carries, settled.
struct SettledGate {
    items: Vec<Item>,
    gate: Vec<GateCredential>,
    problems: Vec<Problem>,
    /// Every value read for the gate, sent or not: what no problem may
    /// hold, and what no place but `gate` may hold once the server has put
    /// its placeholders in.
    values: Values,
}

/// The values an answer is held to: those it sends in `gate` (`kept`, v3
/// only) and every other one read for the gate (`withheld`).
#[derive(Default)]
struct Values {
    kept: Vec<String>,
    withheld: Vec<String>,
}

impl Values {
    fn all(&self) -> Vec<&[u8]> {
        self.kept
            .iter()
            .chain(&self.withheld)
            .map(|v| v.as_bytes())
            .collect()
    }

    fn withheld(&self) -> Vec<&[u8]> {
        self.withheld.iter().map(|v| v.as_bytes()).collect()
    }

    fn kept(&self) -> Vec<&[u8]> {
        self.kept.iter().map(|v| v.as_bytes()).collect()
    }
}

/// Why a gate credential was not sent, in fixed words.
fn refusal_words(rule: crate::rules::Rule) -> &'static str {
    use crate::rules::Rule;
    match rule {
        Rule::GateTooManyCredentials => "an answer holds at most 64 gate credentials",
        Rule::GateBadName => "its name is not one the contract allows",
        Rule::GateValueInvalid => {
            "its value is not 16 to 1,024 characters of A-Z, a-z, 0-9 and . _ ~ + / = -"
        }
        Rule::GateNoRules | Rule::GateTooManyRules => "it needs 1 to 16 rules",
        Rule::GateBadHost => "a rule's host is not an exact host name",
        Rule::GateBadHeader | Rule::GateRefusedHeader => "a rule's header is not one it may set",
        Rule::GateBadScheme => "a rule's scheme is not bearer, basic or raw",
        Rule::GateBadUsername => "a rule's username is not one it may name",
        Rule::GateDuplicateName => "another gate credential has its name",
        _ => "it breaks the contract's rules",
    }
}

/// Why a credential whose name or rule holds a value is not sent (P-I).
const METADATA_WORDS: &str = "its name or one of its rules holds a value meant for the gate";

/// Whether a credential's name, or a rule's host, header, scheme or username,
/// holds one of `values` (16 bytes or more) in any form the source searches
/// for (P-I). A shorter value is not looked for there: those places come
/// from the settings and the providers, never from what a source read.
fn metadata_holds(c: &GateCredential, values: &[&[u8]]) -> bool {
    !values.is_empty()
        && credential_places(c, "gate")
            .iter()
            .any(|(_, hay)| source_holds_any(hay, values))
}

/// `name` if it holds none of `values` (the source's search), else
/// `fallback`.
fn unless_holds<'a>(name: &'a str, values: &[&[u8]], fallback: &'a str) -> &'a str {
    if source_holds_any(name.as_bytes(), values) {
        fallback
    } else {
        name
    }
}

/// The provider a problem put in the place of something left out names:
/// `provider` only when it is a valid name holding none of `values` (the
/// source's search), else [`GATE_PROBLEM_PROVIDER`] (§3a).
fn provider_named<'a>(provider: &'a str, values: &[&[u8]]) -> &'a str {
    if valid_name(provider) {
        unless_holds(provider, values, GATE_PROBLEM_PROVIDER)
    } else {
        GATE_PROBLEM_PROVIDER
    }
}

/// The message of a problem put in the place of one that held a value.
pub const PROBLEM_LEFT_OUT: &str = "a problem held a value meant for the gate and was left out";

/// `p`, or, when any of its members (provider, code, message) holds one of
/// `values` in any form the source searches for, a `missing_input` problem
/// in its place (§3a: a problem holding a value is left out whole, never
/// edited), naming its provider only as [`provider_named`] allows.
fn redacted(p: Problem, values: &Values) -> Problem {
    let all = values.all();
    if all.is_empty() {
        return p;
    }
    let holds = [p.provider.as_str(), p.code.as_str(), p.message.as_str()]
        .iter()
        .any(|m| source_holds_any(m.as_bytes(), &all));
    if !holds {
        return p;
    }
    problem(
        provider_named(&p.provider, &all),
        ProblemCode::MissingInput,
        PROBLEM_LEFT_OUT,
    )
}

/// The last look before an answer goes (R0): `a` as the server would
/// write it into the shed (each value it sends in `gate` replaced, in the
/// items' content and values, by a stand-in of the placeholder's length),
/// serialized without `gate`, must hold no value read for the gate in any
/// form the source searches for; and `a` as sent must hold none it does
/// not send in `gate`. An answer that fails is not sent: an empty answer
/// with one fixed problem goes in its place (with none, if even that
/// failed), and what it did is said ([`Guard`]).
fn guarded(a: Answer, request: &Request, values: &Values) -> (Answer, Guard) {
    if !leaks(&a, values) {
        return (a, Guard::Passed);
    }
    let fixed = Answer::empty(
        request,
        vec![problem(
            GATE_PROBLEM_PROVIDER,
            ProblemCode::MissingInput,
            GUARD_MESSAGE,
        )],
    );
    if !leaks(&fixed, values) {
        return (fixed, Guard::Fixed);
    }
    // The last fallback holds only the request's own version and id (the
    // server's random 32 hex digits, which it parsed and sent): nothing the
    // source read. It goes unchecked, since not answering would only make
    // the request time out; the caller's preview says why it is empty.
    (Answer::empty(request, Vec::new()), Guard::Bare)
}

/// Whether `a` holds a value it may not ([`guarded`]).
fn leaks(a: &Answer, values: &Values) -> bool {
    let all = values.all();
    if all.is_empty() {
        return false;
    }
    let mut written = Answer {
        gate: Vec::new(),
        ..a.clone()
    };
    let scans = substitute(&mut written.items, &stand_ins(&values.kept));
    // A text the server's substitution would break is refused there.
    if scans.iter().any(|st| st.broken) {
        return true;
    }
    // The items as the server's leftover rule reads them: each placeholder
    // `shedgate_` and one separator byte (a file's content also as the
    // answer carried it, below).
    let read = Answer {
        items: written
            .items
            .iter()
            .zip(&scans)
            .map(|(it, st)| with_text(it, &st.scan))
            .collect(),
        ..written.clone()
    };
    // A value under 16 bytes is looked for only where a value is written
    // (a whole word in a path, a content, a value or a problem): every
    // place of the serialized answer would hold one or two characters.
    let (short, long): (Vec<&[u8]>, Vec<&[u8]>) = all
        .iter()
        .copied()
        .partition(|v| v.len() < MIN_GATE_VALUE_BYTES);
    let withheld: Vec<&[u8]> = values
        .withheld()
        .into_iter()
        .filter(|v| v.len() >= MIN_GATE_VALUE_BYTES)
        .collect();
    let sent = Answer {
        gate: Vec::new(),
        ..a.clone()
    };
    // Where the server looks (each place, decoded, as it parses them), and
    // the bytes on the wire, with and without the server's replacements:
    // as it reads them, and as they are written into the shed (stricter: a
    // placeholder that completes a value there is caught too).
    let in_places = |x: &Answer, values: &[&[u8]]| {
        !values.is_empty()
            && answer_places(x)
                .iter()
                .any(|(_, hay)| source_holds_any(hay, values))
    };
    if !long.is_empty()
        && ([&read, &written]
            .iter()
            .any(|x| in_places(x, &long) || source_holds_any(&x.to_json(), &long))
            || scans.iter().any(|st| sent_holds(st, &long)))
    {
        return true;
    }
    if in_places(&sent, &withheld) || source_holds_any(&sent.to_json(), &withheld) {
        return true;
    }
    // P-I: no credential's name or rule holds a value.
    if a.gate.iter().any(|c| metadata_holds(c, &long)) {
        return true;
    }
    !short.is_empty()
        && (a.items.iter().any(|it| short_holds(it, &short))
            || a.problems.iter().any(|p| {
                [p.provider.as_str(), p.code.as_str(), p.message.as_str()]
                    .iter()
                    .any(|m| source_holds_any(m.as_bytes(), &short))
            }))
}

/// Each of `kept` with a stand-in of the server's placeholder form.
fn stand_ins(kept: &[String]) -> Vec<(String, String)> {
    kept.iter()
        .enumerate()
        .map(|(k, v)| (v.clone(), stand_in_placeholder("stand-in", k)))
        .collect()
}

/// Whether one of the short `values` (under 16 bytes) is, as a whole word,
/// where an item writes a value: its path, its decoded content, its value.
fn short_holds(it: &Item, values: &[&[u8]]) -> bool {
    match &it.body {
        ItemBody::File(f) => {
            source_holds_any(f.path.as_bytes(), values) || source_holds_any(&f.content, values)
        }
        ItemBody::Env(e) => source_holds_any(e.value.as_bytes(), values),
    }
}

/// Whether `it` holds one of `values` anywhere, in any form the source
/// searches for: a value of 16 bytes or more in any of its places
/// ([`item_places`]; its content as written only in the forms of
/// [`crate::gate::holds_value`], since its base64 runs decode back to the
/// content); a shorter one as [`short_holds`] finds it.
fn item_holds(it: &Item, values: &[&[u8]]) -> bool {
    let (short, long): (Vec<&[u8]>, Vec<&[u8]>) = values
        .iter()
        .copied()
        .partition(|v| v.len() < MIN_GATE_VALUE_BYTES);
    if !short.is_empty() && short_holds(it, &short) {
        return true;
    }
    if long.is_empty() {
        return false;
    }
    let mut contents = 0;
    item_places(it).iter().any(|(m, hay)| {
        if *m == "content" {
            contents += 1;
            if contents == 2 {
                return source_holds_shallow(hay, &long);
            }
        }
        source_holds_any(hay, &long)
    })
}

/// At most `room` of `problems`: when they do not all fit, the first
/// `room - 1` and one saying how many more there were, so none is dropped
/// unsaid.
fn capped(
    mut problems: Vec<Problem>,
    room: usize,
    more: impl Fn(usize) -> Problem,
) -> Vec<Problem> {
    if room == 0 {
        return Vec::new();
    }
    if problems.len() > room {
        let rest = problems.len() - (room - 1);
        problems.truncate(room - 1);
        problems.push(more(rest));
    }
    problems
}

/// The credentials of `bound` an answer would carry, and a problem for each
/// it would not: the contract's rules, then (P-I) no value read for the gate
/// in a name or a rule, equal or nested values (both out), a name kept before,
/// and the 64th. `all` is every value read for the gate. One function for
/// [`settle_gate`] and the preview, so what a Check lists as held is what a
/// delivery sends.
fn eligible_gate(
    bound: Vec<(String, GateCredential)>,
    all: &[&[u8]],
) -> (Vec<GateCredential>, Vec<Problem>) {
    let name_of = |provider: &str, name: &str| {
        (
            provider_named(provider, all).to_string(),
            unless_holds(name, all, "a credential").to_string(),
        )
    };
    let mut cred_problems: Vec<Problem> = Vec::new();
    let refused = |provider: &str, name: &str, why: &str| {
        problem(
            provider,
            ProblemCode::MissingInput,
            &format!(
                "gate credential {name} was not sent, and items holding its value were left out: {why}"
            ),
        )
    };
    // Each on its own: the contract's rules, then (P-I) no value read for
    // the gate in its name or a rule, where the server would refuse the
    // whole answer.
    let long: Vec<&[u8]> = all
        .iter()
        .copied()
        .filter(|v| v.len() >= MIN_GATE_VALUE_BYTES)
        .collect();
    let mut cands: Vec<(String, GateCredential)> = Vec::new();
    for (provider, c) in bound {
        let why = credential_rule(&c)
            .map(|(rule, _)| refusal_words(rule))
            .or_else(|| metadata_holds(&c, &long).then_some(METADATA_WORDS));
        match why {
            None => cands.push((provider, c)),
            Some(why) => {
                let (p, n) = name_of(&provider, &c.name);
                cred_problems.push(refused(&p, &n, why));
            }
        }
    }
    // Equal or nested values: both out, one problem naming the first pair.
    // Every earlier match is out too, not only the first (X, Y, then one
    // holding both: all three).
    let mut out = vec![false; cands.len()];
    for j in 0..cands.len() {
        let hits: Vec<usize> = (0..j)
            .filter(|&i| nested(&cands[i].1.value, &cands[j].1.value))
            .collect();
        if let Some(&i) = hits.first() {
            for &h in &hits {
                out[h] = true;
            }
            out[j] = true;
            let (p, a) = name_of(&cands[i].0, &cands[i].1.name);
            let (_, b) = name_of(&cands[j].0, &cands[j].1.name);
            cred_problems.push(problem(
                &p,
                ProblemCode::MissingInput,
                &format!(
                    "gate credentials {a} and {b} were not sent, and items holding their values were left out: one's value is the other's or inside it"
                ),
            ));
        }
    }
    // A name a credential kept before has; then past the 64th.
    let mut kept: Vec<GateCredential> = Vec::new();
    for ((provider, c), gone) in cands.into_iter().zip(out) {
        if gone {
            continue;
        }
        let rule = if kept.iter().any(|k| k.name == c.name) {
            Some(crate::rules::Rule::GateDuplicateName)
        } else if kept.len() >= MAX_GATE_CREDENTIALS {
            Some(crate::rules::Rule::GateTooManyCredentials)
        } else {
            None
        };
        match rule {
            None => kept.push(c),
            Some(rule) => {
                let (p, n) = name_of(&provider, &c.name);
                cred_problems.push(refused(&p, &n, refusal_words(rule)));
            }
        }
    }
    (kept, cred_problems)
}

/// Settles the gate credentials `bound` and the values `protected` against
/// the answer's `items`, for a request of `version`, with `room` problems
/// to say what became of them.
///
/// Each credential is held to the contract's rules (P5(a)(b)) before it is
/// sent, and one that breaks one is not sent, with a problem: first each
/// on its own; then any two whose values are equal or one inside the other
/// are both not sent (never merged: a merge would leave the second name's
/// placeholder with no value), with one problem naming both; then a name
/// another kept credential has; then any past the 64th.
///
/// On v3 the credentials kept are sent in `gate`. Every other value read
/// for the gate is withheld: on v2 all of them. An item holding a withheld
/// value in any form the source searches for is left out. On v3 the server
/// is then simulated: each kept value is replaced by a stand-in of the
/// placeholder's length, and an item that still holds a kept value in any
/// form or place, or that breaks its size rule, is left out; then, while
/// the files' total or the env file is over its limit, the largest file or
/// env item is. Each item left out has a `missing_input` problem (one for
/// the rest past what fits).
fn settle_gate(
    version: u32,
    items: Vec<Item>,
    bound: Vec<(String, GateCredential)>,
    protected: Protected,
    room: usize,
) -> SettledGate {
    let mut read = protected;
    for (_, c) in &bound {
        read.add(c.value.clone());
    }
    let all: Vec<&[u8]> = read.values().iter().map(|v| v.as_bytes()).collect();
    let (kept, cred_problems) = eligible_gate(bound, &all);
    let v3 = version >= VERSION_3;
    let gate = if v3 { kept } else { Vec::new() };
    let values = Values {
        kept: gate.iter().map(|c| c.value.clone()).collect(),
        withheld: read
            .values()
            .iter()
            .filter(|v| !gate.iter().any(|c| &c.value == *v))
            .cloned()
            .collect(),
    };
    let item_problem = |it: &Item| {
        let item = unless_holds(&it.name, &all, "an item");
        let provider = provider_named(&it.provider, &all);
        problem(
            provider,
            ProblemCode::MissingInput,
            &if v3 {
                format!(
                    "{item} was left out: it holds a value meant for the gate, which the server could not replace there"
                )
            } else {
                format!(
                    "{item} was left out: it holds a value bound at the gate, and this request (delivery v2) has no gate"
                )
            },
        )
    };
    let mut item_problems: Vec<Problem> = Vec::new();
    let withheld = values.withheld();
    let mut left: Vec<Item> = Vec::with_capacity(items.len());
    for it in items {
        if !withheld.is_empty() && item_holds(&it, &withheld) {
            item_problems.push(item_problem(&it));
        } else {
            left.push(it);
        }
    }
    if v3 && !values.kept.is_empty() {
        left = simulated(left, &values, |it| item_problems.push(item_problem(it)));
    }
    let cred_problems = capped(cred_problems, room / 2, |n| {
        problem(
            GATE_PROBLEM_PROVIDER,
            ProblemCode::MissingInput,
            &format!("{n} more gate credentials were not sent, and items holding their values were left out"),
        )
    });
    let room = room - cred_problems.len();
    let item_problems = capped(item_problems, room, |n| {
        problem(
            GATE_PROBLEM_PROVIDER,
            ProblemCode::MissingInput,
            &format!("{n} more items holding a value meant for the gate were left out"),
        )
    });
    let mut problems = cred_problems;
    problems.extend(item_problems);
    SettledGate {
        items: left,
        gate,
        problems,
        values,
    }
}

/// Whether a file's content as the answer carried it, read as the server
/// reads it (`st.sent`: each base64 group of a replaced byte one separator
/// byte), holds one of `values` in any form the source searches for. Its
/// base64 runs decode to bytes the scan holds, searched already.
fn sent_holds(st: &Substituted, values: &[&[u8]]) -> bool {
    !st.sent.is_empty() && source_holds_shallow(&st.sent, values)
}

/// The server simulated on `items` (v3, review item 7): each kept value
/// replaced by a stand-in of the placeholder's length, each text in one
/// pass as the server does it; an item whose text that breaks (two
/// occurrences sharing a byte, or a form in a view not exactly one), that
/// then holds a kept value in any form or place (read as the server reads
/// it, each placeholder `shedgate_` and one separator byte, a file's content
/// also as the answer carried it; and, stricter, as written into the shed),
/// or that breaks its own size rule, is left out (told to
/// `dropped`); then, while the files' total or the env file is over its
/// limit, the largest file or env item.
fn simulated(items: Vec<Item>, values: &Values, mut dropped: impl FnMut(&Item)) -> Vec<Item> {
    let pairs = stand_ins(&values.kept);
    let kept = values.kept();
    let mut left: Vec<(Item, Item)> = Vec::with_capacity(items.len());
    for it in items {
        let mut written = it.clone();
        let st = substitute(std::slice::from_mut(&mut written), &pairs)
            .pop()
            .expect("one item, one text");
        let too_large = match &written.body {
            ItemBody::File(f) => f.content.len() > MAX_FILE_BYTES,
            ItemBody::Env(e) => e.value.len() > MAX_VALUE_BYTES,
        };
        if st.broken
            || too_large
            || item_holds(&with_text(&written, &st.scan), &kept)
            || sent_holds(&st, &kept)
            || item_holds(&written, &kept)
        {
            dropped(&it);
        } else {
            left.push((it, written));
        }
    }
    loop {
        let written: Vec<Item> = left.iter().map(|(_, w)| w.clone()).collect();
        let total: usize = written
            .iter()
            .map(|w| match &w.body {
                ItemBody::File(f) => f.content.len(),
                ItemBody::Env(_) => 0,
            })
            .sum();
        let largest = |kind: ItemKind| {
            (0..left.len())
                .filter(|&i| left[i].1.kind() == kind)
                .max_by_key(|&i| match &left[i].1.body {
                    ItemBody::File(f) => f.content.len(),
                    ItemBody::Env(e) => e.variable.len() + e.value.len(),
                })
        };
        let over = if total > MAX_TOTAL_FILE_BYTES {
            largest(ItemKind::File)
        } else if env_file_size(&written) > MAX_ENV_FILE_BYTES {
            largest(ItemKind::Env)
        } else {
            None
        };
        match over {
            Some(i) => {
                let (it, _) = left.remove(i);
                dropped(&it);
            }
            None => break,
        }
    }
    left.into_iter().map(|(it, _)| it).collect()
}

/// A drafted item and who made it: the provider, or for the git config
/// item, every provider whose fragment is in it.
struct Candidate {
    provider: String,
    draft: Draft,
    owners: Vec<String>,
}

fn problem(provider: &str, code: ProblemCode, message: &str) -> Problem {
    // A provider's message that breaks the message rule is replaced, never
    // cut: the rule exists so a message cannot carry what it should not.
    let message = if valid_message(message) {
        message.to_string()
    } else {
        "the provider's message was not printable text of at most 256 bytes".to_string()
    };
    Problem {
        provider: provider.to_string(),
        code,
        message,
    }
}

/// The problem of a provider whose gate values could not be read (its
/// command could not be run, or not in time), so that no item was
/// delivered: `timed_out` when the budget had run out, else `unreadable`.
pub const UNREAD_PROBLEM: &str = "the values this provider holds at the gate could not be read, so they could not be kept out of other items; no item was delivered, since any could hold one";

fn assemble(
    ctx: &Context<'_>,
    providers: &[&dyn Provider],
    reader: &dyn Reader,
    key: &FingerprintKey,
) -> Assembled {
    let request = ctx.request;
    let project_dir = request.and_then(|r| r.shed.project_dir.as_deref());
    let mut problems = Vec::new();
    let mut reports = Vec::new();
    let mut candidates: Vec<Candidate> = Vec::new();
    let mut git: Vec<(String, Vec<GitSection>)> = Vec::new();
    let mut gate: Vec<(String, GateCredential)> = Vec::new();
    let mut protected = Protected::default();
    // Providers not asked whose marked values could not be read in time.
    let mut unread: Vec<String> = Vec::new();
    // Each path is read once in this assembly: what one provider marks for
    // the gate is what another copies, even if the file changes meanwhile.
    let reader = &OnceReader::new(reader);

    // Select first: which providers this delivery asks, by their `only`
    // rules alone.
    let selected: Vec<(&dyn Provider, bool)> = providers
        .iter()
        .map(|p| (*p, p.only().is_none_or(|o| ctx.allows(o))))
        .collect();
    for (p, chosen) in selected {
        let name = p.name().to_string();
        let restricted = p.only().is_some();
        // The budget is checked before each provider starts: one it cannot
        // start in time is skipped, and says so.
        let late = chosen && ctx.out_of_time();
        reports.push(ProviderReport {
            provider: name.clone(),
            ran: chosen && !late,
            restricted,
        });
        if late {
            problems.push(problem(
                &name,
                ProblemCode::TimedOut,
                "the request's time ran out before this provider could start",
            ));
        }
        if !chosen || late {
            // Not asked, its marked values are protected all the same (R0):
            // another provider may copy what holds them.
            match p.protect(ctx, reader) {
                Some(pr) => protected.extend(pr),
                None => unread.push(name),
            }
            continue;
        }
        let c = p.provide(ctx, reader);
        // It could not finish reading what it marks (a command that could not
        // be run, a read refused past the budget): it protects as one not
        // asked does, and fails closed when it cannot.
        if c.marks_unread() {
            match p.protect(ctx, reader) {
                Some(pr) => protected.extend(pr),
                None => unread.push(name.clone()),
            }
        }
        for pd in &c.problems {
            problems.push(problem(&name, pd.code, &pd.message));
        }
        for d in c.items {
            match check_draft(&d, project_dir) {
                None => candidates.push(Candidate {
                    provider: name.clone(),
                    owners: vec![name.clone()],
                    draft: d,
                }),
                Some(rule) => {
                    problems.push(problem(&name, draft_code(rule), &draft_message(&d, rule)))
                }
            }
        }
        gate.extend(c.gate.into_iter().map(|g| (name.clone(), g)));
        protected.extend(c.protected);
        if !c.git_config.is_empty() {
            git.push((name, c.git_config));
        }
    }

    // A provider's marked values could not be read (a command that could
    // not be run, or not in time): any item could hold one, so none goes.
    if !unread.is_empty() {
        let code = if ctx.out_of_time() {
            ProblemCode::TimedOut
        } else {
            ProblemCode::Unreadable
        };
        for name in &unread {
            problems.push(problem(name, code, UNREAD_PROBLEM));
        }
        candidates.clear();
        git.clear();
    }

    if !git.is_empty() {
        let text = render_git_config(git.iter().flat_map(|(_, s)| s.iter()));
        candidates.push(Candidate {
            provider: GIT_CONFIG_NAME.to_string(),
            owners: git.iter().map(|(n, _)| n.clone()).collect(),
            draft: Draft {
                name: GIT_CONFIG_NAME.to_string(),
                body: ItemBody::File(FileItem {
                    stage: Stage::One,
                    base: Base::Home,
                    path: GIT_CONFIG_PATH.to_string(),
                    mode: Mode::M0600,
                    content: text.into_bytes(),
                }),
                expires_at: None,
            },
        });
    }

    // A shed that gets no stage 2 is sent no project item.
    if let Some(r) = request {
        if r.stage2_dir().is_none() {
            candidates
                .retain(|c| !matches!(&c.draft.body, ItemBody::File(f) if f.base == Base::Project));
        }
    }

    // Conflicts: one target, one name, or one file inside another. Indexed,
    // so the work grows with the items' total path length rather than with
    // the square of their number (an env file may hold tens of thousands of
    // lines before any limit applies), and every conflict is still found.
    let keys: Vec<String> = candidates
        .iter()
        .map(|c| match &c.draft.body {
            ItemBody::Env(e) => format!("env:{}", e.variable),
            ItemBody::File(f) => landing(f.base, &f.path, project_dir),
        })
        .collect();
    let conflicted = conflicts(&candidates, &keys);
    let mut told: Vec<String> = Vec::new();
    for (c, _) in candidates.iter().zip(&conflicted).filter(|(_, x)| **x) {
        for owner in &c.owners {
            if !told.contains(owner) {
                told.push(owner.clone());
                problems.push(problem(
                    owner,
                    ProblemCode::Conflict,
                    "two items write the same target, or one inside the other; neither was delivered",
                ));
            }
        }
    }
    let candidates: Vec<Candidate> = candidates
        .into_iter()
        .zip(conflicted)
        .filter_map(|(c, x)| (!x).then_some(c))
        .collect();

    // The limits, in order: what does not fit is left out.
    let mut items: Vec<Item> = Vec::new();
    let (mut file_total, mut env_total) = (0usize, 0usize);
    for c in candidates {
        let (file_bytes, env_bytes) = match &c.draft.body {
            ItemBody::File(f) => (f.content.len(), 0),
            ItemBody::Env(e) => (0, e.variable.len() + 1 + e.value.len() + 1),
        };
        if items.len() >= MAX_ITEMS
            || file_total + file_bytes > MAX_TOTAL_FILE_BYTES
            || env_total + env_bytes > MAX_ENV_FILE_BYTES
        {
            for owner in &c.owners {
                problems.push(problem(
                    owner,
                    ProblemCode::Unreadable,
                    &format!(
                        "{} was left out: the answer is at its size limit",
                        c.draft.name
                    ),
                ));
            }
            continue;
        }
        file_total += file_bytes;
        env_total += env_bytes;
        items.push(Item {
            name: c.draft.name,
            provider: c.provider,
            fingerprint: fingerprint_body(key, &c.draft.body),
            body: c.draft.body,
            expires_at: c.draft.expires_at,
        });
    }
    Assembled {
        items,
        problems,
        reports,
        gate,
        protected,
    }
}

/// Which candidates conflict: a name or a target (`keys`) that two share,
/// or a file landing at a directory prefix of where another lands.
fn conflicts(candidates: &[Candidate], keys: &[String]) -> Vec<bool> {
    let mut conflicted = vec![false; candidates.len()];
    let mut by_name: HashMap<&str, Vec<usize>> = HashMap::new();
    let mut by_key: HashMap<&str, Vec<usize>> = HashMap::new();
    for (i, c) in candidates.iter().enumerate() {
        by_name.entry(c.draft.name.as_str()).or_default().push(i);
        by_key.entry(keys[i].as_str()).or_default().push(i);
    }
    for group in by_name.values().chain(by_key.values()) {
        if group.len() > 1 {
            for &i in group {
                conflicted[i] = true;
            }
        }
    }
    // A file is nested under another when one of its ancestors (each prefix
    // ending before a `/`) is another file's key. Env keys are never
    // ancestors: they hold no `/` and live in their own `env:` space.
    let files: HashMap<&str, &Vec<usize>> = by_key
        .iter()
        .filter(|(_, g)| matches!(candidates[g[0]].draft.body, ItemBody::File(_)))
        .map(|(k, g)| (*k, g))
        .collect();
    for (i, c) in candidates.iter().enumerate() {
        if !matches!(c.draft.body, ItemBody::File(_)) {
            continue;
        }
        let key = keys[i].as_str();
        for (cut, _) in key.match_indices('/') {
            if let Some(outer) = files.get(&key[..cut]) {
                conflicted[i] = true;
                for &j in outer.iter() {
                    conflicted[j] = true;
                }
            }
        }
    }
    conflicted
}

/// The item rule a draft breaks on its own, judged where it lands, or
/// `None`.
pub fn check_draft(d: &Draft, project_dir: Option<&str>) -> Option<Rule> {
    if !valid_name(&d.name) {
        return Some(Rule::BadName);
    }
    match &d.body {
        ItemBody::File(f) => {
            if f.base == Base::Project && f.stage != Stage::Two {
                return Some(Rule::ProjectBaseStage);
            }
            if let Some(rule) = check_path(&f.path) {
                return Some(rule);
            }
            if let Some(rel) =
                landing(f.base, &f.path, project_dir).strip_prefix(&format!("{HOME_DIR}/"))
            {
                if refused_home_target(rel) {
                    return Some(Rule::RefusedTarget);
                }
            }
            if f.content.len() > MAX_FILE_BYTES {
                return Some(Rule::FileTooLarge);
            }
        }
        ItemBody::Env(e) => {
            if let Some(rule) = check_variable(&e.variable).or_else(|| check_value(&e.value)) {
                return Some(rule);
            }
        }
    }
    if d.expires_at.as_deref().is_some_and(|t| !valid_time(t)) {
        return Some(Rule::BadTime);
    }
    None
}

fn draft_code(rule: Rule) -> ProblemCode {
    match rule {
        Rule::FileTooLarge
        | Rule::BadVariable
        | Rule::RefusedVariable
        | Rule::ValueEmpty
        | Rule::ValueTooLong
        | Rule::ValueNotPrintable
        | Rule::ValueEdgeSpace => ProblemCode::Unreadable,
        _ => ProblemCode::MissingInput,
    }
}

fn draft_message(d: &Draft, rule: Rule) -> String {
    // The draft's name is the provider's own text, checked before it is
    // shown: a name that breaks its rule is not repeated.
    if valid_name(&d.name) {
        format!(
            "{} breaks the contract's rule {}; it was not delivered",
            d.name, rule
        )
    } else {
        format!("an item breaks the contract's rule {rule}; it was not delivered")
    }
}

/// Renders git config sections as one file, merging sections with the same
/// name and subsection (entries in the order given).
pub fn render_git_config<'a>(sections: impl Iterator<Item = &'a GitSection>) -> String {
    let mut merged: Vec<GitSection> = Vec::new();
    for s in sections {
        match merged
            .iter_mut()
            .find(|m| m.name == s.name && m.subsection == s.subsection)
        {
            Some(m) => m.entries.extend(s.entries.iter().cloned()),
            None => merged.push(s.clone()),
        }
    }
    let mut out = String::from("# Written by shed delivery; replaced whole at every delivery.\n");
    for s in &merged {
        match &s.subsection {
            Some(sub) => {
                out.push('[');
                out.push_str(&s.name);
                out.push_str(" \"");
                for c in sub.chars() {
                    if c == '"' || c == '\\' {
                        out.push('\\');
                    }
                    out.push(c);
                }
                out.push_str("\"]\n");
            }
            None => {
                out.push('[');
                out.push_str(&s.name);
                out.push_str("]\n");
            }
        }
        for (k, v) in &s.entries {
            out.push('\t');
            out.push_str(k);
            if v.is_empty() {
                out.push_str(" =\n");
                continue;
            }
            out.push_str(" = ");
            out.push_str(&git_value(v));
            out.push('\n');
        }
    }
    out
}

/// A git config value, quoted when git would otherwise read it otherwise.
fn git_value(v: &str) -> String {
    let needs =
        v.starts_with(' ') || v.ends_with(' ') || v.contains(['#', ';', '"', '\\', '\n', '\t']);
    if !needs {
        return v.to_string();
    }
    let mut out = String::from("\"");
    for c in v.chars() {
        match c {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\n' => out.push_str("\\n"),
            '\t' => out.push_str("\\t"),
            c => out.push(c),
        }
    }
    out.push('"');
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::answer::{env_file_size, EnvItem};
    use crate::gate::{holds_value, source_holds};
    use crate::only::Only;
    use crate::provider::{Contribution, ProblemDraft};
    use crate::request::parse_request;
    use crate::testing::FakeReader;

    /// A provider that contributes what it was made with.
    struct Toy {
        name: &'static str,
        only: Option<Only>,
        c: Contribution,
    }

    impl Provider for Toy {
        fn name(&self) -> &str {
            self.name
        }
        fn only(&self) -> Option<&Only> {
            self.only.as_ref()
        }
        fn provide(&self, _ctx: &Context<'_>, _reader: &dyn Reader) -> Contribution {
            self.c.clone()
        }
    }

    fn file(name: &str, base: Base, path: &str, size: usize) -> Draft {
        Draft {
            name: name.into(),
            body: ItemBody::File(FileItem {
                stage: if base == Base::Project {
                    Stage::Two
                } else {
                    Stage::One
                },
                base,
                path: path.into(),
                mode: Mode::M0600,
                content: vec![b'x'; size],
            }),
            expires_at: None,
        }
    }

    fn env(name: &str, variable: &str, value: &str) -> Draft {
        Draft {
            name: name.into(),
            body: ItemBody::Env(EnvItem {
                variable: variable.into(),
                value: value.into(),
            }),
            expires_at: None,
        }
    }

    fn toy(name: &'static str, items: Vec<Draft>) -> Toy {
        Toy {
            name,
            only: None,
            c: Contribution {
                items,
                ..Contribution::default()
            },
        }
    }

    fn request(extra: &str) -> Request {
        let body = format!(
            "{{\"version\":2,\"id\":\"0123456789abcdef0123456789abcdef\",\"reason\":\"create\",\"deadline\":\"2026-11-23T10:00:30Z\",\"user\":\"ada\",\"shed\":{{\"name\":\"widgets\",\"id\":\"q6c3\",\"backend\":\"firecracker\"{extra}}}}}"
        );
        parse_request(body.as_bytes()).unwrap()
    }

    fn repo_request() -> Request {
        request(",\"repo\":{\"url\":\"git@git.example.test:example/widgets.git\",\"name\":\"example/widgets\"},\"project_dir\":\"/home/shed/widgets\"")
    }

    /// The host's clock in these tests: the request's day.
    const NOW: i64 = 1_795_428_000;

    fn key() -> FingerprintKey {
        FingerprintKey::from_bytes([7; 32])
    }

    fn build(providers: &[&dyn Provider], req: &Request) -> Built {
        build_answer(
            req,
            "work",
            NOW,
            None,
            providers,
            &FakeReader::new("/home/ada"),
            &key(),
        )
        .unwrap()
    }

    fn names(b: &Built) -> Vec<&str> {
        b.answer.items.iter().map(|i| i.name.as_str()).collect()
    }

    fn codes(b: &Built) -> Vec<(&str, ProblemCode)> {
        b.answer
            .problems
            .iter()
            .map(|p| (p.provider.as_str(), p.code))
            .collect()
    }

    #[test]
    fn git_fragments_merge_into_one_item() {
        let mut a = toy("a", vec![]);
        a.c.git_config = vec![GitSection::new("commit", &[("gpgsign", "true")])];
        let mut b = toy("b", vec![]);
        b.c.git_config = vec![
            GitSection::sub(
                "credential",
                "https://github.com",
                &[("helper", ""), ("helper", "!gh auth git-credential")],
            ),
            GitSection::new("commit", &[("verbose", "true")]),
        ];
        let built = build(&[&a, &b], &repo_request());
        assert_eq!(names(&built), vec![GIT_CONFIG_NAME]);
        let ItemBody::File(f) = &built.answer.items[0].body else {
            panic!()
        };
        assert_eq!(f.path, GIT_CONFIG_PATH);
        assert_eq!(f.mode, Mode::M0600);
        let text = String::from_utf8(f.content.clone()).unwrap();
        assert!(
            text.contains("[commit]\n\tgpgsign = true\n\tverbose = true\n"),
            "{text}"
        );
        assert!(text.contains("[credential \"https://github.com\"]\n\thelper =\n\thelper = !gh auth git-credential\n"), "{text}");
    }

    #[test]
    fn a_file_on_the_git_config_conflicts_and_neither_is_delivered() {
        let mut signer = toy(
            "ssh-key",
            vec![file("ssh-key", Base::Home, ".ssh/id_ed25519", 3)],
        );
        signer.c.git_config = vec![GitSection::new("commit", &[("gpgsign", "true")])];
        let files = toy(
            "files",
            vec![file("files.git", Base::Home, ".config/git/config", 3)],
        );
        let built = build(&[&signer, &files], &repo_request());
        assert_eq!(names(&built), vec!["ssh-key"]);
        assert_eq!(
            codes(&built),
            vec![
                ("files", ProblemCode::Conflict),
                ("ssh-key", ProblemCode::Conflict)
            ]
        );
        // A project item landing there is the same target.
        let above = request(",\"project_dir\":\"/home/shed/.config/git\"");
        let files = toy("files", vec![file("files.git", Base::Project, "config", 3)]);
        let built = build(&[&signer, &files], &above);
        assert_eq!(names(&built), vec!["ssh-key"]);
    }

    #[test]
    fn duplicate_nested_and_named_twice_are_all_left_out() {
        let a = toy(
            "a",
            vec![
                file("a.one", Base::Home, "widgets/.env", 1),
                file("a.two", Base::Home, "x", 1),
                env("a.v", "TOKEN", "1"),
                file("a.keep", Base::Home, "ab/c", 1),
            ],
        );
        let b = toy(
            "b",
            vec![
                file("b.one", Base::Project, ".env", 1),
                file("b.two", Base::Home, "x/y", 1),
                env("b.v", "TOKEN", "2"),
                file("a.keep", Base::Home, "other", 1),
                file("b.keep", Base::Home, "a", 1),
            ],
        );
        let built = build(&[&a, &b], &repo_request());
        assert_eq!(names(&built), vec!["b.keep"]);
        assert_eq!(
            codes(&built),
            vec![("a", ProblemCode::Conflict), ("b", ProblemCode::Conflict)]
        );
    }

    #[test]
    fn project_items_go_only_where_stage_2_is_written() {
        let p = toy(
            "files",
            vec![
                file("files.env", Base::Project, ".env", 1),
                file("files.rc", Base::Home, ".rc", 1),
            ],
        );
        assert_eq!(
            names(&build(&[&p], &repo_request())),
            vec!["files.env", "files.rc"]
        );
        assert_eq!(names(&build(&[&p], &request(""))), vec!["files.rc"]);
        let local = request(",\"local_dir\":\"widgets\",\"project_dir\":\"/home/shed/widgets\"");
        assert_eq!(names(&build(&[&p], &local)), vec!["files.rc"]);
        // A preview keeps them.
        let pv = preview(NOW, &[&p], &FakeReader::new("/home/ada"), &key());
        assert_eq!(pv.items.len(), 2);
    }

    #[test]
    fn drafts_breaking_a_rule_become_problems() {
        let p = toy(
            "p",
            vec![
                file("p.keys", Base::Home, ".ssh/authorized_keys", 1),
                file("p.dot", Base::Home, ".ssh/./authorized_keys", 1),
                file("p.big", Base::Home, "big", MAX_FILE_BYTES + 1),
                env("p.path", "PATH", "/x"),
                env("p.space", "OK", "trailing "),
                env("Bad Name", "OK2", "v"),
                env("p.good", "GOOD", "a \"$b\" c"),
            ],
        );
        let built = build(&[&p], &repo_request());
        assert_eq!(names(&built), vec!["p.good"]);
        let msgs: Vec<&str> = built
            .answer
            .problems
            .iter()
            .map(|p| p.message.as_str())
            .collect();
        assert!(msgs[0].contains("refused_target"), "{msgs:?}");
        assert!(msgs[1].contains("path_dot_segment"));
        assert_eq!(built.answer.problems[2].code, ProblemCode::Unreadable);
        assert!(msgs[3].contains("refused_variable"));
        assert!(msgs[4].contains("value_edge_space"));
        assert!(!msgs[5].contains("Bad Name"));
        assert!(msgs.iter().all(|m| !m.contains("trailing")));
    }

    #[test]
    fn many_items_are_checked_in_linear_time() {
        // A 256 KiB env file of `A=1` lines: 65,536 drafts with one name and
        // one target. All conflict; none is delivered; it returns at once.
        let start = std::time::Instant::now();
        let same: Vec<Draft> = (0..65_536).map(|_| env("p.a", "A", "1")).collect();
        let built = build(&[&toy("p", same)], &repo_request());
        assert!(built.answer.items.is_empty());
        assert_eq!(codes(&built), vec![("p", ProblemCode::Conflict)]);
        // Distinct names and targets, one nested pair at the very end.
        let mut many: Vec<Draft> = (0..65_536)
            .map(|i| file(&format!("p.f{i}"), Base::Home, &format!("d{i}/f"), 1))
            .collect();
        many.push(file("p.outer", Base::Home, "d65535", 1));
        let built = build(&[&toy("p", many)], &repo_request());
        assert_eq!(built.answer.items.len(), MAX_ITEMS);
        assert!(built
            .answer
            .items
            .iter()
            .all(|i| i.name != "p.f65535" && i.name != "p.outer"));
        assert_eq!(built.answer.problems[0].code, ProblemCode::Conflict);
        assert!(
            start.elapsed() < std::time::Duration::from_secs(20),
            "{:?}",
            start.elapsed()
        );
    }

    #[test]
    fn nesting_is_found_at_every_depth_and_across_bases() {
        let p = toy(
            "p",
            vec![
                file("p.deep", Base::Home, "a/b/c/d", 1),
                file("p.mid", Base::Home, "a/b", 1),
                file("p.sib", Base::Home, "a/bc", 1),
                file("p.proj", Base::Project, "x/y", 1),
                file("p.home", Base::Home, "widgets/x", 1),
                env("p.env", "A", "1"),
            ],
        );
        let built = build(&[&p], &repo_request());
        assert_eq!(names(&built), vec!["p.sib", "p.env"]);
    }

    #[test]
    fn limits_leave_out_what_does_not_fit() {
        let many: Vec<Draft> = (0..90)
            .map(|i| env(&format!("p.v{i}"), &format!("V{i}"), "x"))
            .collect();
        let built = build(&[&toy("p", many)], &repo_request());
        assert_eq!(built.answer.items.len(), MAX_ITEMS);
        assert_eq!(built.answer.problems.len(), MAX_PROBLEMS);
        let big: Vec<Draft> = (0..5)
            .map(|i| {
                file(
                    &format!("p.f{i}"),
                    Base::Home,
                    &format!("f{i}"),
                    MAX_FILE_BYTES,
                )
            })
            .collect();
        let built = build(&[&toy("p", big)], &repo_request());
        assert_eq!(built.answer.items.len(), 4);
        assert_eq!(built.answer.problems.len(), 1);
        let wide: Vec<Draft> = (0..40)
            .map(|i| env(&format!("p.w{i}"), &format!("W{i}"), &"y".repeat(8192)))
            .collect();
        let built = build(&[&toy("p", wide)], &repo_request());
        assert!(env_file_size(&built.answer.items) <= MAX_ENV_FILE_BYTES);
        assert_eq!(built.answer.items.len(), 31);
    }

    #[test]
    fn only_rules_skip_a_provider_and_the_preview_says_so() {
        let mut p = toy("p", vec![env("p.v", "V", "x")]);
        p.only = Some(Only {
            servers: Some(vec!["home".into()]),
            ..Only::default()
        });
        let built = build(&[&p], &repo_request());
        assert!(built.answer.items.is_empty());
        assert_eq!(
            built.preview.providers,
            vec![ProviderReport {
                provider: "p".into(),
                ran: false,
                restricted: true
            }]
        );
        let pv = preview(NOW, &[&p], &FakeReader::new("/home/ada"), &key());
        assert_eq!(pv.items.len(), 1);
        assert!(pv.providers[0].ran && pv.providers[0].restricted);
    }

    #[test]
    fn problems_keep_the_message_rule_and_fingerprints_are_stable() {
        let mut p = toy("p", vec![env("p.v", "V", "sentinel-value")]);
        p.c.problems = vec![
            ProblemDraft::new(ProblemCode::CommandFailed, "fine"),
            ProblemDraft::new(ProblemCode::CommandFailed, "bad\nline"),
        ];
        let built = build(&[&p], &repo_request());
        assert_eq!(built.answer.problems[0].message, "fine");
        assert!(!built.answer.problems[1].message.contains("line"));
        let again = build(&[&p], &repo_request());
        assert_eq!(
            built.answer.items[0].fingerprint,
            again.answer.items[0].fingerprint
        );
        let other = build_answer(
            &repo_request(),
            "work",
            NOW,
            None,
            &[&p],
            &FakeReader::new("/h"),
            &FingerprintKey::from_bytes([8; 32]),
        )
        .unwrap();
        assert_ne!(
            built.answer.items[0].fingerprint,
            other.answer.items[0].fingerprint
        );
        assert_eq!(built.preview.items[0].size, "sentinel-value".len());
        assert_eq!(built.preview.items[0].target, "V");
    }

    /// A provider that counts its calls and, when asked, takes `sleep` to
    /// answer.
    struct Slow {
        name: &'static str,
        sleep: std::time::Duration,
        calls: std::sync::atomic::AtomicUsize,
    }

    impl Provider for Slow {
        fn name(&self) -> &str {
            self.name
        }
        fn only(&self) -> Option<&Only> {
            None
        }
        fn provide(&self, _ctx: &Context<'_>, _reader: &dyn Reader) -> Contribution {
            self.calls.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
            std::thread::sleep(self.sleep);
            Contribution {
                items: vec![env(
                    &format!("{}.v", self.name),
                    &self.name.to_uppercase(),
                    "x",
                )],
                ..Contribution::default()
            }
        }
    }

    fn slow(name: &'static str, sleep_ms: u64) -> Slow {
        Slow {
            name,
            sleep: std::time::Duration::from_millis(sleep_ms),
            calls: std::sync::atomic::AtomicUsize::new(0),
        }
    }

    #[test]
    fn a_provider_that_cannot_start_in_time_is_skipped_with_timed_out() {
        // The first runs past the budget; the second is never started.
        let (a, b) = (slow("a", 300), slow("b", 0));
        let budget = Instant::now() + std::time::Duration::from_millis(100);
        let built = build_answer(
            &repo_request(),
            "work",
            NOW,
            Some(budget),
            &[&a, &b],
            &FakeReader::new("/home/ada"),
            &key(),
        )
        .unwrap();
        assert_eq!(names(&built), vec!["a.v"]);
        assert_eq!(codes(&built), vec![("b", ProblemCode::TimedOut)]);
        assert_eq!(b.calls.load(std::sync::atomic::Ordering::SeqCst), 0);
        let report = |n: &str| {
            built
                .preview
                .providers
                .iter()
                .find(|r| r.provider == n)
                .unwrap()
                .ran
        };
        assert!(report("a") && !report("b"));
        // A budget already past starts nothing; one ahead starts everything.
        let past = Instant::now();
        let built = build_answer(
            &repo_request(),
            "work",
            NOW,
            Some(past),
            &[&b],
            &FakeReader::new("/home/ada"),
            &key(),
        )
        .unwrap();
        assert_eq!(codes(&built), vec![("b", ProblemCode::TimedOut)]);
        let ahead = Instant::now() + std::time::Duration::from_secs(60);
        let built = build_answer(
            &repo_request(),
            "work",
            NOW,
            Some(ahead),
            &[&b],
            &FakeReader::new("/home/ada"),
            &key(),
        )
        .unwrap();
        assert_eq!(names(&built), vec!["b.v"]);
        // A provider its `only` rules leave out is not timed out, however late.
        let mut limited = toy("c", vec![env("c.v", "C", "x")]);
        limited.only = Some(Only {
            servers: Some(vec!["home".into()]),
            ..Only::default()
        });
        let built = build_answer(
            &repo_request(),
            "work",
            NOW,
            Some(past),
            &[&limited],
            &FakeReader::new("/home/ada"),
            &key(),
        )
        .unwrap();
        assert!(built.answer.problems.is_empty());
    }

    #[test]
    fn a_drafts_expiry_reaches_the_item_and_the_preview() {
        let mut d = env("p.v", "V", "x");
        d.expires_at = Some("2026-11-23T11:00:00Z".into());
        let built = build(&[&toy("p", vec![d])], &repo_request());
        assert_eq!(
            built.answer.items[0].expires_at.as_deref(),
            Some("2026-11-23T11:00:00Z")
        );
        assert_eq!(
            built.preview.items[0].expires_at.as_deref(),
            Some("2026-11-23T11:00:00Z")
        );
        let text = String::from_utf8(built.answer.to_json()).unwrap();
        assert!(
            text.contains("\"expires_at\":\"2026-11-23T11:00:00Z\""),
            "{text}"
        );
    }

    #[test]
    fn a_prepared_contribution_is_built_like_any_other_and_reads_nothing() {
        let p = crate::provider::Prepared {
            name: "files".into(),
            only: Some(Only {
                backends: Some(vec![crate::request::Backend::Firecracker]),
                ..Only::default()
            }),
            contribution: Contribution {
                items: vec![file("files.rc", Base::Home, ".rc", 2)],
                ..Contribution::default()
            },
        };
        let built = build_answer(
            &repo_request(),
            "work",
            NOW,
            None,
            &[&p],
            &crate::reader::NoReader,
            &key(),
        )
        .unwrap();
        assert_eq!(names(&built), vec!["files.rc"]);
        assert_eq!(built.answer.items[0].provider, "files");
        let mut vz = p.clone();
        vz.only = Some(Only {
            backends: Some(vec![crate::request::Backend::Vz]),
            ..Only::default()
        });
        let built = build_answer(
            &repo_request(),
            "work",
            NOW,
            None,
            &[&vz],
            &crate::reader::NoReader,
            &key(),
        )
        .unwrap();
        assert!(built.answer.items.is_empty());
    }

    #[test]
    fn no_reader_refuses_everything() {
        use crate::reader::{Command, NoReader, ReadError, RunError};
        let r = NoReader;
        assert_eq!(
            r.read_file(&r.expand("~/.ssh/id"), 10),
            Err(ReadError::Denied)
        );
        assert_eq!(r.run(&Command::new("gh", ["auth"])), Err(RunError::Failed));
    }

    // ---- gate credentials (contract v3) ----

    const SENTINEL: &str = "SENTINELgate0123456789abcdefXYZ";

    fn v3_request() -> Request {
        let mut r = repo_request();
        r.version = 3;
        r
    }

    fn gate(name: &str, value: &str, host: &str) -> crate::gate::GateCredential {
        crate::gate::GateCredential {
            name: name.into(),
            value: value.into(),
            rules: vec![crate::gate::GateRule {
                host: host.into(),
                header: "Authorization".into(),
                scheme: crate::gate::GateScheme::Bearer,
                username: None,
            }],
        }
    }

    fn content(name: &str, path: &str, bytes: &[u8]) -> Draft {
        Draft {
            name: name.into(),
            body: ItemBody::File(FileItem {
                stage: Stage::One,
                base: Base::Home,
                path: path.into(),
                mode: Mode::M0600,
                content: bytes.to_vec(),
            }),
            expires_at: None,
        }
    }

    fn binding(
        name: &'static str,
        items: Vec<Draft>,
        creds: Vec<crate::gate::GateCredential>,
    ) -> Toy {
        Toy {
            name,
            only: None,
            c: Contribution {
                items,
                gate: creds,
                ..Contribution::default()
            },
        }
    }

    fn holds(b: &Built, value: &str) -> bool {
        source_holds(&b.answer.to_json(), value.as_bytes())
    }

    /// P1(b): the same providers answered as v2 and as v3. On v2 every item
    /// holding the value, in any form and from any provider, is left out
    /// with a `missing_input` problem, and the answer's bytes hold the value
    /// in no form; on v3 the credential goes in `gate` and the items stay.
    #[test]
    fn a_v2_request_never_carries_a_gate_value() {
        use base64::Engine as _;
        let hosts = format!("github.com:\n    oauth_token: {SENTINEL}\n");
        let github = binding(
            "github",
            vec![content("github", ".config/gh/hosts.yml", hosts.as_bytes())],
            vec![gate("github", SENTINEL, "api.github.com")],
        );
        let encoded = base64::engine::general_purpose::STANDARD.encode(format!("ada:{SENTINEL}"));
        let plugin = toy(
            "vault",
            vec![
                content("vault.docker", ".docker/config.json", encoded.as_bytes()),
                env("vault.plain", "PLAIN", "nothing secret here"),
            ],
        );
        let files = toy(
            "files",
            vec![env(
                "files.pct",
                "PCT",
                &SENTINEL.replace("gate", "%67%61%74%65"),
            )],
        );
        let providers: [&dyn Provider; 3] = [&github, &plugin, &files];

        let v2 = build(&providers, &repo_request());
        assert_eq!(v2.answer.version, 2);
        assert!(!holds(&v2, SENTINEL), "the v2 answer holds the value");
        assert!(v2.answer.gate.is_empty());
        assert!(!String::from_utf8(v2.answer.to_json())
            .unwrap()
            .contains("\"gate\""));
        assert_eq!(names(&v2), vec!["vault.plain"]);
        let left_out: Vec<(&str, ProblemCode)> = codes(&v2);
        assert_eq!(
            left_out,
            vec![
                ("github", ProblemCode::MissingInput),
                ("vault", ProblemCode::MissingInput),
                ("files", ProblemCode::MissingInput),
            ]
        );
        assert!(v2.answer.problems[0]
            .message
            .starts_with("github was left out"));
        assert!(v2.preview.items.iter().all(|i| i.name == "vault.plain"));

        // v3: the raw item stays (the server puts the placeholder in it).
        let github_only: [&dyn Provider; 1] = [&github];
        let v3 = build(&github_only, &v3_request());
        assert_eq!(v3.answer.version, 3);
        assert_eq!(names(&v3), vec!["github"]);
        assert_eq!(v3.answer.gate.len(), 1);
        assert!(v3.answer.problems.is_empty());
        let text = String::from_utf8(v3.answer.to_json()).unwrap();
        assert!(text.contains("\"gate\":[{\"name\":\"github\""), "{text}");
        let v2 = build(&github_only, &repo_request());
        assert!(!holds(&v2, SENTINEL) && v2.answer.items.is_empty());
    }

    /// More items left out than problems fit: the answer still holds no
    /// value, and one problem says how many more there were.
    #[test]
    fn the_cap_on_problems_never_lets_a_value_through() {
        let many: Vec<Draft> = (0..20)
            .map(|i| env(&format!("keys.e{i}"), &format!("E{i:02}"), SENTINEL))
            .collect();
        let keys = binding(
            "keys",
            many,
            vec![gate("key", SENTINEL, "api.example.test")],
        );
        let noisy = Toy {
            name: "noisy",
            only: None,
            c: Contribution {
                problems: (0..10)
                    .map(|_| ProblemDraft::new(ProblemCode::Unreadable, "nope"))
                    .collect(),
                ..Contribution::default()
            },
        };
        let b = build(&[&keys, &noisy], &repo_request());
        assert!(b.answer.items.is_empty());
        assert!(!holds(&b, SENTINEL));
        assert_eq!(b.answer.problems.len(), MAX_PROBLEMS);
        let last = &b.answer.problems[MAX_PROBLEMS - 1];
        assert_eq!(last.provider, GATE_PROBLEM_PROVIDER);
        assert!(last.message.starts_with("5 more items"), "{}", last.message);
        assert!(b.answer.problems[..MAX_PROBLEMS - 1]
            .iter()
            .all(|p| p.provider == "keys" && p.code == ProblemCode::MissingInput));
    }

    /// A credential the contract would refuse is not sent (P5(a)(b)), and
    /// every item holding its value stays out too: a value meant for the
    /// gate is never delivered as itself.
    #[test]
    fn a_credential_the_gate_cannot_take_keeps_its_items_out() {
        let short = "short-value";
        let p = binding(
            "keys",
            vec![
                env("keys.short", "SHORT", short),
                env("keys.ok", "OK", SENTINEL),
                env("keys.inner", "INNER", &SENTINEL[2..20]),
            ],
            vec![
                gate("short", short, "a.example.test"),
                gate("ok", SENTINEL, "b.example.test"),
                gate("inner", &SENTINEL[2..20], "c.example.test"),
                gate("ok", "another-value-entirely", "d.example.test"),
            ],
        );
        let b = build(&[&p], &v3_request());
        // `ok` and `inner` are both out (one is inside the other); the second
        // `ok`, of another value, is then the only one of its name.
        let gate: Vec<(&str, &str)> = b
            .answer
            .gate
            .iter()
            .map(|c| (c.name.as_str(), c.value.as_str()))
            .collect();
        assert_eq!(gate, vec![("ok", "another-value-entirely")]);
        assert_eq!(
            names(&b),
            Vec::<&str>::new(),
            "the nested value is in keys.ok too"
        );
        assert!(!source_holds(&b.answer.to_json(), short.as_bytes()));
        let messages: Vec<&str> = b
            .answer
            .problems
            .iter()
            .map(|p| p.message.as_str())
            .collect();
        assert!(
            messages[0].starts_with("gate credential short was not sent"),
            "{messages:?}"
        );
        assert!(
            messages[1].starts_with("gate credentials ok and inner were not sent"),
            "{messages:?}"
        );
        assert!(messages
            .iter()
            .all(|m| !m.contains(short) && !m.contains(SENTINEL)));
    }

    /// Review item 4: two credentials of one value (or one inside the
    /// other) are never merged: both are not sent, one problem names both
    /// (names only), and every item holding either value stays out, on v3
    /// and v2.
    #[test]
    fn equal_and_nested_values_are_both_refused_never_merged() {
        let p = binding(
            "api-keys",
            vec![
                env("api-keys.a", "A_KEY", SENTINEL),
                env("api-keys.b", "B_KEY", SENTINEL),
                env("api-keys.other", "OTHER", "nothing secret here"),
            ],
            vec![
                gate("a-key", SENTINEL, "api.example.test"),
                gate("b-key", SENTINEL, "api.example.test"),
                gate("c-key", &SENTINEL[3..22], "other.example.test"),
            ],
        );
        for req in [v3_request(), repo_request()] {
            let b = build(&[&p], &req);
            assert!(b.answer.gate.is_empty(), "v{}", req.version);
            assert_eq!(names(&b), vec!["api-keys.other"]);
            assert!(!holds(&b, SENTINEL) && !holds(&b, &SENTINEL[3..22]));
            let messages: Vec<&str> = b
                .answer
                .problems
                .iter()
                .map(|p| p.message.as_str())
                .collect();
            assert!(
                messages[0].starts_with("gate credentials a-key and b-key were not sent"),
                "{messages:?}"
            );
            assert!(
                messages[1].starts_with("gate credentials a-key and c-key were not sent"),
                "{messages:?}"
            );
            assert_eq!(messages.len(), 4, "{messages:?}");
        }
    }

    /// C4 r6 item 4: every earlier value a later one nests is out, not only
    /// the first: X, Y (unrelated), then one holding both leaves no
    /// credential, and no item holding any of them goes, on v3 and v2.
    #[test]
    fn a_three_way_conflict_leaves_no_credential() {
        let x = "XvalueAAAAAAAAAAAAAA";
        let y = "YvalueBBBBBBBBBBBBBB";
        let both = format!("{x}{y}");
        let p = binding(
            "api-keys",
            vec![
                env("api-keys.x", "X_KEY", x),
                env("api-keys.y", "Y_KEY", y),
                env("api-keys.both", "BOTH_KEY", &both),
                env("api-keys.other", "OTHER", "nothing secret here"),
            ],
            vec![
                gate("x-key", x, "x.example.test"),
                gate("y-key", y, "y.example.test"),
                gate("both-key", &both, "both.example.test"),
            ],
        );
        for req in [v3_request(), repo_request()] {
            let b = build(&[&p], &req);
            assert!(b.answer.gate.is_empty(), "v{}", req.version);
            assert_eq!(names(&b), vec!["api-keys.other"], "v{}", req.version);
            assert!(!holds(&b, x) && !holds(&b, y), "v{}", req.version);
        }
    }

    /// C4 r6 item 5: the last look's short scan reads a problem's code as
    /// [`redacted`] does, and when even the fixed problem holds a value it
    /// sends the bare answer (the request's version and id only) and says
    /// so: a local note in the preview, never in the answer.
    #[test]
    fn the_last_fallback_is_said_locally_and_holds_only_the_id() {
        let req = v3_request();
        // A short value equal to a problem code: the code is read too.
        let values = Values {
            kept: Vec::new(),
            withheld: vec!["missing_input".into()],
        };
        let a = Answer::empty(
            &req,
            vec![problem("keys", ProblemCode::MissingInput, "nothing here")],
        );
        let (got, guard) = guarded(a, &req, &values);
        assert_eq!(guard, Guard::Bare);
        assert_eq!(got, Answer::empty(&req, Vec::new()));

        // Through the builder: a protected short value that is a whole word
        // of every fixed message ("gate") leaves the bare answer.
        let mut protected = Protected::default();
        protected.add("gate");
        let p = Toy {
            name: "keys",
            only: None,
            c: Contribution {
                items: vec![env("keys.word", "WORD", "gate")],
                protected,
                ..Contribution::default()
            },
        };
        let b = build(&[&p], &req);
        assert_eq!(b.answer, Answer::empty(&req, Vec::new()));
        assert_eq!(
            b.answer.to_json(),
            Answer::empty(&req, Vec::new()).to_json()
        );
        let notes: Vec<&str> = b
            .preview
            .problems
            .iter()
            .map(|p| p.message.as_str())
            .collect();
        assert_eq!(notes, vec![GUARD_BARE_NOTE]);
        assert!(b.preview.items.is_empty());
    }

    /// C4 r6 item 6: the Everything Check (no request) holds its problems
    /// and its items' names and targets to every value read for the gate,
    /// bound or only protected, as an answer does.
    #[test]
    fn the_everything_check_shows_no_gate_value() {
        let lower = "abcdefghijklmnopqrst";
        let mut protected = Protected::default();
        protected.add(lower);
        let p = Toy {
            name: "keys",
            only: None,
            c: Contribution {
                items: vec![
                    content(
                        &format!("keys.{lower}"),
                        &format!(".config/{SENTINEL}/conf"),
                        b"x",
                    ),
                    env("keys.plain", "PLAIN", "nothing secret here"),
                ],
                problems: vec![ProblemDraft::new(
                    ProblemCode::Unreadable,
                    format!("could not use {SENTINEL}"),
                )],
                gate: vec![gate("keys", SENTINEL, "api.example.test")],
                protected,
                ..Contribution::default()
            },
        };
        let pv = preview(NOW, &[&p], &FakeReader::new("/home/ada"), &key());
        let shown = format!("{pv:?}");
        assert!(
            !shown.contains("SENTINEL") && !shown.contains(lower),
            "{shown}"
        );
        let items: Vec<(&str, &str)> = pv
            .items
            .iter()
            .map(|i| (i.name.as_str(), i.target.as_str()))
            .collect();
        assert_eq!(
            items,
            vec![("an item", "a target"), ("keys.plain", "PLAIN")]
        );
        assert_eq!(pv.problems[0].message, PROBLEM_LEFT_OUT);
    }

    /// R0: a value a provider read for the gate and protected, bound or not,
    /// never reaches the shed: every item holding it, from any provider, is
    /// left out on v2 and on v3, and no problem holds it.
    #[test]
    fn a_protected_value_never_goes_bound_or_not() {
        use base64::Engine as _;
        let mut protected = Protected::default();
        protected.add(SENTINEL);
        let reader = Toy {
            name: "api-keys",
            only: None,
            c: Contribution {
                items: vec![
                    content(
                        "api-keys.craze",
                        ".craze/native/providers.toml",
                        format!("[anthropic]\napi_key = \"{SENTINEL}\"\n").as_bytes(),
                    ),
                    env("api-keys.plain", "PLAIN", "nothing secret here"),
                ],
                problems: vec![ProblemDraft::new(
                    ProblemCode::MissingInput,
                    format!("not bound: {SENTINEL}"),
                )],
                protected,
                ..Contribution::default()
            },
        };
        let wrapped = base64::engine::general_purpose::STANDARD
            .encode(format!("header\n{SENTINEL}\ntrailer text to wrap"));
        let wrapped = wrapped
            .as_bytes()
            .chunks(10)
            .map(|c| std::str::from_utf8(c).unwrap())
            .collect::<Vec<_>>()
            .join("\n");
        let other = toy(
            "files",
            vec![content("files.wrapped", "wrapped.b64", wrapped.as_bytes())],
        );
        for req in [v3_request(), repo_request()] {
            let b = build(&[&reader, &other], &req);
            assert_eq!(names(&b), vec!["api-keys.plain"], "v{}", req.version);
            assert!(b.answer.gate.is_empty());
            assert!(!holds(&b, SENTINEL), "v{}", req.version);
            assert!(!String::from_utf8(b.answer.to_json())
                .unwrap()
                .contains("SENTINEL"));
        }
    }

    /// Review item 2: a value written literally in a file's content as
    /// sent (its base64) is found, though the decoded content does not hold
    /// it: on v2 the item stays out; on v3 too, since the server, finding it
    /// there after it has put its placeholders in, would refuse the whole
    /// answer.
    #[test]
    fn a_value_in_the_content_as_written_is_found() {
        // The base64 of "ABCDEFGHIJKL" is this value.
        let value = "QUJDREVGR0hJSktM";
        let p = binding(
            "keys",
            vec![
                content("keys.f", "f", b"ABCDEFGHIJKL"),
                env("keys.v", "V", value),
            ],
            vec![gate("v", value, "api.example.test")],
        );
        let v2 = build(&[&p], &repo_request());
        assert!(names(&v2).is_empty(), "{:?}", names(&v2));
        let v3 = build(&[&p], &v3_request());
        assert_eq!(names(&v3), vec!["keys.v"]);
        let judged = crate::answer::judge_answer(
            &v3.answer.to_json(),
            &v3_request(),
            &std::collections::BTreeMap::new(),
        );
        assert!(judged.is_ok(), "{judged:?}");
    }

    /// Review item 7: on v3 the server is simulated per item: an item that
    /// holds a kept value in a form the server does not replace (base64 in
    /// a docker config), or grows past its size rule when the placeholder
    /// goes in, is left out, and the rest goes, accepted by the judge.
    #[test]
    fn an_item_the_server_could_not_replace_is_left_out_on_v3() {
        use base64::Engine as _;
        let hosts = format!("github.com:\n    oauth_token: {SENTINEL}\n");
        let docker = format!(
            "{{\"auths\":{{\"registry.example.test\":{{\"auth\":\"{}\"}}}}}}",
            base64::engine::general_purpose::STANDARD.encode(format!("ada:{SENTINEL}"))
        );
        let big: Vec<u8> = SENTINEL
            .repeat(MAX_FILE_BYTES / SENTINEL.len())
            .into_bytes();
        let p = binding(
            "github",
            vec![
                content("github", ".config/gh/hosts.yml", hosts.as_bytes()),
                content("github.docker", ".docker/config.json", docker.as_bytes()),
                content("github.big", "big", &big),
                env("github.name", "GH_TOKEN", SENTINEL),
            ],
            vec![gate("github", SENTINEL, "api.github.com")],
        );
        let b = build(&[&p], &v3_request());
        assert_eq!(names(&b), vec!["github", "github.name"]);
        assert_eq!(b.answer.gate.len(), 1);
        let left: Vec<&str> = b
            .answer
            .problems
            .iter()
            .map(|p| p.message.as_str())
            .collect();
        assert_eq!(left.len(), 2, "{left:?}");
        assert!(
            left[0].starts_with("github.docker was left out"),
            "{left:?}"
        );
        assert!(left[1].starts_with("github.big was left out"), "{left:?}");
        let judged = crate::answer::judge_answer(
            &b.answer.to_json(),
            &v3_request(),
            &std::collections::BTreeMap::new(),
        );
        assert!(judged.is_ok(), "{judged:?}");
    }

    /// Review item 7: after the per-item rules, while the env file is over
    /// its limit with the placeholders in, the largest env item is left out.
    #[test]
    fn the_env_file_is_kept_under_its_limit_after_substitution() {
        let grow = 41 - SENTINEL.len();
        let value = |n: usize| {
            let mut v = SENTINEL.repeat(n);
            v.push_str(&".".repeat(6_400 - v.len()));
            v
        };
        // 40 lines of 6,405 bytes fit (256,200); with the placeholders in
        // (60 values each) they are 7,005 each, and three must go.
        let mut items: Vec<Draft> = (0..40)
            .map(|i| env(&format!("keys.e{i:02}"), &format!("E{i:02}"), &value(60)))
            .collect();
        items[7] = env("keys.e07", "E07", &value(61));
        let p = binding(
            "keys",
            items,
            vec![gate("key", SENTINEL, "api.example.test")],
        );
        let b = build(&[&p], &v3_request());
        let dropped: Vec<&str> = b
            .answer
            .problems
            .iter()
            .map(|p| p.message.split(' ').next().unwrap())
            .collect();
        assert_eq!(dropped.len(), 3, "{dropped:?}");
        assert_eq!(dropped[0], "keys.e07", "the largest first");
        let mut written = b.answer.items.clone();
        crate::answer::substitute(
            &mut written,
            &[(SENTINEL.to_string(), "s".repeat(SENTINEL.len() + grow))],
        );
        assert!(env_file_size(&written) <= MAX_ENV_FILE_BYTES);
        let judged = crate::answer::judge_answer(
            &b.answer.to_json(),
            &v3_request(),
            &std::collections::BTreeMap::new(),
        );
        assert!(judged.is_ok(), "{judged:?}");
    }

    /// Review items 3 and 13: notes keep their room before the gate's
    /// problems are capped (the summary of the rest is the last), and are
    /// held to the gate's values like every other problem.
    #[test]
    fn notes_keep_their_room_and_are_redacted() {
        let many: Vec<Draft> = (0..20)
            .map(|i| env(&format!("keys.e{i}"), &format!("E{i:02}"), SENTINEL))
            .collect();
        let keys = binding(
            "keys",
            many,
            vec![gate("key", SENTINEL, "api.example.test")],
        );
        let notes = vec![
            Problem {
                provider: "desktop".into(),
                code: ProblemCode::Unreadable,
                message: "plugins are off".into(),
            },
            Problem {
                provider: "desktop".into(),
                code: ProblemCode::Unreadable,
                message: format!("a note that held {SENTINEL}"),
            },
        ];
        let b = build_answer_noted(
            &repo_request(),
            "work",
            NOW,
            None,
            &[&keys],
            &FakeReader::new("/home/ada"),
            &key(),
            notes,
        )
        .unwrap();
        let ps = &b.answer.problems;
        assert_eq!(ps.len(), MAX_PROBLEMS);
        assert_eq!(ps[0].message, "plugins are off");
        assert!(ps[1].message.contains("left out") && !holds(&b, SENTINEL));
        let last = &ps[MAX_PROBLEMS - 1];
        assert!(last.message.starts_with("7 more items"), "{}", last.message);
    }

    /// §3a, the downgrade bullet: a problem holding a value, in any member
    /// and in any view or form the leftover rule names, is left out whole and
    /// a `missing_input` problem goes in its place, naming its provider only
    /// when that is a valid name holding no value; an item left out names its
    /// provider only so too.
    #[test]
    fn a_problem_holding_a_value_is_left_out_whole() {
        use base64::Engine as _;
        let values = Values {
            kept: Vec::new(),
            withheld: vec![SENTINEL.into()],
        };
        let p = |provider: &str, code: ProblemCode, message: &str| Problem {
            provider: provider.into(),
            code,
            message: message.into(),
        };
        let percent: String = SENTINEL.bytes().map(|b| format!("%{b:02X}")).collect();
        let url = base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(format!("x{SENTINEL}"));
        let hex: String = SENTINEL.bytes().map(|b| format!("{b:02x}")).collect();
        let out = |provider: &str| p(provider, ProblemCode::MissingInput, PROBLEM_LEFT_OUT);
        for (given, want) in [
            (
                p(
                    "github",
                    ProblemCode::Unreadable,
                    &format!("token {percent} refused"),
                ),
                out("github"),
            ),
            (
                p(
                    "github",
                    ProblemCode::CommandFailed,
                    &format!("gh said {url}"),
                ),
                out("github"),
            ),
            // A valid name holding the value (as hex): named by the builder.
            (
                p(&hex, ProblemCode::Expired, "fine"),
                out(GATE_PROBLEM_PROVIDER),
            ),
            // Not a valid name: named by the builder.
            (
                p("Not A Name", ProblemCode::Unreadable, SENTINEL),
                out(GATE_PROBLEM_PROVIDER),
            ),
            // Holding nothing: kept as it is, its code too.
            (
                p("github", ProblemCode::Unreadable, "nothing here"),
                p("github", ProblemCode::Unreadable, "nothing here"),
            ),
        ] {
            assert_eq!(redacted(given.clone(), &values), want, "{given:?}");
        }

        // Items left out on v2 name their provider only when it is valid.
        let item = |provider: &str| Item {
            name: "keys.e".into(),
            provider: provider.into(),
            body: ItemBody::Env(EnvItem {
                variable: "K".into(),
                value: SENTINEL.into(),
            }),
            fingerprint: "fp".into(),
            expires_at: None,
        };
        let mut protected = Protected::default();
        protected.add(SENTINEL);
        let settled = settle_gate(
            crate::limits::VERSION,
            vec![item("keys"), item("Keys")],
            Vec::new(),
            protected,
            MAX_PROBLEMS,
        );
        assert!(settled.items.is_empty());
        let named: Vec<(&str, ProblemCode)> = settled
            .problems
            .iter()
            .map(|p| (p.provider.as_str(), p.code))
            .collect();
        assert_eq!(
            named,
            vec![
                ("keys", ProblemCode::MissingInput),
                (GATE_PROBLEM_PROVIDER, ProblemCode::MissingInput)
            ]
        );

        // Built for a v2 request: the problem's code is missing_input in
        // its place, and the answer holds the value nowhere.
        let noisy = Toy {
            name: "noisy",
            only: None,
            c: Contribution {
                problems: vec![
                    ProblemDraft::new(ProblemCode::Unreadable, "first"),
                    ProblemDraft::new(ProblemCode::CommandFailed, format!("said {percent}")),
                    ProblemDraft::new(ProblemCode::Unreadable, "last"),
                ],
                gate: vec![gate("key", SENTINEL, "api.example.test")],
                ..Contribution::default()
            },
        };
        let b = build(&[&noisy], &repo_request());
        let ps: Vec<(&str, ProblemCode, &str)> = b
            .answer
            .problems
            .iter()
            .map(|p| (p.provider.as_str(), p.code, p.message.as_str()))
            .collect();
        assert_eq!(
            ps,
            vec![
                ("noisy", ProblemCode::Unreadable, "first"),
                ("noisy", ProblemCode::MissingInput, PROBLEM_LEFT_OUT),
                ("noisy", ProblemCode::Unreadable, "last"),
            ]
        );
        assert!(!holds(&b, SENTINEL));
    }

    /// Review item 3: the last look before sending. An answer that still
    /// holds a value read for the gate, anywhere outside `gate`, in any form
    /// the source searches for, is not sent: an empty one with one fixed
    /// problem goes in its place.
    #[test]
    fn the_last_look_sends_nothing_that_holds_a_value() {
        let req = v3_request();
        let values = Values {
            kept: vec!["kept-value-0123456789".into()],
            withheld: vec![SENTINEL.into()],
        };
        let item = |name: &str, value: &str| Item {
            name: name.into(),
            provider: "keys".into(),
            body: ItemBody::Env(EnvItem {
                variable: "K".into(),
                value: value.into(),
            }),
            fingerprint: "fp".into(),
            expires_at: None,
        };
        let a = |items: Vec<Item>| Answer {
            version: 3,
            id: req.id.clone(),
            items,
            problems: Vec::new(),
            gate: Vec::new(),
        };
        // A kept value raw is what the server replaces: it goes.
        let ok = a(vec![item("k", "kept-value-0123456789")]);
        assert_eq!(guarded(ok.clone(), &req, &values), (ok, Guard::Passed));
        // P-I: a value in a credential's rule stops it too.
        let mut in_rule = a(Vec::new());
        let mut cred = gate("kept", "kept-value-0123456789", "api.example.test");
        cred.rules[0].username = Some(format!("u-{SENTINEL}"));
        cred.rules[0].scheme = crate::gate::GateScheme::Basic;
        in_rule.gate.push(cred);
        let (got, _) = guarded(in_rule, &req, &values);
        assert!(got.gate.is_empty());
        assert_eq!(got.problems[0].message, GUARD_MESSAGE);
        let escaped = SENTINEL.replace('L', "\\u004c");
        for bad in [
            a(vec![item("k", SENTINEL)]),
            a(vec![item("k", &escaped)]),
            a(vec![item(
                "k",
                &base64::Engine::encode(
                    &base64::engine::general_purpose::STANDARD,
                    "x:kept-value-0123456789",
                ),
            )]),
        ] {
            let (got, guard) = guarded(bad, &req, &values);
            assert_eq!(guard, Guard::Fixed);
            assert!(got.items.is_empty());
            assert_eq!(got.problems.len(), 1);
            assert_eq!(got.problems[0].message, GUARD_MESSAGE);
        }
    }

    /// Round 4 (the one pass): on v3 an item whose text the server's
    /// substitution would break (two kept values overlapping, one overlapping
    /// itself, or one overlapping another's form in a view) is left out with
    /// the fixed problem, never sending it; so is one where a placeholder's
    /// fixed part written in would complete a value in the shed (refused by
    /// the server too). Side by side goes, and the judge accepts what is
    /// sent. The last look stops a broken text too.
    #[test]
    fn an_item_the_one_pass_would_break_is_left_out() {
        let one = "Fixture-One-0000AAAA";
        let two = "AAAAFixture-Two-2222";
        let own = "XYZ-Fixture-0000XYZ";
        let order = "Fixture-Order-0001";
        let prefix = "Fixture-Prefix-shedgate";
        let p = binding(
            "keys",
            vec![
                env("keys.overlap", "OVERLAP", &format!("Fixture-One-0000{two}")),
                env(
                    "keys.percent",
                    "PERCENT",
                    &format!("{one}%46ixture-Two-2222"),
                ),
                env("keys.own", "OWN", &format!("{own}-Fixture-0000XYZ")),
                env("keys.prefix", "PREFIX", &format!("Fixture-Prefix-{order}")),
                env("keys.side", "SIDE", &format!("{one}{two} {own} {order}")),
            ],
            vec![
                gate("one", one, "a.example.test"),
                gate("two", two, "b.example.test"),
                gate("own", own, "c.example.test"),
                gate("order", order, "d.example.test"),
                gate("prefix", prefix, "e.example.test"),
            ],
        );
        let b = build(&[&p], &v3_request());
        assert_eq!(names(&b), vec!["keys.side"]);
        assert_eq!(b.answer.gate.len(), 5);
        let left: Vec<&str> = b
            .answer
            .problems
            .iter()
            .map(|p| p.message.split(' ').next().unwrap())
            .collect();
        assert_eq!(
            left,
            vec!["keys.overlap", "keys.percent", "keys.own", "keys.prefix"]
        );
        assert!(b
            .answer
            .problems
            .iter()
            .all(|p| p.code == ProblemCode::MissingInput
                && p.message
                    .ends_with("which the server could not replace there")));
        let judged = crate::answer::judge_answer(
            &b.answer.to_json(),
            &v3_request(),
            &std::collections::BTreeMap::new(),
        );
        assert!(judged.is_ok(), "{judged:?}");

        // The last look: a broken text is never sent.
        let req = v3_request();
        let values = Values {
            kept: vec![one.into(), two.into()],
            withheld: Vec::new(),
        };
        let mut a = Answer::empty(&req, Vec::new());
        a.items.push(Item {
            name: "keys.overlap".into(),
            provider: "keys".into(),
            body: ItemBody::Env(EnvItem {
                variable: "K".into(),
                value: format!("Fixture-One-0000{two}"),
            }),
            fingerprint: "fp".into(),
            expires_at: None,
        });
        let (got, _) = guarded(a, &req, &values);
        assert!(got.items.is_empty());
        assert_eq!(got.problems[0].message, GUARD_MESSAGE);
    }

    /// P-I at the source: a credential whose name or rule holds a value read
    /// for the gate is not sent (the server would refuse the whole answer),
    /// with a fixed problem; its value is then withheld like any other, and
    /// the rest goes, accepted by the judge.
    #[test]
    fn a_value_in_a_credentials_name_or_rule_is_never_sent() {
        let lower = "abcdefghijklmnopqrst";
        let other = "OTHERvalue0123456789xyz";
        let mut protected = Protected::default();
        protected.add(lower);
        let mut by_host = gate("by-host", SENTINEL, "api.example.test");
        by_host.rules[0].host = format!("{lower}.example.test");
        let p = Toy {
            name: "keys",
            only: None,
            c: Contribution {
                items: vec![
                    env("keys.s", "S_KEY", SENTINEL),
                    env("keys.o", "O_KEY", other),
                ],
                gate: vec![by_host, gate("other", other, "api.example.test")],
                protected,
                ..Contribution::default()
            },
        };
        let b = build(&[&p], &v3_request());
        let gate_names: Vec<&str> = b.answer.gate.iter().map(|c| c.name.as_str()).collect();
        assert_eq!(gate_names, vec!["other"]);
        assert_eq!(names(&b), vec!["keys.o"]);
        assert!(
            b.answer.problems[0]
                .message
                .starts_with("gate credential by-host was not sent")
                && b.answer.problems[0].message.ends_with(METADATA_WORDS),
            "{:?}",
            b.answer.problems
        );
        assert!(!holds(&b, SENTINEL) && !holds(&b, lower));
        let judged = crate::answer::judge_answer(
            &b.answer.to_json(),
            &v3_request(),
            &std::collections::BTreeMap::new(),
        );
        assert!(judged.is_ok(), "{judged:?}");

        // A name holding another credential's value: never named in the problem.
        let p = binding(
            "keys",
            vec![env("keys.s", "S_KEY", SENTINEL)],
            vec![
                gate(lower, SENTINEL, "api.example.test"),
                gate("other", lower, "api.example.test"),
            ],
        );
        let b = build(&[&p], &v3_request());
        let gate_names: Vec<&str> = b.answer.gate.iter().map(|c| c.name.as_str()).collect();
        assert_eq!(gate_names, vec!["other"]);
        assert!(names(&b).is_empty());
        let words: Vec<&str> = b
            .answer
            .problems
            .iter()
            .map(|p| p.message.as_str())
            .collect();
        assert!(
            words[0].starts_with("gate credential a credential was not sent"),
            "{words:?}"
        );
        assert!(words.iter().all(|m| !m.contains(lower)), "{words:?}");
        let judged = crate::answer::judge_answer(
            &b.answer.to_json(),
            &v3_request(),
            &std::collections::BTreeMap::new(),
        );
        assert!(judged.is_ok(), "{judged:?}");
    }

    /// Review item 6: formatting a built v3 answer, its contribution or its
    /// items never shows a value.
    #[test]
    fn a_built_answer_debug_shows_no_value() {
        let hosts = format!("oauth_token: {SENTINEL}\n");
        let p = binding(
            "github",
            vec![
                content("github", ".config/gh/hosts.yml", hosts.as_bytes()),
                env("github.env", "GH_TOKEN", SENTINEL),
            ],
            vec![gate("github", SENTINEL, "api.github.com")],
        );
        let b = build(&[&p], &v3_request());
        assert_eq!(b.answer.items.len(), 2);
        // A derived Debug would print the content as decimal bytes, which
        // no search for "SENTINEL" finds: the length-only form is asserted.
        let decimal = format!("{:?}", SENTINEL.as_bytes());
        let decimal = decimal.trim_matches(|c| c == '[' || c == ']');
        let length = format!("content: <{} bytes>", hosts.len());
        for shown in [
            format!("{b:?}"),
            format!("{b:#?}"),
            format!("{:?}", p.c),
            format!("{:?}", b.answer.items),
        ] {
            assert!(!shown.contains("SENTINEL"), "{shown}");
            assert!(!shown.contains(decimal), "{shown}");
            assert!(shown.contains(&length), "{shown}");
        }
    }

    /// No problem carries a gate value, sent or not, on either version.
    #[test]
    fn a_problem_never_carries_a_gate_value() {
        let p = Toy {
            name: "leaky",
            only: None,
            c: Contribution {
                problems: vec![ProblemDraft::new(
                    ProblemCode::Unreadable,
                    format!("could not use {SENTINEL}"),
                )],
                gate: vec![gate("leaky", SENTINEL, "api.example.test")],
                ..Contribution::default()
            },
        };
        for req in [repo_request(), v3_request()] {
            let b = build(&[&p], &req);
            let json = b.answer.to_json();
            let problems: Vec<u8> = b
                .answer
                .problems
                .iter()
                .flat_map(|p| p.message.bytes())
                .collect();
            assert!(
                !holds_value(&problems, SENTINEL.as_bytes()),
                "v{}",
                req.version
            );
            assert!(b.answer.problems[0].message.contains("left out"));
            if req.version == 2 {
                assert!(!holds_value(&json, SENTINEL.as_bytes()));
            }
        }
    }
}
