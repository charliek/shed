//! A shed's network, as the desktop's read-only Network section shows it (plan 043
//! §3.9): its mode with what the mode means, a gated shed's rule sets and their
//! entries, the warnings (a set the server no longer has, audit on, a closed gate),
//! and its recent refusals, repeats folded into one row with a count.
//!
//! Every word the section shows is decided here, so the shell only draws it; every
//! string a server sent (and, through the host a shed asked for, the shed itself) is
//! cleaned for display: format and control characters stripped, bounded.
//!
//! Two calls, both read-only: [`show`] (`network.show`) and [`refusals`]
//! (`network.refusals`). Each answers `state`: `ok`, or `gone` when the server has no
//! shed of that incarnation any more (a `404`, a name taken again included), and the
//! refusals also `busy` when the server's log reads are saturated (`429
//! NETWORK_LOG_BUSY`: the caller asks again at its next refresh, quietly). Any other
//! failure is an [`OpFailure`], whose words are this module's own (the server's text
//! never reaches the section: a code at most, cleaned and bounded).
//!
//! Both calls are pinned to the shed's incarnation (its `created_at`, required), and
//! each answer is checked against it: one that names another shed or another
//! incarnation is `gone`, never shown under this shed.

use serde::Serialize;
use serde_json::{json, Value};

use shed_app::timefmt::parse_instant;
use shed_app::Backend;
use shed_core::http::ApiFailure;
use shed_core::models::display_source_text;
use shed_core::network::{
    NetworkLog, NetworkLogLine, NetworkRuleSet, ShedNetwork, FEATURE_NETWORK_RULES, FENCE_OPEN,
    FENCE_RULES_HELD, FENCE_RULES_NOT_APPLIED, FENCE_TABLES_CLAIMED, FENCE_TAP_DOWN,
    FENCE_UNVERIFIED, GATE_DOWN, GATE_LOADED, GATE_REFUSED, MODE_GATED, MODE_ISOLATED, MODE_NONE,
    MODE_OPEN, NETWORK_LOG_BUSY, ORIGIN_ORGANIZATION, VERDICT_DENY, VERDICT_WOULD_DENY,
};

/// The most refusals read (and so folded) for one shed: the newest fifty.
pub const REFUSALS_LIMIT: u32 = 50;

/// What the refusals list says when there is nothing in it.
pub const NOTHING_REFUSED: &str = "Nothing refused";

/// The label of a refusal recorded with audit on: it was allowed.
pub const WOULD_HAVE_BEEN_REFUSED: &str = "would have been refused";

/// The longest server-sent string kept for display, in bytes.
const TEXT_MAX: usize = 256;
/// The longest server-sent reason (a gate's refusal, a policy error) kept, in bytes.
const REASON_MAX: usize = 512;

/// A call's failure: a code (`bad_request`, `server_refused`, `action_failed`) and
/// words.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct OpFailure {
    pub code: &'static str,
    pub message: String,
}

impl OpFailure {
    fn bad(message: impl Into<String>) -> Self {
        OpFailure {
            code: "bad_request",
            message: message.into(),
        }
    }

    /// The failure in fixed words: the server's code (cleaned, bounded) and status at
    /// most, never its message or a decoder's text (which can quote the answer).
    fn from_api(e: &ApiFailure) -> Self {
        let code = clean(&e.code, 64);
        match e.status {
            Some(status) if !code.is_empty() => OpFailure {
                code: "server_refused",
                message: format!(
                    "The server refused to read this shed's network ({code}, HTTP {status})."
                ),
            },
            Some(status) => OpFailure {
                code: "server_refused",
                message: format!("The server's answer could not be read (HTTP {status})."),
            },
            None => OpFailure {
                code: "action_failed",
                message: "The server could not be reached.".to_string(),
            },
        }
    }
}

/// What a mode means, in one line (§3.9's four sentences).
pub fn mode_words(mode: &str) -> &'static str {
    match mode {
        MODE_OPEN => "No restrictions",
        MODE_ISOLATED => "Internet only: cannot reach the host, the local network or other sheds",
        MODE_GATED => "Only the hosts in its rule sets",
        MODE_NONE => "No outbound network",
        _ => "A mode this app does not know",
    }
}

/// The gate's reason for a decision, in plain words. Every reason the gate writes
/// (`internal/gate/audit.go`) has its words; a reason a newer gate adds is shown as
/// "other reason" with its code.
pub fn reason_words(reason: &str) -> String {
    let words = match reason {
        "in_rules" => "in a rule set",
        "not_in_rules" => "not in a rule set",
        "blocked_address" => "private address",
        "no_server_name" => "no server name",
        "bad_name" => "not a valid host name",
        "not_tls" => "not a TLS connection",
        "not_http" => "not an HTTP request",
        "bad_request" => "request form not allowed",
        "unknown_source" => "not from a known shed",
        "no_policy" => "the shed's rules were refused",
        "rate_limited" => "too many name lookups",
        "too_many_connections" => "too many connections",
        "timeout" => "no server name or request in time",
        "not_resolved" => "address not looked up for an allowed host",
        "no_address" => "the host has no usable address",
        "upstream_unreachable" => "could not reach the destination",
        "no_original_destination" => "destination unknown",
        "wrong_listener" => "redirected to the wrong listener",
        "revoked" => "no longer allowed (the rules changed)",
        "closed" => "connection closed",
        "" => "no reason given",
        other => return format!("other reason ({})", clean(other, 64)),
    };
    words.to_string()
}

fn clean(s: &str, max: usize) -> String {
    display_source_text(s, max).trim().to_string()
}

/// A shed name as the server takes one: 1 to 64 bytes of letters, digits, `.`, `_` and
/// `-`, not starting with `.` or `-`.
fn valid_shed(name: &str) -> bool {
    let b = name.as_bytes();
    !b.is_empty()
        && b.len() <= 64
        && b[0].is_ascii_alphanumeric()
        && b.iter()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, b'.' | b'_' | b'-'))
}

/// One row of the refusals list: one destination, port and reason (and verdict), with
/// how many times it was refused among the lines read and when last.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct RefusalRow {
    /// The host asked for; the address when the decision names no host; empty when
    /// it named neither (a TLS connection with no server name), which `absent` says.
    /// Cleaned for display: the shell shows it quoted and direction-isolated.
    pub target: String,
    /// The decision named no host and no address: the shell draws its own marker,
    /// which no host a shed asks for can look like.
    pub absent: bool,
    pub port: Option<u16>,
    pub protocol: String,
    /// The port as shown: its number, or `DNS lookup` for a name lookup.
    pub port_words: String,
    pub reason: String,
    pub reason_words: String,
    pub verdict: String,
    /// Recorded with audit on: allowed, and would have been refused.
    pub would: bool,
    pub count: u32,
    /// The newest of the folded lines' times, verbatim.
    pub latest: String,
}

/// What one refusal folds by: its ORIGINAL destination (host, else address), port,
/// reason, verdict and protocol, before any cleaning, so two destinations that differ
/// only in what display cleaning removes stay two rows.
type FoldKey<'a> = (Option<&'a str>, Option<u16>, &'a str, &'a str, &'a str);

/// A row being folded: its key, its latest time (parsed) and the row.
type Folding<'a> = (FoldKey<'a>, Option<(i64, u32)>, RefusalRow);

/// Folds refusal lines (newest first, as the log route sends them) into rows: repeats
/// of the same destination, port, reason and verdict are one row with a count and the
/// latest time. Only decisions that refused (or would have, under audit) count, and at
/// most [`REFUSALS_LIMIT`] of them. Rows are newest first by their latest time.
pub fn fold_refusals(lines: &[NetworkLogLine]) -> Vec<RefusalRow> {
    let mut rows: Vec<Folding<'_>> = Vec::new();
    for line in lines
        .iter()
        .filter(|l| l.is_decision() && l.is_refusal())
        .take(REFUSALS_LIMIT as usize)
    {
        let raw_target = line
            .host
            .as_deref()
            .filter(|h| !h.is_empty())
            .or(line.address.as_deref().filter(|a| !a.is_empty()));
        let key: FoldKey<'_> = (
            raw_target,
            line.port,
            line.reason.as_str(),
            line.verdict.as_str(),
            line.protocol.as_str(),
        );
        let target = raw_target.map(|t| clean(t, TEXT_MAX)).unwrap_or_default();
        let protocol = clean(&line.protocol, 16);
        let reason = clean(&line.reason, 64);
        let verdict = line.verdict.clone();
        let at = parse_instant(&line.ts);
        if let Some((_, seen, row)) = rows.iter_mut().find(|(k, _, _)| *k == key) {
            row.count += 1;
            if at.is_some() && (seen.is_none() || at > *seen) {
                *seen = at;
                row.latest = clean(&line.ts, 64);
            }
            continue;
        }
        let port_words = if protocol == "dns" {
            "DNS lookup".to_string()
        } else {
            line.port.map(|p| p.to_string()).unwrap_or_default()
        };
        rows.push((
            key,
            at,
            RefusalRow {
                absent: raw_target.is_none(),
                target,
                port: line.port,
                protocol,
                port_words,
                reason_words: reason_words(&reason),
                reason,
                would: verdict == VERDICT_WOULD_DENY,
                verdict,
                count: 1,
                latest: clean(&line.ts, 64),
            },
        ));
    }
    // Stable: rows whose times do not parse keep their place after those that do.
    rows.sort_by(|(_, a, _), (_, b, _)| match (a, b) {
        (Some(a), Some(b)) => b.cmp(a),
        (Some(_), None) => std::cmp::Ordering::Less,
        (None, Some(_)) => std::cmp::Ordering::Greater,
        (None, None) => std::cmp::Ordering::Equal,
    });
    rows.into_iter().map(|(_, _, r)| r).collect()
}

/// The verdicts the refusals list asks for: refused, and under audit what would have
/// been refused.
pub fn refusal_verdicts(audit: bool) -> &'static [&'static str] {
    if audit {
        &[VERDICT_DENY, VERDICT_WOULD_DENY]
    } else {
        &[VERDICT_DENY]
    }
}

fn rule_set_view(set: &NetworkRuleSet) -> Value {
    let origin_words = if set.origin.as_deref() == Some(ORIGIN_ORGANIZATION) {
        "published by the account service"
    } else if set.built_in {
        "built in"
    } else if set.replaces_built_in {
        "defined on the server, in place of the built-in set"
    } else {
        "defined on the server"
    };
    let entries: Vec<Value> = set
        .allow
        .iter()
        .map(|e| {
            let ports_words = match e.ports.as_slice() {
                [] => String::new(),
                [p] => format!("port {p}"),
                ps => format!(
                    "ports {}",
                    ps.iter().map(u16::to_string).collect::<Vec<_>>().join(", ")
                ),
            };
            json!({ "host": clean(&e.host, TEXT_MAX), "ports": e.ports, "ports_words": ports_words })
        })
        .collect();
    json!({
        "name": clean(&set.name, 64),
        "built_in": set.built_in,
        "origin_words": origin_words,
        "entries": entries,
    })
}

/// The gate's state as a warning when it is not `loaded`: the shed is closed.
fn gate_warning(state: &str, reason: Option<&str>) -> Option<String> {
    let lead = match state {
        GATE_LOADED => return None,
        GATE_REFUSED => "The gate refused this shed's rules, so the shed is closed".to_string(),
        GATE_DOWN => "The gate is not running for this shed, so the shed is closed".to_string(),
        other => format!(
            "The gate's state for this shed is {}, so the shed is closed",
            clean(other, 32)
        ),
    };
    Some(
        match reason
            .map(|r| clean(r, REASON_MAX))
            .filter(|r| !r.is_empty())
        {
            Some(r) => format!("{lead}: {r}"),
            None => format!("{lead}."),
        },
    )
}

/// The fence's state as a warning when it is not `open`: the shed has no network for
/// now (the host's rules keep it closed; it is never unguarded).
fn fence_warning(state: &str, reason: Option<&str>) -> Option<String> {
    if state == FENCE_OPEN {
        return None;
    }
    let lead = "This shed has no network for now";
    let why = match reason.unwrap_or("") {
        "" => return Some(format!("{lead}.")),
        FENCE_RULES_HELD => "the server's network rules are held, and this shed's are not vouched for".to_string(),
        FENCE_TAP_DOWN => "its link is down until the gate holds its rules".to_string(),
        FENCE_TABLES_CLAIMED => "another server on this host holds the network tables' name, so this server enforces no network mode".to_string(),
        FENCE_UNVERIFIED => "the server's network rules are not applied and verified yet".to_string(),
        FENCE_RULES_NOT_APPLIED => "the account service's published rules are not applied to this shed yet".to_string(),
        other => format!("reason {}", clean(other, 32)),
    };
    Some(format!("{lead}: {why}."))
}

/// The view of a status from a server with the network routes.
pub fn status_view(server: &str, shed: &str, s: &ShedNetwork) -> Value {
    let mode = clean(&s.mode, 32);
    let gated = mode == MODE_GATED;
    let mut warnings = Vec::new();
    if let Some(words) = s
        .fence
        .as_ref()
        .and_then(|f| fence_warning(&f.state, f.reason.as_deref()))
    {
        warnings.push(json!({ "kind": "fence", "words": words }));
    }
    if s.outside_settings {
        warnings.push(json!({
            "kind": "outside_settings",
            "words": "This shed is outside the organisation's settings now in force: recreate it.",
        }));
    }
    if !gated {
        // A stored mode the server does not know: fenced as none.
        if let Some(e) = s.policy_error.as_deref() {
            warnings.push(json!({
                "kind": "policy",
                "words": format!("The server cannot use this shed's network mode, so it reaches nothing: {}", clean(e, REASON_MAX)),
            }));
        }
    }
    if gated {
        for name in &s.missing_rule_sets {
            let name = clean(name, 64);
            warnings.push(json!({
                "kind": "missing_set",
                "set": name,
                "words": format!("The server no longer has the rule set {name}: it gives this shed nothing."),
            }));
        }
        if let Some(e) = s.policy_error.as_deref() {
            warnings.push(json!({
                "kind": "policy",
                "words": format!("This shed's rule sets cannot be used, so it reaches nothing: {}", clean(e, REASON_MAX)),
            }));
        }
        if s.ca_missing {
            warnings.push(json!({
                "kind": "ca_missing",
                "words": "A host in this shed's rule sets needs the gate to inspect its traffic and the shed has no certificate authority yet: that host is refused until the shed restarts.",
            }));
        }
        if s.audit {
            warnings.push(json!({
                "kind": "audit",
                "words": "Audit is on: every public host is allowed and recorded.",
            }));
        }
        if let Some(g) = &s.gate {
            if let Some(words) = gate_warning(&g.state, g.reason.as_deref()) {
                warnings.push(json!({ "kind": "gate", "words": words }));
            }
        }
    }
    json!({
        "state": "ok",
        "server": server,
        "shed": shed,
        "created_at": s.created_at,
        "supported": true,
        "mode": mode,
        "mode_words": mode_words(&mode),
        "rule_sets": if gated { s.rule_sets.iter().map(rule_set_view).collect() } else { Vec::new() },
        "warnings": warnings,
        "audit": gated && s.audit,
        "gate": s.gate.as_ref().filter(|_| gated).map(|g| json!({
            "state": clean(&g.state, 32),
            "reason": g.reason.as_deref().map(|r| clean(r, REASON_MAX)),
        })),
        "fence": s.fence.as_ref().map(|f| json!({
            "state": clean(&f.state, 32),
            "reason": f.reason.as_deref().map(|r| clean(r, REASON_MAX)),
        })),
        "refusals": gated,
    })
}

/// The view of a shed on a server without the network routes (an older one): the mode
/// from the shed's record (absent: `open`) and nothing else.
pub fn record_view(server: &str, shed: &str, doc: &Value) -> Value {
    let mode = doc
        .get("network_profile")
        .and_then(Value::as_str)
        .map(|m| clean(m, 32))
        .filter(|m| !m.is_empty())
        .unwrap_or_else(|| MODE_OPEN.to_string());
    json!({
        "state": "ok",
        "server": server,
        "shed": shed,
        "created_at": doc.get("created_at").and_then(Value::as_str).unwrap_or(""),
        "supported": false,
        "mode": mode,
        "mode_words": mode_words(&mode),
        "rule_sets": [],
        "warnings": [],
        "audit": false,
        "gate": Value::Null,
        "fence": Value::Null,
        "refusals": false,
    })
}

/// What the refusals list says when the server's scan stopped before the start of the
/// log (`truncated`): older refusals may exist that were not read.
pub const OLDER_NOT_READ: &str = "Older refusals were not read.";

/// What an empty list says when the scan was incomplete: not "Nothing refused".
pub const NONE_IN_WHAT_WAS_READ: &str = "No refusals in what was read";

/// The view of a read of the refusals.
pub fn refusals_view(server: &str, shed: &str, audit: bool, log: &NetworkLog) -> Value {
    let rows = fold_refusals(&log.lines);
    let read: u32 = rows.iter().map(|r| r.count).sum();
    json!({
        "state": "ok",
        "server": server,
        "shed": shed,
        "created_at": log.created_at,
        "audit": audit,
        "rows": rows,
        "read": read,
        "limit": REFUSALS_LIMIT,
        "at_limit": read >= REFUSALS_LIMIT,
        "truncated": log.truncated,
        "incomplete_words": if log.truncated { Value::from(OLDER_NOT_READ) } else { Value::Null },
        "empty_words": if log.truncated { NONE_IN_WHAT_WAS_READ } else { NOTHING_REFUSED },
        "would_words": WOULD_HAVE_BEEN_REFUSED,
    })
}

fn gone(server: &str, shed: &str) -> Value {
    json!({ "state": "gone", "server": server, "shed": shed, "words": "This shed is gone." })
}

/// Whether two times name the same instant (verbatim equal, or equal once parsed).
fn same_instant(a: &str, b: &str) -> bool {
    a == b || matches!((parse_instant(a), parse_instant(b)), (Some(x), Some(y)) if x == y)
}

/// The required `created_at`: the shed row's own creation time, which pins both
/// calls to its incarnation.
fn pinned(created_at: Option<&str>) -> Result<&str, OpFailure> {
    created_at
        .filter(|c| parse_instant(c).is_some())
        .ok_or_else(|| {
            OpFailure::bad(
                "'created_at' is required: the shed's own creation time (its row's), RFC 3339",
            )
        })
}

/// Whether an answer is this shed's, of this incarnation (its name, and its
/// `created_at` the same instant as the pin).
fn is_this_shed(shed: &str, created_at: &str, their_name: &str, their_created: &str) -> bool {
    their_name == shed && same_instant(created_at, their_created)
}

/// `network.show {server, shed, created_at}`: the shed's network, for the incarnation
/// `created_at` names (required). A server with the `network_rules` feature is asked
/// for the shed's status; an older one for the shed's record, whose mode is all it
/// shows. An answer naming another shed or incarnation is `gone`.
pub async fn show(
    backend: &Backend,
    server: &str,
    shed: &str,
    created_at: Option<&str>,
) -> Result<Value, OpFailure> {
    if !valid_shed(shed) {
        return Err(OpFailure::bad("shed is not a shed name"));
    }
    let created_at = pinned(created_at)?;
    let features = backend
        .server_features(server)
        .await
        .map_err(|e| OpFailure::from_api(&e))?;
    if features.iter().any(|f| f == FEATURE_NETWORK_RULES) {
        return match backend.shed_network(server, shed, Some(created_at)).await {
            Ok(s) if is_this_shed(shed, created_at, &s.name, &s.created_at) => {
                Ok(status_view(server, shed, &s))
            }
            Ok(_) => Ok(gone(server, shed)),
            Err(e) if e.status == Some(404) => Ok(gone(server, shed)),
            Err(e) => Err(OpFailure::from_api(&e)),
        };
    }
    match backend.shed_document(server, shed).await {
        Ok(doc) => {
            let str_of = |k: &str| doc.get(k).and_then(Value::as_str).unwrap_or("");
            if !is_this_shed(shed, created_at, str_of("name"), str_of("created_at")) {
                return Ok(gone(server, shed));
            }
            Ok(record_view(server, shed, &doc))
        }
        Err(e) if e.status == Some(404) => Ok(gone(server, shed)),
        Err(e) => Err(OpFailure::from_api(&e)),
    }
}

/// `network.refusals {server, shed, created_at, audit?}`: the newest
/// [`REFUSALS_LIMIT`] refusals of the incarnation `created_at` names (the status's own,
/// so a name taken again answers `gone`, never another shed's lines), folded. With
/// `audit`, what would have been refused is read too, and labelled.
pub async fn refusals(
    backend: &Backend,
    server: &str,
    shed: &str,
    created_at: &str,
    audit: bool,
) -> Result<Value, OpFailure> {
    if !valid_shed(shed) {
        return Err(OpFailure::bad("shed is not a shed name"));
    }
    let created_at = pinned(Some(created_at))?;
    match backend
        .shed_network_log(
            server,
            shed,
            Some(created_at),
            refusal_verdicts(audit),
            Some(REFUSALS_LIMIT),
        )
        .await
    {
        Ok(log) if is_this_shed(shed, created_at, &log.name, &log.created_at) => {
            Ok(refusals_view(server, shed, audit, &log))
        }
        Ok(_) => Ok(gone(server, shed)),
        Err(e) if e.status == Some(404) => Ok(gone(server, shed)),
        Err(e) if e.status == Some(429) || e.code == NETWORK_LOG_BUSY => {
            Ok(json!({ "state": "busy", "server": server, "shed": shed }))
        }
        Err(e) => Err(OpFailure::from_api(&e)),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    macro_rules! fixture {
        ($name:literal) => {
            include_str!(concat!("../../fixtures/network/", $name))
        };
    }

    fn line(
        ts: &str,
        verdict: &str,
        reason: &str,
        host: Option<&str>,
        port: u16,
    ) -> NetworkLogLine {
        NetworkLogLine {
            ts: ts.into(),
            event: "decision".into(),
            protocol: "tls".into(),
            verdict: verdict.into(),
            reason: reason.into(),
            host: host.map(str::to_string),
            port: Some(port),
            address: None,
            qtype: None,
            rcode: None,
            bytes_up: None,
            bytes_down: None,
            duration_ms: None,
        }
    }

    /// Every reason `internal/gate/audit.go` declares (keep in step with it).
    const GATE_REASONS: [&str; 20] = [
        "in_rules",
        "not_in_rules",
        "blocked_address",
        "no_server_name",
        "bad_name",
        "not_tls",
        "not_http",
        "bad_request",
        "unknown_source",
        "no_policy",
        "rate_limited",
        "too_many_connections",
        "timeout",
        "not_resolved",
        "no_address",
        "upstream_unreachable",
        "no_original_destination",
        "wrong_listener",
        "revoked",
        "closed",
    ];

    #[test]
    fn every_gate_reason_has_its_own_plain_words() {
        let mut seen = std::collections::HashSet::new();
        for r in GATE_REASONS {
            let w = reason_words(r);
            assert!(!w.starts_with("other reason"), "{r} falls back");
            assert!(!w.contains('_'), "{r}: {w}");
            assert!(seen.insert(w.clone()), "{r} shares its words: {w}");
        }
        assert_eq!(reason_words("not_in_rules"), "not in a rule set");
        assert_eq!(reason_words("blocked_address"), "private address");
        assert_eq!(reason_words("no_server_name"), "no server name");
        assert_eq!(
            reason_words("wrong_listener"),
            "redirected to the wrong listener"
        );
    }

    #[test]
    fn an_unknown_reason_falls_back_with_its_code_cleaned() {
        assert_eq!(reason_words("new_thing"), "other reason (new_thing)");
        assert_eq!(reason_words("a\u{202E}b\u{7}"), "other reason (ab)");
        assert_eq!(reason_words(""), "no reason given");
    }

    #[test]
    fn the_four_modes_have_the_plans_sentences() {
        assert_eq!(mode_words("open"), "No restrictions");
        assert_eq!(
            mode_words("isolated"),
            "Internet only: cannot reach the host, the local network or other sheds"
        );
        assert_eq!(mode_words("gated"), "Only the hosts in its rule sets");
        assert_eq!(mode_words("none"), "No outbound network");
        assert_eq!(mode_words("later"), "A mode this app does not know");
    }

    #[test]
    fn repeats_fold_into_one_row_with_a_count_and_the_latest_time() {
        let lines = [
            line(
                "2026-12-03T10:00:30Z",
                "deny",
                "not_in_rules",
                Some("a.example.test"),
                443,
            ),
            line(
                "2026-12-03T10:00:20Z",
                "deny",
                "not_in_rules",
                Some("b.example.test"),
                443,
            ),
            line(
                "2026-12-03T10:00:10Z",
                "deny",
                "not_in_rules",
                Some("a.example.test"),
                443,
            ),
            line(
                "2026-12-03T10:00:05Z",
                "deny",
                "not_in_rules",
                Some("a.example.test"),
                80,
            ),
            line(
                "2026-12-03T10:00:01Z",
                "deny",
                "blocked_address",
                Some("a.example.test"),
                443,
            ),
        ];
        let rows = fold_refusals(&lines);
        let got: Vec<(&str, Option<u16>, &str, u32, &str)> = rows
            .iter()
            .map(|r| {
                (
                    r.target.as_str(),
                    r.port,
                    r.reason.as_str(),
                    r.count,
                    r.latest.as_str(),
                )
            })
            .collect();
        assert_eq!(
            got,
            [
                (
                    "a.example.test",
                    Some(443),
                    "not_in_rules",
                    2,
                    "2026-12-03T10:00:30Z"
                ),
                (
                    "b.example.test",
                    Some(443),
                    "not_in_rules",
                    1,
                    "2026-12-03T10:00:20Z"
                ),
                (
                    "a.example.test",
                    Some(80),
                    "not_in_rules",
                    1,
                    "2026-12-03T10:00:05Z"
                ),
                (
                    "a.example.test",
                    Some(443),
                    "blocked_address",
                    1,
                    "2026-12-03T10:00:01Z"
                ),
            ]
        );
        assert_eq!(rows[0].reason_words, "not in a rule set");
        assert_eq!(rows[0].port_words, "443");
    }

    #[test]
    fn rows_are_newest_first_by_their_latest_time_whatever_the_line_order() {
        let lines = [
            line(
                "2026-12-03T10:00:01Z",
                "deny",
                "not_in_rules",
                Some("old.example.test"),
                443,
            ),
            line(
                "2026-12-03T10:00:09Z",
                "deny",
                "not_in_rules",
                Some("new.example.test"),
                443,
            ),
            line(
                "not a time",
                "deny",
                "not_in_rules",
                Some("odd.example.test"),
                443,
            ),
            line(
                "2026-12-03T10:00:05Z",
                "deny",
                "not_in_rules",
                Some("old.example.test"),
                443,
            ),
        ];
        let rows = fold_refusals(&lines);
        assert_eq!(
            rows.iter()
                .map(|r| (r.target.as_str(), r.latest.as_str()))
                .collect::<Vec<_>>(),
            [
                ("new.example.test", "2026-12-03T10:00:09Z"),
                ("old.example.test", "2026-12-03T10:00:05Z"),
                ("odd.example.test", "not a time"),
            ]
        );
    }

    #[test]
    fn only_refused_decisions_count_and_at_most_fifty() {
        let mut lines = vec![line(
            "2026-12-03T10:00:00Z",
            "allow",
            "in_rules",
            Some("ok.example.test"),
            443,
        )];
        let mut close = line(
            "2026-12-03T10:00:00Z",
            "deny",
            "not_in_rules",
            Some("c.example.test"),
            443,
        );
        close.event = "close".into();
        lines.push(close);
        for i in 0..60 {
            lines.push(line(
                &format!("2026-12-03T09:{:02}:00Z", 59 - i),
                "deny",
                "not_in_rules",
                Some(&format!("h{i}.example.test")),
                443,
            ));
        }
        let rows = fold_refusals(&lines);
        assert_eq!(rows.len(), 50);
        assert_eq!(rows.iter().map(|r| r.count).sum::<u32>(), 50);
        assert_eq!(rows[0].target, "h0.example.test");
        assert_eq!(rows[49].target, "h49.example.test");
    }

    #[test]
    fn the_fixture_log_folds_with_audit_labels_and_plain_words() {
        let log: NetworkLog = serde_json::from_str(fixture!("log-refusals.json")).unwrap();
        let rows = fold_refusals(&log.lines);
        // evil.example.test:443 not_in_rules twice (deny), folded.
        let evil: Vec<&RefusalRow> = rows
            .iter()
            .filter(|r| r.target == "evil.example.test" && r.port == Some(443))
            .collect();
        assert_eq!(evil.len(), 1);
        assert_eq!(
            (evil[0].count, evil[0].latest.as_str()),
            (2, "2026-12-03T10:00:56Z")
        );
        assert_eq!(rows.len(), 7);
        let first = &rows[0];
        assert!(first.would && first.verdict == "would_deny");
        assert!(rows[1..].iter().all(|r| !r.would));
        let nosni = rows.iter().find(|r| r.reason == "no_server_name").unwrap();
        assert_eq!(
            (
                nosni.target.as_str(),
                nosni.absent,
                nosni.reason_words.as_str()
            ),
            ("", true, "no server name")
        );
        assert!(rows
            .iter()
            .filter(|r| r.reason != "no_server_name")
            .all(|r| !r.absent));
        let tcp = rows.iter().find(|r| r.reason == "not_resolved").unwrap();
        assert_eq!(
            (tcp.target.as_str(), tcp.port_words.as_str()),
            ("203.0.113.9", "5432")
        );
        let dns = rows.iter().find(|r| r.protocol == "dns").unwrap();
        assert_eq!(
            (dns.target.as_str(), dns.port_words.as_str()),
            ("telemetry.example.test", "DNS lookup")
        );
        let blocked = rows.iter().find(|r| r.reason == "blocked_address").unwrap();
        assert_eq!(blocked.reason_words, "private address");
        let v = refusals_view("mock", "box", true, &log);
        assert_eq!(v["read"], 8);
        assert_eq!(v["at_limit"], false);
        assert_eq!(v["truncated"], false);
        assert_eq!(v["incomplete_words"], Value::Null);
        assert_eq!(v["empty_words"], NOTHING_REFUSED);
    }

    #[test]
    fn an_incomplete_scan_is_labelled_and_never_says_nothing_refused() {
        let mut log: NetworkLog = serde_json::from_str(fixture!("log-empty.json")).unwrap();
        log.truncated = true;
        let v = refusals_view("mock", "box", false, &log);
        assert_eq!(v["rows"], json!([]));
        assert_eq!(v["truncated"], true);
        assert_eq!(v["incomplete_words"], OLDER_NOT_READ);
        assert_eq!(v["empty_words"], NONE_IN_WHAT_WAS_READ);
        assert_ne!(v["empty_words"], NOTHING_REFUSED);
    }

    #[test]
    fn folding_uses_the_original_fields_not_the_cleaned_ones() {
        // Two names that differ only in what cleaning drops (spaces, a control
        // character) are two destinations: two rows, each counted once.
        let lines = [
            line(
                "2026-12-03T10:00:02Z",
                "deny",
                "bad_name",
                Some(" x.example.test"),
                443,
            ),
            line(
                "2026-12-03T10:00:01Z",
                "deny",
                "bad_name",
                Some("x.example.test\u{7}"),
                443,
            ),
            line(
                "2026-12-03T10:00:00Z",
                "deny",
                "bad_name",
                Some("x.example.test"),
                443,
            ),
        ];
        let rows = fold_refusals(&lines);
        assert_eq!(rows.len(), 3, "{rows:?}");
        assert!(rows.iter().all(|r| r.count == 1 && !r.absent));
        // A shed asking for the literal text of the absent marker is a name, not absent.
        let rows = fold_refusals(&[
            line(
                "2026-12-03T10:00:01Z",
                "deny",
                "bad_name",
                Some("(no name)"),
                443,
            ),
            line("2026-12-03T10:00:00Z", "deny", "bad_name", None, 443),
        ]);
        assert_eq!(
            rows.iter()
                .map(|r| (r.target.as_str(), r.absent))
                .collect::<Vec<_>>(),
            [("(no name)", false), ("", true)]
        );
    }

    #[test]
    fn failures_are_said_in_fixed_words_never_the_servers_text() {
        let long = "x".repeat(1 << 20);
        let f = OpFailure::from_api(&ApiFailure {
            status: Some(200),
            code: String::new(),
            message: format!("decode error: invalid type: string \"{long}\""),
            reason: String::new(),
        });
        assert_eq!(
            f.message,
            "The server's answer could not be read (HTTP 200)."
        );
        let f = OpFailure::from_api(&ApiFailure {
            status: Some(403),
            code: format!("FORBIDDEN\u{202E}{long}"),
            message: long.clone(),
            reason: long.clone(),
        });
        assert!(f.message.len() < 200, "{}", f.message.len());
        assert!(f
            .message
            .starts_with("The server refused to read this shed's network (FORBIDDEN"));
        assert!(!f.message.contains('\u{202E}'));
        let f = OpFailure::from_api(&ApiFailure {
            status: None,
            code: String::new(),
            message: long,
            reason: String::new(),
        });
        assert_eq!(f.message, "The server could not be reached.");
    }

    #[test]
    fn an_answer_must_be_this_sheds_incarnation() {
        assert!(is_this_shed(
            "box",
            "2026-11-14T09:00:00Z",
            "box",
            "2026-11-14T09:00:00.000Z"
        ));
        assert!(!is_this_shed(
            "box",
            "2026-11-14T09:00:00Z",
            "box",
            "2026-11-24T09:00:00Z"
        ));
        assert!(!is_this_shed(
            "box",
            "2026-11-14T09:00:00Z",
            "other",
            "2026-11-14T09:00:00Z"
        ));
        assert!(!is_this_shed("box", "2026-11-14T09:00:00Z", "box", ""));
        assert!(pinned(None).is_err());
        assert!(pinned(Some("")).is_err());
        assert!(pinned(Some("yesterday")).is_err());
        assert_eq!(
            pinned(Some("2026-11-14T09:00:00Z")).unwrap(),
            "2026-11-14T09:00:00Z"
        );
    }

    #[test]
    fn a_verdict_and_a_reason_keep_rows_apart() {
        let lines = [
            line(
                "2026-12-03T10:00:02Z",
                "would_deny",
                "not_in_rules",
                Some("x.example.test"),
                443,
            ),
            line(
                "2026-12-03T10:00:01Z",
                "deny",
                "not_in_rules",
                Some("x.example.test"),
                443,
            ),
        ];
        let rows = fold_refusals(&lines);
        assert_eq!(rows.len(), 2);
        assert!(rows[0].would && !rows[1].would);
    }

    #[test]
    fn hosts_from_the_shed_are_cleaned() {
        let lines = [line(
            "2026-12-03T10:00:02Z",
            "deny",
            "bad_name",
            Some("ev\u{202E}il\u{1b}[31m.example.test"),
            443,
        )];
        assert_eq!(fold_refusals(&lines)[0].target, "evil[31m.example.test");
    }

    #[test]
    fn the_verdicts_asked_for_follow_audit() {
        assert_eq!(refusal_verdicts(false), ["deny"]);
        assert_eq!(refusal_verdicts(true), ["deny", "would_deny"]);
    }

    #[test]
    fn a_gated_status_shows_its_sets_entries_and_warnings() {
        let s: ShedNetwork = serde_json::from_str(fixture!("shed-gated.json")).unwrap();
        let v = status_view("mock", "box", &s);
        assert_eq!(v["mode_words"], "Only the hosts in its rule sets");
        assert_eq!(v["refusals"], true);
        assert_eq!(v["supported"], true);
        let sets = v["rule_sets"].as_array().unwrap();
        assert_eq!(sets[0]["name"], "models");
        assert_eq!(sets[0]["origin_words"], "built in");
        assert_eq!(sets[1]["origin_words"], "defined on the server");
        assert_eq!(sets[1]["entries"][2]["host"], "db.staging.example.test");
        assert_eq!(sets[1]["entries"][2]["ports_words"], "port 5432");
        assert_eq!(sets[1]["entries"][0]["ports_words"], "");
        let warnings = v["warnings"].as_array().unwrap();
        assert_eq!(warnings.len(), 1, "{warnings:?}");
        assert_eq!(warnings[0]["kind"], "missing_set");
        assert_eq!(
            warnings[0]["words"],
            "The server no longer has the rule set old: it gives this shed nothing."
        );
        assert_eq!(v["gate"]["state"], "loaded");
    }

    #[test]
    fn audit_and_a_closed_gate_are_warnings_with_the_reason() {
        let s: ShedNetwork =
            serde_json::from_str(fixture!("shed-gated-audit-refused.json")).unwrap();
        let v = status_view("mock", "box", &s);
        let kinds: Vec<&str> = v["warnings"]
            .as_array()
            .unwrap()
            .iter()
            .map(|w| w["kind"].as_str().unwrap())
            .collect();
        assert_eq!(kinds, ["missing_set", "audit", "gate"]);
        assert_eq!(
            v["warnings"][1]["words"],
            "Audit is on: every public host is allowed and recorded."
        );
        assert_eq!(
            v["warnings"][2]["words"],
            "The gate refused this shed's rules, so the shed is closed: policy: an entry with paths or methods must name an exact host, not a wildcard"
        );
        let s: ShedNetwork = serde_json::from_str(fixture!("shed-gated-down.json")).unwrap();
        let v = status_view("mock", "box", &s);
        assert_eq!(
            v["warnings"][2]["words"],
            "The gate is not running for this shed, so the shed is closed: the gate does not hold this server's current state"
        );
        assert_eq!(
            gate_warning("starting", None).unwrap(),
            "The gate's state for this shed is starting, so the shed is closed."
        );
    }

    #[test]
    fn a_closed_fence_is_the_first_warning_with_its_reason() {
        let s: ShedNetwork =
            serde_json::from_str(fixture!("shed-gated-fence-closed.json")).unwrap();
        let v = status_view("mock", "box", &s);
        let kinds: Vec<&str> = v["warnings"]
            .as_array()
            .unwrap()
            .iter()
            .map(|w| w["kind"].as_str().unwrap())
            .collect();
        assert_eq!(kinds, ["fence", "missing_set"]);
        assert_eq!(
            v["warnings"][0]["words"],
            "This shed has no network for now: the server's network rules are held, and this shed's are not vouched for."
        );
        assert_eq!(v["fence"]["state"], "closed");
        assert_eq!(v["gate"]["state"], "loaded");
        // An isolated shed's closed fence is said too; an open fence is not.
        let mut iso = s.clone();
        iso.mode = MODE_ISOLATED.into();
        let v = status_view("mock", "box", &iso);
        assert_eq!(v["warnings"].as_array().unwrap().len(), 1);
        assert_eq!(v["warnings"][0]["kind"], "fence");
        let s: ShedNetwork = serde_json::from_str(fixture!("shed-gated.json")).unwrap();
        let v = status_view("mock", "box", &s);
        assert_eq!(v["fence"]["state"], "open");
        assert!(v["warnings"]
            .as_array()
            .unwrap()
            .iter()
            .all(|w| w["kind"] != "fence"));
        assert_eq!(
            fence_warning("closed", None).unwrap(),
            "This shed has no network for now."
        );
        for (code, words) in [
            (FENCE_TAP_DOWN, "its link is down until the gate holds its rules"),
            (FENCE_TABLES_CLAIMED, "another server on this host holds the network tables' name, so this server enforces no network mode"),
            (FENCE_UNVERIFIED, "the server's network rules are not applied and verified yet"),
            ("some_new_code", "reason some_new_code"),
        ] {
            assert_eq!(
                fence_warning("closed", Some(code)).unwrap(),
                format!("This shed has no network for now: {words}.")
            );
        }
    }

    #[test]
    fn a_linked_servers_sets_say_who_published_them() {
        let s: ShedNetwork = serde_json::from_str(fixture!("shed-gated-linked.json")).unwrap();
        let v = status_view("mock", "box", &s);
        let words: Vec<&str> = v["rule_sets"]
            .as_array()
            .unwrap()
            .iter()
            .map(|r| r["origin_words"].as_str().unwrap())
            .collect();
        assert_eq!(
            words,
            [
                "published by the account service",
                "built in",
                "defined on the server"
            ]
        );
        assert_eq!(v["warnings"], json!([]));
    }

    #[test]
    fn outside_settings_ca_missing_and_rules_not_applied_are_warnings() {
        let s: ShedNetwork =
            serde_json::from_str(fixture!("shed-gated-outside-settings.json")).unwrap();
        let v = status_view("mock", "box", &s);
        let w = v["warnings"].as_array().unwrap();
        let kinds: Vec<&str> = w.iter().map(|x| x["kind"].as_str().unwrap()).collect();
        assert_eq!(kinds, ["fence", "outside_settings", "ca_missing"]);
        assert_eq!(
            w[0]["words"],
            "This shed has no network for now: the account service's published rules are not applied to this shed yet."
        );
        assert_eq!(
            w[1]["words"],
            "This shed is outside the organisation's settings now in force: recreate it."
        );
        assert!(w[2]["words"]
            .as_str()
            .unwrap()
            .contains("no certificate authority"));
        // Outside the settings is said for a shed in any mode; ca_missing only for gated.
        let mut iso = s.clone();
        iso.mode = MODE_ISOLATED.into();
        let v = status_view("mock", "box", &iso);
        let kinds: Vec<&str> = v["warnings"]
            .as_array()
            .unwrap()
            .iter()
            .map(|x| x["kind"].as_str().unwrap())
            .collect();
        assert_eq!(kinds, ["fence", "outside_settings"]);
    }

    #[test]
    fn an_unknown_stored_mode_says_it_reaches_nothing() {
        let mut s: ShedNetwork = serde_json::from_str(fixture!("shed-open.json")).unwrap();
        s.mode = "gated-ish".into();
        s.policy_error = Some("the stored network mode \"gated-ish\" is not one this server knows; the shed is fenced as none".into());
        let v = status_view("mock", "plain", &s);
        assert_eq!(v["warnings"][0]["kind"], "policy");
        assert!(v["warnings"][0]["words"].as_str().unwrap().starts_with(
            "The server cannot use this shed's network mode, so it reaches nothing: "
        ));
    }

    #[test]
    fn a_policy_error_and_a_replacing_set_are_said() {
        let mut s: ShedNetwork = serde_json::from_str(fixture!("shed-gated.json")).unwrap();
        s.policy_error = Some("1025 entries".into());
        s.rule_sets[1].replaces_built_in = true;
        let v = status_view("mock", "box", &s);
        assert_eq!(
            v["warnings"][1]["words"],
            "This shed's rule sets cannot be used, so it reaches nothing: 1025 entries"
        );
        assert_eq!(
            v["rule_sets"][1]["origin_words"],
            "defined on the server, in place of the built-in set"
        );
    }

    #[test]
    fn an_open_status_shows_its_mode_and_nothing_else() {
        let s: ShedNetwork = serde_json::from_str(fixture!("shed-open.json")).unwrap();
        let v = status_view("mock", "plain", &s);
        assert_eq!(v["mode"], "open");
        assert_eq!(v["mode_words"], "No restrictions");
        assert_eq!(v["refusals"], false);
        assert_eq!(v["rule_sets"], json!([]));
        assert_eq!(v["warnings"], json!([]));
        assert_eq!(v["gate"], Value::Null);
    }

    #[test]
    fn an_older_servers_record_gives_the_mode_alone() {
        let v = record_view(
            "old",
            "box",
            &json!({"name":"box","network_profile":"isolated","created_at":"2026-11-14T09:00:00Z"}),
        );
        assert_eq!(v["supported"], false);
        assert_eq!(v["mode"], "isolated");
        assert_eq!(
            v["mode_words"],
            "Internet only: cannot reach the host, the local network or other sheds"
        );
        assert_eq!(v["refusals"], false);
        let v = record_view("old", "box", &json!({"name":"box"}));
        assert_eq!(
            (v["mode"].as_str(), v["refusals"].as_bool()),
            (Some("open"), Some(false))
        );
    }

    #[test]
    fn instants_compare_by_value() {
        assert!(same_instant(
            "2026-11-14T09:00:00Z",
            "2026-11-14T09:00:00.000Z"
        ));
        assert!(same_instant(
            "2026-11-14T10:00:00+01:00",
            "2026-11-14T09:00:00Z"
        ));
        assert!(!same_instant(
            "2026-11-14T09:00:00Z",
            "2026-11-14T08:00:00Z"
        ));
    }
}
