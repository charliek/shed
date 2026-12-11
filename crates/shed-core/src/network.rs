//! The network routes' documents (plan 043 §3.6, §3.9): one shed's network status
//! (`GET /api/sheds/{name}/network`) and the gate's decisions for it
//! (`GET /api/sheds/{name}/network/log`). The server's types are
//! `internal/config/network_api.go`; `crates/fixtures/network/*.json` pins their shapes.
//!
//! Timestamps are carried VERBATIM (the clients parse them). Lists that are absent or
//! `null` decode to `[]`. A log line that does not decode is dropped, never the whole
//! answer: one odd line must not hide every other refusal.

use serde::{Deserialize, Deserializer, Serialize};
use serde_json::Value;

use crate::models::null_default;

/// The `/api/info` feature token for the network routes (plan 043 B5): a server
/// without it has neither route, and a client shows the mode from the shed record.
pub const FEATURE_NETWORK_RULES: &str = "network_rules";

/// The network modes (`network_profile` on the record, `mode` on the status).
pub const MODE_OPEN: &str = "open";
pub const MODE_ISOLATED: &str = "isolated";
pub const MODE_GATED: &str = "gated";
pub const MODE_NONE: &str = "none";

/// A log line's verdicts.
pub const VERDICT_ALLOW: &str = "allow";
pub const VERDICT_DENY: &str = "deny";
pub const VERDICT_WOULD_DENY: &str = "would_deny";

/// A log line's events: the gate decided, or a connection it carried ended.
pub const EVENT_DECISION: &str = "decision";
pub const EVENT_CLOSE: &str = "close";

/// The gate's states for a running gated shed.
pub const GATE_LOADED: &str = "loaded";
pub const GATE_REFUSED: &str = "refused";
pub const GATE_DOWN: &str = "down";

/// The fence's states for a running shed that is not open: its host rules let its
/// traffic through as its mode says, or it has no network for now (never unguarded).
pub const FENCE_OPEN: &str = "open";
pub const FENCE_CLOSED: &str = "closed";

/// A closed fence's reason: a fixed code (the details are in the server's log).
pub const FENCE_RULES_HELD: &str = "rules_held";
pub const FENCE_TAP_DOWN: &str = "tap_down";
pub const FENCE_TABLES_CLAIMED: &str = "tables_claimed";
pub const FENCE_UNVERIFIED: &str = "fence_unverified";
/// Plan 047: the published rules are not applied to this shed yet (a re-push failed).
pub const FENCE_RULES_NOT_APPLIED: &str = "rules_not_applied";

/// A rule set's origin on a server linked to an account service (plan 047): the
/// organisation's published set, the server's own, or the binary's.
pub const ORIGIN_ORGANIZATION: &str = "organization";
pub const ORIGIN_OPERATOR: &str = "operator";
pub const ORIGIN_BUILT_IN: &str = "built_in";

/// The log route's refusal when too many reads run at once (`429`, with
/// `Retry-After`): a client asks again later.
pub const NETWORK_LOG_BUSY: &str = "NETWORK_LOG_BUSY";

fn open_mode() -> String {
    MODE_OPEN.to_string()
}

/// One entry of a rule set: a host (an exact name, or `*.name`) and its ports (empty:
/// 80 and 443).
#[derive(Debug, Clone, PartialEq, Eq, Deserialize, Serialize)]
pub struct NetworkRuleEntry {
    pub host: String,
    #[serde(default, deserialize_with = "null_default")]
    pub ports: Vec<u16>,
}

/// One rule set as the server reports it.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize, Serialize)]
pub struct NetworkRuleSet {
    pub name: String,
    /// A set from the server's binary that its config does not replace.
    #[serde(default)]
    pub built_in: bool,
    /// A set of the server's own that has a built-in set's name and replaces it whole.
    #[serde(default)]
    pub replaces_built_in: bool,
    /// Where the set comes from ([`ORIGIN_ORGANIZATION`] and the rest), sent only by a
    /// server linked to an account service; absent from any other, and from an older one.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub origin: Option<String>,
    #[serde(default, deserialize_with = "null_default")]
    pub allow: Vec<NetworkRuleEntry>,
}

/// The organisation's settings for its people, as `GET /api/network/rules` reports them
/// on a linked server (plan 047): every member optional.
#[derive(Debug, Clone, PartialEq, Eq, Default, Deserialize, Serialize)]
pub struct PeopleSettings {
    #[serde(default, deserialize_with = "null_default")]
    pub modes: Vec<String>,
    #[serde(default)]
    pub default_mode: Option<String>,
    #[serde(default, deserialize_with = "null_default")]
    pub default_rule_sets: Vec<String>,
    #[serde(default)]
    pub published_rule_sets_only: bool,
}

/// `GET /api/network/rules`. The desktop does not read it today; its shape is pinned so
/// a client that does can. `people` and `revision` come only from a linked server.
#[derive(Debug, Clone, PartialEq, Eq, Default, Deserialize, Serialize)]
pub struct NetworkRules {
    #[serde(default)]
    pub audit: bool,
    #[serde(default, deserialize_with = "null_default")]
    pub default_rules: Vec<String>,
    #[serde(default, deserialize_with = "null_default")]
    pub rule_sets: Vec<NetworkRuleSet>,
    /// The settings in force for persons; `null` when nothing is published.
    #[serde(default)]
    pub people: Option<PeopleSettings>,
    #[serde(default)]
    pub revision: Option<u64>,
}

/// The gate's state for one running gated shed: [`GATE_LOADED`], [`GATE_REFUSED`] or
/// [`GATE_DOWN`] (with why), or a word a newer server adds.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize, Serialize)]
pub struct ShedGateState {
    pub state: String,
    #[serde(default)]
    pub reason: Option<String>,
}

/// The fence's state for one running shed that is not open: [`FENCE_OPEN`] or
/// [`FENCE_CLOSED`] (with a reason code, [`FENCE_RULES_HELD`] and the rest), or a
/// word a newer server adds.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize, Serialize)]
pub struct ShedFenceState {
    pub state: String,
    #[serde(default)]
    pub reason: Option<String>,
}

/// `GET /api/sheds/{name}/network`: one shed's network status. `name` and `created_at`
/// name the incarnation it describes. A shed that is not gated carries its mode (and, running, its fence).
#[derive(Debug, Clone, PartialEq, Eq, Deserialize, Serialize)]
pub struct ShedNetwork {
    pub name: String,
    #[serde(default)]
    pub created_at: String,
    #[serde(default = "open_mode")]
    pub mode: String,
    /// The gated shed's rule sets the server has, in name order.
    #[serde(default, deserialize_with = "null_default")]
    pub rule_sets: Vec<NetworkRuleSet>,
    /// The gated shed's rule-set names the server no longer has: they give it nothing.
    #[serde(default, deserialize_with = "null_default")]
    pub missing_rule_sets: Vec<String>,
    /// Audit is on for this gated shed: every public host is allowed and recorded.
    #[serde(default)]
    pub audit: bool,
    /// The shed's rule sets cannot be made into a policy: it reaches nothing.
    #[serde(default)]
    pub policy_error: Option<String>,
    /// The gate's state, for a gated shed that is running on a server with a gate.
    #[serde(default)]
    pub gate: Option<ShedGateState>,
    /// The fence's state, for a running shed that is not open on a server that
    /// enforces network modes (absent from an older server).
    #[serde(default)]
    pub fence: Option<ShedFenceState>,
    /// The shed was made outside the organisation's settings now in force (plan 047;
    /// only a linked server sends it).
    #[serde(default)]
    pub outside_settings: bool,
    /// A host in the shed's sets needs the gate to inspect traffic and the shed has no
    /// certificate authority yet (plan 047; only a linked server sends it).
    #[serde(default)]
    pub ca_missing: bool,
}

/// One line of the gate's audit log for a shed (no request content).
#[derive(Debug, Clone, PartialEq, Eq, Deserialize, Serialize)]
pub struct NetworkLogLine {
    pub ts: String,
    /// [`EVENT_DECISION`] or [`EVENT_CLOSE`]; absent is read as a decision.
    #[serde(default)]
    pub event: String,
    /// `tls`, `http`, `tcp` or `dns`.
    #[serde(default)]
    pub protocol: String,
    pub verdict: String,
    /// The gate's reason, from a small fixed vocabulary (`not_in_rules`, ...).
    #[serde(default)]
    pub reason: String,
    #[serde(default)]
    pub host: Option<String>,
    #[serde(default)]
    pub port: Option<u16>,
    /// The address dialled (tls, http, tcp), or the addresses answered (dns).
    #[serde(default)]
    pub address: Option<String>,
    #[serde(default)]
    pub qtype: Option<String>,
    #[serde(default)]
    pub rcode: Option<String>,
    #[serde(default)]
    pub bytes_up: Option<i64>,
    #[serde(default)]
    pub bytes_down: Option<i64>,
    #[serde(default)]
    pub duration_ms: Option<i64>,
}

impl NetworkLogLine {
    /// Whether this line is the gate's decision (a close line repeats one).
    pub fn is_decision(&self) -> bool {
        self.event.is_empty() || self.event == EVENT_DECISION
    }

    /// Whether this line is a refusal: refused, or refused were audit off.
    pub fn is_refusal(&self) -> bool {
        self.verdict == VERDICT_DENY || self.verdict == VERDICT_WOULD_DENY
    }
}

/// `GET /api/sheds/{name}/network/log` without follow: the newest matching lines,
/// newest first, of the incarnation `name` and `created_at` name. `truncated`: the
/// read stopped at its bound before the start of the log, so older lines may exist.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize, Serialize)]
pub struct NetworkLog {
    pub name: String,
    #[serde(default)]
    pub created_at: String,
    #[serde(default, deserialize_with = "lenient_lines")]
    pub lines: Vec<NetworkLogLine>,
    #[serde(default)]
    pub truncated: bool,
}

/// The lines that decode; a line that does not (a follow's gap line `{"gap":true}`,
/// which a read never sends, or a line from a newer server that changed a member's
/// type) is dropped.
fn lenient_lines<'de, D>(d: D) -> Result<Vec<NetworkLogLine>, D::Error>
where
    D: Deserializer<'de>,
{
    let raw: Option<Vec<Value>> = Option::deserialize(d)?;
    Ok(raw
        .unwrap_or_default()
        .into_iter()
        .filter_map(|v| serde_json::from_value(v).ok())
        .collect())
}

#[cfg(test)]
mod tests {
    use super::*;

    macro_rules! fixture {
        ($name:literal) => {
            include_str!(concat!("../../fixtures/network/", $name))
        };
    }

    fn staging() -> NetworkRuleSet {
        NetworkRuleSet {
            name: "staging".into(),
            built_in: false,
            replaces_built_in: false,
            origin: None,
            allow: vec![
                NetworkRuleEntry {
                    host: "api.staging.example.test".into(),
                    ports: vec![],
                },
                NetworkRuleEntry {
                    host: "*.cdn.example.test".into(),
                    ports: vec![],
                },
                NetworkRuleEntry {
                    host: "db.staging.example.test".into(),
                    ports: vec![5432],
                },
            ],
        }
    }

    #[test]
    fn a_gated_status_decodes_its_sets_missing_sets_and_gate() {
        let s: ShedNetwork = serde_json::from_str(fixture!("shed-gated.json")).unwrap();
        assert_eq!((s.name.as_str(), s.mode.as_str()), ("box", MODE_GATED));
        assert_eq!(s.created_at, "2026-11-14T09:00:00Z");
        assert_eq!(
            s.rule_sets
                .iter()
                .map(|r| (r.name.as_str(), r.built_in))
                .collect::<Vec<_>>(),
            [("models", true), ("staging", false)]
        );
        assert_eq!(s.rule_sets[0].allow.len(), 6);
        assert!(s.rule_sets[0].allow.iter().all(|e| e.ports.is_empty()));
        assert_eq!(s.rule_sets[1], staging());
        assert_eq!(s.missing_rule_sets, ["old"]);
        assert!(!s.audit);
        assert_eq!(s.policy_error, None);
        assert_eq!(
            s.gate,
            Some(ShedGateState {
                state: GATE_LOADED.into(),
                reason: None
            })
        );
    }

    #[test]
    fn a_refused_or_down_gate_carries_its_reason_and_audit() {
        let s: ShedNetwork =
            serde_json::from_str(fixture!("shed-gated-audit-refused.json")).unwrap();
        assert!(s.audit);
        let g = s.gate.unwrap();
        assert_eq!(g.state, GATE_REFUSED);
        assert_eq!(
            g.reason.as_deref(),
            Some("policy: an entry with paths or methods must name an exact host, not a wildcard")
        );
        let s: ShedNetwork = serde_json::from_str(fixture!("shed-gated-down.json")).unwrap();
        assert!(s.audit);
        let g = s.gate.unwrap();
        assert_eq!(g.state, GATE_DOWN);
        assert_eq!(
            g.reason.as_deref(),
            Some("the gate does not hold this server's current state")
        );
        assert_eq!(s.rule_sets[1], staging());
    }

    #[test]
    fn a_closed_fence_carries_its_reason_beside_a_loaded_gate() {
        let s: ShedNetwork = serde_json::from_str(fixture!("shed-gated.json")).unwrap();
        assert_eq!(
            s.fence,
            Some(ShedFenceState {
                state: FENCE_OPEN.into(),
                reason: None
            })
        );
        let s: ShedNetwork =
            serde_json::from_str(fixture!("shed-gated-fence-closed.json")).unwrap();
        let f = s.fence.unwrap();
        assert_eq!(f.state, FENCE_CLOSED);
        assert_eq!(f.reason.as_deref(), Some(FENCE_RULES_HELD));
        assert_eq!(s.gate.unwrap().state, GATE_LOADED);
    }

    #[test]
    fn an_open_status_carries_its_mode_alone() {
        let s: ShedNetwork = serde_json::from_str(fixture!("shed-open.json")).unwrap();
        assert_eq!((s.name.as_str(), s.mode.as_str()), ("plain", MODE_OPEN));
        assert!(s.rule_sets.is_empty() && s.missing_rule_sets.is_empty());
        assert!(!s.audit && s.gate.is_none() && s.policy_error.is_none() && s.fence.is_none());
    }

    #[test]
    fn null_lists_and_an_absent_mode_decode_to_their_defaults() {
        let s: ShedNetwork = serde_json::from_str(
            r#"{"name":"x","rule_sets":null,"missing_rule_sets":null,"gate":null}"#,
        )
        .unwrap();
        assert_eq!(s.mode, MODE_OPEN);
        assert!(s.rule_sets.is_empty() && s.missing_rule_sets.is_empty() && s.gate.is_none());
        let r: NetworkRuleSet =
            serde_json::from_str(r#"{"name":"e","built_in":false,"allow":null}"#).unwrap();
        assert!(r.allow.is_empty());
    }

    #[test]
    fn the_rules_document_decodes_every_set() {
        // GET /api/network/rules: the desktop does not read it, but its sets are the
        // status's sets, so their shape is pinned here too.
        let v: Value = serde_json::from_str(fixture!("rules.json")).unwrap();
        let sets: Vec<NetworkRuleSet> = serde_json::from_value(v["rule_sets"].clone()).unwrap();
        assert_eq!(
            sets.iter().map(|s| s.name.as_str()).collect::<Vec<_>>(),
            [
                "containers",
                "empty",
                "github",
                "models",
                "packages",
                "staging"
            ]
        );
        let empty = sets.iter().find(|s| s.name == "empty").unwrap();
        assert!(empty.allow.is_empty() && !empty.built_in);
        let github = sets.iter().find(|s| s.name == "github").unwrap();
        assert_eq!(github.allow[1].ports, [22]);
    }

    #[test]
    fn a_linked_servers_sets_carry_their_origin_and_a_standalone_one_has_none() {
        let s: ShedNetwork = serde_json::from_str(fixture!("shed-gated-linked.json")).unwrap();
        assert_eq!(
            s.rule_sets
                .iter()
                .map(|r| (r.name.as_str(), r.origin.as_deref()))
                .collect::<Vec<_>>(),
            [
                ("corp", Some(ORIGIN_ORGANIZATION)),
                ("models", Some(ORIGIN_BUILT_IN)),
                ("staging", Some(ORIGIN_OPERATOR))
            ]
        );
        assert!(!s.outside_settings && !s.ca_missing);
        let s: ShedNetwork = serde_json::from_str(fixture!("shed-gated.json")).unwrap();
        assert!(s.rule_sets.iter().all(|r| r.origin.is_none()));
        assert!(!s.outside_settings && !s.ca_missing);
        // An unset origin is not written back.
        assert!(!serde_json::to_string(&s).unwrap().contains("origin"));
    }

    #[test]
    fn a_status_outside_the_settings_carries_its_flags_and_the_new_fence_reason() {
        let s: ShedNetwork =
            serde_json::from_str(fixture!("shed-gated-outside-settings.json")).unwrap();
        assert!(s.outside_settings && s.ca_missing);
        let f = s.fence.unwrap();
        assert_eq!(f.reason.as_deref(), Some(FENCE_RULES_NOT_APPLIED));
    }

    #[test]
    fn the_linked_rules_document_carries_people_and_a_revision() {
        let r: NetworkRules = serde_json::from_str(fixture!("rules-linked.json")).unwrap();
        assert_eq!(r.revision, Some(7));
        let p = r.people.unwrap();
        assert_eq!(p.modes, ["gated", "isolated"]);
        assert_eq!(p.default_mode.as_deref(), Some("gated"));
        assert_eq!(p.default_rule_sets, ["corp"]);
        assert!(p.published_rule_sets_only);
        assert_eq!(r.rule_sets[0].origin.as_deref(), Some(ORIGIN_ORGANIZATION));
        // The standalone document has none of the new members, and an older client's
        // shape (no people, no revision, a null people) still decodes.
        let r: NetworkRules = serde_json::from_str(fixture!("rules.json")).unwrap();
        assert!(r.people.is_none() && r.revision.is_none());
        let r: NetworkRules =
            serde_json::from_str(r#"{"rule_sets":[],"people":null,"revision":null}"#).unwrap();
        assert!(r.people.is_none() && r.revision.is_none());
    }

    #[test]
    fn the_refusals_log_decodes_newest_first_with_every_member() {
        let l: NetworkLog = serde_json::from_str(fixture!("log-refusals.json")).unwrap();
        assert_eq!(
            (l.name.as_str(), l.created_at.as_str()),
            ("box", "2026-11-14T09:00:00Z")
        );
        assert!(!l.truncated);
        assert_eq!(l.lines.len(), 8);
        assert!(l.lines.iter().all(|x| x.is_decision() && x.is_refusal()));
        let ts: Vec<&str> = l.lines.iter().map(|x| x.ts.as_str()).collect();
        let mut sorted = ts.clone();
        sorted.sort_unstable_by(|a, b| b.cmp(a));
        assert_eq!(ts, sorted, "newest first");
        let first = &l.lines[0];
        assert_eq!(first.verdict, VERDICT_WOULD_DENY);
        assert_eq!(first.host.as_deref(), Some("cdn.other.example.test"));
        assert_eq!(first.address.as_deref(), Some("198.51.100.20"));
        assert_eq!((first.port, first.protocol.as_str()), (Some(443), "tls"));
        // No server name: no host.
        assert_eq!(l.lines[3].reason, "no_server_name");
        assert_eq!(l.lines[3].host, None);
        // A TCP refusal names the address, not a host.
        assert_eq!(l.lines[4].reason, "not_resolved");
        assert_eq!(l.lines[4].address.as_deref(), Some("203.0.113.9"));
        assert_eq!(l.lines[4].port, Some(5432));
        // A DNS refusal carries its question type and answer code.
        let dns = &l.lines[6];
        assert_eq!(dns.protocol, "dns");
        assert_eq!(
            (dns.qtype.as_deref(), dns.rcode.as_deref()),
            (Some("A"), Some("REFUSED"))
        );
    }

    #[test]
    fn the_all_and_empty_logs_decode() {
        let l: NetworkLog = serde_json::from_str(fixture!("log-all.json")).unwrap();
        assert_eq!(l.lines.len(), 3);
        assert_eq!(l.lines[2].reason, "blocked_address");
        let e: NetworkLog = serde_json::from_str(fixture!("log-empty.json")).unwrap();
        assert_eq!(e.name, "plain");
        assert!(e.lines.is_empty() && !e.truncated);
        let n: NetworkLog = serde_json::from_str(r#"{"name":"x","lines":null}"#).unwrap();
        assert!(n.lines.is_empty());
    }

    #[test]
    fn a_follow_gap_line_is_not_a_log_line_and_is_dropped_from_a_read() {
        // The desktop never follows, so it never sees the gap line; if one ever came in
        // a read's lines it is dropped, not read as a refusal.
        assert!(serde_json::from_str::<NetworkLogLine>(fixture!("follow-gap.json")).is_err());
        let gap: Value = serde_json::from_str(fixture!("follow-gap.json")).unwrap();
        let mut doc: Value = serde_json::from_str(fixture!("log-all.json")).unwrap();
        doc["lines"].as_array_mut().unwrap().insert(1, gap);
        doc["lines"]
            .as_array_mut()
            .unwrap()
            .push(serde_json::json!({"ts": 1, "verdict": "deny"}));
        let l: NetworkLog = serde_json::from_value(doc).unwrap();
        assert_eq!(l.lines.len(), 3);
    }

    #[test]
    fn another_incarnations_answer_is_an_error_document_not_a_log() {
        // log-other-incarnation.json is the 404 a reused name answers; the call turns it
        // into its failure (shed-core's http tests), and it is never a log.
        let v: Value = serde_json::from_str(fixture!("log-other-incarnation.json")).unwrap();
        assert_eq!(v["error"]["code"], "SHED_NOT_FOUND");
        assert!(serde_json::from_value::<NetworkLog>(v).is_err());
    }

    #[test]
    fn a_close_line_is_not_a_decision() {
        let c: NetworkLogLine = serde_json::from_str(
            r#"{"ts":"2026-12-03T10:00:00Z","event":"close","protocol":"tls","verdict":"allow","reason":"closed","bytes_up":10,"bytes_down":20,"duration_ms":5}"#,
        )
        .unwrap();
        assert!(!c.is_decision() && !c.is_refusal());
        assert_eq!(
            (c.bytes_up, c.bytes_down, c.duration_ms),
            (Some(10), Some(20), Some(5))
        );
    }
}
