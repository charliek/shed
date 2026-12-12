//! Binding at the shed's gate (plan 048 §3.3, D2): one public function per
//! kind, used by the desktop's providers and by an account service, so the
//! two cannot drift. Each takes what was read (a token, a variable's value)
//! and the [`Contribution`] it goes into; none reads anything.
//!
//! Every value one is handed is protected first (R0): an item holding it is
//! sent only when the answer sends the value in `gate`. A value that cannot
//! be bound is a problem, never an item.

use shed_provision::{
    Contribution, GateCredential, GateRule, GateScheme, ProblemCode, ProblemDraft,
};

use crate::github::GATE_NAME;
use crate::settings::{gate_credential_name, GATE_PRESETS};

/// Protects a GitHub token and, when `c` delivered it (an item exists),
/// binds the gate credential [`GATE_NAME`] with [`github_rules`].
pub fn bind_github_token(token: &str, c: &mut Contribution) {
    c.protected.add(token);
    if !c.items.is_empty() {
        c.gate.push(GateCredential {
            name: GATE_NAME.to_string(),
            value: token.to_string(),
            rules: github_rules(),
        });
    }
}

/// Where the gate may send a GitHub token (A3): `github.com` and
/// `gist.github.com` by `basic` (no username: the gate keeps the one git
/// sends), `api.github.com`, `codeload.github.com` and `uploads.github.com`
/// by `bearer`, each in `Authorization`.
pub fn github_rules() -> Vec<GateRule> {
    [
        ("github.com", GateScheme::Basic),
        ("gist.github.com", GateScheme::Basic),
        ("api.github.com", GateScheme::Bearer),
        ("codeload.github.com", GateScheme::Bearer),
        ("uploads.github.com", GateScheme::Bearer),
    ]
    .into_iter()
    .map(|(host, scheme)| custom_rule(host, "Authorization", scheme))
    .collect()
}

/// The preset rule of `variable` ([`GATE_PRESETS`]), if it has one.
pub fn preset_rule(variable: &str) -> Option<GateRule> {
    GATE_PRESETS
        .iter()
        .find(|(v, ..)| *v == variable)
        .map(|(_, host, header, scheme)| custom_rule(host, header, *scheme))
}

/// A custom rule: one exact host, header and scheme, no username.
pub fn custom_rule(host: &str, header: &str, scheme: GateScheme) -> GateRule {
    GateRule {
        host: host.to_string(),
        header: header.to_string(),
        scheme,
        username: None,
    }
}

/// Protects `value`, then binds it under `gate_credential_name(variable)`
/// with `rule`. A variable with no gate credential name (one starting `_`,
/// or over 64 bytes) binds nothing: a `missing_input` problem saying so, and
/// the value stays protected (A2). With no `value` (no env file sets the
/// variable), a `missing_input` problem and nothing bound.
pub fn bind_env_value(variable: &str, value: Option<&str>, rule: GateRule, c: &mut Contribution) {
    if let Some(v) = value {
        c.protected.add(v);
    }
    let Some(name) = gate_credential_name(variable) else {
        c.problems.push(ProblemDraft::new(
            ProblemCode::MissingInput,
            format!("{variable} has no gate credential name: nothing is bound at the gate"),
        ));
        return;
    };
    match value {
        Some(v) => c.gate.push(GateCredential {
            name,
            value: v.to_string(),
            rules: vec![rule],
        }),
        None => c.problems.push(ProblemDraft::new(
            ProblemCode::MissingInput,
            format!(
                "api-keys.gate names {variable}, which no env file sets; nothing is bound at the gate for it"
            ),
        )),
    }
}
