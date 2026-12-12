//! The shared gate binding functions (plan 048 §3.3, D2; A2), each on its own.

use shed_provision::{
    Contribution, GateRule, GateScheme, NoReader, Prepared, ProblemCode, Provider,
};

use super::{key, v3, widgets, NOW};
use crate::common::env_draft;
use crate::gate::{bind_env_value, bind_github_token, custom_rule, github_rules, preset_rule};
use crate::settings::GATE_PRESETS;

const VALUE: &str = "sk-SENTINELbound-0006";

fn rule(host: &str, header: &str, scheme: GateScheme) -> GateRule {
    GateRule {
        host: host.to_string(),
        header: header.to_string(),
        scheme,
        username: None,
    }
}

/// The token is protected either way; it is bound only when an item
/// (`hosts.yml`) delivered it.
#[test]
fn bind_github_token_binds_only_what_an_item_delivered() {
    let mut c = Contribution::default();
    bind_github_token("gho_SENTINELa", &mut c);
    assert_eq!(c.protected.values(), ["gho_SENTINELa"]);
    assert!(c.gate.is_empty());
    assert!(c.problems.is_empty());

    let mut c = Contribution {
        items: vec![env_draft("github", "EXAMPLE", "x")],
        ..Contribution::default()
    };
    bind_github_token("gho_SENTINELb", &mut c);
    assert_eq!(c.protected.values(), ["gho_SENTINELb"]);
    assert_eq!(c.gate.len(), 1);
    assert_eq!(c.gate[0].name, crate::github::GATE_NAME);
    assert_eq!(c.gate[0].value, "gho_SENTINELb");
    assert_eq!(c.gate[0].rules, github_rules());
}

/// What `github::gate_rules` gave before the move (it re-exports this now).
#[test]
fn github_rules_are_the_ones_github_gave() {
    use GateScheme::{Basic, Bearer};
    assert_eq!(
        github_rules(),
        vec![
            rule("github.com", "Authorization", Basic),
            rule("gist.github.com", "Authorization", Basic),
            rule("api.github.com", "Authorization", Bearer),
            rule("codeload.github.com", "Authorization", Bearer),
            rule("uploads.github.com", "Authorization", Bearer),
        ]
    );
    assert_eq!(crate::github::gate_rules(), github_rules());
}

#[test]
fn preset_rule_of_each_preset_and_of_none() {
    for (variable, host, header, scheme) in GATE_PRESETS {
        assert_eq!(
            preset_rule(variable),
            Some(rule(host, header, scheme)),
            "{variable}"
        );
    }
    assert_eq!(
        preset_rule("ANTHROPIC_API_KEY"),
        Some(rule("api.anthropic.com", "x-api-key", GateScheme::Raw))
    );
    for other in ["EXAMPLE_API_KEY", "anthropic_api_key", ""] {
        assert_eq!(preset_rule(other), None, "{other:?}");
    }
}

#[test]
fn custom_rule_is_one_exact_host_header_and_scheme() {
    assert_eq!(
        custom_rule("api.example.test", "x-key", GateScheme::Basic),
        GateRule {
            host: "api.example.test".to_string(),
            header: "x-key".to_string(),
            scheme: GateScheme::Basic,
            username: None,
        }
    );
}

#[test]
fn bind_env_value_binds_a_value_under_its_name() {
    let r = rule("api.example.test", "Authorization", GateScheme::Bearer);
    let mut c = Contribution::default();
    bind_env_value("EXAMPLE_API_KEY", Some(VALUE), r.clone(), &mut c);
    assert_eq!(c.protected.values(), [VALUE]);
    assert!(c.problems.is_empty());
    assert_eq!(c.gate.len(), 1);
    assert_eq!(c.gate[0].name, "example-api-key");
    assert_eq!(c.gate[0].value, VALUE);
    assert_eq!(c.gate[0].rules, vec![r]);
}

#[test]
fn bind_env_value_with_no_value_is_todays_missing_input() {
    let r = rule("api.example.test", "Authorization", GateScheme::Bearer);
    let mut c = Contribution::default();
    bind_env_value("MISSING_KEY", None, r, &mut c);
    assert!(c.protected.is_empty());
    assert!(c.gate.is_empty());
    assert_eq!(c.problems.len(), 1);
    assert_eq!(c.problems[0].code, ProblemCode::MissingInput);
    assert_eq!(
        c.problems[0].message,
        "api-keys.gate names MISSING_KEY, which no env file sets; nothing is bound at the gate for it"
    );
}

/// A2: a variable with no gate credential name binds nothing; its value is
/// protected and is a problem, so the builder sends it in no item.
#[test]
fn bind_env_value_with_no_name_protects_and_binds_nothing() {
    let long = "A".repeat(65);
    for variable in ["_X", long.as_str()] {
        let r = rule("api.example.test", "Authorization", GateScheme::Bearer);
        let mut c = Contribution::default();
        bind_env_value(variable, Some(VALUE), r.clone(), &mut c);
        assert_eq!(c.protected.values(), [VALUE], "{variable}");
        assert!(c.gate.is_empty(), "{variable}");
        assert_eq!(c.problems.len(), 1, "{variable}");
        assert_eq!(c.problems[0].code, ProblemCode::MissingInput);
        assert_eq!(
            c.problems[0].message,
            format!("{variable} has no gate credential name: nothing is bound at the gate")
        );
        assert!(!c.problems[0].message.contains(VALUE));

        // Through the builder, beside an item holding the value: the item is
        // left out and no byte of the answer holds the value.
        let mut c = Contribution {
            items: vec![
                env_draft("hosted.example", "EXAMPLE", VALUE),
                env_draft("hosted.plain", "PLAIN", "nothing-secret"),
            ],
            ..Contribution::default()
        };
        bind_env_value(variable, Some(VALUE), r, &mut c);
        let p = Prepared {
            name: "hosted".into(),
            only: None,
            contribution: c,
        };
        let dyns: Vec<&dyn Provider> = vec![&p];
        let req = v3(widgets());
        let b = shed_provision::build_answer(&req, "work", NOW, None, &dyns, &NoReader, &key())
            .unwrap();
        let names: Vec<&str> = b.answer.items.iter().map(|i| i.name.as_str()).collect();
        assert_eq!(names, vec!["hosted.plain"], "{variable}");
        assert!(b.answer.gate.is_empty(), "{variable}");
        assert!(
            !shed_provision::gate::source_holds(&b.answer.to_json(), VALUE.as_bytes()),
            "{variable}"
        );
        assert!(
            b.answer
                .problems
                .iter()
                .any(|p| p.message.contains("has no gate credential name")),
            "{variable}"
        );
    }
}
