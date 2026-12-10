//! # shed-provision
//!
//! The source side of the provision contract (`tests/provision-contract/v2/`,
//! and `v3/`: v2 with gate credentials, negotiated per stream):
//! when a shed is created or provisioned, shed-server asks the person's
//! source for the files and environment variables the shed should hold, and
//! the source answers with items.
//!
//! - The contract's documents and every rule that judges them, matching the
//!   server's Go implementation rule for rule and in the same order:
//!   [`parse_request`], [`parse_answer`] (and [`Answer::to_json`],
//!   [`Answer::validate`]), [`parse_record`], with the rule names in
//!   [`Rule`]. The reader of `tests/provision-contract/v2/` runs in this
//!   crate's tests.
//! - The stream's framing: [`stream::EventReader`] and [`stream::read_event`].
//! - Building an answer: the [`Provider`] and [`Reader`] traits, the
//!   [`Only`] rules, and [`build_answer`], which merges the git config
//!   fragments, settles conflicting and nested targets, keeps the limits,
//!   fingerprints each item ([`FingerprintKey`]) and returns a redacted
//!   [`Preview`] beside the answer. [`preview`] shows the same without a
//!   request.
//!
//! - Credential plugins' protocol (version 1): [`plugin`], the documents a
//!   plugin's program is given and answers, read strictly, and an answer
//!   made into a [`Contribution`]. Running one is a [`Reader`]'s
//!   ([`Reader::run_checked`]: [`Reader::check_program`] then
//!   [`Reader::run_captured`] under one deadline).
//!
//! It depends on no workspace crate and has no file or process access of
//! its own: providers read through a [`Reader`] the caller gives them. The
//! five providers, the plugin provider and the `delivery.toml` settings are
//! in `shed-provision-providers`.

mod answer;
mod bundle;
mod fingerprint;
pub mod gate;
mod json;
pub mod limits;
mod only;
pub mod plugin;
mod printable_table;
mod provider;
mod reader;
mod record;
mod request;
mod rules;
pub mod stream;
mod substitute;
pub mod testing;
mod text;

#[cfg(test)]
mod answer_v3_tests;
#[cfg(test)]
mod contract_tests;

pub use answer::{
    env_file_size, judge_answer, landing, parse_answer, valid_message, Answer, Base, EnvItem,
    FileItem, Item, ItemBody, ItemKind, Mode, Problem, ProblemCode, Stage,
};
pub use bundle::{
    build_answer, build_answer_noted, check_draft, preview, render_git_config, Built, Preview,
    PreviewGate, PreviewGateRule, PreviewItem, ProviderReport, GIT_CONFIG_NAME, GIT_CONFIG_PATH,
    MAX_NOTES, UNREAD_PROBLEM,
};
pub use fingerprint::{fingerprint, fingerprint_body, FingerprintKey};
pub use gate::{GateCredential, GateRule, GateScheme, Protected};
pub use only::{repo_pattern_matches, valid_repo_pattern, Only};
pub use provider::{Context, Contribution, Draft, GitSection, Prepared, ProblemDraft, Provider};
pub use reader::{
    Captured, Command, CommandOutput, FileData, Hold, NoReader, ReadError, Reader, RunError,
};
pub use record::{
    derive_state, parse_record, Failure, ItemResult, Last, Outcome, Record, RecordItem,
    SourceMachine, State, Step, StepReason, StepState, Steps, STEP_NAMES,
};
pub use request::{parse_request, Backend, Reason, Request, RequestRepo, RequestShed};
pub use rules::{answer_rules, Refusal, Rule, ANSWER_RULES, ANSWER_RULES_V2, RECORD_RULES};
pub use text::{
    check_path, check_value, check_variable, format_time, has_control, parse_time, printable,
    printable_char, refused_home_target, refused_variable, unicode_version, valid_fingerprint,
    valid_id, valid_name, valid_time, valid_variable, REFUSED_HOME_FILES, REFUSED_HOME_TREE,
    REFUSED_VARIABLES, REFUSED_VARIABLE_PREFIXES,
};
