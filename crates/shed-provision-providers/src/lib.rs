//! # shed-provision-providers
//!
//! The five delivery providers of plan 039 §3.8, and the `delivery.toml`
//! settings that choose them:
//!
//! | Provider | Reads | Items |
//! |---|---|---|
//! | [`ssh_key`] | `key_file` and its `.pub` | `.ssh/id_<type>` `0600`, `.ssh/id_<type>.pub` `0644`; with `sign_commits`, git config |
//! | [`github`] | `gh auth token`, `gh api user` | `.config/gh/hosts.yml` `0600`; git config making `gh` the credential helper |
//! | [`api_keys`] | `~/.craze/native/providers.toml`, `env_files` (`0600`) | `.craze/native/providers.toml` `0600`; one env item per variable |
//! | [`envsecrets`] | `~/.envsecrets/config.yaml`, `passphrase_file` or `passphrase_command` | `.envsecrets/config.yaml` `0600`; the passphrase as the env item `passphrase_env` names |
//! | [`files`] | `{from, to, base, mode, only}` entries | those files; `base = "project"` is stage 2 |
//!
//! A public key is `0644`; everything else is `0600` (or `0400`, a `files`
//! entry's choice). Providers read only through the
//! [`Reader`](shed_provision::Reader) they are given, run commands by argv
//! with no shell, and never put a value, a path from the disk or a
//! command's output in a problem message. The settings schema is in
//! [`settings`].
//!
//! Each provider is three things (plan 040 §3.4): its `Inputs` (what it
//! delivers from, ordered, each element that becomes an item carrying the
//! item's name, with a `Debug` that shows no value); `build(&Inputs,
//! &Context) -> Contribution`, which judges the inputs and makes the items
//! and does no I/O, so a host that holds the inputs itself (an account
//! service) runs the same code; and `gather(&settings, &Context, &dyn
//! Reader) -> Gathered`, the desktop's reading of `delivery.toml`'s
//! settings. The desktop's [`Provider`]s are gather then build. A host with
//! inputs hands `build`'s result to the builder as a
//! [`Prepared`](shed_provision::Prepared). [`describe`] says what each
//! provider is and which fields it has, for forms on both sides.
//!
//! Credential plugins (plan 042) are programs registered by hand under
//! `[plugins.<name>]`: [`plugin::PluginProvider`] runs one for a delivery
//! (after the five, in name order), and [`plugin::describe_plugin`] asks it
//! for its form. A host injects its log and limits through
//! [`PluginOpts`] ([`Settings::providers_with`], [`build_answer_with`]).
//!
//! Depends on `shed-provision` only (no other workspace crate), and has no
//! YAML parser.

mod common;
mod describe;

pub mod api_keys;
pub mod envsecrets;
pub mod files;
pub mod gate;
pub mod github;
pub mod plugin;
mod render;
pub mod settings;
pub mod ssh_key;

pub use describe::{describe, Descriptor, Field, FieldDefault, FieldKind, Place};
pub use plugin::{PluginOpts, PluginProvider, PluginSettings};
pub use render::{ProviderTable, SettingValue};
pub use settings::{settings_path, Settings, SettingsError, SETTINGS_FILE_NAME};

use std::time::Instant;

use shed_provision::{
    Built, FingerprintKey, Preview, ProblemDraft, Provider, Reader, Refusal, Request,
};

/// What a provider's `gather` read: its inputs, or none when it stopped at
/// a problem, and the problems it met (a provider that reads many things
/// keeps what it could read when one of them fails).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Gathered<I> {
    /// What it read.
    pub inputs: Option<I>,
    /// What it could not read, in order.
    pub problems: Vec<ProblemDraft>,
    /// Every value the settings mark for the gate that it read, whether or
    /// not it got as far as inputs (R0).
    pub protected: shed_provision::Protected,
}

impl Settings {
    /// The enabled providers, in the one order they are asked: `ssh-key`,
    /// `github`, `api-keys`, `envsecrets-login`, `files`, then the enabled
    /// plugins in name order, under default [`PluginOpts`] (no log, no
    /// shared limiter): see [`Settings::providers_with`].
    pub fn providers(&self) -> Vec<Box<dyn Provider + Send + Sync>> {
        self.providers_with(&PluginOpts::default())
    }

    /// [`Settings::providers`], the plugins run under `opts` (what the
    /// desktop injects: its log, its limiter, a Check's budget).
    pub fn providers_with(&self, opts: &PluginOpts) -> Vec<Box<dyn Provider + Send + Sync>> {
        let mut out: Vec<Box<dyn Provider + Send + Sync>> = Vec::new();
        if let Some(s) = self.ssh_key.as_ref().filter(|s| s.enabled) {
            out.push(Box::new(ssh_key::SshKey::new(s.clone())));
        }
        if let Some(s) = self.github.as_ref().filter(|s| s.enabled) {
            let mut s = s.clone();
            // Every `files` entry copying a file named `hosts.yml`, enabled
            // or not, whatever its scope: github protects its tokens.
            s.hosts_copies = self
                .files
                .iter()
                .flat_map(|f| &f.files)
                .filter(|e| {
                    std::path::Path::new(&e.from).file_name()
                        == Some(std::ffi::OsStr::new("hosts.yml"))
                })
                .map(|e| e.from.clone())
                .collect();
            out.push(Box::new(github::Github::new(s)));
        }
        if let Some(s) = self.api_keys.as_ref().filter(|s| s.enabled) {
            out.push(Box::new(api_keys::ApiKeys::new(s.clone())));
        }
        if let Some(s) = self.envsecrets_login.as_ref().filter(|s| s.enabled) {
            out.push(Box::new(envsecrets::EnvsecretsLogin::new(s.clone())));
        }
        if let Some(s) = self.files.as_ref().filter(|s| s.enabled) {
            out.push(Box::new(files::Files::new(s.clone())));
        }
        for (name, s) in self.plugins.iter().filter(|(_, s)| s.enabled) {
            out.push(Box::new(PluginProvider::new(
                name.clone(),
                s.clone(),
                opts.clone(),
            )));
        }
        out
    }
}

fn as_dyn(list: &[Box<dyn Provider + Send + Sync>]) -> Vec<&dyn Provider> {
    list.iter().map(|p| p.as_ref() as &dyn Provider).collect()
}

/// The answer to `request` from the server named `server`, built from
/// `settings`' enabled providers at `now` (Unix seconds), within `budget`:
/// see [`shed_provision::build_answer`].
pub fn build_answer(
    settings: &Settings,
    request: &Request,
    server: &str,
    now: i64,
    budget: Option<Instant>,
    reader: &dyn Reader,
    key: &FingerprintKey,
) -> Result<Built, Refusal> {
    build_answer_with(
        settings,
        &PluginOpts::default(),
        request,
        server,
        now,
        budget,
        reader,
        key,
    )
}

/// [`build_answer`], the plugins run under `opts`.
#[allow(clippy::too_many_arguments)]
pub fn build_answer_with(
    settings: &Settings,
    opts: &PluginOpts,
    request: &Request,
    server: &str,
    now: i64,
    budget: Option<Instant>,
    reader: &dyn Reader,
    key: &FingerprintKey,
) -> Result<Built, Refusal> {
    build_answer_noted(
        settings,
        opts,
        request,
        server,
        now,
        budget,
        reader,
        key,
        Vec::new(),
    )
}

/// [`build_answer_with`], with `notes` said first: see
/// [`shed_provision::build_answer_noted`].
#[allow(clippy::too_many_arguments)]
pub fn build_answer_noted(
    settings: &Settings,
    opts: &PluginOpts,
    request: &Request,
    server: &str,
    now: i64,
    budget: Option<Instant>,
    reader: &dyn Reader,
    key: &FingerprintKey,
    notes: Vec<shed_provision::Problem>,
) -> Result<Built, Refusal> {
    let list = settings.providers_with(opts);
    shed_provision::build_answer_noted(
        request,
        server,
        now,
        budget,
        &as_dyn(&list),
        reader,
        key,
        notes,
    )
}

/// What `settings` would deliver, redacted, with no request, at `now`: see
/// [`shed_provision::preview`]. A plugin runs only for a request, so each
/// enabled one is reported here as not run.
pub fn preview(
    settings: &Settings,
    now: i64,
    reader: &dyn Reader,
    key: &FingerprintKey,
) -> Preview {
    let list = settings.providers();
    let mut p = shed_provision::preview(now, &as_dyn(&list), reader, key);
    for r in &mut p.providers {
        if settings.plugins.contains_key(&r.provider) {
            r.ran = false;
        }
    }
    p
}

#[cfg(test)]
mod tests;
