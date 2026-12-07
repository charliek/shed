//! `delivery.toml`: which providers deliver, where, and from what.
//!
//! The file lives beside `extensions.yaml`, at `~/.config/shed/delivery.toml`
//! ([`settings_path`]). Every table is optional, and a provider whose table
//! is absent does not deliver. Unknown keys are refused, so a misspelt key
//! fails loudly rather than switching something off.
//!
//! ```toml
//! [ssh-key]
//! enabled = true
//! key_file = "~/.ssh/id_ed25519"      # its public half is key_file + ".pub"
//! sign_commits = true                 # git signs commits with this key
//!
//! [github]
//! enabled = true
//! gh = "/opt/homebrew/bin/gh"         # optional; default "gh" on the PATH
//! at_gate = true                      # optional; default false: the token stays at the
//!                                     # shed's gate (a v3 server); the shed holds a placeholder
//!
//! [api-keys]
//! enabled = true
//! craze_providers = true              # optional; default true: ~/.craze/native/providers.toml
//! env_files = ["~/.config/shed/keys.env"]   # KEY=VALUE lines, each file mode 0600
//! [[api-keys.gate]]                   # a variable of the env files kept at the shed's gate
//! variable = "ANTHROPIC_API_KEY"      # a preset: api.anthropic.com, x-api-key, raw
//! [[api-keys.gate]]
//! variable = "EXAMPLE_API_KEY"        # any other names all three:
//! host = "api.example.test"           # the one exact host it may go to
//! header = "Authorization"            # the header it goes in
//! scheme = "bearer"                   # "bearer", "basic" or "raw"
//!
//! [envsecrets-login]
//! enabled = true
//! passphrase_file = "~/.config/envsecrets/passphrase"
//! # or: passphrase_command = ["security", "find-generic-password", "-s", "envsecrets", "-w"]
//!
//! [files]
//! enabled = true
//! [[files.file]]
//! from = "~/.npmrc"
//! to = ".npmrc"
//! [[files.file]]
//! from = "~/work/widgets.env"
//! to = ".env"
//! base = "project"                    # "home" (default) or "project": stage 2
//! mode = "0400"                       # "0600" (default) or "0400"
//! only = { repos = ["example/widgets"] }
//!
//! # Any provider (and any files entry) may say where it delivers. Every list
//! # given must match; an absent list does not restrict; a list is never empty.
//! [github.only]
//! servers = ["work"]                  # the server's name in ~/.shed/config.yaml
//! backends = ["remote"]               # "firecracker", "vz", "remote"
//! repos = ["example/*"]               # owner/name, `*` within a part
//!
//! # A credential plugin: a program registered by hand (plan 042).
//! [plugins.vault]
//! enabled = true
//! command = ["~/bin/shed-plugin-vault"]   # argv; the program is absolute or starts ~/
//! timeout_seconds = 60                     # optional; 1 to 120, default 15
//! only = { servers = ["work"] }            # optional; the same rules as any provider
//!
//! [plugins.vault.env]                      # optional; added to the app's environment
//! VAULT_TOKEN_FILE = "/home/me/.config/vault/token"
//!
//! [plugins.vault.config]                   # the form's values; written by the app
//! vault = "Dev"
//! per_repo = true
//! ```
//!
//! A setting that names a file takes an absolute path or one starting `~/`.
//!
//! A plugin's table name is its name and its items' provider:
//! `[a-z0-9][a-z0-9_-]{0,30}`, none of the built-in providers' names nor
//! `git-config`, `delivery` or `plugins`; at most 16. `command` is 1 to 16
//! strings; `env` at most 32 variables (`[A-Z_][A-Z0-9_]{0,127}`, values up
//! to 8,192 bytes); `config` at most 32 keys (`[a-z][a-z0-9_]{0,31}`), each a
//! string of up to 1,024 bytes with no control character, or a boolean.

use std::collections::BTreeMap;
use std::fmt;
use std::ops::Range;
use std::path::{Path, PathBuf};

use shed_provision::gate::{refused_header, valid_gate_host, valid_header_name};
use shed_provision::plugin::{valid_config_text, valid_field_key, valid_plugin_name, ConfigValue};
use shed_provision::{
    check_path, valid_repo_pattern, valid_variable, Backend, Base, GateRule, GateScheme, Only,
};

use crate::describe::{describe, Descriptor};
use crate::plugin::{
    PluginSettings, MAX_COMMAND, MAX_CONFIG, MAX_ENV, MAX_ENV_VALUE_BYTES, MAX_PLUGINS,
    MAX_TIMEOUT_SECONDS,
};
use toml::de::{DeTable, DeValue};
use toml::Spanned;

/// The settings file's name, in the app's config directory.
pub const SETTINGS_FILE_NAME: &str = "delivery.toml";

/// Where the settings file is: `<home>/.config/shed/delivery.toml`.
pub fn settings_path(home: &Path) -> PathBuf {
    home.join(".config").join("shed").join(SETTINGS_FILE_NAME)
}

/// The whole settings file.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Settings {
    /// `[ssh-key]`
    pub ssh_key: Option<SshKeySettings>,
    /// `[github]`
    pub github: Option<GithubSettings>,
    /// `[api-keys]`
    pub api_keys: Option<ApiKeysSettings>,
    /// `[envsecrets-login]`
    pub envsecrets_login: Option<EnvsecretsLoginSettings>,
    /// `[files]`
    pub files: Option<FilesSettings>,
    /// `[plugins.<name>]`, by name.
    pub plugins: BTreeMap<String, PluginSettings>,
}

/// `[ssh-key]`: one SSH key pair.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SshKeySettings {
    /// Whether it delivers.
    pub enabled: bool,
    /// Where it delivers.
    pub only: Option<Only>,
    /// The private key; its public half is beside it, with `.pub`.
    pub key_file: Option<String>,
    /// Whether git in the shed signs commits with it (default false).
    pub sign_commits: bool,
}

/// `[github]`: the `gh` sign-in.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct GithubSettings {
    /// Whether it delivers.
    pub enabled: bool,
    /// Where it delivers.
    pub only: Option<Only>,
    /// The `gh` program: a name on the PATH, or an absolute path.
    pub gh: Option<String>,
    /// Whether the token is bound at the shed's gate (gate credential
    /// `github`) rather than written into the shed (default false).
    pub at_gate: bool,
    /// Not read from the file: the `from` of each `files` entry whose file
    /// name is `hosts.yml`, which [`Settings::providers`] fills in so that,
    /// with `at_gate`, the tokens such a copy holds are protected too
    /// (`github`'s `protect_hosts`). Empty as parsed.
    pub(crate) hosts_copies: Vec<String>,
}

/// `[api-keys]`: craze's API keys and env files.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ApiKeysSettings {
    /// Whether it delivers.
    pub enabled: bool,
    /// Where it delivers.
    pub only: Option<Only>,
    /// Whether to deliver `~/.craze/native/providers.toml` (default true).
    /// No other file of craze's is ever read.
    pub craze_providers: bool,
    /// Files of `KEY=VALUE` lines, each readable by its owner only.
    pub env_files: Vec<String>,
    /// `[[api-keys.gate]]`: variables of the env files bound at the shed's
    /// gate rather than written into the shed.
    pub gate: Vec<GateEntry>,
}

/// One `[[api-keys.gate]]` entry: a variable, and where the gate may send
/// its value. With `variable` alone a preset says where ([`GATE_PRESETS`]);
/// otherwise `host`, `header` and `scheme` are all given.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct GateEntry {
    /// The variable, as the env files name it.
    pub variable: String,
    /// The one exact host its value may go to.
    pub host: Option<String>,
    /// The header it goes in.
    pub header: Option<String>,
    /// How it is written there.
    pub scheme: Option<GateScheme>,
}

/// The variables a `[[api-keys.gate]]` entry may name alone: each with its
/// host, header and scheme.
pub const GATE_PRESETS: [(&str, &str, &str, GateScheme); 3] = [
    (
        "ANTHROPIC_API_KEY",
        "api.anthropic.com",
        "x-api-key",
        GateScheme::Raw,
    ),
    (
        "OPENAI_API_KEY",
        "api.openai.com",
        "Authorization",
        GateScheme::Bearer,
    ),
    (
        "CODEX_API_KEY",
        "api.openai.com",
        "Authorization",
        GateScheme::Bearer,
    ),
];

impl GateEntry {
    /// The gate rule the entry names: its own, or its variable's preset.
    pub fn rule(&self) -> Option<GateRule> {
        match (&self.host, &self.header, self.scheme) {
            (Some(host), Some(header), Some(scheme)) => Some(GateRule {
                host: host.clone(),
                header: header.clone(),
                scheme,
                username: None,
            }),
            (None, None, None) => GATE_PRESETS.iter().find(|(v, ..)| *v == self.variable).map(
                |(_, host, header, scheme)| GateRule {
                    host: (*host).to_string(),
                    header: (*header).to_string(),
                    scheme: *scheme,
                    username: None,
                },
            ),
            _ => None,
        }
    }
}

/// The gate credential name of `variable`: lower-cased, `_` made `-`
/// (`ANTHROPIC_API_KEY` is `anthropic-api-key`); `None` when that is not a
/// name the contract allows (a variable starting `_`, or over 64 bytes).
pub fn gate_credential_name(variable: &str) -> Option<String> {
    let name = variable.to_ascii_lowercase().replace('_', "-");
    shed_provision::valid_name(&name).then_some(name)
}

/// `[envsecrets-login]`: the envsecrets config and its passphrase.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct EnvsecretsLoginSettings {
    /// Whether it delivers.
    pub enabled: bool,
    /// Where it delivers.
    pub only: Option<Only>,
    /// A file holding the passphrase (one trailing line end is not part of
    /// it).
    pub passphrase_file: Option<String>,
    /// A command printing the passphrase: an argv, run with no shell.
    pub passphrase_command: Option<Vec<String>>,
}

/// `[files]`: files copied as they are.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FilesSettings {
    /// Whether it delivers.
    pub enabled: bool,
    /// Where it delivers.
    pub only: Option<Only>,
    /// `[[files.file]]` entries.
    pub files: Vec<FileEntry>,
}

/// One `[[files.file]]` entry.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FileEntry {
    /// The file on this machine.
    pub from: String,
    /// Where it goes, relative to `base`, by the contract's path rules.
    pub to: String,
    /// `home` (default, stage 1) or `project` (stage 2, after the clone).
    pub base: Base,
    /// `0600` (default) or `0400`.
    pub mode: Option<String>,
    /// Where this entry delivers, beside the provider's own rules.
    pub only: Option<Only>,
}

/// What is wrong with the settings file: a fixed description, never the
/// file's text.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SettingsProblem {
    /// The file is not TOML.
    NotToml,
    /// A key the schema does not have. Its name is the person's text, so it
    /// is not repeated: only where it is.
    UnknownKey,
    /// A key the schema requires is absent.
    MissingKey,
    /// A value of the wrong type (a number for a string, say).
    WrongType,
    /// A value of the right type that the schema does not allow.
    InvalidValue,
    /// A list that must not be empty is.
    EmptyList,
    /// `envsecrets-login` sets both `passphrase_file` and
    /// `passphrase_command`.
    BothPassphraseSources,
}

impl SettingsProblem {
    /// The problem, for people.
    pub fn as_str(self) -> &'static str {
        match self {
            SettingsProblem::NotToml => "not valid TOML",
            SettingsProblem::UnknownKey => "unknown key",
            SettingsProblem::MissingKey => "missing key",
            SettingsProblem::WrongType => "wrong type",
            SettingsProblem::InvalidValue => "invalid value",
            SettingsProblem::EmptyList => "empty list",
            SettingsProblem::BothPassphraseSources => {
                "both passphrase_file and passphrase_command; set one"
            }
        }
    }
}

/// The settings file could not be used. Every part of it is fixed text or
/// comes from the schema (`key` is a path of the schema's own names and
/// list indexes, `expected` a fixed description): it never holds the
/// file's text, a value or a key name the person typed.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SettingsError {
    /// The 1-based line.
    pub line: usize,
    /// The 1-based column, in characters.
    pub column: usize,
    /// The schema path of the key (`github.only.backends[0]`), when the
    /// problem is at a key the schema names.
    pub key: Option<String>,
    /// What is wrong.
    pub problem: SettingsProblem,
    /// What the schema allows there, when that helps.
    pub expected: Option<&'static str>,
}

impl fmt::Display for SettingsError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            f,
            "{SETTINGS_FILE_NAME} line {}, column {}: ",
            self.line, self.column
        )?;
        if let Some(k) = &self.key {
            write!(f, "{k}: ")?;
        }
        f.write_str(self.problem.as_str())?;
        if let Some(e) = self.expected {
            write!(f, " (expected {e})")?;
        }
        Ok(())
    }
}

impl std::error::Error for SettingsError {}

// The keys the walk allows come from the providers' descriptors: a table's
// are its provider's machine fields beside `enabled` and `only`, and a
// `[[files.file]]` entry's are that list's machine fields and its `only`.
// `describe`'s tests hold each one to a key the walk reads.

/// `provider`'s descriptor.
fn descriptor(provider: &str) -> Descriptor {
    describe()
        .into_iter()
        .find(|d| d.name == provider)
        .expect("a provider of the schema")
}

/// The keys of `provider`'s table beside `enabled` and `only`.
fn own(provider: &str) -> Vec<&'static str> {
    descriptor(provider)
        .machine_fields()
        .map(|f| f.key)
        .collect()
}

/// The keys of one `[[files.file]]` entry.
fn file_entry_keys() -> Vec<&'static str> {
    entry_keys("files", "file")
}

/// The keys of one `[[<provider>.<list>]]` entry: the list's machine fields,
/// and `only` when its entries are scoped.
fn entry_keys(provider: &str, list: &str) -> Vec<&'static str> {
    let d = descriptor(provider);
    let list = d
        .fields
        .iter()
        .find(|f| f.key == list)
        .expect("a list of entries");
    let mut keys: Vec<&str> = list
        .entry
        .iter()
        .filter(|f| f.place.on_machine())
        .map(|f| f.key)
        .collect();
    if list.scoped {
        keys.push("only");
    }
    keys
}

const EXPECT_PATH: &str = "an absolute path or one starting with ~/";
const EXPECT_BACKEND: &str = "\"firecracker\", \"vz\" or \"remote\"";

type Value<'i> = Spanned<DeValue<'i>>;

/// Strings of a list, each with where it is.
type Located = Vec<(String, Range<usize>)>;

/// Reads the document against the schema, with each error located.
struct Walk<'t> {
    text: &'t str,
}

impl Walk<'_> {
    fn err(
        &self,
        span: Range<usize>,
        key: Option<&str>,
        problem: SettingsProblem,
        expected: Option<&'static str>,
    ) -> SettingsError {
        let start = span.start.min(self.text.len());
        let before = &self.text[..start];
        let line = before.matches('\n').count() + 1;
        let column = before.rsplit('\n').next().map_or(0, |l| l.chars().count()) + 1;
        SettingsError {
            line,
            column,
            key: key.map(str::to_string),
            problem,
            expected,
        }
    }

    /// No key of `t` outside `allowed`.
    fn keys(&self, t: &DeTable<'_>, allowed: &[&str]) -> Result<(), SettingsError> {
        for (k, _) in t.iter() {
            if !allowed.contains(&k.get_ref().as_ref()) {
                return Err(self.err(k.span(), None, SettingsProblem::UnknownKey, None));
            }
        }
        Ok(())
    }

    fn table<'a, 'i>(&self, v: &'a Value<'i>, key: &str) -> Result<&'a DeTable<'i>, SettingsError> {
        match v.get_ref() {
            DeValue::Table(t) => Ok(t),
            _ => Err(self.err(
                v.span(),
                Some(key),
                SettingsProblem::WrongType,
                Some("a table"),
            )),
        }
    }

    fn boolean(&self, v: &Value<'_>, key: &str) -> Result<bool, SettingsError> {
        match v.get_ref() {
            DeValue::Boolean(b) => Ok(*b),
            _ => Err(self.err(
                v.span(),
                Some(key),
                SettingsProblem::WrongType,
                Some("true or false"),
            )),
        }
    }

    fn string(&self, v: &Value<'_>, key: &str) -> Result<String, SettingsError> {
        match v.get_ref() {
            DeValue::String(s) if s.contains('\0') => Err(self.err(
                v.span(),
                Some(key),
                SettingsProblem::InvalidValue,
                Some("text with no NUL"),
            )),
            DeValue::String(s) => Ok(s.to_string()),
            _ => Err(self.err(
                v.span(),
                Some(key),
                SettingsProblem::WrongType,
                Some("a string"),
            )),
        }
    }

    /// A list of strings, each with its span.
    fn strings(
        &self,
        v: &Value<'_>,
        key: &str,
    ) -> Result<Vec<(String, Range<usize>)>, SettingsError> {
        let DeValue::Array(a) = v.get_ref() else {
            return Err(self.err(
                v.span(),
                Some(key),
                SettingsProblem::WrongType,
                Some("a list of strings"),
            ));
        };
        a.iter()
            .enumerate()
            .map(|(i, e)| Ok((self.string(e, &format!("{key}[{i}]"))?, e.span())))
            .collect()
    }

    fn path(&self, v: &Value<'_>, key: &str) -> Result<String, SettingsError> {
        let s = self.string(v, key)?;
        if !(s.starts_with('/') || s.starts_with("~/")) {
            return Err(self.err(
                v.span(),
                Some(key),
                SettingsProblem::InvalidValue,
                Some(EXPECT_PATH),
            ));
        }
        Ok(s)
    }

    /// The common part of a provider table: its keys, `enabled` and `only`.
    fn provider(
        &self,
        v: &Value<'_>,
        name: &str,
        own: &[&str],
    ) -> Result<(bool, Option<Only>), SettingsError> {
        let t = self.table(v, name)?;
        let mut allowed = vec!["enabled", "only"];
        allowed.extend_from_slice(own);
        self.keys(t, &allowed)?;
        let enabled = match find(t, "enabled") {
            Some(e) => self.boolean(e, &format!("{name}.enabled"))?,
            None => {
                return Err(self.err(
                    v.span(),
                    Some(&format!("{name}.enabled")),
                    SettingsProblem::MissingKey,
                    Some("true or false"),
                ))
            }
        };
        let only = find(t, "only")
            .map(|o| self.only(o, &format!("{name}.only")))
            .transpose()?;
        Ok((enabled, only))
    }

    fn only(&self, v: &Value<'_>, key: &str) -> Result<Only, SettingsError> {
        let t = self.table(v, key)?;
        self.keys(t, &["servers", "backends", "repos"])?;
        let list = |name: &str| -> Result<Option<Located>, SettingsError> {
            let Some(l) = find(t, name) else {
                return Ok(None);
            };
            let k = format!("{key}.{name}");
            let items = self.strings(l, &k)?;
            if items.is_empty() {
                return Err(self.err(l.span(), Some(&k), SettingsProblem::EmptyList, None));
            }
            // A blank entry matches nothing; read loosely it would be
            // dropped, and the list could end up restricting nothing.
            if let Some(i) = items.iter().position(|(s, _)| s.is_empty()) {
                return Err(self.err(
                    items[i].1.clone(),
                    Some(&format!("{k}[{i}]")),
                    SettingsProblem::InvalidValue,
                    None,
                ));
            }
            Ok(Some(items))
        };
        let servers = list("servers")?.map(|l| l.into_iter().map(|(s, _)| s).collect());
        let backends = match list("backends")? {
            None => None,
            Some(l) => Some(
                l.into_iter()
                    .enumerate()
                    .map(|(i, (s, sp))| {
                        Backend::from_name(&s).ok_or_else(|| {
                            self.err(
                                sp,
                                Some(&format!("{key}.backends[{i}]")),
                                SettingsProblem::InvalidValue,
                                Some(EXPECT_BACKEND),
                            )
                        })
                    })
                    .collect::<Result<Vec<_>, _>>()?,
            ),
        };
        let repos = match list("repos")? {
            None => None,
            Some(l) => {
                for (i, (s, sp)) in l.iter().enumerate() {
                    if !valid_repo_pattern(s) {
                        return Err(self.err(
                            sp.clone(),
                            Some(&format!("{key}.repos[{i}]")),
                            SettingsProblem::InvalidValue,
                            Some("an owner/name pattern"),
                        ));
                    }
                }
                Some(l.into_iter().map(|(s, _)| s).collect())
            }
        };
        Ok(Only {
            servers,
            backends,
            repos,
        })
    }

    fn ssh_key(&self, v: &Value<'_>) -> Result<SshKeySettings, SettingsError> {
        let (enabled, only) = self.provider(v, "ssh-key", &own("ssh-key"))?;
        let t = self.table(v, "ssh-key")?;
        Ok(SshKeySettings {
            enabled,
            only,
            key_file: find(t, "key_file")
                .map(|k| self.path(k, "ssh-key.key_file"))
                .transpose()?,
            sign_commits: find(t, "sign_commits")
                .map(|b| self.boolean(b, "ssh-key.sign_commits"))
                .transpose()?
                .unwrap_or(false),
        })
    }

    fn github(&self, v: &Value<'_>) -> Result<GithubSettings, SettingsError> {
        let (enabled, only) = self.provider(v, "github", &own("github"))?;
        let t = self.table(v, "github")?;
        let gh = match find(t, "gh") {
            None => None,
            Some(g) => {
                let s = self.string(g, "github.gh")?;
                if s.is_empty() {
                    return Err(self.err(
                        g.span(),
                        Some("github.gh"),
                        SettingsProblem::InvalidValue,
                        Some("a program name or path"),
                    ));
                }
                Some(s)
            }
        };
        let at_gate = find(t, "at_gate")
            .map(|b| self.boolean(b, "github.at_gate"))
            .transpose()?
            .unwrap_or(false);
        Ok(GithubSettings {
            enabled,
            only,
            gh,
            at_gate,
            hosts_copies: Vec::new(),
        })
    }

    fn api_keys(&self, v: &Value<'_>) -> Result<ApiKeysSettings, SettingsError> {
        let (enabled, only) = self.provider(v, "api-keys", &own("api-keys"))?;
        let t = self.table(v, "api-keys")?;
        let mut env_files = Vec::new();
        if let Some(l) = find(t, "env_files") {
            let DeValue::Array(a) = l.get_ref() else {
                return Err(self.err(
                    l.span(),
                    Some("api-keys.env_files"),
                    SettingsProblem::WrongType,
                    Some("a list of paths"),
                ));
            };
            for (i, e) in a.iter().enumerate() {
                env_files.push(self.path(e, &format!("api-keys.env_files[{i}]"))?);
            }
        }
        let mut gate: Vec<GateEntry> = Vec::new();
        if let Some(l) = find(t, "gate") {
            let DeValue::Array(a) = l.get_ref() else {
                return Err(self.err(
                    l.span(),
                    Some("api-keys.gate"),
                    SettingsProblem::WrongType,
                    Some("a list of tables"),
                ));
            };
            if a.len() > shed_provision::limits::MAX_GATE_CREDENTIALS {
                return Err(self.err(
                    l.span(),
                    Some("api-keys.gate"),
                    SettingsProblem::InvalidValue,
                    Some("at most 64 entries"),
                ));
            }
            for (i, e) in a.iter().enumerate() {
                let at = format!("api-keys.gate[{i}]");
                let entry = self.gate_entry(e, &at)?;
                if gate.iter().any(|g| g.variable == entry.variable) {
                    return Err(self.err(
                        e.span(),
                        Some(&format!("{at}.variable")),
                        SettingsProblem::InvalidValue,
                        Some("each variable in one entry only"),
                    ));
                }
                gate.push(entry);
            }
        }
        Ok(ApiKeysSettings {
            enabled,
            only,
            craze_providers: find(t, "craze_providers")
                .map(|b| self.boolean(b, "api-keys.craze_providers"))
                .transpose()?
                .unwrap_or(true),
            env_files,
            gate,
        })
    }

    /// One `[[api-keys.gate]]` entry: `variable` (whose gate credential name
    /// is one the contract allows), and either none of `host`, `header` and
    /// `scheme` (the variable's preset) or all three, each held to the gate's
    /// rules.
    fn gate_entry(&self, v: &Value<'_>, at: &str) -> Result<GateEntry, SettingsError> {
        let t = self.table(v, at)?;
        self.keys(t, &entry_keys("api-keys", "gate"))?;
        let key = |k: &str| format!("{at}.{k}");
        let Some(var) = find(t, "variable") else {
            return Err(self.err(
                v.span(),
                Some(&key("variable")),
                SettingsProblem::MissingKey,
                None,
            ));
        };
        let variable = self.string(var, &key("variable"))?;
        if !valid_variable(&variable) || gate_credential_name(&variable).is_none() {
            return Err(self.err(
                var.span(),
                Some(&key("variable")),
                SettingsProblem::InvalidValue,
                Some("a variable name of A-Z, 0-9 and _ (not first), at most 64 characters"),
            ));
        }
        let host = match find(t, "host") {
            None => None,
            Some(h) => {
                let s = self.string(h, &key("host"))?;
                if !valid_gate_host(&s) {
                    return Err(self.err(
                        h.span(),
                        Some(&key("host")),
                        SettingsProblem::InvalidValue,
                        Some("one exact host name, lower case, no wildcard or address"),
                    ));
                }
                Some(s)
            }
        };
        let header = match find(t, "header") {
            None => None,
            Some(h) => {
                let s = self.string(h, &key("header"))?;
                if !valid_header_name(&s) || refused_header(&s) {
                    return Err(self.err(
                        h.span(),
                        Some(&key("header")),
                        SettingsProblem::InvalidValue,
                        Some("a header name a credential may set"),
                    ));
                }
                Some(s)
            }
        };
        let scheme = match find(t, "scheme") {
            None => None,
            Some(sv) => {
                let s = self.string(sv, &key("scheme"))?;
                Some(GateScheme::from_name(&s).ok_or_else(|| {
                    self.err(
                        sv.span(),
                        Some(&key("scheme")),
                        SettingsProblem::InvalidValue,
                        Some("\"bearer\", \"basic\" or \"raw\""),
                    )
                })?)
            }
        };
        let entry = GateEntry {
            variable,
            host,
            header,
            scheme,
        };
        if entry.rule().is_none() {
            let missing = ["host", "header", "scheme"]
                .into_iter()
                .find(|k| find(t, k).is_none())
                .unwrap_or("host");
            return Err(self.err(
                v.span(),
                Some(&key(missing)),
                SettingsProblem::MissingKey,
                Some(
                    if entry.host.is_none() && entry.header.is_none() && entry.scheme.is_none() {
                        "host, header and scheme: the variable has no preset"
                    } else {
                        "host, header and scheme together"
                    },
                ),
            ));
        }
        Ok(entry)
    }

    fn envsecrets_login(&self, v: &Value<'_>) -> Result<EnvsecretsLoginSettings, SettingsError> {
        const NAME: &str = "envsecrets-login";
        let (enabled, only) = self.provider(v, NAME, &own(NAME))?;
        let t = self.table(v, NAME)?;
        let passphrase_file = find(t, "passphrase_file")
            .map(|f| self.path(f, "envsecrets-login.passphrase_file"))
            .transpose()?;
        let passphrase_command = match find(t, "passphrase_command") {
            None => None,
            Some(c) => {
                let key = "envsecrets-login.passphrase_command";
                let argv: Vec<String> = self.strings(c, key)?.into_iter().map(|(s, _)| s).collect();
                if argv.first().is_none_or(String::is_empty) {
                    return Err(self.err(
                        c.span(),
                        Some(key),
                        SettingsProblem::InvalidValue,
                        Some("a list starting with a program"),
                    ));
                }
                Some(argv)
            }
        };
        if passphrase_file.is_some() && passphrase_command.is_some() {
            return Err(self.err(
                v.span(),
                Some(NAME),
                SettingsProblem::BothPassphraseSources,
                None,
            ));
        }
        Ok(EnvsecretsLoginSettings {
            enabled,
            only,
            passphrase_file,
            passphrase_command,
        })
    }

    fn files(&self, v: &Value<'_>) -> Result<FilesSettings, SettingsError> {
        let (enabled, only) = self.provider(v, "files", &own("files"))?;
        let t = self.table(v, "files")?;
        let mut files = Vec::new();
        if let Some(l) = find(t, "file") {
            let DeValue::Array(a) = l.get_ref() else {
                return Err(self.err(
                    l.span(),
                    Some("files.file"),
                    SettingsProblem::WrongType,
                    Some("a list of tables"),
                ));
            };
            for (i, e) in a.iter().enumerate() {
                files.push(self.file_entry(e, &format!("files.file[{i}]"))?);
            }
        }
        Ok(FilesSettings {
            enabled,
            only,
            files,
        })
    }

    fn file_entry(&self, v: &Value<'_>, at: &str) -> Result<FileEntry, SettingsError> {
        let t = self.table(v, at)?;
        self.keys(t, &file_entry_keys())?;
        let required = |name: &str| {
            find(t, name).ok_or_else(|| {
                self.err(
                    v.span(),
                    Some(&format!("{at}.{name}")),
                    SettingsProblem::MissingKey,
                    None,
                )
            })
        };
        let from = self.path(required("from")?, &format!("{at}.from"))?;
        let to_value = required("to")?;
        let to = self.string(to_value, &format!("{at}.to"))?;
        if let Some(rule) = check_path(&to) {
            return Err(self.err(
                to_value.span(),
                Some(&format!("{at}.to")),
                SettingsProblem::InvalidValue,
                Some(rule.as_str()),
            ));
        }
        let base = match find(t, "base") {
            None => Base::Home,
            Some(b) => match self.string(b, &format!("{at}.base"))?.as_str() {
                "home" => Base::Home,
                "project" => Base::Project,
                _ => {
                    return Err(self.err(
                        b.span(),
                        Some(&format!("{at}.base")),
                        SettingsProblem::InvalidValue,
                        Some("\"home\" or \"project\""),
                    ))
                }
            },
        };
        let mode = match find(t, "mode") {
            None => None,
            Some(m) => {
                let s = self.string(m, &format!("{at}.mode"))?;
                if s != "0600" && s != "0400" {
                    return Err(self.err(
                        m.span(),
                        Some(&format!("{at}.mode")),
                        SettingsProblem::InvalidValue,
                        Some("\"0600\" or \"0400\""),
                    ));
                }
                Some(s)
            }
        };
        let only = find(t, "only")
            .map(|o| self.only(o, &format!("{at}.only")))
            .transpose()?;
        Ok(FileEntry {
            from,
            to,
            base,
            mode,
            only,
        })
    }
}

const EXPECT_PLUGIN_NAME: &str =
    "a plugin name: [a-z0-9][a-z0-9_-]{0,30}, not a built-in provider's";

impl Walk<'_> {
    /// `[plugins]`: each `[plugins.<name>]`, by name. A key path names a
    /// plugin only once its name has passed the name rule.
    fn plugins(&self, v: &Value<'_>) -> Result<BTreeMap<String, PluginSettings>, SettingsError> {
        let t = self.table(v, "plugins")?;
        let mut out = BTreeMap::new();
        for (k, pv) in t.iter() {
            let name: &str = k.get_ref().as_ref();
            if !valid_plugin_name(name) {
                return Err(self.err(
                    k.span(),
                    Some("plugins"),
                    SettingsProblem::InvalidValue,
                    Some(EXPECT_PLUGIN_NAME),
                ));
            }
            if out.len() >= MAX_PLUGINS {
                return Err(self.err(
                    k.span(),
                    Some("plugins"),
                    SettingsProblem::InvalidValue,
                    Some("at most 16 plugins"),
                ));
            }
            out.insert(name.to_string(), self.plugin(pv, name)?);
        }
        Ok(out)
    }

    fn plugin(&self, v: &Value<'_>, name: &str) -> Result<PluginSettings, SettingsError> {
        let at = format!("plugins.{name}");
        let (enabled, only) =
            self.provider(v, &at, &["command", "timeout_seconds", "env", "config"])?;
        let t = self.table(v, &at)?;
        let key = |k: &str| format!("{at}.{k}");
        let Some(c) = find(t, "command") else {
            return Err(self.err(
                v.span(),
                Some(&key("command")),
                SettingsProblem::MissingKey,
                Some("a list starting with a program"),
            ));
        };
        let argv = self.strings(c, &key("command"))?;
        if argv.is_empty() || argv.len() > MAX_COMMAND {
            return Err(self.err(
                c.span(),
                Some(&key("command")),
                SettingsProblem::InvalidValue,
                Some("1 to 16 strings, the program first"),
            ));
        }
        let (program, span) = &argv[0];
        if !(program.starts_with('/') || program.starts_with("~/")) {
            return Err(self.err(
                span.clone(),
                Some(&format!("{at}.command[0]")),
                SettingsProblem::InvalidValue,
                Some(EXPECT_PATH),
            ));
        }
        let timeout_seconds = match find(t, "timeout_seconds") {
            None => None,
            Some(n) => {
                let k = key("timeout_seconds");
                let DeValue::Integer(i) = n.get_ref() else {
                    return Err(self.err(
                        n.span(),
                        Some(&k),
                        SettingsProblem::WrongType,
                        Some("an integer"),
                    ));
                };
                match u64::from_str_radix(i.as_str(), i.radix()) {
                    Ok(s) if (1..=MAX_TIMEOUT_SECONDS).contains(&s) => Some(s),
                    _ => {
                        return Err(self.err(
                            n.span(),
                            Some(&k),
                            SettingsProblem::InvalidValue,
                            Some("1 to 120"),
                        ))
                    }
                }
            }
        };
        let mut env = BTreeMap::new();
        if let Some(e) = find(t, "env") {
            let k = key("env");
            let et = self.table(e, &k)?;
            for (ek, ev) in et.iter() {
                let var: &str = ek.get_ref().as_ref();
                if env.len() >= MAX_ENV || !valid_variable(var) {
                    return Err(self.err(
                        ek.span(),
                        Some(&k),
                        SettingsProblem::InvalidValue,
                        Some("at most 32 names of [A-Z_][A-Z0-9_]{0,127}"),
                    ));
                }
                let value = self.string(ev, &k)?;
                if value.len() > MAX_ENV_VALUE_BYTES {
                    return Err(self.err(
                        ev.span(),
                        Some(&k),
                        SettingsProblem::InvalidValue,
                        Some("at most 8192 bytes"),
                    ));
                }
                env.insert(var.to_string(), value);
            }
        }
        let mut config = BTreeMap::new();
        if let Some(cv) = find(t, "config") {
            let k = key("config");
            let ct = self.table(cv, &k)?;
            for (ck, value) in ct.iter() {
                let field: &str = ck.get_ref().as_ref();
                if config.len() >= MAX_CONFIG || !valid_field_key(field) {
                    return Err(self.err(
                        ck.span(),
                        Some(&k),
                        SettingsProblem::InvalidValue,
                        Some("at most 32 keys of [a-z][a-z0-9_]{0,31}"),
                    ));
                }
                let value = match value.get_ref() {
                    DeValue::Boolean(b) => ConfigValue::Switch(*b),
                    DeValue::String(s) if valid_config_text(s) => ConfigValue::Text(s.to_string()),
                    DeValue::String(_) => {
                        return Err(self.err(
                            value.span(),
                            Some(&k),
                            SettingsProblem::InvalidValue,
                            Some("at most 1024 bytes with no control character"),
                        ))
                    }
                    _ => {
                        return Err(self.err(
                            value.span(),
                            Some(&k),
                            SettingsProblem::WrongType,
                            Some("a string, or true or false"),
                        ))
                    }
                };
                config.insert(field.to_string(), value);
            }
        }
        Ok(PluginSettings {
            enabled,
            command: argv.into_iter().map(|(s, _)| s).collect(),
            timeout_seconds,
            only,
            env,
            config,
        })
    }
}

/// The value of `t`'s key `name`.
fn find<'a, 'i>(t: &'a DeTable<'i>, name: &str) -> Option<&'a Value<'i>> {
    t.iter()
        .find(|(k, _)| k.get_ref().as_ref() == name)
        .map(|(_, v)| v)
}

impl Settings {
    /// Reads and checks a settings file's text against the schema of this
    /// module. An error says where and what, in fixed words: it never quotes
    /// the file.
    pub fn parse(text: &str) -> Result<Settings, SettingsError> {
        let w = Walk { text };
        let doc = DeTable::parse(text).map_err(|e| {
            w.err(
                e.span().unwrap_or(0..0),
                None,
                SettingsProblem::NotToml,
                None,
            )
        })?;
        let root = doc.get_ref();
        let mut keys: Vec<&str> = describe().iter().map(|d| d.name).collect();
        keys.push("plugins");
        w.keys(root, &keys)?;
        Ok(Settings {
            ssh_key: find(root, "ssh-key").map(|v| w.ssh_key(v)).transpose()?,
            github: find(root, "github").map(|v| w.github(v)).transpose()?,
            api_keys: find(root, "api-keys").map(|v| w.api_keys(v)).transpose()?,
            envsecrets_login: find(root, "envsecrets-login")
                .map(|v| w.envsecrets_login(v))
                .transpose()?,
            files: find(root, "files").map(|v| w.files(v)).transpose()?,
            plugins: find(root, "plugins")
                .map(|v| w.plugins(v))
                .transpose()?
                .unwrap_or_default(),
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_documented_example_parses() {
        let doc = include_str!("settings.rs");
        let example: String = doc
            .lines()
            .skip_while(|l| !l.starts_with("//! ```toml"))
            .skip(1)
            .take_while(|l| !l.starts_with("//! ```"))
            .map(|l| {
                l.strip_prefix("//! ")
                    .unwrap_or(l.strip_prefix("//!").unwrap_or(l))
            })
            .collect::<Vec<_>>()
            .join("\n");
        let s = Settings::parse(&example).unwrap_or_else(|e| panic!("{e}"));
        assert_eq!(s.plugins.len(), 1);
        assert!(s.ssh_key.as_ref().unwrap().sign_commits);
        assert_eq!(
            s.github.as_ref().unwrap().only.as_ref().unwrap().backends,
            Some(vec![Backend::Remote])
        );
        let files = &s.files.as_ref().unwrap().files;
        assert_eq!(files.len(), 2);
        assert_eq!(files[0].base, Base::Home);
        assert_eq!(files[1].base, Base::Project);
        assert_eq!(files[1].mode.as_deref(), Some("0400"));
        assert!(files[1].only.as_ref().unwrap().repos.is_some());
        let api = s.api_keys.as_ref().unwrap();
        assert!(api.craze_providers);
        assert_eq!(api.env_files.len(), 1);
        assert!(s
            .envsecrets_login
            .as_ref()
            .unwrap()
            .passphrase_file
            .is_some());
        assert_eq!(Settings::parse("").unwrap(), Settings::default());
        let p = &s.plugins["vault"];
        assert!(p.enabled);
        assert_eq!(p.command, ["~/bin/shed-plugin-vault"]);
        assert_eq!(p.timeout_seconds, Some(60));
        assert_eq!(
            p.only.as_ref().unwrap().servers,
            Some(vec!["work".to_string()])
        );
        assert_eq!(
            p.env["VAULT_TOKEN_FILE"],
            "/home/me/.config/vault/token".to_string()
        );
        assert_eq!(p.config["vault"], ConfigValue::Text("Dev".into()));
        assert_eq!(p.config["per_repo"], ConfigValue::Switch(true));
    }

    /// Each plugin key's refusal: located, and never repeating a value.
    #[test]
    fn plugin_errors_are_located_and_echo_no_value() {
        use SettingsProblem::*;
        let head = "[plugins.vault]\nenabled = true\ncommand = [\"/bin/v\"]\n";
        let many_env: String = (0..33).map(|i| format!("V{i} = \"x\"\n")).collect();
        let many_config: String = (0..33).map(|i| format!("k{i} = true\n")).collect();
        let many_plugins: String = (0..17)
            .map(|i| format!("[plugins.p{i}]\nenabled = true\ncommand = [\"/bin/p\"]\n"))
            .collect();
        let long_value = "S".repeat(8193);
        let long_text = "S".repeat(1025);
        let cases: Vec<(String, Option<&str>, SettingsProblem)> = vec![
            (
                "[plugins.Vault]\nenabled = true\ncommand = [\"/bin/v\"]\n".into(),
                Some("plugins"),
                InvalidValue,
            ),
            (
                "[plugins.files]\nenabled = true\ncommand = [\"/bin/v\"]\n".into(),
                Some("plugins"),
                InvalidValue,
            ),
            (
                "[plugins.\"a.b\"]\nenabled = true\ncommand = [\"/bin/v\"]\n".into(),
                Some("plugins"),
                InvalidValue,
            ),
            (
                "[plugins.vault]\ncommand = [\"/bin/v\"]\n".into(),
                Some("plugins.vault.enabled"),
                MissingKey,
            ),
            (
                "[plugins.vault]\nenabled = true\n".into(),
                Some("plugins.vault.command"),
                MissingKey,
            ),
            (
                "[plugins.vault]\nenabled = true\ncommand = []\n".into(),
                Some("plugins.vault.command"),
                InvalidValue,
            ),
            (
                "[plugins.vault]\nenabled = true\ncommand = [\"SENTINEL\"]\n".into(),
                Some("plugins.vault.command[0]"),
                InvalidValue,
            ),
            (
                "[plugins.vault]\nenabled = true\ncommand = \"/bin/SENTINEL\"\n".into(),
                Some("plugins.vault.command"),
                WrongType,
            ),
            (
                format!(
                    "[plugins.vault]\nenabled = true\ncommand = [{}]\n",
                    vec!["\"/bin/v\""; 17].join(",")
                ),
                Some("plugins.vault.command"),
                InvalidValue,
            ),
            (
                format!("{head}timeout_seconds = 0\n"),
                Some("plugins.vault.timeout_seconds"),
                InvalidValue,
            ),
            (
                format!("{head}timeout_seconds = 121\n"),
                Some("plugins.vault.timeout_seconds"),
                InvalidValue,
            ),
            (
                format!("{head}timeout_seconds = \"SENTINEL\"\n"),
                Some("plugins.vault.timeout_seconds"),
                WrongType,
            ),
            (format!("{head}SENTINEL = 1\n"), None, UnknownKey),
            (
                format!("{head}[plugins.vault.env]\nlower = \"SENTINEL\"\n"),
                Some("plugins.vault.env"),
                InvalidValue,
            ),
            (
                format!("{head}[plugins.vault.env]\nA = 1\n"),
                Some("plugins.vault.env"),
                WrongType,
            ),
            (
                format!("{head}[plugins.vault.env]\nA = \"{long_value}\"\n"),
                Some("plugins.vault.env"),
                InvalidValue,
            ),
            (
                format!("{head}[plugins.vault.env]\n{many_env}"),
                Some("plugins.vault.env"),
                InvalidValue,
            ),
            (
                format!("{head}[plugins.vault.config]\nBad = \"SENTINEL\"\n"),
                Some("plugins.vault.config"),
                InvalidValue,
            ),
            (
                format!("{head}[plugins.vault.config]\nk = \"a\\u0001SENTINEL\"\n"),
                Some("plugins.vault.config"),
                InvalidValue,
            ),
            (
                format!("{head}[plugins.vault.config]\nk = \"{long_text}\"\n"),
                Some("plugins.vault.config"),
                InvalidValue,
            ),
            (
                format!("{head}[plugins.vault.config]\nk = 424242424242\n"),
                Some("plugins.vault.config"),
                WrongType,
            ),
            (
                format!("{head}[plugins.vault.config]\n{many_config}"),
                Some("plugins.vault.config"),
                InvalidValue,
            ),
            (
                format!("{head}[plugins.vault.only]\nservers = []\n"),
                Some("plugins.vault.only.servers"),
                EmptyList,
            ),
            (many_plugins, Some("plugins"), InvalidValue),
            (
                "plugins = \"SENTINEL\"\n".into(),
                Some("plugins"),
                WrongType,
            ),
        ];
        for (text, key, problem) in &cases {
            let e = Settings::parse(text).unwrap_err();
            assert_eq!(
                (e.key.as_deref(), e.problem),
                (*key, *problem),
                "{text:?}: {e}"
            );
            assert!(e.line >= 1 && e.column >= 1);
            let shown = format!("{e} {e:?}");
            assert!(
                !shown.contains("SENTINEL") && !shown.contains("424242") && !shown.contains("SSS"),
                "{text:?}: {shown}"
            );
        }
        // The first plugin name refused is located at its key.
        let e = Settings::parse("[github]\nenabled = true\n\n[plugins.Bad]\nenabled = true\n")
            .unwrap_err();
        assert_eq!((e.line, e.column), (4, 10));
    }

    /// (text, line, column, key, problem)
    #[test]
    fn errors_are_located_and_fixed() {
        use SettingsProblem::*;
        let cases: &[(&str, usize, usize, Option<&str>, SettingsProblem)] = &[
            ("[ssh-key]\nenabled = true\nkey_fil = \"~/.ssh/id\"\n", 3, 1, None, UnknownKey),
            ("[sshkey]\nenabled = true\n", 1, 2, None, UnknownKey),
            ("[github]\ngh = \"gh\"\n", 1, 1, Some("github.enabled"), MissingKey),
            ("[github]\nenabled = true\n[github.only]\nservers = []\n", 4, 11, Some("github.only.servers"), EmptyList),
            ("[github]\nenabled = true\n[github.only]\nservers = [\"\"]\n", 4, 12, Some("github.only.servers[0]"), InvalidValue),
            ("[github]\nenabled = true\n[github.only]\nrepos = [\"widgets\"]\n", 4, 10, Some("github.only.repos[0]"), InvalidValue),
            ("[github]\nenabled = true\n[github.only]\nbackends = [\"docker\"]\n", 4, 13, Some("github.only.backends[0]"), InvalidValue),
            ("[ssh-key]\nenabled = true\nkey_file = \"id_ed25519\"\n", 3, 12, Some("ssh-key.key_file"), InvalidValue),
            ("[ssh-key]\nenabled = 1\n", 2, 11, Some("ssh-key.enabled"), WrongType),
            ("[files]\nenabled = true\n[[files.file]]\nfrom = \"~/a\"\nto = \"../a\"\n", 5, 6, Some("files.file[0].to"), InvalidValue),
            ("[files]\nenabled = true\n[[files.file]]\nfrom = \"~/a\"\nto = \"a\"\nmode = \"0644\"\n", 6, 8, Some("files.file[0].mode"), InvalidValue),
            ("[files]\nenabled = true\n[[files.file]]\nto = \"a\"\n", 3, 1, Some("files.file[0].from"), MissingKey),
            (
                "[envsecrets-login]\nenabled = true\npassphrase_file = \"~/p\"\npassphrase_command = [\"x\"]\n",
                1,
                1,
                Some("envsecrets-login"),
                BothPassphraseSources,
            ),
            ("[envsecrets-login]\nenabled = true\npassphrase_command = []\n", 3, 22, Some("envsecrets-login.passphrase_command"), InvalidValue),
            ("[github\nenabled = true\n", 1, 8, None, NotToml),
            ("[github]\nenabled = true\nenabled = false\n", 3, 1, None, NotToml),
        ];
        for (text, line, column, key, problem) in cases {
            let e = Settings::parse(text).unwrap_err();
            assert_eq!(
                (e.line, e.column, e.key.as_deref(), e.problem),
                (*line, *column, *key, *problem),
                "{text:?}: {e}"
            );
        }
    }

    /// A value, a number or a key name the person typed never comes back in
    /// an error, whatever the parser would have said about it.
    #[test]
    fn errors_never_repeat_the_file() {
        for text in [
            "[github]\nenabled = true\n[github.only]\nbackends = [\"ghp_SENTINEL\"]\n",
            "[github]\nenabled = \"ghp_SENTINEL\"\n",
            "[github]\nenabled = 424242424242\n",
            "[github]\nenabled = true\ngh = 424242424242\n",
            "[github]\nenabled = true\nghp_SENTINEL = 1\n",
            "[github]\nenabled = true\n\"ghp SENTINEL\" = 1\n",
            "ghp_SENTINEL = true\n",
            "[github]\nenabled = true\n[github.only]\nrepos = [\"ghp_SENTINEL\"]\n",
            "[github]\nenabled = tru ghp_SENTINEL\n",
            "[github]\nenabled = \"unterminated ghp_SENTINEL\n",
            "[ssh-key]\nenabled = true\nkey_file = \"ghp_SENTINEL\"\n",
            "[envsecrets-login]\nenabled = true\npassphrase_command = [424242424242]\n",
            "[files]\nenabled = true\n[[files.file]]\nfrom = \"~/a\"\nto = \"a\"\nbase = \"ghp_SENTINEL\"\n",
            "[files]\nenabled = true\nfile = \"ghp_SENTINEL\"\n",
        ] {
            let e = Settings::parse(text).unwrap_err();
            let shown = format!("{e} {e:?}");
            assert!(!shown.contains("SENTINEL") && !shown.contains("424242"), "{text:?}: {shown}");
        }
    }
}
