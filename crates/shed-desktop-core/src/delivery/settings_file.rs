//! `delivery.toml` on disk, for a shell: read it as a JSON view (`delivery.settings`)
//! and change one provider's table (`delivery.set`), writing the whole file back
//! atomically, mode `0600`.
//!
//! A provider's view is `{name, configured, enabled, only, config}`, where `config` is
//! the provider's table as flat JSON, exactly the shape `delivery.set` takes. It is made
//! from the providers' descriptors ([`describe`]): the providers in their order, and for
//! each its machine fields, each with the value the settings hold, else its default
//! (and a list of entries, empty), so the field lists are the schema walk's and the
//! descriptors' alone. The
//! settings name files and commands, never their contents, with one exception: a
//! `passphrase_command`'s arguments may hold the passphrase itself (`["printf", "%s",
//! "<it>"]`), so the view never carries them. It says [`KEEP`] (`"set"`) instead, and
//! `delivery.set` takes [`KEEP`] back as "the command stored now, unchanged".
//!
//! A change is rendered as a TOML table and read by the same schema walk as the file
//! ([`Settings::parse`]), so every rule (unknown keys, types, paths, `only` lists) holds
//! for it, and its error says where in fixed words, never quoting the value.
//!
//! # Plugins (plan 042 §4.1)
//!
//! The file is opened once, non-blocking, and judged on that descriptor ([`load`]):
//! when it registers a plugin, the file and its directory must be the person's own and
//! writable by nobody else, or no plugin is described or run ([`Loaded::plugins_unsafe`],
//! [`PLUGINS_UNSAFE`]); the built-in providers work either way. A registered plugin's
//! view is `{name, plugin: true, configured: true, enabled, only, config, revision}`,
//! `config` flat as a built-in's (`enabled`, `only`, and each described field's stored
//! value or default), and [`set_with`] takes that shape back: only `enabled`, `only` and
//! the described fields can be written (into `[plugins.<name>.config]`, replacing it),
//! never `command`, `env` or `timeout_seconds`. Its `revision` ([`plugin_revision`]) is
//! a digest of the registration and the descriptor, so a command edited by hand between
//! a form's load and its save refuses the save. The view never shows the argv, `env`
//! or its values. Every digest the view (or a Check's run list) carries is KEYED with
//! the machine's fingerprint key ([`FingerprintKey`]), so it cannot be used to check a
//! guess at an argument or a variable's value off the machine.

use std::collections::BTreeMap;
use std::io::Write as _;
use std::os::unix::fs::{OpenOptionsExt, PermissionsExt};
use std::path::Path;

use super::reader::{open_regular, owned_and_private, OpenError};
use serde_json::{json, Map, Value};
use shed_provision::plugin::{revision, valid_plugin_name, ConfigValue, PluginDescriptor};
use shed_provision::{fingerprint, FingerprintKey, Only, Request};
use shed_provision_providers::{
    describe, Descriptor, Field, FieldDefault, PluginSettings, SettingValue, Settings,
};

/// A write-only field (a `passphrase_command`) as the view shows one, and as
/// `delivery.set` takes it back: the stored value, never shown.
pub const KEEP: &str = "set";

/// The largest settings file read.
pub const MAX_SETTINGS_BYTES: usize = 1 << 20;

/// What the view, an answer and a Check say when plugins are off because the file or
/// its directory could be changed by another user.
pub const PLUGINS_UNSAFE: &str = "Plugins are off: delivery.toml (or its directory) can be changed by another user. Run: chmod 600 ~/.config/shed/delivery.toml";

/// Why no change is written while plugins are off: saving would make the app the
/// file's owner and so trust every registration in it.
pub const UNSAFE_WRITE: &str = "Nothing was written: delivery.toml (or its directory) can be changed by another user and it registers a plugin. Fix it first: chmod 600 ~/.config/shed/delivery.toml";

/// The descriptors the app holds for the registered plugins, by name: each the one its
/// current registration's `describe` gave. A plugin with none is not in it.
pub type Descriptors = BTreeMap<String, PluginDescriptor>;

/// The providers' names, in the one order they are asked.
pub fn provider_names() -> Vec<&'static str> {
    describe().into_iter().map(|d| d.name).collect()
}

/// What reading the file gave.
pub struct Loaded {
    pub exists: bool,
    /// The settings, or why they could not be used (fixed text, never the file's).
    /// Plugins included even when [`Self::plugins_unsafe`], so a write keeps them.
    pub settings: Result<Settings, String>,
    /// The settings register a plugin, and the file or its directory is not the
    /// person's own or can be written by its group or others: no plugin may be
    /// described or run ([`Self::usable`]).
    pub plugins_unsafe: bool,
}

impl Loaded {
    /// The settings providers run from: without the plugins when they are unsafe.
    pub fn usable(&self) -> Result<Settings, String> {
        let mut s = self.settings.clone()?;
        if self.plugins_unsafe {
            s.plugins.clear();
        }
        Ok(s)
    }

    /// The plugins that may be described and run: none when the settings could not be
    /// read or plugins are off.
    pub fn plugins(&self) -> Option<&BTreeMap<String, PluginSettings>> {
        self.settings
            .as_ref()
            .ok()
            .filter(|_| !self.plugins_unsafe)
            .map(|s| &s.plugins)
    }

    /// What an answer's `plugins_unsafe` says: [`PLUGINS_UNSAFE`] while plugins are
    /// off, else null.
    pub fn unsafe_words(&self) -> Value {
        if self.plugins_unsafe {
            json!(PLUGINS_UNSAFE)
        } else {
            Value::Null
        }
    }
}

/// The settings file at `path`. A missing file is no providers.
///
/// The file is opened once, non-blocking (a FIFO at the path cannot stall it), and
/// judged on that descriptor: it must be a regular file of at most
/// [`MAX_SETTINGS_BYTES`]. A symbolic link is followed and the file it leads to is
/// judged. When the settings register a plugin, the descriptor and the directory
/// holding `path` must each be the person's own with no group or other write bit, else
/// [`Loaded::plugins_unsafe`].
pub fn load(path: &Path) -> Loaded {
    let name = shed_provision_providers::SETTINGS_FILE_NAME;
    let failed = |why: String| Loaded {
        exists: true,
        settings: Err(why),
        plugins_unsafe: false,
    };
    let (bytes, meta) = match open_regular(path, MAX_SETTINGS_BYTES) {
        Ok(r) => r,
        Err(OpenError::Io(e)) if e.kind() == std::io::ErrorKind::NotFound => {
            return Loaded {
                exists: false,
                settings: Ok(Settings::default()),
                plugins_unsafe: false,
            }
        }
        Err(OpenError::Io(e)) => return failed(format!("{name} could not be read: {}", e.kind())),
        Err(OpenError::NotAFile) => return failed(format!("{name} is not a regular file")),
        Err(OpenError::TooLarge) => return failed(format!("{name} is larger than 1 MiB")),
    };
    let settings = match String::from_utf8(bytes) {
        Ok(text) => Settings::parse(&text).map_err(|e| e.to_string()),
        Err(_) => Err(format!("{name} is not UTF-8 text")),
    };
    let plugins_unsafe = settings.as_ref().is_ok_and(|s| !s.plugins.is_empty()) && {
        let dir = match path.parent() {
            Some(d) if !d.as_os_str().is_empty() => d,
            _ => Path::new("."),
        };
        let dir_ok = std::fs::metadata(dir)
            .ok()
            .is_some_and(|m| owned_and_private(&m, false));
        !(owned_and_private(&meta, false) && dir_ok)
    };
    Loaded {
        exists: true,
        settings,
        plugins_unsafe,
    }
}

fn only_json(o: Option<&Only>) -> Value {
    match o {
        None => Value::Null,
        Some(o) => {
            let mut m = Map::new();
            if let Some(s) = &o.servers {
                m.insert("servers".into(), json!(s));
            }
            if let Some(b) = &o.backends {
                m.insert(
                    "backends".into(),
                    json!(b.iter().map(|b| b.as_str()).collect::<Vec<_>>()),
                );
            }
            if let Some(r) = &o.repos {
                m.insert("repos".into(), json!(r));
            }
            Value::Object(m)
        }
    }
}

fn value_json(v: &SettingValue) -> Value {
    match v {
        SettingValue::Switch(b) => json!(b),
        SettingValue::Text(s) => json!(s),
        SettingValue::List(l) => json!(l),
        SettingValue::Only(o) => only_json(Some(o)),
        SettingValue::Entries(_) => Value::Array(Vec::new()),
    }
}

/// One field's value in the view: what the settings hold (a write-only one as
/// [`KEEP`]), else its default, else, for a list of entries, none.
fn field_json(f: &Field, v: Option<&SettingValue>) -> Option<Value> {
    match v {
        Some(_) if f.write_only => Some(json!(KEEP)),
        Some(SettingValue::Entries(entries)) => Some(Value::Array(
            entries.iter().map(|e| entry_json(f, e)).collect(),
        )),
        Some(v) => Some(value_json(v)),
        None => f
            .default
            .map(|d| match d {
                FieldDefault::Switch(b) => json!(b),
                FieldDefault::Text(t) => json!(t),
            })
            .or_else(|| (!f.entry.is_empty()).then(|| json!([]))),
    }
}

/// One entry of the list field `list`, by its machine fields (and its own `only`).
fn entry_json(list: &Field, e: &[(&str, SettingValue)]) -> Value {
    let get = |key: &str| e.iter().find(|(k, _)| *k == key).map(|(_, v)| v);
    let mut m = Map::new();
    for f in list.entry.iter().filter(|f| f.place.on_machine()) {
        if let Some(v) = field_json(f, get(f.key)) {
            m.insert(f.key.into(), v);
        }
    }
    if list.scoped {
        if let Some(o) = get("only") {
            m.insert("only".into(), value_json(o));
        }
    }
    Value::Object(m)
}

/// One provider's table as flat JSON (the shape [`set`] takes), or `None` when the file
/// has no table for it.
fn provider_config(
    s: &Settings,
    d: &Descriptor,
) -> Option<(bool, Option<Only>, Map<String, Value>)> {
    let t = s.table(d.name)?;
    let mut m = Map::new();
    for f in d.machine_fields() {
        if let Some(v) = field_json(f, t.get(f.key)) {
            m.insert(f.key.into(), v);
        }
    }
    Some((t.enabled, t.only, m))
}

/// One provider's view: [`provider_config`] with `enabled` and `only` in its `config`
/// (the view's `config`, which is what `delivery.set` takes and its `base` is).
fn shown_config(s: &Settings, d: &Descriptor) -> Option<(bool, Option<Only>, Map<String, Value>)> {
    let (enabled, only, mut config) = provider_config(s, d)?;
    config.insert("enabled".into(), json!(enabled));
    if only.is_some() {
        config.insert("only".into(), only_json(only.as_ref()));
    }
    Some((enabled, only, config))
}

/// The `delivery.settings` view of `loaded`, read from `path`, with no plugin
/// described: [`view_with`].
pub fn view(path: &Path, loaded: &Loaded, key: &FingerprintKey) -> Value {
    view_with(path, loaded, &Descriptors::new(), key)
}

/// A registered plugin's `config` as the view shows it (and `delivery.set` takes it
/// back): `enabled`, `only` when set, and each described field's stored value, else its
/// default (a stored value that does not fit the field shows the default). Stored keys
/// the descriptor lacks are not shown; with no descriptor, only `enabled` and `only`.
pub fn plugin_config(p: &PluginSettings, d: Option<&PluginDescriptor>) -> Map<String, Value> {
    let mut m = Map::new();
    m.insert("enabled".into(), json!(p.enabled));
    if p.only.is_some() {
        m.insert("only".into(), only_json(p.only.as_ref()));
    }
    for f in d.map(|d| d.fields.as_slice()).unwrap_or(&[]) {
        let stored = p.config.get(&f.key).filter(|v| f.accepts(v));
        if let Some(v) = stored.or(f.default.as_ref()) {
            m.insert(f.key.clone(), json!(v));
        }
    }
    m
}

/// The described fields `p` stores a value for (in the descriptor's order): the rest of
/// `config`'s field keys are the descriptor's defaults. A form sends back only these and
/// the fields the person changed, so a save that changes nothing else (its scope, say)
/// leaves `[plugins.<name>.config]` as it was.
pub fn plugin_stored(p: &PluginSettings, d: Option<&PluginDescriptor>) -> Vec<String> {
    d.map(|d| d.fields.as_slice())
        .unwrap_or(&[])
        .iter()
        .filter(|f| p.config.get(&f.key).is_some_and(|v| f.accepts(v)))
        .map(|f| f.key.clone())
        .collect()
}

/// `parts`' digest keyed with `key` under `kind`: what crosses IPC in place of an
/// unkeyed digest of a registration or a command, which anyone holding it could test a
/// guessed argument or value against.
fn keyed(key: &FingerprintKey, kind: &str, parts: &[&[u8]]) -> String {
    fingerprint(key, kind, revision(parts).as_bytes())
}

/// A registered plugin's registration, as the view and a Check name it: its
/// registration revision ([`PluginSettings::registration_revision`]) keyed with `key`.
pub fn registration_key(name: &str, p: &PluginSettings, key: &FingerprintKey) -> String {
    keyed(
        key,
        "plugin registration",
        &[p.registration_revision(name).as_bytes()],
    )
}

/// A registered plugin's revision: a digest of its registration revision and the
/// descriptor drawn for it (none when `describe` is pending or failed), keyed with
/// `key`. A form drawn from one revision cannot save over another.
pub fn plugin_revision(
    name: &str,
    p: &PluginSettings,
    d: Option<&PluginDescriptor>,
    key: &FingerprintKey,
) -> String {
    let registration = p.registration_revision(name);
    let described = d
        .and_then(|d| serde_json::to_vec(&json!({"version": d.version, "d": d})).ok())
        .unwrap_or_default();
    keyed(
        key,
        "plugin revision",
        &[b"plugin", registration.as_bytes(), &described],
    )
}

/// One registered plugin's view.
fn plugin_view(
    name: &str,
    p: &PluginSettings,
    d: Option<&PluginDescriptor>,
    key: &FingerprintKey,
) -> Value {
    json!({
        "name": name,
        "plugin": true,
        "configured": true,
        "enabled": p.enabled,
        "only": only_json(p.only.as_ref()),
        "config": plugin_config(p, d),
        "stored": plugin_stored(p, d),
        "revision": plugin_revision(name, p, d, key),
        "run": plugin_run_label(name, p, key),
        "run_revision": registration_key(name, p, key),
    })
}

/// The `delivery.settings` view of `loaded`, read from `path`: the five providers, then
/// each registered plugin in name order, drawn from `descriptors`. With plugins off
/// ([`Loaded::plugins_unsafe`]) no plugin is listed and `plugins_unsafe` says why. A
/// built-in that would run a command (`gh`, a passphrase command) carries `run`, its
/// label, and `run_revision`, a keyed digest of that command (`key`), as each plugin
/// does: what a Check is held to ([`commands_run`]).
pub fn view_with(
    path: &Path,
    loaded: &Loaded,
    descriptors: &Descriptors,
    key: &FingerprintKey,
) -> Value {
    let (error, providers) = match &loaded.settings {
        Err(e) => (Value::from(e.clone()), Value::Array(Vec::new())),
        Ok(s) => {
            let mut list: Vec<Value> = describe()
                .iter()
                .map(|d| (d.name, shown_config(s, d)))
                .map(|(name, config)| match config {
                    None => json!({
                        "name": name, "configured": false, "enabled": false,
                        "only": null, "config": null,
                    }),
                    Some((enabled, only, config)) => {
                        let mut row = json!({
                            "name": name, "configured": true, "enabled": enabled,
                            "only": only_json(only.as_ref()), "config": config,
                        });
                        if let Some(run) = builtin_run(s, name, key) {
                            row["run"] = json!(run.label);
                            row["run_revision"] = json!(run.revision);
                        }
                        row
                    }
                })
                .collect();
            if let Some(plugins) = loaded.plugins() {
                list.extend(
                    plugins
                        .iter()
                        .map(|(name, p)| plugin_view(name, p, descriptors.get(name), key)),
                );
            }
            (Value::Null, Value::Array(list))
        }
    };
    json!({
        "path": path.to_string_lossy(),
        "exists": loaded.exists,
        "error": error,
        "plugins_unsafe": loaded.unsafe_words(),
        "providers": providers,
    })
}

/// Why a change was refused: a code and fixed words.
pub type SetError = (String, String);

fn bad(msg: impl Into<String>) -> SetError {
    ("bad_request".to_string(), msg.into())
}

fn key(k: &str) -> String {
    if !k.is_empty()
        && k.bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'_' || b == b'-')
    {
        k.to_string()
    } else {
        toml_string(k)
    }
}

fn toml_string(s: &str) -> String {
    let mut out = String::from("\"");
    for c in s.chars() {
        match c {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            c if (c as u32) < 0x20 || c == '\u{7f}' => {
                out.push_str(&format!("\\u{:04X}", c as u32));
            }
            c => out.push(c),
        }
    }
    out.push('"');
    out
}

/// A JSON value as a TOML value; nulls are refused (a key is left out instead).
fn toml_value(v: &Value) -> Result<String, SetError> {
    Ok(match v {
        Value::Null => return Err(bad("a setting is null; leave the key out instead")),
        Value::Bool(b) => b.to_string(),
        Value::Number(n) => n.to_string(),
        Value::String(s) => toml_string(s),
        Value::Array(a) => format!(
            "[{}]",
            a.iter()
                .map(toml_value)
                .collect::<Result<Vec<_>, _>>()?
                .join(", ")
        ),
        Value::Object(o) => format!(
            "{{ {} }}",
            o.iter()
                .map(|(k, v)| Ok(format!("{} = {}", key(k), toml_value(v)?)))
                .collect::<Result<Vec<_>, SetError>>()?
                .join(", ")
        ),
    })
}

/// `provider`'s table from `config` (flat JSON) as TOML text. A list of entries
/// (`files.file`, `api-keys.gate`: a field whose descriptor has an entry) is written as
/// `[[provider.key]]` tables after every key of the table itself, since a key written
/// after one would land in its last entry.
fn render_table(provider: &str, config: &Map<String, Value>) -> Result<String, SetError> {
    let lists: Vec<&'static str> = describe()
        .into_iter()
        .find(|d| d.name == provider)
        .map(|d| {
            d.fields
                .iter()
                .filter(|f| !f.entry.is_empty())
                .map(|f| f.key)
                .collect()
        })
        .unwrap_or_default();
    let mut out = format!("[{provider}]\n");
    let mut entries = Vec::new();
    for (k, v) in config {
        if lists.contains(&k.as_str()) {
            entries.push((k, v));
            continue;
        }
        out.push_str(&format!("{} = {}\n", key(k), toml_value(v)?));
    }
    for (list, v) in entries {
        let Value::Array(v) = v else {
            return Err(bad(format!("{provider}.{list} is not a list")));
        };
        for e in v {
            let Value::Object(e) = e else {
                return Err(bad(format!("a {provider}.{list} entry is not an object")));
            };
            out.push_str(&format!("[[{provider}.{list}]]\n"));
            for (k, v) in e {
                out.push_str(&format!("{} = {}\n", key(k), toml_value(v)?));
            }
        }
    }
    Ok(out)
}

/// Replaces `provider`'s table in the settings file at `path` with `config` (flat JSON,
/// as [`view`] shows it), or removes it when `config` is null, and writes the whole
/// file back. Refused, with the file unchanged, for an unknown provider, a change the
/// schema refuses, or a file that cannot be read as settings now. [`set_if`] with no
/// `base`.
pub fn set(path: &Path, provider: &str, config: &Value) -> Result<(), SetError> {
    set_if(path, provider, config, None)
}

/// [`set`], and with `base` (the provider's `config` as the view showed it when the change was
/// begun, null for a provider not set up) it is a compare-and-swap: inside the same
/// lock the provider's table as it is now, in the view's shape, must equal `base`, or
/// the change is refused `conflict` and nothing is written. Other providers' tables
/// are not compared. A write-only value compares as the view shows it ([`KEEP`]), so a
/// command changed by hand meanwhile is not a conflict, and `KEEP` keeps that command.
pub fn set_if(
    path: &Path,
    provider: &str,
    config: &Value,
    base: Option<&Value>,
) -> Result<(), SetError> {
    // A built-in's change needs no key: none of its revisions is compared.
    let key = FingerprintKey::from_bytes([0; 32]);
    set_with(
        path,
        provider,
        config,
        base,
        None,
        &Descriptors::new(),
        &key,
    )
}

/// [`set_if`] for a built-in provider or a registered plugin. For a plugin (named
/// `provider`, registered in the file now) `config` is its flat view ([`plugin_config`]),
/// `revision` the view's ([`plugin_revision`], checked against `descriptors`, the
/// descriptors held now) and `base` as for a built-in. Refused, nothing written:
/// `bad_request` for a key that is neither `enabled`, `only` nor a described field (so
/// `command`, `env` and `timeout_seconds` never), a value of the wrong type or outside
/// a choice's choices, or a null config (a plugin is removed by editing the file);
/// `incomplete` for `enabled` with a required text or choice left out or empty;
/// `conflict` for a revision that is not the current one (keyed with `key`, as the view
/// gave it); `not_described` for any other change while the app holds no descriptor
/// for the current registration (its `describe` pending or failed). A change that only
/// turns the plugin off (`enabled` false, nothing else changed) needs no descriptor and
/// no revision. For any provider: `plugins_unsafe` ([`UNSAFE_WRITE`]) while plugins are
/// off, since a save would make the file the app's own and so trust its
/// registrations; `too_large` when the rendered file would be over
/// [`MAX_SETTINGS_BYTES`].
pub fn set_with(
    path: &Path,
    provider: &str,
    config: &Value,
    base: Option<&Value>,
    revision: Option<&str>,
    descriptors: &Descriptors,
    key: &FingerprintKey,
) -> Result<(), SetError> {
    set_resolved(
        path,
        provider,
        config,
        base,
        None,
        revision,
        &|name, _| descriptors.get(name).cloned(),
        key,
    )
}

/// [`set_with`], the plugin's descriptor resolved by `descriptor_of` from its
/// registration as this write reads it, inside the write's lock: a registration whose
/// `describe` has not answered (pending, failed, or reloaded meanwhile) has none, and
/// only turning it off is taken. For a plugin, `base_stored` is the row's `stored` as
/// the form was drawn from it ([`plugin_stored`]): part of the base, compared in the
/// same lock, so a value stored or removed by hand since (which the shown `config` may
/// not tell, a default standing in for an absent value) is a `conflict` too.
#[allow(clippy::too_many_arguments)]
pub fn set_resolved(
    path: &Path,
    provider: &str,
    config: &Value,
    base: Option<&Value>,
    base_stored: Option<&[String]>,
    revision: Option<&str>,
    descriptor_of: &dyn Fn(&str, &PluginSettings) -> Option<PluginDescriptor>,
    key: &FingerprintKey,
) -> Result<(), SetError> {
    let names = provider_names();
    let builtin = names.contains(&provider);
    let unknown = || {
        bad(format!(
            "unknown provider; one of {}, or a registered plugin",
            names.join(", ")
        ))
    };
    if !builtin && !valid_plugin_name(provider) {
        return Err(unknown());
    }
    // The whole read-modify-write is one transaction: in this process under one mutex,
    // and across processes under a lock file beside the settings (the app is single
    // instance, but a second writer must never interleave with it either).
    static SETTINGS_WRITE: std::sync::Mutex<()> = std::sync::Mutex::new(());
    let _in_process = SETTINGS_WRITE.lock().unwrap_or_else(|e| e.into_inner());
    let _across = FileLock::acquire(path).map_err(|e| ("write_failed".to_string(), e))?;
    let loaded = load(path);
    let mut settings = match loaded.settings {
        Ok(s) => s,
        Err(e) => {
            return Err((
                "settings_unreadable".into(),
                format!("the settings file cannot be changed until it is fixed: {e}"),
            ))
        }
    };
    if !builtin && !settings.plugins.contains_key(provider) {
        return Err(unknown());
    }
    // A write would replace the file with one of the app's own, 0600, trusting every
    // registration another user may have put there: nothing is written, for any
    // provider, until the file and its directory are repaired.
    if loaded.plugins_unsafe {
        return Err(("plugins_unsafe".into(), UNSAFE_WRITE.into()));
    }
    if !builtin {
        let described = settings
            .plugins
            .get(provider)
            .and_then(|p| descriptor_of(provider, p));
        change_plugin(
            &mut settings,
            provider,
            config,
            (base, base_stored),
            revision,
            described.as_ref(),
            key,
        )?;
        let text = settings.to_toml();
        // What is written reads back: the walk is the last word on every value.
        Settings::parse(&text).map_err(|e| bad(format!("the new settings: {e}")))?;
        return write_settings(path, &text);
    }
    if let Some(base) = base {
        let d = describe()
            .into_iter()
            .find(|d| d.name == provider)
            .ok_or_else(|| bad("unknown provider"))?;
        let now = shown_config(&settings, &d)
            .map(|(_, _, c)| Value::Object(c))
            .unwrap_or(Value::Null);
        if &now != base {
            return Err((
                "conflict".to_string(),
                format!("{provider} changed since it was read; nothing was written: read it again"),
            ));
        }
    }
    let new = match config {
        Value::Null => Settings::default(),
        Value::Object(o) => {
            let mut o = o.clone();
            if provider == "envsecrets-login"
                && o.get("passphrase_command").and_then(Value::as_str) == Some(KEEP)
            {
                let kept = settings
                    .envsecrets_login
                    .as_ref()
                    .and_then(|p| p.passphrase_command.clone())
                    .ok_or_else(|| {
                        bad("envsecrets-login.passphrase_command: there is no command to keep")
                    })?;
                o.insert("passphrase_command".into(), json!(kept));
            }
            let text = render_table(provider, &o)?;
            Settings::parse(&text).map_err(|e| bad(format!("the new settings: {e}")))?
        }
        _ => return Err(bad("config is not an object or null")),
    };
    if let Some(why) = incomplete(&new) {
        return Err((
            "incomplete".to_string(),
            format!("{provider} cannot be on: {why}"),
        ));
    }
    match provider {
        "ssh-key" => settings.ssh_key = new.ssh_key,
        "github" => settings.github = new.github,
        "api-keys" => settings.api_keys = new.api_keys,
        "envsecrets-login" => settings.envsecrets_login = new.envsecrets_login,
        "files" => settings.files = new.files,
        _ => return Err(unknown()),
    }
    write_settings(path, &settings.to_toml())
}

/// Writes the rendered settings `text` over `path`, unless it is over
/// [`MAX_SETTINGS_BYTES`] (rendering can grow a file: escapes are written out), which
/// [`load`] would then refuse: refused `too_large`, nothing written.
fn write_settings(path: &Path, text: &str) -> Result<(), SetError> {
    if text.len() > MAX_SETTINGS_BYTES {
        return Err((
            "too_large".to_string(),
            "the settings would be larger than 1 MiB written out; nothing was written".to_string(),
        ));
    }
    write(path, text.as_bytes()).map_err(|e| ("write_failed".to_string(), e))
}

/// One field's value from `v` as `f` takes it, or why not (fixed words naming the
/// field's key, which the descriptor wrote, never the value).
fn field_value(
    f: &shed_provision::plugin::PluginField,
    v: &Value,
) -> Result<ConfigValue, SetError> {
    let value = match v {
        Value::Bool(b) => Some(ConfigValue::Switch(*b)),
        Value::String(s) => Some(ConfigValue::Text(s.clone())),
        _ => None,
    };
    value
        .filter(|v| f.accepts(v))
        .ok_or_else(|| bad(format!("{}: not a value this field takes", f.key)))
}

/// `only` from its flat JSON, read by the same walk as the file.
fn plugin_only(name: &str, v: &Value) -> Result<Option<Only>, SetError> {
    let text = format!(
        "[plugins.{name}]\nenabled = false\ncommand = [\"/\"]\nonly = {}\n",
        toml_value(v)?
    );
    let s = Settings::parse(&text).map_err(|e| bad(format!("the new settings: {e}")))?;
    Ok(s.plugins.get(name).and_then(|p| p.only.clone()))
}

/// Applies a plugin's flat `config` to its registration in `settings`: see
/// [`set_with`].
fn change_plugin(
    settings: &mut Settings,
    name: &str,
    config: &Value,
    (base, base_stored): (Option<&Value>, Option<&[String]>),
    revision: Option<&str>,
    d: Option<&PluginDescriptor>,
    key: &FingerprintKey,
) -> Result<(), SetError> {
    let stored = settings.plugins.get(name).expect("registered").clone();
    let o = match config {
        Value::Object(o) => o,
        Value::Null => {
            return Err(bad(
                "a plugin is not removed here: edit delivery.toml to remove its registration",
            ))
        }
        _ => return Err(bad("config is not an object or null")),
    };
    let now = plugin_config(&stored, d);
    if base.is_some_and(|b| *b != Value::Object(now.clone()))
        || base_stored.is_some_and(|b| b != plugin_stored(&stored, d).as_slice())
    {
        return Err((
            "conflict".to_string(),
            format!("{name} changed since it was read; nothing was written: read it again"),
        ));
    }
    let Some(Value::Bool(enabled)) = o.get("enabled") else {
        return Err(bad(format!("{name}.enabled: true or false is required")));
    };
    // Off, and nothing else changed: no descriptor and no revision needed.
    let only_off = !enabled
        && o.keys()
            .chain(now.keys())
            .filter(|k| *k != "enabled")
            .all(|k| o.get(k) == now.get(k));
    let mut next = stored.clone();
    next.enabled = *enabled;
    if !only_off {
        // The revision before the fields: a form drawn from another registration or
        // descriptor is stale (`conflict`, which the view discards and reads again),
        // never judged field by field against the current one.
        if revision != Some(plugin_revision(name, &stored, d, key).as_str()) {
            return Err((
                "conflict".to_string(),
                format!(
                    "{name}'s registration or form changed since it was read; nothing was written: read it again"
                ),
            ));
        }
        for k in o.keys() {
            if k != "enabled" && k != "only" && d.and_then(|d| d.field(k)).is_none() {
                return Err(bad(format!(
                    "{name}: a key that is neither enabled, only nor one of the plugin's fields"
                )));
            }
        }
        // Anything but turning it off needs the descriptor of the registration it is for:
        // with none (its `describe` pending or failed) no field can be judged, and the
        // plugin is not turned on or rescoped unseen.
        let Some(d) = d else {
            return Err((
                "not_described".to_string(),
                format!(
                    "{name} has not described itself, so only turning it off is possible: reload it, then try again"
                ),
            ));
        };
        next.only = match o.get("only") {
            None => None,
            Some(v) => plugin_only(name, v)?,
        };
        {
            // A required text or choice whose effective value is empty is `incomplete`,
            // judged before a choice's values: an empty choice is not a wrong one. A
            // field left out is stored as absent and its effective value is the
            // descriptor's default (the form sends every stored field, so one it leaves
            // out has none stored), which the plugin is not given and applies itself.
            if next.enabled {
                let empty = d.fields.iter().find(|f| {
                    f.required
                        && match o.get(&f.key) {
                            None => {
                                !matches!(&f.default, Some(ConfigValue::Text(t)) if !t.is_empty())
                            }
                            Some(Value::String(s)) => s.is_empty(),
                            Some(_) => false,
                        }
                });
                if let Some(f) = empty {
                    return Err((
                        "incomplete".to_string(),
                        format!("{name} cannot be on: {} is required", f.key),
                    ));
                }
            }
            let mut values = BTreeMap::new();
            for f in &d.fields {
                if let Some(v) = o.get(&f.key) {
                    values.insert(f.key.clone(), field_value(f, v)?);
                }
            }
            next.config = values;
        }
    }
    settings.plugins.insert(name.to_string(), next);
    Ok(())
}

/// What a Check says it runs for the plugin `name` registered as `p`:
/// `plugin:<name>:<registration>` ([`registration_key`], keyed with `key`), so a command
/// changed by hand between the note and the run refuses the Check.
pub fn plugin_run_label(name: &str, p: &PluginSettings, key: &FingerprintKey) -> String {
    format!("plugin:{name}:{}", registration_key(name, p, key))
}

/// One command a Check runs: its label, which the view words (`gh`,
/// `passphrase_command`, [`plugin_run_label`]), and a keyed digest of the command
/// itself (the `gh` program, the passphrase argv, the plugin's registration), so a
/// command replaced under an unchanged label refuses the Check too.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CommandRun {
    pub label: String,
    pub revision: String,
}

/// The command the built-in provider `name` of `s` runs when it is on: `gh` for
/// github, the passphrase command for envsecrets-login (when it has one).
fn builtin_run(s: &Settings, name: &str, key: &FingerprintKey) -> Option<CommandRun> {
    match name {
        "github" => s.github.as_ref().filter(|p| p.enabled).map(|p| CommandRun {
            label: "gh".to_string(),
            revision: keyed(
                key,
                "command gh",
                &[p.gh.as_deref().unwrap_or("gh").as_bytes()],
            ),
        }),
        "envsecrets-login" => s
            .envsecrets_login
            .as_ref()
            .filter(|p| p.enabled)
            .and_then(|p| p.passphrase_command.as_ref())
            .map(|argv| {
                let count = argv.len().to_string();
                let mut parts: Vec<&[u8]> = vec![count.as_bytes()];
                parts.extend(argv.iter().map(|a| a.as_bytes()));
                CommandRun {
                    label: "passphrase_command".to_string(),
                    revision: keyed(key, "command passphrase", &parts),
                }
            }),
        _ => None,
    }
}

/// The commands building an answer from `s` runs on this machine: `gh` (the github
/// provider, when on) and `passphrase_command` (envsecrets-login, when on with a
/// command), then, for a Check of `request` from `server`, each plugin that Check will
/// run ([`plugin_run_label`]), in name order. For a Check, each (built-in or plugin)
/// only when it is let through by its `only` rule exactly as the builder judges it; a
/// Check with no request (`None`) judges no `only` and runs no plugin, so it lists
/// none. What the Credentials view's Check says before it runs, and what
/// `delivery.preview` holds a Check to, label and revision.
pub fn commands_run(
    s: &Settings,
    check: Option<(&str, &Request)>,
    key: &FingerprintKey,
) -> Vec<CommandRun> {
    let passes = |only: Option<&Only>| {
        check.is_none_or(|(server, request)| only.is_none_or(|o| o.matches(server, request)))
    };
    let mut out = Vec::new();
    for (name, only) in [
        ("github", s.github.as_ref().and_then(|p| p.only.as_ref())),
        (
            "envsecrets-login",
            s.envsecrets_login.as_ref().and_then(|p| p.only.as_ref()),
        ),
    ] {
        if let Some(run) = builtin_run(s, name, key).filter(|_| passes(only)) {
            out.push(run);
        }
    }
    if let Some((server, request)) = check {
        out.extend(
            s.plugins
                .iter()
                .filter(|(_, p)| {
                    p.enabled && p.only.as_ref().is_none_or(|o| o.matches(server, request))
                })
                .map(|(name, p)| CommandRun {
                    label: plugin_run_label(name, p, key),
                    revision: registration_key(name, p, key),
                }),
        );
    }
    out
}

/// Why a provider of `s` that is on could deliver nothing, in fixed words, or `None`:
/// the descriptors' required machine fields, and what each provider needs to read
/// anything (the Credentials view's form holds the same rules, so a provider can be
/// turned on only once they are met). A provider that is off may be incomplete.
fn incomplete(s: &Settings) -> Option<&'static str> {
    if s.ssh_key
        .as_ref()
        .is_some_and(|p| p.enabled && p.key_file.is_none())
    {
        return Some("the key file is required");
    }
    if s.api_keys
        .as_ref()
        .is_some_and(|p| p.enabled && !p.craze_providers && p.env_files.is_empty())
    {
        return Some("craze's providers.toml or an env file is required");
    }
    if s.envsecrets_login
        .as_ref()
        .is_some_and(|p| p.enabled && p.passphrase_file.is_none() && p.passphrase_command.is_none())
    {
        return Some("a passphrase file or a passphrase command is required");
    }
    if s.files
        .as_ref()
        .is_some_and(|p| p.enabled && p.files.is_empty())
    {
        return Some("at least one file is required");
    }
    None
}

/// An exclusive `flock` on `<settings>.lock` beside the settings file, held until drop.
struct FileLock(std::fs::File);

impl FileLock {
    fn acquire(settings: &Path) -> Result<FileLock, String> {
        let dir = settings
            .parent()
            .ok_or_else(|| "the settings path has no directory".to_string())?;
        std::fs::create_dir_all(dir).map_err(|e| format!("create {}: {e}", dir.display()))?;
        let name = settings
            .file_name()
            .map(|n| n.to_string_lossy().into_owned())
            .unwrap_or_default();
        let lock = dir.join(format!(".{name}.lock"));
        let f = std::fs::OpenOptions::new()
            .create(true)
            .truncate(false)
            .write(true)
            .mode(0o600)
            .open(&lock)
            .map_err(|e| format!("open {}: {e}", lock.display()))?;
        use std::os::unix::io::AsRawFd as _;
        // SAFETY: `f` owns a live descriptor for the whole call.
        if unsafe { libc::flock(f.as_raw_fd(), libc::LOCK_EX) } != 0 {
            return Err(format!(
                "lock {}: {}",
                lock.display(),
                std::io::Error::last_os_error()
            ));
        }
        Ok(FileLock(f))
    }
}

impl Drop for FileLock {
    fn drop(&mut self) {
        use std::os::unix::io::AsRawFd as _;
        // SAFETY: the descriptor is owned by `self.0` until this returns.
        unsafe { libc::flock(self.0.as_raw_fd(), libc::LOCK_UN) };
    }
}

/// A temporary file of its own beside `path`, created exclusively with mode `0600`:
/// its name is the process, a counter and the clock, and an existing name is never
/// reused or removed.
fn unique_temp(path: &Path) -> Result<(std::path::PathBuf, std::fs::File), String> {
    use std::sync::atomic::{AtomicU64, Ordering};
    static NEXT: AtomicU64 = AtomicU64::new(0);
    let dir = path
        .parent()
        .ok_or_else(|| "the settings path has no directory".to_string())?;
    for _ in 0..16 {
        let nanos = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.subsec_nanos())
            .unwrap_or(0);
        let file_name = path.file_name().unwrap_or_default().to_string_lossy();
        let tmp = dir.join(format!(
            ".{file_name}.{}.{}.{nanos}.tmp",
            std::process::id(),
            NEXT.fetch_add(1, Ordering::Relaxed)
        ));
        match std::fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o600)
            .open(&tmp)
        {
            Ok(f) => return Ok((tmp, f)),
            Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => continue,
            Err(e) => return Err(format!("create {}: {e}", tmp.display())),
        }
    }
    Err("no unique temporary file could be made".into())
}

/// Writes `data` to `path` whole: a temporary file of its own in the same directory,
/// `0600`, synced, renamed into place (the settings file, and each plugin's log).
pub(super) fn write(path: &Path, data: &[u8]) -> Result<(), String> {
    let dir = path
        .parent()
        .ok_or_else(|| "the settings path has no directory".to_string())?;
    std::fs::create_dir_all(dir).map_err(|e| format!("create {}: {e}", dir.display()))?;
    let (tmp, file) = unique_temp(path)?;
    let mut f = file;
    let result = f
        .write_all(data)
        .and_then(|()| f.set_permissions(std::fs::Permissions::from_mode(0o600)))
        .and_then(|()| f.sync_all())
        .and_then(|()| std::fs::rename(&tmp, path));
    if let Err(e) = result {
        let _ = std::fs::remove_file(&tmp);
        return Err(format!("write {}: {e}", path.display()));
    }
    if let Ok(d) = std::fs::File::open(dir) {
        let _ = d.sync_all();
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn k() -> FingerprintKey {
        FingerprintKey::from_bytes([9; 32])
    }

    fn provider<'a>(v: &'a Value, name: &str) -> &'a Value {
        v["providers"]
            .as_array()
            .unwrap()
            .iter()
            .find(|p| p["name"] == name)
            .unwrap()
    }

    /// A provider is written on only when it could deliver: its required fields are
    /// there. Each incomplete one is refused with the fixed class `incomplete` and the
    /// file is left as it was; written off, the same table is accepted.
    #[test]
    fn a_provider_is_written_on_only_when_complete() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("delivery.toml");
        set(&path, "github", &json!({"enabled": true})).unwrap();
        let before = std::fs::read(&path).unwrap();
        for (provider, config, why) in [
            (
                "ssh-key",
                json!({"enabled": true}),
                "the key file is required",
            ),
            (
                "ssh-key",
                json!({"enabled": true, "sign_commits": true}),
                "the key file is required",
            ),
            (
                "api-keys",
                json!({"enabled": true, "craze_providers": false}),
                "craze's providers.toml or an env file is required",
            ),
            (
                "envsecrets-login",
                json!({"enabled": true}),
                "a passphrase file or a passphrase command is required",
            ),
            (
                "files",
                json!({"enabled": true, "file": []}),
                "at least one file is required",
            ),
            (
                "files",
                json!({"enabled": true}),
                "at least one file is required",
            ),
        ] {
            let e = set(&path, provider, &config).unwrap_err();
            assert_eq!(e.0, "incomplete", "{provider} {config}");
            assert_eq!(e.1, format!("{provider} cannot be on: {why}"));
            assert_eq!(
                std::fs::read(&path).unwrap(),
                before,
                "{provider}: nothing written"
            );
            let mut off = config.clone();
            off["enabled"] = json!(false);
            set(&path, provider, &off).unwrap_or_else(|e| panic!("{provider} off: {e:?}"));
            set(&path, provider, &Value::Null).unwrap();
        }
        for (provider, config) in [
            (
                "ssh-key",
                json!({"enabled": true, "key_file": "~/.ssh/id_ed25519"}),
            ),
            ("api-keys", json!({"enabled": true})),
            (
                "api-keys",
                json!({"enabled": true, "craze_providers": false, "env_files": ["~/k.env"]}),
            ),
            (
                "envsecrets-login",
                json!({"enabled": true, "passphrase_file": "~/p"}),
            ),
            (
                "envsecrets-login",
                json!({"enabled": true, "passphrase_command": ["pass", "x"]}),
            ),
            (
                "files",
                json!({"enabled": true, "file": [{"from": "~/a", "to": "a"}]}),
            ),
        ] {
            set(&path, provider, &config).unwrap_or_else(|e| panic!("{provider}: {e:?}"));
        }
    }

    #[test]
    fn the_commands_a_check_runs() {
        let s = |t: &str| Settings::parse(t).unwrap();
        let req = crate::delivery::preview::request_for_target(
            "vz",
            Some("example/widgets"),
            shed_provision::Reason::Create,
            "2999-01-01T00:00:00Z",
        )
        .unwrap();
        let work = Some(("work", &req));
        let labels = |st: &Settings, check: Option<(&str, &Request)>| -> Vec<String> {
            commands_run(st, check, &k())
                .into_iter()
                .map(|c| c.label)
                .collect()
        };
        assert!(labels(&s(""), work).is_empty());
        assert_eq!(labels(&s("[github]\nenabled = true\n"), work), ["gh"]);
        assert!(labels(&s("[github]\nenabled = false\n"), work).is_empty());
        let env = "[envsecrets-login]\nenabled = true\npassphrase_command = [\"pass\"]\n";
        assert_eq!(
            labels(&s(&format!("[github]\nenabled = true\n{env}")), work),
            ["gh", "passphrase_command"]
        );
        let file = "[envsecrets-login]\nenabled = true\npassphrase_file = \"~/p\"\n";
        assert!(labels(&s(file), work).is_empty());
        // Each plugin the Check will run after the built-ins, in name order, labelled
        // with its keyed registration: enabled, and let through by its `only` for this
        // server, backend and repository; none when the Check runs no plugin.
        let plugins = "[github]\nenabled = true\n\
            [plugins.zeta]\nenabled = true\ncommand = [\"/bin/z\"]\n\
            [plugins.alpha]\nenabled = true\ncommand = [\"/bin/a\"]\n\
            [plugins.off]\nenabled = false\ncommand = [\"/bin/o\"]\n\
            [plugins.personal]\nenabled = true\ncommand = [\"/bin/p\"]\nonly = { servers = [\"personal\"] }\n\
            [plugins.remote]\nenabled = true\ncommand = [\"/bin/r\"]\nonly = { backends = [\"remote\"] }\n\
            [plugins.widgets]\nenabled = true\ncommand = [\"/bin/w\"]\nonly = { repos = [\"example/*\"] }\n";
        let st = s(plugins);
        let label = |n: &str| format!("plugin:{n}:{}", registration_key(n, &st.plugins[n], &k()));
        assert_eq!(
            labels(&st, work),
            [
                "gh".to_string(),
                label("alpha"),
                label("widgets"),
                label("zeta")
            ]
        );
        assert_eq!(
            labels(&st, Some(("personal", &req))),
            [
                "gh".to_string(),
                label("alpha"),
                label("personal"),
                label("widgets"),
                label("zeta")
            ]
        );
        assert_eq!(labels(&st, None), ["gh"]);
        // A command edited by hand is another label; one the Check will not run changes
        // nothing.
        let edited = s(&plugins.replace("/bin/a", "/bin/a2"));
        assert_ne!(labels(&edited, work), labels(&st, work));
        let excluded = s(&plugins.replace("/bin/p", "/bin/p2"));
        assert_eq!(
            commands_run(&excluded, work, &k()),
            commands_run(&st, work, &k())
        );
        // The labels are keyed: another machine's key, another label, and no unkeyed
        // digest of the registration is in one.
        let other = FingerprintKey::from_bytes([1; 32]);
        assert_ne!(
            plugin_run_label("alpha", &st.plugins["alpha"], &other),
            label("alpha")
        );
        let unkeyed = st.plugins["alpha"].registration_revision("alpha");
        assert!(!label("alpha").contains(&unkeyed));
    }

    /// A built-in's command is judged by its scope for a Check, as the builder judges it,
    /// and a changed program or argv under the same label changes its revision.
    #[test]
    fn a_builtin_command_is_scoped_and_revisioned() {
        let s = |t: &str| Settings::parse(t).unwrap();
        let req = crate::delivery::preview::request_for_target(
            "vz",
            None,
            shed_provision::Reason::Create,
            "2999-01-01T00:00:00Z",
        )
        .unwrap();
        let gh = |only: &str, prog: &str| {
            s(&format!(
                "[github]\nenabled = true\ngh = \"{prog}\"\n{only}\n\
                 [envsecrets-login]\nenabled = true\npassphrase_command = [\"pass\", \"{prog}\"]\n{only}\n"
            ))
        };
        let personal = gh("only = { servers = [\"personal\"] }", "/bin/gh");
        assert!(commands_run(&personal, Some(("work", &req)), &k()).is_empty());
        let on_work = commands_run(&personal, Some(("personal", &req)), &k());
        assert_eq!(
            on_work.iter().map(|c| c.label.as_str()).collect::<Vec<_>>(),
            ["gh", "passphrase_command"]
        );
        // With no request (everything) no scope is judged.
        assert_eq!(commands_run(&personal, None, &k()).len(), 2);
        // Another program or argv: the same labels, other revisions.
        let other = gh("only = { servers = [\"personal\"] }", "/opt/gh");
        let again = commands_run(&other, Some(("personal", &req)), &k());
        for (a, b) in on_work.iter().zip(&again) {
            assert_eq!(a.label, b.label);
            assert_ne!(a.revision, b.revision, "{}", a.label);
        }
        // The view carries the same run and revision.
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("delivery.toml");
        std::fs::write(
            &path,
            "[github]\nenabled = true\ngh = \"/bin/gh\"\n[envsecrets-login]\nenabled = true\npassphrase_command = [\"pass\", \"/bin/gh\"]\n",
        )
        .unwrap();
        let v = view(&path, &load(&path), &k());
        let runs = commands_run(&load(&path).settings.unwrap(), None, &k());
        assert_eq!(provider(&v, "github")["run"], "gh");
        assert_eq!(
            provider(&v, "github")["run_revision"],
            json!(runs[0].revision)
        );
        assert_eq!(
            provider(&v, "envsecrets-login")["run_revision"],
            json!(runs[1].revision)
        );
        assert_eq!(
            provider(&v, "envsecrets-login")["config"]["passphrase_command"],
            KEEP,
            "no argv in the view"
        );
    }

    #[test]
    fn a_change_round_trips_and_keeps_the_other_providers() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("shed").join("delivery.toml");
        let v = view(&path, &load(&path), &k());
        assert_eq!(v["exists"], false);
        assert_eq!(provider(&v, "github")["configured"], false);

        set(
            &path,
            "github",
            &json!({"enabled": true, "gh": "/opt/gh", "only": {"servers": ["work"], "backends": ["vz"]}}),
        )
        .unwrap();
        set(
            &path,
            "files",
            &json!({"enabled": true, "file": [{"from": "~/.npmrc", "to": ".npmrc"},
                {"from": "~/w.env", "to": ".env", "base": "project", "mode": "0400",
                 "only": {"repos": ["example/*"]}}]}),
        )
        .unwrap();
        assert_eq!(
            std::fs::metadata(&path).unwrap().permissions().mode() & 0o777,
            0o600
        );
        let v = view(&path, &load(&path), &k());
        let gh = provider(&v, "github");
        assert_eq!(gh["enabled"], true);
        assert_eq!(gh["only"], json!({"servers": ["work"], "backends": ["vz"]}));
        assert_eq!(gh["config"]["gh"], "/opt/gh");
        let files = provider(&v, "files");
        assert_eq!(files["config"]["file"][1]["base"], "project");
        assert_eq!(files["config"]["file"][1]["only"]["repos"][0], "example/*");

        // Setting a provider's own view back changes nothing.
        let before = std::fs::read_to_string(&path).unwrap();
        set(&path, "files", &files["config"]).unwrap();
        set(&path, "github", &gh["config"]).unwrap();
        assert_eq!(std::fs::read_to_string(&path).unwrap(), before);

        // Null removes the table.
        set(&path, "github", &Value::Null).unwrap();
        let v = view(&path, &load(&path), &k());
        assert_eq!(provider(&v, "github")["configured"], false);
        assert_eq!(provider(&v, "files")["configured"], true);
    }

    /// `[github] at_gate` and `[[api-keys.gate]]` (plan 045) are written by a change,
    /// shown by the view, and set back from it unchanged; the entries go after the
    /// table's own keys, so `env_files` and `craze_providers` stay the table's.
    #[test]
    fn gate_settings_round_trip_through_the_file() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("delivery.toml");
        set(&path, "github", &json!({"enabled": true, "at_gate": true})).unwrap();
        let keys = json!({"enabled": true, "env_files": ["~/k.env"], "craze_providers": false,
            "gate": [{"variable": "ANTHROPIC_API_KEY"},
                     {"variable": "EXAMPLE_API_KEY", "host": "api.example.test",
                      "header": "Authorization", "scheme": "basic"}]});
        set(&path, "api-keys", &keys).unwrap();
        let text = std::fs::read_to_string(&path).unwrap();
        assert!(text.contains("at_gate = true\n"), "{text}");
        let (head, entries) = text.split_once("[[api-keys.gate]]").unwrap();
        assert!(head.contains("env_files = ") && head.contains("craze_providers = false"));
        assert!(!entries.contains("env_files") && !entries.contains("craze_providers"));
        let s = load(&path).settings.unwrap();
        assert!(s.github.as_ref().unwrap().at_gate);
        assert_eq!(s.api_keys.as_ref().unwrap().gate.len(), 2);
        let v = view(&path, &load(&path), &k());
        let gh = provider(&v, "github");
        let ak = provider(&v, "api-keys");
        assert_eq!(gh["config"]["at_gate"], true);
        assert_eq!(ak["config"]["gate"], keys["gate"]);
        set(&path, "github", &gh["config"]).unwrap();
        set(&path, "api-keys", &ak["config"]).unwrap();
        assert_eq!(std::fs::read_to_string(&path).unwrap(), text);
        // An entry the schema refuses is refused, and nothing is written.
        let mut bad = keys.clone();
        bad["gate"][1]["host"] = json!("*.example.test");
        assert_eq!(set(&path, "api-keys", &bad).unwrap_err().0, "bad_request");
        assert_eq!(std::fs::read_to_string(&path).unwrap(), text);
        // Off, `at_gate` shows false, and the file does not name it (as an app without
        // the gate wrote it); the view set back keeps it so.
        set(&path, "github", &json!({"enabled": true, "at_gate": false})).unwrap();
        let v = view(&path, &load(&path), &k());
        assert_eq!(provider(&v, "github")["config"]["at_gate"], false);
        assert!(!std::fs::read_to_string(&path).unwrap().contains("at_gate"));
        set(&path, "github", &provider(&v, "github")["config"]).unwrap();
        assert!(!std::fs::read_to_string(&path).unwrap().contains("at_gate"));
    }

    /// With a `base`, a write is a compare-and-swap on that provider's table, in the
    /// view's shape: a table changed since the base was read is refused `conflict` and
    /// nothing is written; the current table (or null for a provider not set up) is
    /// written; another provider's change is not compared. No base: as before.
    #[test]
    fn a_base_that_is_not_the_table_now_is_a_conflict_and_writes_nothing() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("delivery.toml");
        set(&path, "github", &json!({"enabled": true})).unwrap();
        let base = provider(&view(&path, &load(&path), &k()), "github")["config"].clone();
        assert_eq!(base["enabled"], true, "{base}");
        // Changed elsewhere after the form read it.
        set(&path, "github", &json!({"enabled": true, "gh": "/opt/gh"})).unwrap();
        let before = std::fs::read_to_string(&path).unwrap();
        let (code, msg) =
            set_if(&path, "github", &json!({"enabled": false}), Some(&base)).unwrap_err();
        assert_eq!(code, "conflict", "{msg}");
        assert_eq!(
            std::fs::read_to_string(&path).unwrap(),
            before,
            "nothing written"
        );
        // A provider not set up has the base null; a table there now is a conflict too.
        let (code, _) = set_if(&path, "github", &Value::Null, Some(&Value::Null)).unwrap_err();
        assert_eq!(code, "conflict");
        assert_eq!(std::fs::read_to_string(&path).unwrap(), before);
        // The table as it is now: written.
        let now = provider(&view(&path, &load(&path), &k()), "github")["config"].clone();
        set_if(&path, "github", &json!({"enabled": false}), Some(&now)).unwrap();
        assert_eq!(
            provider(&view(&path, &load(&path), &k()), "github")["enabled"],
            false
        );
        // Another provider changed meanwhile is not compared; null is "not set up".
        set(&path, "files", &Value::Null).unwrap();
        set_if(
            &path,
            "ssh-key",
            &json!({"enabled": true, "key_file": "~/.ssh/id"}),
            Some(&Value::Null),
        )
        .unwrap();
        // No base: written whatever the table is.
        set_if(&path, "ssh-key", &Value::Null, None).unwrap();
        assert_eq!(
            provider(&view(&path, &load(&path), &k()), "ssh-key")["configured"],
            false
        );
    }

    #[test]
    fn a_change_the_schema_refuses_leaves_the_file_alone_and_quotes_nothing() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("delivery.toml");
        set(
            &path,
            "ssh-key",
            &json!({"enabled": true, "key_file": "~/.ssh/id"}),
        )
        .unwrap();
        let before = std::fs::read_to_string(&path).unwrap();
        for (provider, config) in [
            (
                "ssh-key",
                json!({"enabled": true, "key_file": "relative/SENTINEL"}),
            ),
            ("ssh-key", json!({"enabled": "SENTINEL"})),
            ("ssh-key", json!({"enabled": true, "SENTINEL": 1})),
            ("github", json!({"gh": "gh"})),
            (
                "github",
                json!({"enabled": true, "only": {"backends": ["SENTINEL"]}}),
            ),
            ("github", json!({"enabled": true, "gh": null})),
            ("files", json!({"enabled": true, "file": "SENTINEL"})),
            ("nope", json!({"enabled": true})),
            ("github", json!(["SENTINEL"])),
        ] {
            let (code, msg) = set(&path, provider, &config).unwrap_err();
            assert_eq!(code, "bad_request", "{provider} {config}: {msg}");
            assert!(!msg.contains("SENTINEL"), "{msg}");
        }
        assert_eq!(std::fs::read_to_string(&path).unwrap(), before);
    }

    #[test]
    fn a_passphrase_command_is_never_shown_and_is_kept_by_its_marker() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("delivery.toml");
        let cmd = json!(["printf", "%s", "SENTINEL-CMD a,b", "", "two\nlines"]);
        set(
            &path,
            "envsecrets-login",
            &json!({"enabled": true, "passphrase_command": cmd}),
        )
        .unwrap();
        let v = view(&path, &load(&path), &k());
        assert!(!v.to_string().contains("SENTINEL"), "{v}");
        let p = provider(&v, "envsecrets-login");
        assert_eq!(p["config"]["passphrase_command"], KEEP);
        // The view set back, with another change: the command is kept exactly.
        let mut config = p["config"].clone();
        config["enabled"] = json!(false);
        set(&path, "envsecrets-login", &config).unwrap();
        let stored = load(&path).settings.unwrap();
        let e = stored.envsecrets_login.unwrap();
        assert!(!e.enabled);
        assert_eq!(json!(e.passphrase_command.unwrap()), cmd);
        // A new command replaces it; leaving the key out clears it.
        set(
            &path,
            "envsecrets-login",
            &json!({"enabled": true, "passphrase_command": ["other"]}),
        )
        .unwrap();
        let e = load(&path).settings.unwrap().envsecrets_login.unwrap();
        assert_eq!(e.passphrase_command.unwrap(), vec!["other".to_string()]);
        set(
            &path,
            "envsecrets-login",
            &json!({"enabled": true, "passphrase_file": "~/p"}),
        )
        .unwrap();
        assert!(load(&path)
            .settings
            .unwrap()
            .envsecrets_login
            .unwrap()
            .passphrase_command
            .is_none());
        // The marker with nothing stored is refused, and the file is left alone.
        let before = std::fs::read_to_string(&path).unwrap();
        let (code, msg) = set(
            &path,
            "envsecrets-login",
            &json!({"enabled": true, "passphrase_command": KEEP}),
        )
        .unwrap_err();
        assert_eq!(code, "bad_request", "{msg}");
        assert_eq!(std::fs::read_to_string(&path).unwrap(), before);
    }

    /// Changes made at once to different providers all land: each read-modify-write is
    /// whole, and no writer's temporary file is another's.
    #[test]
    fn concurrent_changes_are_not_lost() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("delivery.toml");
        let configs = [
            ("ssh-key", json!({"enabled": true, "key_file": "~/.ssh/id"})),
            ("github", json!({"enabled": true})),
            ("api-keys", json!({"enabled": false})),
            (
                "envsecrets-login",
                json!({"enabled": true, "passphrase_file": "~/p"}),
            ),
            ("files", json!({"enabled": false})),
        ];
        for _ in 0..5 {
            std::thread::scope(|scope| {
                for (provider, config) in &configs {
                    let path = &path;
                    scope.spawn(move || set(path, provider, config).unwrap());
                }
            });
            let v = view(&path, &load(&path), &k());
            for (name, _) in &configs {
                assert_eq!(provider(&v, name)["configured"], true, "{name}");
            }
            std::fs::remove_file(&path).unwrap();
        }
        let left: Vec<_> = std::fs::read_dir(dir.path())
            .unwrap()
            .map(|e| e.unwrap().file_name().to_string_lossy().into_owned())
            .filter(|n| n.ends_with(".tmp"))
            .collect();
        assert!(left.is_empty(), "{left:?}");
    }

    const PLUGIN: &str = "[plugins.vault]\nenabled = true\ncommand = [\"~/bin/vault\", \"--x\"]\ntimeout_seconds = 30\n\
        [plugins.vault.env]\nVAULT_TOKEN = \"SENTINEL-ENV\"\n\
        [plugins.vault.config]\nvault = \"Dev\"\nold_key = \"gone\"\n";

    fn private(path: &Path, text: &str) {
        std::fs::write(path, text).unwrap();
        std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o600)).unwrap();
    }

    fn chmod(path: &Path, mode: u32) {
        std::fs::set_permissions(path, std::fs::Permissions::from_mode(mode)).unwrap();
    }

    /// The file and its directory are judged on what was opened: with a plugin, a file
    /// or directory others may write turns the plugins off and leaves the built-ins; with
    /// none, the modes are as before. A FIFO does not block the read, and a file over
    /// 1 MiB is refused.
    #[test]
    fn loading_judges_the_file_and_its_directory() {
        let dir = tempfile::tempdir().unwrap();
        let conf = dir.path().join("shed");
        std::fs::create_dir(&conf).unwrap();
        chmod(&conf, 0o700);
        let path = conf.join("delivery.toml");
        let text = format!("[github]\nenabled = true\n{PLUGIN}");
        private(&path, &text);
        let ok = load(&path);
        assert!(!ok.plugins_unsafe);
        assert_eq!(ok.usable().unwrap().plugins.len(), 1);
        for mode in [0o620, 0o602] {
            chmod(&path, mode);
            let l = load(&path);
            assert!(l.plugins_unsafe, "{mode:o}");
            let usable = l.usable().unwrap();
            assert!(usable.plugins.is_empty() && usable.github.is_some());
            assert_eq!(
                l.settings.as_ref().unwrap().plugins.len(),
                1,
                "kept for a write"
            );
            let v = view(&path, &l, &k());
            assert_eq!(v["plugins_unsafe"], PLUGINS_UNSAFE);
            assert_eq!(v["providers"].as_array().unwrap().len(), 5);
        }
        chmod(&path, 0o600);
        chmod(&conf, 0o770);
        assert!(load(&path).plugins_unsafe, "a group-writable directory");
        chmod(&conf, 0o755);
        assert!(
            !load(&path).plugins_unsafe,
            "a directory others may read only"
        );
        // A file with no plugin, writable by its group, loads as today.
        private(&path, "[github]\nenabled = true\n");
        chmod(&path, 0o664);
        let l = load(&path);
        assert!(!l.plugins_unsafe && l.settings.unwrap().github.is_some());
        // A FIFO at the path is refused without blocking.
        std::fs::remove_file(&path).unwrap();
        let c = std::ffi::CString::new(path.to_str().unwrap()).unwrap();
        // SAFETY: a valid C string.
        assert_eq!(unsafe { libc::mkfifo(c.as_ptr(), 0o600) }, 0);
        let started = std::time::Instant::now();
        let l = load(&path);
        assert!(started.elapsed() < std::time::Duration::from_secs(5));
        assert!(l.settings.unwrap_err().contains("not a regular file"));
        std::fs::remove_file(&path).unwrap();
        // Over 1 MiB.
        let mut big = String::from("[github]\nenabled = true\n");
        big.push_str(&"#".repeat(MAX_SETTINGS_BYTES));
        private(&path, &big);
        assert!(load(&path)
            .settings
            .unwrap_err()
            .contains("larger than 1 MiB"));
    }

    /// A `delivery.set` for a built-in keeps every `[plugins.*]` table as it was.
    #[test]
    fn a_builtin_change_keeps_every_plugin() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("delivery.toml");
        let two = format!("{PLUGIN}[plugins.other]\nenabled = false\ncommand = [\"/opt/other\"]\nonly = {{ servers = [\"work\"] }}\n");
        private(&path, &two);
        let before = load(&path).settings.unwrap().plugins;
        set(&path, "github", &json!({"enabled": true})).unwrap();
        set(&path, "files", &json!({"enabled": false})).unwrap();
        let after = load(&path).settings.unwrap();
        assert_eq!(after.plugins, before);
        assert!(after.github.unwrap().enabled);
    }

    /// While plugins are off (the file or its directory can be changed by another user),
    /// no change is written for any provider: a save would make the file the app's own
    /// and so trust its registrations. Repaired, the same change is written.
    #[test]
    fn no_change_is_written_while_plugins_are_off() {
        let dir = tempfile::tempdir().unwrap();
        let conf = dir.path().join("shed");
        std::fs::create_dir(&conf).unwrap();
        chmod(&conf, 0o700);
        let path = conf.join("delivery.toml");
        let text = format!("[github]\nenabled = false\n{PLUGIN}");
        for (file_mode, dir_mode) in [(0o620, 0o700), (0o602, 0o700), (0o600, 0o770)] {
            private(&path, &text);
            chmod(&path, file_mode);
            chmod(&conf, dir_mode);
            let before = std::fs::read(&path).unwrap();
            for (provider, config) in [
                ("github", json!({"enabled": true})),
                ("files", Value::Null),
                ("vault", json!({"enabled": false})),
            ] {
                let e = set(&path, provider, &config).unwrap_err();
                assert_eq!(e, ("plugins_unsafe".to_string(), UNSAFE_WRITE.to_string()));
                assert_eq!(std::fs::read(&path).unwrap(), before, "{provider}");
                let m = std::fs::metadata(&path).unwrap().permissions().mode() & 0o777;
                assert_eq!(m, file_mode, "the mode is not repaired by a save");
            }
            chmod(&conf, 0o700);
        }
        chmod(&path, 0o600);
        set(&path, "github", &json!({"enabled": true})).unwrap();
        assert!(load(&path).settings.unwrap().github.unwrap().enabled);
    }

    /// A save whose rendered file would be over 1 MiB (escapes are written out, so a
    /// file under it can render over it) is refused, and the file left as it was, in
    /// both save paths.
    #[test]
    fn a_save_never_writes_a_file_too_large_to_load() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("delivery.toml");
        // Literal strings of backslashes: about 0.6 MiB as written, twice that rendered.
        let arg = "\\".repeat(2600);
        let args: Vec<String> = (0..15).map(|_| format!("'{arg}'")).collect();
        let mut text = String::new();
        for i in 0..16 {
            text.push_str(&format!(
                "[plugins.p{i}]\nenabled = false\ncommand = [\"/bin/p\", {}]\n",
                args.join(", ")
            ));
        }
        assert!(text.len() < MAX_SETTINGS_BYTES);
        private(&path, &text);
        assert!(load(&path).settings.unwrap().to_toml().len() > MAX_SETTINGS_BYTES);
        let before = std::fs::read(&path).unwrap();
        let e = set(&path, "github", &json!({"enabled": true})).unwrap_err();
        assert_eq!(e.0, "too_large", "{}", e.1);
        let e = set(&path, "p0", &json!({"enabled": false})).unwrap_err();
        assert_eq!(e.0, "too_large", "{}", e.1);
        assert_eq!(std::fs::read(&path).unwrap(), before);
        assert!(load(&path).settings.is_ok());
    }

    fn descriptor() -> PluginDescriptor {
        shed_provision::plugin::parse_describe(
            "vault",
            br#"{"version":1,"title":"Vault","summary":"S","lands":"L","fields":[
                {"key":"vault","kind":"text","title":"Vault","required":true},
                {"key":"tag","kind":"text","title":"Tag","default":"shed"},
                {"key":"scope","kind":"choice","title":"Scope","choices":["all","env only"],"default":"all"},
                {"key":"per_repo","kind":"switch","title":"Per repo","default":false},
                {"key":"mode","kind":"choice","title":"Mode","choices":["a","b"],"required":true}]}"#,
            &shed_provision::plugin::VERSIONS,
        )
        .unwrap()
    }

    fn plugin_view_of(path: &Path, ds: &Descriptors) -> Value {
        provider(&view_with(path, &load(path), ds, &k()), "vault").clone()
    }

    #[test]
    fn a_plugin_is_set_through_its_flat_view() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("delivery.toml");
        private(&path, PLUGIN);
        let ds: Descriptors = [("vault".to_string(), descriptor())].into_iter().collect();
        let v = plugin_view_of(&path, &ds);
        assert_eq!(v["plugin"], true);
        // Stored values, else defaults; the stored key the descriptor lacks is not shown,
        // and nothing of the registration is.
        assert_eq!(
            v["config"],
            json!({"enabled": true, "vault": "Dev", "tag": "shed", "scope": "all", "per_repo": false})
        );
        let shown = v.to_string();
        assert!(!shown.contains("SENTINEL") && !shown.contains("~/bin") && !shown.contains("--x"));
        let rev = v["revision"].as_str().unwrap().to_string();
        let base = v["config"].clone();
        // The view set back, with a change: written to [plugins.vault.config], replacing
        // it, and nothing else of the registration moves.
        let mut config = base.clone();
        config["scope"] = json!("env only");
        config["mode"] = json!("b");
        config["only"] = json!({"servers": ["work"]});
        set_with(&path, "vault", &config, Some(&base), Some(&rev), &ds, &k()).unwrap();
        let s = load(&path).settings.unwrap();
        let p = &s.plugins["vault"];
        assert_eq!(p.command, ["~/bin/vault", "--x"]);
        assert_eq!(p.timeout_seconds, Some(30));
        assert_eq!(p.env["VAULT_TOKEN"], "SENTINEL-ENV");
        assert_eq!(p.only.as_ref().unwrap().servers, Some(vec!["work".into()]));
        assert_eq!(
            p.config.get("old_key"),
            None,
            "a stored key the form lacks goes"
        );
        assert_eq!(p.config["scope"], ConfigValue::Text("env only".into()));
        let v = plugin_view_of(&path, &ds);
        let mut want = config.clone();
        want["only"] = json!({"servers": ["work"]});
        assert_eq!(v["config"], want, "the flat shape round-trips");
        // Set back as shown, nothing changes.
        let text = std::fs::read_to_string(&path).unwrap();
        let rev = v["revision"].as_str().unwrap().to_string();
        set_with(
            &path,
            "vault",
            &v["config"],
            Some(&v["config"]),
            Some(&rev),
            &ds,
            &k(),
        )
        .unwrap();
        assert_eq!(std::fs::read_to_string(&path).unwrap(), text);
    }

    #[test]
    fn a_plugin_set_is_refused_with_the_right_code() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("delivery.toml");
        private(&path, &format!("[files]\nenabled = false\n{PLUGIN}"));
        let ds: Descriptors = [("vault".to_string(), descriptor())].into_iter().collect();
        let v = plugin_view_of(&path, &ds);
        let rev = v["revision"].as_str().unwrap().to_string();
        let good = {
            let mut c = v["config"].clone();
            c["mode"] = json!("a");
            c
        };
        let before = std::fs::read_to_string(&path).unwrap();
        let with = |k: &str, val: Value| {
            let mut c = good.clone();
            c[k] = val;
            c
        };
        let cases: Vec<(Value, Option<&str>, &str)> = vec![
            (
                with("command", json!(["/bin/SENTINEL"])),
                Some(&rev),
                "bad_request",
            ),
            (
                with("env", json!({"A": "SENTINEL"})),
                Some(&rev),
                "bad_request",
            ),
            (with("timeout_seconds", json!(5)), Some(&rev), "bad_request"),
            (with("SENTINEL", json!(1)), Some(&rev), "bad_request"),
            (Value::Null, Some(&rev), "bad_request"),
            (
                with("per_repo", json!("SENTINEL")),
                Some(&rev),
                "bad_request",
            ),
            (with("vault", json!(true)), Some(&rev), "bad_request"),
            (with("scope", json!("SENTINEL")), Some(&rev), "bad_request"),
            (with("vault", Value::Null), Some(&rev), "bad_request"),
            (
                with("enabled", json!("SENTINEL")),
                Some(&rev),
                "bad_request",
            ),
            (with("vault", json!("")), Some(&rev), "incomplete"),
            // A required choice left empty is incomplete, not a wrong choice; an empty
            // choice that is not required is a wrong one.
            (with("mode", json!("")), Some(&rev), "incomplete"),
            (with("mode", json!("SENTINEL")), Some(&rev), "bad_request"),
            (with("scope", json!("")), Some(&rev), "bad_request"),
            (
                {
                    let mut c = good.clone();
                    c.as_object_mut().unwrap().remove("mode");
                    c
                },
                Some(&rev),
                "incomplete",
            ),
            (good.clone(), Some("stale"), "conflict"),
            (good.clone(), None, "conflict"),
        ];
        for (config, revision, code) in &cases {
            let e = set_with(&path, "vault", config, None, *revision, &ds, &k()).unwrap_err();
            assert_eq!(e.0, *code, "{config}: {}", e.1);
            assert!(!e.1.contains("SENTINEL"), "{}", e.1);
            assert_eq!(std::fs::read_to_string(&path).unwrap(), before);
        }
        // A base that is not the view now is a conflict.
        let e = set_with(
            &path,
            "vault",
            &good,
            Some(&json!({"enabled": false})),
            Some(&rev),
            &ds,
            &k(),
        )
        .unwrap_err();
        assert_eq!(e.0, "conflict");
        // A name that is neither a built-in nor registered; the old catch-all is gone, so
        // `files` is untouched by any plugin's set.
        for name in ["nope", "Bad Name", "git-config"] {
            let e = set_with(&path, name, &good, None, Some(&rev), &ds, &k()).unwrap_err();
            assert_eq!(e.0, "bad_request", "{name}");
        }
        // Off, nothing else changed: no descriptor and no revision needed, the config kept.
        let off = json!({"enabled": false});
        set_with(&path, "vault", &off, None, None, &Descriptors::new(), &k()).unwrap();
        let s = load(&path).settings.unwrap();
        assert!(!s.plugins["vault"].enabled);
        assert_eq!(
            s.plugins["vault"].config["vault"],
            ConfigValue::Text("Dev".into())
        );
        assert!(
            s.files.is_some() && !s.files.as_ref().unwrap().enabled,
            "files untouched"
        );
        // Anything else needs the descriptor of the registration: with none (pending or
        // failed), turning it on or rescoping it is refused even under the revision the
        // view gave then.
        let none = Descriptors::new();
        let bare = provider(&view_with(&path, &load(&path), &none, &k()), "vault").clone();
        let bare_rev = bare["revision"].as_str().unwrap().to_string();
        for change in [
            json!({"enabled": true}),
            json!({"enabled": false, "only": {"servers": ["work"]}}),
        ] {
            let e = set_with(
                &path,
                "vault",
                &change,
                Some(&bare["config"]),
                Some(&bare_rev),
                &none,
                &k(),
            )
            .unwrap_err();
            assert_eq!(e.0, "not_described", "{change}");
        }
        assert!(!load(&path).settings.unwrap().plugins["vault"].enabled);
        // The form's own view with enabled false is a turn-off too.
        private(&path, &format!("[files]\nenabled = false\n{PLUGIN}"));
        let mut c = plugin_view_of(&path, &ds)["config"].clone();
        c["enabled"] = json!(false);
        set_with(&path, "vault", &c, None, None, &ds, &k()).unwrap();
        // A command edited by hand since the form was drawn: its revision is stale.
        private(&path, &PLUGIN.replace("~/bin/vault", "~/bin/other"));
        let e = set_with(&path, "vault", &good, None, Some(&rev), &ds, &k()).unwrap_err();
        assert_eq!(e.0, "conflict");
        // While plugins are off, no plugin is set.
        chmod(&path, 0o620);
        let e = set_with(&path, "vault", &off, None, None, &ds, &k()).unwrap_err();
        assert_eq!(e.0, "plugins_unsafe");
    }

    /// A form drawn from one registration and saved after its command was edited by
    /// hand, with no descriptor for the new one yet: the base (`{enabled: false}` both
    /// times) still matches, and the form's field is one the app cannot judge now. The
    /// revision is compared first, so it is a `conflict` (the view discards the form and
    /// reads again), never a `bad_request` that leaves the stale form open.
    #[test]
    fn a_stale_form_is_a_conflict_before_its_fields_are_judged() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("delivery.toml");
        let text = "[plugins.vault]\nenabled = false\ncommand = [\"~/bin/vault\"]\n";
        private(&path, text);
        let d = shed_provision::plugin::parse_describe(
            "vault",
            br#"{"version":1,"title":"Vault","summary":"S","lands":"L","fields":[
                {"key":"vault","kind":"text","title":"Vault","required":true}]}"#,
            &shed_provision::plugin::VERSIONS,
        )
        .unwrap();
        let ds: Descriptors = [("vault".to_string(), d)].into_iter().collect();
        let v = plugin_view_of(&path, &ds);
        assert_eq!(v["config"], json!({"enabled": false}));
        let rev = v["revision"].as_str().unwrap().to_string();
        let base = v["config"].clone();
        // The command edited by hand: a new registration the app has not described.
        private(&path, &text.replace("~/bin/vault", "~/bin/other"));
        let before = std::fs::read_to_string(&path).unwrap();
        let none = Descriptors::new();
        let now = provider(&view_with(&path, &load(&path), &none, &k()), "vault").clone();
        assert_eq!(now["config"], base, "the base still matches");
        for form in [
            json!({"enabled": true, "vault": "Dev"}),
            json!({"enabled": false, "vault": "Dev"}),
        ] {
            let e =
                set_with(&path, "vault", &form, Some(&base), Some(&rev), &none, &k()).unwrap_err();
            assert_eq!(e.0, "conflict", "{form}: {}", e.1);
            assert_eq!(std::fs::read_to_string(&path).unwrap(), before);
        }
        // An unknown key under the current revision is still a bad request.
        let cur = now["revision"].as_str().unwrap().to_string();
        let e = set_with(
            &path,
            "vault",
            &json!({"enabled": true, "vault": "Dev"}),
            Some(&base),
            Some(&cur),
            &none,
            &k(),
        )
        .unwrap_err();
        assert_eq!(e.0, "bad_request", "{}", e.1);
    }

    /// A save that changes only the scope, sent as the form sends it (the stored fields
    /// and the ones the person changed, never a default or an empty value nobody typed),
    /// leaves `[plugins.<name>.config]` exactly as it was.
    #[test]
    fn a_scope_only_save_leaves_the_plugin_config_as_it_was() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("delivery.toml");
        private(
            &path,
            "[plugins.vault]\nenabled = true\ncommand = [\"~/bin/vault\"]\n\
             [plugins.vault.config]\nvault = \"Dev\"\nmode = \"a\"\n",
        );
        let ds: Descriptors = [("vault".to_string(), descriptor())].into_iter().collect();
        let v = plugin_view_of(&path, &ds);
        assert_eq!(v["stored"], json!(["vault", "mode"]));
        // The defaults are shown, and are not stored.
        assert_eq!(v["config"]["tag"], "shed");
        let before = load(&path).settings.unwrap().plugins["vault"]
            .config
            .clone();
        let form =
            json!({"enabled": true, "vault": "Dev", "mode": "a", "only": {"servers": ["work"]}});
        let rev = v["revision"].as_str().unwrap().to_string();
        set_with(
            &path,
            "vault",
            &form,
            Some(&v["config"]),
            Some(&rev),
            &ds,
            &k(),
        )
        .unwrap();
        let s = load(&path).settings.unwrap();
        assert_eq!(s.plugins["vault"].config, before);
        assert_eq!(
            s.plugins["vault"].only.as_ref().unwrap().servers,
            Some(vec!["work".into()])
        );
        assert_eq!(
            plugin_view_of(&path, &ds)["stored"],
            json!(["vault", "mode"])
        );
    }

    /// A value stored by hand while a form is open that leaves the shown `config` as it
    /// was (here a switch set to its default): the form's `stored` is part of its base,
    /// so its save is a `conflict` and cannot drop the edit; without one it is taken.
    #[test]
    fn a_presence_only_edit_is_a_conflict_through_stored() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("delivery.toml");
        let text = "[plugins.vault]\nenabled = true\ncommand = [\"~/bin/vault\"]\n\
                    [plugins.vault.config]\nvault = \"Dev\"\nmode = \"a\"\n";
        private(&path, text);
        let ds: Descriptors = [("vault".to_string(), descriptor())].into_iter().collect();
        let v = plugin_view_of(&path, &ds);
        let stored: Vec<String> = serde_json::from_value(v["stored"].clone()).unwrap();
        let rev = v["revision"].as_str().unwrap().to_string();
        // By hand: per_repo = false, its default, so `config` reads the same.
        private(&path, &format!("{text}per_repo = false\n"));
        let edited = std::fs::read_to_string(&path).unwrap();
        assert_eq!(plugin_view_of(&path, &ds)["config"], v["config"]);
        let form =
            json!({"enabled": true, "vault": "Dev", "mode": "a", "only": {"servers": ["work"]}});
        let set = |base_stored: Option<&[String]>| {
            set_resolved(
                &path,
                "vault",
                &form,
                Some(&v["config"]),
                base_stored,
                Some(&rev),
                &|name, _| ds.get(name).cloned(),
                &k(),
            )
        };
        let e = set(Some(&stored)).unwrap_err();
        assert_eq!(e.0, "conflict", "{}", e.1);
        assert_eq!(std::fs::read_to_string(&path).unwrap(), edited);
        // The form drawn again carries the new `stored`, and saves.
        let now: Vec<String> =
            serde_json::from_value(plugin_view_of(&path, &ds)["stored"].clone()).unwrap();
        assert_eq!(now, ["vault", "per_repo", "mode"]);
        set(Some(&now)).unwrap();
    }

    /// A required field with a default and nothing stored: its effective value is the
    /// default, so an enabled plugin's scope-only save (which leaves it out) is taken and
    /// leaves it absent; one that empties it is `incomplete`.
    #[test]
    fn a_required_default_is_its_effective_value() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("delivery.toml");
        private(
            &path,
            "[plugins.vault]\nenabled = true\ncommand = [\"~/bin/vault\"]\n",
        );
        let d = shed_provision::plugin::parse_describe(
            "vault",
            br#"{"version":1,"title":"Vault","summary":"S","lands":"L","fields":[
                {"key":"vault","kind":"text","title":"Vault","required":true,"default":"Dev"}]}"#,
            &shed_provision::plugin::VERSIONS,
        )
        .unwrap();
        let ds: Descriptors = [("vault".to_string(), d)].into_iter().collect();
        let v = plugin_view_of(&path, &ds);
        assert_eq!(v["stored"], json!([]));
        assert_eq!(v["config"]["vault"], "Dev");
        let rev = v["revision"].as_str().unwrap().to_string();
        let scope = json!({"enabled": true, "only": {"servers": ["work"]}});
        set_with(
            &path,
            "vault",
            &scope,
            Some(&v["config"]),
            Some(&rev),
            &ds,
            &k(),
        )
        .unwrap();
        let s = load(&path).settings.unwrap();
        assert!(
            s.plugins["vault"].config.is_empty(),
            "the default was stored"
        );
        let v = plugin_view_of(&path, &ds);
        let rev = v["revision"].as_str().unwrap().to_string();
        let empty = json!({"enabled": true, "vault": ""});
        let e = set_with(&path, "vault", &empty, None, Some(&rev), &ds, &k()).unwrap_err();
        assert_eq!(e.0, "incomplete");
    }

    #[test]
    fn a_broken_file_is_reported_and_not_overwritten() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("delivery.toml");
        std::fs::write(&path, "[github\nSENTINEL").unwrap();
        let v = view(&path, &load(&path), &k());
        assert!(v["error"].as_str().unwrap().contains("not valid TOML"));
        assert!(!v.to_string().contains("SENTINEL"));
        let (code, _) = set(&path, "github", &json!({"enabled": true})).unwrap_err();
        assert_eq!(code, "settings_unreadable");
        assert_eq!(std::fs::read_to_string(&path).unwrap(), "[github\nSENTINEL");
    }

    /// The schema walk and the descriptors agree on every field: each machine field a
    /// descriptor names, set in a file, is read by the walk, shown by the view under its
    /// key, and set back from the view unchanged; and the view shows nothing else.
    #[test]
    fn the_walk_and_the_descriptors_agree_on_every_field() {
        use shed_provision_providers::FieldKind;
        fn sample(f: &Field) -> Value {
            match f.kind {
                FieldKind::Switch => json!(f.default != Some(FieldDefault::Switch(true))),
                FieldKind::Path => json!("~/x"),
                // A value each field's own rule allows (a gate entry's variable is upper
                // case, its host a host name).
                FieldKind::Text => json!(match (f.choices.last(), f.key) {
                    (Some(c), _) => c,
                    (None, "variable") => "EXAMPLE_API_KEY",
                    (None, "host") => "api.example.test",
                    (None, _) => "x",
                }),
                FieldKind::List if f.entry.is_empty() => json!(["~/a", "~/b"]),
                FieldKind::List => {
                    let mut e = Map::new();
                    for x in f.entry.iter().filter(|x| x.place.on_machine()) {
                        let v = match (x.key, sample(x)) {
                            // The walk takes the machine's two modes.
                            ("mode", _) => json!("0400"),
                            (_, v) => v,
                        };
                        e.insert(x.key.into(), v);
                    }
                    if f.scoped {
                        e.insert("only".into(), json!({"servers": ["work"]}));
                    }
                    json!([e])
                }
                FieldKind::Secret | FieldKind::File => unreachable!("not on a machine"),
            }
        }
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("delivery.toml");
        for d in describe() {
            for f in d.machine_fields() {
                // Off: one field alone need not make the provider complete.
                let config = json!({
                    "enabled": false,
                    "only": {"backends": ["vz"]},
                    f.key: sample(f),
                });
                set(&path, d.name, &config)
                    .unwrap_or_else(|e| panic!("{} {}: {e:?}", d.name, f.key));
                let v = view(&path, &load(&path), &k());
                let p = provider(&v, d.name);
                let shown = p["config"].as_object().unwrap();
                if f.write_only {
                    assert_eq!(shown[f.key], KEEP);
                } else {
                    assert_eq!(shown[f.key], config[f.key], "{} {}", d.name, f.key);
                }
                // Nothing but the provider's own fields, `enabled` and `only`.
                let allowed: Vec<&str> = d
                    .machine_fields()
                    .map(|f| f.key)
                    .chain(["enabled", "only"])
                    .collect();
                assert!(
                    shown.keys().all(|k| allowed.contains(&k.as_str())),
                    "{shown:?}"
                );
                // The view set back changes nothing.
                let before = std::fs::read_to_string(&path).unwrap();
                set(&path, d.name, &p["config"]).unwrap();
                assert_eq!(std::fs::read_to_string(&path).unwrap(), before);
                set(&path, d.name, &Value::Null).unwrap();
            }
        }
        // A key the descriptors do not name is one the walk refuses.
        for d in describe() {
            let (code, _) = set(&path, d.name, &json!({"enabled": true, "nope": 1})).unwrap_err();
            assert_eq!(code, "bad_request");
        }
    }
}
