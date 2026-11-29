//! Credential plugins in the desktop (plan 042 §4.4, §4.5): the descriptor cache and
//! the background `describe`, the shared limit on plugin processes, and each plugin's
//! log on this machine.
//!
//! * **Describing.** [`PluginHost::refresh`] starts a `describe` in the background for
//!   every registered plugin (enabled or not) whose current registration has no entry,
//!   and never waits. An entry is keyed by the plugin's name and holds the
//!   registration revision it was drawn for, so a hand edit of the command, `env` or
//!   `timeout_seconds` is a new registration, described again. Nothing is described
//!   while plugins are off ([`super::settings_file::Loaded::plugins_unsafe`]), and
//!   `describe` is never on the delivery path.
//! * **Limits.** One [`PluginLimiter`] of [`PluginLimiter::MAX`] is shared by every
//!   `describe` and every `provide` of the app.
//! * **The log.** [`FileLog`] writes `<dir>/<name>.log` (the directory `0700`, the file
//!   `0600`) for every run, whatever its outcome: the time, the verb, how it ended, the
//!   class of a refused answer, each problem's `detail` and the last 16 KiB of stderr.
//!   Each run replaces the file through a temporary file and a rename; of two runs at
//!   once, the last to finish is kept. Nothing in it goes anywhere else.

use std::collections::BTreeMap;
use std::os::unix::fs::PermissionsExt;
use std::path::PathBuf;
use std::sync::{Arc, Mutex};

use serde_json::{json, Value};
use shed_provision::FingerprintKey;
use shed_provision_providers::plugin::{
    describe_plugin, DescribeError, PluginLimiter, PluginLog, PluginRun,
};
use shed_provision_providers::{describe, PluginOpts, PluginSettings, Settings};

use super::reader::DiskReader;
use super::settings_file::{plugin_revision, Descriptors, Loaded};

/// How much of a run's stderr its log keeps: the tail.
pub const LOG_STDERR_BYTES: usize = 16 << 10;

/// What [`PluginHost`] knows of one plugin's `describe`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Described {
    /// Running, or waiting for a slot.
    Pending,
    /// Its descriptor.
    Ok(shed_provision::plugin::PluginDescriptor),
    /// Why it gave none.
    Failed(DescribeError),
}

#[derive(Debug, Clone)]
struct Entry {
    /// The registration revision it is for.
    registration: String,
    /// Which run made it: a reload starts a new one, and an older run's result is
    /// dropped.
    run: u64,
    state: Described,
}

/// The descriptor cache, the shared limiter and the log of the app's plugins.
pub struct PluginHost {
    reader: DiskReader,
    limiter: Arc<PluginLimiter>,
    log: Arc<FileLog>,
    cache: Mutex<BTreeMap<String, Entry>>,
    runs: std::sync::atomic::AtomicU64,
    /// Held by a settings write from its reading of a plugin's descriptor to its commit,
    /// and by a Reload while it drops one, so neither interleaves with the other.
    commit: Mutex<()>,
    /// What every digest that leaves the runtime is keyed with (revisions, a Check's
    /// run labels): the machine's fingerprint key.
    key: FingerprintKey,
}

/// A key of this process's own, for when the fingerprint key cannot be read: random,
/// from the standard library's randomly seeded hasher, and never kept.
pub fn process_key() -> FingerprintKey {
    use std::hash::{BuildHasher, Hasher};
    let state = std::collections::hash_map::RandomState::new();
    let mut bytes = [0u8; 32];
    for (i, chunk) in bytes.chunks_mut(8).enumerate() {
        let mut h = state.build_hasher();
        h.write_usize(i);
        chunk.copy_from_slice(&h.finish().to_le_bytes());
    }
    FingerprintKey::from_bytes(bytes)
}

impl std::fmt::Debug for PluginHost {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("PluginHost")
            .field("log", &self.log.dir)
            .finish_non_exhaustive()
    }
}

impl PluginHost {
    /// A host running plugins through `reader` (whose cancel, at the app's shutdown,
    /// kills them too), keeping their logs in `log_dir`, and keying every revision it
    /// shows with `key` (the fingerprint key).
    pub fn new(reader: DiskReader, log_dir: PathBuf, key: FingerprintKey) -> Arc<PluginHost> {
        Arc::new(PluginHost {
            reader,
            limiter: Arc::new(PluginLimiter::default()),
            log: Arc::new(FileLog::new(log_dir)),
            cache: Mutex::new(BTreeMap::new()),
            runs: std::sync::atomic::AtomicU64::new(0),
            commit: Mutex::new(()),
            key,
        })
    }

    /// The key every revision and run label this host's runtime shows is keyed with.
    pub fn revision_key(&self) -> &FingerprintKey {
        &self.key
    }

    fn cache(&self) -> std::sync::MutexGuard<'_, BTreeMap<String, Entry>> {
        self.cache.lock().unwrap_or_else(|e| e.into_inner())
    }

    /// The limiter every plugin run of the app shares.
    pub fn limiter(&self) -> &Arc<PluginLimiter> {
        &self.limiter
    }

    /// Where the plugin `name`'s log is.
    pub fn log_path(&self, name: &str) -> PathBuf {
        self.log.path(name)
    }

    /// Starts, in the background, a `describe` for each plugin `loaded` registers whose
    /// current registration has no entry, and forgets the entries of plugins it no
    /// longer registers. Never waits. Nothing runs while plugins are off.
    pub fn refresh(self: &Arc<Self>, loaded: &Loaded) {
        let Some(plugins) = loaded.plugins() else {
            return;
        };
        let mut cache = self.cache();
        cache.retain(|name, _| plugins.contains_key(name));
        for (name, p) in plugins {
            let registration = p.registration_revision(name);
            if cache
                .get(name)
                .is_some_and(|e| e.registration == registration)
            {
                continue;
            }
            self.start(&mut cache, name, p, registration);
        }
    }

    /// Drops the plugin `name`'s entry and starts its `describe` again; `false` when
    /// `loaded` registers no such plugin (or plugins are off).
    pub fn reload(self: &Arc<Self>, loaded: &Loaded, name: &str) -> bool {
        let Some(p) = loaded.plugins().and_then(|ps| ps.get(name)) else {
            return false;
        };
        // Not while a settings write is judging a change by the descriptor it drops.
        let _commit = self.commit();
        let mut cache = self.cache();
        cache.remove(name);
        self.start(&mut cache, name, p, p.registration_revision(name));
        true
    }

    fn start(
        self: &Arc<Self>,
        cache: &mut BTreeMap<String, Entry>,
        name: &str,
        p: &PluginSettings,
        registration: String,
    ) {
        let run = self.runs.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        cache.insert(
            name.to_string(),
            Entry {
                registration,
                run,
                state: Described::Pending,
            },
        );
        let (host, name, p) = (self.clone(), name.to_string(), p.clone());
        std::thread::spawn(move || {
            let state = match describe_plugin(
                &name,
                &p,
                &host.reader,
                Some(&host.limiter),
                host.log.as_ref(),
            ) {
                Ok(d) => Described::Ok(d),
                Err(e) => Described::Failed(e),
            };
            let mut cache = host.cache();
            // Each run is unique: a reload or a new registration replaced the entry
            // with a later one, whose result this one never overwrites.
            if let Some(e) = cache.get_mut(&name).filter(|e| e.run == run) {
                e.state = state;
            }
        });
    }

    /// The settings-write lock ([`Self::reload`] takes it too): a write holds it from
    /// reading a descriptor to its commit.
    pub fn commit(&self) -> std::sync::MutexGuard<'_, ()> {
        self.commit.lock().unwrap_or_else(|e| e.into_inner())
    }

    /// The descriptor held for the plugin `name` registered as `p` now, when its
    /// `describe` answered for this registration.
    pub fn descriptor(
        &self,
        name: &str,
        p: &PluginSettings,
    ) -> Option<shed_provision::plugin::PluginDescriptor> {
        match self.described(name, p) {
            Some(Described::Ok(d)) => Some(d),
            _ => None,
        }
    }

    /// What is known of the plugin `name` registered as `p`: `None` when no `describe`
    /// was started for this registration.
    pub fn described(&self, name: &str, p: &PluginSettings) -> Option<Described> {
        let registration = p.registration_revision(name);
        self.cache()
            .get(name)
            .filter(|e| e.registration == registration)
            .map(|e| e.state.clone())
    }

    /// The descriptors held for `settings`' plugins, each for its current registration.
    pub fn descriptors(&self, settings: &Settings) -> Descriptors {
        self.descriptors_of(&settings.plugins)
    }

    /// The descriptors held for the plugins `loaded` may describe and run (none while
    /// plugins are off).
    pub fn loaded_descriptors(&self, loaded: &Loaded) -> Descriptors {
        loaded
            .plugins()
            .map(|ps| self.descriptors_of(ps))
            .unwrap_or_default()
    }

    fn descriptors_of(&self, plugins: &BTreeMap<String, PluginSettings>) -> Descriptors {
        plugins
            .iter()
            .filter_map(|(name, p)| match self.described(name, p) {
                Some(Described::Ok(d)) => Some((name.clone(), d)),
                _ => None,
            })
            .collect()
    }

    /// The options `settings`' plugins run under for a delivery: this host's log and
    /// limiter, and each one's described version.
    pub fn opts(&self, settings: &Settings) -> PluginOpts {
        let cache = self.cache();
        let versions = settings
            .plugins
            .iter()
            .filter_map(|(name, p)| match cache.get(name) {
                Some(Entry {
                    registration,
                    state: Described::Ok(d),
                    ..
                }) if *registration == p.registration_revision(name) => {
                    Some((name.clone(), d.version))
                }
                _ => None,
            })
            .collect();
        PluginOpts {
            log: self.log.clone(),
            limiter: Some(self.limiter.clone()),
            versions,
            ..PluginOpts::default()
        }
    }

    /// `delivery.describe`, never waiting for a plugin: the five built-in descriptors,
    /// then one entry per registered plugin in name order, each with
    /// `plugin: {state: ok | pending | failed, error?, revision?}`. A pending or failed
    /// entry has the plugin's name as its title and no fields. Starts the `describe`s
    /// the cache lacks ([`Self::refresh`]). While plugins are off none is listed and
    /// `plugins_unsafe` says why.
    pub fn describe_view(self: &Arc<Self>, loaded: &Loaded) -> Value {
        self.refresh(loaded);
        let mut providers: Vec<Value> = describe()
            .iter()
            .filter_map(|d| serde_json::to_value(d).ok())
            .collect();
        for (name, p) in loaded.plugins().into_iter().flatten() {
            let state = self.described(name, p).unwrap_or(Described::Pending);
            // A pending or failed entry: the plugin's name as its title, and no fields.
            let placeholder = |plugin: Value| {
                json!({
                    "name": name, "title": name, "summary": "", "lands": "", "fields": [],
                    "plugin": plugin,
                })
            };
            let entry = match &state {
                Described::Ok(d) => {
                    let mut v = serde_json::to_value(d).unwrap_or_else(|_| json!({}));
                    v["plugin"] = json!({
                        "state": "ok",
                        "revision": plugin_revision(name, p, Some(d), &self.key),
                    });
                    v
                }
                Described::Pending => placeholder(json!({
                    "state": "pending",
                    "revision": plugin_revision(name, p, None, &self.key),
                })),
                Described::Failed(e) => placeholder(json!({
                    "state": "failed",
                    "error": e.as_str(),
                    "revision": plugin_revision(name, p, None, &self.key),
                })),
            };
            providers.push(entry);
        }
        json!({
            "providers": providers,
            "plugins_unsafe": loaded.unsafe_words(),
        })
    }
}

/// Each plugin's log on this machine: `<dir>/<name>.log`.
#[derive(Debug)]
pub struct FileLog {
    dir: PathBuf,
}

impl FileLog {
    /// A log under `dir`.
    pub fn new(dir: impl Into<PathBuf>) -> FileLog {
        FileLog { dir: dir.into() }
    }

    /// The plugin `name`'s log file.
    pub fn path(&self, name: &str) -> PathBuf {
        self.dir.join(format!("{name}.log"))
    }

    fn text(run: &PluginRun<'_>) -> String {
        let mut out = format!(
            "time: {}\nverb: {}\noutcome: {}\n",
            shed_source::time::now_rfc3339(),
            run.verb.as_str(),
            run.outcome
        );
        if let Some(c) = run.refused {
            out.push_str(&format!("refused: {c}\n"));
        }
        for d in run.details {
            out.push_str(&format!("detail: {d}\n"));
        }
        let tail = &run.stderr[run.stderr.len().saturating_sub(LOG_STDERR_BYTES)..];
        out.push_str(&format!("stderr (the last {} bytes):\n", tail.len()));
        out.push_str(&String::from_utf8_lossy(tail));
        if !tail.is_empty() && !tail.ends_with(b"\n") {
            out.push('\n');
        }
        out
    }

    fn write(&self, name: &str, text: &str) -> Result<(), String> {
        std::fs::create_dir_all(&self.dir)
            .and_then(|()| {
                std::fs::set_permissions(&self.dir, std::fs::Permissions::from_mode(0o700))
            })
            .map_err(|e| e.to_string())?;
        super::settings_file::write(&self.path(name), text.as_bytes())
    }
}

impl PluginLog for FileLog {
    fn record(&self, plugin: &str, run: &PluginRun<'_>) {
        // A log that cannot be written loses this run's record; it never says why
        // anywhere a server or the view could see.
        let _ = self.write(plugin, &FileLog::text(run));
    }
}

#[cfg(test)]
mod tests;
