//! Credential plugins on a machine (plan 042 §4.1, §4.3): a plugin's
//! registration in `delivery.toml` ([`PluginSettings`]), the provider that
//! runs its program for a delivery ([`PluginProvider`]), and its `describe`
//! ([`describe_plugin`]).
//!
//! A plugin is a program the person registered by hand. It runs only when
//! the app knows which server is asking (a delivery, or a Check with a
//! server picked); never past what is left of its call's budget; at most
//! [`PluginLimiter::MAX`] at once when the host shares a [`PluginLimiter`];
//! and only once its program has passed [`Reader::check_program`], checked
//! and started within the run's deadline ([`Reader::run_checked`]). Its
//! problems reach an answer as codes with the app's words
//! ([`shed_provision::plugin::reported`]); its own words (a problem's
//! `detail`) and its stderr go to the host's [`PluginLog`] and nowhere else.
//!
//! There is no `Inputs`/`build` split: a plugin exists on a machine only.

use std::collections::BTreeMap;
use std::fmt;
use std::sync::{Arc, Condvar, Mutex};
use std::time::{Duration, Instant};

use shed_provision::plugin::{
    describe_request, parse_describe, parse_provide, provide_request, refused, revision,
    ConfigValue, PluginDescriptor, RefuseClass, DEFAULT_VERSION, DESCRIBE_MAX_BYTES,
    PROVIDE_MAX_BYTES, VERSIONS,
};
use shed_provision::{
    Command, Context, Contribution, Only, ProblemCode, ProblemDraft, Provider, ReadError, Reader,
    RunError,
};

/// The most plugins one settings file may register.
pub const MAX_PLUGINS: usize = 16;
/// The most arguments of a plugin's `command`, its program included.
pub const MAX_COMMAND: usize = 16;
/// A plugin's run time when its registration sets none.
pub const DEFAULT_TIMEOUT: Duration = Duration::from_secs(15);
/// The longest `timeout_seconds`.
pub const MAX_TIMEOUT_SECONDS: u64 = 120;
/// How long a `describe` may run.
pub const DESCRIBE_TIMEOUT: Duration = Duration::from_secs(5);
/// The most stderr a run keeps (its tail).
pub const MAX_STDERR: usize = 64 << 10;
/// The most variables of `env`.
pub const MAX_ENV: usize = 32;
/// The most stored config keys.
pub const MAX_CONFIG: usize = 32;
/// The longest `env` value.
pub const MAX_ENV_VALUE_BYTES: usize = 8192;

/// `[plugins.<name>]`: one registered plugin.
#[derive(Clone, PartialEq, Eq)]
pub struct PluginSettings {
    /// Whether it delivers (`describe` runs either way).
    pub enabled: bool,
    /// Its argv: the program (absolute, or starting `~/`) and its first
    /// arguments; the verb is added after them.
    pub command: Vec<String>,
    /// Its run time, 1 to 120 seconds, when set.
    pub timeout_seconds: Option<u64>,
    /// Where it delivers.
    pub only: Option<Only>,
    /// Variables set over the app's environment for both verbs.
    pub env: BTreeMap<String, String>,
    /// The form's values, written by the app.
    pub config: BTreeMap<String, ConfigValue>,
}

impl fmt::Debug for PluginSettings {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("PluginSettings")
            .field("enabled", &self.enabled)
            .field("command", &self.command.len())
            .field("timeout_seconds", &self.timeout_seconds)
            .field("only", &self.only)
            .field("env", &self.env.keys().collect::<Vec<_>>())
            .field("config", &self.config.keys().collect::<Vec<_>>())
            .finish()
    }
}

impl PluginSettings {
    /// Its run time: `timeout_seconds`, else [`DEFAULT_TIMEOUT`].
    pub fn timeout(&self) -> Duration {
        self.timeout_seconds
            .map_or(DEFAULT_TIMEOUT, Duration::from_secs)
    }

    /// Its registration revision, as the plugin `name`: a digest of the
    /// name, the argv, `env` and `timeout_seconds`. A hand edit of any of
    /// them makes a new registration (described again, and a form or a
    /// Check drawn from the old one refused).
    pub fn registration_revision(&self, name: &str) -> String {
        let count = self.command.len().to_string();
        let timeout = self
            .timeout_seconds
            .map_or_else(String::new, |t| t.to_string());
        let envs = self.env.len().to_string();
        let mut parts: Vec<&[u8]> = vec![b"registration", name.as_bytes(), count.as_bytes()];
        parts.extend(self.command.iter().map(|a| a.as_bytes()));
        parts.push(envs.as_bytes());
        for (k, v) in &self.env {
            parts.push(k.as_bytes());
            parts.push(v.as_bytes());
        }
        parts.push(timeout.as_bytes());
        revision(&parts)
    }
}

/// Which verb a run was.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Verb {
    /// `describe`.
    Describe,
    /// `provide`.
    Provide,
}

impl Verb {
    /// The verb as the program is given it.
    pub fn as_str(self) -> &'static str {
        match self {
            Verb::Describe => "describe",
            Verb::Provide => "provide",
        }
    }
}

/// How a run ended, for the log.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RunOutcome {
    /// It exited with this status.
    Exited(i32),
    /// A signal ended it.
    Signalled,
    /// It ran past its time and was killed (or never got a slot in time).
    TimedOut,
    /// It wrote more than its stdout bound and was killed.
    OutputTooLarge,
    /// Its program was not found.
    NotFound,
    /// Its program is not one that may run (not absolute, not a regular
    /// file, writable by others, or owned by another user).
    Unsafe,
    /// It could not be started.
    Failed,
}

impl fmt::Display for RunOutcome {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            RunOutcome::Exited(n) => write!(f, "exit status {n}"),
            RunOutcome::Signalled => f.write_str("ended by a signal"),
            RunOutcome::TimedOut => f.write_str("timed out"),
            RunOutcome::OutputTooLarge => f.write_str("printed more than its bound"),
            RunOutcome::NotFound => f.write_str("program not found"),
            RunOutcome::Unsafe => {
                f.write_str("program refused: not a file only its owner may change")
            }
            RunOutcome::Failed => f.write_str("could not be run"),
        }
    }
}

/// One run of a plugin, as its log keeps it.
#[derive(Debug, Clone, Copy)]
pub struct PluginRun<'a> {
    /// The verb.
    pub verb: Verb,
    /// How it ended.
    pub outcome: RunOutcome,
    /// The class of a refused answer, when its answer was refused.
    pub refused: Option<RefuseClass>,
    /// Each problem's `detail`, in order.
    pub details: &'a [String],
    /// Its stderr (the tail the reader kept).
    pub stderr: &'a [u8],
}

/// Where a plugin's runs are kept on the machine: the one place a
/// problem's `detail` and the program's stderr go. A host injects it.
pub trait PluginLog: Send + Sync {
    /// Keeps `run` of the plugin `plugin`. Called on every outcome.
    fn record(&self, plugin: &str, run: &PluginRun<'_>);
}

/// A log that keeps nothing.
#[derive(Debug, Clone, Copy, Default)]
pub struct NoLog;

impl PluginLog for NoLog {
    fn record(&self, _plugin: &str, _run: &PluginRun<'_>) {}
}

/// At most [`PluginLimiter::MAX`] plugin processes at once: a run takes a
/// [`PluginPermit`] before it starts and gives it back when it ends.
#[derive(Debug)]
pub struct PluginLimiter {
    max: usize,
    running: Mutex<usize>,
    freed: Condvar,
}

impl Default for PluginLimiter {
    fn default() -> Self {
        PluginLimiter::new(PluginLimiter::MAX)
    }
}

impl PluginLimiter {
    /// The app's bound.
    pub const MAX: usize = 4;

    /// A limiter of `max` runs at once.
    pub fn new(max: usize) -> PluginLimiter {
        PluginLimiter {
            max: max.max(1),
            running: Mutex::new(0),
            freed: Condvar::new(),
        }
    }

    /// Waits for a slot until `until` (forever with `None`); `None` when the
    /// time ran out first.
    pub fn acquire(self: &Arc<Self>, until: Option<Instant>) -> Option<PluginPermit> {
        let mut n = self.running.lock().unwrap_or_else(|e| e.into_inner());
        while *n >= self.max {
            match until {
                None => n = self.freed.wait(n).unwrap_or_else(|e| e.into_inner()),
                Some(u) => {
                    let left = u.saturating_duration_since(Instant::now());
                    if left.is_zero() {
                        return None;
                    }
                    n = self
                        .freed
                        .wait_timeout(n, left)
                        .unwrap_or_else(|e| e.into_inner())
                        .0;
                }
            }
        }
        *n += 1;
        Some(PluginPermit(self.clone()))
    }

    /// How many runs hold a slot.
    pub fn running(&self) -> usize {
        *self.running.lock().unwrap_or_else(|e| e.into_inner())
    }
}

/// A slot of a [`PluginLimiter`], given back on drop.
#[derive(Debug)]
pub struct PluginPermit(Arc<PluginLimiter>);

impl Drop for PluginPermit {
    fn drop(&mut self) {
        let mut n = self.0.running.lock().unwrap_or_else(|e| e.into_inner());
        *n = n.saturating_sub(1);
        drop(n);
        self.0.freed.notify_one();
    }
}

/// What a host injects into its plugin providers.
#[derive(Clone)]
pub struct PluginOpts {
    /// The person pressed Check: the document says so, and nothing will be
    /// written to a shed.
    pub check: bool,
    /// The plugins' own budget, beside the request's (a Check's 60 s,
    /// shared by all its plugins): a run never outlasts either.
    pub budget: Option<Instant>,
    /// The `deadline` the document carries in place of the request's (a
    /// Check's: the end of its budget).
    pub deadline: Option<String>,
    /// Where runs are kept.
    pub log: Arc<dyn PluginLog>,
    /// The bound on plugin processes at once, shared across the host.
    pub limiter: Option<Arc<PluginLimiter>>,
    /// The version each plugin's `describe` chose, by name; a plugin not
    /// here is spoken to in [`DEFAULT_VERSION`].
    pub versions: BTreeMap<String, u32>,
}

impl Default for PluginOpts {
    fn default() -> Self {
        PluginOpts {
            check: false,
            budget: None,
            deadline: None,
            log: Arc::new(NoLog),
            limiter: None,
            versions: BTreeMap::new(),
        }
    }
}

impl fmt::Debug for PluginOpts {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("PluginOpts")
            .field("check", &self.check)
            .field("budget", &self.budget)
            .field("deadline", &self.deadline)
            .field("limiter", &self.limiter)
            .field("versions", &self.versions)
            .finish_non_exhaustive()
    }
}

/// A registered plugin as a [`Provider`]: its items are named
/// `<name>.<item>` and carry `name` as their provider.
#[derive(Debug, Clone)]
pub struct PluginProvider {
    name: String,
    settings: PluginSettings,
    opts: PluginOpts,
}

impl PluginProvider {
    /// The plugin `name` registered as `settings`, run under `opts`.
    pub fn new(name: impl Into<String>, settings: PluginSettings, opts: PluginOpts) -> Self {
        PluginProvider {
            name: name.into(),
            settings,
            opts,
        }
    }
}

/// The command running `settings`' program with `verb`, or why it may not.
/// The program is `~/`-expanded and must be absolute and round-trip as text
/// (a path that is not UTF-8 after the expansion is refused), so the path
/// the reader checks is the path it starts. It is not checked here: the
/// reader checks it within the run's deadline ([`Reader::run_checked`]).
fn plugin_command(
    settings: &PluginSettings,
    reader: &dyn Reader,
    verb: Verb,
) -> Result<Command, RunOutcome> {
    let program = settings.command.first().ok_or(RunOutcome::Unsafe)?;
    let path = reader.expand(program);
    if !path.is_absolute() {
        return Err(RunOutcome::Unsafe);
    }
    let program = path
        .into_os_string()
        .into_string()
        .map_err(|_| RunOutcome::Unsafe)?;
    let mut c = Command::new(
        program,
        settings
            .command
            .iter()
            .skip(1)
            .cloned()
            .chain(std::iter::once(verb.as_str().to_string())),
    )
    .with_max_stderr(MAX_STDERR);
    for (k, v) in &settings.env {
        c = c.with_env(k, v);
    }
    Ok(c)
}

/// Checks and runs `command` through `reader`: how it ended (a refused
/// program as [`RunOutcome::NotFound`] or [`RunOutcome::Unsafe`], with
/// nothing run) and what it wrote.
fn run_plugin(reader: &dyn Reader, command: &Command) -> (RunOutcome, Vec<u8>, Vec<u8>) {
    match reader.run_checked(command) {
        Ok(run) => (outcome_of(run.status), run.stdout, run.stderr),
        Err(ReadError::NotFound) => (RunOutcome::NotFound, Vec::new(), Vec::new()),
        Err(_) => (RunOutcome::Unsafe, Vec::new(), Vec::new()),
    }
}

/// `command` holding `permit` (a process slot) until its process is gone: the reader
/// that runs it lets go of it at the reap, or the caller when it drops the command.
fn held(command: Command, permit: Option<PluginPermit>) -> Command {
    match permit {
        Some(p) => command.with_hold(p),
        None => command,
    }
}

fn outcome_of(status: Result<Option<i32>, RunError>) -> RunOutcome {
    match status {
        Ok(Some(n)) => RunOutcome::Exited(n),
        Ok(None) => RunOutcome::Signalled,
        Err(RunError::TimedOut) => RunOutcome::TimedOut,
        Err(RunError::OutputTooLarge) => RunOutcome::OutputTooLarge,
        Err(RunError::NotFound) => RunOutcome::NotFound,
        Err(RunError::Failed) => RunOutcome::Failed,
    }
}

/// The problem for a run of `plugin` that ended `outcome` with no answer to
/// read, in fixed words. Every timeout is `timed_out` (the built-ins'
/// `common::run` rule does not apply here).
fn failure(plugin: &str, outcome: RunOutcome) -> ProblemDraft {
    let (code, words) = match outcome {
        RunOutcome::NotFound => (
            ProblemCode::MissingInput,
            "was not run: its program was not found".to_string(),
        ),
        RunOutcome::Unsafe => (
            ProblemCode::MissingInput,
            "was not run: its program must be a file only you (or root) can change".to_string(),
        ),
        RunOutcome::TimedOut => (ProblemCode::TimedOut, "did not answer in time".to_string()),
        RunOutcome::Exited(n) => (
            ProblemCode::CommandFailed,
            format!("exited with status {n}; details are in the plugin's log on this machine"),
        ),
        RunOutcome::Signalled => (
            ProblemCode::CommandFailed,
            "was ended by a signal; details are in the plugin's log on this machine".to_string(),
        ),
        RunOutcome::OutputTooLarge => (
            ProblemCode::CommandFailed,
            "printed more than an answer may hold".to_string(),
        ),
        RunOutcome::Failed => (ProblemCode::CommandFailed, "could not be run".to_string()),
    };
    ProblemDraft::new(code, format!("The plugin {plugin} {words}."))
}

impl Provider for PluginProvider {
    fn name(&self) -> &str {
        &self.name
    }

    fn only(&self) -> Option<&Only> {
        self.settings.only.as_ref()
    }

    /// Runs the program's `provide`. With no server or no request (a
    /// preview of everything) nothing runs and nothing is contributed: the
    /// host reports the plugin as not run.
    fn provide(&self, ctx: &Context<'_>, reader: &dyn Reader) -> Contribution {
        let (Some(server), Some(request)) = (ctx.server, ctx.request) else {
            return Contribution::default();
        };
        let name = self.name.as_str();
        let log = |outcome: RunOutcome,
                   refused: Option<RefuseClass>,
                   details: &[String],
                   stderr: &[u8]| {
            self.opts.log.record(
                name,
                &PluginRun {
                    verb: Verb::Provide,
                    outcome,
                    refused,
                    details,
                    stderr,
                },
            );
        };
        let fail = |outcome: RunOutcome, stderr: &[u8]| {
            log(outcome, None, &[], stderr);
            Contribution {
                problems: vec![failure(name, outcome)],
                ..Contribution::default()
            }
        };
        // One absolute deadline, from here: the slot wait, the program's check, its
        // start and its run all spend it.
        let start = Instant::now();
        let own = start.checked_add(self.settings.timeout());
        let until = [ctx.budget, self.opts.budget, own]
            .into_iter()
            .flatten()
            .min();
        let command = match plugin_command(&self.settings, reader, Verb::Provide) {
            Ok(c) => c,
            Err(o) => return fail(o, &[]),
        };
        let permit = match self.opts.limiter.as_ref().map(|l| l.acquire(until)) {
            Some(None) => return fail(RunOutcome::TimedOut, &[]),
            p => p.flatten(),
        };
        let timeout = match until.map(|u| u.saturating_duration_since(Instant::now())) {
            Some(d) if d.is_zero() => return fail(RunOutcome::TimedOut, &[]),
            Some(d) => d,
            None => self.settings.timeout(),
        };
        let version = self
            .opts
            .versions
            .get(name)
            .copied()
            .unwrap_or(DEFAULT_VERSION);
        let deadline = self.opts.deadline.as_deref().unwrap_or(&request.deadline);
        let stdin = provide_request(
            version,
            &self.settings.config,
            server,
            self.opts.check,
            request,
            deadline,
        );
        let mut command = command
            .with_timeout(timeout)
            .with_max_output(PROVIDE_MAX_BYTES)
            .with_stdin(stdin);
        // The absolute end, carried as it is: time spent building the document is not
        // given back to the run.
        if let Some(u) = until {
            command = command.with_deadline(u);
        }
        let command = held(command, permit);
        let (outcome, stdout, stderr) = run_plugin(reader, &command);
        // The slot bounds processes: the answer is read and logged without it. A
        // reader that returned before its process was gone (or before a late start
        // was killed) keeps the slot until it is.
        drop(command);
        // stdout past its bound is the document over its bound: refused `too_large`,
        // its bytes discarded.
        let parsed = match outcome {
            RunOutcome::OutputTooLarge => Err(RefuseClass::TooLarge),
            RunOutcome::Exited(0) => parse_provide(&stdout, version),
            _ => return fail(outcome, &stderr),
        };
        match parsed {
            Err(class) => {
                log(outcome, Some(class), &[], &stderr);
                Contribution {
                    problems: vec![refused(name, class)],
                    ..Contribution::default()
                }
            }
            Ok(answer) => {
                log(outcome, None, &answer.details(), &stderr);
                answer.into_contribution(name)
            }
        }
    }
}

/// Why a `describe` gave no descriptor: a closed list.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DescribeError {
    /// The run ended without an answer to read.
    Run(RunOutcome),
    /// The answer was refused.
    Refused(RefuseClass),
}

impl DescribeError {
    /// The class a view shows: a refusal's class, or the run's.
    pub fn as_str(self) -> &'static str {
        match self {
            DescribeError::Refused(c) => c.as_str(),
            DescribeError::Run(RunOutcome::Exited(_)) => "exit_status",
            DescribeError::Run(RunOutcome::Signalled) => "signal",
            DescribeError::Run(RunOutcome::TimedOut) => "timed_out",
            DescribeError::Run(RunOutcome::OutputTooLarge) => "too_large",
            DescribeError::Run(RunOutcome::NotFound) => "program_not_found",
            DescribeError::Run(RunOutcome::Unsafe) => "program_unsafe",
            DescribeError::Run(RunOutcome::Failed) => "failed",
        }
    }
}

impl fmt::Display for DescribeError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// Runs the plugin `name`'s `describe` (registered as `settings`, enabled
/// or not) through `reader`, within [`DESCRIBE_TIMEOUT`] from the call (waiting
/// for a slot of `limiter` spends it), and keeps the run in `log`.
pub fn describe_plugin(
    name: &str,
    settings: &PluginSettings,
    reader: &dyn Reader,
    limiter: Option<&Arc<PluginLimiter>>,
    log: &dyn PluginLog,
) -> Result<PluginDescriptor, DescribeError> {
    let record = |outcome: RunOutcome, refused: Option<RefuseClass>, stderr: &[u8]| {
        log.record(
            name,
            &PluginRun {
                verb: Verb::Describe,
                outcome,
                refused,
                details: &[],
                stderr,
            },
        );
    };
    // The describe's time starts now: waiting for a slot, the program's check and
    // its start spend it.
    let deadline = Instant::now() + DESCRIBE_TIMEOUT;
    let command = match plugin_command(settings, reader, Verb::Describe) {
        Ok(c) => c,
        Err(o) => {
            record(o, None, &[]);
            return Err(DescribeError::Run(o));
        }
    };
    let timed_out = || {
        record(RunOutcome::TimedOut, None, &[]);
        Err(DescribeError::Run(RunOutcome::TimedOut))
    };
    let permit = match limiter.map(|l| l.acquire(Some(deadline))) {
        Some(None) => return timed_out(),
        p => p.flatten(),
    };
    let left = deadline.saturating_duration_since(Instant::now());
    if left.is_zero() {
        return timed_out();
    }
    let command = held(
        command
            .with_timeout(left)
            .with_deadline(deadline)
            .with_max_output(DESCRIBE_MAX_BYTES)
            .with_stdin(describe_request(&VERSIONS)),
        permit,
    );
    let (outcome, stdout, stderr) = run_plugin(reader, &command);
    drop(command);
    let parsed = match outcome {
        RunOutcome::OutputTooLarge => Err(RefuseClass::TooLarge),
        RunOutcome::Exited(0) => parse_describe(name, &stdout, &VERSIONS),
        _ => {
            record(outcome, None, &stderr);
            return Err(DescribeError::Run(outcome));
        }
    };
    match parsed {
        Ok(d) => {
            record(outcome, None, &stderr);
            Ok(d)
        }
        Err(c) => {
            record(outcome, Some(c), &stderr);
            Err(DescribeError::Refused(c))
        }
    }
}

#[cfg(test)]
mod tests;
