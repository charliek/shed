//! The [`Reader`]: everything a provider may read, behind one small trait,
//! so this crate has no file or process access of its own. The desktop app
//! gives it the disk and the person's commands; a hosted service can give
//! it a store.

use std::fmt;
use std::path::{Path, PathBuf};
use std::time::Duration;

/// A file as a [`Reader`] read it. Its `Debug` shows the mode and the
/// content's length, never the content.
#[derive(Clone, PartialEq, Eq)]
pub struct FileData {
    /// The whole content.
    pub bytes: Vec<u8>,
    /// The permission bits (`0o600`), so a provider can refuse a secret
    /// file others can read.
    pub mode: u32,
}

impl fmt::Debug for FileData {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("FileData")
            .field("bytes", &format_args!("<{} bytes>", self.bytes.len()))
            .field("mode", &format_args!("{:o}", self.mode))
            .finish()
    }
}

impl FileData {
    /// Whether neither the group nor others may read, write or run it
    /// (`0600` or stricter).
    pub fn owner_only(&self) -> bool {
        self.mode & 0o077 == 0
    }
}

/// Why a file could not be read. It names no path and no content.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ReadError {
    /// There is no such file.
    NotFound,
    /// It is over the limit the provider asked for.
    TooLarge,
    /// It is not a regular file.
    NotAFile,
    /// Permission was refused.
    Denied,
    /// Any other failure.
    Other,
}

impl fmt::Display for ReadError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            ReadError::NotFound => "not found",
            ReadError::TooLarge => "too large",
            ReadError::NotAFile => "not a regular file",
            ReadError::Denied => "permission denied",
            ReadError::Other => "could not be read",
        })
    }
}

impl std::error::Error for ReadError {}

/// A command to run: an explicit argv, never a shell. The [`Reader`]
/// enforces the timeout and the output bounds.
///
/// It is built with [`Command::new`] and the `with_*` methods; its fields
/// may be read and changed, but a struct literal is refused outside this
/// crate (`#[non_exhaustive]`), so a field can be added without breaking a
/// caller. Its `Debug` shows the program's file name, the number of
/// arguments, the length of stdin and the names of `env`: never an
/// argument, a value or stdin, any of which may hold a secret.
#[derive(Clone, PartialEq, Eq)]
#[non_exhaustive]
pub struct Command {
    /// The program: a name the reader looks up, or an absolute path.
    pub program: String,
    /// Its arguments.
    pub args: Vec<String>,
    /// How long it may run before the reader kills it.
    pub timeout: Duration,
    /// An absolute end the caller fixed beforehand (a plugin's run): the reader holds
    /// the run to it as well as to [`Command::timeout`] from its call, whichever comes
    /// first, so time spent between fixing it and the call is not given back.
    pub deadline: Option<std::time::Instant>,
    /// The most bytes of stdout the reader takes, and of stderr too unless
    /// [`Command::max_stderr`] is set.
    pub max_output: usize,
    /// What is written to its stdin, which is then closed. `None` gives it
    /// no stdin at all, as the built-in providers' commands have.
    pub stdin: Option<Vec<u8>>,
    /// Variables set over the environment it inherits, in order.
    pub env: Vec<(String, String)>,
    /// When set, the most bytes of stderr kept: stderr past it is
    /// discarded, keeping its tail, and is never a failure. When unset,
    /// stderr is held to [`Command::max_output`] as stdout is.
    pub max_stderr: Option<usize>,
    /// Something kept until the command's process is gone (a plugin's
    /// process slot): a reader that returns before its process is reaped
    /// takes it ([`Hold::take`]) and lets go of it only at the reap. Not part
    /// of what is run: two commands compare equal whatever they hold.
    pub hold: Hold,
}

/// What a [`Command`] keeps until its process is gone: empty, or one owned
/// guard, taken once (by the reader that reaps the process). Clones share it.
#[derive(Clone, Default)]
pub struct Hold(std::sync::Arc<std::sync::Mutex<Option<Box<dyn std::any::Any + Send>>>>);

impl Hold {
    /// A hold of `guard`.
    pub fn new(guard: impl std::any::Any + Send) -> Hold {
        Hold(std::sync::Arc::new(std::sync::Mutex::new(Some(Box::new(
            guard,
        )))))
    }

    /// The guard, once: whoever takes it keeps it until the process is gone.
    pub fn take(&self) -> Option<Box<dyn std::any::Any + Send>> {
        self.0.lock().unwrap_or_else(|e| e.into_inner()).take()
    }
}

impl PartialEq for Hold {
    fn eq(&self, _: &Hold) -> bool {
        true
    }
}

impl Eq for Hold {}

impl fmt::Debug for Hold {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("Hold(..)")
    }
}

impl Command {
    /// The default bound on a command's run time.
    pub const DEFAULT_TIMEOUT: Duration = Duration::from_secs(10);
    /// The default bound on a command's output.
    pub const DEFAULT_MAX_OUTPUT: usize = 64 << 10;

    /// `program` with `args`, under the default timeout and output bound,
    /// with no stdin and nothing added to the environment.
    pub fn new<I, S>(program: impl Into<String>, args: I) -> Command
    where
        I: IntoIterator<Item = S>,
        S: Into<String>,
    {
        Command {
            program: program.into(),
            args: args.into_iter().map(Into::into).collect(),
            timeout: Command::DEFAULT_TIMEOUT,
            deadline: None,
            max_output: Command::DEFAULT_MAX_OUTPUT,
            stdin: None,
            env: Vec::new(),
            max_stderr: None,
            hold: Hold::default(),
        }
    }

    /// This command keeping `guard` until its process is gone ([`Command::hold`]).
    pub fn with_hold(mut self, guard: impl std::any::Any + Send) -> Command {
        self.hold = Hold::new(guard);
        self
    }

    /// This command under `timeout`.
    pub fn with_timeout(mut self, timeout: Duration) -> Command {
        self.timeout = timeout;
        self
    }

    /// This command held to the absolute `deadline` too ([`Command::deadline`]).
    pub fn with_deadline(mut self, deadline: std::time::Instant) -> Command {
        self.deadline = Some(deadline);
        self
    }

    /// This command with stdout (and stderr, unless it is bounded apart)
    /// held to `max` bytes.
    pub fn with_max_output(mut self, max: usize) -> Command {
        self.max_output = max;
        self
    }

    /// This command with `stdin` written to it, then closed.
    pub fn with_stdin(mut self, stdin: impl Into<Vec<u8>>) -> Command {
        self.stdin = Some(stdin.into());
        self
    }

    /// This command with `name` set to `value` over the inherited
    /// environment.
    pub fn with_env(mut self, name: impl Into<String>, value: impl Into<String>) -> Command {
        self.env.push((name.into(), value.into()));
        self
    }

    /// This command keeping at most the last `max` bytes of stderr.
    pub fn with_max_stderr(mut self, max: usize) -> Command {
        self.max_stderr = Some(max);
        self
    }
}

impl fmt::Debug for Command {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let program = Path::new(&self.program)
            .file_name()
            .map(|n| n.to_string_lossy().into_owned())
            .unwrap_or_default();
        f.debug_struct("Command")
            .field("program", &program)
            .field("args", &self.args.len())
            .field("timeout", &self.timeout)
            .field("deadline", &self.deadline)
            .field("max_output", &self.max_output)
            .field("stdin", &self.stdin.as_ref().map(Vec::len))
            .field(
                "env",
                &self.env.iter().map(|(k, _)| k.as_str()).collect::<Vec<_>>(),
            )
            .field("max_stderr", &self.max_stderr)
            .finish()
    }
}

/// What [`Reader::run_captured`] gives back: how the command ended, and
/// what it wrote, also when it failed or was killed.
#[derive(Clone, PartialEq, Eq)]
pub struct Captured {
    /// Its exit code (`None` when a signal ended it), or why it did not run
    /// to its end.
    pub status: Result<Option<i32>, RunError>,
    /// What it wrote to stdout, up to its bound: nothing to trust unless
    /// the status is a clean exit.
    pub stdout: Vec<u8>,
    /// What it wrote to stderr; with [`Command::max_stderr`], the tail.
    pub stderr: Vec<u8>,
}

impl fmt::Debug for Captured {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Captured")
            .field("status", &self.status)
            .field("stdout", &self.stdout.len())
            .field("stderr", &self.stderr.len())
            .finish()
    }
}

impl From<Result<CommandOutput, RunError>> for Captured {
    fn from(r: Result<CommandOutput, RunError>) -> Captured {
        match r {
            Ok(o) => Captured {
                status: Ok(o.exit_code),
                stdout: o.stdout,
                stderr: o.stderr,
            },
            Err(e) => Captured {
                status: Err(e),
                stdout: Vec::new(),
                stderr: Vec::new(),
            },
        }
    }
}

/// What a command did. Its `Debug` shows the exit code and the lengths of
/// its output, never the output.
#[derive(Clone, PartialEq, Eq)]
pub struct CommandOutput {
    /// Its exit code (`None` when a signal ended it).
    pub exit_code: Option<i32>,
    /// Its standard output.
    pub stdout: Vec<u8>,
    /// Its standard error.
    pub stderr: Vec<u8>,
}

impl fmt::Debug for CommandOutput {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("CommandOutput")
            .field("exit_code", &self.exit_code)
            .field("stdout", &self.stdout.len())
            .field("stderr", &self.stderr.len())
            .finish()
    }
}

impl CommandOutput {
    /// Whether it exited 0.
    pub fn success(&self) -> bool {
        self.exit_code == Some(0)
    }
}

/// Why a command could not be run to its end.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RunError {
    /// The program was not found.
    NotFound,
    /// It ran past its timeout and was killed.
    TimedOut,
    /// It wrote more than its output bound and was killed.
    OutputTooLarge,
    /// It could not be started, or failed some other way.
    Failed,
}

impl fmt::Display for RunError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            RunError::NotFound => "program not found",
            RunError::TimedOut => "timed out",
            RunError::OutputTooLarge => "output too large",
            RunError::Failed => "could not be run",
        })
    }
}

impl std::error::Error for RunError {}

/// What providers read through.
///
/// **Links are followed, on purpose.** Every file a provider reads is in
/// the person's own home or named by their own settings. A link planted
/// there needs write access to that home, and whoever has it can read the
/// files a link would point at directly; meanwhile dotfile managers (stow
/// and the like) link `~/.ssh/...`, `~/.envsecrets/config.yaml` and
/// `~/.craze/...` as a matter of course. Refusing links would break them and
/// protect nothing.
///
/// What a reader of a real disk must do instead, in [`Reader::read_file`]:
///
/// 1. Open the path for reading, without blocking: `O_NONBLOCK` (and
///    `O_NOCTTY`) on the open, so a FIFO or a device at the path cannot
///    stall the open.
/// 2. Check the **opened descriptor** (`fstat`), never the path: it must be
///    a regular file. A FIFO, socket, device or directory is
///    [`ReadError::NotAFile`]. Checking the descriptor leaves no window for
///    the path to be swapped between the check and the read.
/// 3. Read at most `limit` bytes, plus one to tell a file that is too large
///    ([`ReadError::TooLarge`]); never the whole of a larger file.
/// 4. Report the permission bits of that same descriptor.
pub trait Reader {
    /// The person's home directory, absolute: where `~` in a setting
    /// points.
    fn home(&self) -> &Path;

    /// Reads the regular file at `path` (absolute), following links, and
    /// its permission bits, as the trait's documentation requires: the
    /// type checked on the opened descriptor, the open never blocking, and
    /// at most `limit` bytes read. A file over `limit` bytes is
    /// [`ReadError::TooLarge`]; anything but a regular file is
    /// [`ReadError::NotAFile`].
    fn read_file(&self, path: &Path, limit: usize) -> Result<FileData, ReadError>;

    /// Runs `command` with no shell and no stdin, kills it past its timeout
    /// or output bound, and returns what it did. [`Command::stdin`],
    /// [`Command::env`] and [`Command::max_stderr`] are
    /// [`Reader::run_captured`]'s; a reader may ignore them here.
    fn run(&self, command: &Command) -> Result<CommandOutput, RunError>;

    /// Runs `command` with no shell, writing [`Command::stdin`] to it (then
    /// closing it) and setting [`Command::env`] over the inherited
    /// environment, and returns how it ended with what it wrote, **also
    /// when it failed or timed out**. One deadline bounds the whole run,
    /// every pipe included. The default calls [`Reader::run`].
    fn run_captured(&self, command: &Command) -> Captured {
        Captured::from(self.run(command))
    }

    /// Whether `program` (absolute) may be run as a credential plugin's
    /// program: a regular file, owned by the person or by root, that
    /// neither its group nor others may write. Links are followed. The
    /// default refuses every program.
    fn check_program(&self, program: &Path) -> Result<(), ReadError> {
        let _ = program;
        Err(ReadError::Denied)
    }

    /// Holds [`Command::program`] (absolute) to [`Reader::check_program`]
    /// and, when it passes, runs the command as [`Reader::run_captured`]
    /// does: one deadline, [`Command::timeout`] from the call or
    /// [`Command::deadline`] when that is sooner, bounds the check, the start
    /// and the run together, so a check or a start that
    /// does not finish in time is a timeout (`Ok`, with
    /// [`RunError::TimedOut`]). A program refused by the check is `Err`,
    /// and nothing is run. The default checks, then runs, unbounded by the
    /// deadline until the run starts; a reader of a real disk overrides it.
    fn run_checked(&self, command: &Command) -> Result<Captured, ReadError> {
        self.check_program(Path::new(&command.program))?;
        Ok(self.run_captured(command))
    }

    /// The path `path` (absolute) names once every link in it is followed:
    /// which file it is, whatever alias reaches it. `None` when it cannot be
    /// resolved (nothing is there, a link loops) or the reader cannot tell,
    /// which is the default. A caller that keys reads by file treats a path
    /// it cannot resolve as its own, read afresh each time.
    fn resolve(&self, path: &Path) -> Option<PathBuf> {
        let _ = path;
        None
    }

    /// The environment variable `name` of the process whose commands this
    /// reader runs (what they inherit), when set and not empty: so a
    /// provider finds a file where the program it runs would. The default
    /// sees none.
    fn var(&self, name: &str) -> Option<std::ffi::OsString> {
        let _ = name;
        None
    }

    /// `path` with a leading `~` or `~/` put under [`Reader::home`]; any
    /// other path as it is.
    fn expand(&self, path: &str) -> PathBuf {
        if path == "~" {
            self.home().to_path_buf()
        } else if let Some(rest) = path.strip_prefix("~/") {
            self.home().join(rest)
        } else {
            PathBuf::from(path)
        }
    }
}

/// A [`Reader`] that refuses every read and every command: what a host that
/// holds a provider's inputs itself (and reads nothing) passes.
#[derive(Debug, Clone, Copy, Default)]
pub struct NoReader;

impl Reader for NoReader {
    fn home(&self) -> &Path {
        Path::new("/")
    }

    fn read_file(&self, _path: &Path, _limit: usize) -> Result<FileData, ReadError> {
        Err(ReadError::Denied)
    }

    fn run(&self, _command: &Command) -> Result<CommandOutput, RunError> {
        Err(RunError::Failed)
    }
}

/// What one read of a path gave, and the limit it was read under.
type Remembered = (usize, Result<FileData, ReadError>);

/// A [`Reader`] over another for one assembly of an answer: each file is
/// read once, and every later read of it gets what the first got, a failure
/// included. So what one provider inspects (the values `api-keys` marks for
/// the gate, R0) is byte for byte what another delivers (a `files` entry
/// copying the same env file, by the same name or another), even when the
/// file is rewritten, appears or is relinked between the two reads.
///
/// Which file a requested path is, is fixed the first time the path is
/// seen in the assembly: the path [`Reader::resolve`] gives then (so a link
/// and its target are one file), or the path itself when it cannot be
/// resolved. The file is read through that path. Everything else goes to
/// the reader beneath, its own overrides included.
///
/// A later read under a smaller limit gets [`ReadError::TooLarge`] for
/// remembered bytes over it; one under a larger limit than a remembered
/// [`ReadError::TooLarge`] reads again (the first read held no bytes). The
/// bytes live only as long as the assembly.
pub(crate) struct OnceReader<'a> {
    inner: &'a dyn Reader,
    /// Each requested path, and the file it was found to be at first sight.
    ids: std::cell::RefCell<std::collections::HashMap<PathBuf, PathBuf>>,
    /// Each file, and what its first read gave.
    files: std::cell::RefCell<std::collections::HashMap<PathBuf, Remembered>>,
}

impl<'a> OnceReader<'a> {
    /// A reader that reads each file of `inner` once.
    pub(crate) fn new(inner: &'a dyn Reader) -> OnceReader<'a> {
        OnceReader {
            inner,
            ids: Default::default(),
            files: Default::default(),
        }
    }

    /// The file `path` is: fixed at its first sight in this assembly.
    fn identity(&self, path: &Path) -> PathBuf {
        if let Some(id) = self.ids.borrow().get(path) {
            return id.clone();
        }
        let id = self
            .inner
            .resolve(path)
            .unwrap_or_else(|| path.to_path_buf());
        self.ids.borrow_mut().insert(path.to_path_buf(), id.clone());
        id
    }
}

impl Reader for OnceReader<'_> {
    fn home(&self) -> &Path {
        self.inner.home()
    }

    fn read_file(&self, path: &Path, limit: usize) -> Result<FileData, ReadError> {
        let id = self.identity(path);
        let path = id.as_path();
        if let Some((read_under, got)) = self.files.borrow().get(path) {
            match got {
                Ok(f) if f.bytes.len() > limit => return Err(ReadError::TooLarge),
                Ok(f) => return Ok(f.clone()),
                Err(ReadError::TooLarge) if limit > *read_under => {}
                Err(e) => return Err(*e),
            }
        }
        let got = self.inner.read_file(path, limit);
        self.files
            .borrow_mut()
            .insert(path.to_path_buf(), (limit, got.clone()));
        got
    }

    fn run(&self, command: &Command) -> Result<CommandOutput, RunError> {
        self.inner.run(command)
    }

    fn run_captured(&self, command: &Command) -> Captured {
        self.inner.run_captured(command)
    }

    fn check_program(&self, program: &Path) -> Result<(), ReadError> {
        self.inner.check_program(program)
    }

    fn run_checked(&self, command: &Command) -> Result<Captured, ReadError> {
        self.inner.run_checked(command)
    }

    fn resolve(&self, path: &Path) -> Option<PathBuf> {
        self.inner.resolve(path)
    }

    fn var(&self, name: &str) -> Option<std::ffi::OsString> {
        self.inner.var(name)
    }

    fn expand(&self, path: &str) -> PathBuf {
        self.inner.expand(path)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A reader whose files change at every read. `/home/ada/link` is a
    /// link to `/home/ada/.env`; `/home/ada/gone` cannot be resolved.
    struct Rotating(std::cell::Cell<u32>);

    impl Reader for Rotating {
        fn home(&self) -> &Path {
            Path::new("/home/ada")
        }
        fn resolve(&self, path: &Path) -> Option<PathBuf> {
            match path.to_str()? {
                "/home/ada/gone" => None,
                "/home/ada/link" => Some(PathBuf::from("/home/ada/.env")),
                p => Some(PathBuf::from(p)),
            }
        }
        fn read_file(&self, _: &Path, limit: usize) -> Result<FileData, ReadError> {
            let n = self.0.get() + 1;
            self.0.set(n);
            let bytes = format!("read {n} {}", "x".repeat(n as usize)).into_bytes();
            if bytes.len() > limit {
                return Err(ReadError::TooLarge);
            }
            Ok(FileData { bytes, mode: 0o600 })
        }
        fn run(&self, _: &Command) -> Result<CommandOutput, RunError> {
            Err(RunError::Failed)
        }
    }

    /// Every read of one path in one assembly gets the first read's bytes;
    /// a smaller limit is held to them, and only a larger limit than a
    /// remembered "too large" reads again.
    #[test]
    fn a_path_is_read_once() {
        let inner = Rotating(std::cell::Cell::new(0));
        let r = OnceReader::new(&inner);
        let p = r.expand("~/.env");
        assert_eq!(p, Path::new("/home/ada/.env"));
        assert_eq!(r.read_file(&p, 100).unwrap().bytes, b"read 1 x");
        assert_eq!(r.read_file(&p, 100).unwrap().bytes, b"read 1 x");
        assert_eq!(r.read_file(&p, 3), Err(ReadError::TooLarge));
        assert_eq!(inner.0.get(), 1);
        // Another path is its own read.
        assert_eq!(
            r.read_file(Path::new("/home/ada/other"), 5),
            Err(ReadError::TooLarge)
        );
        assert_eq!(
            r.read_file(Path::new("/home/ada/other"), 4),
            Err(ReadError::TooLarge)
        );
        assert_eq!(inner.0.get(), 2);
        assert_eq!(
            r.read_file(Path::new("/home/ada/other"), 100)
                .unwrap()
                .bytes,
            b"read 3 xxx"
        );
        assert_eq!(inner.0.get(), 3);
        // A link and its target are one file: one read.
        let inner = Rotating(std::cell::Cell::new(0));
        let r = OnceReader::new(&inner);
        assert_eq!(
            r.read_file(Path::new("/home/ada/link"), 100).unwrap().bytes,
            b"read 1 x"
        );
        assert_eq!(r.read_file(&p, 100).unwrap().bytes, b"read 1 x");
        assert_eq!(inner.0.get(), 1);
        // A path that cannot be resolved is its own file, read once too.
        let gone = Path::new("/home/ada/gone");
        assert_eq!(r.read_file(gone, 100).unwrap().bytes, b"read 2 xx");
        assert_eq!(r.read_file(gone, 100).unwrap().bytes, b"read 2 xx");
        assert_eq!(inner.0.get(), 2);
    }

    /// A disk the test changes between reads: links and files by path.
    struct Changing {
        links: std::cell::RefCell<std::collections::HashMap<PathBuf, PathBuf>>,
        files: std::cell::RefCell<std::collections::HashMap<PathBuf, Vec<u8>>>,
    }

    impl Changing {
        fn new() -> Changing {
            Changing {
                links: Default::default(),
                files: Default::default(),
            }
        }
        fn link(&self, from: &str, to: &str) {
            self.links
                .borrow_mut()
                .insert(PathBuf::from(from), PathBuf::from(to));
        }
        fn put(&self, at: &str, bytes: &[u8]) {
            self.files
                .borrow_mut()
                .insert(PathBuf::from(at), bytes.to_vec());
        }
        fn follow(&self, path: &Path) -> PathBuf {
            self.links
                .borrow()
                .get(path)
                .cloned()
                .unwrap_or_else(|| path.to_path_buf())
        }
    }

    impl Reader for Changing {
        fn home(&self) -> &Path {
            Path::new("/home/ada")
        }
        fn resolve(&self, path: &Path) -> Option<PathBuf> {
            let at = self.follow(path);
            self.files.borrow().contains_key(&at).then_some(at)
        }
        fn read_file(&self, path: &Path, _limit: usize) -> Result<FileData, ReadError> {
            let at = self.follow(path);
            match self.files.borrow().get(&at) {
                Some(b) => Ok(FileData {
                    bytes: b.clone(),
                    mode: 0o600,
                }),
                None => Err(ReadError::NotFound),
            }
        }
        fn run(&self, _: &Command) -> Result<CommandOutput, RunError> {
            Err(RunError::Failed)
        }
    }

    /// Round 4, R4: a path's file is fixed at its first sight. A file that
    /// appears after a read found nothing is still nothing in that
    /// assembly; a link retargeted after a read still reads as its first
    /// target; a new assembly sees the change.
    #[test]
    fn a_paths_file_is_fixed_at_first_sight() {
        let disk = Changing::new();
        let env = Path::new("/home/ada/.env");
        let r = OnceReader::new(&disk);
        assert_eq!(r.read_file(env, 100), Err(ReadError::NotFound));
        disk.put("/home/ada/.env", b"KEY=new");
        assert_eq!(r.read_file(env, 100), Err(ReadError::NotFound));
        assert_eq!(
            OnceReader::new(&disk).read_file(env, 100).unwrap().bytes,
            b"KEY=new"
        );

        let disk = Changing::new();
        disk.put("/home/ada/a.env", b"KEY=first");
        disk.put("/home/ada/b.env", b"KEY=second");
        disk.link("/home/ada/.env", "/home/ada/a.env");
        let r = OnceReader::new(&disk);
        assert_eq!(r.read_file(env, 100).unwrap().bytes, b"KEY=first");
        disk.link("/home/ada/.env", "/home/ada/b.env");
        assert_eq!(r.read_file(env, 100).unwrap().bytes, b"KEY=first");
        assert_eq!(
            OnceReader::new(&disk).read_file(env, 100).unwrap().bytes,
            b"KEY=second"
        );
    }

    /// File bytes and a command's output show as lengths only: a derived
    /// `Debug` would print the bytes as numbers, which read back as text.
    #[test]
    fn debug_shows_lengths_never_content() {
        const SENTINEL: &[u8] = b"SENTINEL-value";
        let numbers = format!("{SENTINEL:?}");
        let numbers = numbers.trim_matches(|c| c == '[' || c == ']');
        let f = FileData {
            bytes: SENTINEL.to_vec(),
            mode: 0o600,
        };
        let o = CommandOutput {
            exit_code: Some(0),
            stdout: SENTINEL.to_vec(),
            stderr: b"SENTINEL-err".to_vec(),
        };
        for d in [
            format!("{f:?}"),
            format!("{f:#?}"),
            format!("{o:?}"),
            format!("{o:#?}"),
        ] {
            assert!(!d.contains("SENTINEL") && !d.contains(numbers), "{d}");
        }
        assert!(format!("{f:?}").contains("<14 bytes>"), "{f:?}");
        assert!(format!("{f:?}").contains("600"), "{f:?}");
        let d = format!("{o:?}");
        assert!(
            d.contains("Some(0)") && d.contains("stdout: 14") && d.contains("stderr: 12"),
            "{d}"
        );
    }
}
