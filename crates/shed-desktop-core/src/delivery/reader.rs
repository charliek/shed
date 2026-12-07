//! The disk [`Reader`] the providers read through: the person's files and commands,
//! exactly as `shed_provision::Reader`'s documentation requires.
//!
//! * A file is opened non-blocking (`O_NONBLOCK | O_NOCTTY`), following links; the
//!   OPENED descriptor is checked to be a regular file (`fstat`), and at most `limit`
//!   bytes (plus one, to tell a file that is too large) are read from it. Its mode is
//!   that same descriptor's.
//! * A command is an explicit argv, run with no shell, no stdin, in a process group of
//!   its own; it is killed (the whole group) past its timeout or once either of its
//!   outputs passes the bound. A bare program name is looked up on the `PATH` the reader
//!   was given (the app's own), an absolute path is run as it is, and anything else is
//!   refused.
//! * A plugin's run (`run_captured`) writes its stdin and reads both outputs from one
//!   `poll` loop under one deadline, kills the leader and its group at the deadline or
//!   past the stdout bound, reads what is left for at most [`DRAIN_AFTER_EXIT`] (never
//!   past the deadline) once the program exits,
//!   and returns what it read whatever the outcome. `check_program` holds the program
//!   to a regular file owned by the person or root that its group and others cannot
//!   write; `run_checked` makes the check and the start on a helper thread under the
//!   run's one deadline (a program on a mount that does not answer cannot hold the
//!   run), never holding the shared registry's lock across the spawn. The check and
//!   the spawn are still two steps on the same path, and an interpreter is not checked.
//! * **Cancellation.** Every running command's process group is registered with the
//!   reader's [`Children`] (shared by its clones). [`DiskReader::cancel`] (the app's
//!   shutdown) refuses every later command, kills every registered group, and waits,
//!   bounded, until each has been reaped: a quit leaves no provider command behind.

use std::collections::HashSet;
use std::ffi::OsString;
use std::fs::File;
use std::io::Read;
use std::os::unix::fs::{OpenOptionsExt, PermissionsExt};
use std::os::unix::process::CommandExt;
use std::path::{Path, PathBuf};
use std::process::Stdio;
use std::sync::{mpsc, Arc, Condvar, Mutex};
use std::time::Duration;

use shed_provision::{Captured, Command, CommandOutput, FileData, ReadError, Reader, RunError};

/// The commands a reader (and its clones) is running: their process groups, and
/// whether the reader was cancelled.
#[derive(Debug, Default)]
pub struct Children {
    state: Mutex<ChildState>,
    reaped: Condvar,
    /// [`ChildState::cancelled`], readable without the lock (a run's return path never
    /// waits on a spawn that holds it).
    cancelled: std::sync::atomic::AtomicBool,
}

#[derive(Debug, Default)]
struct ChildState {
    cancelled: bool,
    running: HashSet<libc::pid_t>,
    /// Plugin spawns under way (a supervised start's `spawn` has not returned): a
    /// cancel waits for them too, and the process each makes is registered as the
    /// spawn ends, under this lock, so a cancel sees it pending or running.
    pending: usize,
}

impl Children {
    fn lock(&self) -> std::sync::MutexGuard<'_, ChildState> {
        self.state.lock().unwrap_or_else(|e| e.into_inner())
    }

    /// Whether [`Self::cancel`] was called, without taking the lock.
    fn is_cancelled(&self) -> bool {
        self.cancelled.load(std::sync::atomic::Ordering::SeqCst)
    }

    /// Refuses every later command, kills every running command's process group, and
    /// waits up to `bound` until each has been reaped, and until every plugin spawn
    /// under way has ended and what it made has been killed and reaped (its helper does
    /// that once it sees the cancel); `true` when all were.
    ///
    /// The residual: a spawn still blocked past `bound` (a program on a mount that does
    /// not answer) is not waited for; should it make a process after the app has
    /// exited, nothing is left to kill it.
    pub fn cancel(&self, bound: Duration) -> bool {
        let mut st = self.lock();
        st.cancelled = true;
        self.cancelled
            .store(true, std::sync::atomic::Ordering::SeqCst);
        for pid in &st.running {
            kill_unreaped(*pid);
        }
        let (st, _) = self
            .reaped
            .wait_timeout_while(st, bound, |st| !st.running.is_empty() || st.pending > 0)
            .unwrap_or_else(|e| e.into_inner());
        st.running.is_empty() && st.pending == 0
    }

    /// How many commands are running.
    pub fn running(&self) -> usize {
        self.lock().running.len()
    }

    /// Kills `pid`'s process group if `pid` is still registered: registered means not
    /// yet reaped (only [`Self::finish`] reaps, under this lock), so the group id cannot
    /// have been reused.
    fn kill_group(&self, pid: libc::pid_t) {
        let st = self.lock();
        if st.running.contains(&pid) {
            kill_unreaped(pid);
        }
    }

    /// Called once `pid` has exited (seen, not reaped): under the lock, kills whatever
    /// it left in its group, reaps it, and unregisters it. The wait status, or `None`
    /// when it could not be reaped. With `mark` (a run's own [`Reaped`]), the reap is
    /// done under that run's lock too and marked there, so the run can signal its
    /// leader without this lock and never a reused id.
    fn finish(&self, pid: libc::pid_t, mark: Option<&Reaped>) -> Option<libc::c_int> {
        let mut st = self.lock();
        let mut marked = mark.map(Reaped::lock);
        let mut status: libc::c_int = 0;
        // SAFETY: plain syscalls on our own unreaped child; it has exited, so `waitpid`
        // returns at once.
        let reaped = unsafe {
            libc::kill(-pid, libc::SIGKILL);
            loop {
                let r = libc::waitpid(pid, &mut status, 0);
                if r == -1 && std::io::Error::last_os_error().raw_os_error() == Some(libc::EINTR) {
                    continue;
                }
                break r == pid;
            }
        };
        if let Some(m) = marked.as_mut() {
            **m = true;
        }
        drop(marked);
        st.running.remove(&pid);
        drop(st);
        self.reaped.notify_all();
        reaped.then_some(status)
    }
}

/// One `run_captured`'s own record of whether its leader was reaped, under a lock of its
/// own: the run kills its leader and group under this lock alone (never the shared
/// one, which a spawn may hold), and the reap marks it under the same lock.
#[derive(Debug, Default)]
struct Reaped(Mutex<bool>);

impl Reaped {
    fn lock(&self) -> std::sync::MutexGuard<'_, bool> {
        self.0.lock().unwrap_or_else(|e| e.into_inner())
    }

    /// Kills `pid` and its group unless it was reaped (so neither id can be reused).
    fn kill(&self, pid: libc::pid_t) {
        let reaped = self.lock();
        if !*reaped {
            kill_unreaped(pid);
        }
    }
}

/// Kills an unreaped child `pid`: its process group, and the child itself, which may
/// have moved to another group (`setpgid`) and would then escape the group's signal.
/// Only for a registered child (unreaped, so neither id can have been reused).
fn kill_unreaped(pid: libc::pid_t) {
    // SAFETY: plain syscalls on our own unreaped child and its own process group.
    unsafe {
        libc::kill(-pid, libc::SIGKILL);
        libc::kill(pid, libc::SIGKILL);
    }
}

/// Blocks until `pid` (our child) has exited, without reaping it (`waitid` with
/// `WNOWAIT`): its id stays its own until [`Children::finish`] reaps it.
fn wait_exit_unreaped(pid: libc::pid_t) {
    loop {
        // SAFETY: a zeroed siginfo_t is a valid out-parameter; `pid` is our child.
        let r = unsafe {
            let mut info: libc::siginfo_t = std::mem::zeroed();
            libc::waitid(
                libc::P_PID,
                pid as libc::id_t,
                &mut info,
                libc::WEXITED | libc::WNOWAIT,
            )
        };
        if r == 0 {
            return;
        }
        if std::io::Error::last_os_error().raw_os_error() != Some(libc::EINTR) {
            // Not our child any more (cannot happen): nothing to wait for.
            return;
        }
    }
}

/// The disk and this person's commands.
#[derive(Debug, Clone)]
pub struct DiskReader {
    home: PathBuf,
    path: Option<OsString>,
    children: Arc<Children>,
    /// How long `run_captured` reads the pipes after the program exits
    /// ([`DRAIN_AFTER_EXIT`]; a seam for tests).
    drain: Duration,
}

impl DiskReader {
    /// A reader whose `~` is `home`, finding bare program names on `path` (the value of
    /// a `PATH` variable; `None` finds none).
    pub fn new(home: impl Into<PathBuf>, path: Option<OsString>) -> Self {
        DiskReader {
            home: home.into(),
            path,
            children: Arc::default(),
            drain: DRAIN_AFTER_EXIT,
        }
    }

    /// This reader, draining the pipes for `drain` after a program exits.
    #[cfg(test)]
    fn with_drain(mut self, drain: Duration) -> Self {
        self.drain = drain;
        self
    }

    /// Stops this reader and its clones: see [`Children::cancel`].
    pub fn cancel(&self, bound: Duration) -> bool {
        self.children.cancel(bound)
    }

    /// The commands this reader and its clones are running.
    pub fn children(&self) -> &Arc<Children> {
        &self.children
    }

    /// The reader of this process: `$HOME` and `$PATH`.
    pub fn from_process() -> Self {
        Self::new(
            shed_source::paths::user_home_dir(),
            std::env::var_os("PATH"),
        )
    }

    /// Where `program` is: an absolute path as it is, a bare name on the `PATH`.
    fn locate(&self, program: &str) -> Option<PathBuf> {
        locate_on(self.path.as_ref(), program)
    }
}

fn is_executable(p: &Path) -> bool {
    std::fs::metadata(p).is_ok_and(|m| m.is_file() && m.permissions().mode() & 0o111 != 0)
}

fn read_error(e: &std::io::Error) -> ReadError {
    match e.kind() {
        std::io::ErrorKind::NotFound => ReadError::NotFound,
        std::io::ErrorKind::PermissionDenied => ReadError::Denied,
        _ if e.raw_os_error() == Some(libc::ENOTDIR) => ReadError::NotFound,
        _ => ReadError::Other,
    }
}

/// Reads at most `max + 1` bytes of `r`, so `> max` says there was more.
fn read_capped(r: &mut impl Read, max: usize) -> std::io::Result<Vec<u8>> {
    let mut out = Vec::new();
    r.take(max as u64 + 1).read_to_end(&mut out)?;
    Ok(out)
}

/// Why [`open_regular`] read nothing.
pub(super) enum OpenError {
    /// Opening, judging or reading the file failed.
    Io(std::io::Error),
    /// It is not a regular file.
    NotAFile,
    /// It is over its bound.
    TooLarge,
}

/// Opens `path` once, non-blocking (a FIFO at the path cannot stall it), and reads it
/// whole when that descriptor is a regular file of at most `max` bytes: its bytes and
/// the descriptor's metadata. A symbolic link is followed.
pub(super) fn open_regular(
    path: &Path,
    max: usize,
) -> Result<(Vec<u8>, std::fs::Metadata), OpenError> {
    let mut file: File = std::fs::OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NONBLOCK | libc::O_NOCTTY)
        .open(path)
        .map_err(OpenError::Io)?;
    let meta = file.metadata().map_err(OpenError::Io)?;
    if !meta.file_type().is_file() {
        return Err(OpenError::NotAFile);
    }
    let bytes = read_capped(&mut file, max).map_err(OpenError::Io)?;
    if bytes.len() > max {
        return Err(OpenError::TooLarge);
    }
    Ok((bytes, meta))
}

/// Whether `meta` is the person's own (or, with `allow_root`, root's) and neither its
/// group nor others may write it.
pub(super) fn owned_and_private(meta: &std::fs::Metadata, allow_root: bool) -> bool {
    use std::os::unix::fs::MetadataExt as _;
    // SAFETY: a plain syscall with no argument.
    let me = unsafe { libc::geteuid() };
    (meta.uid() == me || (allow_root && meta.uid() == 0)) && meta.mode() & 0o022 == 0
}

impl Reader for DiskReader {
    fn home(&self) -> &Path {
        &self.home
    }

    fn read_file(&self, path: &Path, limit: usize) -> Result<FileData, ReadError> {
        let (bytes, meta) = open_regular(path, limit).map_err(|e| match e {
            OpenError::Io(e) => read_error(&e),
            OpenError::NotAFile => ReadError::NotAFile,
            OpenError::TooLarge => ReadError::TooLarge,
        })?;
        Ok(FileData {
            bytes,
            mode: meta.permissions().mode() & 0o7777,
        })
    }

    fn resolve(&self, path: &Path) -> Option<PathBuf> {
        std::fs::canonicalize(path).ok()
    }

    fn var(&self, name: &str) -> Option<OsString> {
        // Every command it runs inherits the app's environment.
        std::env::var_os(name).filter(|v| !v.is_empty())
    }

    fn run(&self, command: &Command) -> Result<CommandOutput, RunError> {
        self.run_spawning(
            command,
            |program| {
                std::process::Command::new(program)
                    .args(&command.args)
                    .stdin(Stdio::null())
                    .stdout(Stdio::piped())
                    .stderr(Stdio::piped())
                    .process_group(0)
                    .spawn()
            },
            std::thread::sleep,
        )
    }

    /// One deadline over the whole run: stdin, stdout and stderr are non-blocking and
    /// served from one `poll` loop, so writing stdin never blocks reading the outputs, a
    /// program that never reads its stdin does not hang the run, and a broken pipe on
    /// stdin is not an error. Each pipe is read a bounded share per turn, held to its
    /// bound (stdout) or its tail (stderr) as it is read. At the deadline, or once stdout
    /// passes its bound, the leader and its group are killed. After the leader exits
    /// what is left on the pipes is read for at most [`DRAIN_AFTER_EXIT`] and never past
    /// the deadline, then the pipes are closed: a descendant that kept one open, in the
    /// group or out of it, cannot hold the run. An exit at or after the deadline is a
    /// timeout. What was read is returned whatever the outcome.
    fn run_captured(&self, command: &Command) -> Captured {
        let check: Option<ProgramCheck> = None;
        self.supervise(command, check, plugin_spawn(command), std::thread::sleep)
            .unwrap_or_else(|_| failed(RunError::Failed))
    }

    /// [`Self::run_captured`], the program first held to [`Reader::check_program`]:
    /// the check and the start are made on a helper thread the run can abandon at its
    /// deadline (see [`Self::supervise`]).
    fn run_checked(&self, command: &Command) -> Result<Captured, ReadError> {
        let reader = self.clone();
        let check = move |p: &Path| reader.check_program(p);
        self.supervise(
            command,
            Some(check),
            plugin_spawn(command),
            std::thread::sleep,
        )
    }

    fn check_program(&self, program: &Path) -> Result<(), ReadError> {
        let meta = std::fs::metadata(program).map_err(|e| read_error(&e))?;
        if !meta.is_file() {
            return Err(ReadError::NotAFile);
        }
        if !owned_and_private(&meta, true) {
            return Err(ReadError::Denied);
        }
        Ok(())
    }
}

/// A run that ended before it started, with nothing read.
fn failed(status: RunError) -> Captured {
    Captured {
        status: Err(status),
        stdout: Vec::new(),
        stderr: Vec::new(),
    }
}

/// How a plugin's program is started: its argv, a stdin pipe when it is given one, its
/// `env` over the app's, in a process group of its own. Owned, so a helper thread can
/// run it.
fn plugin_spawn(
    command: &Command,
) -> impl FnMut(&Path) -> std::io::Result<std::process::Child> + Send + 'static {
    let args = command.args.clone();
    let env = command.env.clone();
    let stdin = command.stdin.is_some();
    move |program: &Path| {
        let mut c = std::process::Command::new(program);
        c.args(&args)
            .stdin(if stdin { Stdio::piped() } else { Stdio::null() })
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .process_group(0);
        for (k, v) in &env {
            c.env(k, v);
        }
        c.spawn()
    }
}

/// A program check with nothing captured: what a run with no check passes.
type ProgramCheck = fn(&Path) -> Result<(), ReadError>;

/// What a supervised run and its helper share ([`DiskReader::supervise`]).
#[derive(Debug, Default)]
struct Handoff {
    /// The run stopped waiting.
    gave_up: bool,
    /// A process the helper made and has neither handed over nor begun to reap.
    pid: Option<libc::pid_t>,
}

/// Why a supervised start gave no process.
enum StartError {
    /// The program's check refused it.
    Refused(ReadError),
    /// It was not started.
    Run(RunError),
}

/// Where `program` is, on `path` (a `PATH` value): an absolute path as it is, a bare
/// name on the `PATH`'s absolute entries, anything else nowhere.
fn locate_on(path: Option<&OsString>, program: &str) -> Option<PathBuf> {
    if program.is_empty() {
        return None;
    }
    let p = Path::new(program);
    if p.is_absolute() {
        return Some(p.to_path_buf());
    }
    if program.contains('/') {
        return None;
    }
    std::env::split_paths(path?)
        .filter(|dir| dir.is_absolute())
        .map(|dir| dir.join(program))
        .find(|c| is_executable(c))
}

/// How long [`DiskReader`]'s `run_captured` reads what is left on the pipes once the
/// program itself has exited.
pub const DRAIN_AFTER_EXIT: Duration = Duration::from_millis(500);

/// The longest one `poll` waits, so the loop sees the leader's exit (told by its waiter
/// thread) promptly.
const POLL_SLICE: Duration = Duration::from_millis(20);

/// Puts `fd` in non-blocking mode.
fn nonblocking(fd: std::os::unix::io::RawFd) {
    // SAFETY: plain fcntl calls on a descriptor the caller owns.
    unsafe {
        let flags = libc::fcntl(fd, libc::F_GETFL);
        if flags >= 0 {
            libc::fcntl(fd, libc::F_SETFL, flags | libc::O_NONBLOCK);
        }
    }
}

/// The most one pipe is read in one turn of `run_captured`'s loop, so a writer that
/// never pauses cannot keep the loop from its deadline or from the other pipes.
const READ_TURN: usize = 64 << 10;

/// What a pipe's bytes are held to as they are read.
#[derive(Clone, Copy)]
enum Keep {
    /// At most this many bytes; one more is the overflow (stdout, or stderr with no
    /// `max_stderr`).
    Bound(usize),
    /// The last this many bytes (stderr with `max_stderr`).
    Tail(usize),
}

/// How a turn of reading a pipe ended.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Turn {
    /// Nothing more for now, or the turn's share was read.
    Open,
    /// End of file (or an error, which ends the pipe as well).
    Closed,
    /// It passed its [`Keep::Bound`]: `buf` holds the bound and one byte more.
    Over,
}

/// Reads at most [`READ_TURN`] of what `pipe` has now into `buf`, held to `keep` as it
/// is read, so `buf` never grows past the bound (plus one byte) or the tail (plus one
/// read).
fn read_turn(pipe: &mut impl Read, buf: &mut Vec<u8>, keep: Keep) -> Turn {
    let mut chunk = [0u8; 16 << 10];
    let mut taken = 0;
    while taken < READ_TURN {
        match pipe.read(&mut chunk) {
            Ok(0) => return Turn::Closed,
            Ok(n) => {
                taken += n;
                match keep {
                    Keep::Bound(max) => {
                        let room = (max + 1).saturating_sub(buf.len());
                        buf.extend_from_slice(&chunk[..n.min(room)]);
                        if buf.len() > max {
                            return Turn::Over;
                        }
                    }
                    Keep::Tail(max) => {
                        buf.extend_from_slice(&chunk[..n]);
                        if buf.len() > max {
                            buf.drain(..buf.len() - max);
                        }
                    }
                }
            }
            Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => return Turn::Open,
            Err(e) if e.kind() == std::io::ErrorKind::Interrupted => {}
            Err(_) => return Turn::Closed,
        }
    }
    Turn::Open
}

/// How long the result waits for the killed leader to be reaped before it is returned
/// without its status: a leader that will not die (an uninterruptible wait) cannot
/// hold the run, and its waiter reaps it whenever it goes.
const REAP_GRACE: Duration = Duration::from_millis(250);

/// When the pipes stop being read once the leader has exited at `exit`: what is left
/// is read for `drain`, never past the `deadline`.
fn drain_end(
    exit: std::time::Instant,
    drain: Duration,
    deadline: std::time::Instant,
) -> std::time::Instant {
    (exit + drain).min(deadline)
}

impl DiskReader {
    /// [`Self::run_captured`]'s I/O, once the command runs. One deadline bounds it: the
    /// loop reads each pipe a bounded share per turn and checks the deadline before and
    /// after each wait; once the leader has exited (in time) the pipes are read until
    /// [`drain_end`]; a deadline reached with a pipe unfinished, or a leader that exits
    /// at or after it, is a timeout, and nothing is read after it. The leader is killed
    /// by its id as well as by its group, under the run's own lock (never the shared
    /// one a spawn may hold); its reap is waited for no longer than what is left of the
    /// deadline plus [`REAP_GRACE`], and the detached reaper finishes the rest, keeping
    /// the command's [`Command::hold`] until the process is gone.
    fn serve(
        &self,
        command: &Command,
        mut child: std::process::Child,
        pid: libc::pid_t,
        deadline: std::time::Instant,
    ) -> Captured {
        use std::io::Write as _;
        use std::os::unix::io::AsRawFd as _;
        use std::sync::OnceLock;
        let children = self.children.clone();
        let reaped: Arc<Reaped> = Arc::default();
        // When the leader exited, as its waiter saw it; the status follows once it is
        // reaped. The waiter outlives the run when the leader will not die, reaps it
        // whenever it goes, and only then lets go of what the command holds (a plugin's
        // process slot).
        let exit_at: Arc<OnceLock<std::time::Instant>> = Arc::default();
        let (tx, rx) = mpsc::channel();
        {
            let (children, exit_at, reaped) = (children.clone(), exit_at.clone(), reaped.clone());
            // A share of the hold, let go of only after the reap: the guard goes when the
            // last share does, so neither the caller dropping the command nor a waiter
            // that never started can free the slot before the process is gone.
            let held = command.hold.clone();
            let waiter = std::thread::Builder::new().spawn(move || {
                wait_exit_unreaped(pid);
                let _ = exit_at.set(std::time::Instant::now());
                let status = children.finish(pid, Some(&reaped));
                drop(held);
                let _ = tx.send(status);
            });
            if waiter.is_err() {
                // No waiter (the system refused a thread): the leader and its group are
                // killed and reaped here, then the run is not a result. The hold is the
                // caller's still, and goes when it drops the command, after the reap.
                kill_unreaped(pid);
                wait_exit_unreaped(pid);
                self.children.finish(pid, None);
                drop(child);
                return failed(RunError::Failed);
            }
        }
        let kill = || reaped.kill(pid);
        let mut stdin = child.stdin.take();
        let mut stdout = child.stdout.take();
        let mut stderr = child.stderr.take();
        for fd in [
            stdin.as_ref().map(|p| p.as_raw_fd()),
            stdout.as_ref().map(|p| p.as_raw_fd()),
            stderr.as_ref().map(|p| p.as_raw_fd()),
        ]
        .into_iter()
        .flatten()
        {
            nonblocking(fd);
        }
        let input: &[u8] = command.stdin.as_deref().unwrap_or(&[]);
        let mut written = 0usize;
        let (mut out, mut err) = (Vec::new(), Vec::new());
        let out_keep = Keep::Bound(command.max_output);
        let err_keep = command
            .max_stderr
            .map_or(Keep::Bound(command.max_output), Keep::Tail);
        let mut failure: Option<RunError> = None;
        let overflow = |failure: &mut Option<RunError>| {
            if failure.is_none() {
                *failure = Some(RunError::OutputTooLarge);
                kill();
            }
        };
        // The deadline reached with the run unfinished (a pipe open, or no exit seen):
        // a timeout, whenever the leader exited.
        let expire = |failure: &mut Option<RunError>| {
            failure.get_or_insert(RunError::TimedOut);
            kill();
        };
        loop {
            let now = std::time::Instant::now();
            if now >= deadline {
                expire(&mut failure);
                break;
            }
            let exited = exit_at.get().copied();
            let until = match exited {
                Some(at) if at < deadline => drain_end(at, self.drain, deadline),
                _ => deadline,
            };
            if now >= until {
                // The drain ended before the deadline: the leader's own result stands.
                break;
            }
            if stdout.is_none() && stderr.is_none() {
                if exited.is_some() {
                    break;
                }
                if stdin.is_none() {
                    // Both outputs closed: only the exit (or the deadline) is left.
                    std::thread::sleep(POLL_SLICE.min(until.saturating_duration_since(now)));
                    continue;
                }
            }
            let mut fds: Vec<libc::pollfd> = Vec::with_capacity(3);
            let pfd = |fd, events| libc::pollfd {
                fd,
                events,
                revents: 0,
            };
            if let Some(p) = &stdin {
                fds.push(pfd(p.as_raw_fd(), libc::POLLOUT));
            }
            if let Some(p) = &stdout {
                fds.push(pfd(p.as_raw_fd(), libc::POLLIN));
            }
            if let Some(p) = &stderr {
                fds.push(pfd(p.as_raw_fd(), libc::POLLIN));
            }
            let wait = until
                .saturating_duration_since(now)
                .min(POLL_SLICE)
                .max(Duration::from_millis(1));
            // SAFETY: `fds` is a live array of `fds.len()` pollfd structs.
            unsafe {
                libc::poll(
                    fds.as_mut_ptr(),
                    fds.len() as libc::nfds_t,
                    wait.as_millis() as i32,
                );
            }
            if std::time::Instant::now() >= deadline {
                expire(&mut failure);
                break;
            }
            if let Some(p) = &mut stdin {
                // Bounded by the input, which is the program's to take or refuse.
                loop {
                    if written >= input.len() {
                        stdin = None;
                        break;
                    }
                    match p.write(&input[written..]) {
                        Ok(n) => written += n,
                        Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => break,
                        Err(e) if e.kind() == std::io::ErrorKind::Interrupted => {}
                        // A broken pipe (it closed its stdin) is not an error.
                        Err(_) => {
                            stdin = None;
                            break;
                        }
                    }
                }
            }
            if let Some(p) = &mut stdout {
                match read_turn(p, &mut out, out_keep) {
                    Turn::Open => {}
                    Turn::Closed => stdout = None,
                    Turn::Over => {
                        overflow(&mut failure);
                        stdout = None;
                    }
                }
            }
            if let Some(p) = &mut stderr {
                match read_turn(p, &mut err, err_keep) {
                    Turn::Open => {}
                    Turn::Closed => stderr = None,
                    Turn::Over => {
                        overflow(&mut failure);
                        stderr = None;
                    }
                }
            }
        }
        // Whatever still holds a pipe is cut off, and the leader and its group are
        // killed if they live. The reap is waited for no longer than what is left of the
        // deadline plus the grace; the reaper finishes the rest on its own.
        drop((stdin, stdout, stderr));
        kill();
        let left = deadline.saturating_duration_since(std::time::Instant::now());
        let status = rx.recv_timeout(left + REAP_GRACE).unwrap_or(None);
        drop(child);
        let late = exit_at.get().is_none_or(|at| *at >= deadline);
        let result = if children.is_cancelled() {
            Err(RunError::Failed)
        } else if let Some(f) = failure {
            Err(f)
        } else if late {
            // Exited at or after its deadline, whatever order the loop saw it in.
            Err(RunError::TimedOut)
        } else {
            match status {
                None => Err(RunError::Failed),
                Some(s) if libc::WIFEXITED(s) => Ok(Some(libc::WEXITSTATUS(s))),
                Some(_) => Ok(None),
            }
        };
        Captured {
            status: result,
            stdout: out,
            stderr: err,
        }
    }

    /// A plugin's run ([`Reader::run_captured`], and with `check` [`Reader::run_checked`])
    /// under one absolute deadline: [`Command::timeout`] from the call, or
    /// [`Command::deadline`] when that is sooner. The program's lookup, its `check` and
    /// its `spawn` (a busy text file retried with `sleep` between attempts) are made on a
    /// helper thread, so the run returns at its deadline even when one of them blocks (a
    /// program on a mount that does not answer). The helper looks at the cancel before
    /// the check and before each spawn, counts each spawn as pending in the registry, and
    /// registers the process it makes as the spawn ends, under the registry's lock: the
    /// shared lock is never held across a spawn. A process made is published to the run
    /// at once ([`Handoff`]), so a run at its deadline kills it even while the helper
    /// waits for the registry; the helper then offers it to the run under that lock, which
    /// neither holds while it waits: a run whose deadline passed, or a cancelled reader,
    /// leaves the process with the helper, which kills and reaps it. The deadline is
    /// looked at again once the registry's lock is had, before a spawn is reserved.
    /// The helper keeps the command's [`Command::hold`] (a plugin's process slot) until
    /// it ends. A result the helper reached at or after the deadline is a timeout, what
    /// it says otherwise; a refused check reached in time is `Err`.
    fn supervise<C, S, Z>(
        &self,
        command: &Command,
        check: Option<C>,
        mut spawn: S,
        mut sleep: Z,
    ) -> Result<Captured, ReadError>
    where
        C: FnOnce(&Path) -> Result<(), ReadError> + Send + 'static,
        S: FnMut(&Path) -> std::io::Result<std::process::Child> + Send + 'static,
        Z: FnMut(Duration) + Send + 'static,
    {
        let start = std::time::Instant::now();
        // A timeout too large to add is no practical bound: a far instant, not a panic.
        let by_timeout = start
            .checked_add(command.timeout)
            .unwrap_or_else(|| start + Duration::from_secs(30 * 365 * 86_400));
        let deadline = command.deadline.map_or(by_timeout, |d| d.min(by_timeout));
        if self.children.is_cancelled() {
            return Ok(failed(RunError::Failed));
        }
        type Started = Result<(std::process::Child, libc::pid_t), StartError>;
        // Each result with the instant the helper reached it.
        let (tx, rx) = mpsc::channel::<(Started, std::time::Instant)>();
        // The handoff between the run and its helper, under a lock of its own that
        // neither holds while it waits for anything: whether the run stopped waiting, and
        // the pid of a process the helper made and has neither handed over nor begun to
        // reap. At its deadline the run kills that pid and its group at once (the helper
        // may be waiting for the registry); only the helper reaps it, after it has cleared
        // the pid here, so the id cannot be reused under the run's signal.
        let handoff: Arc<Mutex<Handoff>> = Arc::default();
        {
            let handoff = handoff.clone();
            let children = self.children.clone();
            let path = self.path.clone();
            let program = command.program.clone();
            let hold = command.hold.clone();
            let helper = std::thread::Builder::new().spawn(move || {
                // Kept until this thread ends: past any late process's reap.
                let _hold = hold;
                let past = || std::time::Instant::now() >= deadline;
                let send = |r: Started| {
                    let _ = tx.send((r, std::time::Instant::now()));
                };
                let run_error = |e: RunError| Err(StartError::Run(e));
                if children.is_cancelled() {
                    return send(run_error(RunError::Failed));
                }
                let Some(program) = locate_on(path.as_ref(), &program) else {
                    return send(run_error(RunError::NotFound));
                };
                if let Some(check) = check {
                    if let Err(e) = check(&program) {
                        return send(Err(StartError::Refused(e)));
                    }
                }
                // ETXTBSY: the program was just written and another thread's fork still
                // holds its write descriptor until that child execs. It clears within
                // moments.
                let mut retries = 0;
                let (spawned, cancelled) = loop {
                    if past() {
                        return send(run_error(RunError::TimedOut));
                    }
                    {
                        let mut registry = children.lock();
                        if registry.cancelled {
                            drop(registry);
                            return send(run_error(RunError::Failed));
                        }
                        // The lock may have been waited for (a built-in's spawn holds
                        // it): a deadline passed meanwhile starts nothing.
                        if past() {
                            drop(registry);
                            return send(run_error(RunError::TimedOut));
                        }
                        registry.pending += 1;
                    }
                    let r = spawn(&program);
                    // Published before the registry is waited for, so a run at its
                    // deadline kills the process at once; it stays pending (visible to a
                    // cancel) until it is registered below.
                    if let Ok(c) = &r {
                        let mut h = handoff.lock().unwrap_or_else(|e| e.into_inner());
                        h.pid = Some(c.id() as libc::pid_t);
                        if h.gave_up {
                            kill_unreaped(c.id() as libc::pid_t);
                        }
                    }
                    let mut registry = children.lock();
                    registry.pending -= 1;
                    if let Ok(c) = &r {
                        registry.running.insert(c.id() as libc::pid_t);
                    }
                    let cancelled = registry.cancelled;
                    drop(registry);
                    children.reaped.notify_all();
                    match r {
                        Err(e) if e.raw_os_error() == Some(libc::ETXTBSY) && retries < 50 => {
                            retries += 1;
                            let left =
                                deadline.saturating_duration_since(std::time::Instant::now());
                            sleep(Duration::from_millis(20).min(left));
                        }
                        r => break (r, cancelled),
                    }
                };
                let child = match spawned {
                    Ok(c) => c,
                    Err(e) => {
                        return send(run_error(match e.kind() {
                            std::io::ErrorKind::NotFound => RunError::NotFound,
                            _ => RunError::Failed,
                        }))
                    }
                };
                let pid = child.id() as libc::pid_t;
                {
                    let mut h = handoff.lock().unwrap_or_else(|e| e.into_inner());
                    // From here the run no longer signals it: it is handed over, or this
                    // thread kills and reaps it.
                    h.pid = None;
                    if !cancelled && !past() && !h.gave_up {
                        let _ = tx.send((Ok((child, pid)), std::time::Instant::now()));
                        return;
                    }
                }
                // Registered, and for no one (the reader cancelled, or the run gone or
                // past its deadline): killed and reaped here. Only this thread holds it, so
                // only its own `finish` reaps it and no id is reused under a signal.
                kill_unreaped(pid);
                wait_exit_unreaped(pid);
                children.finish(pid, None);
                drop(child);
                send(run_error(if children.is_cancelled() {
                    RunError::Failed
                } else {
                    RunError::TimedOut
                }));
            });
            if helper.is_err() {
                // No helper (the system refused a thread): nothing was looked up or
                // started, and the run is not a result.
                return Ok(failed(RunError::Failed));
            }
        }
        let left = deadline.saturating_duration_since(std::time::Instant::now());
        let got = match rx.recv_timeout(left) {
            Ok(r) => Some(r),
            // The helper ended without a word (it cannot): not run.
            Err(mpsc::RecvTimeoutError::Disconnected) => Some((
                Err(StartError::Run(RunError::Failed)),
                std::time::Instant::now(),
            )),
            Err(mpsc::RecvTimeoutError::Timeout) => {
                let mut h = handoff.lock().unwrap_or_else(|e| e.into_inner());
                h.gave_up = true;
                // Made, and still the helper's (it may be waiting for the registry): killed
                // now, at the deadline; the helper reaps it.
                if let Some(pid) = h.pid {
                    kill_unreaped(pid);
                }
                drop(h);
                // Handed over just before the run gave up: it is registered and served
                // (past its deadline, so killed at once).
                rx.try_recv().ok()
            }
        };
        let cancelled = self.children.is_cancelled();
        match got {
            Some((Ok((child, pid)), _)) => Ok(self.serve(command, child, pid, deadline)),
            Some((Err(_), _)) | None if cancelled => Ok(failed(RunError::Failed)),
            // Reached at or after the deadline: a timeout, whatever it was.
            Some((Err(_), at)) if at >= deadline => Ok(failed(RunError::TimedOut)),
            Some((Err(StartError::Refused(e)), _)) => Err(e),
            Some((Err(StartError::Run(e)), _)) => Ok(failed(e)),
            None => Ok(failed(RunError::TimedOut)),
        }
    }

    /// Looks the program up and starts it with `spawn` (retrying a busy text file with
    /// `sleep` between attempts), registered with the reader's [`Children`]. Its
    /// deadline is absolute from the call: the lookup and every spawn attempt count
    /// against it, no attempt starts once it has passed ([`RunError::TimedOut`], the
    /// command never started), and a retry never sleeps past it.
    fn start(
        &self,
        command: &Command,
        mut spawn: impl FnMut(&Path) -> std::io::Result<std::process::Child>,
        mut sleep: impl FnMut(Duration),
    ) -> Result<(std::process::Child, libc::pid_t, std::time::Instant), RunError> {
        let start = std::time::Instant::now();
        // A timeout too large to add is no practical bound: a far instant, not a panic.
        let deadline = start
            .checked_add(command.timeout)
            .unwrap_or_else(|| start + Duration::from_secs(30 * 365 * 86_400));
        let past = || std::time::Instant::now() >= deadline;
        let Some(program) = self.locate(&command.program) else {
            return Err(if past() {
                RunError::TimedOut
            } else {
                RunError::NotFound
            });
        };
        // Spawned and registered under the registry's lock, so a cancel either refuses
        // it or sees it.
        let mut registry = self.children.lock();
        if registry.cancelled {
            return Err(RunError::Failed);
        }
        // ETXTBSY: the program was just written and another thread's fork still holds
        // its write descriptor until that child execs. It clears within moments.
        let mut retries = 0;
        let spawned = loop {
            if past() {
                return Err(RunError::TimedOut);
            }
            // A spawn already begun cannot be bounded; one that ends past the deadline
            // starts a command whose result is timed out below, its output unused.
            match spawn(&program) {
                Err(e) if e.raw_os_error() == Some(libc::ETXTBSY) && retries < 50 => {
                    retries += 1;
                    let left = deadline.saturating_duration_since(std::time::Instant::now());
                    sleep(Duration::from_millis(20).min(left));
                }
                r => break r,
            }
        };
        let child = spawned.map_err(|e| match e.kind() {
            std::io::ErrorKind::NotFound => RunError::NotFound,
            _ => RunError::Failed,
        })?;
        let pid = child.id() as libc::pid_t;
        registry.running.insert(pid);
        drop(registry);
        Ok((child, pid, deadline))
    }

    /// [`Reader::run`], starting the command with `spawn` and sleeping between spawn
    /// retries with `sleep` (both seams for tests), as [`Self::start`] does. The command
    /// is killed at its deadline, and a command that ends after it is
    /// [`RunError::TimedOut`] with its output discarded.
    fn run_spawning(
        &self,
        command: &Command,
        spawn: impl FnMut(&Path) -> std::io::Result<std::process::Child>,
        sleep: impl FnMut(Duration),
    ) -> Result<CommandOutput, RunError> {
        let (mut child, pid, deadline) = self.start(command, spawn, sleep)?;
        let past = || std::time::Instant::now() >= deadline;
        let children = self.children.clone();
        let max = command.max_output;
        let (tx, rx) = mpsc::channel::<Option<()>>();
        let reader = |mut pipe: Box<dyn Read + Send>, tx: mpsc::Sender<Option<()>>| {
            std::thread::spawn(move || {
                let got = read_capped(&mut pipe, max).unwrap_or_default();
                if got.len() > max {
                    let _ = tx.send(None);
                }
                got
            })
        };
        let out = reader(Box::new(child.stdout.take().expect("piped")), tx.clone());
        let err = reader(Box::new(child.stderr.take().expect("piped")), tx.clone());
        // The child is never reaped by `std` (no `wait` on it): the waiter sees it exit
        // without reaping it, and `Children::finish` signals its group one last time and
        // reaps it under the registry's lock, so no group is ever signalled once its
        // leader's id could have been reused.
        let waiter = {
            let children = children.clone();
            std::thread::spawn(move || {
                wait_exit_unreaped(pid);
                let status = children.finish(pid, None);
                let _ = tx.send(Some(()));
                status
            })
        };
        let mut failure = None;
        loop {
            let left = deadline.saturating_duration_since(std::time::Instant::now());
            match rx.recv_timeout(left.max(Duration::from_millis(1))) {
                Ok(Some(())) => break,
                Ok(None) => {
                    failure.get_or_insert(RunError::OutputTooLarge);
                    children.kill_group(pid);
                }
                Err(mpsc::RecvTimeoutError::Timeout) => {
                    failure.get_or_insert(RunError::TimedOut);
                    children.kill_group(pid);
                }
                Err(mpsc::RecvTimeoutError::Disconnected) => break,
            }
        }
        let status = waiter.join().map_err(|_| RunError::Failed)?;
        drop(child);
        let stdout = out.join().unwrap_or_default();
        let stderr = err.join().unwrap_or_default();
        if children.lock().cancelled {
            // Killed by a cancel: not a result.
            return Err(RunError::Failed);
        }
        if let Some(f) = failure {
            return Err(f);
        }
        if past() {
            // It ended after its time: whatever it printed is not a result.
            return Err(RunError::TimedOut);
        }
        if stdout.len() > max || stderr.len() > max {
            return Err(RunError::OutputTooLarge);
        }
        let status = status.ok_or(RunError::Failed)?;
        let exit_code = if libc::WIFEXITED(status) {
            Some(libc::WEXITSTATUS(status))
        } else {
            None
        };
        Ok(CommandOutput {
            exit_code,
            stdout,
            stderr,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::os::unix::fs::symlink;

    fn reader(home: &Path) -> DiskReader {
        DiskReader::new(home, std::env::var_os("PATH"))
    }

    #[test]
    fn a_regular_file_is_read_with_its_mode_and_links_are_followed() {
        let dir = tempfile::tempdir().unwrap();
        let f = dir.path().join("secret");
        std::fs::write(&f, b"hello").unwrap();
        std::fs::set_permissions(&f, std::fs::Permissions::from_mode(0o600)).unwrap();
        let link = dir.path().join("link");
        symlink(&f, &link).unwrap();
        let r = reader(dir.path());
        for p in [&f, &link] {
            let d = r.read_file(p, 16).unwrap();
            assert_eq!((d.bytes.as_slice(), d.mode), (&b"hello"[..], 0o600));
            assert!(d.owner_only());
        }
        assert_eq!(r.read_file(&f, 5).unwrap().bytes, b"hello");
        assert_eq!(r.read_file(&f, 4), Err(ReadError::TooLarge));
        assert_eq!(
            r.read_file(&dir.path().join("absent"), 4),
            Err(ReadError::NotFound)
        );
        assert_eq!(
            r.read_file(&f.join("under-a-file"), 4),
            Err(ReadError::NotFound)
        );
        // A link resolves to its target, so a link and its target are one
        // file to a reader that keys reads by file; nothing resolves nowhere.
        let real = std::fs::canonicalize(&f).unwrap();
        assert_eq!(r.resolve(&link), Some(real.clone()));
        assert_eq!(r.resolve(&f), Some(real));
        assert_eq!(r.resolve(&dir.path().join("absent")), None);
        // The environment its commands inherit: the app's own.
        assert_eq!(
            r.var("PATH"),
            std::env::var_os("PATH").filter(|v| !v.is_empty())
        );
        assert_eq!(r.var("SHED_TEST_SURELY_UNSET_VARIABLE_0451"), None);
    }

    #[test]
    fn a_directory_and_a_fifo_are_not_files_and_the_fifo_does_not_block() {
        let dir = tempfile::tempdir().unwrap();
        let r = reader(dir.path());
        assert_eq!(r.read_file(dir.path(), 4), Err(ReadError::NotAFile));
        let fifo = dir.path().join("fifo");
        let c = std::ffi::CString::new(fifo.to_str().unwrap()).unwrap();
        // SAFETY: a valid C string.
        assert_eq!(unsafe { libc::mkfifo(c.as_ptr(), 0o600) }, 0);
        assert_eq!(r.read_file(&fifo, 4), Err(ReadError::NotAFile));
        let link = dir.path().join("to-fifo");
        symlink(&fifo, &link).unwrap();
        assert_eq!(r.read_file(&link, 4), Err(ReadError::NotAFile));
    }

    #[test]
    fn an_unreadable_file_is_denied() {
        // Root reads anything; the check means nothing there.
        // SAFETY: a plain syscall.
        if unsafe { libc::geteuid() } == 0 {
            return;
        }
        let dir = tempfile::tempdir().unwrap();
        let f = dir.path().join("locked");
        std::fs::write(&f, b"x").unwrap();
        std::fs::set_permissions(&f, std::fs::Permissions::from_mode(0o000)).unwrap();
        assert_eq!(reader(dir.path()).read_file(&f, 4), Err(ReadError::Denied));
    }

    fn script(dir: &Path, name: &str, body: &str) -> PathBuf {
        let p = dir.join(name);
        std::fs::write(&p, format!("#!/bin/sh\n{body}\n")).unwrap();
        std::fs::set_permissions(&p, std::fs::Permissions::from_mode(0o755)).unwrap();
        p
    }

    #[test]
    fn a_command_runs_by_argv_with_no_shell() {
        let dir = tempfile::tempdir().unwrap();
        let s = script(
            dir.path(),
            "echoer",
            "printf '%s|' \"$@\"; echo err >&2; exit 3",
        );
        let r = reader(dir.path());
        let mut c = Command::new(s.to_str().unwrap(), ["a b", "$HOME", "; rm -rf /"]);
        c.timeout = Duration::from_secs(5);
        let out = r.run(&c).unwrap();
        assert_eq!(out.stdout, b"a b|$HOME|; rm -rf /|");
        assert_eq!(out.stderr, b"err\n");
        assert_eq!(out.exit_code, Some(3));
        assert!(!out.success());
    }

    #[test]
    fn a_bare_name_is_found_on_the_given_path_only() {
        let dir = tempfile::tempdir().unwrap();
        script(dir.path(), "fake-gh", "echo ok");
        let r = DiskReader::new(dir.path(), Some(dir.path().as_os_str().to_owned()));
        assert_eq!(
            r.run(&Command::new("fake-gh", ["x"])).unwrap().stdout,
            b"ok\n"
        );
        let none = DiskReader::new(dir.path(), None);
        assert_eq!(
            none.run(&Command::new("fake-gh", ["x"])),
            Err(RunError::NotFound)
        );
        assert_eq!(
            r.run(&Command::new("./fake-gh", ["x"])),
            Err(RunError::NotFound),
            "a relative path is refused"
        );
    }

    /// Whether `pid` is a live process (a zombie is not).
    fn alive(pid: i32) -> bool {
        // SAFETY: signal 0 only checks.
        if unsafe { libc::kill(pid, 0) } != 0 {
            return false;
        }
        match std::fs::read_to_string(format!("/proc/{pid}/stat")) {
            Ok(stat) => stat
                .rsplit_once(") ")
                .is_some_and(|(_, rest)| !rest.starts_with('Z')),
            // No /proc (macOS): a zombie still answers signal 0, so ask `ps` for its state.
            Err(_) if !cfg!(target_os = "linux") => std::process::Command::new("ps")
                .args(["-o", "stat=", "-p", &pid.to_string()])
                .output()
                .map(|o| {
                    let state = String::from_utf8_lossy(&o.stdout);
                    let state = state.trim();
                    !state.is_empty() && !state.starts_with('Z')
                })
                .unwrap_or(true),
            Err(_) => false,
        }
    }

    /// A cancel (the app's shutdown) during a slow command kills its whole group, waits
    /// for it to be reaped, and refuses every later command.
    #[test]
    fn a_cancel_kills_and_reaps_a_running_command_and_refuses_the_next() {
        let dir = tempfile::tempdir().unwrap();
        let pids = dir.path().join("pids");
        let slow = script(
            dir.path(),
            "slowpass",
            &format!(
                "sleep 30 & echo $! >> {p}; echo $$ >> {p}; wait",
                p = pids.display()
            ),
        );
        let r = reader(dir.path());
        let mut c = Command::new(slow.to_str().unwrap(), Vec::<String>::new());
        c.timeout = Duration::from_secs(60);
        let runner = {
            let r = r.clone();
            std::thread::spawn(move || r.run(&c))
        };
        let deadline = std::time::Instant::now() + Duration::from_secs(10);
        let read_pids = || -> Vec<i32> {
            std::fs::read_to_string(&pids)
                .unwrap_or_default()
                .lines()
                .filter_map(|l| l.trim().parse().ok())
                .collect()
        };
        while read_pids().len() < 2 {
            assert!(
                std::time::Instant::now() < deadline,
                "the command did not start"
            );
            std::thread::sleep(Duration::from_millis(10));
        }
        assert_eq!(r.children().running(), 1);
        assert!(r.cancel(Duration::from_secs(5)), "reaped within the bound");
        assert_eq!(r.children().running(), 0);
        assert!(runner.join().unwrap().is_err());
        let deadline = std::time::Instant::now() + Duration::from_secs(5);
        while read_pids().into_iter().any(alive) {
            assert!(
                std::time::Instant::now() < deadline,
                "a process of the group lives"
            );
            std::thread::sleep(Duration::from_millis(10));
        }
        let echo = script(dir.path(), "echoer", "echo hi");
        assert_eq!(
            r.run(&Command::new(echo.to_str().unwrap(), Vec::<String>::new())),
            Err(RunError::Failed),
            "nothing runs after a cancel"
        );
    }

    #[test]
    fn a_command_past_its_timeout_or_bound_is_killed() {
        let dir = tempfile::tempdir().unwrap();
        let slow = script(dir.path(), "slow", "sleep 30");
        let r = reader(dir.path());
        let mut c = Command::new(slow.to_str().unwrap(), Vec::<String>::new());
        c.timeout = Duration::from_millis(200);
        let started = std::time::Instant::now();
        assert_eq!(r.run(&c), Err(RunError::TimedOut));
        assert!(started.elapsed() < Duration::from_secs(10));

        let loud = script(dir.path(), "loud", "yes");
        let mut c = Command::new(loud.to_str().unwrap(), Vec::<String>::new());
        c.max_output = 1024;
        c.timeout = Duration::from_secs(10);
        assert_eq!(r.run(&c), Err(RunError::OutputTooLarge));
    }

    /// A spawn that keeps failing with ETXTBSY past a tiny timeout: the retry sleeps no
    /// further than the deadline (the sleep it asks for is capped at the time left,
    /// never the full 20 ms), no attempt starts after it, and the result is the
    /// timed-out outcome.
    #[test]
    fn a_spawn_retried_past_the_deadline_never_starts_and_times_out() {
        let dir = tempfile::tempdir().unwrap();
        let echo = script(dir.path(), "echoer", "echo started");
        let r = reader(dir.path());
        let mut c = Command::new(echo.to_str().unwrap(), Vec::<String>::new());
        c.timeout = Duration::from_millis(5);
        let attempts = std::cell::Cell::new(Vec::new());
        let started = std::time::Instant::now();
        let deadline = started + c.timeout;
        let mut sleeps = Vec::new();
        let result = r.run_spawning(
            &c,
            |program| {
                let mut a = attempts.take();
                a.push(std::time::Instant::now());
                let first = a.len() == 1;
                attempts.set(a);
                if first {
                    Err(std::io::Error::from_raw_os_error(libc::ETXTBSY))
                } else {
                    // A later attempt would start the command for real.
                    std::process::Command::new(program).spawn()
                }
            },
            |d| {
                sleeps.push(d);
                std::thread::sleep(d);
            },
        );
        assert_eq!(result, Err(RunError::TimedOut));
        let a = attempts.take();
        assert_eq!(a.len(), 1, "an attempt started after the deadline");
        assert!(a.iter().all(|t| *t < deadline));
        // The one retry asked to sleep only what was left of the 5 ms, never 20 ms: the
        // requested duration, so no wall clock is involved.
        assert_eq!(sleeps.len(), 1, "{sleeps:?}");
        assert!(sleeps.iter().all(|d| *d <= c.timeout), "{sleeps:?}");
        // No wall-clock bound on the whole call: a loaded runner stretches it, and the
        // attempt count and the before-deadline check above already pin the behaviour.
        assert_eq!(r.children().running(), 0);
        // A spawn that clears in time runs the command.
        c.timeout = Duration::from_secs(5);
        let mut once = true;
        let out = r
            .run_spawning(
                &c,
                |program| {
                    if std::mem::take(&mut once) {
                        return Err(std::io::Error::from_raw_os_error(libc::ETXTBSY));
                    }
                    std::process::Command::new(program)
                        .stdin(Stdio::null())
                        .stdout(Stdio::piped())
                        .stderr(Stdio::piped())
                        .process_group(0)
                        .spawn()
                },
                std::thread::sleep,
            )
            .unwrap();
        assert_eq!(out.stdout, b"started\n");
    }

    /// A spawn that returns only after the deadline (the command it started has
    /// already ended, so its completion arrives after the deadline): the result is
    /// timed out and its output is not used.
    #[test]
    fn a_command_that_ends_after_the_deadline_is_timed_out() {
        let dir = tempfile::tempdir().unwrap();
        let echo = script(dir.path(), "echoer", "echo SENTINEL-late");
        let r = reader(dir.path());
        let mut c = Command::new(echo.to_str().unwrap(), Vec::<String>::new());
        c.timeout = Duration::from_millis(50);
        let result = r.run_spawning(
            &c,
            |program| {
                let child = std::process::Command::new(program)
                    .stdin(Stdio::null())
                    .stdout(Stdio::piped())
                    .stderr(Stdio::piped())
                    .process_group(0)
                    .spawn()?;
                std::thread::sleep(Duration::from_millis(150));
                Ok(child)
            },
            std::thread::sleep,
        );
        assert_eq!(result, Err(RunError::TimedOut));
        assert_eq!(r.children().running(), 0);
    }

    /// `run_captured` with real `/bin/sh` programs. Every bound is generous and every
    /// wait is on a condition, never a fixed sleep the test races.
    mod captured {
        use super::*;

        /// What `run_captured` gave, and how long it took.
        fn run(r: &DiskReader, c: &Command) -> (Captured, Duration) {
            let started = std::time::Instant::now();
            let out = r.run_captured(c);
            (out, started.elapsed())
        }

        fn command(program: &Path) -> Command {
            Command::new(program.to_str().unwrap(), Vec::<String>::new())
                .with_timeout(Duration::from_secs(30))
        }

        /// The program writes 1 MiB to stdout before it reads a byte of stdin, and 1 MiB
        /// goes to its stdin meanwhile: neither side waits on the other, every byte of
        /// stdin arrives, and stdin is closed (the program's read ends).
        #[test]
        fn a_mebibyte_each_way_at_once() {
            let dir = tempfile::tempdir().unwrap();
            let got = dir.path().join("got");
            let p = script(
                dir.path(),
                "both",
                &format!(
                    "head -c 1048576 /dev/zero | tr '\\0' x\ncat > '{}'\necho done >&2",
                    got.display()
                ),
            );
            let input: Vec<u8> = (0..(1usize << 20)).map(|i| (i % 251) as u8).collect();
            let c = command(&p)
                .with_stdin(input.clone())
                .with_max_output(2 << 20);
            let (out, _) = run(&reader(dir.path()), &c);
            assert_eq!(out.status, Ok(Some(0)), "{out:?}");
            assert_eq!(out.stdout.len(), 1 << 20);
            assert!(out.stdout.iter().all(|b| *b == b'x'));
            assert_eq!(out.stderr, b"done\n", "cat saw the end of stdin");
            assert_eq!(std::fs::read(&got).unwrap(), input);
        }

        /// A program that never reads its stdin, given more than a pipe holds: the run
        /// ends when the program does, and the broken pipe is no error.
        #[test]
        fn a_program_that_never_reads_stdin_does_not_hang() {
            let dir = tempfile::tempdir().unwrap();
            for body in ["echo hi", "exec 0<&-\nsleep 0.2\necho hi"] {
                let p = script(dir.path(), "deaf", body);
                let c = command(&p).with_stdin(vec![b'y'; 1 << 20]);
                let (out, took) = run(&reader(dir.path()), &c);
                assert_eq!(out.status, Ok(Some(0)), "{body}: {out:?}");
                assert_eq!(out.stdout, b"hi\n");
                assert!(took < Duration::from_secs(20), "{body}: {took:?}");
            }
        }

        fn pids(file: &Path) -> Vec<i32> {
            std::fs::read_to_string(file)
                .unwrap_or_default()
                .lines()
                .filter_map(|l| l.trim().parse().ok())
                .collect()
        }

        fn kill(pid: i32) {
            // SAFETY: a plain syscall on a process this test started.
            unsafe {
                libc::kill(pid, libc::SIGKILL);
            }
        }

        /// The program exits leaving a child holding its stdout and stderr: the run
        /// returns within the drain, with what was written and the program's own status.
        /// A child in the program's group is killed with it; one that left the group
        /// (`setsid`, where there is one) is cut off from the pipes.
        #[test]
        fn a_background_child_holding_the_pipes_does_not_hold_the_run() {
            let dir = tempfile::tempdir().unwrap();
            let file = dir.path().join("pids");
            let has_setsid = std::process::Command::new("sh")
                .args(["-c", "command -v setsid"])
                .output()
                .is_ok_and(|o| o.status.success());
            let mut bodies = vec![format!(
                "sleep 30 &\necho $! >> '{f}'\necho out\necho err >&2\nexit 4",
                f = file.display()
            )];
            if has_setsid {
                bodies.push(format!(
                    "setsid sleep 30 &\necho $! >> '{f}'\necho out\necho err >&2\nexit 4",
                    f = file.display()
                ));
            }
            for body in bodies {
                let p = script(dir.path(), "leaver", &body);
                let r = reader(dir.path());
                let (out, took) = run(&r, &command(&p));
                for pid in pids(&file) {
                    kill(pid);
                }
                assert_eq!(out.status, Ok(Some(4)), "{body}: {out:?}");
                assert_eq!(out.stdout, b"out\n");
                assert_eq!(out.stderr, b"err\n");
                assert!(
                    took < DRAIN_AFTER_EXIT + Duration::from_secs(10),
                    "{body}: {took:?}"
                );
                assert_eq!(r.children().running(), 0);
            }
        }

        /// The deadline kills a program that has stopped (here asleep after its first
        /// bytes), and what it wrote so far comes back with the timeout.
        #[test]
        fn the_deadline_kills_and_keeps_what_was_written() {
            let dir = tempfile::tempdir().unwrap();
            let p = script(
                dir.path(),
                "stuck",
                "echo partial >&2\nprintf x\nsleep 30\necho never",
            );
            // Generous, so a loaded runner has written both lines well before it.
            let c = command(&p).with_timeout(Duration::from_secs(2));
            let r = reader(dir.path());
            let (out, took) = run(&r, &c);
            assert_eq!(out.status, Err(RunError::TimedOut));
            assert_eq!(out.stderr, b"partial\n");
            assert_eq!(out.stdout, b"x");
            assert!(took < Duration::from_secs(10), "{took:?}");
            assert_eq!(r.children().running(), 0);
            // A program blocked writing to a full stdout pipe is held to the bound too:
            // past it, the run is killed and refused, what was read kept.
            let loud = script(dir.path(), "loud", "yes");
            let c = command(&loud).with_max_output(4096);
            let (out, took) = run(&r, &c);
            assert_eq!(out.status, Err(RunError::OutputTooLarge));
            assert!(!out.stdout.is_empty() && out.stdout.len() <= 4097);
            assert!(took < Duration::from_secs(10), "{took:?}");
        }

        /// stderr past `max_stderr` keeps its tail and fails nothing; `env` is set over
        /// the inherited environment.
        #[test]
        fn stderr_keeps_its_tail_and_env_is_added() {
            let dir = tempfile::tempdir().unwrap();
            let p = script(
                dir.path(),
                "noisy",
                "head -c 200000 /dev/zero | tr '\\0' n >&2\necho TAIL-END >&2\nprintf '%s|%s' \"$PLUGIN_X\" \"$HOME\"",
            );
            let c = command(&p)
                .with_max_stderr(1024)
                .with_max_output(1024)
                .with_env("PLUGIN_X", "a value");
            let (out, _) = run(&reader(dir.path()), &c);
            assert_eq!(out.status, Ok(Some(0)), "{out:?}");
            assert_eq!(out.stderr.len(), 1024);
            assert!(out.stderr.ends_with(b"nnnTAIL-END\n"));
            let home = std::env::var("HOME").unwrap_or_default();
            assert_eq!(out.stdout, format!("a value|{home}").as_bytes());
            // Without `max_stderr`, stderr is held to the output bound.
            let c = command(&p).with_max_output(1024);
            let (out, _) = run(&reader(dir.path()), &c);
            assert_eq!(out.status, Err(RunError::OutputTooLarge));
        }

        #[test]
        fn a_missing_program_and_a_cancelled_reader() {
            let dir = tempfile::tempdir().unwrap();
            let r = reader(dir.path());
            let c = command(&dir.path().join("absent"));
            assert_eq!(r.run_captured(&c).status, Err(RunError::NotFound));
            let p = script(dir.path(), "ok", "echo ok");
            assert!(r.cancel(Duration::from_secs(1)));
            assert_eq!(r.run_captured(&command(&p)).status, Err(RunError::Failed));
        }

        /// Whether `tool` is on this machine's `PATH`.
        fn have(tool: &str) -> bool {
            std::process::Command::new("sh")
                .args(["-c", &format!("command -v {tool}")])
                .output()
                .is_ok_and(|o| o.status.success())
        }

        /// A program that writes without pause, to stdout or stderr or both, ends at
        /// its deadline (or its stdout bound), and what is kept stays within its bounds.
        #[test]
        fn a_writer_that_never_pauses_ends_at_its_deadline_within_its_bounds() {
            let dir = tempfile::tempdir().unwrap();
            let r = reader(dir.path());
            let big = 64 << 20;
            for (name, body) in [
                ("out", "exec yes"),
                ("err", "exec yes >&2"),
                ("both", "yes >&2 &\nexec yes"),
            ] {
                let p = script(dir.path(), name, body);
                let c = command(&p)
                    .with_timeout(Duration::from_secs(1))
                    .with_max_output(big)
                    .with_max_stderr(4096);
                let (out, took) = run(&r, &c);
                assert!(
                    matches!(
                        out.status,
                        Err(RunError::TimedOut) | Err(RunError::OutputTooLarge)
                    ),
                    "{name}: {out:?}"
                );
                assert!(took < Duration::from_secs(5), "{name}: {took:?}");
                assert!(out.stdout.len() <= big + 1, "{name}");
                assert!(out.stderr.len() <= 4096, "{name}: {}", out.stderr.len());
                assert_eq!(r.children().running(), 0, "{name}");
            }
            // stderr with no `max_stderr` is held to the output bound as it is read.
            let p = script(dir.path(), "errbound", "exec yes >&2");
            let c = command(&p).with_max_output(4096);
            let (out, took) = run(&r, &c);
            assert_eq!(out.status, Err(RunError::OutputTooLarge));
            assert!(out.stderr.len() <= 4097);
            assert!(took < Duration::from_secs(10), "{took:?}");
        }

        /// A descendant out of the program's group keeps stdout open after the program
        /// exits: the drain ends at the deadline, never later, and the run is a timeout
        /// whenever the program exited, since the deadline came with a pipe unfinished.
        /// An exit with its pipes closed before the deadline keeps its status. (The
        /// drain here is 30 s, so only the deadline can end the first runs in time.)
        #[test]
        fn the_drain_never_passes_the_deadline() {
            let dir = tempfile::tempdir().unwrap();
            let file = dir.path().join("pids");
            // The descendant says when it has left the group, and the program waits for
            // that before it exits, so the group's kill at the exit cannot reach it.
            let out_of_group = dir.path().join("escaped");
            let escape = if have("setsid") {
                format!(
                    "setsid sh -c \"echo $$ > '{e}'; exec sleep 30\"",
                    e = out_of_group.display()
                )
            } else if have("python3") {
                format!(
                    "python3 -c 'import os,time; os.setsid(); open(\"{e}\",\"w\").write(\"x\"); time.sleep(30)'",
                    e = out_of_group.display()
                )
            } else {
                eprintln!(
                    "skipped: neither setsid nor python3 can start a process out of the group"
                );
                return;
            };
            let r = reader(dir.path()).with_drain(Duration::from_secs(30));
            for exit_after in ["0", "0.8"] {
                let _ = std::fs::remove_file(&out_of_group);
                let p = script(
                    dir.path(),
                    "leaver",
                    &format!(
                        "{escape} &\necho $! >> '{f}'\n\
                         while [ ! -e '{e}' ]; do sleep 0.01; done\n\
                         echo out\nsleep {exit_after}\nexit 5",
                        f = file.display(),
                        e = out_of_group.display()
                    ),
                );
                let c = command(&p).with_timeout(Duration::from_millis(1500));
                let (out, took) = run(&r, &c);
                for pid in pids(&file) {
                    kill(pid);
                }
                assert_eq!(out.status, Err(RunError::TimedOut), "{exit_after}: {out:?}");
                assert_eq!(out.stdout, b"out\n");
                assert!(took < Duration::from_secs(10), "{exit_after}: {took:?}");
            }
            // Exited, its pipes closed, before the deadline: its status stands.
            let p = script(dir.path(), "done", "echo out\nexit 5");
            let c = command(&p).with_timeout(Duration::from_secs(10));
            let (out, took) = run(&r, &c);
            assert_eq!(out.status, Ok(Some(5)), "{out:?}");
            assert_eq!(out.stdout, b"out\n");
            assert!(took < Duration::from_secs(5), "{took:?}");
        }

        /// What a command holds (a plugin's process slot) is let go of only once its
        /// process is reaped, also when the run returns first: with the reap held up (the
        /// shared lock taken here, as a spawn would hold it), the run still returns, and a
        /// fifth slot waits until the fourth run's process is reaped.
        #[test]
        fn a_slot_is_held_until_the_process_is_reaped() {
            use shed_provision_providers::plugin::PluginLimiter;
            let dir = tempfile::tempdir().unwrap();
            let r = reader(dir.path());
            let limiter = Arc::new(PluginLimiter::default());
            let three: Vec<_> = (0..3).map(|_| limiter.acquire(None).unwrap()).collect();
            let fourth = limiter.acquire(None).unwrap();
            let gate = dir.path().join("go");
            let p = script(
                dir.path(),
                "gated",
                &format!(
                    "while [ ! -e '{}' ]; do sleep 0.02; done\nexit 0",
                    gate.display()
                ),
            );
            let c = command(&p)
                .with_timeout(Duration::from_millis(1500))
                .with_hold(fourth);
            let runner = {
                let r = r.clone();
                std::thread::spawn(move || r.run_captured(&c))
            };
            let deadline = std::time::Instant::now() + Duration::from_secs(20);
            while r.children().running() == 0 {
                assert!(std::time::Instant::now() < deadline, "it did not start");
                std::thread::sleep(Duration::from_millis(10));
            }
            // The reap needs this lock; the run itself must not.
            let held = r.children().lock();
            std::fs::write(&gate, "").unwrap();
            let out = runner.join().unwrap();
            assert!(out.status.is_err(), "returned before its reap: {out:?}");
            let soon = std::time::Instant::now() + Duration::from_millis(200);
            assert!(
                limiter.acquire(Some(soon)).is_none(),
                "a fifth was admitted while the fourth is unreaped"
            );
            assert_eq!(limiter.running(), 4);
            drop(held);
            let later = std::time::Instant::now() + Duration::from_secs(20);
            assert!(
                limiter.acquire(Some(later)).is_some(),
                "the slot came back at the reap"
            );
            drop(three);
        }

        /// A program that moves itself into its parent's process group escapes a
        /// signal to its own group: it is killed by its id at the deadline, and the run
        /// returns at once.
        #[test]
        fn a_program_that_leaves_its_group_is_still_killed_at_the_deadline() {
            let dir = tempfile::tempdir().unwrap();
            let mover = if have("python3") {
                "exec python3 -c 'import os,time; os.setpgid(0, os.getpgid(os.getppid())); time.sleep(30)'"
            } else if have("perl") {
                "exec perl -e 'setpgrp(0, getpgrp(getppid())); sleep 30'"
            } else {
                eprintln!("skipped: neither python3 nor perl can move a process to another group");
                return;
            };
            let file = dir.path().join("pid");
            let p = script(
                dir.path(),
                "mover",
                &format!("echo $$ > '{}'\n{mover}", file.display()),
            );
            let r = reader(dir.path());
            let c = command(&p).with_timeout(Duration::from_millis(1500));
            let (out, took) = run(&r, &c);
            assert_eq!(out.status, Err(RunError::TimedOut), "{out:?}");
            assert!(took < Duration::from_secs(5), "{took:?}");
            let pid = pids(&file)[0];
            let deadline = std::time::Instant::now() + Duration::from_secs(10);
            while alive(pid) {
                assert!(std::time::Instant::now() < deadline, "the leader lives");
                std::thread::sleep(Duration::from_millis(10));
            }
        }

        /// Something a test command holds: `true` in `dropped` once it is let go of.
        struct Flag(Arc<std::sync::atomic::AtomicBool>);

        impl Drop for Flag {
            fn drop(&mut self) {
                self.0.store(true, std::sync::atomic::Ordering::SeqCst);
            }
        }

        /// A gate a seam waits at until the test opens it.
        #[derive(Clone, Default)]
        struct Gate(Arc<(Mutex<bool>, Condvar)>);

        /// The longest a test waits at a gate: a seam the run never reached fails the
        /// test with words, never hangs it.
        const GATE_WAIT: Duration = Duration::from_secs(20);

        impl Gate {
            /// Waits until the gate opens, at most `bound`; whether it did.
            fn wait_for(&self, bound: Duration) -> bool {
                let (m, c) = &*self.0;
                let open = m.lock().unwrap();
                let (open, _) = c.wait_timeout_while(open, bound, |open| !*open).unwrap();
                *open
            }

            /// A seam's wait: until the test opens the gate, at most [`GATE_WAIT`] (a
            /// test that failed first has opened it, or the seam goes on by itself).
            fn wait(&self) {
                self.wait_for(GATE_WAIT);
            }

            /// The test's wait for a seam to be reached: at most [`GATE_WAIT`]; past it,
            /// every gate in `release` is opened (so no worker stays blocked) and the
            /// test fails, saying `what`.
            fn reached(&self, what: &str, release: &[&Gate]) {
                if !self.wait_for(GATE_WAIT) {
                    for g in release {
                        g.open();
                    }
                    panic!("{what} was not reached within {GATE_WAIT:?}");
                }
            }

            fn open(&self) {
                let (m, c) = &*self.0;
                *m.lock().unwrap() = true;
                c.notify_all();
            }
        }

        /// Waits (bounded) until `f` holds.
        fn until(what: &str, f: impl Fn() -> bool) {
            let deadline = std::time::Instant::now() + Duration::from_secs(20);
            while !f() {
                assert!(std::time::Instant::now() < deadline, "{what}");
                std::thread::sleep(Duration::from_millis(10));
            }
        }

        /// A spawn seam that starts the real program (one that sleeps), after `before`,
        /// and records its pid.
        fn recording_spawn(
            c: &Command,
            before: impl Fn() + Send + 'static,
            pid: Arc<Mutex<Option<i32>>>,
        ) -> impl FnMut(&Path) -> std::io::Result<std::process::Child> + Send + 'static {
            let mut spawn = plugin_spawn(c);
            move |p: &Path| {
                before();
                let child = spawn(p)?;
                *pid.lock().unwrap() = Some(child.id() as i32);
                Ok(child)
            }
        }

        /// A check that blocks (a program on a mount that does not answer) does not hold
        /// the run past its deadline. When the check later passes, the program that
        /// starts for no one is killed and reaped, and only then is the slot (the
        /// command's hold) let go of.
        #[test]
        fn a_check_that_blocks_ends_at_the_deadline_and_a_late_start_is_killed() {
            let dir = tempfile::tempdir().unwrap();
            let p = script(dir.path(), "sleeper", "exec sleep 30");
            let r = reader(dir.path());
            let dropped = Arc::new(std::sync::atomic::AtomicBool::new(false));
            let c = command(&p)
                .with_timeout(Duration::from_millis(300))
                .with_hold(Flag(dropped.clone()));
            let gate = Gate::default();
            let check = {
                let gate = gate.clone();
                move |_: &Path| {
                    gate.wait();
                    Ok(())
                }
            };
            let pid = Arc::new(Mutex::new(None));
            let spawn = recording_spawn(&c, || {}, pid.clone());
            let started = std::time::Instant::now();
            let out = r
                .supervise(&c, Some(check), spawn, std::thread::sleep)
                .unwrap();
            let took = started.elapsed();
            assert_eq!(out.status, Err(RunError::TimedOut), "{out:?}");
            assert!(took < Duration::from_secs(2), "{took:?}");
            drop(c);
            assert!(
                !dropped.load(std::sync::atomic::Ordering::SeqCst),
                "the slot went back while the check still ran"
            );
            gate.open();
            until("the slot never came back", || {
                dropped.load(std::sync::atomic::Ordering::SeqCst)
            });
            // Past its deadline, so the check passing starts nothing; had it started,
            // it is gone by now.
            if let Some(pid) = *pid.lock().unwrap() {
                assert!(!alive(pid), "a late process was left behind");
            }
            assert_eq!(r.children().running(), 0);
        }

        /// A spawn that blocks does not hold the run past its deadline, and does not
        /// hold the shared registry: a built-in command runs meanwhile. The process it
        /// starts late is killed and reaped before the slot is given back.
        #[test]
        fn a_spawn_that_blocks_holds_neither_the_run_nor_the_registry() {
            let dir = tempfile::tempdir().unwrap();
            let p = script(dir.path(), "sleeper", "exec sleep 30");
            let echo = script(dir.path(), "echoer", "echo ok");
            let r = reader(dir.path());
            let dropped = Arc::new(std::sync::atomic::AtomicBool::new(false));
            let c = command(&p)
                .with_timeout(Duration::from_millis(1500))
                .with_hold(Flag(dropped.clone()));
            let gate = Gate::default();
            let entered = Gate::default();
            let pid = Arc::new(Mutex::new(None));
            let spawn = {
                let (gate, entered) = (gate.clone(), entered.clone());
                recording_spawn(
                    &c,
                    move || {
                        entered.open();
                        gate.wait();
                    },
                    pid.clone(),
                )
            };
            let runner = {
                let r = r.clone();
                std::thread::spawn(move || {
                    let started = std::time::Instant::now();
                    let check = |p: &Path| {
                        std::fs::metadata(p)
                            .map(|_| ())
                            .map_err(|_| ReadError::NotFound)
                    };
                    let out = r.supervise(&c, Some(check), spawn, std::thread::sleep);
                    (out, started.elapsed())
                })
            };
            entered.reached("the seam", &[&gate]);
            let started = std::time::Instant::now();
            let builtin = r
                .run(&Command::new(echo.to_str().unwrap(), Vec::<String>::new()))
                .unwrap();
            assert_eq!(builtin.stdout, b"ok\n");
            assert!(started.elapsed() < Duration::from_secs(1));
            let (out, took) = runner.join().unwrap();
            assert_eq!(out.unwrap().status, Err(RunError::TimedOut));
            assert!(took < Duration::from_secs(4), "{took:?}");
            assert!(!dropped.load(std::sync::atomic::Ordering::SeqCst));
            gate.open();
            until("the slot never came back", || {
                dropped.load(std::sync::atomic::Ordering::SeqCst)
            });
            let pid = pid.lock().unwrap().expect("it started late");
            assert!(!alive(pid), "the late process was left behind");
            assert_eq!(r.children().running(), 0);
        }

        /// A cancel (the app's shutdown) while a spawn blocks: the process that starts
        /// afterwards is killed and reaped, never registered, and the run is not a result.
        #[test]
        fn a_process_started_after_a_cancel_is_killed() {
            let dir = tempfile::tempdir().unwrap();
            let p = script(dir.path(), "sleeper", "exec sleep 30");
            let r = reader(dir.path());
            let c = command(&p);
            let gate = Gate::default();
            let entered = Gate::default();
            let pid = Arc::new(Mutex::new(None));
            let spawn = {
                let (gate, entered) = (gate.clone(), entered.clone());
                recording_spawn(
                    &c,
                    move || {
                        entered.open();
                        gate.wait();
                    },
                    pid.clone(),
                )
            };
            let runner = {
                let r = r.clone();
                std::thread::spawn(move || {
                    let check: Option<ProgramCheck> = None;
                    r.supervise(&c, check, spawn, std::thread::sleep)
                })
            };
            entered.reached("the seam", &[&gate]);
            // The drain waits, within its bound, for the spawn under way, and returns
            // only once what it made is killed and reaped.
            let done = Arc::new(std::sync::atomic::AtomicBool::new(false));
            let drain = {
                let (r, done) = (r.clone(), done.clone());
                std::thread::spawn(move || {
                    let all = r.cancel(Duration::from_secs(20));
                    done.store(true, std::sync::atomic::Ordering::SeqCst);
                    all
                })
            };
            std::thread::sleep(Duration::from_millis(200));
            assert!(
                !done.load(std::sync::atomic::Ordering::SeqCst),
                "the drain did not wait for the spawn under way"
            );
            gate.open();
            assert!(drain.join().unwrap(), "the drain ended within its bound");
            let pid = pid.lock().unwrap().expect("it started");
            assert!(!alive(pid), "the drain returned with the process alive");
            assert_eq!(r.children().running(), 0);
            let out = runner.join().unwrap().unwrap();
            assert_eq!(out.status, Err(RunError::Failed));
        }

        /// A cancel while the program's check runs: no spawn is attempted afterwards.
        #[test]
        fn a_cancel_during_the_check_starts_nothing() {
            let dir = tempfile::tempdir().unwrap();
            let p = script(dir.path(), "sleeper", "exec sleep 30");
            let r = reader(dir.path());
            let c = command(&p);
            let gate = Gate::default();
            let entered = Gate::default();
            let check = {
                let (gate, entered) = (gate.clone(), entered.clone());
                move |_: &Path| {
                    entered.open();
                    gate.wait();
                    Ok(())
                }
            };
            let spawns = Arc::new(std::sync::atomic::AtomicUsize::new(0));
            let spawn = {
                let spawns = spawns.clone();
                let mut real = plugin_spawn(&c);
                move |p: &Path| {
                    spawns.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
                    real(p)
                }
            };
            let runner = {
                let r = r.clone();
                std::thread::spawn(move || r.supervise(&c, Some(check), spawn, std::thread::sleep))
            };
            entered.reached("the seam", &[&gate]);
            assert!(r.cancel(Duration::from_secs(1)));
            gate.open();
            let out = runner.join().unwrap().unwrap();
            assert_eq!(out.status, Err(RunError::Failed));
            assert_eq!(spawns.load(std::sync::atomic::Ordering::SeqCst), 0);
        }

        /// A plugin whose process is made while a built-in's spawn holds the shared
        /// registry: the plugin's run returns at its deadline (it never waits behind the
        /// registry), and its helper, once it can register the process, kills and reaps
        /// it before the slot is given back.
        #[test]
        fn a_builtin_spawn_holding_the_registry_does_not_hold_a_plugin() {
            let dir = tempfile::tempdir().unwrap();
            let p = script(dir.path(), "sleeper", "exec sleep 30");
            let echo = script(dir.path(), "echoer", "echo ok");
            let r = reader(dir.path());
            let dropped = Arc::new(std::sync::atomic::AtomicBool::new(false));
            let c = command(&p)
                .with_timeout(Duration::from_millis(600))
                .with_hold(Flag(dropped.clone()));
            let builtin_gate = Gate::default();
            let builtin_in = Gate::default();
            let builtin = {
                let (r, gate, entered) = (r.clone(), builtin_gate.clone(), builtin_in.clone());
                let echo = echo.clone();
                Mutex::new(Some(move || {
                    let cmd = Command::new(echo.to_str().unwrap(), Vec::<String>::new());
                    std::thread::spawn(move || {
                        r.run_spawning(
                            &cmd,
                            |prog: &Path| {
                                entered.open();
                                gate.wait();
                                std::process::Command::new(prog)
                                    .stdin(Stdio::null())
                                    .stdout(Stdio::piped())
                                    .stderr(Stdio::piped())
                                    .process_group(0)
                                    .spawn()
                            },
                            std::thread::sleep,
                        )
                    })
                }))
            };
            let builtin_thread = Arc::new(Mutex::new(None));
            let pid = Arc::new(Mutex::new(None));
            // The plugin's spawn first starts the built-in, which takes the registry
            // inside its own spawn, then makes the plugin's process: its registration
            // waits behind the built-in.
            let spawn = {
                let (builtin_in, builtin_thread) = (builtin_in.clone(), builtin_thread.clone());
                recording_spawn(
                    &c,
                    move || {
                        if let Some(start) = builtin.lock().unwrap().take() {
                            *builtin_thread.lock().unwrap() = Some(start());
                        }
                        builtin_in.wait();
                    },
                    pid.clone(),
                )
            };
            let started = std::time::Instant::now();
            let check: Option<ProgramCheck> = None;
            let out = r.supervise(&c, check, spawn, std::thread::sleep).unwrap();
            let took = started.elapsed();
            assert_eq!(out.status, Err(RunError::TimedOut), "{out:?}");
            assert!(took < Duration::from_secs(2), "{took:?}");
            // Killed by the run at its deadline, while the built-in still holds the
            // registry (its gate is shut): not left running until the helper can
            // register it.
            let made = pid.lock().unwrap().expect("the plugin's process was made");
            let gone = std::time::Instant::now() + Duration::from_secs(2);
            while alive(made) {
                if std::time::Instant::now() >= gone {
                    builtin_gate.open();
                    panic!("the plugin's process outlived its run's deadline");
                }
                std::thread::sleep(Duration::from_millis(10));
            }
            drop(c);
            assert!(
                !dropped.load(std::sync::atomic::Ordering::SeqCst),
                "the slot went back before the late process was reaped"
            );
            builtin_gate.open();
            let builtin = builtin_thread
                .lock()
                .unwrap()
                .take()
                .expect("the built-in ran");
            assert_eq!(builtin.join().unwrap().unwrap().stdout, b"ok\n");
            until("the slot never came back", || {
                dropped.load(std::sync::atomic::Ordering::SeqCst)
            });
            let pid = pid.lock().unwrap().expect("the plugin's process was made");
            assert!(!alive(pid), "the late process was left behind");
            assert_eq!(r.children().running(), 0);
        }

        /// A plugin whose deadline passes while it waits for the registry (a built-in's
        /// spawn holds it) reserves no spawn once it has the lock: it starts nothing.
        #[test]
        fn a_deadline_passed_waiting_for_the_registry_starts_nothing() {
            let dir = tempfile::tempdir().unwrap();
            let p = script(dir.path(), "sleeper", "exec sleep 30");
            let echo = script(dir.path(), "echoer", "echo ok");
            let r = reader(dir.path());
            let gate = Gate::default();
            let entered = Gate::default();
            let builtin = {
                let (r, gate, entered) = (r.clone(), gate.clone(), entered.clone());
                let cmd = Command::new(echo.to_str().unwrap(), Vec::<String>::new());
                std::thread::spawn(move || {
                    r.run_spawning(
                        &cmd,
                        |prog: &Path| {
                            entered.open();
                            gate.wait();
                            std::process::Command::new(prog)
                                .stdin(Stdio::null())
                                .stdout(Stdio::piped())
                                .stderr(Stdio::piped())
                                .process_group(0)
                                .spawn()
                        },
                        std::thread::sleep,
                    )
                })
            };
            entered.reached("the built-in's spawn", &[&gate]);
            let dropped = Arc::new(std::sync::atomic::AtomicBool::new(false));
            let c = command(&p)
                .with_timeout(Duration::from_millis(300))
                .with_hold(Flag(dropped.clone()));
            let spawns = Arc::new(std::sync::atomic::AtomicUsize::new(0));
            let spawn = {
                let spawns = spawns.clone();
                let mut real = plugin_spawn(&c);
                move |p: &Path| {
                    spawns.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
                    real(p)
                }
            };
            let check: Option<ProgramCheck> = None;
            let out = r.supervise(&c, check, spawn, std::thread::sleep).unwrap();
            assert_eq!(out.status, Err(RunError::TimedOut), "{out:?}");
            drop(c);
            gate.open();
            assert_eq!(builtin.join().unwrap().unwrap().stdout, b"ok\n");
            // The helper, done, lets go of its share of the slot.
            until("the helper ended", || {
                dropped.load(std::sync::atomic::Ordering::SeqCst)
            });
            assert_eq!(
                spawns.load(std::sync::atomic::Ordering::SeqCst),
                0,
                "a late spawn started"
            );
            assert_eq!(r.children().running(), 0);
        }

        /// The absolute deadline a command carries holds the run even when its timeout,
        /// counted from the call, would be later.
        #[test]
        fn the_absolute_deadline_is_kept() {
            let dir = tempfile::tempdir().unwrap();
            let p = script(dir.path(), "sleeper", "exec sleep 30");
            let r = reader(dir.path());
            let c = command(&p)
                .with_timeout(Duration::from_secs(30))
                .with_deadline(std::time::Instant::now() - Duration::from_millis(1));
            let started = std::time::Instant::now();
            let out = r.run_checked(&c).unwrap();
            assert_eq!(out.status, Err(RunError::TimedOut), "{out:?}");
            assert!(started.elapsed() < Duration::from_secs(2));
            // A check refused only after the deadline is a timeout, not a refusal.
            let c = command(&p).with_timeout(Duration::from_millis(200));
            let check = |_: &Path| {
                std::thread::sleep(Duration::from_millis(400));
                Err(ReadError::Denied)
            };
            let out = r
                .supervise(&c, Some(check), plugin_spawn(&c), std::thread::sleep)
                .unwrap();
            assert_eq!(out.status, Err(RunError::TimedOut), "{out:?}");
        }

        /// `run_checked` refuses a program its check refuses, running nothing, and runs
        /// one that passes.
        #[test]
        fn run_checked_checks_then_runs() {
            let dir = tempfile::tempdir().unwrap();
            let p = script(dir.path(), "plugin", "echo ok");
            let r = reader(dir.path());
            let out = r.run_checked(&command(&p)).unwrap();
            assert_eq!((out.status, out.stdout), (Ok(Some(0)), b"ok\n".to_vec()));
            std::fs::set_permissions(&p, std::fs::Permissions::from_mode(0o777)).unwrap();
            assert_eq!(r.run_checked(&command(&p)), Err(ReadError::Denied));
            assert_eq!(
                r.run_checked(&command(&dir.path().join("absent"))),
                Err(ReadError::NotFound)
            );
        }

        #[test]
        fn the_drain_ends_at_the_deadline() {
            let now = std::time::Instant::now();
            let deadline = now + Duration::from_secs(2);
            let drain = Duration::from_millis(500);
            assert_eq!(drain_end(now, drain, deadline), now + drain);
            let late = now + Duration::from_millis(1800);
            assert_eq!(drain_end(late, drain, deadline), deadline);
        }
    }

    #[test]
    fn a_program_is_checked_before_it_runs() {
        let dir = tempfile::tempdir().unwrap();
        let r = reader(dir.path());
        let p = script(dir.path(), "plugin", "echo ok");
        assert_eq!(r.check_program(&p), Ok(()));
        let link = dir.path().join("link");
        symlink(&p, &link).unwrap();
        assert_eq!(r.check_program(&link), Ok(()));
        for mode in [0o775, 0o757, 0o777] {
            std::fs::set_permissions(&p, std::fs::Permissions::from_mode(mode)).unwrap();
            assert_eq!(r.check_program(&p), Err(ReadError::Denied), "{mode:o}");
            assert_eq!(r.check_program(&link), Err(ReadError::Denied), "{mode:o}");
        }
        assert_eq!(
            r.check_program(&dir.path().join("absent")),
            Err(ReadError::NotFound)
        );
        assert_eq!(r.check_program(dir.path()), Err(ReadError::NotAFile));
    }

    #[test]
    fn a_huge_timeout_does_not_panic_and_a_late_lookup_is_timed_out() {
        let dir = tempfile::tempdir().unwrap();
        let echo = script(dir.path(), "echoer", "echo ok");
        let r = reader(dir.path());
        let mut c = Command::new(echo.to_str().unwrap(), Vec::<String>::new());
        c.timeout = Duration::MAX;
        assert_eq!(r.run(&c).unwrap().stdout, b"ok\n");
        let mut missing = Command::new("no-such-program-here", Vec::<String>::new());
        missing.timeout = Duration::ZERO;
        assert_eq!(r.run(&missing), Err(RunError::TimedOut));
        missing.timeout = Duration::from_secs(5);
        assert_eq!(r.run(&missing), Err(RunError::NotFound));
    }
}
